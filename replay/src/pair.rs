//! Opt-in manual-sync pair. Peer access is limited to fixed GETs.
//! Never follow a failover, force a role, save configuration or initiate sync.
use crate::{
    device::Device,
    ingestion,
    net::Management,
    readiness::{ha, status},
    util::*,
};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

fn name(row: &Value) -> Result<&str> {
    let n = s(row, "name")?
        .strip_prefix("/Common/")
        .unwrap_or(s(row, "name")?);
    ensure!(
        !n.is_empty()
            && n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "Unexpected member"
    );
    Ok(n)
}
fn verify_member(api: &Management, src: &Device, primary: bool, clean: bool) -> Result<Value> {
    let p = &src.cfg;
    let pair = &p["pair"];
    let group = s(pair, "group")?;
    let tg = s(pair, "traffic_group")?;
    let vip = s(pair, "address")?;
    let active = s(pair, "active")?;
    let standby = s(pair, "standby")?;
    ensure!(
        active != standby
            && group.starts_with("/Common/")
            && tg.starts_with("/Common/")
            && tg != "/Common/traffic-group-local-only"
            && vip.parse::<std::net::Ipv4Addr>().is_ok(),
        "Pair identity"
    );
    object_ref(tg)?;
    let groups = api.list("/mgmt/tm/cm/device-group")?;
    let mut count = 0;
    for g in groups["items"].as_array().unwrap() {
        ensure!(g["autoSync"] == "disabled", "Automatic sync is unsafe");
        if g["type"] == "sync-failover" {
            ensure!(
                g["fullPath"] == group && g["networkFailover"] == "enabled",
                "Wrong device group"
            );
            count += 1;
        } else {
            ensure!(g["type"] == "sync-only", "Unknown group")
        }
    }
    ensure!(count == 1, "Exactly one manual failover group required");
    let members = api.list(&format!(
        "/mgmt/tm/cm/device-group/{}/devices",
        object_ref(group)?
    ))?;
    let devices = api.list("/mgmt/tm/cm/device")?;
    let list = members["items"].as_array().unwrap();
    let rows = devices["items"].as_array().unwrap();
    ensure!(
        list.len() == 2 && rows.len() == 2,
        "Expected exactly two members"
    );
    for (n, local, ip, role) in [
        (active, primary, &p["management"]["target"]["ip"], "active"),
        (standby, !primary, &pair["peer"]["target"]["ip"], "standby"),
    ] {
        ensure!(
            list.iter().any(|m| name(m).ok() == Some(n)),
            "Missing member"
        );
        let d = rows
            .iter()
            .find(|m| name(m).ok() == Some(n))
            .context("Device identity")?;
        let me = match d["selfDevice"].as_str() {
            Some("true") => Some(true),
            Some("false") => Some(false),
            _ => d["selfDevice"].as_bool(),
        };
        ensure!(
            me == Some(local) && d["managementIp"] == *ip && d["failoverState"] == role,
            "Device role changed"
        );
    }
    let vs = api.get(&src.vpath()?)?;
    let dest = s(&vs, "destination")?;
    ensure!(
        dest.rsplit_once(':')
            .is_some_and(|(path, port)| path == format!("/Common/{vip}")
                && port.parse::<u16>().is_ok_and(|v| v > 0)),
        "Unverified application VIP"
    );
    let va = api.get(&format!("/mgmt/tm/ltm/virtual-address/~Common~{vip}"))?;
    ensure!(
        va["trafficGroup"] == tg && va["address"] == vip,
        "Traffic group changed"
    );
    let stats = api.get("/mgmt/tm/cm/traffic-group/stats")?;
    let owners: Vec<_> = crate::readiness::rows(&stats, "trafficGroup")?
        .into_iter()
        .filter(|v| v["trafficGroup"]["description"] == tg)
        .collect();
    ensure!(owners.len() == 2, "Incomplete traffic group status");
    for (device, expected) in [(active, "active"), (standby, "standby")] {
        ensure!(
            owners.iter().any(
                |v| v["deviceName"]["description"] == format!("/Common/{device}")
                    && v["failoverState"]["description"] == expected
            ),
            "Traffic group ownership changed"
        );
    }
    let sync = status(api, "/mgmt/tm/cm/sync-status")?;
    let state = &sync["status"]["description"];
    ensure!(
        (state == "In Sync" && sync["color"]["description"] == "green")
            || (!clean && state == "Changes Pending" && sync["color"]["description"] == "yellow"),
        "Unhealthy sync"
    );
    let role = status(api, "/mgmt/tm/cm/failover-status")?;
    ensure!(
        role["status"]["description"] == if primary { "ACTIVE" } else { "STANDBY" }
            && role["color"]["description"] == "green",
        "Failover detected"
    );
    Ok(json!({"destination":dest,"rules":vs["rules"],"sync":state}))
}

pub fn check(src: &Device, clean: bool, plan: Option<&Value>) -> Result<Value> {
    let p = &src.cfg;
    let pair = &p["pair"];
    if pair.is_null() {
        ha(&src.api)?;
        return Ok(json!({"mode":"standalone"}));
    }
    let peer = &pair["peer"];
    ensure!(
        pair["exclusive_window"] == true
            && (peer["token_env"] == "INSIGHT_PEER_TOKEN"
                || (cfg!(test) && peer["token_env"] == "INSIGHT_TEST_PEER_TOKEN"))
            && peer["target"]["ip"] != p["management"]["target"]["ip"]
            && peer["target"]["tls_name"] != p["management"]["target"]["tls_name"]
            && peer["token_env"] != p["management"]["token_env"],
        "Review peer registration"
    );
    let other = Management::new(peer)?;
    if clean {
        ensure!(
            ingestion::version(&src.api)? == ingestion::version(&other)?,
            "Peer version mismatch"
        )
    }
    let standby = verify_member(&other, src, false, clean)?;
    let mut expected = standby["rules"].as_array().cloned().unwrap_or_default();
    ensure!(
        standby["rules"].is_null() || standby["rules"].is_array(),
        "Unknown standby rules"
    );
    if let Some(v) = plan {
        ensure!(
            !expected.contains(&v["rule"]),
            "Capture propagated to standby"
        );
        for r in v["resources"].as_array().context("Plan resources")? {
            ensure!(
                other.get(s(r, "path")?)?.is_null(),
                "Temporary object on standby"
            );
        }
    }
    let current = verify_member(&src.api, src, true, clean)?;
    ensure!(
        current["destination"] == standby["destination"]
            && (current["rules"].is_null() || current["rules"].is_array()),
        "VIP mismatch"
    );
    let actual = current["rules"].as_array().cloned().unwrap_or_default();
    if let Some(v) = plan {
        if !clean && actual.contains(&v["rule"]) {
            expected.push(v["rule"].clone())
        }
    }
    ensure!(actual == expected, "Rule lists disagree");
    Ok(
        json!({"mode":"manual-pair","active":pair["active"],"standby":pair["standby"],"group":pair["group"],"traffic_group":pair["traffic_group"],"vip":current["destination"],"sync":current["sync"]}),
    )
}
