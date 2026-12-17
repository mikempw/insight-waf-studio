//! Create-only setup of the registered, dedicated VE. No generic REST proxy.
use crate::{guided, ingestion, net::Management, readiness, util::*};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{collections::HashSet, fs, net::Ipv4Addr, path::Path};

pub fn enabled(c: &Value) -> bool {
    c["sandbox"]["provisioning"]["enabled"] == true
}
fn common(name: &str) -> Result<&str> {
    object_ref(name)?;
    ensure!(
        name.starts_with("/Common/") && !name.contains("..") && !name.contains(':'),
        "Common object required"
    );
    Ok(name)
}
fn port(v: &Value, k: &str) -> Result<u16> {
    Ok(v[k]
        .as_u64()
        .filter(|n| (1..=65535).contains(n))
        .context("Invalid port")? as u16)
}
fn host(v: &Value, k: &str) -> Result<()> {
    let name = s(v, k)?;
    ensure!(
        !name.is_empty()
            && name.len() <= 253
            && name.split('.').all(|l| !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|x| x.is_ascii_alphanumeric() || x == b'-')),
        "Invalid hostname"
    );
    Ok(())
}
fn prefix(c: &Value) -> Result<String> {
    let id = s(&c["production"], "owner_id")?;
    ensure!(uuid_ok(id), "Owner required");
    Ok(format!("/Common/ir6_{}", &id[..12]))
}
fn evidence(c: &Value) -> Result<String> {
    let template = if c["sandbox"]["provisioning"]["violation_names"] == true {
        include_str!("../irules/sandbox-evidence-violations.tcl.in")
    } else {
        // Existing installation digests and rule pins must remain stable.
        include_str!("../irules/sandbox-evidence.tcl.in")
    };
    Ok(template
        .replace("__POOL__", &format!("{}_local", prefix(c)?))
        .trim()
        .to_owned())
}
pub fn rule_pins(c: &Value) -> Result<Value> {
    let log: Value = serde_json::from_slice(&fs::read(manifest(c)?)?)?;
    let code = format!("# insight-ve:{}\n{}", s(&log, "id")?, evidence(c)?);
    Ok(json!({(format!("{}_evidence",prefix(c)?)):hash(code.as_bytes())}))
}

#[derive(serde::Serialize)]
struct Object {
    kind: String,
    name: String,
    collection: String,
    path: String,
    body: Value,
}
impl Object {
    fn tagged(&self, id: &str) -> Result<Value> {
        let mut body = self.body.clone();
        if self.kind == "rule" {
            // The rule endpoint carries Tcl, so keep the owner inside the pinned code.
            body["apiAnonymous"] =
                json!(format!("# insight-ve:{id}\n{}", s(&body, "apiAnonymous")?));
        } else {
            body["description"] = json!(format!("insight-ve:{id}"));
        }
        Ok(body)
    }
}
fn plan(c: &Value) -> Result<Vec<Object>> {
    let d = &c["sandbox"];
    let v = &d["provisioning"];
    let a = &c["safety"];
    let t = &d["target"];
    let p = &c["production"];
    host(v, "hostname")?;
    host(v, "controller_tls_name")?;
    let vip = s(t, "ip")?;
    let internal = s(v, "internal_ip")?;
    let controller = s(c, "bind_ip")?;
    let mut ips = HashSet::new();
    for addr in [
        vip,
        internal,
        controller,
        s(&p["management"]["target"], "ip")?,
        s(&d["management"]["target"], "ip")?,
    ] {
        let ip: Ipv4Addr = addr.parse()?;
        ensure!(
            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && ips.insert(ip),
            "Distinct unicast IPs required"
        );
    }
    // Pin the actual source seen by the replay VIP, even behind a static SNAT.
    let worker = match c.get("worker_ip") {
        None => controller,
        Some(_) => s(c, "worker_ip")?,
    };
    let worker_ip: Ipv4Addr = worker.parse()?;
    ensure!(
        !worker_ip.is_unspecified()
            && !worker_ip.is_multicast()
            && !worker_ip.is_broadcast()
            && (worker == controller || !ips.contains(&worker_ip)),
        "Invalid worker source address"
    );
    ensure!(
        v["replay_vlan"] != v["internal_vlan"]
            && p["collector_ip"] == controller
            && p["collector_port"] == c["collector_port"]
            && t["scheme"] == "https"
            && !s(t, "cert_file")?.is_empty()
            && !s(t, "key_file")?.is_empty(),
        "Invalid topology"
    );
    let sp = port(
        c["simulators"]
            .as_array()
            .context("Simulator list")?
            .iter()
            .find(|m| m["backend"] == a["sandbox_backend"])
            .context("Simulator")?,
        "port",
    )?;
    let cp = port(c, "collector_port")?;
    ensure!(sp != cp, "Shared listener");
    let ep = port(v, "internal_port")?;
    let vp = port(t, "port")?;
    let base = prefix(c)?;
    let remote = format!("{base}_receiver");
    let local = format!("{base}_local");
    let rule = format!("{base}_evidence");
    let sim = s(a, "sandbox_pool")?;
    let client = s(a, "client_ssl")?;
    let server = s(a, "server_ssl")?;
    let mut out = vec![];
    let mut names = HashSet::new();
    let mut add = |kind: &str, name: &str, mut body: Value| -> Result<()> {
        ensure!(names.insert(common(name)?.to_owned()), "Duplicated name");
        let collection = format!("/mgmt/tm/ltm/{kind}");
        body["name"] = json!(name);
        out.push(Object {
            kind: kind.into(),
            name: name.into(),
            path: format!("{collection}/{}", object_ref(name)?),
            collection,
            body,
        });
        Ok(())
    };
    for ip in [vip, internal] {
        add(
            "virtual-address",
            &format!("/Common/{ip}"),
            json!({"address":ip,"autoDelete":"false","arp":if ip==vip {"enabled"}else{"disabled"},"trafficGroup":"/Common/traffic-group-local-only"}),
        )?;
    }
    for ip in [controller, internal] {
        add(
            "node",
            &format!(
                "{base}_{}",
                if ip == controller {
                    "controller"
                } else {
                    "internal"
                }
            ),
            json!({"address":ip}),
        )?;
    }
    for (name, ip, port, node) in [
        (sim, controller, sp, "controller"),
        (&remote, controller, cp, "controller"),
        (&local, internal, ep, "internal"),
    ] {
        add(
            "pool",
            name,
            json!({"members":[{"name":format!("{base}_{node}:{port}"),"address":ip}]}),
        )?;
    }
    add(
        "profile/client-ssl",
        client,
        json!({"defaultsFrom":"/Common/clientssl","certKeyChain":[{"name":"replay","cert":v["vip_cert"],"key":v["vip_key"]}],"caFile":v["worker_ca"],"peerCertMode":"require","options":["no-sslv3","no-tlsv1","no-tlsv1.1"]}),
    )?;
    add(
        "profile/server-ssl",
        server,
        json!({"defaultsFrom":"/Common/serverssl","cert":v["sandbox_cert"],"key":v["sandbox_key"],"caFile":v["controller_ca"],"peerCertMode":"require","authenticate":"always","authenticateName":v["controller_tls_name"],"serverName":v["controller_tls_name"],"untrustedCertResponseControl":"drop","expireCertResponseControl":"drop","options":["no-sslv3","no-tlsv1","no-tlsv1.1"]}),
    )?;
    add(
        "virtual",
        &format!("{base}_encrypt"),
        json!({"destination":format!("/Common/{internal}:{ep}"),"ipProtocol":"tcp","pool":remote,"profiles":[{"name":"/Common/tcp","context":"all"},{"name":server,"context":"serverside"}],"vlansEnabled":true,"vlans":[v["internal_vlan"]],"sourceAddressTranslation":{"type":"automap"}}),
    )?;
    add("rule", &rule, json!({"apiAnonymous":evidence(c)?}))?;
    add(
        "virtual",
        s(&c["ingestion"], "sandbox_virtual")?,
        json!({"destination":format!("/Common/{vip}:{vp}"),"source":format!("{worker}/32"),"ipProtocol":"tcp","pool":sim,"profiles":[{"name":"/Common/tcp","context":"all"},{"name":"/Common/http","context":"all"},{"name":client,"context":"clientside"},{"name":server,"context":"serverside"}],"rules":[rule],"vlansEnabled":true,"vlans":[v["replay_vlan"]],"sourceAddressTranslation":{"type":"automap"}}),
    )?;
    Ok(out)
}

fn identity(api: &Management) -> Result<Value> {
    let devices = api.list("/mgmt/tm/cm/device")?;
    let rows = devices["items"].as_array().unwrap();
    ensure!(
        rows.len() == 1 && (rows[0]["selfDevice"] == true || rows[0]["selfDevice"] == "true"),
        "Dedicated device required"
    );
    let r = &rows[0];
    Ok(
        json!({"hostname":s(r,"hostname")?,"ip":s(r,"managementIp")?,"model":s(r,"marketingName")?,"serial":r["chassisId"]}),
    )
}
fn qualify(c: &Value, api: &Management, stage: &mut &'static str) -> Result<Value> {
    let d = &c["sandbox"];
    let v = &d["provisioning"];
    let src = &c["production"];
    let source = Management::new(&src["management"])?;
    let me = identity(api)?;
    let other = identity(&source)?;
    ensure!(
        me["hostname"] == v["hostname"]
            && me["ip"] == d["management"]["target"]["ip"]
            && s(&me, "model")?.to_lowercase().contains("virtual edition")
            && other["ip"] == src["management"]["target"]["ip"]
            && other["hostname"] != me["hostname"],
        "Wrong device"
    );
    let original = source.get(&format!(
        "/mgmt/tm/ltm/virtual/{}",
        object_ref(s(src, "virtual")?)?
    ))?;
    let dest = s(&original, "destination")?
        .rsplit('/')
        .next()
        .unwrap()
        .split([':', '%'])
        .next()
        .unwrap();
    ensure!(
        dest.parse::<Ipv4Addr>().is_ok()
            && dest != d["target"]["ip"]
            && dest != v["internal_ip"]
            && dest != c["bind_ip"],
        "Source collision"
    );
    *stage = "capacity";
    readiness::ha(api)?;
    ensure!(readiness::below(c, readiness::load(api)?), "Load");
    let asm = api.get("/mgmt/tm/sys/provision/asm")?;
    ensure!(
        matches!(
            asm["level"].as_str(),
            Some("nominal" | "dedicated" | "minimum")
        ),
        "ASM unavailable"
    );
    *stage = "parity";
    let version = ingestion::version(api)?;
    let sig = ingestion::signatures(api)?;
    ensure!(
        version == ingestion::version(&source)? && sig == ingestion::signatures(&source)?,
        "Parity"
    );
    Ok(json!([me, other, version, sig, dest]))
}
fn network(c: &Value, api: &Management, stage: &mut &'static str) -> Result<()> {
    let v = &c["sandbox"]["provisioning"];
    let reference = |k: &str| object_ref(common(s(v, k)?)?);
    let vlan = api.get(&format!("/mgmt/tm/net/vlan/{}", reference("replay_vlan")?))?;
    ensure!(vlan["fullPath"] == v["replay_vlan"], "Replay VLAN missing");
    let interfaces = api.list(&format!(
        "/mgmt/tm/net/vlan/{}/interfaces",
        reference("internal_vlan")?
    ))?;
    let own = api.get(&format!(
        "/mgmt/tm/net/self/{}",
        reference("internal_self")?
    ))?;
    let net: ipnet::Ipv4Net = s(&own, "address")?.parse()?;
    let ip = s(v, "internal_ip")?.parse::<Ipv4Addr>()?;
    ensure!(
        interfaces["items"] == json!([])
            && own["vlan"] == v["internal_vlan"]
            && own["trafficGroup"] == "/Common/traffic-group-local-only"
            && net.contains(&ip)
            && ip != net.addr()
            && ip != net.network()
            && ip != net.broadcast(),
        "Private subnet"
    );
    *stage = "tls";
    for key in [
        "worker_ca",
        "vip_cert",
        "vip_key",
        "controller_ca",
        "sandbox_cert",
        "sandbox_key",
    ] {
        let kind = if key.ends_with("_key") {
            "ssl-key"
        } else {
            "ssl-cert"
        };
        let obj = api.get(&format!("/mgmt/tm/sys/file/{kind}/{}", reference(key)?))?;
        ensure!(obj["fullPath"] == v[key], "Missing TLS object");
    }
    Ok(())
}
fn matches_object(api: &Management, item: &Object, got: &Value, id: &str) -> Result<()> {
    for (key, value) in item.tagged(id)?.as_object().unwrap() {
        let ok = match key.as_str() {
            "name" => got["fullPath"] == *value,
            "profiles" | "members" => {
                let listed = api.list(&format!("{}/{key}", item.path))?;
                let rows = listed["items"].as_array().unwrap();
                let expected = value.as_array().unwrap();
                rows.len() == expected.len()
                    && expected.iter().all(|e| {
                        rows.iter().any(|r| {
                            r["fullPath"] == e["name"]
                                && if key == "profiles" {
                                    r["context"] == e["context"]
                                } else {
                                    r["address"] == e["address"]
                                }
                        })
                    })
            }
            "sourceAddressTranslation" => got[key]["type"] == "automap",
            "certKeyChain" => got[key].as_array().is_some_and(|chain| {
                chain.len() == 1
                    && chain[0]["cert"] == value[0]["cert"]
                    && chain[0]["key"] == value[0]["key"]
            }),
            "options" => got[key]
                .as_array()
                .is_some_and(|opts| value.as_array().unwrap().iter().all(|x| opts.contains(x))),
            "autoDelete" => got[key] == "false" || got[key] == false,
            _ => got[key] == *value,
        };
        ensure!(ok, "Unexpected readback");
    }
    if item.kind == "virtual" {
        ensure!(
            got["disabled"] != true && !got["reject"].as_bool().unwrap_or(false),
            "Virtual disabled"
        );
        if item.body["rules"].is_null() {
            ensure!(
                (got["rules"].is_null() || got["rules"] == json!([]))
                    && api.list(&format!("{}/policies", item.path))?["items"] == json!([]),
                "Unexpected encryptor routing"
            );
        }
    }
    Ok(())
}
fn manifest(c: &Value) -> Result<String> {
    Ok(format!("{}.ve", s(&c["sandbox"], "recovery_marker")?))
}
fn scope(c: &Value, objects: &[Object]) -> String {
    let d = &c["sandbox"];
    digest(&json!([
        objects,
        d["management"]["target"],
        d["provisioning"],
        d["target"],
        c["production"]["management"]["target"],
        c["production"]["virtual"],
        c["production"]["owner_id"]
    ]))
}
fn inspect_objects(c: &Value, api: &Management, objects: &[Object]) -> Result<(Value, Vec<bool>)> {
    let file = manifest(c)?;
    let log: Value = if Path::new(&file).try_exists()? {
        let log: Value = serde_json::from_slice(&fs::read(file)?)?;
        ensure!(
            log["scope"] == scope(c, objects)
                && uuid_ok(s(&log, "id")?)
                && log["ready"].is_boolean(),
            "Manifest mismatch"
        );
        log
    } else {
        Value::Null
    };
    let mut present = vec![];
    for o in objects {
        let got = api.get(&o.path)?;
        if !got.is_null() {
            matches_object(api, o, &got, s(&log, "id")?)?;
        }
        present.push(!got.is_null());
    }
    // Reject other listeners, including wildcard virtuals. Detect aliases before creation.
    for kind in ["virtual", "node", "virtual-address"] {
        let all = api.list(&format!("/mgmt/tm/ltm/{kind}"))?;
        for row in all["items"].as_array().unwrap() {
            if kind == "virtual"
                || objects
                    .iter()
                    .any(|o| o.kind == kind && row["address"] == o.body["address"])
            {
                ensure!(
                    objects
                        .iter()
                        .zip(&present)
                        .any(|(o, exists)| *exists && o.kind == kind && row["fullPath"] == o.name),
                    "Foreign listener or address"
                );
            }
        }
    }
    Ok((log, present))
}
pub fn verify(c: &Value, api: &Management) -> Result<()> {
    let objects = plan(c)?;
    let (log, present) = inspect_objects(c, api, &objects)?;
    ensure!(
        log["ready"] == true && present.iter().all(|b| *b),
        "Incomplete setup"
    );
    let me = identity(api)?;
    ensure!(
        me["hostname"] == c["sandbox"]["provisioning"]["hostname"]
            && me["ip"] == c["sandbox"]["management"]["target"]["ip"],
        "VE changed"
    );
    network(c, api, &mut "network")?;
    Ok(())
}

struct Review {
    api: Management,
    objects: Vec<Object>,
    log: Value,
    view: Value,
}
fn review(c: &Value, stage: &mut &'static str) -> Result<Review> {
    *stage = "disabled";
    ensure!(enabled(c) && !guided::scope(c).is_null(), "Disabled");
    *stage = "review";
    ensure!(readiness::reviewed(c), "Review expired");
    readiness::writable(c)?;
    *stage = "config";
    let objects = plan(c)?;
    let d = &c["sandbox"];
    let api = Management::new(&d["management"])?;
    *stage = "device";
    let identity = qualify(c, &api, stage)?;
    *stage = "network";
    network(c, &api, stage)?;
    *stage = "conflict";
    readiness::inventory(&api, c)?;
    let (log, present) = inspect_objects(c, &api, &objects)?;
    let state = if log.is_null() {
        "create"
    } else if log["ready"] == true {
        ensure!(present.iter().all(|b| *b), "Incomplete");
        readiness::isolation_checks(c, &api)?;
        "ready"
    } else {
        "recover"
    };
    if state != "ready" {
        ensure!(!c["ingestion"]["baseline"].is_object(), "Baseline exists");
    }
    let rows: Vec<_> = objects
        .iter()
        .zip(&present)
        .map(|(o, exists)| json!({"type":o.kind,"name":o.name,"exists":exists}))
        .collect();
    let sim = &objects
        .iter()
        .find(|o| o.name == c["safety"]["sandbox_pool"])
        .context("Pool")?
        .body["members"][0];
    let view = json!({"state":state,"hostname":d["provisioning"]["hostname"],"vip":format!("{}:{}",s(&d["target"],"ip")?,d["target"]["port"]),
        "simulator":format!("{}:{}",s(sim,"address")?,s(sim,"name")?.rsplit(':').next().unwrap()),
        "objects":rows,"fingerprint":digest(&json!([scope(c,&objects),identity,log,present,state]))});
    Ok(Review {
        api,
        objects,
        log,
        view,
    })
}
pub fn preview(c: &Value) -> Value {
    let mut code = "config";
    match review(c, &mut code) {
        Ok(r) => r.view,
        Err(_) => json!({"state":"blocked","code":code}),
    }
}
// Never delete a verified installation. Re-read ownership immediately before each delete.
fn rollback(c: &Value, r: &Review, id: &str) -> Result<()> {
    let file = manifest(c)?;
    let log: Value = serde_json::from_slice(&fs::read(&file)?)?;
    ensure!(
        log["id"] == id && log["ready"] == false && log["scope"] == scope(c, &r.objects),
        "Recovery changed"
    );
    for item in r.objects.iter().rev() {
        let got = r.api.get(&item.path)?;
        if got.is_null() {
            continue;
        }
        matches_object(&r.api, item, &got, id)?;
        if item.kind == "virtual" {
            ensure!(
                r.api.list(&format!("{}/policies", item.path))?["items"] == json!([]),
                "Unexpected association"
            );
        }
        r.api.call("DELETE", &item.path, None)?;
        ensure!(r.api.get(&item.path)?.is_null(), "Cleanup unresolved");
    }
    fs::remove_file(&file)?;
    fs::File::open(Path::new(&file).parent().context("Journal directory")?)?.sync_all()?;
    Ok(())
}
#[cfg(test)]
pub fn apply(c: &Value, b: &Value) -> Result<()> {
    run(c, b, |_| {})
}
pub fn run(c: &Value, b: &Value, progress: impl Fn(&str)) -> Result<()> {
    progress("ve_recheck");
    let r = review(c, &mut "config")?;
    ensure!(
        b["fingerprint"] == r.view["fingerprint"]
            && b["confirm"] == r.view["hostname"]
            && b["state"] == r.view["state"],
        "Preview changed"
    );
    if r.view["state"] == "recover" {
        progress("ve_cleanup");
        return rollback(c, &r, s(&r.log, "id")?);
    }
    ensure!(r.view["state"] == "create", "Already provisioned");
    let file = manifest(c)?;
    let id = id();
    let mut log = json!({"scope":scope(c,&r.objects),"id":id,"ready":false});
    marker(&file, &log)?;
    let create = (|| -> Result<()> {
        for (i, item) in r.objects.iter().enumerate() {
            progress(&format!("ve_create_{}", i + 1));
            let body = item.tagged(&id)?;
            ensure!(r.api.get(&item.path)?.is_null(), "Name taken");
            r.api.call("POST", &item.collection, Some(&body))?;
            let got = r.api.get(&item.path)?;
            matches_object(&r.api, item, &got, &id)?;
        }
        progress("ve_verify");
        let (_, present) = inspect_objects(c, &r.api, &r.objects)?;
        ensure!(present.iter().all(|b| *b), "Missing objects");
        readiness::isolation_checks(c, &r.api)?;
        log["ready"] = json!(true);
        save_config(Path::new(&file), &log)
    })();
    if create.is_err() {
        progress("ve_cleanup");
        rollback(c, &r, &id)?;
    }
    create
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn existing_registration_keeps_original_evidence_rule() {
        let mut c: Value =
            serde_json::from_str(include_str!("../examples/live.config.json")).unwrap();
        assert!(evidence(&c).unwrap().contains("ASM::violation names"));
        c["sandbox"]["provisioning"]
            .as_object_mut()
            .unwrap()
            .remove("violation_names");
        let expected = include_str!("../irules/sandbox-evidence.tcl.in")
            .replace("__POOL__", "/Common/ir6_0123456789ab_local");
        assert_eq!(evidence(&c).unwrap(), expected.trim());
    }
}

#[test]
fn routed_controller_separates_service_and_source() {
    let mut c: Value = serde_json::from_str(include_str!("../examples/live.config.json")).unwrap();
    c["sandbox"]["provisioning"]["enabled"] = json!(true);
    c["listen_ip"] = json!("0.0.0.0");
    c["worker_ip"] = json!("192.0.2.50");
    let objects = plan(&c).unwrap();
    assert!(objects.iter().any(|o| o.body["source"] == "192.0.2.50/32"));
    assert!(objects
        .iter()
        .any(|o| o.body["members"][0]["address"] == "192.0.2.10"));
    for invalid in ["0.0.0.0", "192.0.2.11", "192.0.2.22", "192.0.2.50/24"] {
        c["worker_ip"] = json!(invalid);
        assert!(plan(&c).is_err());
    }
}
