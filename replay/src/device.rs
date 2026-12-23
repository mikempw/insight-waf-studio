use crate::{net::Management, util::*};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
#[derive(Clone)]
pub struct Device {
    pub cfg: Value,
    pub api: Management,
}
impl Device {
    pub fn new(cfg: &Value) -> Result<Self> {
        validate(cfg)?;
        Ok(Self {
            cfg: cfg.clone(),
            api: Management::new(&cfg["management"])?,
        })
    }
    fn guard_pair(&self, p: &Value, clean: bool) -> Result<()> {
        if !self.cfg["pair"].is_null() {
            crate::pair::check(self, clean, Some(p))?;
        }
        Ok(())
    }
    pub fn network(&self) -> Result<()> {
        let c = &self.cfg;
        let a = self.api.get(&format!(
            "/mgmt/tm/net/vlan/{}/interfaces",
            object_ref(s(c, "internal_vlan")?)?
        ))?;
        ensure!(
            a["items"].as_array().is_some_and(|a| a.is_empty())
                && a["totalItems"].as_u64().unwrap_or(0) == 0
                && a["nextLink"].is_null(),
            "Encryptor VLAN has interfaces or incomplete inventory"
        );
        let own = self.api.get(&format!(
            "/mgmt/tm/net/self/{}",
            object_ref(s(c, "internal_self")?)?
        ))?;
        let va = self.api.get(&format!(
            "/mgmt/tm/ltm/virtual-address/{}",
            object_ref(s(c, "internal_virtual_address")?)?
        ))?;
        ensure!(
            own["vlan"] == c["internal_vlan"]
                && own["trafficGroup"] == "/Common/traffic-group-local-only"
                && va["address"] == c["internal_ip"]
                && va["trafficGroup"] == "/Common/traffic-group-local-only",
            "Private local-only network required"
        );
        let net: ipnet::IpNet = s(&own, "address")?.parse()?;
        ensure!(
            net.contains(&s(c, "internal_ip")?.parse::<std::net::IpAddr>()?),
            "VIP outside private network"
        );
        ensure!(
            !self.api.get(&self.vpath()?)?.is_null(),
            "Application virtual absent"
        );
        Ok(())
    }
    pub(crate) fn vpath(&self) -> Result<String> {
        Ok(format!(
            "/mgmt/tm/ltm/virtual/{}",
            object_ref(s(&self.cfg, "virtual")?)?
        ))
    }
    #[cfg(test)]
    pub fn setup(&self, p: &Value) -> Result<()> {
        self.setup_checked(p, || Ok(()))
    }
    pub fn setup_checked(&self, p: &Value, check: impl Fn() -> Result<()>) -> Result<()> {
        if !self.cfg["pair"].is_null() {
            ensure!(self.cfg["guided"] == true, "Guided capture required");
        }
        self.network()?;
        let vp = self.vpath()?;
        let current = self.api.get(&vp)?;
        let original = current["rules"].as_array().cloned().unwrap_or_default();
        for r in p["resources"].as_array().unwrap() {
            ensure!(
                self.api.get(s(r, "path")?)?.is_null(),
                "Capture name collision"
            );
        }
        for (index, r) in p["resources"].as_array().unwrap().iter().enumerate() {
            self.guard_pair(p, index == 0)?;
            ensure!(
                self.api.get(s(r, "path")?)?.is_null(),
                "Capture object appeared during setup"
            );
            ensure!(
                epoch() < p["deadline"].as_u64().unwrap_or(0),
                "Setup expired"
            );
            self.api
                .call("POST", s(r, "collection")?, Some(&r["body"]))?;
            let got = self.api.get(s(r, "path")?)?;
            ensure!(got["description"] == p["marker"], "Ownership mismatch");
            if s(r, "collection")?.ends_with("server-ssl") {
                for k in [
                    "caFile",
                    "cert",
                    "key",
                    "peerCertMode",
                    "authenticate",
                    "authenticateName",
                    "serverName",
                    "untrustedCertResponseControl",
                    "expireCertResponseControl",
                ] {
                    ensure!(got[k] == r["body"][k], "TLS readback mismatch");
                }
                for v in r["body"]["options"].as_array().unwrap() {
                    ensure!(
                        got["options"].as_array().is_some_and(|a| a.contains(v)),
                        "Legacy TLS disable readback failed"
                    );
                }
            }
            if s(r, "collection")?.ends_with("/virtual") {
                for k in ["pool", "destination", "vlans", "vlansEnabled"] {
                    ensure!(got[k] == r["body"][k], "Encryptor readback failed");
                }
                let ps = self.api.get(&format!("{}/profiles", s(r, "path")?))?;
                let want = &r["body"]["profiles"][1]["name"];
                ensure!(
                    ps["items"].as_array().is_some_and(|a| a
                        .iter()
                        .any(|v| (v["fullPath"] == *want || v["name"] == *want)
                            && v["context"] == "serverside")),
                    "Missing server TLS profile"
                );
            }
        }
        ensure!(
            self.api.get(&vp)?["rules"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                == original,
            "Concurrent rule edit"
        );
        check()?;
        self.guard_pair(p, false)?;
        ensure!(
            epoch() < p["deadline"].as_u64().unwrap_or(0)
                && self.api.get(&vp)?["rules"] == current["rules"],
            "Attachment scope expired or changed"
        );
        let mut next = original;
        next.push(p["rule"].clone());
        self.api.call("PATCH", &vp, Some(&json!({"rules":next})))?;
        ensure!(
            self.api.get(&vp)?["rules"] == json!(next),
            "Attachment readback failed"
        );
        self.guard_pair(p, false)?;
        Ok(())
    }
    pub fn cleanup(&self, p: &Value) -> Result<()> {
        let vp = self.vpath()?;
        let current = self.api.get(&vp)?;
        ensure!(
            current.is_object() && (current.get("rules").is_none() || current["rules"].is_array()),
            "Unknown virtual state"
        );
        let rules = current["rules"].as_array().cloned().unwrap_or_default();
        if rules.contains(&p["rule"]) {
            self.guard_pair(p, false)?;
            let owned = self
                .api
                .get(&format!("/mgmt/tm/ltm/rule/{}", object_ref(s(p, "rule")?)?))?;
            ensure!(
                owned["description"] == p["marker"]
                    && self.api.get(&vp)?["rules"] == current["rules"],
                "Rule ownership or list changed"
            );
            let next: Vec<_> = rules.iter().filter(|v| **v != p["rule"]).collect();
            self.api.call("PATCH", &vp, Some(&json!({"rules":next})))?;
            let after = self.api.get(&vp)?;
            ensure!(
                after.is_object()
                    && (after["rules"] == json!(next)
                        || (next.is_empty() && after.get("rules").is_none())),
                "Rule list mismatch"
            );
        }
        ensure!(
            !self.api.get(&vp)?["rules"]
                .as_array()
                .is_some_and(|r| r.contains(&p["rule"])),
            "Capture still attached"
        );
        for r in p["resources"].as_array().unwrap().iter().rev() {
            let path = s(r, "path")?;
            let got = self.api.get(path)?;
            if got.is_null() {
                continue;
            }
            ensure!(
                got["description"] == p["marker"],
                "Unowned object; deletion refused"
            );
            self.guard_pair(p, false)?;
            ensure!(
                self.api.get(path)?["description"] == p["marker"],
                "Object ownership drift"
            );
            self.api.call("DELETE", path, None)?;
            ensure!(self.api.get(path)?.is_null(), "Deletion readback failed");
        }
        self.guard_pair(p, false)?;
        Ok(())
    }
    pub fn inspect_owned(&self) -> Result<Vec<Value>> {
        let prefix = format!("insight-replay-v3:{}:", s(&self.cfg, "owner_id")?);
        let mut plans = std::collections::BTreeMap::new();
        for c in collections() {
            let data = self.api.list(c)?;
            for item in data["items"].as_array().unwrap() {
                if let Some(desc) = item["description"]
                    .as_str()
                    .filter(|s| s.starts_with(&prefix))
                {
                    let rest = &desc[prefix.len()..];
                    let (sid, time) = rest
                        .split_once(':')
                        .ok_or_else(|| anyhow::anyhow!("Invalid owned marker"))?;
                    let deadline = time.parse::<u64>()?;
                    ensure!(
                        uuid_ok(sid) && deadline <= epoch(),
                        "Active owned capture objects exist; wait for expiry"
                    );
                    let p = plan(&self.cfg, sid, deadline)?;
                    let full = item["fullPath"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("Missing fullPath"))?;
                    let path = format!("{c}/{}", object_ref(full)?);
                    ensure!(
                        p["resources"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|r| r["path"] == path),
                        "Unexpected owned object"
                    );
                    plans.insert(sid.to_string(), p);
                }
            }
        }
        Ok(plans.into_values().collect())
    }
    pub fn recover(&self) -> Result<()> {
        let found = self.inspect_owned()?;
        ensure!(
            self.cfg["pair"].is_null() || found.is_empty(),
            "Pair cleanup requires its source journal"
        );
        for p in &found {
            self.cleanup(p)?;
        }
        Ok(())
    }
}
fn collections() -> [&'static str; 5] {
    [
        "/mgmt/tm/ltm/pool",
        "/mgmt/tm/ltm/profile/server-ssl",
        "/mgmt/tm/ltm/virtual",
        "/mgmt/tm/ltm/data-group/internal",
        "/mgmt/tm/ltm/rule",
    ]
}
pub fn validate(c: &Value) -> Result<()> {
    crate::uri_filter::settings(&c["capture"])?;
    ensure!(uuid_ok(s(c, "owner_id")?), "Invalid stable owner id");
    for k in [
        "virtual",
        "internal_vlan",
        "internal_self",
        "internal_virtual_address",
        "ca_object",
        "client_cert_object",
        "client_key_object",
    ] {
        object_ref(s(c, k)?)?;
    }
    for k in ["internal_ip", "collector_ip"] {
        s(c, k)?.parse::<std::net::Ipv4Addr>()?;
    }
    ensure!(
        s(c, "collector_name")?
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)),
        "Invalid collector name"
    );
    for k in ["internal_port", "collector_port"] {
        ensure!(
            c[k].as_u64().is_some_and(|p| (1..=65535).contains(&p)),
            "Invalid port"
        );
    }
    ensure!(
        c["sample_percent"]
            .as_u64()
            .is_some_and(|n| (1..=100).contains(&n))
            || (c["guided"] == true
                && crate::readiness::sample_units(&c["sample_percent"], 100).is_ok()),
        "Invalid sampling rate"
    );
    let routes = c["capture"]["allow"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Allowlist required"))?;
    ensure!(
        !routes.is_empty() && routes.len() <= 1000,
        "Invalid allowlist size"
    );
    for route in routes {
        let (host, path) = route
            .as_str()
            .and_then(|s| s.split_once('|'))
            .ok_or_else(|| anyhow::anyhow!("Invalid route"))?;
        ensure!(
            !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".:-".contains(&b))
                && path.starts_with('/')
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_./%~-".contains(&b)),
            "Invalid exact host/path"
        );
    }
    Ok(())
}
pub fn plan(c: &Value, sid: &str, deadline: u64) -> Result<Value> {
    validate(c)?;
    ensure!(uuid_ok(sid), "Invalid session");
    let prefix = format!("ir3_{}_{}", &s(c, "owner_id")?[..8], sid);
    let marker = format!("insight-replay-v3:{}:{sid}:{deadline}", s(c, "owner_id")?);
    let mut resources = vec![];
    let mut add = |collection: &str, suffix: &str, mut body: Value| -> String {
        let name = format!("/Common/{prefix}_{suffix}");
        body["name"] = json!(name);
        body["description"] = json!(marker);
        resources.push(json!({"collection":collection,"path":format!("{collection}/{}",object_ref(&name).unwrap()),"body":body}));
        name
    };
    let remote = add(
        "/mgmt/tm/ltm/pool",
        "remote",
        json!({"members":[{"name":format!("{}:{}",s(c,"collector_ip")?,c["collector_port"]),"address":c["collector_ip"]}]}),
    );
    let profile = add(
        "/mgmt/tm/ltm/profile/server-ssl",
        "tls",
        json!({"defaultsFrom":"/Common/serverssl","caFile":c["ca_object"],"cert":c["client_cert_object"],"key":c["client_key_object"],"peerCertMode":"require","authenticate":"always","authenticateName":c["collector_name"],"serverName":c["collector_name"],"untrustedCertResponseControl":"drop","expireCertResponseControl":"drop","options":["no-sslv3","no-tlsv1","no-tlsv1.1"]}),
    );
    add(
        "/mgmt/tm/ltm/virtual",
        "encrypt",
        json!({"destination":format!("/Common/{}:{}",s(c,"internal_ip")?,c["internal_port"]),"ipProtocol":"tcp","pool":remote,"profiles":[{"name":"/Common/tcp","context":"all"},{"name":profile,"context":"serverside"}],"vlansEnabled":true,"vlans":[c["internal_vlan"]],"sourceAddressTranslation":{"type":"automap"}}),
    );
    let pool = add(
        "/mgmt/tm/ltm/pool",
        "local",
        json!({"members":[{"name":format!("{}:{}",s(c,"internal_ip")?,c["internal_port"]),"address":c["internal_ip"]}]}),
    );
    let records: Vec<_> = c["capture"]["allow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| json!({"name":r,"data":"capture"}))
        .collect();
    let group = add(
        "/mgmt/tm/ltm/data-group/internal",
        "allow",
        json!({"type":"string","records":records}),
    );
    let (uri_mode, uri_value) = crate::uri_filter::settings(&c["capture"])?;
    let code = include_str!("../irules/capture.tcl.in")
        .replace("ic_", &format!("ic_{sid}_"))
        .replace("__SESSION__", sid)
        .replace("__DEADLINE__", &deadline.to_string())
        .replace("__POOL__", &pool)
        .replace("__ALLOW__", &group)
        .replace("__GUIDED__", if c["guided"] == true { "1" } else { "0" })
        .replace(
            "__CAP__",
            &c["guided_rate"].as_u64().unwrap_or(20).to_string(),
        )
        .replace("__SAMPLE__", &c["sample_percent"].to_string())
        .replace("__URI_MODE__", uri_mode)
        .replace("__URI_B64__", &enc(uri_value.as_bytes()));
    let rule = add("/mgmt/tm/ltm/rule", "capture", json!({"apiAnonymous":code}));
    Ok(json!({"sid":sid,"marker":marker,"deadline":deadline,"rule":rule,"resources":resources}))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn cfg() -> Value {
        serde_json::from_str::<Value>(include_str!("../examples/live.config.json")).unwrap()
            ["production"]
            .clone()
    }
    #[test]
    fn plan_complete() {
        let p = plan(&cfg(), &"a".repeat(32), 12345).unwrap();
        assert_eq!(p["resources"].as_array().unwrap().len(), 6);
        let t = p["resources"][5]["body"]["apiAnonymous"].as_str().unwrap();
        assert!(!t.contains("__POOL__"));
        assert!(t.contains("12345"));
        assert!(!t.contains(" ni "));
    }
    #[test]
    fn uri_filter_is_safely_rendered_before_collection() {
        let mut c = cfg();
        c["capture"]["uri_filter"] = json!({"mode":"uri","value":"/catalog?q=$test[1]&x=2"});
        let p = plan(&c, &"a".repeat(32), 12345).unwrap();
        let t = p["resources"][5]["body"]["apiAnonymous"].as_str().unwrap();
        assert!(!t.contains("__URI_"));
        assert!(t.contains(&enc(b"/catalog?q=$test[1]&x=2")));
        assert!(!t.contains("/catalog?q=$test[1]"));
        assert!(t.find("[HTTP::uri] ne").unwrap() < t.find("HSL::open").unwrap());
    }
    #[test]
    fn injection_rejected() {
        let mut c = cfg();
        c["collector_name"] = json!("x\"; evil");
        assert!(plan(&c, &"a".repeat(32), 1).is_err());
    }
}
