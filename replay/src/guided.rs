//! One reviewed source, one isolated VE. Only policy contents cross the Studio
//! boundary. Device addresses, virtuals and credentials come from local config.
use crate::{
    device,
    engine::App,
    ingestion::{self, attached, full, policy_path, xml_digest},
    net::Management,
    secure::Secret,
    util::*,
};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const BASE: &str = "/mgmt/tm/asm/policies";
pub fn scope(c: &Value) -> Value {
    let p = &c["production"];
    let d = &c["sandbox"];
    if c["mode"] != "live"
        || c["guided_replay"] != true
        || p["topology_reviewed"] != true
        || d["stateless_reviewed"] != true
        || d["mode"] != "single-ve-sequential"
        || p["management"]["target"]["ip"] == d["target"]["ip"]
    {
        return Value::Null;
    }
    let routes: Vec<_> = p["capture"]["allow"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|r| {
            r.split_once('|').is_some_and(|(_, path)| {
                crate::uri_filter::matches(&p["capture"], path).unwrap_or(false)
            })
        })
        .collect();
    json!({"scope":digest(&json!([p,c["safety"],c["simulators"],c["bind_ip"],c["worker_ip"],d["management"]["target"],d["target"],d["provisioning"],c["ingestion"]["sandbox_virtual"]])),
        "source":p["virtual"],"ip":p["management"]["target"]["ip"],"port":p["management"]["target"]["port"],
        "sandbox":c["ingestion"]["sandbox_virtual"],"ve":d["target"]["tls_name"],"routes":routes,"sample":p["sample_percent"]})
}
pub fn check_export(api: &Management, path: &str, expected: &str) -> Result<()> {
    let data = ingestion::export_format(api, path, "json")?;
    ensure!(
        hash(data.as_str().unwrap().as_bytes()) == expected,
        "Source export changed"
    );
    Ok(())
}
pub fn check_case(case: &Value, route: &str) -> Result<()> {
    let (host, path) = route
        .split_once('|')
        .ok_or_else(|| anyhow::anyhow!("Invalid route"))?;
    ensure!(case["path"] == path, "Unexpected path");
    let mut found = false;
    for (request, headers) in [
        (true, &case["headers"]),
        (false, &case["response"]["headers"]),
    ] {
        for h in headers
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("Headers required"))?
        {
            match h[0].as_str().unwrap_or("").to_ascii_lowercase().as_str() {
                key if [
                    "auth",
                    "cookie",
                    "token",
                    "api-key",
                    "apikey",
                    "secret",
                    "password",
                    "session",
                    "credential",
                ]
                .iter()
                .any(|word| key.contains(word)) =>
                {
                    anyhow::bail!("Sensitive header")
                }
                "host" if request => {
                    found = h[1].as_str().is_some_and(|v| v.eq_ignore_ascii_case(host))
                }
                _ => {}
            }
        }
    }
    ensure!(found, "Unexpected host");
    Ok(())
}
impl App {
    pub(crate) fn guided_action(&self, action: &str, b: &Value) -> Result<Value> {
        let cfg = self.cfg.lock().unwrap().clone();
        let plan = scope(&cfg);
        let job = s(b, "job")?;
        ensure!(uuid_ok(job), "Invalid job");
        if action == "guided-start" {
            self.idle_session()?;
            ensure!(
                !plan.is_null()
                    && plan["scope"] == b["scope"]
                    && plan["routes"].as_array().unwrap().contains(&b["route"]),
                "Scope mismatch"
            );
            ensure!(
                b["capture_seconds"]
                    .as_u64()
                    .is_some_and(|v| (5..=300).contains(&v))
                    && b["max_records"]
                        .as_u64()
                        .is_some_and(|v| (1..=2000).contains(&v))
                    && crate::readiness::sample_units(
                        &b["sample_percent"],
                        plan["sample"].as_u64().unwrap_or(0)
                    )
                    .is_ok(),
                "Invalid limits"
            );
            for k in ["original", "candidate_hash"] {
                let v = s(b, k)?;
                ensure!(
                    v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()),
                    "Invalid digest"
                );
            }
            let report = crate::readiness::inspect(&cfg, b)?;
            ensure!(
                report["ok"] == true
                    && report["fingerprint"] == b["fingerprint"]
                    && !self.emergency.load(std::sync::atomic::Ordering::SeqCst),
                "Readiness changed"
            );
            let source = policy_path(s(b, "source_id")?)?;
            let original = s(b, "original")?;
            ensure!(
                !std::path::Path::new(s(&cfg["sandbox"], "recovery_marker")?).exists(),
                "Recovery required"
            );
            device::plan(&cfg["production"], &id(), epoch() + 300)?;
            let src = device::Device::new(&cfg["production"])?;
            src.network()?;
            src.recover()?;
            let next =
                ingestion::ingest_checked(&cfg, &self.config_path, Some((&source, original)))?;
            *self.cfg.lock().unwrap() = next;
            check_export(
                &Management::new(&cfg["production"]["management"])?,
                &source,
                original,
            )?;
            ensure!(
                !self.emergency.load(std::sync::atomic::Ordering::SeqCst),
                "Emergency stop"
            );
            self.create(&json!({"capture_seconds":b["capture_seconds"],"ttl_seconds":900,"proposal":{"required_context":["request_http"]}}))?;
            self.session.lock().unwrap().as_mut().unwrap().guided = json!({"job":job,"policy":report["policy"],"source_id":b["source_id"],"rules":report["rules"],"cap":report["estimate"]["cap"],"route":b["route"],"max_records":b["max_records"],"sample_percent":b["sample_percent"],"original":original,"candidate_hash":b["candidate_hash"],"scope":plan["scope"]});
            if let Err(e) = self.start() {
                if let Some(x) = self.session.lock().unwrap().as_mut() {
                    x.purge();
                }
                return Err(e);
            }
        } else {
            let meta = {
                let lock = self.session.lock().unwrap();
                let x = lock
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("Session absent"))?;
                ensure!(
                    x.guided["job"] == job && b["session"] == x.id,
                    "Session changed"
                );
                if action == "guided-run" {
                    ensure!(
                        x.state == "ready"
                            && x.cleanup
                            && x.gaps == 0
                            && !x.ids.is_empty()
                            && x.expires > Instant::now() + Duration::from_secs(60)
                            && x.report.is_null(),
                        "Not ready"
                    );
                }
                x.guided.clone()
            };
            match action {
                "guided-stop" => self.stop()?,
                "guided-purge" => {
                    self.stop()?;
                    self.session.lock().unwrap().as_mut().unwrap().purge();
                }
                "guided-run" => {
                    let data = s(b, "candidate")?;
                    ensure!(
                        meta["scope"] == plan["scope"]
                            && data.len() <= 4 * 1024 * 1024
                            && hash(data.as_bytes()) == meta["candidate_hash"],
                        "Draft or scope changed"
                    );
                    crate::readiness::before_replay(&cfg)?;
                    let swap = Swap::new(cfg, data, job)?;
                    self.compare(&Value::Null, Some(swap))?;
                }
                _ => anyhow::bail!("Invalid action"),
            }
        }
        Ok(json!({"ok":true}))
    }
}

// The durable marker is removed only after the original attachment and policy
// are verified and the uniquely named temporary policy is gone.
pub(crate) struct Swap {
    api: Management,
    cfg: Value,
    doc: Secret,
    name: String,
    vs: String,
    baseline: String,
    candidate: Option<String>,
    marked: bool,
}
impl Swap {
    pub(crate) fn new(cfg: Value, data: &str, job: &str) -> Result<Self> {
        let mut doc = Secret(serde_json::from_str(data)?);
        ensure!(
            doc.as_object().is_some_and(|v| v.len() == 1) && doc["policy"].is_object(),
            "Expected declarative policy"
        );
        let short = format!("ir_candidate_{job}");
        let name = format!("/Common/{short}");
        let p = &mut doc.0["policy"];
        ensure!(
            p["fullPath"].is_null()
                && p["partition"].as_str().is_none_or(|v| v == "Common")
                && p["virtualServers"].is_null()
                && p["manualVirtualServers"].is_null(),
            "Identity or attachment override"
        );
        p["name"] = json!(short);
        let api = Management::new(&cfg["sandbox"]["management"])?;
        let vs = s(&cfg["ingestion"], "sandbox_virtual")?.to_owned();
        let baseline = s(&cfg["ingestion"]["baseline"], "policy_path")?.to_owned();
        let swap = Self {
            api,
            cfg,
            doc,
            name,
            vs,
            baseline,
            candidate: None,
            marked: false,
        };
        swap.verify_baseline()?;
        Ok(swap)
    }
    fn marker(&self) -> Result<&str> {
        s(&self.cfg["sandbox"], "recovery_marker")
    }
    fn association(&self) -> Result<Option<String>> {
        let all = self.api.list(BASE)?;
        let mut result = None;
        for p in all["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| attached(p, &self.vs))
        {
            ensure!(
                result.is_none()
                    && p["virtualServers"] == json!([self.vs])
                    && empty(&p["manualVirtualServers"]),
                "Shared or ambiguous virtual"
            );
            result = Some(policy_path(s(p, "id")?)?);
        }
        Ok(result)
    }
    fn check_identity(&self, path: &str, name: &str, bound: bool) -> Result<()> {
        let p = self.api.get(path)?;
        ensure!(
            full(&p) == name
                && empty(&p["manualVirtualServers"])
                && if bound {
                    p["virtualServers"] == json!([self.vs])
                        && p["active"] == true
                        && p["isModified"] == false
                } else {
                    empty(&p["virtualServers"])
                },
            "Policy identity, state or association drift"
        );
        Ok(())
    }
    fn original(&self, bound: bool) -> Result<()> {
        let b = &self.cfg["ingestion"]["baseline"];
        let name = s(b, "policy_name")?;
        self.check_identity(&self.baseline, name, bound)?;
        let xml = ingestion::export(&self.api, &self.baseline)?;
        ensure!(
            xml_digest(xml.as_str().unwrap(), name)? == b["export_digest"],
            "Baseline changed"
        );
        Ok(())
    }
    fn verify_baseline(&self) -> Result<()> {
        ingestion::verify(&self.cfg)?;
        ensure!(
            self.association()?.as_ref() == Some(&self.baseline),
            "Wrong baseline"
        );
        self.original(true)?;
        ensure!(
            ingestion::signatures(&self.api)?
                == self.cfg["ingestion"]["baseline"]["signature_digest"],
            "Signature drift"
        );
        Ok(())
    }
    fn check_document(&self, path: &str) -> Result<()> {
        let data = ingestion::export_format(&self.api, path, "json")?;
        let mut actual = Secret(serde_json::from_str(data.as_str().unwrap())?);
        if actual["policy"]["fullPath"] == self.name {
            actual.0["policy"]
                .as_object_mut()
                .unwrap()
                .remove("fullPath");
        }
        ensure!(actual.0 == self.doc.0, "Candidate JSON round trip differs");
        Ok(())
    }
    fn bind(&self, path: &str, bound: bool) -> Result<()> {
        let list = if bound { json!([self.vs]) } else { json!([]) };
        self.api
            .call("PATCH", path, Some(&json!({"virtualServers":list})))?;
        if bound {
            self.api.apply(path)?;
        }
        Ok(())
    }
    pub(crate) fn activate(&mut self) -> Result<()> {
        self.verify_baseline()?;
        let policies = self.api.list(BASE)?;
        ensure!(
            policies["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|p| full(p) != self.name),
            "Name collision"
        );
        let filename = self.api.upload_policy(&self.doc)?;
        marker(
            self.marker()?,
            &json!({"operation":"guided-replay","upload":filename,"baseline":self.baseline,"candidate":self.name,"sandbox_virtual":self.vs}),
        )?;
        self.marked = true;
        self.api.task(
            "import-policy",
            &json!({"filename":filename,"policy":{"fullPath":self.name}}),
        )?;
        let policies = self.api.list(BASE)?;
        let found: Vec<_> = policies["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| full(p) == self.name)
            .collect();
        ensure!(found.len() == 1, "Ambiguous import");
        let path = policy_path(s(found[0], "id")?)?;
        ensure!(path != self.baseline, "Baseline overwritten");
        self.check_identity(&path, &self.name, false)?;
        self.candidate = Some(path.clone());
        self.check_document(&path)?;
        self.verify_baseline()?;
        self.bind(&self.baseline, false)?;
        ensure!(self.association()?.is_none(), "Detach failed");
        self.check_identity(&path, &self.name, false)?;
        self.bind(&path, true)?;
        self.verify_active()
    }
    pub(crate) fn verify_active(&self) -> Result<()> {
        crate::readiness::before_replay(&self.cfg)?;
        let path = self.candidate.as_ref().unwrap();
        ensure!(
            self.association()?.as_ref() == Some(path),
            "Candidate not exclusive"
        );
        self.check_identity(path, &self.name, true)?;
        self.check_document(path)?;
        ensure!(
            ingestion::signatures(&self.api)?
                == self.cfg["ingestion"]["baseline"]["signature_digest"],
            "Signature drift"
        );
        Ok(())
    }
    pub(crate) fn restore(&self) -> Result<()> {
        if !self.marked {
            return self.verify_baseline();
        }
        let path = self
            .candidate
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Unverified import"))?;
        let current = self.association()?;
        if current.as_ref() != Some(&self.baseline) {
            self.original(false)?;
            if let Some(id) = current {
                ensure!(id == *path, "Foreign attachment");
                self.check_identity(path, &self.name, true)?;
                self.bind(path, false)?;
            }
            ensure!(self.association()?.is_none(), "Virtual still attached");
            self.bind(&self.baseline, true)?;
        }
        self.verify_baseline()?;
        self.check_identity(path, &self.name, false)?;
        self.api.call("DELETE", path, None)?;
        ensure!(
            self.api.get(path)?.is_null(),
            "Candidate cleanup unverified"
        );
        std::fs::remove_file(self.marker()?)?;
        Ok(())
    }
}
fn empty(v: &Value) -> bool {
    v.is_null() || v.as_array().is_some_and(Vec::is_empty)
}
