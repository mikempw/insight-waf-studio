use crate::{
    capture, device, ingestion,
    net::{self, Management},
    secure::{Secret, Vault},
    util::*,
};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
pub struct Session {
    pub id: String,
    pub state: String,
    pub vault: Vault,
    pub ids: Vec<String>,
    events: std::collections::HashSet<String>,
    pub expires: Instant,
    pub guided: Value,
    pub capture_until: Instant,
    ingress_window: Instant,
    ingress_bytes: u64,
    pub plan: Value,
    pub cleanup: bool,
    pub cancelled: bool,
    pub phase: String,
    pub run: String,
    pub gaps: u64,
    pub stop_reason: Option<String>,
    pub report: Value,
}
impl Session {
    fn status(&self) -> Value {
        json!({"guided":self.guided,"cancelled":self.cancelled,"phase":self.phase,"capture_left":self.capture_until.saturating_duration_since(Instant::now()).as_secs(),"id":self.id,"state":self.state,"records":self.ids.len(),"encrypted_bytes":self.vault.bytes(),"capture_gaps":self.gaps,"stop_reason":self.stop_reason,"cleanup_verified":self.cleanup,"seconds_left":self.expires.saturating_duration_since(Instant::now()).as_secs(),"report":self.report})
    }
    pub fn purge(&mut self) {
        self.vault.purge();
        self.ids.clear();
        self.events.clear();
        self.phase.clear();
        self.run.clear();
        self.state = if self.cleanup {
            "purged"
        } else {
            "cleanup_required"
        }
        .into();
        self.report = json!({"verdict":self.report["verdict"],"production_applied":false});
    }
}
// Unknown or incomplete lists remain unavailable. Never store arbitrary device text.
fn violation_codes(event: &Value) -> Value {
    let Some(names) = event["violations"].as_str().filter(|s| s.len() <= 264) else {
        return Value::Null;
    };
    if names.is_empty() {
        return json!([]);
    }
    let mut codes = std::collections::BTreeSet::new();
    for code in names.split(',') {
        if !include_str!("violations.txt")
            .lines()
            .any(|known| known == code)
            || !codes.insert(code)
            || codes.len() > 4
        {
            return Value::Null;
        }
    }
    json!(codes)
}
pub struct App {
    pub cfg: Mutex<Value>,
    pub session: Mutex<Option<Session>>,
    pub busy: AtomicBool,
    pub pending_job: Mutex<Option<String>>,
    ve_review: Mutex<Option<(Instant, String, Value)>>,
    pub emergency: AtomicBool,
    pub shutting: AtomicBool,
    pub status: Mutex<Value>,
    pub config_path: PathBuf,
    pub token: zeroize::Zeroizing<String>,
    pub behavior: Mutex<String>,
}
impl App {
    pub fn new(cfg: Value, path: PathBuf, token: String) -> Self {
        Self {
            cfg: Mutex::new(cfg),
            session: Mutex::new(None),
            busy: AtomicBool::new(false),
            pending_job: Mutex::new(None),
            ve_review: Mutex::new(None),
            emergency: AtomicBool::new(false),
            shutting: AtomicBool::new(false),
            status: Mutex::new(json!({"state":"idle"})),
            config_path: path,
            token: zeroize::Zeroizing::new(token),
            behavior: Mutex::new("baseline".into()),
        }
    }
    pub fn demo(&self) -> bool {
        self.cfg.lock().unwrap()["mode"] == "demo"
    }
    pub fn update(&self, state: &str) {
        *self.status.lock().unwrap() = json!({"state":state});
    }
    pub fn summary(&self) -> Value {
        let c = self.cfg.lock().unwrap();
        let recovery = c["sandbox"]["recovery_marker"]
            .as_str()
            .is_some_and(|p| std::path::Path::new(p).exists());
        let source_journal = crate::readiness::journal(&c)
            .is_ok_and(|p| std::path::Path::new(&p).try_exists().unwrap_or(true));
        json!({"pending_job":*self.pending_job.lock().unwrap(),"source_journal":source_journal,"guided":crate::guided::scope(&c),"mode":c["mode"],"busy":self.busy.load(Ordering::SeqCst),"operation":*self.status.lock().unwrap(),"session":self.session.lock().unwrap().as_ref().map(Session::status),"recovery_required":recovery,"baseline":c["ingestion"]["baseline"],"production_applied":false})
    }
    pub(crate) fn idle_session(&self) -> Result<()> {
        ensure!(
            self.session
                .lock()
                .unwrap()
                .as_ref()
                .is_none_or(|s| s.vault.closed() && s.cleanup),
            "Finish active session and cleanup first"
        );
        Ok(())
    }
    pub(crate) fn ve_preview(&self, c: &Value) -> Value {
        let mut view = crate::provision::preview(c);
        let mut approval = self.ve_review.lock().unwrap();
        *approval = None;
        if matches!(view["state"].as_str(), Some("create" | "recover")) {
            let nonce = format!("{}{}", id(), id());
            *approval = Some((Instant::now(), nonce.clone(), view["fingerprint"].clone()));
            view["fingerprint"] = json!(nonce);
        }
        view
    }
    // Only allow existing cleanup and inspection on live controllers.
    // A recovery request still has to match the reviewed nonce, fingerprint,
    // current recovery manifest and object ownership in provision::run.
    pub(crate) fn check_operation(&self, action: &str, body: &Value) -> Result<()> {
        ensure!(
            self.demo()
                || matches!(
                    action,
                    "preview"
                        | "ve-preview"
                        | "guided-preflight"
                        | "cancel"
                        | "guided-cancel"
                        | "guided-emergency"
                        | "stop"
                        | "guided-stop"
                        | "guided-purge"
                        | "recover"
                        | "guided-recover"
                )
                || (action == "ve-apply" && body["state"] == "recover"),
            "Live replay requires verified rollback and exclusive controller ownership"
        );
        Ok(())
    }
    pub fn action(&self, action: &str, b: &Value) -> Result<Value> {
        self.check_operation(action, b)?;
        match action {
            "ve-apply" => {
                self.idle_session()?;
                let c = self.cfg.lock().unwrap().clone();
                let (at, nonce, digest) = self
                    .ve_review
                    .lock()
                    .unwrap()
                    .take()
                    .ok_or_else(|| anyhow::anyhow!("Review required"))?;
                ensure!(
                    at.elapsed() < Duration::from_secs(120) && b["fingerprint"] == nonce,
                    "Expired review"
                );
                crate::provision::run(
                    &c,
                    &json!({"state":b["state"],"confirm":b["confirm"],"fingerprint":digest}),
                    |phase| self.update(phase),
                )?;
                Ok(json!({}))
            }
            "guided-start" | "guided-run" | "guided-stop" | "guided-purge" => {
                self.guided_action(action, b)
            }
            "guided-recover" => {
                self.idle_session()?;
                let cfg = self.cfg.lock().unwrap().clone();
                ensure!(
                    cfg["guided_replay"] == true
                        && b["scope"] == crate::guided::scope(&cfg)["scope"],
                    "Recovery scope changed"
                );
                crate::readiness::recover(&cfg)?;
                Ok(json!({"recovered":true}))
            }
            "setup" | "create" | "ingest" | "recover"
                if !self.demo() && self.cfg.lock().unwrap()["guided_replay"] == true =>
            {
                anyhow::bail!("Controller reserved for guided sessions")
            }
            "setup" => {
                self.idle_session()?;
                let mut cfg = self.cfg.lock().unwrap().clone();
                let mut next = b.clone();
                for k in ["management", "owner_id"] {
                    next[k] = cfg["production"][k].clone();
                }
                device::validate(&next)?;
                ensure!(
                    next["collector_port"] == cfg["collector_port"],
                    "Collector listener port mismatch"
                );
                ensure!(
                    next["capture"]["pools"].as_object().is_some_and(|p| p
                        .values()
                        .all(|v| cfg["simulators"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|s| s["backend"] == *v)))),
                    "Unknown simulator backend"
                );
                ensure!(next["topology_reviewed"] == true, "Review topology first");
                if !self.demo() {
                    let d = device::Device::new(&next)?;
                    d.recover()?;
                    d.network()?;
                }
                cfg["production"] = next;
                if !self.demo() {
                    save_config(&self.config_path, &cfg)?;
                }
                *self.cfg.lock().unwrap() = cfg;
                Ok(json!({"validated":true}))
            }
            "ingest" => {
                self.idle_session()?;
                let cfg = self.cfg.lock().unwrap().clone();
                ensure!(
                    cfg["production"]["topology_reviewed"] == true,
                    "Validate setup first"
                );
                if self.demo() {
                    self.cfg.lock().unwrap()["ingestion"]["baseline"] =
                        json!({"policy_path":"demo","policy_name":"Synthetic baseline"});
                    Ok(json!({"ingested":true}))
                } else {
                    let next = ingestion::ingest(&cfg, &self.config_path)?;
                    *self.cfg.lock().unwrap() = next;
                    Ok(json!({"ingested":true}))
                }
            }
            "create" => {
                self.create(b)?;
                Ok(self.summary())
            }
            "start" => {
                ensure!(
                    self.demo() || self.cfg.lock().unwrap()["guided_replay"] != true,
                    "Use the readiness wizard"
                );
                self.start()?;
                Ok(self.summary())
            }
            "stop" => {
                self.stop()?;
                Ok(self.summary())
            }
            "seed" => {
                ensure!(self.demo(), "Demo only");
                self.seed()?;
                Ok(self.summary())
            }
            "test" | "finalize" => {
                let final_test = action == "finalize";
                let result = self.test(b);
                if final_test {
                    if let Some(s) = self.session.lock().unwrap().as_mut() {
                        s.purge();
                    }
                }
                result?;
                Ok(self.summary())
            }
            "recover" => {
                self.idle_session()?;
                ensure!(!self.demo(), "Live only");
                device::Device::new(&self.cfg.lock().unwrap()["production"])?.recover()?;
                Ok(json!({"capture_cleanup_verified":true}))
            }
            _ => anyhow::bail!("Unknown action"),
        }
    }
    pub(crate) fn create(&self, b: &Value) -> Result<()> {
        self.idle_session()?;
        let cfg = self.cfg.lock().unwrap().clone();
        ensure!(
            cfg["production"]["topology_reviewed"] == true,
            "Validate setup first"
        );
        let capture = b["capture_seconds"].as_u64().unwrap_or(300);
        let ttl = b["ttl_seconds"].as_u64().unwrap_or(900);
        ensure!(
            (1..=600).contains(&capture) && ttl >= capture && ttl <= 3600,
            "Invalid capture/retention interval"
        );
        ensure!(
            self.demo() || cfg["sandbox"]["stateless_reviewed"] == true,
            "Review request-independent scope"
        );
        if !self.demo() {
            ensure!(
                !std::path::Path::new(s(&cfg["sandbox"], "recovery_marker")?).exists(),
                "Sandbox recovery required"
            );
            ingestion::verify(&cfg)?;
            device::Device::new(&cfg["production"])?.recover()?;
        }
        let baseline = self.snapshot()?;
        let limit = cfg["max_bytes"].as_u64().unwrap_or(16 * 1024 * 1024) as usize;
        ensure!(
            (65536..=64 * 1024 * 1024).contains(&limit),
            "Memory limit outside supported range"
        );
        let mut vault = Vault::new(limit)?;
        vault.put("baseline", &baseline)?;
        vault.put("proposal", &b["proposal"])?;
        vault.put("receipt_key", &json!(format!("{}{}", id(), id())))?;
        *self.session.lock().unwrap() = Some(Session {
            guided: Value::Null,
            id: id(),
            state: "proposed".into(),
            vault,
            ids: vec![],
            events: Default::default(),
            expires: Instant::now() + Duration::from_secs(ttl),
            capture_until: Instant::now() + Duration::from_secs(capture),
            ingress_window: Instant::now(),
            ingress_bytes: 0,
            plan: json!({"capture_seconds":capture}),
            cleanup: true,
            cancelled: false,
            phase: String::new(),
            run: String::new(),
            gaps: 0,
            stop_reason: None,
            report: Value::Null,
        });
        Ok(())
    }
    pub(crate) fn start(&self) -> Result<()> {
        let mut cfg = self.cfg.lock().unwrap().clone();
        let mut meta = Value::Null;
        let p = {
            let mut lock = self.session.lock().unwrap();
            let x = lock.as_mut().ok_or_else(|| anyhow::anyhow!("No session"))?;
            ensure!(
                x.state == "proposed" && !x.cancelled && Instant::now() < x.expires,
                "Invalid start"
            );
            let duration = x.plan["capture_seconds"].as_u64().unwrap();
            x.capture_until = (Instant::now() + Duration::from_secs(duration)).min(x.expires);
            if !x.guided.is_null() {
                meta = x.guided.clone();
                cfg["production"]["guided_rate"] = meta["cap"].clone();
                cfg["production"]["capture"]["allow"] = json!([x.guided["route"]]);
                cfg["production"]["sample_percent"] = x.guided["sample_percent"].clone();
                cfg["production"]["guided"] = json!(true);
            }
            x.plan = device::plan(
                &cfg["production"],
                &x.id,
                epoch()
                    + x.capture_until
                        .saturating_duration_since(Instant::now())
                        .as_secs(),
            )?;
            if !meta.is_null() {
                ensure!(!self.emergency.load(Ordering::SeqCst), "Emergency stop");
                crate::readiness::record(&cfg, &x.plan)?;
            }
            x.cleanup = false;
            x.state = "setting_up".into();
            x.plan.clone()
        };
        let result = if self.demo() {
            Ok(())
        } else {
            device::Device::new(&cfg["production"])?.setup_checked(&p, || {
                if !meta.is_null() {
                    crate::readiness::before_attach(&cfg, &meta)?;
                    ensure!(
                        !self.emergency.load(Ordering::SeqCst)
                            && !self.shutting.load(Ordering::SeqCst),
                        "Emergency stop"
                    );
                }
                Ok(())
            })
        };
        if result.is_err() {
            let _ = self.stop();
            if let Some(x) = self.session.lock().unwrap().as_mut() {
                x.purge();
            }
            return result;
        }
        let mut lock = self.session.lock().unwrap();
        let x = lock.as_mut().unwrap();
        x.state = "capturing".into();
        if x.cancelled || Instant::now() >= x.capture_until {
            drop(lock);
            self.stop()?;
            anyhow::bail!("Capture stopped");
        }
        Ok(())
    }
    pub fn stop(&self) -> Result<()> {
        let cfg = self.cfg.lock().unwrap().clone();
        let p = {
            let mut lock = self.session.lock().unwrap();
            let x = lock.as_mut().ok_or_else(|| anyhow::anyhow!("No session"))?;
            if x.cleanup {
                return Ok(());
            }
            x.state = "stopping".into();
            let mut p = x.plan.clone();
            p["journal"] = json!(x.guided.is_object());
            p
        };
        let result = if self.demo() {
            Ok(())
        } else {
            (|| -> Result<()> {
                device::Device::new(&cfg["production"])?.cleanup(&p)?;
                if p["journal"] == true {
                    crate::readiness::finish(&cfg, s(&p, "sid")?)?;
                }
                Ok(())
            })()
        };
        let mut lock = self.session.lock().unwrap();
        let x = lock.as_mut().unwrap();
        x.cleanup = result.is_ok();
        x.state = if x.cleanup && x.vault.closed() {
            "purged"
        } else if x.cleanup {
            "ready"
        } else {
            "cleanup_required"
        }
        .into();
        if result.is_err() {
            x.purge();
        }
        result
    }
    pub fn cancel(&self) {
        if let Some(s) = self.session.lock().unwrap().as_mut() {
            s.cancelled = true;
        }
    }
    pub fn meter_capture(&self, bytes: usize) -> Result<()> {
        let cfg = self.cfg.lock().unwrap();
        let mut lock = self.session.lock().unwrap();
        if let Some(x) = lock
            .as_mut()
            .filter(|x| x.guided.is_object() && x.state == "capturing")
        {
            if x.ingress_window.elapsed() >= Duration::from_secs(1) {
                x.ingress_window = Instant::now();
                x.ingress_bytes = 0;
            }
            x.ingress_bytes = x.ingress_bytes.saturating_add(bytes as u64);
            if x.ingress_bytes
                > cfg["safety"]["max_export_mbps"]
                    .as_u64()
                    .unwrap_or(0)
                    .saturating_mul(125000)
            {
                x.cancelled = true;
                x.capture_until = Instant::now();
                x.stop_reason = Some("export_limit".into());
                anyhow::bail!("Capture bandwidth limit");
            }
        }
        Ok(())
    }
    pub fn ingest(&self, r: &Value, role: &str) -> Result<()> {
        let cfg = self.cfg.lock().unwrap();
        let mut lock = self.session.lock().unwrap();
        let x = lock.as_mut().ok_or_else(|| anyhow::anyhow!("No session"))?;
        ensure!(
            r["v"] == 3 && r["session"] == x.id && !x.cancelled && Instant::now() < x.expires,
            "Inactive capture"
        );
        if role == "capture" {
            let limit = x.guided["max_records"].as_u64().unwrap_or(2000) as usize;
            if !x.guided.is_null() && x.ids.len() >= limit {
                return Ok(());
            }
            ensure!(
                x.state == "capturing" && Instant::now() < x.capture_until,
                "Capture ended"
            );
            if r["kind"] == "skip" {
                x.gaps += 1;
                return Ok(());
            }
            ensure!(r["kind"] == "capture", "Wrong event kind");
            let event = s(r, "event")?;
            ensure!(event.len() <= 128 && !event.is_empty(), "Invalid event id");
            if x.events.contains(event) {
                return Ok(());
            }
            if x.ids.len() >= 2000 {
                x.capture_until = Instant::now();
                x.stop_reason = Some("case_limit".into());
                x.gaps += 1;
                anyhow::bail!("Case limit; capture stop requested");
            }
            let case = capture::parse(r, &cfg["production"]["capture"])?;
            if !x.guided.is_null() {
                ensure!(
                    r["decision"] == "allow" || r["decision"] == "block",
                    "Missing source WAF evidence"
                );
                crate::guided::check_case(&case, s(&x.guided, "route")?)?;
            }
            let cid = id();
            // Reserve a quarter of the vault for replay evidence, receipts and undo metadata.
            let serialized = zeroize::Zeroizing::new(serde_json::to_vec(&case.0)?);
            let capture_budget =
                cfg["max_bytes"].as_u64().unwrap_or(16 * 1024 * 1024) as usize * 3 / 4;
            if x.vault.bytes() + serialized.len() + 28 > capture_budget {
                x.capture_until = Instant::now();
                x.stop_reason = Some("memory_limit".into());
                x.gaps += 1;
                anyhow::bail!("Capture memory budget reached; cleanup requested");
            }
            drop(serialized);
            if let Err(e) = x.vault.put(&format!("case:{cid}"), &case) {
                x.capture_until = Instant::now();
                x.stop_reason = Some("memory_limit".into());
                x.gaps += 1;
                return Err(e);
            }
            x.ids.push(cid);
            x.events.insert(event.to_string());
            if x.ids.len() == limit {
                x.capture_until = Instant::now();
                x.stop_reason = Some("case_limit".into());
                if x.guided.is_null() {
                    x.gaps += 1;
                }
            }
        } else {
            ensure!(
                role == "sandbox"
                    && r["kind"] == "waf"
                    && x.state == "testing"
                    && r["run"] == x.run
                    && r["lane"] == x.phase
                    && x.ids.iter().any(|id| r["case_id"] == *id),
                "Inactive evidence"
            );
            ensure!(
                ["allow", "block"].contains(&s(r, "decision")?),
                "Invalid WAF decision"
            );
            if r["decision"] == "block" {
                ensure!(
                    !dec(s(r, "support_b64")?)?.is_empty(),
                    "Missing block support id"
                );
            }
            let key = format!("evidence:{}:{}", x.phase, s(r, "case_id")?);
            let first = x.vault.get(&key)?.is_null();
            let decision = if first {
                json!({"decision":r["decision"],"violations":violation_codes(r)})
            } else {
                json!({"decision":"duplicate"})
            };
            x.vault.put(&key, &decision)?;
        }
        Ok(())
    }
    pub fn reject(&self) {
        if let Some(s) = self.session.lock().unwrap().as_mut() {
            if s.state == "capturing" {
                s.gaps += 1;
            }
        }
    }
    pub fn fixture(&self, req: &net::Request, backend: &str) -> Result<Secret> {
        use subtle::ConstantTimeEq;
        let mut lock = self.session.lock().unwrap();
        let x = lock.as_mut().ok_or_else(|| anyhow::anyhow!("No session"))?;
        ensure!(
            x.state == "testing"
                && !x.cancelled
                && Instant::now() < x.expires
                && req.header("X-Insight-Session") == Some(&x.id)
                && req.header("X-Insight-Run") == Some(&x.run)
                && req.header("X-Insight-Phase") == Some(&x.phase),
            "Inactive replay"
        );
        let cid = req
            .header("X-Insight-Case")
            .ok_or_else(|| anyhow::anyhow!("Missing case"))?;
        ensure!(x.ids.contains(&cid.to_string()), "Unknown case");
        let key = x.vault.get("receipt_key")?;
        ensure!(
            bool::from(
                req.header("X-Insight-Key")
                    .unwrap_or("")
                    .as_bytes()
                    .ct_eq(key.as_str().unwrap().as_bytes())
            ),
            "Invalid receipt key"
        );
        let case = x.vault.get(&format!("case:{cid}"))?;
        let matched = req.method == s(&case, "method")?
            && req.path == s(&case, "path")?
            && *req.body == *dec(s(&case, "body")?)?
            && net::selected(&req.headers) == net::selected(&case["headers"]);
        let name = format!("receipt:{}:{cid}", x.phase);
        let count = x
            .vault
            .get(&name)
            .ok()
            .map_or(0, |v| v["count"].as_u64().unwrap_or(0));
        x.vault.put(
            &name,
            &json!({"count":count+1,"backend":backend,"matched":matched}),
        )?;
        ensure!(matched, "Fixture mismatch");
        Ok(Secret(case["response"].clone()))
    }
    pub fn snapshot(&self) -> Result<Value> {
        if self.demo() {
            return Ok(
                json!({"demo":{"hash":digest(&json!("baseline")),"fields":{"behavior":"baseline"}}}),
            );
        }
        let cfg = self.cfg.lock().unwrap().clone();
        let mg = &cfg["sandbox"]["management"];
        let api = Management::new(mg)?;
        let fields = mg["snapshot_fields"]
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("Snapshot scope absent"))?;
        ensure!(!fields.is_empty(), "Empty snapshot scope");
        let mut out = json!({});
        for (path, fields) in fields {
            let got = api.get(path)?;
            let mut selected = json!({});
            for k in fields
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("Invalid scope"))?
            {
                let k = k.as_str().ok_or_else(|| anyhow::anyhow!("Invalid field"))?;
                ensure!(got.get(k).is_some(), "Snapshot field absent");
                selected[k] = got[k].clone();
            }
            out[path] = json!({"hash":digest(&selected),"fields":selected});
        }
        Ok(out)
    }
    pub fn seed(&self) -> Result<()> {
        let sid = self
            .session
            .lock()
            .unwrap()
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("No session"))?
            .id
            .clone();
        for (path, body, decision, status, response) in [
            ("/catalog", "", "allow", 200, "catalog"),
            ("/upload", "{}", "allow", 201, "accepted"),
            ("/attack", "", "block", 403, ""),
        ] {
            if !crate::uri_filter::matches(
                &self.cfg.lock().unwrap()["production"]["capture"],
                path,
            )? {
                continue;
            }
            let r = Secret(
                json!({"v":3,"kind":"capture","session":sid,"event":id(),"request_b64":enc(format!("{} {path} HTTP/1.1\r\nHost: shop.example.test\r\nAuthorization: Bearer SYNTHETIC_ONLY\r\nContent-Length: {}\r\n\r\n",if body.is_empty(){"GET"}else{"POST"},body.len()).as_bytes()),"body_b64":enc(body.as_bytes()),"response_b64":enc(response.as_bytes()),"response_headers_b64":enc(b"Content-Type: text/plain\r\n"),"pool_b64":enc(b"/Common/application_pool"),"decision":decision,"status":status}),
            );
            let target = self.cfg.lock().unwrap()["demo_capture_target"].clone();
            let mut tls = net::connect(&target)?;
            use std::io::Write;
            let raw = zeroize::Zeroizing::new(serde_json::to_vec(&r.0)?);
            tls.write_all(&raw)?;
            tls.write_all(b"\n")?;
            tls.conn.send_close_notify();
            tls.flush()?;
            // Let the receiver consume the frame before dropping a socket with unread TLS tickets.
            use std::io::Read;
            let mut end = [0u8; 1];
            let _ = tls.read(&mut end);
        }
        Ok(())
    }
    pub fn watchdog(self: Arc<Self>) {
        while !self.shutting.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(250));
            let needs = self.session.lock().unwrap().as_ref().is_some_and(|x| {
                (x.state == "capturing" && Instant::now() >= x.capture_until)
                    || (!x.vault.closed() && (x.cancelled || Instant::now() >= x.expires))
                    || x.state == "cleanup_required"
            });
            if needs && !self.busy.swap(true, Ordering::SeqCst) {
                let _ = self.stop();
                if let Some(x) = self.session.lock().unwrap().as_mut() {
                    if x.cancelled || Instant::now() >= x.expires {
                        x.purge();
                    }
                }
                self.busy.store(false, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(750));
            }
        }
    }
}

#[cfg(test)]
mod evidence_tests {
    use super::*;
    #[test]
    fn only_complete_catalog_names_are_retained() {
        assert_eq!(
            violation_codes(&json!({"violations":"VIOL_URL,VIOL_METHOD"})),
            json!(["VIOL_METHOD", "VIOL_URL"])
        );
        assert_eq!(violation_codes(&json!({"violations":""})), json!([]));
        for v in [
            Value::Null,
            json!("VIOL_SECRET"),
            json!("VIOL_URL,VIOL_URL"),
            json!("VIOL_URL,VIOL_METHOD,VIOL_COOKIE_LENGTH,VIOL_FILETYPE,VIOL_JSON_FORMAT"),
            json!("VIOL_METHOD,private"),
        ] {
            assert!(violation_codes(&json!({"violations":v})).is_null());
        }
    }
}
