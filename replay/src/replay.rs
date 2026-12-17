use crate::{
    engine::App,
    net::{self, Management},
    secure::Secret,
    util::*,
};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
impl App {
    pub fn test(&self, body: &Value) -> Result<()> {
        self.compare(body, None)
    }
    pub(crate) fn compare(
        &self,
        body: &Value,
        mut swap: Option<crate::guided::Swap>,
    ) -> Result<()> {
        let cfg = self.cfg.lock().unwrap().clone();
        let demo = self.demo();
        let before = Secret(self.snapshot()?);
        let proposal = {
            let mut lock = self.session.lock().unwrap();
            let x = lock.as_mut().ok_or_else(|| anyhow::anyhow!("No session"))?;
            ensure!(
                x.state == "ready"
                    && x.cleanup
                    && !x.ids.is_empty()
                    && !x.cancelled
                    && Instant::now() < x.expires,
                "Session not ready for replay"
            );
            ensure!(
                x.guided.is_null() == swap.is_none(),
                "Use the original session workflow"
            );
            ensure!(x.vault.get("baseline")?.0 == before.0, "Baseline drift");
            if !body["proposal"].is_null() {
                x.vault.put("proposal", &body["proposal"])?;
            }
            let p = x.vault.get("proposal")?;
            ensure!(
                p["required_context"]
                    .as_array()
                    .is_none_or(|a| a.iter().all(|v| v == "request_http")),
                "Unsupported policy context"
            );
            p
        };
        let mut undo = json!({});
        let mut expected = before.0.clone();
        if !demo {
            ensure!(
                cfg["sandbox"]["stateless_reviewed"] == true,
                "Request-independent review required"
            );
            ensure!(
                !std::path::Path::new(s(&cfg["sandbox"], "recovery_marker")?).exists(),
                "Sandbox recovery required"
            );
            ensure!(
                cfg["sandbox"]["management"]["apply_policy_paths"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty()
                        && a.iter().all(|p| p
                            .as_str()
                            .is_some_and(|p| p.starts_with("/mgmt/tm/asm/policies/")))),
                "Ingest baseline before replay"
            );
            if swap.is_none() {
                let operations = proposal["operations"]
                    .as_array()
                    .ok_or_else(|| anyhow::anyhow!("Patch operations required"))?;
                ensure!(
                    !operations.is_empty() && operations.len() <= 20,
                    "Invalid operation count"
                );
                for op in operations {
                    let path = s(op, "path")?;
                    ensure!(
                        op["op"] == "patch"
                            && before[path]["hash"] == op["expected_hash"]
                            && !before[path].is_null()
                            && undo[path].is_null(),
                        "Invalid/duplicate patch or revision hash"
                    );
                    let allowed = cfg["sandbox"]["management"]["editable_fields"][path]
                        .as_array()
                        .ok_or_else(|| anyhow::anyhow!("Resource not editable"))?;
                    let changes = op["body"]
                        .as_object()
                        .ok_or_else(|| anyhow::anyhow!("Patch body required"))?;
                    ensure!(!changes.is_empty(), "Empty patch");
                    for (k, v) in changes {
                        ensure!(
                            allowed.contains(&json!(k)) && before[path]["fields"].get(k).is_some(),
                            "Field outside review scope"
                        );
                        undo[path][k] = before[path]["fields"][k].clone();
                        expected[path]["fields"][k] = v.clone();
                    }
                    expected[path]["hash"] = json!(digest(&expected[path]["fields"]));
                }
            }
        }
        {
            let mut lock = self.session.lock().unwrap();
            let x = lock.as_mut().unwrap();
            x.vault.put("undo", &undo)?;
            x.vault.put("expected", &expected)?;
            x.state = "testing".into();
            x.report = Value::Null;
        }
        let mut rows = vec![];
        let mut findings = vec![];
        let mut mutated = false;
        let run = (|| -> Result<()> {
            let ids = self.session.lock().unwrap().as_ref().unwrap().ids.clone();
            let mut tags = std::collections::HashSet::new();
            let mut security = 0;
            for cid in &ids {
                let lock = self.session.lock().unwrap();
                let x = lock.as_ref().unwrap();
                let case = x.vault.get(&format!("case:{cid}"))?;
                if case["expect"] == "block" {
                    security += 1;
                }
                if let Some(a) = case["tags"].as_array() {
                    for t in a {
                        if let Some(t) = t.as_str() {
                            tags.insert(t.to_string());
                        }
                    }
                }
                rows.push(json!({"id":cid,"expect":case["expect"],"lanes":{}}));
            }
            if security == 0 {
                findings.push(json!({"level":"inconclusive","code":"no_expected_block_cases"}));
            }
            if self.session.lock().unwrap().as_ref().unwrap().gaps > 0 {
                findings.push(json!({"level":"inconclusive","code":"capture_gaps"}));
            }
            if proposal["required_tags"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| !tags.contains(v.as_str().unwrap_or(""))))
            {
                findings.push(json!({"level":"inconclusive","code":"coverage_missing"}));
            }
            *self.behavior.lock().unwrap() = "baseline".into();
            self.run_lane("baseline", &mut rows, &proposal)?;
            ensure!(
                rows.iter().all(|r| r["lanes"]["baseline"]["valid"] == true),
                "Invalid baseline; candidate not applied"
            );
            ensure!(self.snapshot()? == before.0, "Baseline drift");
            if let Some(swap) = swap.as_mut() {
                self.check_session()?;
                self.session.lock().unwrap().as_mut().unwrap().phase = "switching".into();
                swap.activate()?;
            } else if demo {
                *self.behavior.lock().unwrap() = proposal["demo_behavior"]
                    .as_str()
                    .unwrap_or("baseline")
                    .to_string();
            } else {
                let marker_path = s(&cfg["sandbox"], "recovery_marker")?;
                marker(
                    marker_path,
                    &json!({"operation":"sandbox-test","session":self.session.lock().unwrap().as_ref().unwrap().id}),
                )?;
                mutated = true;
                let api = Management::new(&cfg["sandbox"]["management"])?;
                for op in proposal["operations"].as_array().unwrap() {
                    self.check_session()?;
                    api.call("PATCH", s(op, "path")?, Some(&op["body"]))?;
                }
                for p in cfg["sandbox"]["management"]["apply_policy_paths"]
                    .as_array()
                    .ok_or_else(|| anyhow::anyhow!("Ingest baseline first"))?
                {
                    api.apply(p.as_str().unwrap())?;
                }
                ensure!(self.snapshot()? == expected, "Candidate readback mismatch");
            }
            self.run_lane("candidate", &mut rows, &proposal)?;
            if let Some(swap) = swap.as_ref() {
                swap.verify_active()?;
            } else if !demo && self.snapshot()? != expected {
                findings.push(json!({"level":"inconclusive","code":"configuration_drift"}));
            }
            for row in &rows {
                let c = &row["lanes"]["candidate"];
                if c["valid"] != true {
                    let definite = c["decision"] == "block" && row["expect"] == "allow"
                        || (c["receipt_count"].as_u64().unwrap_or(0) > 0
                            && (row["expect"] == "block"
                                || swap.is_none()
                                || c["decision"] == "allow"));
                    findings.push(json!({"level":if definite{"fail"}else{"inconclusive"},"code":if definite{"behavior_or_security_regression"}else{"missing_evidence_or_transport_failure"},"case_id":row["id"]}));
                }
            }
            Ok(())
        })();
        {
            let mut lock = self.session.lock().unwrap();
            lock.as_mut().unwrap().phase = if swap.is_some() {
                "restoring".into()
            } else {
                String::new()
            };
        }
        *self.behavior.lock().unwrap() = "baseline".into();
        // Always attempt restore, including cancellation/transport errors. Unknown concurrent edits stop restoration.
        let restored = (|| -> Result<()> {
            if let Some(swap) = swap.as_ref() {
                swap.restore()?;
            } else if mutated {
                let api = Management::new(&cfg["sandbox"]["management"])?;
                let current = Secret(self.snapshot()?);
                for (path, fields) in undo.as_object().unwrap() {
                    for (k, old) in fields.as_object().unwrap() {
                        ensure!(
                            current[path]["fields"][k] == *old
                                || current[path]["fields"][k] == expected[path]["fields"][k],
                            "Concurrent sandbox change; manual restoration required"
                        );
                    }
                }
                for (path, fields) in undo.as_object().unwrap() {
                    api.call("PATCH", path, Some(fields))?;
                }
                for p in cfg["sandbox"]["management"]["apply_policy_paths"]
                    .as_array()
                    .unwrap()
                {
                    api.apply(p.as_str().unwrap())?;
                }
                ensure!(self.snapshot()? == before.0, "Restore readback mismatch");
                std::fs::remove_file(s(&cfg["sandbox"], "recovery_marker")?)?;
            }
            Ok(())
        })();
        let _wipe_undo = Secret(undo);
        let _wipe_expected = Secret(expected);
        if run.is_err() {
            findings
                .push(json!({"level":"inconclusive","code":"baseline_or_replay_operation_failed"}));
        }
        if restored.is_err() {
            findings.push(json!({"level":"inconclusive","code":"sandbox_restore_required"}));
        }
        let verdict = if restored.is_err() {
            "INCONCLUSIVE"
        } else if findings.iter().any(|f| f["level"] == "fail") {
            "FAIL"
        } else if !findings.is_empty() {
            "INCONCLUSIVE"
        } else {
            "PASS"
        };
        let mut lock = self.session.lock().unwrap();
        let x = lock.as_mut().unwrap();
        x.phase.clear();
        x.state = "ready".into();
        x.report = json!({"verdict":verdict,"cases":rows,"findings":findings,"sandbox_restored":restored.is_ok(),"sandbox_mode":"single-ve-sequential","production_applied":false,"scope":"Observed HTTP cases only. No source-IP, TLS-handshake, session-history or behavioral equivalence."});
        if restored.is_err() || x.cancelled || Instant::now() >= x.expires {
            x.purge();
        }
        Ok(())
    }
    fn check_session(&self) -> Result<()> {
        let lock = self.session.lock().unwrap();
        let x = lock
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Session absent"))?;
        ensure!(
            !x.cancelled
                && Instant::now() < x.expires
                && !self.shutting.load(std::sync::atomic::Ordering::SeqCst),
            "Session cancelled or expired"
        );
        Ok(())
    }
    fn run_lane(&self, lane: &str, rows: &mut [Value], proposal: &Value) -> Result<()> {
        let cfg = self.cfg.lock().unwrap().clone();
        {
            let mut lock = self.session.lock().unwrap();
            let x = lock.as_mut().unwrap();
            x.phase = lane.to_string();
            x.run = id();
            for row in rows.iter() {
                let cid = row["id"].as_str().unwrap();
                x.vault
                    .put(&format!("receipt:{lane}:{cid}"), &json!({"count":0}))?;
                x.vault
                    .put(&format!("evidence:{lane}:{cid}"), &Value::Null)?;
            }
        }
        for row in rows {
            self.check_session()?;
            let cid = row["id"].as_str().unwrap().to_string();
            let result = (|| -> Result<Value> {
                let (case, headers) = {
                    let lock = self.session.lock().unwrap();
                    let x = lock.as_ref().unwrap();
                    let case = x.vault.get(&format!("case:{cid}"))?;
                    let mut hs = case["headers"].as_array().unwrap().clone();
                    let key = x.vault.get("receipt_key")?;
                    for (k, v) in [
                        ("X-Insight-Phase", lane),
                        ("X-Insight-Session", &x.id),
                        ("X-Insight-Run", &x.run),
                        ("X-Insight-Case", &cid),
                        ("X-Insight-Key", key.as_str().unwrap()),
                    ] {
                        hs.push(json!([k, v]));
                    }
                    (case, Secret(json!(hs)))
                };
                let mut target = cfg["sandbox"]["target"].clone();
                let host = case["headers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|h| h[0].as_str().unwrap().eq_ignore_ascii_case("host"))
                    .unwrap()[1]
                    .as_str()
                    .unwrap();
                target["tls_name"] = json!(host.split(':').next().unwrap());
                let body = dec(s(&case, "body")?)?;
                let response = net::exchange(
                    &target,
                    s(&case, "method")?,
                    s(&case, "path")?,
                    &headers,
                    &body,
                )?;
                let deadline = Instant::now() + Duration::from_millis(1500);
                loop {
                    let evidence = {
                        let lock = self.session.lock().unwrap();
                        lock.as_ref()
                            .unwrap()
                            .vault
                            .get(&format!("evidence:{lane}:{cid}"))?
                    };
                    if !evidence.is_null() || Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                let lock = self.session.lock().unwrap();
                let x = lock.as_ref().unwrap();
                let receipt = x.vault.get(&format!("receipt:{lane}:{cid}"))?;
                let evidence = x.vault.get(&format!("evidence:{lane}:{cid}"))?;
                let count = receipt["count"].as_u64().unwrap_or(0);
                let backend = if lane == "candidate"
                    && !proposal["candidate_backends"][s(&case, "backend")?].is_null()
                {
                    &proposal["candidate_backends"][s(&case, "backend")?]
                } else {
                    &case["backend"]
                };
                // Record only check identifiers. Keep all request and response bytes in the vault.
                let mut signals = Vec::new();
                let observed = match evidence["decision"].as_str() {
                    Some("allow") => Some("allow"),
                    Some("block") => Some("block"),
                    _ => None,
                };
                if observed.is_none() && (!x.guided.is_null() || !evidence.is_null()) {
                    signals.push("evidence");
                }
                if observed.is_some_and(|d| case["expect"] != d) {
                    signals.push("decision");
                }
                let forwarded =
                    observed == Some("allow") || (observed.is_none() && case["expect"] == "allow");
                if count != u64::from(forwarded) {
                    signals.push("receipts");
                }
                if count > 0 {
                    if receipt["matched"] != true {
                        signals.push("request");
                    }
                    if receipt["backend"] != *backend {
                        signals.push("backend");
                    }
                }
                if forwarded && case["expect"] == "allow" {
                    if response["status"] != case["response"]["status"] {
                        signals.push("status");
                    }
                    if response["body"] != case["response"]["body"] {
                        signals.push("body");
                    }
                    if net::selected(&response["headers"])
                        != net::selected(&case["response"]["headers"])
                    {
                        signals.push("headers");
                    }
                }
                let valid = if case["expect"] == "block" {
                    observed == Some("block") && count == 0
                } else {
                    count == 1
                        && receipt["matched"] == true
                        && receipt["backend"] == *backend
                        && response["status"] == case["response"]["status"]
                        && response["body"] == case["response"]["body"]
                        && net::selected(&response["headers"])
                            == net::selected(&case["response"]["headers"])
                        && if x.guided.is_null() {
                            evidence.is_null() || observed == Some("allow")
                        } else {
                            observed == Some("allow")
                        }
                };
                Ok(
                    json!({"valid":valid,"status":response["status"],"receipt_count":count,"decision":observed,"violations":evidence["violations"],"backend":receipt["backend"],"signals":signals}),
                )
            })();
            row["lanes"][lane] = result
                .unwrap_or_else(|_| json!({"valid":false,"error":"transport_or_session_failure","signals":["transport"]}));
        }
        Ok(())
    }
}
