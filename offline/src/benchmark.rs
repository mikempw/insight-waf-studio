use super::*;
use std::collections::BTreeSet;
pub fn observation(r: &Value, native: &Value, target: &str, mode: &str) -> Value {
    let h = &r["change_report"]["sha256"];
    json!({"mode":mode,"source":"device","status":native["status"],"observed_message_id":native["observed_message_id"],"target_version":target,"unchanged":native["unchanged"],"profile_sha256":native["profile_sha256"],"fingerprints":{"baseline":h["baseline"],"network":h["network"],"proposal":h["proposal"]}})
}
// Only the local manifest holds object names, raw configuration or commands.
pub fn batch(
    doc: &Value,
    now: u64,
    profile: Option<&Value>,
    mut send: impl FnMut(&str, &str) -> Result<Value, Value>,
) -> Result<Value, Value> {
    let err = |s: &str| error("benchmark", 0, s);
    let list = doc["cases"]
        .as_array()
        .filter(|a| (1..=50).contains(&a.len()))
        .ok_or_else(|| err("Supply 1 to 50 cases."))?;
    if doc
        .as_object()
        .unwrap()
        .keys()
        .any(|k| !matches!(k.as_str(), "cases" | "target" | "base" | "network"))
    {
        return Err(err("Invalid manifest field."));
    }
    let base = doc["base"].as_str().ok_or_else(|| err("Missing base."))?;
    let net = doc
        .get("network")
        .map_or(Some(""), Value::as_str)
        .ok_or_else(|| err("Invalid network text."))?;
    let target = doc["target"].as_str().unwrap_or_default();
    if target.is_empty() || (base.len() + net.len()).saturating_mul(list.len()) > LIMIT {
        return Err(err(
            "Provide a target and split repeated exports into batches under 32 MiB.",
        ));
    }
    if let Some(p) = profile {
        device::align(p, base, net, target)?
    }
    let inventory = bigip_offline::analyze("inventory", base, "", net, target, now);
    if inventory["status"] != "LOADED"
        || (!inventory["version"].is_null() && inventory["version"] != target)
    {
        return Err(err("Check baseline syntax and target header."));
    }
    let mut seen = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut forecasts = vec![];
    let mut cases = vec![];
    for (i, item) in list.iter().enumerate() {
        let id = item["id"].as_str().unwrap_or_default();
        let raw = item["change"].as_str().unwrap_or_default();
        let mode = item
            .get("mode")
            .map_or(Some("merge"), Value::as_str)
            .ok_or_else(|| err("Expected merge or transaction."))?;
        let negative = item["expect"] == "FAIL";
        if item.as_object().is_none_or(|o| {
            o.keys()
                .any(|k| !matches!(k.as_str(), "mode" | "id" | "change" | "expect"))
        }) || id.is_empty()
            || id.len() > 96
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || !ids.insert(id)
            || !seen.insert((mode, raw))
            || item
                .get("expect")
                .is_some_and(|v| v != "PASS" && v != "FAIL")
        {
            return Err(err(
                "Require unique IDs and cases, supported fields and valid expectations.",
            ));
        }
        device::prepare(mode, raw)?;
        let r = bigip_offline::analyze(mode, base, raw, net, target, now);
        let eligible = if negative {
            r["forward_status"] == "FAIL"
        } else {
            r["status"] == "PASS"
                && r["rollback_gate"]["verified"] == true
                && r["change_report"]["decision"] != "BLOCK"
        };
        if !eligible || !r["change_report"]["sha256"]["proposal"].is_string() {
            return Err(err(&format!("Case {} blocked before any send. Require verified rollback or an explicitly expected forward rejection.",i+1)));
        }
        forecasts.push(json!({"index":i+1,"mode":mode,"bytes":raw.len(),"proposal_sha256":r["change_report"]["sha256"]["proposal"],"forward":r["forward_status"],"rollback":r["rollback_gate"]["status"],"decision":r["change_report"]["decision"],"expected_rejection":negative}));
        cases.push((mode, raw, observation(&r, &Value::Null, target, mode)));
    }
    let Some(p) = profile else {
        return Ok(
            json!({"operation":"benchmark","status":"REVIEW","mode":"DRY_RUN","cases":forecasts,"target":target,"sent":0,"native_verified":false}),
        );
    };
    let mut rows = vec![];
    for (i, (mode, raw, mut obs)) in cases.into_iter().enumerate() {
        let device = send(mode, raw).map_err(|e| {
            err(&format!(
                "Case {} stopped. No batch score. {}",
                i + 1,
                e["message"]
                    .as_str()
                    .unwrap_or("Inspect the lab before retrying.")
            ))
        })?;
        if device["unchanged"] != true
            || device["profile_sha256"] != device::sha(p.to_string().as_bytes())
        {
            return Err(err("Missing zero-change evidence. Batch stopped."));
        }
        for k in [
            "status",
            "observed_message_id",
            "unchanged",
            "profile_sha256",
        ] {
            obs[k] = device[k].clone();
        }
        rows.push(obs)
    }
    let mut record = json!({"source":"device","schema":"bigip-offline/observations-v1","build":p["build"],"profile_sha256":device::sha(p.to_string().as_bytes()),"captured_at":now,"observations":rows});
    record["digest"] = json!(bigip_offline::record_digest(&record));
    let mut result = bigip_offline::replay(doc, &record, now);
    result["recording"] = record;
    result["replayed"] = json!(false);
    result["sent"] = json!(list.len());
    result["purpose"] = json!("Forward validation only. Results never authorize deployment.");
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn manifest() -> Value {
        serde_json::from_str(include_str!("../examples/benchmark.json")).unwrap()
    }
    fn profile(d: &Value) -> Value {
        json!({"account_sha256":device::sha(b"stub"),"running_sha256":device::sha(b"stub-running"),"ltm_level":"nominal","permission_probe":"read-and-discard","schema":"bigip-offline/lab-v1","ha":"Standalone","target":d["target"],"build":"0.0.1","ltm_sha256":device::sha(d["base"].as_str().unwrap().as_bytes())})
    }
    fn mock(d: &Value) -> Value {
        let p = profile(d);
        batch(d,123,Some(&p),|_,s|{
 let reject=s.contains("destination");
 Ok(json!({"unchanged":true,"profile_sha256":device::sha(p.to_string().as_bytes()),"status":if reject{"NATIVE_NONZERO"}else{"NATIVE_PASS"},"observed_message_id":if reject{Some("01070333")}else{None}}))
 }).unwrap()
    }
    #[test]
    fn redact_and_replay() {
        let m = manifest();
        let report = mock(&m);
        assert_eq!(report["device"]["decisive"], 3);
        assert_eq!(report["sent"], 3);
        assert_eq!(report["by_mode"].as_array().unwrap().len(), 2);
        for word in [
            "/Common/",
            "orders",
            "192.0.2.",
            "monitor",
            "modify ltm",
            "198.51.",
        ] {
            assert!(!report.to_string().contains(word))
        }
        let playback = bigip_offline::replay(&m, &report["recording"], 999);
        assert_eq!(playback["device"], report["device"]);
        assert_eq!(playback["sent"], 0);
    }
    #[test]
    fn stale_data_rejected() {
        let m = manifest();
        let mut recording = mock(&m)["recording"].clone();
        let mut other = m.clone();
        other["cases"][0]["change"] = json!("ltm pool /Common/orders { monitor /Common/https }");
        assert_eq!(
            bigip_offline::replay(&other, &recording, 1)["status"],
            "ERROR"
        );
        recording["observations"][0]["unchanged"] = json!(false);
        assert_eq!(bigip_offline::replay(&m, &recording, 1)["status"], "ERROR");
        recording["digest"] = json!(bigip_offline::record_digest(&recording));
        assert_eq!(bigip_offline::replay(&m, &recording, 1)["status"], "ERROR");
    }
    #[test]
    fn validation_before_network() {
        let m = manifest();
        let p = profile(&m);
        assert_eq!(batch(&m, 1, None, |_, _| panic!()).unwrap()["sent"], 0);
        for (i, k, v) in [
            (2, "change", "submit cli transaction"),
            (1, "expect", "PASS"),
            (
                0,
                "change",
                "ltm pool /Common/orders { monitor /Common/secret }",
            ),
            (2, "id", "monitor"),
            (0, "mode", "shell"),
        ] {
            let mut q = m.clone();
            q["cases"][i][k] = json!(v);
            assert!(batch(&q, 1, Some(&p), |_, _| panic!()).is_err())
        }
        let mut stale = m.clone();
        stale["base"] = json!("ltm pool /Common/a { }");
        assert!(batch(&stale, 1, Some(&p), |_, _| panic!()).is_err());
    }
    #[test]
    fn stop_on_missing_postcheck() {
        let d = manifest();
        let mut calls = 0;
        let r = batch(&d, 1, Some(&profile(&d)), |_, _| {
            calls += 1;
            Ok(json!({"status":"NATIVE_PASS","unchanged":false}))
        });
        assert!(r.is_err());
        assert_eq!(calls, 1);
    }
    #[test]
    fn generator() {
        let r = crate::synthetic::execute("40", &[]).unwrap();
        assert_eq!(r["verified_rollbacks"], 20);
        assert_eq!(r["recovered"], 16);
        assert_eq!(r["status"], "PASS");
        assert!(r["native_agreement"].is_null())
    }
}
