use super::*;
pub fn job(text: &str, now: u64) -> Value {
    if text.len() > LIMIT {
        return error("job", 0, "Request exceeds 32 MiB.");
    }
    match serde_json::from_str::<unique::Unique>(text) {
        Ok(v) => dispatch(&v.0, now),
        Err(_) => error("job", 0, "Expected JSON with unique keys."),
    }
}
pub(super) fn get<'a>(q: &'a Value, k: &str) -> &'a str {
    q[k].as_str().unwrap_or("")
}
pub(super) fn run_config(q: &Value, base: &str, network: &str, now: u64, capture: bool) -> Value {
    evaluate(
        get(q, "mode"),
        base,
        get(q, "change"),
        network,
        get(q, "target"),
        now,
        q["rollback"].as_str(),
        q["strict"] == true,
        q["flow"].as_str(),
        q["suite"].as_str(),
        capture,
    )
}
pub fn dispatch(q: &Value, now: u64) -> Value {
    let op = get(q, "operation");
    let keys: &[&str] = match op {
        "approval" => &[
            "ticket",
            "trust",
            "receipt",
            "base",
            "network",
            "current",
            "current_network",
            "package",
            "pin",
        ],
        "resilience" => &["base", "network", "flow", "down"],
        "recovery" => &[
            "base",
            "network",
            "target",
            "strict",
            "change",
            "execution",
            "fail_before",
        ],
        "playback" => &["manifest", "report"],
        "parity" => &["cases"],
        "ha" => &["base", "network", "peer", "peer_network"],
        "compatibility" => &[
            "base", "network", "targets", "change", "mode", "rollback", "strict", "flow", "suite",
        ],
        "verify" | "package" => &[
            "base", "mode", "network", "change", "target", "strict", "rollback", "flow", "suite",
        ],
        "preflight" | "postchange" => &[
            "base",
            "network",
            "current",
            "current_network",
            "package",
            "pin",
        ],
        _ => return error("job", 0, "Unknown offline operation."),
    };
    if q.as_object().is_none_or(|x| {
        x.iter().any(|(k, v)| {
            k != "operation"
                && (!keys.contains(&k.as_str())
                    || match k.as_str() {
                        "strict" => !v.is_boolean(),
                        "fail_before" => !v.is_u64(),
                        "manifest" | "report" | "package" | "trust" | "receipt" => !v.is_object(),
                        "cases" => !v.is_array(),
                        _ => !v.is_string() || v.as_str().is_some_and(|s| s.len() > LIMIT),
                    })
        })
    }) {
        return error(
            "job",
            0,
            "Unexpected field, size or type for this operation.",
        );
    }
    if matches!(op, "verify" | "compatibility")
        && matches!(get(q, "mode"), "audit" | "inventory")
        && (!get(q, "change").is_empty() || q.get("rollback").is_some())
    {
        return error(
            "mode",
            0,
            "A read-only mode cannot check proposed edits or a rollback.",
        );
    }
    if op == "compatibility" && get(q, "mode") == "inventory" {
        return error("mode", 0, "Use audit or a change mode for release checks.");
    }
    match op {
        "approval" => approval::run(q, now, None),
        "resilience" => flow::resilience::run(q),
        "recovery" => transaction::recovery::run(q, now),
        "playback" => replay(&q["manifest"], &q["report"]["recording"], now),
        "parity" => parity::run(q, now),
        "ha" => ha::run(q),
        "compatibility" => matrix(q, now),
        "verify" => run_config(q, get(q, "base"), get(q, "network"), now, false),
        "package" => lifecycle::build(q, now),
        _ => lifecycle::check(q, now),
    }
}

fn matrix(q: &Value, now: u64) -> Value {
    let targets = get(q, "targets")
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>();
    let mut seen = Set::new();
    if targets.len() > 8
        || targets
            .iter()
            .any(|x| extended::version(x).is_none_or(|v| !seen.insert(v)))
    {
        return error(
            "targets",
            0,
            "Provide 1 to 8 distinct numeric releases separated by commas.",
        );
    }
    let mut config = q.clone();
    if config.get("mode").is_none() {
        config["mode"] = json!("audit")
    }
    if !matches!(
        get(&config, "mode"),
        "audit" | "transaction" | "compare" | "merge"
    ) || (config["mode"] == "audit" && !get(q, "change").is_empty())
    {
        return error(
            "mode",
            0,
            "Choose audit for a baseline or a change mode for a proposal.",
        );
    }
    let mut rows = vec![];
    let mut worst = 0;
    let mut common = None::<Set<String>>;
    for target in targets {
        config["target"] = json!(target);
        let r = run_config(&config, get(q, "base"), get(q, "network"), now, false);
        let codes = r["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|f| get(f, "code").to_string())
            .collect::<Set<_>>();
        common = Some(common.map_or_else(
            || codes.clone(),
            |a| a.intersection(&codes).cloned().collect(),
        ));
        worst = worst.max(match get(&r, "status") {
            "PASS" => 0,
            "REVIEW" => 1,
            "FAIL" => 2,
            _ => 3,
        });
        rows.push(json!({"target":target,"status":r["status"],"forward_status":r["forward_status"],"rollback":r["rollback_gate"],"codes":codes,"finding_count":r["finding_count"],"findings":r["findings"].as_array().into_iter().flatten().take(60).collect::<Vec<_>>()}))
    }
    let common = common.unwrap_or_default();
    for row in &mut rows {
        row["distinct_codes"] = json!(row["codes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| !common.contains(v.as_str().unwrap()))
            .collect::<Vec<_>>());
    }
    json!({"operation":"compatibility","status":(["PASS","REVIEW","FAIL","ERROR"][worst]),"releases":rows,"common_codes":common,"native_verified":false,"scope":"Modeled checks only. Distinct codes are absent from at least one other target. Up to 60 findings per target, code sets use the retained findings."})
}
