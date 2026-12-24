// Standalone execution is stricter than one atomic TMSH transaction.
// Every newly accepted state has a verified one-step path to the prior state.
use super::*;
use lab::get;

pub(crate) fn run(q: &Value, now: u64) -> Value {
    let input = get(q, "change");
    let parsed = match Script::new(input) {
        Ok(v) => v,
        Err((l, m)) => return error("change", l, m),
    };
    let n = parsed.parts.len();
    let fail = usize::try_from(q["fail_before"].as_u64().unwrap_or(0)).unwrap_or(0);
    if q.get("fail_before").is_some() && !(1..=n).contains(&fail) {
        return error(
            "fail_before",
            0,
            "Choose an existing statement, numbered from 1.",
        );
    }
    let base = get(q, "base");
    let net = get(q, "network");
    if n > 256 || (base.len() + net.len() + input.len()).saturating_mul(n) > 128 * 1024 * 1024 {
        return error("recovery",0,"Recovery analysis allows 256 commands and 128 MiB of cumulative input. Split the batch.");
    }
    let initial = analyze("inventory", base, "", net, get(q, "target"), now);
    if initial["status"] != "LOADED" {
        return initial;
    }
    let release = extended::version(get(&initial, "target_version"));
    let mut db = parse(base, "baseline").unwrap();
    db.extend(parse(net, "network").unwrap());
    if let Some(issue) = parsed.afm_inventory(
        &db, base, net, input, "", get(&initial, "target_version"),
    ) {
        return issue;
    }
    let atomic = match get(q, "execution") {
        "atomic" => true,
        "sequential" => false,
        _ => return error("execution", 0, "Choose atomic or sequential."),
    };
    let strict = q["strict"] == true;
    let mut scripts = vec![];
    for (line, span) in &parsed.parts {
        let text = &parsed.text[span.clone()];
        if !atomic
            && text
                .split_whitespace()
                .filter(|s| *s != "tmsh")
                .nth(1)
                .is_some_and(|s| matches!(s, "cli" | "/cli"))
        {
            return error(
                "execution",
                *line,
                "Use atomic execution for explicit transaction controls.",
            );
        }
        match Script::new(text) {
            Ok(v) => scripts.push(v),
            Err((_, m)) => return error("change", *line, m),
        }
    }
    if atomic {
        let end = if fail > 1 {
            parsed.parts[fail - 2].1.end
        } else if fail == 1 {
            0
        } else {
            parsed.text.len()
        };
        let mut r = if end == 0 {
            json!({"staged_count":0,"steps":[],"rollback":{"status":"PASS"}})
        } else {
            verify_config(
                "transaction",
                base,
                &parsed.text[..end],
                net,
                get(q, "target"),
                now,
                None,
                strict,
            )
        };
        let failed = r["steps"]
            .as_array()
            .and_then(|a| a.iter().find(|s| s["status"] == "FAILED"))
            .map(|s| s["step"].clone());
        let blocked = fail > 0
            || r["status"] != "PASS"
            || r["cancelled"] == true
            || r["rollback"]["status"] != "PASS"
            || r["change_report"]["decision"] == "BLOCK";
        let discarded =
            fail > 0 || failed.is_some() || r["cancelled"] == true || r["forward_status"] == "FAIL";
        if fail > 0 {
            r["generated_rollback"] = Value::Null;
        }
        return json!({"operation":"recovery","execution":"atomic","native_verified":false,"status":if blocked{"FAIL"}else{"PASS"},"decision":if blocked{json!("BLOCK")}else{r["change_report"]["decision"].clone()},"total":n,"failed_step":failed.or_else(||(fail>0).then(||json!(fail))),"staged":r["staged_count"],"accepted":if discarded{json!(0)}else{r["staged_count"].clone()},"steps":r["steps"],"findings":r["findings"],"recovery":if discarded{json!({"status":if r["rollback"]["status"]=="PASS"{"DISCARDED"}else{"BLOCKED"},"journal":r["rollback"]})}else{r["generated_rollback"].clone()},"scope":"Single atomic model. An interruption before submission discards staged edits. No device was contacted."});
    }
    let mut state = db.clone();
    let mut inverse = VecDeque::new();
    let mut size = 0;
    let mut rows = vec![];
    let mut failure = None;
    let mut rejected = false;
    let mut findings = vec![];
    for (i, script) in scripts.iter().enumerate() {
        let step = i + 1;
        let line = parsed.parts[i].0;
        if step == fail {
            failure = Some(step);
            rows.push(json!({"step":step,"line":line,"status":"INJECTED_FAILURE"}));
            break;
        }
        let before = state.clone();
        let b = Batch::play(&mut state, script, "candidate", release);
        let mut v = b.validate(&before, &state, json!({}), release, now);
        let roots = b.journal.iter().map(|u| u.key.clone()).collect();
        coverage::attach(&mut v, &before, &state, &roots, false, release, now, strict);
        let mut row =
            json!({"step":step,"line":line,"object":b.trace[0]["object"],"status":v["status"]});
        if b.stopped || b.cancelled || v["status"] != "PASS" {
            failure = Some(step);
            findings = v["findings"].as_array().cloned().unwrap_or_default();
            for f in &mut findings {
                catalog::explain(f);
                if f["source"] == "candidate" {
                    f["line"] = json!(line)
                }
            }
            state = before;
            rows.push(row);
            break;
        }
        let plan = plan::generate(&before, &state, release, now, strict, |_| {});
        if plan["status"] == "NO_CHANGES" {
            row["undo"] = json!("NO_CHANGE")
        } else if plan["status"] == "PASS"
            && plan["command_count"] == 1
            && plan["matches_baseline"] == true
        {
            let cmd = get(&plan, "script");
            size += cmd.len();
            if size > SCRIPT_LIMIT {
                return error("recovery", line, "Recovery script exceeds 2 MiB.");
            }
            inverse.push_front(cmd.to_owned());
            row["undo"] = json!("VERIFIED");
            row["reverse_command"] = json!(cmd.trim_end());
        } else {
            rejected = true;
            failure = Some(step);
            row["status"] = json!("UNPROVEN_ROLLBACK");
            row["reason"] = plan["reason"].clone();
            rows.push(row);
            break;
        }
        rows.push(row);
    }
    let script = inverse.iter().cloned().collect::<String>();
    let mut residual = differences(&db, &state);
    let mut clean = !rejected;
    if !script.is_empty() && clean {
        let Ok(s) = Script::new(&script) else {
            return error("recovery", 0, "Cannot parse the combined inverse.");
        };
        let mut replay = state.clone();
        let rev = Batch::play(&mut replay, &s, "rollback", release);
        clean = !rev.stopped
            && !rev.cancelled
            && rev.journal.len() == inverse.len()
            && rev.validate(&state, &replay, json!({}), release, now)["status"] == "PASS";
        residual = differences(&db, &replay);
    }
    clean &= residual.is_empty();
    let accepted = rows.iter().filter(|r| r["status"] == "PASS").count();
    let ok = clean && failure.is_none() && accepted == n;
    let mut output = json!({"operation":"recovery","execution":"sequential","status":if ok{"PASS"}else{"FAIL"},"decision":if ok{"REVIEW"}else{"BLOCK"},"total":n,"accepted":accepted,"failed_step":failure,"steps":rows,"findings":findings,"native_verified":false,
 "recovery":{"status":if clean{"VERIFIED"}else{"BLOCKED"},"matches_baseline":clean,"residual_objects":residual,"command_count":inverse.len(),"script":if clean{Some(script)}else{None}},
 "scope":"Independent commands. Each accepted edit must reverse to the preceding model. The combined recovery covers only the accepted prefix. No device changes."});
    if !clean {
        for r in output["steps"].as_array_mut().unwrap() {
            r.as_object_mut().unwrap().remove("reverse_command");
        }
    }
    output
}
