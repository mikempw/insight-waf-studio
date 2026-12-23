// Manifests are derived from the actual staged model. Never read paths or
// execute package contents as commands. The caller supplies an independent pin.
use super::*;
use lab::get;
use ring::digest::{Context, SHA256};
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn hash(s: &str) -> String {
    hex(ring::digest::digest(&SHA256, s.as_bytes()).as_ref())
}
fn put(h: &mut Context, s: &str) {
    h.update(&(s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}
fn tokens(h: &mut Context, args: &[Tok], script: bool) {
    h.update(&(args.len() as u64).to_be_bytes());
    let mut last = None;
    for t in args {
        if script {
            h.update(&[last.is_some_and(|l| l != t.line) as u8]);
            last = Some(t.line);
        }
        if let Some(group) = &t.group {
            h.update(&[1]);
            tokens(h, group, script)
        } else {
            h.update(&[0]);
            put(h, t.word)
        }
    }
}
pub(super) fn snapshot(db: &Db) -> Value {
    let mut result = json!({});
    for (key, o) in db {
        let mut h = Context::new(&SHA256);
        h.update(&[o.repeated as u8]);
        for (k, f) in &o.fields {
            put(&mut h, k);
            tokens(&mut h, &f.args, o.kind == "ltm rule")
        }
        result[key] = json!(hex(h.finish().as_ref()));
    }
    result
}
fn observed(base: &str, net: &str) -> Result<Value, Value> {
    let mut db = Db::new();
    for (s, src) in [(base, "baseline"), (net, "network")] {
        if s.is_empty() && src == "network" {
            continue;
        }
        let items = parse(s, src).map_err(|(l, m)| error(src, l, m))?;
        if items.is_empty() {
            return Err(error(src, 0, "Expected a nonempty configuration."));
        }
        for (k, v) in items {
            if v.repeated {
                return Err(error(
                    src,
                    v.line,
                    "Ambiguous repeated fields prevent a reliable drift comparison.",
                ));
            }
            if db.insert(k, v).is_some() {
                return Err(error(src, 0, "Duplicate declaration across inputs."));
            }
        }
    }
    Ok(snapshot(&db))
}
fn missing(msg: &str) -> Value {
    json!({"status":"FAIL","decision":"BLOCK","reason":msg,"native_verified":false})
}
pub(super) fn delta(a: &Value, b: &Value) -> Set<String> {
    a.as_object()
        .unwrap()
        .keys()
        .chain(b.as_object().unwrap().keys())
        .filter(|k| a[*k] != b[*k])
        .cloned()
        .collect()
}
fn accepted(r: &Value) -> bool {
    r["status"] == "PASS"
        && r["rollback_gate"]["verified"] == true
        && r["rollback_gate"]["required"] == true
        && r["change_report"]["decision"] != "BLOCK"
        && r["_snapshot"].is_object()
        && r["dependency_map"]["status"] == "COMPARED"
}
fn pin(p: &Value) -> String {
    hash(&p.to_string())
}
pub(super) fn build(q: &Value, now: u64) -> Value {
    if !matches!(get(q, "mode"), "transaction" | "merge" | "compare") {
        return error("mode", 0, "Select a change mode.");
    }
    let (base, net) = (get(q, "base"), get(q, "network"));
    let old = match observed(base, net) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let r = lab::run_config(q, base, net, now, true);
    if !accepted(&r) {
        let mut v=missing("Package withheld. Require a net change, complete mapping, passing checks, verified rollback and no blocking risk.");
        v["review"] = r["change_report"].clone();
        v["findings"] = r["findings"].clone();
        return v;
    }
    let mut plan = q.clone();
    for key in ["operation", "base", "network"] {
        plan.as_object_mut().unwrap().remove(key);
    }
    let source = if plan.get("rollback").is_some() {
        "supplied"
    } else {
        "generated"
    };
    if source == "generated" {
        plan["rollback"] = r["generated_rollback"]["script"].clone();
    }
    let package = json!({"schema":"bigip-offline/plan-v1","engine":env!("CARGO_PKG_VERSION"),"plan":plan,"rollback_source":source,
 "base_sha256":hash(base),"network_sha256":hash(net),"original_model":pin(&old),"expected_model":pin(&r["_snapshot"]),"review":r["change_report"]});
    if package.to_string().len() > LIMIT / 2 {
        return error("package", 0, "Package exceeds 16 MiB.");
    }
    json!({"status":if r["change_report"]["decision"]=="REVIEW"{"REVIEW"}else{"PASS"},"operation":"package","pin":pin(&package),"package":package,"native_verified":false,
 "notice":"Keep the pin separately. The package contains proposed changes and rollback text. Store securely. It grants no approval."})
}
// Up to all consumers, then down to their dependencies. Include both sides.
fn scope(m: &Value, roots: &Set<String>) -> Set<String> {
    let mut keys = roots.clone();
    let Some(names) = m["objects"].as_array() else {
        return keys;
    };
    for side in ["before", "after"] {
        let deps = &m[side]["dependencies"];
        let mut rev = vec![Vec::new(); names.len()];
        let mut todo = Vec::new();
        for (i, name) in names.iter().enumerate() {
            if roots.contains(name.as_str().unwrap()) {
                todo.push(i)
            }
            for t in deps[i].as_array().into_iter().flatten() {
                rev[t.as_u64().unwrap() as usize].push(i)
            }
        }
        let mut up = Set::new();
        while let Some(i) = todo.pop() {
            if up.insert(i) {
                todo.extend(&rev[i])
            }
        }
        todo.extend(up);
        let mut seen = Set::new();
        while let Some(i) = todo.pop() {
            if seen.insert(i) {
                keys.insert(names[i].as_str().unwrap().to_owned());
                todo.extend(
                    deps[i]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|n| n.as_u64().unwrap() as usize),
                );
            }
        }
    }
    keys
}
pub(super) fn check(q: &Value, now: u64) -> Value {
    let p = &q["package"];
    let plan = &p["plan"];
    if get(q, "pin") != pin(p)
        || p["schema"] != "bigip-offline/plan-v1"
        || p["engine"] != env!("CARGO_PKG_VERSION")
        || !plan["rollback"].is_string()
        || !matches!(get(plan, "mode"), "merge" | "compare" | "transaction")
    {
        return missing("Pin, schema or engine mismatch. Use the original package and the independently retained pin.");
    }
    let (base, net, live, ln) = (
        get(q, "base"),
        get(q, "network"),
        get(q, "current"),
        get(q, "current_network"),
    );
    if hash(base) != p["base_sha256"] || hash(net) != p["network_sha256"] {
        return missing("The original input fingerprints do not match.");
    }
    if net.is_empty() != ln.is_empty() {
        return missing("Provide matching original and current network companions.");
    }
    let old = match observed(base, net) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let current = match observed(live, ln) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut r = lab::run_config(plan, base, net, now, true);
    if !accepted(&r)
        || pin(&old) != p["original_model"]
        || pin(&r["_snapshot"]) != p["expected_model"]
    {
        return missing("Original proposal, rollback or expected model could not be reproduced.");
    }
    let expected = r["_snapshot"].take();
    let targets = delta(&old, &expected);
    let post = q["operation"] == "postchange";
    let drift = delta(if post { &expected } else { &old }, &current);
    let mut touched = targets.clone();
    for steps in [&r["steps"], &r["manual_rollback"]["steps"]] {
        for row in steps.as_array().into_iter().flatten() {
            if let Some(k) = row["object"].as_str() {
                touched.insert(k.to_string());
            }
        }
    }
    let mut protected = scope(&r["dependency_map"], &touched);
    let before_version = r["version"].clone();
    let previous_apps = r["dependency_map"]["application_count"].clone();
    drop(r);
    let mut live_result = if post {
        evaluate(
            "transaction",
            live,
            get(plan, "rollback"),
            ln,
            get(plan, "target"),
            now,
            None,
            plan["strict"] == true,
            None,
            None,
            true,
        )
    } else {
        lab::run_config(plan, live, ln, now, true)
    };
    let map = &live_result["dependency_map"];
    protected.extend(scope(map, &touched));
    let staged = live_result["_snapshot"].take();
    let mut desired = current.clone();
    for k in &targets {
        let dest = if post { &old[k] } else { &expected[k] };
        if dest.is_null() {
            desired.as_object_mut().unwrap().remove(k);
        } else {
            desired[k] = dest.clone()
        }
    }
    let conflicts = drift.intersection(&protected).collect::<Vec<_>>();
    let version_changed = live_result["version"] != before_version;
    let target_mismatch = live_result["version"]
        .as_str()
        .and_then(extended::version)
        .zip(plan["target"].as_str().and_then(extended::version))
        .is_some_and(|(a, b)| a != b);
    let ok = staged == desired
        && !version_changed
        && !target_mismatch
        && conflicts.is_empty()
        && live_result["dependency_map"]["status"] == "COMPARED"
        && if post {
            live_result["forward_status"] == "PASS" && live_result["cancelled"] == false
        } else {
            live_result["status"] == "PASS"
                && live_result["rollback_gate"]["verified"] == true
                && live_result["change_report"]["decision"] != "BLOCK"
        };
    let needs_review = !drift.is_empty()
        || p["review"]["decision"] == "REVIEW"
        || (!post && live_result["change_report"]["decision"] == "REVIEW");
    let state = if !ok {
        "FAIL"
    } else if needs_review {
        "REVIEW"
    } else {
        "PASS"
    };
    let mut rows = vec![];
    for k in drift.iter().take(200) {
        rows.push(json!({"object":k,"protected":protected.contains(k),"original":old[k],"expected":expected[k],"current":current[k]}))
    }
    json!({"operation":q["operation"],"status":state,"decision":if !ok{"BLOCK"}else if needs_review{"REVIEW"}else{"READY_FOR_REVIEW"},
 "drift_count":drift.len(),"conflict_count":conflicts.len(),"conflicts":conflicts.into_iter().take(200).collect::<Vec<_>>(),"differences":rows,
 "version_changed":version_changed,"target_mismatch":target_mismatch,"affected_applications":previous_apps,"current_affected_applications":live_result["dependency_map"]["application_count"],
 "matches_expected":expected==current,"matches_original":old==current,"preserves_unrelated_changes":staged==desired,
 "rollback_verified":ok,"verification":if post{live_result["forward_status"].clone()}else{live_result["status"].clone()},
 "native_verified":false,"notice":"Protected dependencies or changed release block reuse. Repackage after drift. This check changes no files."})
}
