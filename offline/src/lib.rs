pub mod approval;
pub mod archive;
mod apm_listener;
mod apm_recovery;
mod extra_recovery;
mod isolated_recovery;
mod irule_selection;
mod asm_recovery;
mod catalog;
mod appliance;
pub mod certificate;
mod checks;
pub mod checkpoint;
mod bindings;
mod dns;
mod coverage;
mod cadence;
mod extended;
mod firewall;
mod flow;
mod gateway_recovery;
mod ha;
mod health_alias;
mod http_routing;
mod http_options;
mod impact;
mod lab;
mod lifecycle;
pub mod messages;
mod parity;
pub use lab::{dispatch, job};
mod listeners;
mod standalone_listener;
mod parser;
mod platform_recovery;
mod provisioning;
mod persistence_recovery;
mod snat_recovery;
mod readback;
pub mod rehearsal;
mod risk;
mod sni;
mod sslo;
mod topology;
mod transaction;
mod transport_recovery;
mod unique;
pub mod waf;
use parser::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set, VecDeque};
pub const LIMIT: usize = 32 * 1024 * 1024;
pub fn error(source: &str, line: usize, message: &str) -> Value {
    json!({"mode":"offline","native_verified":false,"status":"ERROR","changes":[],"affected":[],"finding_count":1,
 "findings":[{"source":source,"line":line,"level":"ERROR","code":"INPUT","object":"","message":message}]})
}
// Only show selected routing values. Never serialize arbitrary configuration bodies.
fn routing_value(obj: Option<&Obj>, field: &str) -> Option<String> {
    let obj = obj?;
    let value = obj.fields.get(field)?.val()?;
    if matches!(field, "translate-address" | "translate-port")
        && !matches!(value, "enabled" | "disabled")
    {
        return None;
    }
    if (checks::pool_control(field) || field == "service-down-immediate-action")
        && !checks::control_value(&obj.kind, field, value) {
        return None;
    }
    if value.len() <= 512
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-:%".contains(&b))
    {
        Some(value.into())
    } else {
        None
    }
}
fn merge_fields<'a>(
    key: &str,
    o: &mut Obj<'a>,
    prior: &Obj<'a>,
    collections: &mut Vec<(String, usize)>,
) {
    for (field, before) in &prior.fields {
        if (*field == "active" && o.fields.contains_key("inactive"))
            || (*field == "inactive" && o.fields.contains_key("active"))
            || (*field == "vlans-enabled" && o.fields.contains_key("vlans-disabled"))
            || (*field == "vlans-disabled" && o.fields.contains_key("vlans-enabled"))
            || (*field == "enabled" && o.fields.contains_key("disabled"))
            || (*field == "disabled" && o.fields.contains_key("enabled"))
        {
            continue;
        }
        if let Some(next) = o.fields.get(field) {
            if matches!(
                *field,
                "members"
                    | "profiles"
                    | "rules"
                    | "persist"
                    | "origins"
                    | "policies"
                    | "vlans"
                    | "cert-key-chain"
                    | "interfaces"
                    | "options"
                    | "allow"
                    | "exclude"
                    | "require"
            ) && before != next
            {
                collections.push((key.to_owned(), next.line))
            }
        } else {
            o.fields.insert(field, before.clone());
        }
    }
    o.repeated |= prior.repeated;
}

pub fn run(mode: &str, base: &str, candidate: &str) -> Value {
    #[cfg(not(target_arch = "wasm32"))]
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    #[cfg(target_arch = "wasm32")]
    let now = 0;
    analyze(mode, base, candidate, "", "", now)
}
pub fn analyze(
    mode: &str,
    base: &str,
    candidate: &str,
    network: &str,
    target: &str,
    now: u64,
) -> Value {
    analyze_with_rollback(mode, base, candidate, network, target, now, None)
}

pub fn analyze_with_rollback(
    mode: &str,
    base: &str,
    candidate: &str,
    network: &str,
    target: &str,
    now: u64,
    rollback: Option<&str>,
) -> Value {
    verify_config(mode, base, candidate, network, target, now, rollback, false)
}
pub fn verify_config(
    mode: &str,
    base: &str,
    candidate: &str,
    network: &str,
    target: &str,
    now: u64,
    rollback: Option<&str>,
    strict: bool,
) -> Value {
    verify_with_flow(
        mode, base, candidate, network, target, now, rollback, strict, None,
    )
}

pub fn verify_with_flow(
    mode: &str,
    base: &str,
    candidate: &str,
    network: &str,
    target: &str,
    now: u64,
    rollback: Option<&str>,
    strict: bool,
    request: Option<&str>,
) -> Value {
    verify_requests(
        mode, base, candidate, network, target, now, rollback, strict, request, None,
    )
}
pub fn verify_requests(
    mode: &str,
    base: &str,
    candidate: &str,
    network: &str,
    target: &str,
    now: u64,
    rollback: Option<&str>,
    strict: bool,
    request: Option<&str>,
    suite: Option<&str>,
) -> Value {
    evaluate(
        mode, base, candidate, network, target, now, rollback, strict, request, suite, false,
    )
}
// The inventory version hint scans only the first 20 lines. For the two
// version-specific platform inverses, every declared version must agree.
fn conflicting_platform_header(text: &str, target: &str) -> Option<usize> {
    const MARKER: &str = "TMSH-VERSION";
    text.trim_start_matches('\u{feff}').lines().enumerate().find_map(|(i, line)| {
        let line = line.trim_start();
        let comment = line.strip_prefix('#')?.trim_start();
        if !comment.get(..MARKER.len())?.eq_ignore_ascii_case(MARKER) {
            return None;
        }
        (line.strip_prefix("#TMSH-VERSION:").map(str::trim) != Some(target)).then_some(i + 1)
    })
}

fn evaluate(
    mode: &str,
    base: &str,
    candidate: &str,
    network: &str,
    target: &str,
    now: u64,
    rollback: Option<&str>,
    strict: bool,
    request: Option<&str>,
    suite: Option<&str>,
    capture: bool,
) -> Value {
    let flow = match flow::Probe::parse(request, suite) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if flow.is_some() && !matches!(mode, "audit" | "merge" | "compare" | "transaction") {
        return error(
            "flow",
            0,
            "Use a flow with audit, merge, compare or transaction.",
        );
    }
    if rollback.is_some() && !matches!(mode, "merge" | "compare" | "transaction") {
        return error("rollback", 0, "Rollback requires a proposed change.");
    }
    if base.len() > LIMIT
        || candidate.len() > LIMIT
        || network.len() > LIMIT
        || rollback.is_some_and(|s| s.len() > LIMIT)
    {
        return error("input", 0, "32 MiB limit per file.");
    }
    let listing = if mode == "transaction" && target == "17.5.1.6" && base.starts_with("ltm ") && !base.contains('"') {
        readback::scoped(base)
    } else {
        std::borrow::Cow::Borrowed(base)
    };
    let mut db = match parse(&listing, "baseline") {
        Ok(d) => d,
        Err((l, m)) => return error("baseline", l, m),
    };
    if db.is_empty() {
        return error(
            "baseline",
            1,
            "No baseline objects. Provide a nonempty text configuration.",
        );
    }
    let companion = match parse(network, "network") {
        Ok(d) => d,
        Err((l, m)) => return error("network", l, m),
    };
    if !network.is_empty() && companion.is_empty() {
        return error("network", 1, "The network companion contains no objects.");
    }
    let network_count = companion.len();
    for (k, o) in companion {
        if db.contains_key(&k) {
            return error(
                "network",
                o.line,
                "Object duplicated between baseline and network files. Supply it once.",
            );
        }
        db.insert(k, o);
    }
    let mut counts = Map::new();
    for o in db.values() {
        *counts.entry(&o.kind).or_insert(0usize) += 1;
    }
    let version = base
        .trim_start_matches('\u{feff}')
        .lines()
        .take(20)
        .find_map(|l| l.trim().strip_prefix("#TMSH-VERSION:"))
        .map(str::trim)
        .filter(|s| s.len() < 48 && s.bytes().all(|c| c.is_ascii_digit() || b".-".contains(&c)));
    let target_str = if target.is_empty() {
        version.unwrap_or("")
    } else {
        target
    };
    let release = extended::version(target_str);
    if !target.is_empty() && release.is_none() {
        return error(
            "target",
            0,
            "Expected a numeric TMOS release such as 17.5.1.6.",
        );
    }
    let mut report = json!({"mode":mode,"scope":"Selected offline LTM, TLS, network and ASM checks","network_objects":network_count,"target_version":release.map(|_|target_str),"target_source":if !target.is_empty(){"override"}else if release.is_some(){"header"}else{"unknown"},"native_verified":false,
 "baseline_objects":db.len(),"version":version,"inventory":counts,"changes":[],"affected":[],"findings":[],"finding_count":0});
    if capture {
        report["_capture"] = json!(true);
    }
    if mode == "inventory" {
        report["status"] = json!("LOADED");
        coverage::attach(
            &mut report,
            &db,
            &db,
            &Set::new(),
            true,
            release,
            now,
            strict,
        );
        return report;
    }
    if mode == "transaction" {
        let mut result = transaction::run(
            &db,
            (base, network),
            candidate,
            rollback,
            report,
            release,
            now,
            strict,
            flow.as_ref(),
        );
        risk::finish(&mut result, base, candidate, network, rollback);
        catalog::annotate(&mut result);
        return result;
    }
    if !matches!(mode, "merge" | "compare" | "audit") {
        return error("input", 0, "Unknown verification mode.");
    }
    let delta = match parse(candidate, "candidate") {
        Ok(d) => d,
        Err((l, m)) => return error("candidate", l, m),
    };
    if mode != "audit" && delta.is_empty() {
        return error("candidate", 1, "No proposed configuration objects.");
    }
    let mut state = if mode == "compare" {
        db.iter()
            .filter(|(_, o)| o.source == "network")
            .map(|(k, o)| (k.clone(), o.clone()))
            .collect()
    } else {
        db.clone()
    };
    let mut changed = Set::new();
    let mut removed = Set::new();
    let mut changes = vec![];
    let mut collections = vec![];
    let singleton = mode == "merge" && delta.len() == 1 && target_str == "17.5.1.6";
    for (key, mut o) in delta {
        if singleton {
            o.platform_change = platform_recovery::identify(&key, &o, &db);
            if let Some(transition) = o.platform_change {
                for (source, text) in [
                    ("baseline", base),
                    ("candidate", candidate),
                    ("network", network),
                    ("rollback", rollback.unwrap_or_default()),
                ] {
                    if let Some(line) = conflicting_platform_header(text, target_str) {
                        return error(source, line,
                            "Platform rollback requires each version header to match #TMSH-VERSION: 17.5.1.6. Check the source release and selected target.");
                    }
                }
                report["scope"] = json!(transition.scope());
            }
        }
        let old = db.get(&key);
        if mode == "compare" && old.is_some_and(|p| p.source == "network") {
            return error("candidate",o.line,"Complete revised file overlaps the retained network companion. Use a combined baseline for edits to both files.");
        }
        if mode == "merge" {
            if let Some(prior) = old {
                merge_fields(&key, &mut o, prior, &mut collections);
            }
        }
        let same = old.is_some_and(|x| x.fields == o.fields && x.rule_stanza == o.rule_stanza && !o.repeated && !x.repeated);
        if !same || mode == "merge" {
            let mut fields = Set::new();
            for (name, f) in &o.fields {
                if old.and_then(|x| x.fields.get(name)) != Some(f) {
                    fields.insert(*name);
                }
            }
            if let Some(x) = old {
                for name in x.fields.keys() {
                    if !o.fields.contains_key(name) {
                        fields.insert(*name);
                    }
                }
            }
            let names: Vec<_> = fields
                .into_iter()
                .filter(|s| {
                    s.len() < 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                .collect();
            let mut routing = Map::new();
            for &name in &names {
                if matches!(
                    name,
                    "pool"
                        | "destination"
                        | "address"
                        | "ip-protocol"
                        | "load-balancing-mode"
                        | "monitor"
                        | "connection-limit"
                        | "rate-limit"
                        | "address-status"
                        | "auto-lasthop"
                        | "cmp-enabled"
                        | "service-down-immediate-action"
                        | "source-port"
                        | "translate-address"
                        | "translate-port"
                        | "rate-limit-mode"
                        | "rate-limit-src-mask"
                        | "rate-limit-dst-mask"
                ) || checks::pool_control(name) {
                    let before = routing_value(old, name);
                    let after = routing_value(Some(&o), name);
                    if before != after {
                        routing.insert(name, json!({"before":before,"after":after}));
                    }
                }
            }
            changes.push(json!({"routing":routing,"action":if same{"unchanged"}else if old.is_some(){"update"}else{"create"},"object":key,"fields":names,"line":o.line}));
            changed.insert(key.clone());
        }
        state.insert(key, o);
    }
    if mode == "compare" {
        for (key, old) in &db {
            if !state.contains_key(key) {
                removed.insert(key.clone());
                changes.push(json!({"action":"delete","object":key,"fields":[],"line":old.line}));
            }
        }
    }
    let mut result = if mode == "merge" {
        checks::check_merge(&db, &state, &changed, &removed, false, release)
    } else {
        checks::check(&state, &changed, &removed, mode == "audit", release)
    };
    if matches!(mode, "compare" | "merge") {
        crate::provisioning::history(&state, changed.iter().chain(&removed).filter_map(|key| {
            let old = db.get(key)?;
            Some((key.as_str(), old, old.line))
        }), "baseline", &mut result);
    }
    extended::check(
        &mut result,
        &db,
        &state,
        &changed,
        &removed,
        mode == "audit",
        release,
        now,
    );
    if mode == "merge" && target_str == "17.5.1.6" {
        sni::merge_bindings(&mut result, &db, &state, &changed);
        appliance::calibrate(&mut result, &db, &state, &changed);
    }
    let mut extra = |key: &str, line: usize, code: &str, msg: &str| {
        result.total += 1;
        if result.issues.len() < 500 {
            result.issues.push(json!({"object":key,"level":"REVIEW","code":code,"message":msg,"source":"candidate","line":line}));
        }
    };
    for (key, line) in collections {
        extra(&key,line,"COLLECTION_MERGE","Changed collection is treated as a replacement for local analysis. Confirm native merge behavior.")
    }
    if !removed.is_empty() {
        extra("",0,"DELETIONS","Complete-file comparison implies deletions. Dependencies in opaque objects, other files or Tcl may remain.")
    }
    if mode != "audit" {
        report["virtual_impact"] = impact::calculate(&db, &state, &result.edges, &changes);
    }
    let mut output = finish(report, result, &changed, &removed, changes, state.len());
    let roots = changed.union(&removed).cloned().collect();
    coverage::attach(
        &mut output,
        &db,
        &state,
        &roots,
        mode == "audit",
        release,
        now,
        strict,
    );
    if mode != "audit" {
        transaction::review(
            &mut output,
            &db,
            &state,
            rollback,
            release,
            now,
            strict,
            flow.as_ref(),
            true,
        );
        risk::finish(&mut output, base, candidate, network, rollback);
        if mode == "merge" && strict && target_str == "17.5.1.6" && rollback.is_none()
            && network.is_empty() && flow.is_none() && output["status"] == "REVIEW"
            && output["change_report"]["decision"] == "BLOCK"
            && output["rollback_gate"]["required"] == true
            && output["rollback_gate"]["verified"] == false
            && output["rollback_gate"]["status"] == "BLOCKED"
        {
            if let Some(span) = sslo::omission(&db, &state, base, candidate) {
                output["sslo_omission"] = span;
            }
            if let Some(proof) = transaction::monitor_removal(&output, &db, &state, release, now) {
                if [base, candidate].iter().all(|s| conflicting_platform_header(s, target_str).is_none()) {
                    output["monitor_removal"] = proof;
                }
            }
        }
    } else if let Some(q) = flow.as_ref() {
        let valid = output["status"] != "FAIL";
        q.attach(&mut output, &db, &state, valid, None);
    }
    catalog::annotate(&mut output);
    output
}
fn finish(
    mut report: Value,
    result: checks::Results,
    changed: &Set<String>,
    removed: &Set<String>,
    changes: Vec<Value>,
    count: usize,
) -> Value {
    let mut affected = Set::new();
    let mut affected_via = Map::new();
    let mut queue: VecDeque<_> = changed.union(removed).cloned().collect();
    while let Some(key) = queue.pop_front() {
        if let Some(parents) = result.edges.get(&key) {
            for p in parents {
                if !changed.contains(p) && affected.insert(p.clone()) {
                    affected_via.insert(p.clone(), key.clone());
                    queue.push_back(p.clone());
                }
            }
        }
    }
    // Never let the display limit on findings erase an inventory hold.
    if result.evidence.values().any(|ev| ev.causes.contains("MODULE_DISABLED")) {
        report["module_hold"] = json!(true);
    }
    report["ssl_profiles"] = json!(result.ssl_profiles);
    report["status"] = json!(if result.fail {
        "FAIL"
    } else if result.total > 0 {
        "REVIEW"
    } else {
        "PASS"
    });
    report["result_objects"] = json!(count);
    report["changes"] = json!(changes);
    report["affected"] = json!(affected);
    report["affected_via"] = json!(affected_via);
    report["findings"] = json!(result.issues);
    report["finding_count"] = json!(result.total);
    report
}

/// Inspect a raw iRule body without executing Tcl. Use the full merge mode for named replacements.
pub fn irule(input: &str, baseline: &str) -> Value {
    if input.len() > LIMIT || baseline.len() > LIMIT {
        return error("input", 0, "File exceeds 32 MiB.");
    }
    if input.trim().is_empty() {
        return error("candidate", 1, "Supply a raw iRule body.");
    }
    let body = input.trim_start_matches('\u{feff}');
    let wrapped = format!("ltm rule /Common/__offline_inspection {{\n{body}\n}}");
    let mut state = match parse(baseline, "baseline") {
        Ok(d) => d,
        Err((l, m)) => return error("baseline", l, m),
    };
    let rule = match parse(&wrapped, "candidate") {
        Ok(d) if d.len() == 1 => d,
        Ok(_) => return error("candidate", 1, "Expected a single raw iRule body."),
        Err((l, m)) => return error("candidate", l.saturating_sub(1).max(1), m),
    };
    let key = rule.keys().next().unwrap().clone();
    if state.contains_key(&key) {
        return error(
            "baseline",
            1,
            "Reserved inspection name already exists. Check the named rule with merge.",
        );
    }
    let mut events = vec![];
    for pair in rule[&key].fields["<body>"].args.windows(2) {
        if pair[0].word == "when"
            && pair[1].word.len() <= 64
            && pair[1]
                .word
                .bytes()
                .all(|b| b == b'_' || b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            events.push(pair[1].word)
        }
    }
    let changed = Set::from([key.clone()]);
    let mut r = checks::Results {
        modeled_merge: false,
        access_hazard: None,
        issues: vec![],
        total: 0,
        fail: false,
        edges: Map::new(),
        ssl_profiles: vec![],
        evidence: Default::default(),
    };
    let db = Db::new();
    state.extend(rule);
    extended::check(&mut r, &db, &state, &changed, &Set::new(), false, None, 0);
    r.issues.retain(|f| f["source"] == "candidate");
    for f in &mut r.issues {
        f["line"] = json!(f["line"].as_u64().unwrap_or(1).saturating_sub(1).max(1));
        f["object"] = json!("iRule")
    }
    if events.is_empty() {
        r.issue(
            "iRule",
            "candidate",
            1,
            "IRULE_NO_EVENT",
            "No event declarations found. Supply a raw iRule body with when events.",
            false,
        )
    }
    let dependencies: Vec<_> = r
        .edges
        .iter()
        .filter(|(_, owners)| owners.contains(&key))
        .map(|(s, _)| s)
        .collect();
    json!({"mode":"irule","status":if r.fail{"FAIL"}else{"REVIEW"},"native_verified":false,"compiled":false,
 "scope":"Static raw iRule checks","events":events,"references":dependencies,"findings":r.issues,"finding_count":r.issues.len(),"changes":[],"affected":[]})
}

#[cfg(target_arch = "wasm32")]
mod browser {
    use super::*;
    use std::cell::RefCell;
    // Verification never generates keys, signatures or random values. Fail closed for any future entropy request.
    fn no_entropy(_: &mut [u8]) -> Result<(), getrandom::Error> {
        Err(getrandom::Error::UNSUPPORTED)
    }
    getrandom::register_custom_getrandom!(no_entropy);

    thread_local! {static BUF:RefCell<Vec<u8>>=const{RefCell::new(Vec::new())};}
    #[no_mangle]
    pub extern "C" fn reserve(n: usize) -> *mut u8 {
        if n > 4 * LIMIT + flow::SUITE_LIMIT + 17000 {
            return std::ptr::null_mut();
        }
        BUF.with(|v| {
            let mut b = v.borrow_mut();
            b.resize(n, 0);
            b.as_mut_ptr()
        })
    }
    #[no_mangle]
    pub extern "C" fn verify(
        mode: usize,
        split: usize,
        end: usize,
        net_end: usize,
        now: f64,
    ) -> usize {
        BUF.with(|v| {
            let mut b = v.borrow_mut();
            let r = if mode == 12 {
                archive::import(&b).unwrap_or_else(|m| error("ucs", 0, m))
            } else {
                match std::str::from_utf8(&b) {
                    Ok(s)
                        if split <= end
                            && end <= net_end
                            && s.is_char_boundary(split)
                            && s.is_char_boundary(end)
                            && s.is_char_boundary(net_end) =>
                    {
                        let (first, second, third, last) =
                            (&s[..split], &s[split..end], &s[end..net_end], &s[net_end..]);
                        let strict = mode & 16 != 0;
                        let (suite, last) = if mode & 64 != 0 {
                            last.split_once('\0')
                                .map_or((Some(""), ""), |(q, tail)| (Some(q), tail))
                        } else {
                            (None, last)
                        };
                        let (request, last) = if mode & 32 != 0 {
                            last.split_once('\n')
                                .map_or((Some(""), ""), |(q, tail)| (Some(q), tail))
                        } else {
                            (None, last)
                        };
                        let mode = mode & 15;
                        match mode {
                            0..=3 => verify_requests(
                                ["inventory", "merge", "compare", "audit"][mode],
                                first,
                                second,
                                third,
                                last,
                                now as u64,
                                None,
                                strict,
                                request,
                                suite,
                            ),
                            13 if request.is_none() && suite.is_none() => {
                                checkpoint::replay(first, second, third, last)
                            }
                            11 => job(first, now as u64),
                            4 => certificate::check(last, first, second, third, now as u64),
                            5 => waf::check(
                                second,
                                if first.is_empty() { None } else { Some(first) },
                            ),
                            6 => irule(second, first),
                            7 => verify_requests(
                                "transaction",
                                first,
                                second,
                                third,
                                last,
                                now as u64,
                                None,
                                strict,
                                request,
                                suite,
                            ),
                            8..=10 => match last.split_once('\n') {
                                Some((target, rollback)) => verify_requests(
                                    ["transaction", "merge", "compare"][mode - 8],
                                    first,
                                    second,
                                    third,
                                    target,
                                    now as u64,
                                    Some(rollback),
                                    strict,
                                    request,
                                    suite,
                                ),
                                None => error("rollback", 0, "Missing rollback input."),
                            },
                            _ => error("input", 0, "Unknown operation."),
                        }
                    }
                    _ => error("input", 0, "Expected UTF-8 text."),
                }
            };
            *b = serde_json::to_vec(&r).unwrap();
            b.len()
        })
    }
    #[no_mangle]
    pub extern "C" fn result() -> *const u8 {
        BUF.with(|v| v.borrow().as_ptr())
    }
}

pub fn document(data: &[u8]) -> Option<Value> {
    if data.len() > LIMIT {
        return None;
    }
    serde_json::from_slice::<unique::Unique>(data)
        .ok()
        .map(|v| v.0)
}

// Corruption check only. Retain the original artifact under independent access controls.
pub fn record_digest(record: &Value) -> String {
    let mut copy = record.clone();
    if let Some(o) = copy.as_object_mut() {
        o.remove("digest");
    }
    ring::digest::digest(&ring::digest::SHA256, copy.to_string().as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
/// Recompute predictions from a local manifest. Raw inputs never enter the recording.
pub fn replay(m: &Value, record: &Value, now: u64) -> Value {
    let fail = || {
        error(
            "recording",
            0,
            "Require the original manifest and complete, unchanged device observations.",
        )
    };
    let Some(rows) = m["cases"]
        .as_array()
        .filter(|a| (1..=50).contains(&a.len()))
    else {
        return fail();
    };
    let Some(obs) = record["observations"]
        .as_array()
        .filter(|a| a.len() == rows.len())
    else {
        return fail();
    };
    let Some(base) = m["base"].as_str() else {
        return fail();
    };
    let net = lab::get(m, "network");
    if record["schema"] != "bigip-offline/observations-v1"
        || record["digest"] != record_digest(record)
        || !matches!(lab::get(record, "source"), "fixture" | "device")
        || !lab::get(record, "profile_sha256")
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
        || lab::get(record, "profile_sha256").len() != 64
        || record["build"].as_str().is_none_or(|v| {
            v.is_empty() || v.len() > 40 || !v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        })
        || (base.len() + net.len()).saturating_mul(rows.len()) > LIMIT
        || m["target"].as_str().is_none()
        || m.get("network").is_some_and(|v| !v.is_string())
    {
        return fail();
    }
    let mut pairs = Vec::new();
    for (i, (row, o)) in rows.iter().zip(obs).enumerate() {
        let mode = row.get("mode").map_or(Some("merge"), Value::as_str);
        if mode.is_none()
            || o["mode"] != mode.unwrap()
            || o["profile_sha256"] != record["profile_sha256"]
            || o["unchanged"] != true
            || o["source"] != record["source"]
            || !matches!(
                lab::get(o, "status"),
                "NATIVE_PASS" | "NATIVE_NONZERO" | "NATIVE_INCONCLUSIVE"
            )
            || (o["status"] == "NATIVE_PASS" && !o["observed_message_id"].is_null())
            || o["target_version"] != m["target"]
        {
            return fail();
        }
        if record["source"] == "fixture" {
            let r = analyze(
                mode.unwrap(),
                base,
                lab::get(row, "change"),
                net,
                lab::get(m, "target"),
                now,
            );
            if ["baseline", "network", "proposal"]
                .iter()
                .any(|k| o["fingerprints"][*k] != r["change_report"]["sha256"][*k])
            {
                return fail();
            }
        }
        pairs.push(json!({"id":format!("case-{}",i+1),"mode":mode,"base":base,"change":row["change"],"network":net,"target":m["target"],"alignment_confirmed":true,"observation":o}))
    }
    let mut v = parity::run(&json!({"cases":pairs}), now);
    if v["cases"].as_array().is_none_or(|a| {
        a.iter().any(|r| {
            matches!(
                r["exclusion"].as_str(),
                Some("INPUT_ERROR" | "INPUT_MISMATCH" | "DUPLICATE_PAIR" | "ALIGNMENT_UNCONFIRMED")
            )
        })
    }) {
        return fail();
    }
    v["build"] = record["build"].clone();
    v["replayed"] = json!(true);
    v["sent"] = json!(0);
    v
}
