//! Separate forward plausibility from the strict change and rollback gates.
//! This module never replaces a REVIEW with PASS. It can explain a supported
//! declaration when a bounded, separate model isolates the reason for review.
use crate::VERSION;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

fn advice(code: &str, action: &str) -> Value {
    json!({"prediction":"ACCEPTANCE_POSSIBLE","code":code,"action":action})
}

// The observed Common pool accepted short monitor names. Keep the original
// path warning. Recheck both references and every other object using their
// qualified spelling before offering advice for a single conjunction.
pub(crate) fn monitor_alias(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if !codes.contains(&"REFERENCE_PATH")
        || codes
            .iter()
            .any(|c| !matches!(*c, "REFERENCE_PATH" | "ROLLBACK_REQUIRED"))
        || !crate::paired::lab(base)
        || change.len() > 16384
    {
        return None;
    }
    let mut pools = change.lines().filter(|line| line.starts_with("ltm pool "));
    let original = pools.next()?;
    if pools.next().is_some() || original.matches(" monitor ").count() != 1 {
        return None;
    }
    let (before, names) = original.split_once(" monitor ")?;
    let ["ltm", "pool", pool, "{", ..] = &before.split_ascii_whitespace().collect::<Vec<_>>()[..]
    else {
        return None;
    };
    if !pool.starts_with("/Common/")
        || before.matches('{').count() != before.matches('}').count() + 1
    {
        return None;
    }
    let mut fields = names.splitn(4, ' ');
    let first = fields.next()?;
    if fields.next()? != "and" {
        return None;
    }
    let second = fields.next()?;
    let rest = fields.next()?;
    let qualify = |value: &str| {
        let short = value.strip_prefix("/Common/").unwrap_or(value);
        (!short.is_empty()
            && short.len() <= 63
            && !matches!(short, "min" | "none" | "default" | "and" | "or")
            && short
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)))
        .then(|| format!("/Common/{short}"))
    };
    let qualified = format!(
        "{before} monitor {} and {} {rest}",
        qualify(first)?,
        qualify(second)?
    );
    let canonical = change.replacen(original, &qualified, 1);
    let objects = tx["changes"]
        .as_array()?
        .iter()
        .map(|item| item["object"].as_str())
        .collect::<Option<BTreeSet<_>>>()?;
    if canonical == change || !strict_example(base, &canonical, &objects) {
        return None;
    }
    Some(advice("MONITOR_SHORT", "Use full /Common/ monitor names and recheck the proposal. A repeated reference is not an independent health check."))
}

// An uneven schedule can still be accepted. Isolate this one review with
// a separate, aligned schedule. Keep the submitted timing and rollback held.
pub(crate) fn monitor_cadence(
    tx: &Value,
    base: &str,
    change: &str,
    codes: &[&str],
) -> Option<Value> {
    if codes != ["MONITOR_CADENCE", "ROLLBACK_REQUIRED"]
        || base.len() > 1024
        || !crate::paired::lab(base)
        || change.len() > 4096
        || !change.is_ascii()
        || change.contains(['"', '\'', '#', ';', '\\'])
    {
        return None;
    }
    let changes = tx["changes"].as_array()?;
    if changes.len() > 7 || changes.iter().any(|c| c["action"] != "create") {
        return None;
    }
    let objects: BTreeSet<_> = changes
        .iter()
        .map(|c| c["object"].as_str())
        .collect::<Option<_>>()?;
    let mut lines = change.lines();
    let top = lines.next()?.split_ascii_whitespace().collect::<Vec<_>>();
    let ["ltm", "monitor", kind @ ("http" | "https" | "tcp"), name, "{", "defaults-from", builtin, "interval", interval, "timeout", timeout, rest @ ..] =
        top.as_slice()
    else {
        return None;
    };
    if !crate::routing::common(name) || builtin.strip_prefix("/Common/")? != *kind {
        return None;
    }
    let (probe, up) = match rest {
        ["up-interval", up, "}"] => (*name, *up),
        ["}"] => {
            let child = lines.next()?.split_ascii_whitespace().collect::<Vec<_>>();
            let ["ltm", "monitor", ty, child, "{", "defaults-from", parent, "up-interval", up, "}"] =
                child.as_slice()
            else {
                return None;
            };
            if ty != kind || name != parent || child == name || !crate::routing::common(child) {
                return None;
            }
            (*child, *up)
        }
        _ => return None,
    };
    let number = |s: &str| {
        let n = s.parse::<u32>().ok()?;
        (n > 0 && n.to_string() == s).then_some(n)
    };
    let (normal, healthy) = (number(interval)?, number(up)?);
    if number(timeout)? <= normal || normal.max(healthy) % normal.min(healthy) == 0 {
        return None;
    }
    for line in lines {
        if !(line.starts_with("ltm node /Common/")
            || line.starts_with("ltm virtual /Common/")
            || (line.starts_with("ltm pool /Common/")
                && line.ends_with(&format!(" monitor {probe} }}"))))
        {
            return None;
        }
    }
    let sample = replace_once(
        change,
        &format!(" up-interval {up} "),
        &format!(" up-interval {interval} "),
    )?;
    strict_example(base, &sample, &objects).then(|| advice(
        "MONITOR_CADENCE",
        "Only a separate model with aligned intervals passed. Review the original schedule, probe load and failure detection before use.",
    ))
}

pub(crate) fn strict_example(base: &str, example: &str, objects: &BTreeSet<&str>) -> bool {
    let check = bigip_offline::verify_config("merge", base, example, "", VERSION, 0, None, true);
    let undo = &check["generated_rollback"];
    check["status"] == "PASS"
        && check["forward_status"] == "PASS"
        && check["rollback_gate"]["verified"] == true
        && undo["matches_baseline"] == true
        && undo["status"] == "PASS"
        && check["coverage"]["gap_count"] == 0
        && check["findings"].as_array().is_some_and(Vec::is_empty)
        && check["change_report"]["decision"] != "BLOCK"
        && check["changes"].as_array().is_some_and(|changes| {
            changes.len() == objects.len()
                && changes.iter().all(|entry| {
                    entry["object"]
                        .as_str()
                        .is_some_and(|name| objects.contains(name))
                })
        })
}

// Scope dry-run LDAP advice to a single direct server, a non-secret
// placeholder and a simple directory bind DN. Never parse or echo a secret.
fn binding_template(change: &str, key: &str) -> bool {
    let tokens: Vec<_> = change.split_ascii_whitespace().collect();
    let ["apm", "aaa", "ldap", name, "{", "address", ip, "admin-dn", dn, "admin-encrypted-password", marker, "use-pool", "disabled", "}"] =
        tokens.as_slice()
    else {
        return false;
    };
    let Some(label) = name.strip_prefix("/Common/") else {
        return false;
    };
    let Ok(address) = ip.parse::<Ipv4Addr>() else {
        return false;
    };
    let Some(slot) = marker.strip_prefix('@').and_then(|s| s.strip_suffix('@')) else {
        return false;
    };
    let simple = |s: &str| {
        !s.is_empty()
            && s.len() <= 63
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
    };
    let Some(rest) = dn.strip_prefix("cn=") else {
        return false;
    };
    let mut parts = rest.split(",dc=");
    let Some(user) = parts.next() else {
        return false;
    };
    key.strip_prefix("apm aaa ldap ") == Some(*name)
        && simple(label)
        && address.is_documentation()
        && simple(user)
        && (2..=8).contains(&parts.clone().count())
        && parts.all(simple)
        && simple(slot)
        && slot.bytes().all(|c| c.is_ascii_uppercase() || c == b'_')
}

fn replace_once(change: &str, from: &str, to: &str) -> Option<String> {
    let (before, after) = change.split_once(from)?;
    (!after.contains(from)).then(|| format!("{before}{to}{after}"))
}

fn numeric_example(change: &str, key: &str, limit: u32) -> Option<String> {
    if change
        .split_ascii_whitespace()
        .filter(|token| *token == key)
        .count()
        != 1
    {
        return None;
    }
    let start = format!(" {key} ");
    let (_, tail) = change.split_once(&start)?;
    let (number, _) = tail.split_once(' ')?;
    let n = number.parse::<u32>().ok()?;
    if n <= limit || n.to_string() != number {
        return None;
    }
    replace_once(
        change,
        &format!("{start}{number} "),
        &format!("{start}{limit} "),
    )
}

// Rehearse a single isolated correction. The original value can affect traffic,
// even when the edited example is clean. No field substitution leaves this call.
fn service(
    change: &str,
    codes: &BTreeSet<&str>,
    objects: &BTreeSet<&str>,
) -> Option<(String, Value)> {
    if codes.contains("MONITOR_ZERO") {
        let sample = if change.contains(" interval 0 ") {
            replace_once(change, " interval 0 ", " interval 5 ")?
        } else {
            replace_once(change, " timeout 0 ", " timeout 16 ")?
        };
        return Some((sample, advice(
            "MONITOR_TIMING",
            "A separate model with nonzero monitor timing passed. Verify the original interval, timeout and backend failure detection.",
        )));
    }
    if codes.contains("POOL_PRIORITY_CAPACITY") {
        let sample = numeric_example(change, "min-active-members", 2)?;
        return Some((sample, advice(
            "POOL_PRIORITY_CAPACITY",
            "Only the reduced threshold passed strict replay. Compare the original threshold with actual pool membership and test failover.",
        )));
    }
    if codes.contains("RATE_MASK_SCOPE") {
        let sample = numeric_example(change, "rate-limit-src-mask", 32)
            .or_else(|| numeric_example(change, "rate-limit-dst-mask", 32))?;
        return Some((sample, advice(
            "RATE_MASK_SCOPE",
            "Only a separate IPv4 /32 example passed strict replay. Verify the original mask and rate counters under load.",
        )));
    }
    if codes.contains("ASM_ASSOCIATION") {
        let sample = replace_once(change, "{ inactive ", "{ active ")?;
        return Some((sample, advice(
            "ASM_INACTIVE",
            "Only the active policy example passed strict replay. Verify policy activation, logging and blocking on the intended listener.",
        )));
    }
    if codes.contains("ASM_DISABLED") {
        let mut names = objects.iter().filter_map(|o| o.strip_prefix("asm policy "));
        let name = names.next()?;
        if names.next().is_some() || !name.starts_with("/Common/") {
            return None;
        }
        let sample = replace_once(
            change,
            "{ asm disable }",
            &format!("{{ asm enable policy {name} }}"),
        )?;
        return Some((sample, advice(
            "ASM_DISABLED",
            "The rule disables inspection. Only an enabled policy example passed strict replay. Verify the enforcement decision before use.",
        )));
    }
    None
}

fn model(objects: &BTreeSet<&str>) -> (String, Vec<&'static str>) {
    let has = |kind: &str| objects.iter().any(|o| o.starts_with(kind));
    let mut modules = vec!["ltm"];
    if has("apm ") {
        modules.push("apm")
    }
    if !has("apm ") || has("apm url-filter ") {
        modules.push("asm")
    }
    for (prefix, module) in [
        ("gtm ", "gtm"),
        ("security firewall ", "afm"),
        ("ltm profile analytics ", "avr"),
        ("ltm lsn-pool ", "cgnat"),
        ("pem policy ", "pem"),
        ("security anti-fraud profile ", "fps"),
        ("security dos profile ", "dos"),
        ("sys url-db url-category ", "urldb"),
        ("apm url-filter ", "swg"),
    ] {
        if has(prefix) {
            modules.push(module)
        }
    }
    let mut base = "sys global-settings { hostname model.invalid }\n".to_owned();
    for m in &modules {
        base.push_str(&format!("sys provision {m} {{ level nominal }}\n"))
    }
    (base, modules)
}

fn known_opaque(object: &str) -> bool {
    // These are the only indexed families for which this classifier has
    // either a strict provisioning model or an explicit guarded exception.
    let Some((kind, _)) = object.rsplit_once(' ') else {
        return false;
    };
    matches!(
        object,
        "sys ntp"
            | "analytics global-settings"
            | "sys url-db download-schedule urldb"
            | "sys provision sslo"
    ) || matches!(
        kind,
        "apm policy access-policy"
            | "apm profile access"
            | "apm resource webtop"
            | "apm aaa ldap"
            | "apm url-filter"
            | "security firewall policy"
            | "security firewall rule-list"
            | "ltm profile analytics"
            | "ltm lsn-pool"
            | "pem policy"
            | "security anti-fraud profile"
            | "cm device-group"
            | "auth partition"
            | "sys application service"
            | "security log profile"
            | "security dos profile"
            | "sys url-db url-category"
    )
}

pub fn classify(tx: &Value, change: &str) -> Option<Value> {
    let findings = tx["findings"].as_array()?;
    let changes = tx["changes"].as_array()?;
    let gate = &tx["rollback_gate"];
    let inventory = tx["inventory"].as_object()?;
    // Isolate create-only changes. Existing customer objects and edits can
    // introduce dependencies the independent synthetic model cannot reproduce.
    if !inventory
        .keys()
        .all(|k| matches!(k.as_str(), "sys provision" | "sys global-settings"))
        || inventory.get("sys provision")?.as_u64()? > 16
        || tx["result_objects"].as_u64()?
            != tx["baseline_objects"]
                .as_u64()?
                .checked_add(changes.len() as u64)?
        || tx["coverage"]["in_scope"] != changes.len()
        || change.is_empty()
        || change.len() > 16384
        || !change.is_ascii()
        || change.contains('\0')
        || tx["mode"] != "merge"
        || tx["target_version"] != VERSION
        || tx["native_verified"] != false
        || tx["network_objects"] != 0
        || tx["strict"] != true
        || tx["status"] != "REVIEW"
        || tx["forward_status"] != "REVIEW"
        || tx["change_report"]["decision"] != "BLOCK"
        || tx["manual_rollback"]["status"] != "NOT_REQUESTED"
        || tx["generated_rollback"]["status"] != "NOT_RUN"
        || gate["source"] != "generated"
        || gate["required"] != true
        || gate["verified"] != false
        || gate["status"] != "BLOCKED"
        || tx["finding_count"] != findings.len()
        || findings.len() > 32
        || changes.is_empty()
        || changes.len() > 16
        || changes.iter().any(|c| c["action"] != "create")
        || findings.iter().any(|f| f["level"] != "REVIEW")
    {
        return None;
    }
    let objects: BTreeSet<_> = changes
        .iter()
        .map(|c| c["object"].as_str())
        .collect::<Option<_>>()?;
    let mut codes: BTreeSet<_> = findings
        .iter()
        .map(|f| f["code"].as_str())
        .collect::<Option<_>>()?;
    if objects.len() != changes.len() || !codes.remove("ROLLBACK_REQUIRED") || codes.is_empty() {
        return None;
    }
    for finding in findings {
        if finding["code"] == "ROLLBACK_REQUIRED" {
            continue;
        }
        let object = finding["object"].as_str()?;
        if !objects.contains(object) {
            return None;
        }
        if finding["code"] == "OPAQUE" && !known_opaque(object) {
            return None;
        }
    }
    let reasons: Vec<_> = codes.iter().copied().collect();
    let (mut base, modules) = model(&objects);
    if objects.len() == 1 {
        let key = *objects.first()?;
        if key.starts_with("apm aaa ldap ") {
            return (reasons==["OPAQUE"] && binding_template(change,key)).then(||advice(
                "LDAP_TEMPLATE",
                "Only the direct LDAP template shape is recognized. Verify the protected binding and test authentication separately. A template cannot restore credentials.",
            ));
        }
        if key == "sys provision sslo" {
            return (reasons==["FIRST_USE_RESIDUE","OPAQUE"] && change.trim()=="sys provision sslo { level nominal }").then(||advice(
                "SSLO_FIRST_USE",
                "Nominal provisioning can leave residual state and interrupt service. Keep first use blocked. Omit the setting only when already nominal.",
            ));
        }
        let prior = match key {
            "sys ntp" => "servers none",
            "sys url-db download-schedule urldb" => "status true",
            "analytics global-settings" => {
                "offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0"
            }
            _ => "",
        };
        if !prior.is_empty() {
            if !matches!(
                reasons.as_slice(),
                ["OPAQUE"] | ["FIRST_USE_RESIDUE", "OPAQUE"]
            ) {
                return None;
            }
            base.push_str(&format!("{key} {{ {prior} }}\n"));
            return strict_example(&base,change,&objects).then(||advice(
                "SETTING_BASELINE",
                "The setting passed only with explicit prior values in a synthetic model. Capture all current fields. First use and recovery remain unverified.",
            ));
        }
    }
    match reasons.as_slice(){
        ["OPAQUE"]|["DNS_SCOPE"]|["AFM_ATTACHMENT_REVIEW","OPAQUE"]|
        ["AFM_ATTACHMENT_REVIEW","DNS_SCOPE","OPAQUE"]|["APM_BASELINE","OPAQUE"]|
        ["ACCESS_PROFILE_REVIEW","APM_BASELINE","OPAQUE"]=>{
            strict_example(&base,change,&objects).then(||advice(
                "PROVISIONING_CONTEXT",
             &format!("A synthetic {} model passed. Confirm actual provisioning and readable dependencies. Service behavior and rollback on the target remain unverified.",modules.join(" + ").to_uppercase()),
            ))
        }
        ["MONITOR_ZERO"]|["MONITOR_TIMING","MONITOR_ZERO"]|["POOL_PRIORITY_CAPACITY"]|
        ["RATE_MASK_SCOPE"]|["ASM_ASSOCIATION","LTM_POLICY_SCOPE"]|
        ["ASM_ASSOCIATION","ASM_LOG_REVIEW","LTM_POLICY_SCOPE"]|["ASM_DISABLED","LTM_POLICY_SCOPE"]=>{
            let (example,result)=service(change,&codes,&objects)?;
            strict_example(&base,&example,&objects).then_some(result)
        }
        _=>None,
    }
}
