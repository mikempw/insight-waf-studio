//! Candidate-only diagnostics for strict merge reviews. A missing dependency
//! is relative to the supplied baseline. No rule can predict acceptance.
use serde_json::{json, Value};
use std::collections::BTreeSet;

// Keep dependency failures ahead of profile warnings. For instance, an access
// profile can have both an invalid policy and an implicit logging default.
const CHECKS: &[(&str, &[&str])] = &[
    (
        "Check the referenced object and partition in the baseline",
        &[
            "UNRESOLVED",
            "WIDEIP_POOL_REFERENCE",
            "LINK_DATACENTER_REFERENCE",
            "DNS_PARENT",
            "ASM_ACTION_REFERENCE",
            "ASM_BINDING_REFERENCE",
            "ASM_LOG_REFERENCE",
            "AFM_RULE_LIST_REFERENCE",
            "AFM_POLICY_REFERENCE",
            "ACCESS_POLICY_REFERENCE",
            "ACCESS_LOG_REFERENCE",
            "AFM_SOURCE_LIST",
            "DEVICE_GROUP_MEMBER",
        ],
    ),
    (
        "Check the virtual server profiles and their required dependencies",
        &[
            "PERSIST_FALLBACK",
            "COOKIE_HTTP",
            "HTTP2_TLS_COMPATIBILITY",
            "FASTL4_CONFLICT",
            "ASM_WEBSECURITY",
            "ASM_HTTP_REQUIRED",
            "IRULE_HTTP_PROFILE",
            "ACCESS_HTTP_REQUIRED",
            "ACCESS_PROFILE_BINDING",
            "ASM_CONTROL_REQUIRED",
            "POLICY_EMPTY",
        ],
    ),
    (
        "Check pool member limits and monitors",
        &[
            "NODE_MEMBER_MONITOR",
            "WEIGHTED_MEMBER_LIMIT",
            "WEIGHTED_NODE_LIMIT",
        ],
    ),
    (
        "Check the address family, prefix and duplicate addresses",
        &["ADDRESS_CONFLICT", "SELF_ADDRESS", "SOURCE_PREFIX"],
    ),
    (
        "Check the object properties and required values",
        &[
            "WEBTOP_TYPE",
            "WEBTOP_PROPERTY",
            "LDAP_ADMIN_PASSWORD",
            "LDAP_POOL_SELECTION",
            "AVR_OFFBOX_TARGET",
            "ANALYTICS_TCP_PORT",
            "AFM_LIST_FORMAT",
            "LINK_DATACENTER",
            "LINK_ROUTER_ADDRESSES",
            "URL_SCHEDULE_OBJECT",
            "URL_CATEGORY_DISPLAY_NAME",
        ],
    ),
];

fn supported_mode(value: &str) -> bool {
    matches!(
        value,
        "round-robin" | "fastest-node" | "fastest-app-response" | "least-sessions"
    ) || matches!(
        value.rsplit_once('-'),
        Some((
            "observed"
                | "predictive"
                | "dynamic-ratio"
                | "ratio-least-connections"
                | "least-connections"
                | "ratio"
                | "weighted-least-connections",
            "node" | "member"
        ))
    )
}

// Recognize only scalar key/value pairs and balanced sublists. This prevents
// words in a member description or an unrelated nested list becoming fields.
fn pool_issue(code: &str, tokens: &[&str]) -> Option<&'static str> {
    let mut stack = Vec::new();
    let mut fields = tokens.iter().copied();
    let mut issue = None;
    while let Some(key) = fields.next() {
        if key == "}" {
            stack.pop()?;
            continue;
        }
        let value = fields.next()?;
        if key == "{" || value == "}" {
            return None;
        }
        if value == "{" {
            stack.push(key);
            continue;
        }
        issue = issue.or(match (code, stack.as_slice(), key) {
            ("MEMBER_FIELDS", ["members", _], "connection-limit")
                if value
                    .strip_prefix('-')
                    .unwrap_or(value)
                    .bytes()
                    .all(|c| c.is_ascii_digit())
                    && value != "-"
                    && value.parse::<u32>().is_err() =>
            {
                Some("Use a connection limit from 0 through 4294967295")
            }
            ("MEMBER_FIELDS", ["members", _], "state")
                if !matches!(value, "user-up" | "user-down" | "up" | "down" | "disabled" | "checking" | "unchecked") =>
            {
                Some("Check the pool member state against the supported values")
            }
            ("MEMBER_FIELDS", ["members", _], "session")
                if !matches!(
                    value,
                    "user-enabled" | "user-disabled" | "monitor-enabled" | "monitor-disabled"
                ) =>
            {
                Some("Check the pool member session against the supported values")
            }
            ("UNMODELED_FIELD", [], "load-balancing-mode") if !supported_mode(value) => {
                Some("Choose a supported load balancing method")
            }
            _ => None,
        });
    }
    if stack.is_empty() {
        issue
    } else {
        None
    }
}

fn property(finding: &Value, lines: &[&str]) -> Option<&'static str> {
    let code = finding.get("code")?.as_str()?;
    let object = finding.get("object")?.as_str()?;
    let line = usize::try_from(finding.get("line")?.as_u64()?)
        .ok()?
        .checked_sub(1)?;
    let body = lines
        .get(line)?
        .trim()
        .strip_prefix(object)?
        .strip_prefix([' ', '\t'])?
        .trim()
        .strip_prefix('{')?
        .strip_suffix('}')?;
    if body.contains(['"', '\'', '#', ';', '\\', '\r']) {
        return None;
    }
    let tokens: Vec<_> = body.split_ascii_whitespace().collect();
    if code == "OPAQUE"
        && object.starts_with("ltm profile web-security /")
        && tokens == ["defaults-from", "/Common/websecurity"]
    {
        return Some("Check for an existing default web security profile before creating another");
    }
    if !object.starts_with("ltm pool /") {
        return None;
    }
    pool_issue(code, &tokens)
}

fn review(finding: &&Value) -> bool {
    finding["source"] == "candidate" && finding["level"] == "REVIEW"
}

pub fn classify(tx: &Value, change: &str) -> Option<Value> {
    if tx["target_version"] != "17.5.1.6"
        || tx["mode"] != "merge"
        || tx["strict"] != true
        || tx["status"] != "REVIEW"
        || tx["native_verified"] != false
        || change.trim().is_empty()
    {
        return None;
    }
    let findings = tx.get("findings")?.as_array()?;
    let codes: BTreeSet<_> = findings
        .iter()
        .filter(review)
        .filter_map(|f| f.get("code")?.as_str())
        .collect();
    let risk = |code: &str, action: &str| json!({"prediction":"REJECTION_RISK","code":code,"action":action});
    for &(action, group) in CHECKS {
        if let Some(&code) = group.iter().find(|&&c| codes.contains(c)) {
            return Some(risk(code, action));
        }
    }
    if codes
        .iter()
        .any(|&c| matches!(c, "MEMBER_FIELDS" | "UNMODELED_FIELD" | "OPAQUE"))
    {
        let lines: Vec<_> = change.lines().collect();
        for f in findings.iter().filter(review) {
            if let Some(action) = property(f, &lines) {
                return Some(risk(f["code"].as_str()?, action));
            }
        }
    }
    if codes.contains("MONITOR_TIMING") && !codes.contains("MONITOR_ZERO") {
        return Some(json!({"prediction":"WARNING_RISK","code":"MONITOR_TIMING",
            "action":"Set a timeout longer than the monitor interval"}));
    }
    if codes.contains("ACCESS_LOG_DEFAULT") {
        return Some(
            json!({"prediction":"WARNING_RISK","code":"ACCESS_LOG_DEFAULT",
            "action":"Confirm the intended access logging profile"}),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(codes: &[&str]) -> Value {
        let findings: Vec<_> = codes
            .iter()
            .map(|c| {
                json!({"code":c,"level":"REVIEW",
            "source":"candidate","line":1,"object":"ltm pool /Blue/app"})
            })
            .collect();
        json!({"target_version":"17.5.1.6","mode":"merge","strict":true,
            "native_verified":false,"status":"REVIEW","findings":findings})
    }

    #[test]
    fn strict_candidate_only_and_no_positive_prediction() {
        let change = "ltm pool /Blue/app { monitor /Blue/unavailable }";
        let mut tx = report(&["UNRESOLVED"]);
        assert_eq!(
            classify(&tx, change).unwrap()["prediction"],
            "REJECTION_RISK"
        );
        for (key, value) in [
            ("status", json!("PASS")),
            ("status", json!("FAIL")),
            ("target_version", json!("17.5.1.5")),
            ("mode", json!("transaction")),
            ("strict", json!(false)),
            ("native_verified", json!(true)),
        ] {
            let mut other = tx.clone();
            other[key] = value;
            assert_eq!(classify(&other, change), None);
        }
        tx["findings"][0]["source"] = json!("baseline");
        assert_eq!(classify(&tx, change), None);
        assert_eq!(
            classify(&report(&["OPAQUE", "ROLLBACK_REQUIRED"]), change),
            None
        );
        assert_eq!(classify(&Value::Null, change), None);
    }

    #[test]
    fn reject_before_warning_and_distinguish_zero_timing() {
        let change = "apm profile access /Blue/login { access-policy /Blue/entry }";
        assert_eq!(
            classify(&report(&["ACCESS_LOG_DEFAULT"]), change).unwrap()["prediction"],
            "WARNING_RISK"
        );
        let both = report(&["ACCESS_LOG_DEFAULT", "ACCESS_POLICY_REFERENCE"]);
        let result = classify(&both, change).unwrap();
        assert_eq!(result["code"], "ACCESS_POLICY_REFERENCE");
        assert_eq!(result["prediction"], "REJECTION_RISK");
        let monitor = "ltm monitor tcp /Blue/ready { interval 9 timeout 8 }";
        assert_eq!(
            classify(&report(&["MONITOR_TIMING"]), monitor).unwrap()["prediction"],
            "WARNING_RISK"
        );
        assert!(classify(&report(&["MONITOR_ZERO", "MONITOR_TIMING"]), monitor).is_none());
    }

    #[test]
    fn pool_fields_are_scoped_to_member_and_preserve_supported_values() {
        let tx = report(&["MEMBER_FIELDS"]);
        let risk = |field: &str| {
            classify(
                &tx,
                &format!("ltm pool /Blue/app {{ members {{ /Blue/n:80 {{ {field} }} }} }}"),
            )
        };
        for field in [
            "connection-limit -7",
            "connection-limit 4294967296",
            "state invalid",
            "session invalid",
        ] {
            assert_eq!(risk(field).unwrap()["prediction"], "REJECTION_RISK");
        }
        for field in [
            "connection-limit 0",
            "connection-limit 4294967295",
            "state user-down",
            "session monitor-enabled",
            "description state",
            "description \"session invalid\"",
            "other { state unknown }",
            "extra value",
        ] {
            assert_eq!(risk(field), None);
        }
        let broken = "ltm pool /Blue/app { members { /Blue/n:80 { state unknown } }";
        assert!(classify(&tx, broken).is_none());
        assert!(classify(&tx, "ltm pool /Blue/app { state unknown }").is_none());
    }

    #[test]
    fn avoid_guessing_from_opaque_or_unrelated_fields() {
        let tx = report(&["UNMODELED_FIELD"]);
        for mode in [
            "weighted-least-connections-member",
            "observed-node",
            "least-sessions",
            "ratio-least-connections-node",
            "fastest-app-response",
        ] {
            let text =
                format!("ltm pool /Blue/app {{ load-balancing-mode {mode} unsupported yes }}");
            assert!(classify(&tx, &text).is_none());
        }
        let text = "ltm pool /Blue/app { load-balancing-mode unknown-mode }";
        assert_eq!(classify(&tx, text).unwrap()["code"], "UNMODELED_FIELD");
        assert!(classify(&tx, &text.replace("/Blue/app", "/Blue/other")).is_none());
        let mut opaque = report(&["OPAQUE"]);
        opaque["findings"][0]["object"] = json!("ltm profile web-security /Blue/protection");
        let text =
            "ltm profile web-security /Blue/protection { defaults-from /Common/websecurity }";
        assert_eq!(classify(&opaque, text).unwrap()["code"], "OPAQUE");
        assert!(classify(&opaque, &text.replace("websecurity", "different")).is_none());
    }
}
