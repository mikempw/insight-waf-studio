use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname lab.example.invalid }\n";
const V: &str = "17.5.1.6";
fn merge(base: &str, change: &str, release: &str) -> Value {
    verify_config("merge", base, change, "", release, 0, None, true)
}
fn pool(parent: &str, opts: &str, method: &str) -> String {
    format!("ltm node /Common/backend {{ address 192.0.2.61 {parent} }}\nltm pool /Common/web {{ members {{ /Common/backend:80 {{ address 192.0.2.61 {opts} }} }} load-balancing-mode {method} }}\n")
}
fn finding(r: &Value, code: &str) -> bool {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["code"] == code)
}

#[test]
fn administrative_parent_state_is_not_an_enabled_backend() {
    for off in [
        "state user-down",
        "session user-disabled",
        "session user-disabled state user-down",
    ] {
        let change = pool(off, "session user-enabled state user-up", "round-robin");
        let r = merge(BASE, &change, V);
        assert_eq!(r["status"], "PASS", "{r}");
        assert_eq!(r["rollback_gate"]["verified"], true);
        assert_eq!(r["change_report"]["decision"], "BLOCK");
        assert_eq!(r["change_report"]["pools"][0]["condition"], "NO_BACKEND");
        let other = merge(BASE, &change, "17.5.1.5");
        assert!(finding(&other, "UNMODELED_FIELD"));
    }
    let state = pool("state checking", "", "round-robin");
    assert_ne!(merge(BASE, &state, V)["status"], "PASS");
}

#[test]
fn connection_limits_have_unsigned_boundaries_and_unmodeled_values_are_held() {
    for n in ["0", "1", "65536", "4294967295"] {
        let text = pool("", &format!("connection-limit {n}"), "round-robin");
        assert_eq!(merge(BASE, &text, V)["status"], "PASS");
    }
    for n in ["-1", "4294967296"] {
        let text = pool("", &format!("connection-limit {n}"), "round-robin");
        let r = merge(BASE, &text, V);
        assert!(finding(&r, "MEMBER_CONNECTION_LIMIT"));
        assert_eq!(r["status"], "FAIL");
        assert_eq!(r["rollback_gate"]["verified"], false);
        assert!(!finding(
            &merge(BASE, &text, "17.5.1.5"),
            "MEMBER_CONNECTION_LIMIT"
        ));
    }
    let unknown = merge(
        BASE,
        &pool("", "connection-limit unknown", "round-robin"),
        V,
    );
    assert_ne!(unknown["status"], "PASS");
    assert!(!finding(&unknown, "MEMBER_CONNECTION_LIMIT"));
}

#[test]
fn weighted_node_limits_are_not_member_limits() {
    let method = "weighted-least-connections-node";
    for n in ["-1", "4294967296"] {
        let text = pool(
            &format!("connection-limit {n}"),
            "connection-limit 100",
            method,
        );
        let r = merge(BASE, &text, V);
        assert!(finding(&r, "NODE_CONNECTION_LIMIT"));
        assert_eq!(r["status"], "FAIL");
        assert_eq!(r["rollback_gate"]["verified"], false);
        assert!(!finding(
            &merge(BASE, &text, "17.5.1.5"),
            "NODE_CONNECTION_LIMIT"
        ));
    }
    for level in ["member", "node"] {
        let mode = format!("weighted-least-connections-{level}");
        let web = |member, node| pool(node, member, &mode);
        let limit = "connection-limit 100";
        let (yes, no) = if level == "node" {
            (web("", limit), web(limit, ""))
        } else {
            (web(limit, ""), web("", limit))
        };
        assert_eq!(merge(BASE, &yes, V)["status"], "PASS");
        let mismatch = merge(BASE, &no, V);
        assert_ne!(mismatch["status"], "PASS");
        assert!(finding(
            &mismatch,
            &format!("WEIGHTED_{}_LIMIT", level.to_ascii_uppercase())
        ));
    }
}
