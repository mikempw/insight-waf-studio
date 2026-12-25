//! Monitor dependencies must survive until the last consumer is restored.
use bigip_offline::verify_config;
use serde_json::Value;
const TARGET: &str = "17.5.1.6";
const BASE: &str =
    "sys global-settings { hostname lab.example.invalid }\nsys provision ltm { level nominal }\n";
const HTTP: &str =
    "ltm monitor http /Common/a_http { defaults-from /Common/http interval 5 timeout 16 }\n";
const CHILD: &str =
    "ltm monitor http /Common/z_child { defaults-from /Common/a_http interval 10 timeout 31 }\n";
const TCP: &str =
    "ltm monitor tcp /Common/b_tcp { defaults-from /Common/tcp interval 5 timeout 16 }\n";
const DROP_HTTP: &str = "delete ltm monitor http /Common/a_http\n";
const DROP_CHILD: &str = "delete ltm monitor http /Common/z_child\n";
const DROP_TCP: &str = "delete ltm monitor tcp /Common/b_tcp\n";
const DROP_POOL: &str = "delete ltm pool /Common/p\n";
fn pool(expr: &str) -> String {
    format!("ltm pool /Common/p {{ monitor {expr} }}\n")
}
fn review(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", TARGET, 0, undo, true)
}
fn has(report: &Value, code: &str) -> bool {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == code)
}
fn passed(report: &Value) {
    assert_eq!(report["status"], "PASS", "{report}");
    assert_eq!(report["rollback_gate"]["verified"], true);
    assert_eq!(report["native_verified"], false);
}
fn bad_inverse(base: &str, change: &str, undo: &str) {
    let r = review(base, change, Some(undo));
    assert_eq!(r["status"], "FAIL", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert!(has(&r, "TRANSACTION"), "{r}");
}
#[test]
fn monitor_consumers_before_monitor_and_child_before_parent() {
    for expr in [
        "/Common/z_child and /Common/b_tcp",
        "min 1 of { /Common/z_child /Common/b_tcp }",
    ] {
        let change = format!("{CHILD}{HTTP}{TCP}{}", pool(expr));
        let report = review(BASE, &change, None);
        passed(&report);
        let undo = report["generated_rollback"]["script"].as_str().unwrap();
        assert!(undo.starts_with(DROP_POOL));
        assert!(undo.find(DROP_CHILD).unwrap() < undo.find(DROP_HTTP).unwrap());
        passed(&review(BASE, &change, Some(undo)));
        bad_inverse(
            BASE,
            &change,
            &format!("{DROP_TCP}{DROP_POOL}{DROP_CHILD}{DROP_HTTP}"),
        );
        bad_inverse(
            BASE,
            &change,
            &format!("{DROP_POOL}{DROP_HTTP}{DROP_CHILD}{DROP_TCP}"),
        );
    }
}
#[test]
fn existing_pool_restored_before_temporary_checks_removed() {
    let base = format!("{BASE}{}", pool("/Common/http"));
    let change = format!(
        "{HTTP}{TCP}{}",
        pool("min 1 of { /Common/a_http /Common/b_tcp }")
    );
    let restore = "modify ltm pool /Common/p monitor /Common/http\n";
    let r = review(&base, &change, None);
    passed(&r);
    assert!(r["generated_rollback"]["script"]
        .as_str()
        .unwrap()
        .starts_with(restore));
    bad_inverse(&base, &change, &format!("{DROP_TCP}{restore}{DROP_HTTP}"));
    let wrong = format!("modify ltm pool /Common/p monitor /Common/tcp\n{DROP_HTTP}{DROP_TCP}");
    let r = review(&base, &change, Some(&wrong));
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert_eq!(r["manual_rollback"]["matches_baseline"], false);
}
#[test]
fn no_ambiguous_or_stock_monitor_deletion() {
    for name in ["/Common/a_http", "/Common/http"] {
        let change = format!("{HTTP}{}{}", TCP.replace("/Common/b_tcp", name), pool(name));
        let r = review(BASE, &change, None);
        assert!(has(&r, "MONITOR_AMBIGUOUS"), "{r}");
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
}
#[test]
fn unsupported_parent_chain_never_produces_strict_approval() {
    for parent in ["/Common/z_child", "/Common/b_tcp", "/Common/absent"] {
        let change = format!(
            "{TCP}{}{}",
            CHILD.replace("/Common/a_http", parent),
            pool("/Common/z_child")
        );
        let report = review(BASE, &change, None);
        assert_ne!(report["status"], "PASS");
        assert_eq!(report["rollback_gate"]["verified"], false);
    }
}

#[test]
fn merge_quorum_spelling_and_list_operators_are_not_interchangeable() {
    for expr in [
        "min 1 of { /Common/http /Common/tcp }",
        "min 2 of { /Common/http /Common/http }",
        "/Common/http and /Common/tcp",
    ] {
        passed(&review(BASE, &pool(expr), None));
    }
    for expr in [
        "min 1 of { /Common/http and /Common/tcp }",
        "min 1 { /Common/http /Common/tcp }",
        "/Common/http or /Common/tcp",
    ] {
        let r = review(BASE, &pool(expr), None);
        assert_eq!(r["status"], "FAIL", "{r}");
        assert!(has(&r, "MONITOR_EXPR"));
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
}
#[test]
fn member_override_is_a_real_edge_and_cannot_disappear_first() {
    const NODE: &str = "ltm node /Common/backend { address 192.0.2.19 }\n";
    let base = format!("{BASE}{NODE}");
    let member = |expr: &str| {
        format!("ltm pool /Common/p {{ members {{ /Common/backend:8443 {{ address 192.0.2.19 priority-group 9 monitor {expr} }} }} monitor /Common/http }}\n")
    };
    for expr in ["/Common/b_tcp", "min 1 of { /Common/b_tcp /Common/tcp }"] {
        let change = format!("{TCP}{}", member(expr));
        passed(&review(&base, &change, None));
        bad_inverse(&base, &change, &format!("{DROP_TCP}{DROP_POOL}"));
        let r = review(&base, &member(expr), None);
        assert!(has(&r, "UNRESOLVED"));
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
    for expr in ["none", "/Common/tcp"] {
        passed(&review(&base, &member(expr), None));
    }
    let r = review(
        &base,
        &member("min 1 of { /Common/tcp and /Common/http }"),
        None,
    );
    assert!(has(&r, "MONITOR_EXPR"));
    assert_eq!(r["status"], "FAIL");
    let old = format!("{base}{}", member("/Common/tcp"));
    let r = review(&old, &member("none"), None);
    assert_eq!(
        r["rollback_gate"]["verified"], false,
        "Do not assume how to restore old member settings"
    );
}
#[test]
fn service_monitor_on_node_needs_a_port() {
    for (defs, name) in [("", "/Common/tcp"), (TCP, "/Common/b_tcp")] {
        let change =
            format!("{defs}ltm node /Common/backend {{ address 192.0.2.19 monitor {name} }}\n");
        let r = review(BASE, &change, None);
        assert!(has(&r, "NODE_MEMBER_MONITOR"));
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
}

#[test]
fn generated_inverse_uses_adjacent_quorum_names_in_real_target_spelling() {
    let expr = "min 1 of { /Common/http /Common/tcp }";
    let change = "modify ltm pool /Common/p monitor http";
    let base = format!("{BASE}{}", pool(expr));
    let undo = format!("modify ltm pool /Common/p monitor {expr}\n");
    for manual in [None, Some(undo.as_str())] {
        let r = verify_config("transaction", &base, change, "", TARGET, 0, manual, true);
        passed(&r);
        assert_eq!(r["generated_rollback"]["script"], undo);
    }
    for malformed in [
        "min 1 of { /Common/http and /Common/tcp }",
        "min 1 { /Common/http /Common/tcp }",
    ] {
        let wrong = format!("modify ltm pool /Common/p monitor {malformed}\n");
        let r = verify_config(
            "transaction",
            &base,
            change,
            "",
            TARGET,
            0,
            Some(&wrong),
            true,
        );
        assert_eq!(r["status"], "FAIL", "{r}");
        assert!(has(&r, "MONITOR_EXPR"));
        assert_eq!(r["rollback_gate"]["verified"], false);
        let invalid_base = format!("{BASE}{}", pool(malformed));
        let r = verify_config(
            "transaction",
            &invalid_base,
            change,
            "",
            TARGET,
            0,
            None,
            true,
        );
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
}
#[test]
fn initial_reference_rejection_and_overwritten_reference_review_are_distinct() {
    let base = format!("{BASE}{}", pool("/Common/http"));
    for (expr, code) in [
        ("min 2 of { /Common/http and /Common/tcp }", "MONITOR_EXPR"),
        ("min 1 of { /Common/http /Common/missing }", "UNRESOLVED"),
    ] {
        let prefix = format!("modify ltm pool /Common/p monitor {expr}\n");
        let r = verify_config("transaction", &base, &prefix, "", TARGET, 0, None, true);
        assert!(has(&r, code));
        assert_eq!(r["rollback_gate"]["verified"], false);
        for final_value in [
            "/Common/http",
            "/Common/tcp",
            "min 2 of { /Common/http /Common/tcp }",
        ] {
            let change = format!("{prefix}modify ltm pool /Common/p monitor {final_value}\n");
            let r = verify_config("transaction", &base, &change, "", TARGET, 0, None, true);
            assert_eq!(r["status"], "REVIEW", "{r}");
            assert!(has(&r, "INTERMEDIATE_REFERENCE"));
            assert_eq!(r["rollback_gate"]["verified"], false);
        }
    }
    for expr in [
        "min 2 { /Common/http /Common/tcp }",
        "min 3 of { /Common/http /Common/tcp }",
    ] {
        let bad=format!("modify ltm pool /Common/p monitor {expr}\nmodify ltm pool /Common/p monitor /Common/http\n");
        let r = verify_config("transaction", &base, &bad, "", TARGET, 0, None, true);
        assert!(has(&r, "TRANSACTION"));
        assert_eq!(r["status"], "FAIL");
    }
}
#[test]
fn ambiguous_existing_names_cannot_be_silently_resolved() {
    let base = format!(
        "{BASE}{HTTP}{}",
        TCP.replace("/Common/b_tcp", "/Common/a_http")
    );
    let r = review(&base, &pool("/Common/a_http"), None);
    assert!(has(&r, "MONITOR_AMBIGUOUS"), "{r}");
    assert_eq!(r["rollback_gate"]["verified"], false);
}

#[test]
fn supplied_restore_cannot_certify_an_unresolved_monitor() {
    let base = format!("{BASE}{}", pool("/Common/http"));
    let edit = "modify ltm pool /Common/p monitor min 1 of { /Common/http /Common/missing }";
    let undo = "modify ltm pool /Common/p monitor /Common/http";
    let r = verify_config("transaction", &base, edit, "", TARGET, 0, Some(undo), true);
    assert_eq!(r["forward_status"], "REVIEW");
    assert_eq!(r["manual_rollback"]["matches_baseline"], true);
    assert_eq!(r["rollback_gate"]["source"], "supplied");
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert_eq!(r["rollback_gate"]["status"], "BLOCKED");
    assert_eq!(r["change_report"]["decision"], "BLOCK");
    assert!(has(&r, "UNRESOLVED") && has(&r, "ROLLBACK_REQUIRED"));
}
