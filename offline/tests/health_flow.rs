//! Synthetic checks of configured thresholds, not member health or timing.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const CLIENT: &str = r#"{"source":"192.0.2.8","destination":"198.51.100.95","port":80,"protocol":"tcp","hostname":"example.invalid","uri":"/shop"}"#;
const A: &str = "/Common/a:8080";
const B: &str = "/Common/b:8080";
const C: &str = "/Common/c:8080";
const WEB: &str = "/Common/http";
const AND: &str = "/Common/http and /Common/tcp";
const MIN: &str = "min 1 of { /Common/http /Common/tcp }";
const PARENT: &str =
    "ltm monitor http /Common/parent { defaults-from /Common/http interval 5 timeout 16 }\n";
const CHILD: &str =
    "ltm monitor http /Common/child { defaults-from /Common/parent interval 10 timeout 31 }\n";

fn service(check: &str) -> String {
    let monitor = if check.is_empty() {
        String::new()
    } else {
        format!(" monitor {check}")
    };
    format!("ltm node /Common/a {{ address 192.0.2.51 }}
ltm node /Common/b {{ address 192.0.2.52 }}
ltm node /Common/c {{ address 192.0.2.53 }}
ltm pool /Common/origin {{ members {{ {A} {{ address 192.0.2.51 priority-group 10 }} {B} {{ address 192.0.2.52 priority-group 10 }} {C} {{ address 192.0.2.53 priority-group 5 }} }} min-active-members 1{monitor} }}
ltm virtual /Common/front {{ destination /Common/198.51.100.95:80 ip-protocol tcp pool /Common/origin profiles {{ /Common/tcp {{ }} /Common/http {{ }} }} }}\n")
}
fn inspect(text: &str) -> Value {
    let r = verify_with_flow(
        "audit",
        text,
        "",
        "",
        "17.5.1.6",
        0,
        None,
        true,
        Some(CLIENT),
    );
    assert_eq!(r["flow"]["status"], "BASELINE", "{r}");
    let t = &r["flow"]["before"];
    let h = &t["health"];
    for key in ["health_verified", "traffic_verified", "native_verified"] {
        assert_eq!(h[key], false, "{t}");
    }
    assert!(h.get("live_state").is_none() && t.get("selected_member").is_none());
    t.clone()
}
fn held(text: &str) {
    let t = inspect(text);
    let h = &t["health"];
    assert_eq!(h["status"], "UNRESOLVED", "{text}");
    assert_eq!(h["monitors"], json!([]));
    assert_eq!(h["definitions"], json!({}));
    for key in ["mode", "required", "tolerated_failures", "failover"] {
        assert_eq!(h.get(key), Some(&Value::Null));
    }
    assert!(t["warnings"].as_array().unwrap().contains(&h["reason"]));
}

#[test]
fn counts_are_per_member_and_the_outage_never_changes_the_main_trace() {
    for (expression, mode, required, tolerated) in [
        (WEB, "SINGLE", 1, 0),
        (AND, "AND", 2, 0),
        (MIN, "MIN", 1, 1),
        (
            "min 2 of { /Common/http /Common/tcp /Common/https }",
            "MIN",
            2,
            1,
        ),
        (
            "/Common/http and /Common/tcp and /Common/https",
            "AND",
            3,
            0,
        ),
    ] {
        let t = inspect(&service(expression));
        let h = &t["health"];
        assert_eq!(h["status"], "MODELED");
        assert_eq!(h["mode"], mode);
        assert_eq!(
            h["monitors"].as_array().unwrap().len(),
            required + tolerated
        );
        assert_eq!(h["required"], required);
        assert_eq!(h["tolerated_failures"], tolerated);
        assert_eq!(t["priority"]["active_members"], json!([A, B]));
        let outage = &h["failover"];
        assert_eq!(outage["status"], "MODELED");
        assert_eq!(outage["failed_group"], 10);
        assert_eq!(outage["down_members"], json!([A, B]));
        assert_eq!(outage["active_groups"], json!([5]));
        assert_eq!(outage["active_members"], json!([C]));
        assert_eq!(outage["threshold_met"], true);
        assert!(!outage.to_string().contains("seconds"));
    }
}

#[test]
fn missing_ambiguous_or_repeated_checks_do_not_create_votes() {
    for expression in [
        "default",
        "/Common/missing",
        "/Common/http and /Common/http",
        "/Common/http and none",
        "/Common/http and",
        "/Common/http or /Common/tcp",
        "http and tcp",
        "min 0 of { /Common/tcp }",
        "min -1 of { /Common/tcp }",
        "min 3 of { /Common/http /Common/tcp }",
        "min 2 of { /Common/tcp /Common/tcp }",
        "min 1 of { /Common/tcp /Common/missing }",
        "min 1 of { /Common/tcp { } }",
        "min 1 of { }",
        "/Common/http monitor /Common/tcp",
    ] {
        held(&service(expression));
    }
    for (expression, status) in [("", "OMITTED"), ("none", "DISABLED")] {
        let t = inspect(&service(expression));
        assert_eq!(t["health"]["status"], status);
        assert!(t["health"]["required"].is_null());
        assert!(t["health"]["failover"].is_null());
    }
}

#[test]
fn minimum_syntax_is_not_lost_when_the_parser_normalizes_reference_lists() {
    // Validation accepted adjacent paths and a one-entry list. Rejected
    // spellings can yield identical parsed paths, so retain the syntax gate.
    let adjacent = inspect(&service(MIN));
    assert_eq!(adjacent["health"]["required"], 1);
    let single = inspect(&service("min 1 of { /Common/http }"));
    assert_eq!(single["health"]["mode"], "MIN");
    assert_eq!(single["health"]["tolerated_failures"], 0);
    for (expr, hint) in [
        (
            "min 1 of { /Common/http and /Common/tcp }",
            "separated by spaces",
        ),
        ("min 1 { /Common/http /Common/tcp }", "Add of"),
    ] {
        held(&service(expr));
        let h = &inspect(&service(expr))["health"];
        assert!(h["reason"].as_str().unwrap().contains(hint));
    }
}

#[test]
fn accepted_short_names_and_duplicates_do_not_prove_distinct_effective_checks() {
    for expression in [
        "http and tcp",
        "/Common/http and http",
        "/Common/http and /Common/http",
        "min 2 of { /Common/http /Common/tcp /Common/http }",
        "min 2 of { /Common/http /Common/http }",
        "default",
    ] {
        held(&service(expression));
    }
}

#[test]
fn the_entire_expression_must_fit_within_the_monitor_and_inheritance_limits() {
    let names: Vec<_> = (0..33).map(|i| format!("/Common/probe{i}")).collect();
    let all: String = names
        .iter()
        .map(|name| format!("ltm monitor http {name} {{ defaults-from /Common/http }}\n"))
        .collect();
    let text = |limit| {
        format!(
            "{all}{}",
            service(&format!("min 30 of {{ {} }}", names[..limit].join(" ")))
        )
    };
    let t = inspect(&text(32));
    assert_eq!(t["health"]["required"], 30);
    assert_eq!(t["health"]["tolerated_failures"], 2);
    held(&text(33));
    let mut chain = String::new();
    let mut parent = WEB;
    for name in names.iter().take(9) {
        chain.push_str(&format!(
            "ltm monitor http {name} {{ defaults-from {parent} }}\n"
        ));
        parent = name;
    }
    let t = inspect(&format!("{chain}{}", service(&names[7])));
    assert_eq!(t["health"]["required"], 1);
    held(&format!("{chain}{}", service(&names[8])));
}

#[test]
fn a_member_or_node_override_cannot_be_silently_ignored() {
    for field in ["none", "/Common/tcp", MIN, "/Common/missing"] {
        held(&service(AND).replacen(
            "priority-group 10",
            &format!("priority-group 10 monitor {field}"),
            1,
        ));
        held(&service(AND).replacen("192.0.2.51 }", &format!("192.0.2.51 monitor {field} }}"), 1));
    }
}

#[test]
fn inherited_monitors_resolve_by_name_and_type_without_echoing_payloads() {
    let svc = service("/Common/child and /Common/tcp");
    for text in [
        format!("{PARENT}{CHILD}{svc}"),
        format!("{svc}{CHILD}{PARENT}"),
    ] {
        let t = inspect(&text);
        let h = &t["health"];
        assert_eq!(h["required"], 2);
        assert_eq!(
            h["definitions"]["/Common/child"]["parent"],
            "/Common/parent"
        );
        assert_eq!(h["definitions"]["/Common/parent"]["interval"], 5);
    }
    for bad in [
        String::new(),
        PARENT.replace("/Common/http", "/Common/child"),
        PARENT.replace("/Common/http", "/Common/tcp"),
        PARENT.replace("timeout 16", "timeout 1"),
        PARENT.replace("interval 5", "interval 0"),
        PARENT.replace("interval 5", "interval 5 interval 5"),
        PARENT.replace("monitor http", "monitor tcp"),
        format!("{PARENT}ltm monitor tcp /Common/parent {{ defaults-from /Common/tcp }}\n"),
        format!("{PARENT}ltm monitor tcp /Common/http {{ defaults-from /Common/tcp }}\n"),
        PARENT.replace("timeout 16", "timeout 16 send private_payload"),
    ] {
        let candidate = format!("{bad}{CHILD}{svc}");
        held(&candidate);
        assert!(!inspect(&candidate).to_string().contains("private_payload"));
    }
}

#[test]
fn disabled_or_insufficient_members_distinguish_no_survivors_from_unknown() {
    let t = inspect(
        &service(AND).replace("priority-group 5", "priority-group 5 session user-disabled"),
    );
    let outcome = &t["health"]["failover"];
    assert_eq!(outcome["status"], "NO_CANDIDATES");
    assert_eq!(outcome["active_members"], json!([]));
    assert_eq!(outcome["threshold_met"], false);
    let t = inspect(&service(AND).replace("min-active-members 1", "min-active-members 2"));
    assert_eq!(t["health"]["failover"]["active_members"], json!([C]));
    assert_eq!(t["health"]["failover"]["threshold_met"], false);
    for s in [
        service(AND).replace("priority-group 5", "priority-group invalid"),
        service(AND).replace("min-active-members 1", "min-active-members 0"),
        service(AND).replace("min-active-members 1", "min-active-members 4"),
        service(AND).replace("min-active-members 1", "min-up-members 1"),
    ] {
        let t = inspect(&s);
        assert!(t["health"]["failover"].is_null());
    }
}

#[test]
fn explicit_member_outages_exclude_the_independent_group_hypothesis() {
    let connected="net vlan /Common/backend { tag 301 }\nnet self /Common/back { address 192.0.2.1/24 vlan /Common/backend }\n";
    let mut request: Value = serde_json::from_str(CLIENT).unwrap();
    request["down"] = json!([A]);
    for (expression, status) in [
        (AND, "MODELED"),
        (MIN, "MODELED"),
        ("min 1 of { /Common/http /Common/unknown }", "UNRESOLVED"),
    ] {
        let base = format!("{connected}{}", service(expression));
        let r = verify_with_flow(
            "audit",
            &base,
            "",
            "",
            "17.5.1.6",
            0,
            None,
            true,
            Some(&request.to_string()),
        );
        let t = &r["flow"]["before"];
        assert!(t["health"]["failover"].is_null());
        assert_eq!(t["resilience"]["status"], status);
        if status == "MODELED" {
            assert_eq!(
                t["resilience"]["priority_after"]["active_members"],
                json!([B])
            );
        }
    }
}

#[test]
fn rejected_monitor_syntax_in_a_transaction_has_no_candidate_traffic_trace() {
    let base = service(WEB);
    for expr in [
        "min 1 { /Common/http /Common/tcp }",
        "min 1 of { /Common/http and /Common/tcp }",
    ] {
        let change = format!("modify ltm pool /Common/origin monitor {expr}");
        let r = verify_with_flow(
            "transaction",
            &base,
            &change,
            "",
            "17.5.1.6",
            0,
            None,
            true,
            Some(CLIENT),
        );
        assert_eq!(r["forward_status"], "FAIL", "{expr}");
        assert_eq!(r["flow"]["status"], "NOT_RUN");
        assert!(r["flow"]["after"].is_null());
        assert_eq!(r["flow"]["before"]["health"]["monitors"], json!([WEB]));
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
}

#[test]
fn changing_only_the_quorum_or_its_parent_changes_the_modeled_path() {
    let edit = "modify ltm pool /Common/origin monitor min 1 of { /Common/http /Common/tcp }";
    for (undo, restored) in [
        (
            "modify ltm pool /Common/origin monitor /Common/http and /Common/tcp",
            true,
        ),
        ("modify ltm pool /Common/origin monitor /Common/http", false),
    ] {
        let r = verify_with_flow(
            "transaction",
            &service(AND),
            edit,
            "",
            "17.5.1.6",
            0,
            Some(undo),
            true,
            Some(CLIENT),
        );
        let flow = &r["flow"];
        assert_eq!(flow["changed_fields"], json!(["health"]), "{r}");
        assert_eq!(flow["before"]["health"]["required"], 2);
        assert_eq!(flow["after"]["health"]["required"], 1);
        assert_eq!(flow["rollback"]["matches_modeled_path"], restored);
        if !restored {
            assert_eq!(r["rollback_gate"]["verified"], false);
        }
    }
    let base = format!("{PARENT}{CHILD}{}", service("/Common/child"));
    let r = verify_with_flow(
        "merge",
        &base,
        &PARENT.replace("timeout 16", "timeout 21"),
        "",
        "17.5.1.6",
        0,
        None,
        true,
        Some(CLIENT),
    );
    assert_eq!(r["flow"]["changed_fields"], json!(["health"]));
}
