//! Synthetic service edits and outages. No assumption about live counters,
//! existing sessions, admission, queue contents or post-failure convergence.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const CLIENT: &str =
    r#"{"source":"192.0.2.8","destination":"198.51.100.95","port":80,"protocol":"tcp"}"#;
const QUEUE: &str = "queue-on-connection-limit enabled queue-depth-limit 40 queue-time-limit 500";
const A: &str = "/Common/a:8080";
const B: &str = "/Common/b:8080";

fn service(options: &str, listener: &str) -> String {
    format!("ltm node /Common/a {{ address 192.0.2.51 connection-limit 100 }}
ltm node /Common/b {{ address 192.0.2.52 }}
ltm pool /Common/origin {{ members {{ {A} {{ priority-group 10 connection-limit 20 }} {B} {{ priority-group 5 connection-limit 20 }} }} min-active-members 1 monitor /Common/http {options} }}
ltm virtual /Common/front {{ destination /Common/198.51.100.95:80 ip-protocol tcp pool /Common/origin profiles {{ /Common/tcp {{ }} /Common/http {{ }} }} {listener} }}\n")
}
fn audit(base: &str, client: &str) -> Value {
    let tx = verify_with_flow(
        "audit",
        base,
        "",
        "",
        "17.5.1.6",
        0,
        None,
        true,
        Some(client),
    );
    assert_eq!(tx["flow"]["status"], "BASELINE", "{tx}");
    let trace = &tx["flow"]["before"];
    if let Some(limits) = trace.get("limits") {
        assert_eq!(tx["flow"]["review"], true);
        assert_eq!(limits["native_verified"], false);
        assert_eq!(limits["traffic_verified"], false);
        for key in [
            "queued",
            "active_connections",
            "selected_member",
            "retries_remaining",
        ] {
            assert!(limits.get(key).is_none());
        }
    }
    trace.clone()
}

#[test]
fn omitted_settings_are_not_disabled_or_zero_and_node_caps_are_separate() {
    let trace = audit(&service(QUEUE, ""), CLIENT);
    let limits = &trace["limits"];
    assert_eq!(limits["status"], "CONFIGURED");
    assert_eq!(limits["queue_on_connection_limit"], true);
    assert_eq!(limits["queue_depth_limit"], 40);
    assert_eq!(limits["queue_time_limit"], 500);
    assert!(limits["reselect_tries"].is_null());
    assert!(limits["service_down_immediate_action"].is_null());
    assert_eq!(
        limits["member_limits"],
        json!([
            {"member":A, "connection_limit":20,"node_connection_limit":100},
            {"member":B, "connection_limit":20,"node_connection_limit":null}
        ])
    );
    let text = service("", "")
        .replace(" connection-limit 100", "")
        .replace(" connection-limit 20", "");
    assert!(audit(&text, CLIENT).get("limits").is_none());
    let zero = service("queue-on-connection-limit disabled", "connection-limit 60")
        .replace("connection-limit 20", "connection-limit 0");
    let disabled = audit(&zero, CLIENT);
    assert_eq!(disabled["limits"]["virtual_connection_limit"], 60);
    assert_eq!(
        disabled["limits"]["member_limits"][1]["connection_limit"],
        0
    );
    let no_caps = audit(
        &text.replace(
            "monitor /Common/http",
            &format!("monitor /Common/http {QUEUE}"),
        ),
        CLIENT,
    );
    assert_eq!(no_caps["limits"]["member_limits"], json!([]));
    assert_eq!(no_caps["limits"]["status"], "UNRESOLVED");
    assert!(no_caps["limits"]["reason"]
        .as_str()
        .unwrap()
        .contains("positive connection limit"));
    for (settings, toggle, depth, time) in [
        ("queue-depth-limit 0", Value::Null, json!(0), Value::Null),
        ("queue-time-limit 0", Value::Null, Value::Null, json!(0)),
        (
            "queue-on-connection-limit disabled queue-depth-limit 40",
            json!(false),
            json!(40),
            Value::Null,
        ),
        (
            "queue-on-connection-limit enabled",
            json!(true),
            Value::Null,
            Value::Null,
        ),
    ] {
        let l = &audit(&service(settings, ""), CLIENT)["limits"];
        assert_eq!(l["status"], "CONFIGURED");
        assert_eq!(l["queue_on_connection_limit"], toggle);
        assert_eq!(l["queue_depth_limit"], depth);
        assert_eq!(l["queue_time_limit"], time);
    }
}

#[test]
fn a_member_outage_does_not_imply_queue_activation_or_a_live_retry() {
    let base = format!("net vlan /Common/back {{ tag 301 }}\nnet self /Common/backend {{ address 192.0.2.1/24 vlan /Common/back }}\n{}",
        service(&format!("{QUEUE} service-down-action reselect reselect-tries 2 slow-ramp-time 30"),
        "service-down-immediate-action reset"));
    let initial = audit(&base, CLIENT);
    let limits = &initial["limits"];
    assert_eq!(limits["status"], "CONFIGURED");
    assert_eq!(limits["service_down_action"], "reselect");
    assert_eq!(limits["service_down_immediate_action"], "reset");
    assert_eq!(limits["reselect_tries"], 2);
    assert_eq!(limits["slow_ramp_time"], 30);
    for (down, candidates, status) in [
        (json!([]), json!([A]), "MODELED"),
        (json!([A]), json!([B]), "MODELED"),
        (json!(["/Common/origin"]), json!([]), "NO_CANDIDATES"),
    ] {
        let mut request: Value = serde_json::from_str(CLIENT).unwrap();
        request["down"] = down;
        let trace = audit(&base, &request.to_string());
        assert_eq!(trace["limits"], *limits);
        assert_eq!(trace["resilience"]["status"], status, "{trace}");
        assert_eq!(
            trace["resilience"]["priority_after"]["active_members"],
            candidates
        );
        assert_eq!(trace["resilience"]["traffic_verified"], false);
    }
}

#[test]
fn a_positive_cap_can_be_on_one_node_or_member_but_not_only_the_listener() {
    let base = service(QUEUE, "connection-limit 60")
        .replace(" connection-limit 100", "")
        .replace(" connection-limit 20", "");
    let node = |n| {
        base.replace(
            "address 192.0.2.52",
            &format!("address 192.0.2.52 connection-limit {n}"),
        )
    };
    let member = |n| {
        base.replace(
            "priority-group 5",
            &format!("priority-group 5 connection-limit {n}"),
        )
    };
    for text in [&base, &node(0), &member(0)] {
        let t = audit(text, CLIENT);
        assert_eq!(t["limits"]["status"], "UNRESOLVED");
        assert!(t["limits"]["queue_on_connection_limit"].is_null());
        assert!(t["warnings"]
            .as_array()
            .unwrap()
            .contains(&t["limits"]["reason"]));
        let disabled = audit(&text.replace("enabled", "disabled"), CLIENT);
        assert_eq!(disabled["limits"]["status"], "CONFIGURED");
    }
    for (text, key) in [
        (node(20), "node_connection_limit"),
        (member(20), "connection_limit"),
    ] {
        let t = audit(&text, CLIENT);
        assert_eq!(t["priority"]["active_members"], json!([A]));
        let policy = &t["limits"];
        assert_eq!(policy["status"], "CONFIGURED");
        assert_eq!(policy["virtual_connection_limit"], 60);
        assert_eq!(policy["member_limits"][0]["member"], B);
        assert_eq!(policy["member_limits"][0][key], 20);
    }
}

#[test]
fn node_pool_and_member_edits_compare_the_selected_policy_and_its_actual_inverse() {
    let base = service(
        "slow-ramp-time 30 reselect-tries 2 service-down-action reselect",
        "",
    );
    for (subject, field, prior, changed, wrong) in [
        ("node /Common/a", "connection-limit", "100", "200", "150"),
        ("pool /Common/origin", "slow-ramp-time", "30", "50", "40"),
        ("pool /Common/origin", "reselect-tries", "2", "0", "1"),
        (
            "pool /Common/origin",
            "service-down-action",
            "reselect",
            "drop",
            "reset",
        ),
        ("pool /Common/origin", "members", "20", "40", "30"),
    ] {
        let modify = |value: &str| {
            let arg = if field == "members" {
                format!("modify {{ {A} {{ connection-limit {value} }} }}")
            } else {
                value.to_owned()
            };
            format!("modify ltm {subject} {field} {arg}")
        };
        for (undo, restored) in [(prior, true), (wrong, false)] {
            let tx = verify_with_flow(
                "transaction",
                &base,
                &modify(changed),
                "",
                "17.5.1.6",
                0,
                Some(&modify(undo)),
                true,
                Some(CLIENT),
            );
            let flow = &tx["flow"];
            assert_eq!(flow["status"], "CHANGED", "{field} {tx}");
            assert_eq!(flow["review"], true);
            assert_eq!(flow["changed_fields"], json!(["limits"]));
            assert_eq!(flow["before"]["members"], flow["after"]["members"]);
            assert_eq!(flow["rollback"]["matches_modeled_path"], restored);
            assert_eq!(tx["rollback_gate"]["verified"], restored);
        }
    }
}

#[test]
fn invalid_or_conflicting_values_never_suggest_a_policy_or_leak_input() {
    let base = service(QUEUE, "");
    let mut cases = vec![
        base.replace(
            "connection-limit 20",
            "connection-limit 20 connection-limit 30",
        ),
        base.replace("connection-limit 100", "connection-limit 4294967296"),
        base.replace("connection-limit 20", "connection-limit private_token"),
        service("", "service-down-immediate-action reselect"),
    ];
    for settings in [
        "reselect-tries 65536",
        "service-down-action private_token",
        "slow-ramp-time -1",
        "queue-time-limit -1",
        "queue-depth-limit 4294967296",
        "queue-on-connection-limit private_token",
        "queue-depth-limit 20 queue-depth-limit 20",
    ] {
        cases.push(service(settings, ""));
    }
    for text in cases {
        let t = audit(&text, CLIENT);
        let limits = &t["limits"];
        assert_eq!(limits["status"], "UNRESOLVED", "{text}");
        assert_eq!(limits["member_limits"], json!([]));
        assert!(limits["queue_on_connection_limit"].is_null());
        assert!(limits["service_down_action"].is_null());
        assert!(t["warnings"]
            .as_array()
            .unwrap()
            .contains(&limits["reason"]));
        assert!(!t.to_string().contains("private_token"));
    }
}

#[test]
fn a_matching_pool_assertion_cannot_mask_an_unexpected_limit_change() {
    let base = service("", "");
    let change = "modify ltm node /Common/a connection-limit 200";
    let suite = "source,destination,port,protocol,expected_pool\n192.0.2.8,198.51.100.95,80,tcp,/Common/origin\n";
    for (value, status, rollback) in [(100, "REVIEW", "RESTORED"), (150, "FAIL", "DIFFERENT")] {
        let undo = format!("modify ltm node /Common/a connection-limit {value}");
        let tx = bigip_offline::verify_requests(
            "transaction",
            &base,
            change,
            "",
            "17.5.1.6",
            0,
            Some(&undo),
            true,
            None,
            Some(suite),
        );
        let row = &tx["suite"]["cases"][0];
        assert_eq!(row["status"], status, "{tx}");
        assert_eq!(row["result"], "CHANGED");
        assert_eq!(row["pool_changed"], false);
        assert_eq!(row["changed_fields"], json!(["limits"]));
        assert_eq!(row["rollback"], rollback);
    }
}

#[test]
fn a_partial_queue_inverse_does_not_restore_the_original_connection_policy() {
    let base=service("queue-on-connection-limit disabled queue-depth-limit 20 queue-time-limit 300 slow-ramp-time 10 reselect-tries 1 service-down-action none","");
    let change=format!("modify ltm pool /Common/origin {QUEUE} slow-ramp-time 30 reselect-tries 2 service-down-action reselect");
    let undo="modify ltm pool /Common/origin queue-on-connection-limit disabled queue-depth-limit 20 queue-time-limit 300 slow-ramp-time 10 reselect-tries 1 service-down-action none";
    for (inverse, restored) in [
        (undo, true),
        (
            undo.strip_suffix(" service-down-action none").unwrap(),
            false,
        ),
    ] {
        let tx = verify_with_flow(
            "transaction",
            &base,
            &change,
            "",
            "17.5.1.6",
            0,
            Some(inverse),
            true,
            Some(CLIENT),
        );
        let flow = &tx["flow"];
        assert_eq!(flow["changed_fields"], json!(["limits"]), "{tx}");
        assert_eq!(flow["before"]["limits"]["queue_on_connection_limit"], false);
        assert_eq!(flow["after"]["limits"]["queue_on_connection_limit"], true);
        assert_eq!(flow["after"]["limits"]["queue_depth_limit"], 40);
        assert_eq!(flow["after"]["limits"]["queue_time_limit"], 500);
        let back = &flow["rollback"]["trace"]["limits"];
        assert_eq!(back["queue_depth_limit"], 20);
        assert_eq!(
            back["service_down_action"],
            if restored { "none" } else { "reselect" }
        );
        assert_eq!(flow["rollback"]["matches_modeled_path"], restored);
        assert_eq!(tx["rollback_gate"]["verified"], restored);
    }
}

#[test]
fn truncated_or_duplicate_members_never_supply_a_partial_limit_inventory() {
    for count in [128, 129] {
        let members = (1..=count)
            .map(|n| format!("/Common/192.0.2.{n}:80 {{ connection-limit {n} }} "))
            .collect::<String>();
        let text = format!("ltm pool /Common/p {{ members {{ {members}}} {QUEUE} }}
ltm virtual /Common/front {{ destination /Common/198.51.100.95:80 ip-protocol tcp pool /Common/p }}\n");
        let trace = audit(&text, CLIENT);
        let limits = &trace["limits"];
        if count == 128 {
            assert_eq!(limits["status"], "CONFIGURED");
            assert_eq!(limits["member_limits"].as_array().unwrap().len(), count);
        } else {
            assert_eq!(limits["status"], "UNRESOLVED");
            assert_eq!(limits["member_limits"], json!([]));
        }
    }
    let duplicate = service(QUEUE, "").replace(B, A);
    let trace = audit(&duplicate, CLIENT);
    assert_eq!(trace["limits"]["status"], "UNRESOLVED");
    assert_eq!(trace["limits"]["member_limits"], json!([]));
}

#[test]
fn only_the_selected_service_pool_supplies_its_limits() {
    let base = include_str!("../examples/flow.conf")
        .replace("\r\n", "\n")
        .replace("policies none", "policies { /Common/store-routes { } }")
        .replace("/Common/web {", "/Common/web { slow-ramp-time 5")
        .replace("/Common/payments {", "/Common/payments { slow-ramp-time 30");
    let probe = |url: &str| {
        json!({
            "source":"192.0.2.8", "destination":"198.51.100.10", "protocol":"tcp",
            "port":80, "hostname":"shop.example.invalid", "uri":url
        })
        .to_string()
    };
    let web = audit(&base, &probe("/shop"));
    let checkout = audit(&base, &probe("/checkout/confirm"));
    assert_eq!(web["pool"], "/Common/web");
    assert_eq!(web["limits"]["slow_ramp_time"], 5);
    assert_eq!(checkout["pool"], "/Common/payments");
    assert_eq!(checkout["limits"]["slow_ramp_time"], 30);
    let last = audit(
        &base.replace("pool /Common/web\n", "last-hop-pool /Common/web\n"),
        &probe("/shop"),
    );
    assert_eq!(last["outcome"], "NO_POOL");
    assert!(last.get("limits").is_none());
}
