//! Pool policy changes are reversible only when explicit prior values can
//! be replayed. No backend health, queue activity or live recovery is implied.
use bigip_offline::verify_config;
use serde_json::Value;

const VERSION: &str = "17.5.1.6";
const BASE: &str =
    "sys global-settings { hostname lab.example.invalid }\nsys provision ltm { level nominal }\n";
const NODES: &str =
    "ltm node /Common/east { address 192.0.2.21 }\nltm node /Common/west { address 192.0.2.22 }\n";
const SERVER:&str="ltm virtual /Common/store { destination /Common/198.51.100.34:80 ip-protocol tcp pool /Common/origin profiles { /Common/tcp { } /Common/http { } } service-down-immediate-action none }\n";
const SETTINGS: [(&str, &str, &str); 6] = [
    ("queue-depth-limit", "18", "45"),
    ("queue-on-connection-limit", "disabled", "enabled"),
    ("queue-time-limit", "280", "560"),
    ("reselect-tries", "1", "3"),
    ("service-down-action", "none", "reselect"),
    ("slow-ramp-time", "11", "35"),
];
fn pool(values: &str) -> String {
    format!("ltm pool /Common/origin {{ members {{ /Common/east:8080 {{ address 192.0.2.21 connection-limit 10 priority-group 20 }} /Common/west:8080 {{ address 192.0.2.22 connection-limit 10 priority-group 10 }} }} monitor /Common/http {values} }}\n")
}
fn settings(mask: usize, before: bool) -> String {
    SETTINGS
        .iter()
        .enumerate()
        .filter_map(|(i, (key, a, b))| {
            (mask & (1 << i) != 0).then(|| format!("{key} {}", if before { a } else { b }))
        })
        .collect::<Vec<_>>()
        .join(" ")
}
fn baseline() -> String {
    format!("{BASE}{NODES}{}{SERVER}", pool(&settings(63, true)))
}
fn edit(mode: &str, values: &str) -> String {
    if mode == "merge" {
        format!("ltm pool /Common/origin {{ {values} }}\n")
    } else {
        format!("modify ltm pool /Common/origin {values}\n")
    }
}
fn review(mode: &str, base: &str, change: &str, inverse: Option<&str>) -> Value {
    verify_config(mode, base, change, "", VERSION, 0, inverse, true)
}
fn passed(r: &Value) {
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["native_verified"], false);
}
fn held(r: &Value, code: &str) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert!(
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == code),
        "{code} absent from {r}"
    );
}

#[test]
fn all_nonempty_scalar_subsets_restore_the_populated_pool() {
    let base = baseline();
    for mode in ["merge", "transaction"] {
        for mask in 1..64 {
            let request = edit(mode, &settings(mask, false));
            let expected = edit("transaction", &settings(mask, true));
            let r = review(mode, &base, &request, None);
            passed(&r);
            assert_eq!(r["generated_rollback"]["script"], expected);
            let routes = r["changes"][0]["routing"].as_object().unwrap();
            assert_eq!(routes.len(), mask.count_ones() as usize);
            for (i, (key, old, new)) in SETTINGS.iter().enumerate() {
                if mask & (1 << i) == 0 {
                    continue;
                }
                assert_eq!(routes[*key]["before"], *old);
                assert_eq!(routes[*key]["after"], *new);
            }
            passed(&review(mode, &base, &request, Some(&expected)));
        }
    }
}
#[test]
fn reject_partial_restoration_wrong_target_and_omitted_before_images() {
    for mode in ["merge", "transaction"] {
        let request = edit(mode, &settings(63, false));
        for bit in 0..6 {
            let prior = settings(63 ^ (1 << bit), true);
            let partial = edit("transaction", &prior);
            let r = review(mode, &baseline(), &request, Some(&partial));
            held(&r, "ROLLBACK_INCOMPLETE");
            assert_eq!(r["manual_rollback"]["matches_baseline"], false);
            let incomplete = format!("{BASE}{NODES}{}{SERVER}", pool(&prior));
            let r = review(mode, &incomplete, &request, None);
            held(&r, "ROLLBACK_REQUIRED");
            assert!(r["generated_rollback"]["script"].is_null());
            let guessed = edit("transaction", &settings(63, true));
            held(
                &review(mode, &incomplete, &request, Some(&guessed)),
                "ROLLBACK_INCOMPLETE",
            );
        }
        let wrong =
            edit("transaction", &settings(63, true)).replace("/Common/origin", "/Common/elsewhere");
        held(
            &review(mode, &baseline(), &request, Some(&wrong)),
            "TRANSACTION",
        );
    }
}
#[test]
fn standalone_undo_must_release_the_last_hop_before_deleting_the_pool() {
    let listener = SERVER
        .replace(
            "pool /Common/origin",
            "pool none last-hop-pool /Common/origin",
        )
        .replace(" service-down-immediate-action none", "");
    let proposal = format!("{NODES}{}{listener}", pool("service-down-action none"));
    passed(&review("merge", BASE, &proposal, None));
    let undo="delete ltm pool /Common/origin\ndelete ltm virtual /Common/store\ndelete ltm node /Common/east\ndelete ltm node /Common/west\n";
    held(&review("merge", BASE, &proposal, Some(undo)), "TRANSACTION");
}
#[test]
fn arbitrary_inventory_values_are_never_used_as_recovery_commands() {
    for (key, old, new) in SETTINGS {
        let base = baseline().replace(&format!("{key} {old}"), &format!("{key} bogusSentinel"));
        let request = edit("transaction", &format!("{key} {new}"));
        let r = review("transaction", &base, &request, None);
        assert_ne!(r["status"], "PASS", "{r}");
        assert_eq!(r["rollback_gate"]["verified"], false);
        assert!(r["generated_rollback"]["script"].is_null());
        assert!(!r["changes"].to_string().contains("bogusSentinel"));
    }
}

#[test]
fn activation_and_immediate_actions_are_separate_explicit_choices() {
    let base = baseline();
    let undo="modify ltm pool /Common/origin service-down-action none\nmodify ltm virtual /Common/store service-down-immediate-action none\n";
    for mode in ["transaction", "merge"] {
        for pool_action in ["reselect", "drop", "reset"] {
            for virtual_action in ["drop", "reset"] {
                let mut change = edit(mode, &format!("service-down-action {pool_action}"));
                let action = format!("service-down-immediate-action {virtual_action}");
                if mode == "merge" {
                    change.push_str(&format!("ltm virtual /Common/store {{ {action} }}\n"));
                } else {
                    change.push_str(&format!("modify ltm virtual /Common/store {action}\n"));
                }
                let r = review(mode, &base, &change, None);
                passed(&r);
                assert_eq!(r["generated_rollback"]["script"], undo);
                passed(&review(mode, &base, &change, Some(undo)));
                held(
                    &review(mode, &base, &change, Some(undo.lines().next().unwrap())),
                    "ROLLBACK_INCOMPLETE",
                );
            }
        }
    }
}
#[test]
fn invalid_or_out_of_scope_queue_values_do_not_get_a_verified_inverse() {
    let base = baseline();
    for mode in ["merge", "transaction"] {
        for value in [
            "queue-on-connection-limit invalid",
            "queue-depth-limit -1",
            "queue-time-limit -1",
            "queue-depth-limit 4294967296",
            "queue-time-limit 4294967296",
            "slow-ramp-time 4294967296",
            "reselect-tries 65536",
            "service-down-action invalid",
        ] {
            let r = review(mode, &base, &edit(mode, value), None);
            assert_ne!(r["status"], "PASS", "{r}");
            assert_eq!(r["rollback_gate"]["verified"], false);
        }
        let change = edit(mode, &settings(7, false));
        for other in ["17.5.1.5", ""] {
            let r = verify_config(mode, &base, &change, "", other, 0, None, true);
            assert_ne!(r["status"], "PASS", "{r}");
            assert_eq!(r["rollback_gate"]["verified"], false);
        }
    }
}

#[test]
fn inverse_detaches_referenced_last_hop_before_removing_the_new_pool() {
    let base = baseline().replace(
        "pool /Common/origin profiles",
        "pool /Common/origin last-hop-pool none profiles",
    );
    let inverse =
        "modify ltm virtual /Common/store last-hop-pool none\ndelete ltm pool /Common/gateway\n";
    let wrong =
        "delete ltm pool /Common/gateway\nmodify ltm virtual /Common/store last-hop-pool none\n";
    for (mode,change) in [
  ("merge","ltm pool /Common/gateway { monitor /Common/tcp }\nltm virtual /Common/store { last-hop-pool /Common/gateway }\n"),
  ("transaction","create ltm pool gateway monitor tcp\nmodify ltm virtual store last-hop-pool gateway\n")
 ] {
   let report=review(mode,&base,change,None);
   passed(&report);
   assert_eq!(report["generated_rollback"]["script"],inverse);
   passed(&review(mode,&base,change,Some(inverse)));
   held(&review(mode,&base,change,Some(wrong)),"TRANSACTION");
 }
}
#[test]
fn malformed_edit_cannot_be_hidden_by_a_later_update_or_manual_undo() {
    let base = baseline();
    let edit_value = |v: &str| edit("transaction", v);
    let change = edit_value("queue-depth-limit 300");
    for (bad, code) in [
        ("queue-depth-limit 4294967296", "POOL_QUEUE_LIMIT"),
        ("queue-time-limit -1", "POOL_QUEUE_LIMIT"),
        ("queue-on-connection-limit invalid", "POOL_QUEUE_TOGGLE"),
        ("reselect-tries 65536", "POOL_RESELECT_LIMIT"),
        ("slow-ramp-time -1", "POOL_NUMBER"),
        ("service-down-action invalid", "POOL_DOWN_ACTION"),
    ] {
        let restore = edit_value(&settings(63, true));
        let invalid = format!("{}{restore}", edit_value(bad));
        for r in [
            review("transaction", &base, &invalid, None),
            review("transaction", &base, &change, Some(&invalid)),
        ] {
            held(&r, code);
            assert_eq!(r["status"], "FAIL");
        }
    }
}
#[test]
fn noncanonical_decimal_forms_and_unqualified_listener_shapes_are_held() {
    let base = baseline();
    for value in [
        "queue-depth-limit +5",
        "queue-time-limit +5",
        "slow-ramp-time +5",
        "reselect-tries +5",
    ] {
        let r = review("merge", &base, &edit("merge", value), None);
        assert_ne!(r["status"], "PASS");
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
    let tcp_only = base.replace("/Common/http { } ", "");
    let change = "modify ltm virtual /Common/store service-down-immediate-action reset";
    held(
        &review("transaction", &tcp_only, change, None),
        "HTTPS_OPTION_REVIEW",
    );
}

fn queued_inventory(node: u32, member: u32, queued: bool) -> String {
    let nodes = NODES.replace(
        "192.0.2.22 }",
        &format!("192.0.2.22 connection-limit {node} }}"),
    );
    let pool = pool(&settings(7, !queued))
        .replace("connection-limit 10", "connection-limit 0")
        .replace(
            "192.0.2.21 connection-limit 0",
            &format!("192.0.2.21 connection-limit {member}"),
        );
    format!("{BASE}{nodes}{pool}{SERVER}")
}

#[test]
fn one_positive_member_or_node_limit_is_enough_but_a_listener_limit_is_not() {
    let request = edit("transaction", "queue-on-connection-limit enabled");
    for (node, member) in [(18, 0), (0, 18), (8, 10)] {
        passed(&review(
            "transaction",
            &queued_inventory(node, member, false),
            &request,
            None,
        ));
    }
    for (before, after) in [
        ("ip-protocol tcp", "ip-protocol tcp"),
        ("ip-protocol tcp", "connection-limit 90 ip-protocol tcp"),
    ] {
        let base = queued_inventory(0, 0, false).replace(before, after);
        let r = review("transaction", &base, &request, None);
        held(&r, "POOL_QUEUE_MEMBERS");
        assert_eq!(r["forward_status"], "FAIL");
    }
    let empty = review(
        "merge",
        BASE,
        "ltm pool /Common/empty { queue-on-connection-limit enabled }",
        None,
    );
    held(&empty, "POOL_QUEUE_MEMBERS");
    let no_queue = review(
        "merge",
        BASE,
        "ltm pool /Common/empty { queue-on-connection-limit disabled }",
        None,
    );
    passed(&no_queue);
}
#[test]
fn clear_temporary_node_capacity_after_releasing_dependent_queues() {
    let before = queued_inventory(0, 0, false);
    let enable = "modify ltm pool /Common/origin queue-on-connection-limit enabled\n";
    let disable = enable.replace("enabled", "disabled");
    let set = "modify ltm node /Common/west connection-limit 17\n";
    let clear = set.replace("17", "0");
    let change = format!("{set}{enable}");
    let correct = format!("{disable}{clear}");
    let invalid = format!("{clear}{disable}");
    let r = review("transaction", &before, &change, None);
    passed(&r);
    assert_eq!(r["generated_rollback"]["script"], correct);
    passed(&review("transaction", &before, &change, Some(&correct)));
    held(
        &review("transaction", &before, &change, Some(&invalid)),
        "POOL_QUEUE_MEMBERS",
    );
    let existing = queued_inventory(17, 0, true);
    held(
        &review("transaction", &existing, &clear, None),
        "POOL_QUEUE_MEMBERS",
    );
    passed(&review(
        "transaction",
        &queued_inventory(17, 10, true),
        &clear,
        None,
    ));
}
#[test]
fn a_correct_final_graph_cannot_hide_an_invalid_standalone_inverse() {
    let base = queued_inventory(0, 0, false);
    let request = edit("transaction", "queue-depth-limit 40");
    let wrong="modify ltm pool /Common/origin queue-on-connection-limit enabled\nmodify ltm pool /Common/origin queue-on-connection-limit disabled queue-depth-limit 18\n";
    let r = review("transaction", &base, &request, Some(wrong));
    held(&r, "POOL_QUEUE_MEMBERS");
    assert_eq!(r["status"], "FAIL");
}

#[test]
fn overridden_queue_violations_are_reviews_and_valid_sequences_are_unchanged() {
    let base = queued_inventory(0, 0, false);
    let enable = edit("transaction", "queue-on-connection-limit enabled");
    let disable = edit("transaction", "queue-on-connection-limit disabled");
    let depth = edit("transaction", "queue-depth-limit 345");
    let set = "modify ltm node /Common/west connection-limit 25\n";
    let clear = set.replace("25", "0");
    let member = edit(
        "transaction",
        "members modify { /Common/east:8080 { connection-limit 15 } }",
    );
    let remove = member.replace("15", "0");
    for (wrong, right) in [
        (format!("{enable}{disable}{depth}"), depth.clone()),
        (format!("{enable}{set}"), format!("{set}{enable}")),
        (
            format!("{set}{enable}{clear}{disable}{depth}"),
            format!("{set}{enable}{disable}{clear}{depth}"),
        ),
        (format!("{enable}{member}"), format!("{member}{enable}")),
        (
            format!("{member}{enable}{remove}{disable}{depth}"),
            format!("{member}{enable}{disable}{remove}{depth}"),
        ),
    ] {
        let r = review("transaction", &base, &wrong, None);
        held(&r, "INTERMEDIATE_QUEUE");
        assert_eq!(r["status"], "REVIEW");
        passed(&review("transaction", &base, &right, None));
    }
    let already_limited = queued_inventory(1, 0, false);
    passed(&review(
        "transaction",
        &already_limited,
        &format!("{enable}{disable}{depth}"),
        None,
    ));
}
