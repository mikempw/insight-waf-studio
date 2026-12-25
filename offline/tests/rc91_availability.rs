use bigip_offline::dispatch;
use serde_json::{json, Value};

// Populated services model separate edits. Paired appliance trials stage
// both the setup and edit in one transaction and do not prove a live undo.
const BASE:&str="sys global-settings { hostname lab.example.invalid }
ltm node /Common/alpha { address 192.0.2.91 session user-enabled state user-up }
ltm node /Common/beta { address 192.0.2.92 session user-enabled state user-up }
ltm pool /Common/origin { min-active-members 1 members { /Common/alpha:8888 { priority-group 9 session user-enabled state user-up } /Common/beta:8888 { priority-group 2 session user-enabled state user-up } } monitor /Common/http }
ltm virtual /Common/shop { destination /Common/198.51.100.13:80 ip-protocol tcp pool /Common/origin profiles { /Common/tcp { context all } /Common/http { context all } } source-address-translation { type automap } }
";
const ENABLED: &str = "session user-enabled state user-up";
const DISABLED: &str = "session user-disabled state user-down";
fn command(node: bool, flags: &str) -> String {
    if node {
        format!("modify ltm node /Common/alpha {flags}")
    } else {
        format!(
            "modify ltm pool /Common/origin members modify {{ /Common/alpha:8888 {{ {flags} }} }}"
        )
    }
}
fn query(base: &str, change: &str) -> Value {
    let v6 = base.contains("2001:db8:");
    let req = json!({"source":if v6{"2001:db8:1::14"}else{"198.51.100.14"},"destination":if v6{"2001:db8:1::13"}else{"198.51.100.13"},"port":80,"protocol":"tcp","uri":"/"});
    json!({"operation":"verify","mode":"transaction","base":base,"change":change,"strict":true,"target":"17.5.1.6","flow":req.to_string()})
}
fn verify(q: &Value) -> Value {
    dispatch(q, 1800000000)
}
#[test]
fn explicit_administrative_edits_restore_only_touched_settings() {
    let v6 = BASE
        .replace("192.0.2.", "2001:db8:2::")
        .replace("198.51.100.13:80", "2001:db8:1::13.80");
    for base in [BASE, v6.as_str()] {
        for node in [true, false] {
            for (flags, restore) in [
                ("session user-disabled", "session user-enabled"),
                ("state user-down", "state user-up"),
                (DISABLED, ENABLED),
            ] {
                let mut q = query(base, &command(node, flags));
                let r = verify(&q);
                assert_eq!(r["status"], "PASS", "{r}");
                assert_eq!(
                    r["generated_rollback"]["script"],
                    format!("{}\n", command(node, restore))
                );
                assert_eq!(r["generated_rollback"]["native_verified"], false);
                assert_eq!(r["rollback_gate"]["verified"], true);
                let flow = &r["flow"];
                assert_eq!(
                    flow["before"]["priority"]["active_members"],
                    json!(["/Common/alpha:8888"])
                );
                assert_eq!(
                    flow["after"]["priority"]["active_members"],
                    json!(["/Common/beta:8888"])
                );
                assert!(flow["changed_fields"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("availability")));
                assert_eq!(flow["rollback"]["matches_modeled_path"], true);
                assert_eq!(
                    flow["rollback"]["trace"]["availability"],
                    flow["before"]["availability"]
                );
                let a = &flow["after"]["availability"];
                assert_eq!(a["status"], "CONFIGURED");
                for key in ["health_verified", "traffic_verified", "native_verified"] {
                    assert_eq!(a[key], false)
                }
                assert_eq!(a["members"][0]["candidate"], false);
                assert_eq!(
                    a["members"][0]["disabled_by"],
                    if node { "NODE" } else { "MEMBER" }
                );
                assert_eq!(a["members"][1]["candidate"], true);
                q["rollback"] = json!(command(node, restore));
                let replay = verify(&q);
                assert_eq!(replay["manual_rollback"]["matches_baseline"], true);
                assert_eq!(replay["rollback_gate"]["verified"], true);
            }
        }
    }
}
#[test]
fn enabling_sessions_alone_does_not_release_user_down() {
    for node in [false, true] {
        let mut q = query(BASE, &command(node, DISABLED));
        q["rollback"] = json!(command(node, "session user-enabled"));
        let r = verify(&q);
        assert_eq!(r["manual_rollback"]["matches_baseline"], false);
        assert_eq!(r["rollback_gate"]["verified"], false);
        let back = &r["flow"]["rollback"];
        assert_eq!(back["matches_modeled_path"], false);
        let row = &back["trace"]["availability"]["members"][0];
        assert_eq!(
            row[if node { "node_state" } else { "member_state" }],
            "user-down"
        );
        assert_eq!(row["candidate"], false);
    }
}
#[test]
fn either_level_is_sufficient_to_remove_the_member_and_losing_every_backend_blocks_service() {
    let mut q = query(
        BASE,
        &format!(
            "{}\n{}",
            command(true, "state user-down"),
            command(false, "session user-disabled")
        ),
    );
    let r = verify(&q);
    assert_eq!(
        r["flow"]["after"]["availability"]["members"][0]["disabled_by"],
        "BOTH"
    );
    q["change"] = json!(format!(
        "{}\nmodify ltm node /Common/beta state user-down",
        command(false, "session user-disabled")
    ));
    let r = verify(&q);
    assert_eq!(r["change_report"]["decision"], "BLOCK");
    assert_eq!(r["flow"]["after"]["outcome"], "NO_CANDIDATES");
    assert_eq!(r["flow"]["after"]["priority"]["active_members"], json!([]));
    assert_eq!(r["rollback_gate"]["verified"], false);
}
#[test]
fn runtime_readback_and_omitted_node_flags_are_not_a_restore_plan() {
    for prior in [
        "",
        "session monitor-enabled state up",
        "session monitor-disabled state down",
        "session user-enabled state checking",
    ] {
        let base = BASE.replacen(ENABLED, prior, 1);
        let r = verify(&query(&base, &command(true, DISABLED)));
        assert!(r["generated_rollback"]["script"].is_null());
        assert_eq!(r["rollback_gate"]["verified"], false);
        if prior.ends_with("down") || prior.ends_with("checking") {
            let a = &r["flow"]["before"]["availability"];
            assert_eq!(a["status"], "UNRESOLVED");
            assert!(a["members"][0]["candidate"].is_null());
        }
    }
    let mut q = query(BASE, &command(true, DISABLED));
    q["target"] = json!("17.5.1.5");
    assert_ne!(verify(&q)["status"], "PASS");
    for node in [false, true] {
        for unsupported in [
            "session monitor-enabled",
            "state up",
            "session disabled",
            "state disabled",
        ] {
            let q = query(
                BASE,
                &format!(
                    "{}\n{}",
                    command(node, unsupported),
                    command(node, DISABLED)
                ),
            );
            let r = verify(&q);
            assert_ne!(r["status"], "PASS");
            assert_eq!(r["rollback_gate"]["verified"], false);
        }
    }
}

#[test]
fn bare_node_flags_are_not_evidence_of_an_available_parent() {
    let base = BASE.replacen(ENABLED, &format!("{ENABLED} disabled"), 1);
    let r = verify(&query(&base, &command(true, DISABLED)));
    assert_ne!(r["status"], "PASS");
    assert_eq!(r["flow"]["before"]["priority"]["status"], "UNKNOWN");
    let a = &r["flow"]["before"]["availability"];
    assert_eq!(a["status"], "UNRESOLVED");
    assert!(a["members"][0]["candidate"].is_null());
}

#[test]
fn wrong_port_disable_has_a_scoped_dependency_diagnostic() {
    for (target, expected) in [
        ("alpha:8889", json!("01020036")),
        ("unknown:8889", Value::Null),
    ] {
        let change = command(false, "session user-disabled").replace("alpha:8888", target);
        let r = verify(&query(BASE, &change));
        assert_eq!(r["status"], "FAIL");
        assert_eq!(r["findings"][0]["f5_reference"]["message_id"], expected);
    }
}

#[test]
fn declarative_merge_can_accept_nonwritable_states_without_proving_health() {
    for node in [true, false] {
        for (flag, status) in [
            (ENABLED, "PASS"),
            ("session disabled", "FAIL"),
            ("state disabled", "REVIEW"),
            ("state up", if node { "REVIEW" } else { "PASS" }),
        ] {
            let change = if node {
                BASE.replacen(ENABLED, flag, 1)
            } else {
                BASE.replace(
                    &format!("priority-group 9 {ENABLED}"),
                    &format!("priority-group 9 {flag}"),
                )
            };
            let mut q = query(
                "sys global-settings { hostname lab.example.invalid }\n",
                change
                    .lines()
                    .skip(1)
                    .collect::<Vec<_>>()
                    .join("\n")
                    .as_str(),
            );
            q["mode"] = json!("merge");
            let r = verify(&q);
            assert_eq!(r["status"], status, "{r}");
            if flag == "state disabled" {
                let after = &r["flow"]["after"];
                assert_eq!(after["priority"]["status"], "UNKNOWN");
                assert_eq!(after["availability"]["status"], "UNRESOLVED");
                assert!(after["availability"]["members"][0]["candidate"].is_null());
                assert_eq!(r["rollback_gate"]["verified"], false);
            }
        }
    }
}
