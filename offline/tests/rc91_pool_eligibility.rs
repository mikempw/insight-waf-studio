use bigip_offline::{dispatch, verify_with_flow};
use serde_json::{json, Value};

// Same ordered priorities, threshold and forward/inverse edit as the paired
// pool review. The virtual and request are synthetic, not observed traffic.
const BASE: &str = "#TMSH-VERSION: 17.5.1.6
ltm node /Common/qa_backend_a { address 198.18.78.4 }
ltm node /Common/qa_backend_b { address 198.18.78.5 }
ltm pool /Common/qa_origin {
 members {
  /Common/qa_backend_a:8443 { address 198.18.78.4 priority-group 10 }
  /Common/qa_backend_b:8443 { address 198.18.78.5 priority-group 5 }
 }
 min-active-members 1
 monitor /Common/http
}
ltm virtual /Common/front {
 destination /Common/198.51.100.10:80
 ip-protocol tcp
 pool /Common/qa_origin
}
";
const A: &str = "/Common/qa_backend_a:8443";
const B: &str = "/Common/qa_backend_b:8443";
const EDIT: &str = "modify ltm pool /Common/qa_origin members modify { /Common/qa_backend_b:8443 { priority-group 15 } }";
const REQ: &str =
    r#"{"source":"203.0.113.25","destination":"198.51.100.10","port":80,"protocol":"tcp"}"#;
fn verify(base: &str, command: &str, undo: &str) -> Value {
    verify_with_flow(
        "transaction",
        base,
        command,
        "",
        "",
        0,
        Some(undo),
        false,
        Some(REQ),
    )
}
fn outage(base: &str, down: &str) -> Value {
    dispatch(
        &json!({"operation":"resilience","base":base,"flow":REQ,"network":"net route /Common/r { network 198.18.78.0/24\n gw 203.0.113.1 }","down":down}),
        1800000000,
    )
}

#[test]
fn edited_priority_and_rollback_change_active_path_with_same_pool() {
    let r = verify(BASE, EDIT, &EDIT.replace("15", "5"));
    let f = &r["flow"];
    assert_eq!(f["status"], "CHANGED", "{r}");
    assert_eq!(f["pool_changed"], false);
    for field in ["members", "priority"] {
        assert!(f["changed_fields"]
            .as_array()
            .unwrap()
            .contains(&json!(field)));
    }
    assert_eq!(f["before"]["priority"]["active_members"], json!([A]));
    assert_eq!(f["after"]["priority"]["active_members"], json!([B]));
    assert_eq!(f["after"]["members"][1]["priority_group"], 15);
    assert_eq!(f["after"]["members"][0]["priority_active"], false);
    assert_eq!(f["after"]["members"][1]["priority_active"], true);
    assert_eq!(f["rollback"]["trace"]["priority"], f["before"]["priority"]);
    assert_eq!(f["after"]["priority"]["native_verified"], false);
}
#[test]
fn threshold_change_is_visible_even_when_activated_set_is_identical() {
    let base = BASE.replace("priority-group 5", "priority-group 10");
    let edit = "modify ltm pool /Common/qa_origin min-active-members 2";
    let r = verify(&base, edit, &edit.replace("members 2", "members 1"));
    let f = &r["flow"];
    assert_eq!(f["status"], "CHANGED", "{r}");
    assert_eq!(f["changed_fields"], json!(["priority"]));
    assert_eq!(f["after"]["priority"]["active_members"], json!([A, B]));
}

#[test]
fn a_member_edit_still_matters_when_both_members_remain_active() {
    let base = BASE.replace("min-active-members 1", "min-active-members 0");
    let r = verify(&base, EDIT, &EDIT.replace("15", "5"));
    let f = &r["flow"];
    assert_eq!(f["status"], "CHANGED");
    assert_eq!(f["changed_fields"], json!(["members"]));
    assert_eq!(f["after"]["priority"]["active_members"], json!([A, B]));
    assert_eq!(f["after"]["priority"]["status"], "DISABLED");
}

#[test]
fn outage_promotes_standby_and_keeps_administrative_counts_separate() {
    let r = outage(BASE, A);
    assert_eq!(r["status"], "REVIEW", "{r}");
    assert_eq!(r["priority_or_threshold_review"], true);
    assert_eq!(r["eligible_before"], 2);
    assert_eq!(r["eligible_after"], 1);
    assert_eq!(r["priority_before"], r["trace"]["priority"]);
    assert_eq!(r["priority_before"]["active_groups"], json!([10]));
    assert_eq!(r["priority_after"]["active_groups"], json!([5]));
    assert_eq!(r["priority_after"]["active_members"], json!([B]));
    assert_eq!(r["priority_after"]["threshold_met"], true);
    assert_eq!(r["members"][0]["priority_active_before"], true);
    assert_eq!(r["members"][0]["priority_active_after"], false);
    assert_eq!(r["members"][1]["eligible_before"], true);
    assert_eq!(r["members"][1]["priority_active_before"], false);
    assert_eq!(r["members"][1]["priority_active_after"], true);
    assert_eq!(r["members"][1]["priority_group"], 5);
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["priority_after"]["native_verified"], false);
    let standby = outage(BASE, B);
    assert_eq!(standby["priority_before"], standby["priority_after"]);
    assert_eq!(standby["eligible_after"], 1);
}

#[test]
fn zero_and_absent_activation_do_not_silently_filter_candidates() {
    for replacement in ["min-active-members 0", ""] {
        let r = outage(&BASE.replace("min-active-members 1", replacement), A);
        let p = &r["priority_before"];
        assert_eq!(p["status"], "DISABLED", "{r}");
        assert_eq!(p["active_members"], json!([A, B]));
        assert_eq!(p["active_count"], 2);
        assert!(p["threshold_met"].is_null());
        assert!(p["active_groups"].is_null());
        assert_eq!(r["priority_after"]["active_members"], json!([B]));
    }
}

#[test]
fn ties_activate_whole_tiers_then_fall_back_to_default_group_zero() {
    let base = BASE
        .replace("min-active-members 1", "min-active-members 2")
        .replace(
            " members {",
            " members {
       /Common/198.18.78.6:8443 { priority-group 5 }
       /Common/198.18.78.7:8443 { }",
        );
    let r = outage(&base, "/Common/198.18.78.6:8443,/Common/qa_backend_a:8443");
    assert_eq!(r["priority_before"]["active_groups"], json!([10, 5]), "{r}");
    assert_eq!(r["priority_before"]["active_count"], 3);
    assert_eq!(
        r["priority_before"]["active_members"],
        json!(["/Common/198.18.78.6:8443", A, B])
    );
    assert_eq!(r["priority_after"]["active_groups"], json!([5, 0]));
    assert_eq!(
        r["priority_after"]["active_members"],
        json!(["/Common/198.18.78.7:8443", B])
    );
    assert_eq!(r["members"][1]["priority_group"], 0);
}

#[test]
fn user_disabled_and_forced_offline_members_cannot_activate() {
    for base in [
        BASE.replace(
            "priority-group 10",
            "priority-group 10 session user-disabled",
        ),
        BASE.replace("priority-group 10", "priority-group 10 state user-down"),
        BASE.replace(
            "address 198.18.78.4 }",
            "address 198.18.78.4\n session user-disabled }",
        ),
    ] {
        let r = outage(&base, B);
        assert_eq!(r["priority_before"]["active_members"], json!([B]), "{r}");
        assert_eq!(r["members"][0]["eligible_before"], false);
        assert_eq!(r["members"][0]["priority_active_before"], false);
        assert_eq!(r["priority_after"]["active_members"], json!([]));
        assert_eq!(r["priority_after"]["threshold_met"], false);
        assert_eq!(r["status"], "FAIL");
    }
}

#[test]
fn unachievable_minimum_shows_shortfall_and_pool_outage_fails() {
    let base = BASE.replace("min-active-members 1", "min-active-members 3");
    let r = outage(&base, "/Common/qa_origin");
    let p = &r["priority_before"];
    assert_eq!(p["status"], "MODELED");
    assert_eq!(p["active_groups"], json!([10, 5]));
    assert_eq!(p["threshold_met"], false);
    assert!(!r["trace"]["warnings"].as_array().unwrap().is_empty());
    assert_eq!(r["priority_after"]["active_groups"], json!([]));
    assert_eq!(r["priority_after"]["threshold_met"], false);
    assert_eq!(r["status"], "FAIL");
}

#[test]
fn ambiguous_inputs_preserve_review_and_never_publish_a_partial_set() {
    for base in [
        BASE.replace("min-active-members 1", "min-up-members 1"),
        BASE.replace(
            "min-active-members 1",
            "min-active-members 2\n min-active-members 1",
        ),
        BASE.replace("min-active-members 1", "min-active-members -1"),
        BASE.replace("priority-group 5", "priority-group 5 priority-group 15"),
        BASE.replace("priority-group 5", "priority-group many"),
        BASE.replace("priority-group 5", "priority-group 4294967296"),
        BASE.replace("priority-group 5", "state down"),
        BASE.replace("priority-group 5", "session monitor-disabled"),
        BASE.replace("priority-group 5", "unmodeled-field enabled"),
        BASE.replace(
            "address 198.18.78.5 priority-group",
            "address 198.18.78.55 priority-group",
        ),
        BASE.replace("ltm node /Common/qa_backend_b { address 198.18.78.5 }", "")
            .replace("address 198.18.78.5 priority-group", "priority-group"),
        BASE.replace(
            " members {",
            " members {\n  /Common/qa_backend_b:8443 { priority-group 99 }",
        ),
    ] {
        let r = outage(&base, "");
        assert_eq!(r["status"], "REVIEW", "{base} {r}");
        for k in ["priority_before", "priority_after"] {
            let p = &r[k];
            assert_eq!(p["status"], "UNKNOWN", "{base} {r}");
            for name in [
                "active_groups",
                "active_members",
                "active_count",
                "threshold_met",
            ] {
                assert_eq!(p.get(name), Some(&Value::Null));
            }
            assert!(p["reason"].is_string());
            assert!(p["assumption"].is_string());
            assert_eq!(p["native_verified"], false);
        }
        for m in r["members"].as_array().unwrap() {
            assert!(m["priority_active_before"].is_null());
            assert!(m["priority_active_after"].is_null());
        }
    }
}

#[test]
fn truncated_trace_never_identifies_active_members() {
    let extra = (1..=127)
        .map(|i| format!("/Common/192.0.2.{i}:80 {{ }}\n"))
        .collect::<String>();
    let base = BASE.replace(" members {", &format!(" members {{\n{extra}"));
    let r = verify_with_flow("audit", &base, "", "", "", 0, None, false, Some(REQ));
    let t = &r["flow"]["before"];
    assert_eq!(t["member_count"], 129);
    assert_eq!(t["members"].as_array().unwrap().len(), 128);
    assert_eq!(t["priority"]["status"], "UNKNOWN");
    assert!(t["priority"]["active_members"].is_null());
    assert_eq!(r["flow"]["review"], true);
}

#[test]
fn priority_risk_is_visible_without_a_request_but_inert_edits_stay_quiet() {
    let report = |base: &str, edit: &str| {
        bigip_offline::verify_config("transaction", base, edit, "", "", 0, None, true)
    };
    let includes = |r: &Value, code: &str| {
        r["change_report"]["factors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["code"] == code)
    };
    let r = report(BASE, EDIT);
    assert_eq!(r["status"], "PASS");
    assert!(includes(&r, "PRIORITY_EDIT"));
    assert_eq!(r["change_report"]["decision"], "REVIEW");
    let disabled = BASE.replace("min-active-members 1", "min-active-members 0");
    assert!(!includes(&report(&disabled, EDIT), "PRIORITY_EDIT"));
    let unavailable = BASE.replace("priority-group 5", "priority-group 5 session user-disabled");
    let threshold = "modify ltm pool /Common/qa_origin min-active-members 2";
    assert!(includes(
        &report(&unavailable, threshold),
        "PRIORITY_SHORTFALL"
    ));
    assert!(!includes(&report(BASE, threshold), "PRIORITY_SHORTFALL"));
}
