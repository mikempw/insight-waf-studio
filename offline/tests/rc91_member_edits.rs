use bigip_offline::dispatch;
use serde_json::{json, Value};

// Synthetic pre-existing service. Only the staged create-and-edit vectors
// exercise the appliances. The suffix replay tests the offline inverse.
const BASE: &str = "#TMSH-VERSION: 17.5.1.6
sys global-settings { hostname lab.example.invalid }
ltm node /Common/qa_backend_a { address 192.0.2.81 connection-limit 100 }
ltm node /Common/qa_backend_b { address 192.0.2.82 }
ltm pool /Common/qa_origin { members { /Common/qa_backend_a:8080 { priority-group 10 ratio 2 } /Common/qa_backend_b:8080 { priority-group 5 ratio 1 } } monitor /Common/http min-active-members 1 load-balancing-mode ratio-member }
ltm virtual /Common/qa_vip { destination /Common/198.51.100.101:80 ip-protocol tcp pool /Common/qa_origin profiles { /Common/tcp { context all } /Common/http { context all } } source-address-translation { type automap } }
";
const CMD: &str = "modify ltm pool /Common/qa_origin members";
const A: &str = "/Common/qa_backend_a:8080";
const B: &str = "/Common/qa_backend_b:8080";

fn review(base: &str, change: &str, rollback: Option<&str>) -> Value {
    let mut q = json!({"operation":"verify","mode":"transaction","base":base,"change":change,"strict":true,"target":"17.5.1.6"});
    if let Some(r) = rollback {
        q["rollback"] = json!(r);
    }
    dispatch(&q, 1800000000)
}
fn edit(values: &str) -> String {
    format!("{CMD} modify {{ {B} {{ {values} }} }}")
}
fn recovered(base: &str, change: &str, undo: &str) {
    let r = review(base, change, None);
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["generated_rollback"]["script"], format!("{undo}\n"));
    assert_eq!(r["generated_rollback"]["native_verified"], false);
    assert_eq!(r["rollback_gate"]["verified"], true);
    let explicit = review(base, change, Some(undo));
    assert_eq!(
        explicit["manual_rollback"]["matches_baseline"], true,
        "{explicit}"
    );
    assert_eq!(explicit["rollback_gate"]["verified"], true);
}

#[test]
fn populated_pool_replays_only_changed_values_and_rejects_plausible_wrong_undo() {
    for (change, undo, wrong) in [
        ("priority-group 15", "priority-group 5", "priority-group 10"),
        ("ratio 3", "ratio 1", "ratio 2"),
        (
            "ratio 3 priority-group 15",
            "priority-group 5 ratio 1",
            "priority-group 5",
        ),
    ] {
        recovered(BASE, &edit(change), &edit(undo));
        let r = review(BASE, &edit(change), Some(&edit(wrong)));
        assert_eq!(r["manual_rollback"]["matches_baseline"], false);
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
}
#[test]
fn scalar_inverses_do_not_replay_unrelated_status_or_other_members() {
    let base = BASE
        .replace("ratio 2", "ratio 2 session monitor-enabled state up")
        .replace(
            "ratio 1",
            "ratio 1 connection-limit 100 session user-enabled state user-up",
        );
    recovered(&base, &edit("ratio 3"), &edit("ratio 1"));
    let change=format!("{CMD} modify {{ {B} {{ state user-down session user-disabled connection-limit 20 }} {A} {{ ratio 4 }} }}");
    let undo=format!("{CMD} modify {{ {A} {{ ratio 2 }} {B} {{ connection-limit 100 session user-enabled state user-up }} }}");
    recovered(&base, &change, &undo);
}
#[test]
fn member_suffix_operations_preserve_untouched_monitor_state() {
    let base = BASE.replace("ratio 2", "ratio 2 session monitor-enabled state up");
    let extra = "/Common/qa_backend_b:8081";
    recovered(
        &base,
        &format!("{CMD} add {{ {extra} {{ priority-group 5 ratio 1 }} }}"),
        &format!("{CMD} delete {{ {extra} }}"),
    );
    recovered(
        &base,
        &format!("{CMD} delete {{ {B} }}"),
        &format!("{CMD} add {{ {B} {{ priority-group 5 ratio 1 }} }}"),
    );
}
#[test]
fn no_replay_when_restoring_would_require_monitor_owned_settings() {
    let base = BASE.replace("ratio 1", "ratio 1 session monitor-enabled state up");
    recovered(&base, &edit("ratio 3"), &edit("ratio 1"));
    for cmd in [
        edit("session user-disabled"),
        edit("state user-down"),
        format!("{CMD} delete {{ {B} }}"),
        "delete ltm virtual /Common/qa_vip\ndelete ltm pool /Common/qa_origin".into(),
    ] {
        let r = review(&base, &cmd, None);
        assert_eq!(r["generated_rollback"]["status"], "UNAVAILABLE", "{r}");
        assert!(r["generated_rollback"]["script"].is_null());
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
    let manual=format!("{CMD} replace-all-with {{ {A} {{ priority-group 10 ratio 2 }} {B} {{ priority-group 5 ratio 1 session monitor-enabled state up }} }}");
    let r = review(&base, &edit("session user-disabled"), Some(&manual));
    assert_eq!(r["manual_rollback"]["status"], "FAIL", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], false);
}
#[test]
fn monitor_owned_settings_cannot_be_submitted_as_user_changes() {
    for setting in [
        "session monitor-enabled",
        "session monitor-disabled",
        "state up",
        "state down",
    ] {
        for cmd in [
            edit(setting),
            format!("{CMD} add {{ /Common/qa_backend_b:8081 {{ {setting} }} }}"),
            format!("{CMD} replace-all-with {{ {B} {{ {setting} }} }}"),
            format!("create ltm pool /Common/other members add {{ {B} {{ {setting} }} }}"),
        ] {
            let r = review(BASE, &cmd, None);
            assert_eq!(r["forward_status"], "FAIL", "{cmd}: {r}");
            assert_eq!(r["rollback_gate"]["verified"], false);
        }
    }
}

#[test]
fn a_later_correction_cannot_hide_an_invalid_member_ratio() {
    for invalid in ["ratio 0", "ratio 65536"] {
        let batch = format!("{}\n{}", edit(invalid), edit("ratio 1"));
        let r = review(BASE, &batch, None);
        assert_eq!(r["forward_status"], "FAIL");
        assert_eq!(r["steps"][0]["status"], "FAILED");
        assert_eq!(r["steps"][1]["status"], "SKIPPED");
        assert_eq!(r["rollback_gate"]["verified"], false);
        assert!(r["findings"].as_array().unwrap().iter().any(|f| {
            f["code"] == "MEMBER_RATIO" && f["line"] == 1 && f["source"] == "candidate"
        }));
        let rollback = review(BASE, &edit("ratio 3"), Some(&batch));
        assert_eq!(rollback["forward_status"], "PASS");
        assert_eq!(rollback["manual_rollback"]["status"], "FAIL");
        assert_eq!(rollback["manual_rollback"]["steps"][1]["status"], "SKIPPED");
        assert_eq!(rollback["rollback_gate"]["verified"], false);
        assert!(rollback["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| { f["code"] == "MEMBER_RATIO" && f["source"] == "rollback" }));
    }
    let explicit = format!(
        "create cli transaction\n{}\n{}\nsubmit cli transaction",
        edit("ratio 0"),
        edit("ratio 1")
    );
    let wrapped = review(BASE, &explicit, None);
    assert_eq!(wrapped["steps"][1]["status"], "FAILED");
    assert_eq!(wrapped["steps"][3]["status"], "SKIPPED");
}

#[test]
fn ratio_staging_is_scoped_to_supplied_values_and_final_check_is_unchanged() {
    let invalid_base = BASE.replace("ratio 2", "ratio 0");
    let corrected = format!("{}\n{}", edit("ratio 3"), edit("ratio 2").replace(B, A));
    let r = review(&invalid_base, &corrected, None);
    assert_eq!(r["steps"][0]["status"], "STAGED");
    assert_eq!(r["forward_status"], "PASS");
    // Reintroducing an invalid baseline ratio must still block recovery.
    assert_eq!(r["rollback_gate"]["verified"], false);
    let single = review(BASE, &edit("ratio 0"), None);
    assert_eq!(single["steps"][0]["status"], "STAGED");
    assert_eq!(single["forward_status"], "FAIL");
    let valid = format!("{}\n{}", edit("ratio 65535"), edit("ratio 1"));
    assert_eq!(review(BASE, &valid, None)["status"], "PASS");
}
