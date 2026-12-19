use bigip_offline::{run, verify_config, verify_requests};
use serde_json::{json, Value};
use std::process::Command;
const BASE: &str = include_str!("../examples/risk.conf");
const TX: &str = include_str!("../examples/risk.tmsh");
const BACK: &str = include_str!("../examples/risk-rollback.tmsh");
const BAD: &str = include_str!("../examples/risk-incomplete.tmsh");
const SUITE: &str = include_str!("../examples/risk.csv");
const TUNE: &str = "modify ltm pool orders monitor tcp";
const FRAGMENT: &str = "ltm pool /Common/orders { monitor /Common/tcp }";
fn tx(input: &str, undo: Option<&str>) -> Value {
    verify_config("transaction", BASE, input, "", "", 0, undo, false)
}
fn suite(undo: Option<&str>) -> Value {
    verify_requests(
        "transaction",
        BASE,
        TX,
        "",
        "",
        0,
        undo,
        false,
        None,
        Some(SUITE),
    )
}
fn blocked(r: &Value) {
    assert_ne!(r["status"], "PASS");
    assert_eq!(r["rollback_gate"]["status"], "BLOCKED");
    assert_eq!(r["change_report"]["decision"], "BLOCK");
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert!(
        r["change_report"]["finding_codes"]["ROLLBACK_REQUIRED"]
            .as_u64()
            .unwrap()
            > 0
    );
}
#[test]
fn supplied_evidence_and_redundancy() {
    let r = suite(Some(BACK));
    let c = &r["change_report"];
    assert_eq!(r["status"], "PASS");
    assert_eq!(c["score"], 60);
    assert_eq!(c["band"], "HIGH");
    assert_eq!(c["decision"], "REVIEW");
    assert_eq!(c["factors"][0]["code"], "REDUNDANCY_LOST");
    assert_eq!(c["impact"]["untested_virtuals"], 0);
    assert_eq!(c["traffic"]["suite"]["rollback_restored"], 2);
    assert_eq!(c["rollback"]["gate"]["source"], "supplied");
}
#[test]
fn generated_plan_replays_the_suite() {
    let r = suite(None);
    assert_eq!(r["status"], "PASS");
    assert_eq!(r["rollback_gate"]["source"], "generated");
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["suite"]["summary"]["rollback_restored"], 2);
}
#[test]
fn journal_undo_cannot_pass_the_gate() {
    let r = tx("modify ltm virtual orders-api disabled", None);
    assert_eq!(r["forward_status"], "PASS");
    assert_eq!(r["rollback"]["matches_baseline"], true);
    assert_eq!(r["status"], "FAIL");
    blocked(&r)
}
#[test]
fn no_fallback_after_wrong_manual() {
    let r = tx(TX, Some(BAD));
    assert_eq!(r["generated_rollback"]["status"], "PASS");
    assert_eq!(r["change_report"]["rollback"]["residual_count"], 1);
    blocked(&r)
}
#[test]
fn supplied_syntax_errors_block() {
    for undo in [
        "",
        "modify ltm pool orders members add {",
        "modify ltm pool orders monitor bogus",
    ] {
        let r = tx(TX, Some(undo));
        blocked(&r)
    }
}
#[test]
fn cancelled_or_validate_only_reverse_is_not_accepted() {
    for end in [
        "delete cli transaction",
        "submit cli transaction validate-only",
    ] {
        let undo = format!("create cli transaction\n{BACK}{end}");
        blocked(&tx(TX, Some(&undo)));
    }
}
#[test]
fn valid_manual_recovers_when_generator_cannot_render() {
    let b = "ltm pool /Common/p { description original }";
    let r = verify_config(
        "transaction",
        b,
        "modify ltm pool p description next",
        "",
        "",
        0,
        Some("modify ltm pool p description original"),
        false,
    );
    assert_eq!(r["generated_rollback"]["status"], "UNAVAILABLE");
    assert_eq!(r["manual_rollback"]["matches_baseline"], true);
    assert_eq!(r["status"], "PASS", "{r}");
}
#[test]
fn all_modes_require_proof() {
    for (mode, input) in [
        ("transaction", TUNE.to_string()),
        ("merge", FRAGMENT.to_string()),
        ("compare", BASE.replace("/Common/http", "/Common/tcp")),
    ] {
        let r = run(mode, BASE, &input);
        assert_eq!(r["status"], "PASS", "{mode}");
        assert_eq!(r["rollback_gate"]["verified"], true);
        for (back, ok) in [(BAD, true), (TUNE, false)] {
            let r = verify_config(mode, BASE, &input, "", "", 0, Some(back), false);
            if ok {
                assert_eq!(r["status"], "PASS");
                assert_eq!(r["rollback_gate"]["source"], "supplied")
            } else {
                blocked(&r)
            }
        }
    }
}
#[test]
fn missing_before_values_block_file_modes() {
    let delta = "ltm virtual /Common/orders-api { disabled }";
    let after = BASE.replace("ip-protocol tcp", "ip-protocol tcp disabled");
    for (mode, s) in [("merge", delta), ("compare", after.as_str())] {
        let r = run(mode, BASE, s);
        assert_eq!(r["forward_status"], "PASS");
        blocked(&r)
    }
}
#[test]
fn no_net_change_needs_no_inverse() {
    for r in [
        tx(&format!("{TX}\n{BACK}"), None),
        run("compare", BASE, BASE),
    ] {
        assert_eq!(r["status"], "PASS");
        assert_eq!(r["rollback_gate"]["status"], "NO_CHANGE");
        assert_eq!(r["change_report"]["decision"], "NO_CHANGE");
        assert_eq!(r["change_report"]["score"], 0);
    }
}
#[test]
fn invalid_undo_on_no_op_still_blocks() {
    blocked(&tx("modify ltm pool orders monitor http", Some(TUNE)))
}
#[test]
fn audit_inventory_are_read_only() {
    for mode in ["audit", "inventory"] {
        let r = run(mode, BASE, "");
        assert!(r.get("rollback_gate").is_none());
        assert!(r.get("change_report").is_none())
    }
}
#[test]
fn aborted_batch_has_no_numeric_score() {
    for batch in [
        format!("{TX}modify ltm pool does-not-exist monitor http"),
        format!("create cli transaction\n{TX}delete cli transaction"),
    ] {
        let r = tx(&batch, None);
        let c = &r["change_report"];
        assert_eq!(c["band"], "INCOMPLETE");
        assert!(c["score"].is_null());
        assert_eq!(c["decision"], "BLOCK");
        assert!(c["changes"].as_array().unwrap().is_empty());
        assert_eq!(r["rollback"]["matches_baseline"], true)
    }
}
#[test]
fn disabled_members_are_excluded() {
    let r = tx(
        "modify ltm pool orders members modify { orders-b:8080 { session user-disabled } }",
        None,
    );
    let p = &r["change_report"]["pools"][0];
    assert_eq!(p["condition"], "REDUNDANCY_LOST");
    assert_eq!(p["after"]["disabled"], 1)
}
#[test]
fn parent_state_counts_for_all_ports() {
    let b = BASE.replacen("192.0.2.11 }", "192.0.2.11 session user-disabled }", 1);
    let r = run("transaction", &b, TUNE);
    assert_eq!(r["change_report"]["pools"][0]["after"]["disabled"], 1);
}
#[test]
fn two_ports_on_one_address_count_once() {
    let b = BASE.replace(
        "/Common/orders-b:8080 { address 192.0.2.11 }",
        "/Common/orders-a:9090 { address 192.0.2.10 }",
    );
    let r = run("transaction", &b, TUNE);
    assert_eq!(r["change_report"]["pools"][0]["after"]["addresses"], 1)
}
#[test]
fn unresolved_addresses_are_not_claimed_as_known() {
    let b = BASE.replace("192.0.2.11", "uncertain");
    let r = run("merge", &b, FRAGMENT);
    let p = &r["change_report"]["pools"][0];
    assert_eq!(p["after"]["unresolved"], 1);
    assert_eq!(p["condition"], "UNRESOLVED")
}
#[test]
fn zero_enabled_targets_block_even_if_inverse_works() {
    let r=tx("modify ltm pool orders members modify { orders-a:8080 { session user-disabled } orders-b:8080 { session user-disabled } }",None);
    let c = &r["change_report"];
    assert_eq!(c["pools"][0]["condition"], "NO_BACKEND");
    assert_eq!(c["decision"], "BLOCK");
    assert_eq!(r["rollback_gate"]["verified"], true);
}
#[test]
fn listener_loss_is_independent_of_rollback() {
    let b = BASE.replace("ip-protocol tcp", "ip-protocol tcp enabled");
    let r = run("transaction", &b, "modify ltm virtual orders-api disabled");
    assert_eq!(r["rollback_gate"]["verified"], true);
    let c = &r["change_report"];
    assert_eq!(c["decision"], "BLOCK");
    assert_eq!(c["changes"][0]["signal"], "LISTENER_DISABLED");
}
#[test]
fn evidence_is_deterministic_and_excludes_bodies() {
    let b = BASE.replace(
        "monitor /Common/http",
        "description privatevalue monitor /Common/http",
    );
    let a = run("merge", &b, FRAGMENT)["change_report"].take();
    assert_eq!(a, run("merge", &b, FRAGMENT)["change_report"]);
    let s = a.to_string();
    assert!(!s.contains("privatevalue"));
    assert!(!s.contains("modify ltm"));
    assert!(!s.contains("192.0.2.10"));
    assert_eq!(a["sha256"]["proposal"].as_str().unwrap().len(), 64);
    assert_ne!(
        a["sha256"]["baseline"],
        run("merge", BASE, FRAGMENT)["change_report"]["sha256"]["baseline"]
    )
}
#[test]
fn never_count_unrelated_tests_as_coverage() {
    let cases = "id,source,destination,port,protocol\nother,192.0.2.1,198.51.100.199,80,tcp";
    let r = verify_requests(
        "transaction",
        BASE,
        TUNE,
        "",
        "",
        0,
        None,
        false,
        None,
        Some(cases),
    );
    assert_eq!(r["change_report"]["impact"]["untested_virtuals"], 2)
}
#[test]
fn no_risk_can_auto_approve() {
    let r = run(
        "transaction",
        BASE,
        "create ltm node scratch address 192.0.2.89",
    );
    let c = &r["change_report"];
    assert_eq!(c["decision"], "READY_FOR_REVIEW");
    assert_eq!(c["score"], 0);
    assert_eq!(c["rollback"]["gate"]["verified"], true)
}
#[test]
fn cli_exports_only_verified_selected_plan() {
    let dir = std::env::temp_dir().join(format!("rc12-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("selected.tmsh");
    let save = |back: &str| {
        Command::new(env!("CARGO_BIN_EXE_bigip-offline"))
            .args([
                "transaction",
                "examples/risk.conf",
                "examples/risk.tmsh",
                "--rollback",
                back,
                "--write-rollback",
            ])
            .arg(&file)
            .output()
            .unwrap()
    };
    assert_eq!(save("examples/risk-incomplete.tmsh").status.code(), Some(1));
    assert!(!file.exists());
    assert_eq!(save("examples/risk-rollback.tmsh").status.code(), Some(0));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), BACK);
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn cli_decision_exit_and_minimal_evidence() {
    for (back, exit, decision) in [
        ("examples/risk-rollback.tmsh", 2, "REVIEW"),
        ("examples/risk-incomplete.tmsh", 1, "BLOCK"),
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_bigip-offline"))
            .args([
                "transaction",
                "examples/risk.conf",
                "examples/risk.tmsh",
                "--rollback",
                back,
                "--suite",
                "examples/risk.csv",
                "--change-report",
            ])
            .output()
            .unwrap();
        let c: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(o.status.code(), Some(exit));
        assert_eq!(c["decision"], decision);
        assert_eq!(c["schema"], json!("bigip-offline/change-review-v1"));
        assert!(c.get("generated_rollback").is_none());
        assert!(c["score"].as_u64().unwrap() <= 100)
    }
}
