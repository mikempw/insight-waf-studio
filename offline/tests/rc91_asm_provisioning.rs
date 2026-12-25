//! Forward merge evidence and an exact inverse are independent of whether
//! the target can expose the ASM object to an operator after deployment.
use bigip_offline::verify_config;
use serde_json::Value;

const VERSION: &str = "17.5.1.6";
const APM: &str = "sys global-settings { hostname lab.example.invalid }
sys provision apm { level nominal }
sys provision ltm { level nominal }
";
const WAF: &str = "asm policy /Common/qa_guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }\n";
const DELETE: &str = "delete asm policy /Common/qa_guard\n";

fn merge(base: &str, proposal: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, proposal, "", VERSION, 0, undo, true)
}

fn check(r: &Value, count: usize) {
    let factors = r["change_report"]["factors"].as_array().unwrap();
    let mut rows = factors.iter().filter(|f| f["code"] == "ASM_PROVISIONING");
    assert_eq!(rows.clone().count(), count, "{}", r["change_report"]);
    if let Some(factor) = rows.next() {
        assert_eq!(factor["points"], 80);
        assert_eq!(r["change_report"]["decision"], "BLOCK");
        assert_eq!(r["change_report"]["band"], "CRITICAL");
    }
    assert_eq!(r["native_verified"], false);
}

#[test]
fn recorded_acceptance_does_not_confirm_asm_visibility() {
    for base in [APM, "sys provision ltm { level nominal }\n"] {
        for undo in [None, Some(DELETE)] {
            let r = merge(base, WAF, undo);
            assert_eq!(r["status"], "PASS", "{}", r["findings"]);
            assert_eq!(r["rollback_gate"]["verified"], true);
            check(&r, 1);
        }
        let failed = merge(base, WAF, Some("delete asm policy /Common/other\n"));
        assert_eq!(failed["rollback_gate"]["verified"], false);
        check(&failed, 1);
    }
}

#[test]
fn only_existing_explicit_provisioning_satisfies_the_inventory_check() {
    for level in ["nominal", "dedicated", "minimum"] {
        let base = format!("{APM}sys provision asm {{ level {level} }}\n");
        let r = merge(&base, WAF, None);
        assert_eq!(r["status"], "PASS");
        check(&r, 0);
    }
    let disabled = merge(
        &format!("{APM}sys provision asm {{ level none }}\n"),
        WAF,
        None,
    );
    assert_ne!(disabled["status"], "PASS");
    assert_eq!(disabled["change_report"]["decision"], "BLOCK");
    let proposed = merge(
        APM,
        &format!("sys provision asm {{ level nominal }}\n{WAF}"),
        None,
    );
    assert_eq!(proposed["change_report"]["decision"], "BLOCK");
    let unrelated = merge(APM, "ltm node /Common/app { address 192.0.2.65 }\n", None);
    assert_eq!(unrelated["status"], "PASS");
    check(&unrelated, 0);
}

#[test]
fn repeated_policy_creates_get_one_provisioning_block() {
    let pair = format!("{WAF}{}", WAF.replace("qa_guard", "qa_second"));
    let r = merge(APM, &pair, None);
    assert_eq!(r["status"], "PASS", "{}", r["findings"]);
    check(&r, 1);
}
