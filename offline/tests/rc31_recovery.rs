use bigip_offline::verify_config;
const BASE: &str = "sys global-settings { hostname lab.example.invalid }\n";
const NEW: &str = "gtm pool a /Common/qa_pool { }\n";
const DELETE: &str = "delete gtm pool a /Common/qa_pool\n";

#[test]
fn diagnostic_removal_is_never_verified() {
    for strict in [true, false] {
        let r = verify_config("merge", BASE, NEW, "", "17.5.1.6", 0, Some(DELETE), strict);
        assert_eq!(r["manual_rollback"]["matches_baseline"], true, "{r}");
        assert_eq!(r["manual_rollback"]["status"], "REVIEW");
        assert_eq!(r["rollback_gate"]["verified"], false);
        assert_eq!(r["status"], "REVIEW");
    }
}

#[test]
fn diagnostic_removal_cannot_extend_forward_or_baseline_operations() {
    let base = format!("{BASE}{NEW}");
    let r = verify_config("transaction", &base, DELETE, "", "17.5.1.6", 0, None, true);
    assert_eq!(r["status"], "FAIL", "{r}");
    let r = verify_config("merge", &base, "ltm node /Common/qa { address 192.0.2.1 }\n", "", "17.5.1.6", 0, Some(DELETE), true);
    assert_eq!(r["manual_rollback"]["status"], "FAIL", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], false);
}

#[test]
fn diagnostic_removal_rejects_other_build_families_and_extra_arguments() {
    for (target, cmd) in [("17.5.1.5", DELETE), ("17.5.1.6", "delete gtm pool a /Common/qa_pool all\n")] {
        let r = verify_config("merge", BASE, NEW, "", target, 0, Some(cmd), true);
        assert_eq!(r["manual_rollback"]["status"], "FAIL", "{r}");
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
}
