use bigip_offline::verify_config;

const RELEASE: &str = "17.5.1.6";
const FILTER: &str = "apm url-filter /Common/qa_filter { description qa }\n";
const UNDO: &str = "delete apm url-filter /Common/qa_filter\n";
fn base(modules: &[&str]) -> String {
    let mut result = String::from("sys global-settings { hostname lab.example.invalid }\n");
    for module in modules {
        result.push_str(&format!("sys provision {module} {{ level nominal }}\n"));
    }
    result
}

#[test]
fn only_the_full_control_and_the_scoped_apm_lab_can_model_filter_removal() {
    let modules = ["apm", "asm", "ltm", "swg"];
    for bits in 0..16 {
        let provisioned = modules
            .iter()
            .enumerate()
            .filter_map(|(i, m)| (bits & (1 << i) != 0).then_some(*m))
            .collect::<Vec<_>>();
        let original = base(&provisioned);
        for undo in [None, Some(UNDO)] {
            let r = verify_config("merge", &original, FILTER, "", RELEASE, 0, undo, true);
            assert_eq!(r["native_verified"], false);
            // The earlier four-module restoration remains independent of the
            // later APM/LTM validation-only rehearsal on the empty inventory.
            let apm_lab = bits == 0b0101;
            let recovered = bits == 0b1111 || apm_lab;
            assert_eq!(
                r["rollback_gate"]["verified"], recovered,
                "{provisioned:?} {}",
                r["findings"]
            );
            if recovered {
                assert_eq!(r["status"], "PASS");
                assert_eq!(r["generated_rollback"]["script"], UNDO);
                assert_eq!(r["generated_rollback"]["matches_baseline"], true);
                let factors = r["change_report"]["factors"].as_array().unwrap();
                assert_eq!(
                    factors.iter().any(|f| f["code"] == "URL_FILTER_UNTESTED"),
                    apm_lab
                );
                if apm_lab {
                    assert_eq!(r["change_report"]["decision"], "BLOCK");
                }
                if undo.is_some() {
                    assert_eq!(r["manual_rollback"]["matches_baseline"], true);
                }
            } else {
                assert_ne!(r["status"], "PASS");
            }
        }
    }
}

#[test]
fn only_new_standalone_filter_declarations_in_matching_context() {
    let full = base(&["apm", "asm", "ltm", "swg"]);
    for (baseline, change, target) in [
        (full.clone(), FILTER.to_owned(), "17.5.1.5"),
        (
            full.clone() + FILTER,
            FILTER.replace("description qa", "description next"),
            RELEASE,
        ),
        (
            full.clone(),
            FILTER.replace("description qa", "description qa default-action allow"),
            RELEASE,
        ),
        (full.clone(), FILTER.replace("qa_filter", "all"), RELEASE),
        (
            full.clone(),
            FILTER.to_owned() + &FILTER.replace("qa_filter", "other"),
            RELEASE,
        ),
        (
            full.clone() + "sys provision afm { level nominal }",
            FILTER.to_owned(),
            RELEASE,
        ),
        (
            full.replace("swg { level nominal", "swg { level none"),
            FILTER.to_owned(),
            RELEASE,
        ),
        (
            full.clone() + "ltm pool /Common/qa_filter { }",
            FILTER.to_owned(),
            RELEASE,
        ),
        (
            full.clone() + "apm policy access-policy /Common/p { url-filter /Common/qa_filter }",
            FILTER.to_owned(),
            RELEASE,
        ),
        (
            base(&["asm", "ltm", "swg"]),
            format!("sys provision apm {{ level nominal }}\n{FILTER}"),
            RELEASE,
        ),
    ] {
        let r = verify_config("merge", &baseline, &change, "", target, 0, None, true);
        assert_ne!(r["status"], "PASS", "{baseline} {change}");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
    let r = verify_config(
        "merge",
        &full,
        FILTER,
        "",
        RELEASE,
        0,
        Some("delete apm url-filter /Common/other"),
        true,
    );
    assert_ne!(r["rollback_gate"]["verified"], true);
}

#[test]
fn malformed_headers_cannot_hide_conflicting_provisioning() {
    let baseline = base(&["apm", "asm", "ltm", "swg"]);
    for conflicting in ["apm extra", "APM", "\"apm\"", "/Common/apm", ""] {
        let original = format!("{baseline}sys provision {conflicting} {{ level none }}\n");
        let r = verify_config("merge", &original, FILTER, "", RELEASE, 0, None, true);
        assert_ne!(r["status"], "PASS", "{conflicting}");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
    let unrelated = baseline + "sys provision afm { level none }\n";
    let r = verify_config("merge", &unrelated, FILTER, "", RELEASE, 0, None, true);
    assert_eq!(r["status"], "PASS");
}
