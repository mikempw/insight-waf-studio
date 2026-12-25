//! Paired validation and discard proved neither committed removal nor a
//! URL classification. Only the isolated APM/LTM model can use this path.
use bigip_offline::verify_config;
use serde_json::Value;

const TARGET: &str = "17.5.1.6";
const APM: &str = "sys global-settings { hostname lab.example.invalid }
sys provision apm { level nominal }
sys provision ltm { level nominal }
";
const QA: &str = "sys url-db url-category /Common/qa_category { display-name qa }\n";
const RC: &str = "sys url-db url-category /Common/rc91_category { display-name qa }\n";
const APP: &str = "sys application service /Common/rc91_app { template none }\n";
const DOS: &str = "security dos profile /Common/rc91_dos { description qa }\n";

fn verify(base: &str, text: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, text, "", TARGET, 0, undo, true)
}
fn held(r: Value) {
    assert_ne!(r["status"], "PASS", "{}", r["changes"]);
    assert_ne!(r["rollback_gate"]["verified"], true);
    assert_ne!(r["native_verified"], true);
}
fn modeled(r: &Value) {
    assert_eq!(r["status"], "PASS", "{}", r["findings"]);
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["native_verified"], false);
    let report = &r["change_report"];
    assert_eq!(report["decision"], "BLOCK");
    let hazards: Vec<_> = report["factors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == "URL_CATEGORY_UNTESTED")
        .collect();
    assert_eq!(hazards.len(), 1, "{}", report["factors"]);
    assert_eq!(hazards[0]["points"], 80);
}

#[test]
fn exact_detached_categories_generate_only_their_own_deletion() {
    for (text, name) in [(QA, "qa_category"), (RC, "rc91_category")] {
        let undo = format!("delete sys url-db url-category /Common/{name}\n");
        let generated = verify(APM, text, None);
        modeled(&generated);
        let g = &generated["generated_rollback"];
        assert_eq!(g["script"], undo);
        assert_eq!(g["command_count"], 1);
        assert_eq!(g["matches_baseline"], true);
        assert_eq!(g["native_verified"], false);
        let supplied = verify(APM, text, Some(&undo));
        modeled(&supplied);
        assert_eq!(supplied["manual_rollback"]["matches_baseline"], true);
        assert_eq!(
            supplied["manual_rollback"]["residual_objects"],
            serde_json::json!([])
        );
        for invalid in [
            undo.replace(name, "another"),
            undo.replace("/Common/", ""),
            undo.replace("/Common/", "/Other/"),
            undo.replace("delete", "modify"),
            format!("{undo}{undo}"),
            format!("{undo}delete sys provision apm\n"),
        ] {
            held(verify(APM, text, Some(&invalid)));
        }
        for version in ["", "17.5.1.5", "17.5.1.7"] {
            held(verify_config(
                "merge", APM, text, "", version, 0, None, true,
            ));
        }
    }
}

#[test]
fn a_separate_application_needs_both_exact_removals() {
    let text = format!("{APP}{RC}");
    let tx = verify(APM, &text, None);
    modeled(&tx);
    let script = tx["generated_rollback"]["script"].as_str().unwrap();
    let mut lines: Vec<_> = script.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "delete sys application service /Common/rc91_app",
            "delete sys url-db url-category /Common/rc91_category"
        ]
    );
    let manual = verify(APM, &text, Some(script));
    modeled(&manual);
    assert_eq!(manual["manual_rollback"]["matches_baseline"], true);
    for line in lines {
        let missing = verify(APM, &text, Some(line));
        assert_eq!(missing["manual_rollback"]["matches_baseline"], false);
        held(missing);
    }
    held(verify(
        APM,
        &text,
        Some(&script.replace("rc91_category", "qa_category")),
    ));
    held(verify(
        APM,
        &text,
        Some(&script.replace("/Common/rc91_category", "rc91_category")),
    ));
}

#[test]
fn no_other_body_alias_or_operating_environment_inherits_the_exception() {
    for base in [
        APM.replace("lab.example.invalid", "tenant.example.invalid"),
        APM.replace("sys global-settings { hostname lab.example.invalid }\n", ""),
        APM.replace("apm { level nominal", "apm { level none"),
        APM.replace("ltm { level nominal", "ltm { level minimum"),
        APM.replace("sys provision ltm { level nominal }\n", ""),
        format!("{APM}sys provision urldb {{ level none }}\n"),
        format!("{APM}sys provision /Common/urldb {{ level none }}\n"),
        format!("{APM}sys provision \"urldb\" {{ level none }}\n"),
        format!("{APM}sys provision URLDB {{ level none }}\n"),
        format!("{APM}sys provision afm {{ level nominal }}\n"),
        format!("{APM}ltm pool /Common/resident {{ }}\n"),
        format!("{APM}{APP}"),
    ] {
        held(verify(&base, QA, None));
    }
    for changed in [
        QA.replace("qa_category", "other_category"),
        QA.replace("qa_category", "QA_CATEGORY"),
        QA.replace("/Common/qa_category", "\"/Common/qa_category\""),
        QA.replace("/Common/", ""),
        QA.replace("/Common/", "/Tenant/"),
        QA.replace("display-name qa", "display-name other"),
        QA.replace("display-name qa", "display-name qa display-name qa"),
        QA.replace("display-name qa", ""),
        QA.replace("display-name qa", "display-name qa description qa"),
        QA.replace("display-name qa", "display-name { qa }"),
        format!("{QA}{RC}"),
        format!("{RC}{}", APP.replace("rc91_app", "rc91_category")),
    ] {
        held(verify(APM, &changed, None));
    }
    // A resident object is an edit. Deleting it is never its inverse.
    let prior = format!(
        "{APM}{}",
        QA.replace("display-name qa", "display-name original")
    );
    held(verify(
        &prior,
        QA,
        Some("delete sys url-db url-category /Common/qa_category"),
    ));
}

#[test]
fn category_proof_does_not_transfer_to_unavailable_namespaces() {
    for unrelated in [
        DOS,
        "asm policy /Common/rc91_waf { }\n",
        "security log profile /Common/qa_log { description qa }\n",
        "security firewall policy /Common/qa_policy { description qa }\n",
        "gtm datacenter /Common/qa_dc { description qa }\n",
        "sys provision urldb { level nominal }\n",
    ] {
        held(verify(APM, &format!("{unrelated}{RC}"), None));
    }
    let omitted_apm = APM.replace("sys provision apm { level nominal }\n", "");
    held(verify(
        &omitted_apm,
        &format!("sys provision apm {{ level nominal }}\n{QA}"),
        None,
    ));
    // The separate historical ASM and URLDB rehearsals retain their own scope.
    for module in ["asm", "urldb"] {
        let tx = verify(&APM.replace("apm", module), QA, None);
        assert_eq!(tx["status"], "PASS");
        assert!(tx["change_report"]["factors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["code"] != "URL_CATEGORY_UNTESTED"));
    }
}
