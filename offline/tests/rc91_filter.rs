//! A detached URL filter can have a modeled inverse without any assurance
//! of committed removal, filtering behavior, entitlement or service health.
use bigip_offline::verify_config;
use serde_json::Value;

const RELEASE: &str = "17.5.1.6";
const APM: &str = "sys global-settings { hostname lab.example.invalid }
sys provision apm { level nominal }
sys provision ltm { level nominal }
";
const QA: &str = "apm url-filter /Common/qa_filter { description qa }\n";
const RC: &str = "apm url-filter /Common/rc91_filter { description qa }\n";
const DELETE: &str = "delete apm url-filter /Common/rc91_filter";
const CATEGORY: &str = "sys url-db url-category /Common/rc91_category { display-name qa }\n";
const SSL: &str = "ltm profile client-ssl /Common/rc91_ssl { defaults-from /Common/clientssl }\n";

fn merge(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", RELEASE, 0, undo, true)
}

fn held(r: Value) {
    assert_ne!(r["status"], "PASS", "{}", r["changes"]);
    assert_ne!(r["rollback_gate"]["verified"], true);
    assert_ne!(r["native_verified"], true);
}

fn modeled(r: &Value, category: bool) {
    assert_eq!(r["status"], "PASS", "{}", r["findings"]);
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["change_report"]["decision"], "BLOCK");
    let factors = r["change_report"]["factors"].as_array().unwrap();
    for (code, count) in [
        ("URL_FILTER_UNTESTED", 1),
        ("URL_CATEGORY_UNTESTED", usize::from(category)),
    ] {
        let matching: Vec<_> = factors.iter().filter(|f| f["code"] == code).collect();
        assert_eq!(matching.len(), count, "{factors:?}");
        for factor in matching {
            assert_eq!(factor["points"], 80);
        }
    }
}

#[test]
fn both_detached_names_require_the_exact_created_target() {
    for (text, target) in [(QA, "qa_filter"), (RC, "rc91_filter")] {
        let undo = DELETE.replace("rc91_filter", target);
        let original = merge(APM, text, None);
        modeled(&original, false);
        let generated = &original["generated_rollback"];
        assert_eq!(generated["script"], format!("{undo}\n"));
        assert_eq!(generated["command_count"], 1);
        assert_eq!(generated["matches_baseline"], true);
        assert_eq!(generated["native_verified"], false);
        let supplied = merge(APM, text, Some(&undo));
        modeled(&supplied, false);
        assert_eq!(supplied["manual_rollback"]["matches_baseline"], true);
        for bad in [
            undo.replace(target, "unknown"),
            undo.replace("/Common/", ""),
            undo.replace("/Common/", "/Other/"),
            undo.replace("delete", "modify"),
            format!("{undo}\n{undo}"),
            format!("{undo}\ndelete sys provision apm"),
        ] {
            held(merge(APM, text, Some(&bad)));
        }
        for version in ["", "17.5.1.5", "17.5.1.7"] {
            held(verify_config(
                "merge", APM, text, "", version, 0, None, true,
            ));
        }
    }
}

#[test]
fn independent_category_and_client_ssl_need_complete_removal() {
    for (neighbor, removal) in [
        (
            CATEGORY,
            "delete sys url-db url-category /Common/rc91_category",
        ),
        (SSL, "delete ltm profile client-ssl /Common/rc91_ssl"),
    ] {
        let text = format!("{RC}{neighbor}");
        let generated = merge(APM, &text, None);
        modeled(&generated, neighbor == CATEGORY);
        let inverse = &generated["generated_rollback"];
        assert_eq!(inverse["matches_baseline"], true);
        assert_eq!(inverse["command_count"], 2);
        let script = inverse["script"].as_str().unwrap();
        let commands: Vec<_> = script.lines().collect();
        assert_eq!(commands.len(), 2);
        assert!(commands.contains(&DELETE) && commands.contains(&removal));
        // Exercise the exact reverse order used for validation and discard.
        for undo in [script.to_owned(), format!("{removal}\n{DELETE}")] {
            let manual = merge(APM, &text, Some(&undo));
            modeled(&manual, neighbor == CATEGORY);
            assert_eq!(manual["manual_rollback"]["matches_baseline"], true);
            assert_eq!(
                manual["manual_rollback"]["residual_objects"],
                serde_json::json!([])
            );
        }
        for partial in [DELETE, removal] {
            let omitted = merge(APM, &text, Some(partial));
            assert_eq!(omitted["manual_rollback"]["matches_baseline"], false);
            held(omitted);
        }
        held(merge(
            APM,
            &text,
            Some(&script.replace("rc91_filter", "qa_filter")),
        ));
        held(merge(
            APM,
            &text,
            Some(&script.replace("/Common/rc91_filter", "rc91_filter")),
        ));
    }
    held(merge(
        APM,
        &format!(
            "{RC}{}",
            SSL.replace("/Common/clientssl", "/Common/rc91_missing")
        ),
        None,
    ));
}

#[test]
fn wrong_names_bodies_or_nonisolated_inventories_do_not_qualify() {
    for change in [
        RC.replace("rc91_filter", "another_filter"),
        RC.replace("rc91_filter", "RC91_FILTER"),
        RC.replace("/Common/", ""),
        RC.replace("/Common/", "/Tenant/"),
        RC.replace("/Common/rc91_filter", "\"/Common/rc91_filter\""),
        RC.replace("description qa", "description other"),
        RC.replace("description qa", "description { qa }"),
        RC.replace("description qa", ""),
        RC.replace("description qa", "description qa description qa"),
        RC.replace("description qa", "description qa default-action allow"),
        format!("{QA}{RC}"),
        format!("{RC}{}", CATEGORY.replace("rc91_category", "rc91_filter")),
    ] {
        held(merge(APM, &change, None));
    }
    for base in [
        APM.replace("lab.example.invalid", "tenant.example.invalid"),
        APM.replace("sys global-settings { hostname lab.example.invalid }\n", ""),
        APM.replace("apm { level nominal", "apm { level none"),
        APM.replace("ltm { level nominal", "ltm { level minimum"),
        format!("{APM}sys provision swg {{ level none }}\n"),
        format!("{APM}sys provision /Common/apm {{ level none }}\n"),
        format!("{APM}sys provision \"apm\" {{ level none }}\n"),
        format!("{APM}sys provision APM {{ level nominal }}\n"),
        format!("{APM}ltm pool /Common/resident {{ }}\n"),
        format!("{APM}{CATEGORY}"),
    ] {
        held(merge(&base, RC, None));
    }
    let prior = format!(
        "{APM}{}",
        RC.replace("description qa", "description initial")
    );
    held(merge(&prior, RC, Some(DELETE)));
}

#[test]
fn no_provisioning_by_proposal_or_authority_over_hidden_namespaces() {
    let without_apm = APM.replace("sys provision apm { level nominal }\n", "");
    held(merge(
        &without_apm,
        &format!("sys provision apm {{ level nominal }}\n{RC}"),
        None,
    ));
    for other in [
        "security dos profile /Common/qa_dos { description qa }",
        "security dos profile /Common/rc91_dos { description qa }",
        "asm policy /Common/rc91_waf { }",
        "apm policy access-policy /Common/session { url-filter /Common/rc91_filter }",
        "sys provision swg { level nominal }",
    ] {
        held(merge(APM, &format!("{RC}{other}\n"), None));
    }
}
