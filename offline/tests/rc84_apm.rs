use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys provision apm { level nominal }";
const POLICY: &str = "apm policy access-policy /Common/portal { type access-policy }";
const PROFILE:&str="apm profile access /Common/portal_profile { access-policy /Common/portal log-settings { /Common/default-log-setting } }";
const WEBTOP: &str = "apm resource webtop /Common/workspace { webtop-type full }";
const DROP_PROFILE: &str = "delete apm profile access /Common/portal_profile";
const DROP_POLICY: &str = "delete apm policy access-policy /Common/portal";

fn run(base: &str, text: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, text, "", "17.5.1.6", 0, undo, true)
}
fn pair() -> String {
    format!("{POLICY}\n{PROFILE}")
}
fn held(r: Value) {
    assert_ne!(r["status"], "PASS", "{}", r["changes"]);
    assert_ne!(r["rollback_gate"]["verified"], true);
}
#[test]
fn paired_access_declarations_reverse_profile_before_policy() {
    let undo = format!("{DROP_PROFILE}\n{DROP_POLICY}\n");
    for text in [pair(), pair().replace("type access-policy", "caption lab")] {
        let r = run(BASE, &text, None);
        assert_eq!(
            r["status"], "PASS",
            "{} {} {}",
            r["findings"], r["coverage"], r["generated_rollback"]
        );
        assert_eq!(r["generated_rollback"]["script"], undo);
        assert_eq!(r["generated_rollback"]["matches_baseline"], true);
        assert_eq!(r["native_verified"], false);
        assert_eq!(
            run(BASE, &text, Some(&undo))["rollback_gate"]["verified"],
            true
        );
        for invalid in [
            DROP_PROFILE.to_owned(),
            DROP_POLICY.to_owned(),
            format!("{DROP_POLICY}\n{DROP_PROFILE}"),
        ] {
            held(run(BASE, &text, Some(&invalid)));
        }
    }
}
#[test]
fn standalone_webtop_has_no_modeled_session_or_assignment() {
    let r = run(BASE, WEBTOP, None);
    assert_eq!(
        r["status"], "PASS",
        "{} {}",
        r["findings"], r["generated_rollback"]
    );
    assert_eq!(
        r["generated_rollback"]["script"],
        "delete apm resource webtop /Common/workspace\n"
    );
    assert_eq!(r["generated_rollback"]["matches_baseline"], true);
    assert_eq!(r["native_verified"], false);
    held(run(BASE, &WEBTOP.replace("full", "portal-access"), None));
    held(run(
        BASE,
        &WEBTOP.replace("full", "full description unknown"),
        None,
    ));
    held(run(
        &format!(
            "{BASE}\napm policy agent resource-assign /Common/user {{ webtop /Common/workspace }}"
        ),
        WEBTOP,
        None,
    ));
}
#[test]
fn provision_must_be_unambiguous_and_preexist() {
    for text in [pair(), WEBTOP.into()] {
        for base in [
            "sys global-settings { hostname lab.invalid }",
            "sys provision apm { level none }",
            "sys provision apm { level nominal level none }",
            "sys provision apm { level minimal }",
            "sys provision apm { level nominal }\nsys provision ltm { level none }",
        ] {
            let r = run(base, &text, None);
            assert!(r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "APM_BASELINE"));
            held(r);
        }
        held(run(
            "sys global-settings { hostname lab.invalid }",
            &format!("{BASE}\n{text}"),
            None,
        ));
        held(verify_config(
            "merge", BASE, &text, "", "17.5.1.5", 0, None, true,
        ));
    }
}
#[test]
fn reject_partial_ambiguous_or_existing_bindings() {
    for text in [
        POLICY.to_owned(),
        PROFILE.to_owned(),
        format!("{PROFILE}\n{POLICY}"),
        pair().replace(
            "type access-policy",
            "type access-policy type access-policy",
        ),
        pair().replace(
            "type access-policy",
            "type access-policy items { /Common/item }",
        ),
        pair().replace("type access-policy", "caption \"unsafe words\""),
        pair().replace("type access-policy", "type per-request-policy"),
        pair().replace(
            "access-policy /Common/portal log",
            "access-policy /Common/other log",
        ),
        pair().replace("portal_profile", "http"),
        pair().replace("portal_profile", "portal"),
        pair().replace("portal_profile", "Tenant/portal"),
        pair().replace("log-settings { /Common/default-log-setting }", ""),
        pair().replace("default-log-setting", "missing"),
        pair().replace("default-log-setting", "default-log-setting /Common/second"),
        pair().replace("log-settings", "other value log-settings"),
        format!(
            "{}\n{}",
            pair(),
            PROFILE.replace("portal_profile", "second")
        ),
    ] {
        held(run(BASE, &text, None));
    }
    for baseline in [
        "apm log-setting /Common/default-log-setting { }",
        "ltm profile http /Common/portal_profile { defaults-from /Common/http }",
        "apm policy access-policy /Common/portal { caption existing }",
        "apm profile access /Common/old { access-policy /Common/portal }",
        "ltm virtual /Common/old { profiles { /Common/portal_profile { } } }",
        "ltm virtual /Common/old { profiles { portal_profile { } } }",
    ] {
        held(run(&format!("{BASE}\n{baseline}"), &pair(), None));
    }
}
#[test]
fn removing_a_policy_still_owned_by_a_profile_is_blocked() {
    let r = verify_config("compare", &pair(), PROFILE, "", "17.5.1.6", 0, None, true);
    assert_eq!(r["status"], "FAIL");
    assert!(r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "REMOVED_DEPENDENCY"));
}

#[test]
fn redeclaration_cannot_substitute_for_a_new_pair() {
    let r = run(
        &format!("{BASE}\n{}", pair()),
        &format!("{}\n{WEBTOP}", pair()),
        None,
    );
    assert!(r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "APM_EXISTING"));
    held(r);
    for existing in [POLICY, PROFILE] {
        let r = run(&format!("{BASE}\n{existing}"), &pair(), None);
        assert_ne!(
            r["status"], "PASS",
            "{existing} {}",
            r["generated_rollback"]
        );
    }
}

#[test]
fn ambiguous_provision_and_log_aliases_block_approval() {
    for other in [
        "sys provision /Common/apm { level none }",
        "sys provision \"apm\" { level none }",
        "sys provision /Common/ltm { level none }",
        "apm log-setting \"/Common/default-log-setting\" { }",
    ] {
        let r = run(&format!("{BASE}\n{other}"), &pair(), None);
        assert_ne!(r["status"], "PASS", "{other}");
    }
}
