use bigip_offline::analyze;

const BASE: &str = "sys global-settings { hostname lab.example.invalid }\n";

#[test]
fn ldap_diagnostics_are_scoped_to_observed_shapes_and_release() {
    for (extra, id) in [
        ("", "01071175"),
        ("admin-dn cn=other,dc=invalid", "01071176"),
    ] {
        let text = format!("apm aaa ldap /Common/other {{ address 192.0.2.90 {extra} }}\n");
        let result = analyze("merge", BASE, &text, "", "17.5.1.6", 0);
        assert!(
            result["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["f5_reference"]["message_id"] == id),
            "{result}"
        );
        assert_ne!(result["status"], "PASS");
        for (mode, target) in [("compare", "17.5.1.6"), ("merge", "17.1.0")] {
            let other = analyze(mode, BASE, &text, "", target, 0);
            assert!(!other.to_string().contains(id));
        }
    }
}

#[test]
fn wideip_pool_lookup_uses_the_whole_proposal() {
    let wideip = "gtm wideip a /Common/test.example.invalid { pools { /Common/apps { } } }\n";
    let missing = analyze("merge", BASE, wideip, "", "17.5.1.6", 0);
    assert!(missing.to_string().contains("01070233"));
    let together = format!("{wideip}gtm pool a /Common/apps {{ }}\n");
    let included = analyze("merge", BASE, &together, "", "17.5.1.6", 0);
    assert!(!included.to_string().contains("01070233"));
    assert_ne!(included["status"], "PASS");
}

#[test]
fn category_display_name_is_a_creation_constraint() {
    let empty = "sys url-db url-category /Common/category { }\n";
    let named = "sys url-db url-category /Common/category { display-name demo }\n";
    for (base, candidate, expected) in [
        (BASE, empty, true),
        (BASE, named, false),
        (named, empty, false),
    ] {
        let result = analyze("merge", base, candidate, "", "17.5.1.6", 0);
        assert_eq!(
            result.to_string().contains("URL_CATEGORY_DISPLAY_NAME"),
            expected,
            "{result}"
        );
    }
}

#[test]
fn ltm_member_ratio_and_weighted_limits() {
    let template="ltm node /Common/backend { address 192.0.2.18 }\nltm pool /Common/test { load-balancing-mode weighted-least-connections-member members { /Common/backend:9000 { ratio N connection-limit 9 } } }\n";
    for (ratio, bad) in [(0, true), (1, false), (65535, false), (65536, true)] {
        let text = template.replace("ratio N", &format!("ratio {ratio}"));
        let r = analyze("merge", BASE, &text, "", "17.5.1.6", 0);
        assert_eq!(r.to_string().contains("01070712"), bad);
        assert!(!r.to_string().contains("0107007a"));
        if bad {
            assert_eq!(r["forward_status"], "FAIL")
        }
    }
    let no_limit = template.replace("ratio N connection-limit 9", "");
    let missing = analyze("merge", BASE, &no_limit, "", "17.5.1.6", 0);
    assert!(missing.to_string().contains("0107007a"));
    let node_mode = template
        .replace("ratio N", "ratio 2")
        .replace("connections-member", "connections-node");
    let missing = analyze("merge", BASE, &node_mode, "", "17.5.1.6", 0);
    assert!(missing.to_string().contains("0107007b"));
    let corrected = node_mode.replace("address 192", "connection-limit 20 address 192");
    assert!(!analyze("merge", BASE, &corrected, "", "17.5.1.6", 0)
        .to_string()
        .contains("0107007b"));
}

#[test]
fn reject_reserved_policy_rule_on_the_observed_release() {
    let policy="ltm policy /Common/test { controls { asm } rules { all { actions { 0 { asm disable } } } } }\n";
    assert!(analyze("merge", BASE, policy, "", "17.5.1.6", 0)
        .to_string()
        .contains("POLICY_RULE_NAME"));
    for (body, target) in [
        (policy.to_owned(), "17.1.0"),
        (policy.replace("all {", "fallback {"), "17.5.1.6"),
    ] {
        assert!(!analyze("merge", BASE, &body, "", target, 0)
            .to_string()
            .contains("POLICY_RULE_NAME"));
    }
}

#[test]
fn monitor_recovery_deletes_consumers_first() {
    let monitor = "ltm monitor https /Common/customer_check { defaults-from /Common/https interval 5 timeout 16 }\n";
    let body = format!("{monitor}ltm pool /Common/backend {{ monitor /Common/customer_check }}\n");
    let r = analyze("merge", BASE, &body, "", "17.5.1.6", 0);
    assert_eq!(
        r["generated_rollback"]["script"],
        "delete ltm pool /Common/backend\ndelete ltm monitor https /Common/customer_check\n"
    );
    assert_eq!(r["rollback_gate"]["verified"], true);
    let existing = analyze(
        "merge",
        monitor,
        &monitor.replace("16", "31"),
        "",
        "17.5.1.6",
        0,
    );
    assert_ne!(existing["rollback_gate"]["verified"], true);
    let custom = analyze(
        "merge",
        BASE,
        &body.replace("/Common/https", "/Common/parent"),
        "",
        "17.5.1.6",
        0,
    );
    assert_ne!(custom["rollback_gate"]["verified"], true);
}
