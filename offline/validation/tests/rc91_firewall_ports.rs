use studio_validation::{predict, VERSION};

const LAB: &str = "sys global-settings { hostname preview.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";

const APP: &str = "ltm node /Common/help_node { address 192.0.2.27 }
ltm pool /Common/help_pool { members { /Common/help_node:8443 { address 192.0.2.27 } } monitor /Common/http }
security firewall policy /Common/help_fw { rules { permit { action accept ip-protocol tcp source { addresses { 192.0.2.17 } ports { 49000 } } destination { ports { 8088 } } } final { action drop ip-protocol tcp } } }
ltm virtual /Common/help_vip { destination /Common/203.0.113.113:8088 ip-protocol tcp pool /Common/help_pool fw-enforced-policy /Common/help_fw profiles { /Common/tcp { } /Common/http { } } }
";

fn check(text: &str, expected: &str, hint: &str) {
    for profile in ["asm", "apm"] {
        let base = LAB.replace("provision asm", &format!("provision {profile}"));
        let p = predict(&base, text).unwrap();
        assert_eq!(p["strict"], "REVIEW", "{text}");
        assert_eq!(p["result"]["prediction"], expected, "{p}\n{text}");
        assert!(
            p["result"]["action"].as_str().unwrap().contains(hint),
            "{p}"
        );
        for flag in ["nativeVerified", "eligible", "deploymentEnabled"] {
            assert_eq!(p[flag], false);
        }
    }
}

fn refused(text: &str, code: &str, hint: &str) {
    for profile in ["asm", "apm"] {
        let base = LAB.replace("provision asm", &format!("provision {profile}"));
        let p = predict(&base, text).unwrap();
        assert_eq!(p["strict"], "FAIL", "{text}");
        assert_eq!(p["result"]["prediction"], "REJECTION_RISK");
        assert_eq!(p["result"]["code"], "STRICT_FAILURE");
        for flag in ["nativeVerified", "eligible", "deploymentEnabled"] {
            assert_eq!(p[flag], false);
        }
        let tx = bigip_offline::verify_config("merge", &base, text, "", VERSION, 0, None, true);
        assert_eq!(tx["rollback_gate"]["verified"], false);
        let findings = tx["findings"].as_array().unwrap();
        assert!(
            findings.iter().any(|f| f["level"] == "FAIL"
                && f["code"] == code
                && f["message"].as_str().unwrap().contains(hint)),
            "{findings:?}"
        );
        if text.contains("/Common/other_ports") {
            assert!(findings
                .iter()
                .any(|f| f["code"] == "AFM_PORT_LIST_REFERENCE"));
        }
    }
}

#[test]
fn numeric_selectors_are_checked_against_the_listener_and_both_profiles() {
    let staged = APP
        .replace("192.0.2.17", "2001:db8:99::3")
        .replace("192.0.2.27", "2001:db8:100::2")
        .replace("203.0.113.113:8088", "2001:db8:101::4.8088")
        .replace("fw-enforced-policy", "fw-staged-policy");
    let udp = APP
        .replace("tcp", "udp")
        .replace("/Common/http { } ", "")
        .replace("/Common/http", "/Common/udp");
    for app in [APP, staged.as_str(), udp.as_str()] {
        for ports in ["8088", "8088 8089", "8088-8200", "8077-8088"] {
            let change = app.replace("ports { 8088 }", &format!("ports {{ {ports} }}"));
            check(&change, "ACCEPTANCE_POSSIBLE", "AFM");
        }
        check(
            &app.replace("49000", "48990-50010"),
            "ACCEPTANCE_POSSIBLE",
            "AFM",
        );
    }
}

#[test]
fn unsupported_mixed_or_detached_components_stay_unscored() {
    for changed in [
        APP.replace("49000", "500 500"),
        APP.replace("49000", "500 501 502"),
        APP.replace("49000", "500-"),
        APP.replace("49000", "any service"),
        APP.replace("49000", "65534-65540"),
        APP.replace("8088 } } }", "8088 } ports { 9000 } } }"),
        APP.replace("action accept", "action arbitrary"),
        APP.replace("permit {", "final {"),
        APP.replace("192.0.2.17", "2001:db8::9"),
        APP.replace(
            "permit { action accept ip-protocol tcp",
            "permit { action accept ip-protocol udp",
        ),
        APP.replace("address 192.0.2.27 } }", "address 192.0.2.33 } }"),
    ] {
        let result = predict(LAB, &changed).unwrap();
        assert_ne!(
            result["result"]["prediction"], "ACCEPTANCE_POSSIBLE",
            "{result}\n{changed}"
        );
    }
    let inventory = format!("{LAB}ltm node /Common/other_node {{ address 192.0.2.150 }}\n");
    let p = predict(&inventory, APP).unwrap();
    assert_ne!(p["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
}

#[test]
fn order_and_selector_scope_are_explicit_without_traffic_claims() {
    let shadowed = APP
        .replace("permit {", "final { action drop ip-protocol tcp } permit {")
        .replace(" } final { action drop ip-protocol tcp } } }", " } } }");
    check(&shadowed, "ACCEPTANCE_POSSIBLE", "shadows");
    check(
        &APP.replace("ports { 8088 }", "ports { 8089 }"),
        "ACCEPTANCE_POSSIBLE",
        "excludes",
    );
    check(
        &APP.replace("ports { 8088 }", "ports { 9000-8000 }"),
        "ACCEPTANCE_POSSIBLE",
        "ascending",
    );
    check(
        &APP.replace("ports { 8088 }", "ports { http }"),
        "ACCEPTANCE_POSSIBLE",
        "service name",
    );
    for invalid in [
        APP.replace("49000", "65536"),
        APP.replace("ports { 8088 }", "ports { 0 }"),
    ] {
        refused(&invalid, "AFM_PORT_NUMBER", "65535");
    }
}

#[test]
fn additional_range_forms_keep_their_own_warnings() {
    for value in ["8088-8088", "8088 8088", "8087-8089 8088"] {
        let service = APP.replace("ports { 8088 }", &format!("ports {{ {value} }}"));
        check(&service, "ACCEPTANCE_POSSIBLE", "overlapping");
    }
    for value in ["1", "65535", "1-65535"] {
        check(
            &APP.replace("49000", value),
            "ACCEPTANCE_POSSIBLE",
            "client source port",
        );
    }
    check(
        &APP.replace("49000", "50000-49000"),
        "ACCEPTANCE_POSSIBLE",
        "ascending",
    );
    check(
        &APP.replace(" ports { 49000 }", ""),
        "ACCEPTANCE_POSSIBLE",
        "unrestricted",
    );
    check(
        &APP.replace("fw-enforced-policy", "fw-staged-policy"),
        "ACCEPTANCE_POSSIBLE",
        "does not enforce",
    );
    for service in [
        APP.replace("49000", "0-49000"),
        APP.replace("49000", "-1"),
        APP.replace("ports { 8088 }", "ports { 8088-65536 }"),
    ] {
        refused(&service, "AFM_PORT_NUMBER", "65535");
    }
    refused(
        &APP.replace("ports { 8088 }", "ports { any }"),
        "AFM_PORT_WILDCARD",
        "numeric",
    );
}

#[test]
fn declaration_syntax_and_unresolved_reference_are_different() {
    let named = APP.replace("ports { 8088 }", "port-lists { /Common/help_ports }");
    refused(&named, "AFM_PORT_LIST_REFERENCE", "missing");
    let prefix = "security firewall port-list /Common/help_ports { ports { 8088 } }\n";
    let declaration = named.replace(
        "security firewall policy",
        &(prefix.to_owned() + "security firewall policy"),
    );
    refused(&declaration, "AFM_PORT_LIST_FORMAT", "provisioned AFM");
    refused(
        &declaration.replace("8088 } }\nsecurity", "8080-8090 } }\nsecurity"),
        "AFM_PORT_LIST_FORMAT",
        "provisioned AFM",
    );
    refused(
        &declaration.replace(
            "port-lists { /Common/help_ports",
            "port-lists { /Common/other_ports",
        ),
        "AFM_PORT_LIST_FORMAT",
        "provisioned AFM",
    );
    refused(
        &declaration.replace(
            "port-lists { /Common/help_ports }",
            "port-lists { /Common/help_ports { } }",
        ),
        "AFM_PORT_LIST_FORMAT",
        "provisioned AFM",
    );
}
