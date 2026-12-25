//! Synthetic prediction boundaries. No appliance calls or device verdicts.
use studio_validation::predict;

const BASE: &str = "sys global-settings { hostname test.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const POOL: &str = "ltm lsn-pool /Common/new_pool { mode napt members { 198.51.100.16/28 } translation-port-range 9000-8000 client-connection-limit 50 }";

#[test]
fn one_property_risks_preserve_only_the_event_advisory_on_both_profiles() {
    for (change,code) in [
        ("ltm profile analytics /Common/stats { defaults-from /Common/customer_parent }", "ANALYTICS_PARENT"),
        ("ltm lsn-pool /Common/nat { mode napt members { 192.0.2.0/28 } translation-port-range 4800-65536 client-connection-limit 100 }", "CGNAT_PORT_LIMIT"),
        ("pem policy /Common/rules { status enabled rules { traffic { precedence -9 gate-status enabled } } }", "PEM_PRECEDENCE"),
        ("pem policy /Common/rules { status enabled rules { traffic { precedence 15 gate-status invalid } } }", "PEM_GATE_STATUS"),
        ("security dos profile /Common/ddos { description service app-service /Common/app_prod }", "APP_SERVICE_REFERENCE"),
        ("security anti-fraud profile /Common/fraud { description service app-service /Common/app_prod }", "APP_SERVICE_REFERENCE"),
        ("sys application service /Common/shop { template /Common/customer-template }", "APP_TEMPLATE_REFERENCE"),
        ("ltm rule /Common/event {\n  when NO_SUCH_HTTP_EVENT { return }\n}\n", "IRULE_EVENT"),
    ] {
        for module in ["asm","apm"] {
            let tx = predict(&BASE.replace("asm",module),change).unwrap();
            assert_eq!(tx["result"]["prediction"], "REJECTION_RISK", "{change}");
            if code == "IRULE_EVENT" {
                assert_eq!(tx["strict"], "REVIEW", "{change}");
                assert_eq!(tx["result"]["code"], code, "{change}");
            } else {
                assert_eq!(tx["strict"], "FAIL", "{change}");
                assert_eq!(tx["result"]["code"], "STRICT_FAILURE");
                assert!(tx["findings"].as_array().unwrap().iter().any(|entry| entry == code), "{tx}");
            }
            assert!(tx["result"]["action"].as_str().unwrap().len() > 20);
            for flag in ["nativeVerified","deploymentEnabled","eligible"] {
                assert_eq!(tx[flag], false);
            }
        }
    }
}

#[test]
fn accepted_reversed_range_stays_on_hold_and_warns_about_translation() {
    for module in ["asm", "apm"] {
        let base = BASE.replace("asm", module);
        for change in [
            POOL.to_owned(),
            POOL.replace("9000-8000", "5000-4000")
                .replace("50 }", "100 }"),
            format!("{}\r\n", POOL.replace(" mode ", "\tmode ")),
        ] {
            let tx = predict(&base, &change).unwrap();
            assert_eq!(tx["strict"], "REVIEW");
            assert_eq!(tx["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
            assert_eq!(tx["result"]["code"], "CGNAT_INVERTED_RANGE");
            let note = tx["result"]["action"].as_str().unwrap();
            for caution in ["reversed", "lower port first", "rollback remain unverified"] {
                assert!(note.contains(caution));
            }
            assert!(tx["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|code| code == "ROLLBACK_REQUIRED"));
            for flag in ["nativeVerified", "deploymentEnabled", "eligible"] {
                assert_eq!(tx[flag], false);
            }
        }
    }
}

#[test]
fn unrelated_profiles_extra_fields_and_malformed_ranges_do_not_inherit_the_advisory() {
    for other in [
        BASE.replace("asm", "afm"),
        BASE.replace("test.invalid", "test.local"),
        format!("{BASE}ltm pool /Common/other {{ }}\n"),
        format!("{BASE}sys provision cgnat {{ level nominal }}\n"),
        format!("{BASE}sys provision apm {{ level nominal }}\n"),
    ] {
        assert_ne!(
            predict(&other, POOL).unwrap()["result"]["code"],
            "CGNAT_INVERTED_RANGE"
        );
    }
    for change in [
        POOL.replace("9000-8000", "9000-8000-7000"),
        POOL.replace("9000-8000", "09000-8000"),
        POOL.replace("9000-8000", "9000-0"),
        POOL.replace("9000-8000", "9000-443"),
        POOL.replace("9000-8000", "9000-9000"),
        POOL.replace("9000-8000", "8000-9000"),
        POOL.replace("198.51.100.16", "198.51.100.17"),
        POOL.replace("198.51.100.16", "10.0.0.16"),
        POOL.replace("/28", "/24"),
        POOL.replace("/Common/", "/Guest/"),
        POOL.replace("50 }", "101 }"),
        POOL.replace("50 }", "50 description test }"),
        POOL.replace("50 }", "50 client-connection-limit 1 }"),
        format!("{POOL}\nltm pool /Common/additional {{ }}"),
        format!("{POOL}\n# comment"),
    ] {
        let tx = predict(BASE, &change);
        assert_ne!(
            tx.as_ref()
                .map(|v| &v["result"]["code"])
                .and_then(|v| v.as_str()),
            Some("CGNAT_INVERTED_RANGE"),
            "{change}"
        );
    }
}

#[test]
fn compatibility_checks_precede_otherwise_positive_predictions() {
    let pair = "asm policy /Common/demo { }\nnet vlan /Common/vlan { tag 301 }\n";
    let service = "ltm pool /Common/pool1 { }\nltm virtual /Common/shop { destination /Common/198.51.100.91:443 ip-protocol udp pool /Common/pool1 profiles { /Common/tcp { } /Common/http { } } }\n";
    for (change, code) in [(pair, "RESERVED_VLAN_NAME"), (service, "UDP_TCP_PROFILE")] {
        let tx = predict(BASE, change).unwrap();
        assert_eq!(tx["strict"], "FAIL", "{tx}");
        assert_eq!(tx["result"]["prediction"], "REJECTION_RISK");
        assert!(tx["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item == code));
        assert_eq!(tx["deploymentEnabled"], false);
    }
}

#[test]
fn defaults_and_unfamiliar_grammar_never_inherit_placeholder_diagnostics() {
    for (change,code) in [
        ("ltm profile analytics /Common/stats { defaults-from /Common/analytics }", "ANALYTICS_PARENT"),
        ("ltm profile analytics /Common/stats { defaults-from /Other/new_parent }", "ANALYTICS_PARENT"),
        ("pem policy /Common/rules { status enabled rules { traffic { precedence 10 gate-status enabled } } }", "PEM_PRECEDENCE"),
        ("pem policy /Common/rules { status enabled rules { traffic { precedence 10 gate-status disabled } } }", "PEM_GATE_STATUS"),
        ("security dos profile /Common/ddos { description \"app-service /Common/app_prod\" }", "APP_SERVICE_REFERENCE"),
        ("security anti-fraud profile /Common/fraud { description service app-service none }", "APP_SERVICE_REFERENCE"),
        ("sys application service /Common/shop { template none }", "APP_TEMPLATE_REFERENCE"),
        ("ltm rule /Common/event { when HTTP_REQUEST { return } }", "IRULE_EVENT"),
        ("ltm rule /Common/event { when HTTP_UNKNOWN_FUTURE { return } }", "IRULE_EVENT"),
        ("ltm rule /Common/event { when NO_SUCH_EVENT { return } when HTTP_REQUEST { return } }", "IRULE_EVENT"),
    ] {
        assert_ne!(predict(BASE,change).unwrap()["result"]["code"], code, "{change}");
    }
    let change = "sys application service /Common/shop { template /Common/shop_template }";
    let with_template = format!("{BASE}sys application template /Common/shop_template {{ }}\n");
    assert_ne!(
        predict(&with_template, change).unwrap()["result"]["code"],
        "APP_TEMPLATE_REFERENCE"
    );
}
