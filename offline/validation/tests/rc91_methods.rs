use studio_validation::predict;

const LAB: &str = "sys global-settings { hostname lab.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const APP: &str = "ltm node /Common/default_node { address 192.0.2.14 }
ltm pool /Common/default_pool { members { /Common/default_node:8040 { address 192.0.2.14 } } monitor /Common/http }
ltm node /Common/report_node { address 192.0.2.27 }
ltm pool /Common/report_pool { members { /Common/report_node:8040 { address 192.0.2.27 } } monitor /Common/http }
ltm policy /Common/choose { controls { forwarding } requires { http } rules { route { ordinal 0 conditions { 0 { http-method all equals values { POST } } } actions { 0 { forward select pool /Common/report_pool } } } } strategy /Common/first-match }
ltm virtual /Common/api { destination /Common/198.51.100.115:8011 ip-protocol tcp pool /Common/default_pool profiles { /Common/tcp { } /Common/http { } } policies { /Common/choose { } } }
";
const TEST: &str = "http-method all equals values { POST }";
const FALLBACK: &str = " } strategy /Common/first-match";
const ATTACH: &str = "asm enable policy /Common/guard";

fn guard(ending: &str) -> String {
    let guarded=APP
    .replace("ltm policy /Common/choose", "asm policy /Common/guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }\nltm policy /Common/choose")
    .replace("controls { forwarding }", "controls { asm forwarding }")
    .replace("0 { forward select", "0 { asm enable policy /Common/guard } 1 { forward select")
    .replace("/Common/http { }","/Common/http { } /Common/websecurity { }");
    if ending.is_empty() {
        return guarded;
    }
    guarded.replace(FALLBACK,&format!(" other {{ ordinal 1 actions {{ 0 {{ {ending} }} 1 {{ forward select pool /Common/default_pool }} }} }}{FALLBACK}"))
}

fn check(app: &str, failure: Option<&str>) {
    for profile in ["asm", "apm"] {
        let base = LAB.replace("provision asm", &format!("provision {profile}"));
        let p = predict(&base, app).unwrap();
        if let Some(code) = failure {
            assert_eq!(p["strict"], "FAIL", "{p}\n{app}");
            assert_eq!(p["result"]["prediction"], "REJECTION_RISK");
            assert_eq!(p["result"]["code"], "STRICT_FAILURE");
            assert!(
                p["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry == code),
                "{p}\n{app}"
            );
        } else {
            assert_eq!(p["strict"], "REVIEW", "{p}\n{app}");
            assert_eq!(p["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
        }
        for flag in ["nativeVerified", "eligible", "deploymentEnabled"] {
            assert_eq!(p[flag], false)
        }
    }
}

fn modeled(app: &str) {
    for profile in ["asm", "apm"] {
        let base = LAB.replace("provision asm", &format!("provision {profile}"));
        let p = predict(&base, app).unwrap();
        assert_eq!(p["strict"], "PASS", "{p}\n{app}");
        assert_eq!(p["result"]["prediction"], "MODELED_PASS");
        assert_eq!(p["result"]["code"], "STRICT_PASS");
        for flag in ["nativeVerified", "eligible", "deploymentEnabled"] {
            assert_eq!(p[flag], false)
        }
    }
}

#[test]
fn unsupported_predicates_or_services_never_receive_acceptance() {
    let invalid = [
        APP.replace("POST", "GET GET"),
        APP.replace("POST", "GET POST PUT DELETE"),
        APP.replace("POST", "REPORT;DELETE"),
        APP.replace("POST", "GET42"),
        APP.replace("0 { http-method", "3 { http-method"),
        APP.replace("all equals", "all starts-with"),
        APP.replace("all equals", "all not not equals"),
        APP.replace("all equals", "all case-sensitive case-insensitive equals"),
        APP.replace("all equals", "all equals values { GET } equals"),
        APP.replace(
            TEST,
            &format!("{TEST} }} 1 {{ http-uri path starts-with values {{ /v1/* }}"),
        ),
        APP.replace("first-match", "best-match"),
        APP.replace("profiles {", "profiles { /Common/http { }"),
        APP.replace("report_node:8040", "default_node:8040"),
        APP.replace("policies { /Common/choose", "policies { /Common/unknown"),
        APP.replace("monitor /Common/http", "monitor /Common/missing"),
        APP.replace("select pool", "select invalid pool"),
        guard(ATTACH).replace(
            "enable policy /Common/guard",
            "enable policy /Common/missing",
        ),
        guard(ATTACH).replace("blocking-mode enabled", "blocking-mode disabled"),
        format!("{APP}ltm node /Common/unused {{ address 192.0.2.88 }}\n"),
    ];
    for app in invalid {
        if let Some(p) = predict(LAB, &app) {
            assert_ne!(
                p["result"]["prediction"], "ACCEPTANCE_POSSIBLE",
                "{p}\n{app}"
            );
            assert_ne!(p["result"]["prediction"], "MODELED_PASS", "{p}\n{app}");
        }
    }
    let other = format!("{LAB}ltm node /Common/another {{ address 192.0.2.69 }}\n");
    let p = predict(&other, APP).unwrap();
    assert_eq!(p["strict"], "REVIEW");
    assert_eq!(p["result"]["prediction"], "UNKNOWN");
}

#[test]
fn method_conditions_preserve_strict_holds_and_require_a_complete_service() {
    let secure = APP.replace(
        "/Common/http { }",
        "/Common/http { } /Common/clientssl { context clientside }",
    );
    for service in [APP, secure.as_str()] {
        for predicate in [
            "http-method all equals values { POST }",
            "http-method all equals values { GET POST }",
            "http-method all values { POST }",
            "http-method request all equals values { POST }",
            "http-method equals values { POST }",
            "http-method all not equals values { GET HEAD }",
            "http-method all case-sensitive equals values { post }",
            "http-method all case-insensitive equals values { POST }",
            "http-method all equals values { POST } } 1 { http-host host equals values { api.example.invalid } } 2 { http-uri path starts-with values { /audit }",
        ]{
           modeled(&service.replace(TEST,predicate));
        }
        for name in ["CUSTOM", "post"] {
            check(&service.replace("POST", name), None);
        }
        for (predicate, finding) in [
            (
                "http-method proxy-request all equals values { POST }",
                "POLICY_METHOD_PROXY",
            ),
            (
                "http-method response all equals values { POST }",
                "POLICY_METHOD_EVENT",
            ),
            ("http-method all invalid values { POST }", "POLICY_OPERATOR"),
            ("http-method path equals values { POST }", "POLICY_SELECTOR"),
            ("http-method all equals values { }", "POLICY_VALUES"),
            ("http-method all equals", "POLICY_VALUES_REQUIRED"),
        ] {
            check(&service.replace(TEST, predicate), Some(finding));
        }
        check(
            &service.replace("/Common/http { } ", ""),
            Some("POLICY_HTTP_PROFILE"),
        );
        check(
            &service.replace(
                "select pool /Common/report_pool",
                "select pool /Common/absent",
            ),
            Some("UNRESOLVED"),
        );
    }
}

#[test]
fn explicit_waf_fallbacks_are_distinct_from_verified_protection() {
    for choice in [ATTACH, "asm disable"] {
        let app = guard(choice);
        let tls = app.replace(
            "/Common/websecurity { }",
            "/Common/websecurity { } /Common/clientssl { context clientside }",
        );
        for service in [&app, &tls] {
            if choice == ATTACH {
                modeled(service);
            } else {
                check(service, None);
                let forecast = predict(LAB, service).unwrap();
                assert!(forecast["result"]["action"]
                    .as_str()
                    .unwrap()
                    .contains("disables WAF"));
            }
            // A held extension verb must retain the original branch caution.
            let custom = service.replace("POST", "CUSTOM");
            check(&custom, None);
            let hint = if choice == ATTACH {
                "Both branches"
            } else {
                "disables WAF"
            };
            assert!(predict(LAB, &custom).unwrap()["result"]["action"]
                .as_str()
                .unwrap()
                .contains(hint));
        }
        check(
            &tls.replace("all equals", "response all equals"),
            Some("POLICY_METHOD_EVENT"),
        );
    }
    let first = guard(ATTACH)
        .replace("route { ordinal 0", "route { ordinal 1")
        .replace("other { ordinal 1", "other { ordinal 0");
    check(&first, None);
    let report = predict(LAB, &first).unwrap();
    assert!(report["result"]["action"]
        .as_str()
        .unwrap()
        .contains("shadowing"));
}

#[test]
fn an_unconditional_rule_needs_an_explicit_asm_action() {
    let conditional = guard("");
    let forward=conditional.replace(FALLBACK,&format!(" other {{ ordinal 1 actions {{ 0 {{ forward select pool /Common/default_pool }} }} }}{FALLBACK}"));
    for (case, code) in [
        (conditional, "WAF_MISSING_FALLBACK"),
        (forward, "WAF_FALLBACK_ACTION"),
    ] {
        check(&case, Some(code));
    }
}
