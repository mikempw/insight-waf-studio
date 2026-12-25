//! Forward guidance on an isolated two-member application. The predictor
//! cannot establish what traffic, headers or trusted proxies are present.
use serde_json::Value;
use studio_validation::predict;

const LAB: &str = "sys global-settings { hostname check.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
fn service(tls: bool, settings: &str) -> String {
    let (frontend, client) = if tls {
        (9443, " /Common/clientssl { context clientside }")
    } else {
        (9090, "")
    };
    format!(
        "ltm profile http /Common/transit_layer {{ defaults-from /Common/http {settings} }}
ltm node /Common/transit_north {{ address 192.0.2.39 }}
ltm node /Common/transit_south {{ address 192.0.2.47 }}
ltm pool /Common/transit_routes {{ members {{ /Common/transit_north:9020 {{ address 192.0.2.39 }} /Common/transit_south:9020 {{ address 192.0.2.47 }} }} monitor /Common/http load-balancing-mode round-robin }}
ltm virtual /Common/transit_service {{ destination /Common/203.0.113.11:{frontend} ip-protocol tcp pool /Common/transit_routes profiles {{ /Common/tcp {{ }} /Common/transit_layer {{ }}{client} }} source-address-translation {{ type automap }} }}
"
    )
}

fn check(change: &str, prediction: &str) -> Value {
    let mut result = Value::Null;
    for profile in ["asm", "apm"] {
        let p = predict(&LAB.replace("asm", profile), change).unwrap();
        assert_eq!(p["result"]["prediction"], prediction, "{p} {change}");
        for key in ["nativeVerified", "deploymentEnabled", "eligible"] {
            assert_eq!(p[key], false);
        }
        if prediction == "ACCEPTANCE_POSSIBLE" {
            assert_eq!(p["strict"], "REVIEW");
        }
        result = p["result"].clone();
    }
    result
}

#[test]
fn dependencies_and_repeated_fields_are_distinct() {
    for tls in [false, true] {
        let change = service(tls, "insert-xforwarded-for enabled");
        for broken in [
            change.replace("defaults-from /Common/http", "defaults-from /Common/tcp"),
            change.replace(
                "defaults-from /Common/http",
                "defaults-from /Common/absent_parent",
            ),
            change.replace("transit_layer { }", "missing_profile { }"),
        ] {
            assert_ne!(change, broken);
            check(&broken, "REJECTION_RISK");
        }
        let repeated = service(
            tls,
            "insert-xforwarded-for enabled insert-xforwarded-for disabled",
        );
        let result = check(&repeated, "REJECTION_RISK");
        assert_eq!(result["code"], "STRICT_FAILURE");
        for profile in ["asm", "apm"] {
            let checked = predict(&LAB.replace("asm", profile), &repeated).unwrap();
            assert_eq!(checked["strict"], "FAIL");
            assert!(checked["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f == "HTTP_OPTIONS_REPEAT"));
        }
    }
}

#[test]
fn incomplete_or_changed_topology_cannot_borrow_an_advisory() {
    let text = service(
        true,
        "insert-xforwarded-for enabled insert-xforwarded-for disabled",
    );
    let entered = |base: &str, change: &str| {
        if let Some(p) = predict(base, change) {
            assert_ne!(p["result"]["code"], "HTTP_OPTIONS_REPEAT", "{p} {change}");
            assert_ne!(
                p["result"]["prediction"], "ACCEPTANCE_POSSIBLE",
                "{p} {change}"
            );
            assert_ne!(p["result"]["prediction"], "MODELED_PASS", "{p} {change}");
        }
    };
    for change in [
        text.replace("transit_south:9020", "transit_south:9021"),
        text.replace("transit_layer { }", "transit_south { }"),
        text.replace("/Common/transit_layer { }", "/Common/http { }"),
        text.replace("context clientside", "context serverside"),
        text.replace("type automap", "type none"),
        text.replace(
            "insert-xforwarded-for disabled",
            "insert-xforwarded-for disabled unsupported on",
        ),
        text.replace(
            "ltm virtual ",
            "ltm pool /Common/extra_pool { }\nltm virtual ",
        ),
    ] {
        assert_ne!(text, change);
        entered(LAB, &change);
    }
    entered(&format!("{LAB}ltm pool /Common/extra_pool {{ }}\n"), &text);
}

const FULL:&str="insert-xforwarded-for enabled accept-xff disabled oneconnect-transformations enabled proxy-type reverse redirect-rewrite matching request-chunking rechunk response-chunking rechunk";

fn secured(waf: bool, access: bool, cookie: bool, fields: &str) -> String {
    let mut defs = String::new();
    let mut profiles = String::new();
    let mut after = String::new();
    if cookie {
        after.push_str(" persist { /Common/cookie { default yes } }");
    }
    if waf {
        defs.push_str("asm policy /Common/transit_guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/transit_enforce { controls { asm } requires { http } rules { inspect { ordinal 0 actions { 0 { asm enable policy /Common/transit_guard } } } } strategy /Common/first-match }
");
        profiles.push_str(" /Common/websecurity { }");
        after.push_str(" policies { /Common/transit_enforce { } }");
    }
    if access {
        defs.push_str("apm policy access-policy /Common/transit_gate { type access-policy }
apm profile access /Common/transit_auth { access-policy /Common/transit_gate log-settings { /Common/default-log-setting } }
");
        profiles.push_str(" /Common/transit_auth { }");
    }
    service(true, fields)
        .replace("ltm virtual ", &(defs + "ltm virtual "))
        .replace(
            "clientside } } source-address",
            &format!("clientside }}{profiles} }}{after} source-address"),
        )
}

#[test]
fn policy_chains_require_each_explicit_dependency() {
    for (waf, access) in [(true, false), (false, true), (true, true)] {
        for cookie in [false, true] {
            let text = secured(waf, access, cookie, "insert-xforwarded-for enabled");
            check(&text, "ACCEPTANCE_POSSIBLE");
            check(
                &text.replace(
                    "defaults-from /Common/http",
                    "defaults-from /Common/no_http",
                ),
                "REJECTION_RISK",
            );
            let reverse = secured(waf, access, cookie, FULL);
            check(&reverse, "ACCEPTANCE_POSSIBLE");
            check(&reverse.replace("reverse", "transparent"), "REJECTION_RISK");
        }
    }
    let text = secured(true, true, true, FULL);
    for variant in [
        text.replace(
            "asm enable policy /Common/transit_guard",
            "asm enable policy /Common/transit_other",
        ),
        text.replace(
            "access-policy /Common/transit_gate log",
            "access-policy /Common/not_found log",
        ),
        text.replace("default-log-setting", "other-log-setting"),
        text.replace("blocking-mode enabled", "blocking-mode disabled"),
        text.replace("/Common/cookie", "/Common/source_addr"),
        text.replace("default yes", "default no"),
        text.replace("/Common/clientssl { context clientside } ", ""),
        text.replace("ordinal 0", "ordinal 7"),
        text.replace("rechunk }", "rechunk unknown on }"),
    ] {
        assert_ne!(variant, text);
        if let Some(p) = predict(LAB, &variant) {
            assert_ne!(
                p["result"]["prediction"], "ACCEPTANCE_POSSIBLE",
                "{p} {variant}"
            );
            assert_ne!(p["result"]["prediction"], "MODELED_PASS", "{p} {variant}");
        }
    }
}

#[test]
fn missing_parent_or_transport_never_becomes_a_verified_pass() {
    for tls in [false, true] {
        let omitted = service(tls, "insert-xforwarded-for enabled")
            .replace("defaults-from /Common/http ", "");
        assert_eq!(
            check(&omitted, "ACCEPTANCE_POSSIBLE")["code"],
            "HTTP_OPTIONS_PARENT"
        );
        let without_tcp = service(tls, FULL).replace("/Common/tcp { } ", "");
        assert_eq!(
            check(&without_tcp, "ACCEPTANCE_POSSIBLE")["code"],
            "HTTP_OPTIONS_TRANSPORT"
        );
        let unmeasured = without_tcp.replace("accept-xff disabled", "accept-xff enabled");
        check(&unmeasured, "UNKNOWN");
    }
}

#[test]
fn explicit_and_transparent_modes_are_distinct() {
    for tls in [false, true] {
        for profile in ["proxy-type reverse", FULL] {
            let declaration = service(tls, profile);
            check(
                &declaration.replace("reverse", "explicit"),
                "REJECTION_RISK",
            );
            let accepted = check(
                &declaration.replace("reverse", "transparent"),
                "ACCEPTANCE_POSSIBLE",
            );
            assert!(accepted["action"].as_str().unwrap().contains("transparent"));
        }
        for side in ["clientside", "serverside"] {
            let change = service(tls, FULL).replace(
                "transit_layer { }",
                &format!("transit_layer {{ context {side} }}"),
            );
            check(&change, "REJECTION_RISK");
        }
        for kind in ["request-chunking", "response-chunking"] {
            for value in ["preserve", "selective"] {
                check(&service(tls, &format!("{kind} {value}")), "REJECTION_RISK");
            }
        }
    }
}

const RESOLVER: &str = "net dns-resolver /Common/transit_dns { }\n";
fn explicit(change: &str) -> String {
    change.replace(
        "proxy-type reverse",
        "proxy-type explicit explicit-proxy { dns-resolver /Common/transit_dns }",
    )
}

#[test]
fn attached_empty_resolver_is_an_advisory_only() {
    let mut examples = Vec::new();
    for tls in [false, true] {
        examples.push(service(tls, "proxy-type reverse"));
        examples.push(service(tls, FULL));
    }
    for (waf, access) in [(true, false), (false, true), (true, true)] {
        for cookie in [false, true] {
            examples.push(secured(waf, access, cookie, FULL));
        }
    }
    for original in examples {
        let with_link = explicit(&original);
        let linked = check(&format!("{RESOLVER}{with_link}"), "ACCEPTANCE_POSSIBLE");
        assert_eq!(linked["code"], "HTTP_OPTIONS_RESOLVER");
        assert!(linked["action"]
            .as_str()
            .unwrap()
            .contains("empty DNS resolver"));
        check(&with_link, "REJECTION_RISK");
        let unused = original.replace("reverse", "explicit");
        check(&format!("{RESOLVER}{unused}"), "REJECTION_RISK");
    }
}

#[test]
fn name_only_or_incomplete_resolver_cannot_claim_address_resolution() {
    let app = service(true, FULL);
    check(&explicit(&app), "REJECTION_RISK");
    check(
        &format!("{RESOLVER}{}", app.replace("reverse", "explicit")),
        "REJECTION_RISK",
    );
    let text = format!("{RESOLVER}{}", explicit(&app));
    for edited in [
        text.replace("transit_dns { }", "transit_dns { route-domain /Common/0 }"),
        text.replace("transit_dns { }", "other_dns { }"),
        text.replace("transit_dns { }", "transit_layer { }"),
        text.replace(
            "dns-resolver /Common/transit_dns }",
            "dns-resolver /Common/transit_dns extra disabled }",
        ),
        text.replace("transit_layer { }", "transit_alias { }"),
        text.replace("transit_layer { }", "transit_layer { context all }"),
        text.replace("type automap", "type none"),
        text.replace("accept-xff disabled", "accept-xff enabled"),
        text.replace("clientside", "serverside"),
    ] {
        assert_ne!(edited, text);
        if let Some(p) = predict(LAB, &edited) {
            assert_ne!(
                p["result"]["prediction"], "ACCEPTANCE_POSSIBLE",
                "{p} {edited}"
            );
            assert_ne!(p["result"]["prediction"], "MODELED_PASS", "{p} {edited}");
        }
    }
}
