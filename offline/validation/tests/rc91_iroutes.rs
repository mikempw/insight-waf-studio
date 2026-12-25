//! Synthetic static predictions only. Neither the Tcl actions nor traffic
//! are executed by this test.
use serde_json::Value;
use studio_validation::predict;

const BASE: &str = "sys global-settings { hostname check.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const SERVICE: &str = r#"ltm node /Common/base_backend { address 192.0.2.42 }
ltm pool /Common/base_members { members { /Common/base_backend:9000 { address 192.0.2.42 } } monitor /Common/http }
ltm node /Common/route_backend { address 192.0.2.45 }
ltm pool /Common/route_members { members { /Common/route_backend:9000 { address 192.0.2.45 } } monitor /Common/http }
ltm rule /Common/choice {
    when HTTP_REQUEST { if { [HTTP::path] starts_with "/catalog" } { pool /Common/route_members } }
}
ltm virtual /Common/incoming { destination /Common/203.0.113.55:9443 ip-protocol tcp pool /Common/base_members profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } } rules { /Common/choice } }
"#;
const SSL: &str = " /Common/clientssl { context clientside }";
const HTTP: &str = " /Common/http { }";
const RULES: &str = " rules { /Common/choice }";

fn check(base: &str, change: &str, expected: &str) -> Value {
    let r = predict(base, change).unwrap();
    assert_eq!(r["result"]["prediction"], expected, "{change}\n{r}");
    if expected == "MODELED_PASS" {
        assert_eq!(r["strict"], "PASS");
        assert_eq!(r["result"]["code"], "STRICT_PASS");
        assert!(r["findings"].as_array().unwrap().is_empty());
    } else {
        assert_ne!(r["strict"], "PASS");
    }
    for key in ["eligible", "nativeVerified", "deploymentEnabled"] {
        assert_eq!(r[key], false);
    }
    if expected == "ACCEPTANCE_POSSIBLE" {
        assert_eq!(r["strict"], "REVIEW");
        assert_eq!(r["result"]["code"], "IRULE_SERVICE");
        for expected_code in ["IRULE_STATIC", "ROLLBACK_REQUIRED"] {
            assert!(r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == expected_code));
        }
    }
    r
}

fn event(new: &str) -> String {
    let mut lines = SERVICE.lines().collect::<Vec<_>>();
    lines[5] = new;
    lines.join("\n")
}

#[test]
fn renamed_rules_remain_static_and_lab_bound() {
    for base in [BASE.to_owned(), BASE.replace(" asm ", " apm ")] {
        for declaration in [
            SERVICE.to_owned(),
            event("    when CLIENT_ACCEPTED { pool /Common/route_members }"),
            event("    when HTTP_REQUEST { pool /Common/route_members }"),
            event(
                r#"    when HTTP_REQUEST { if { [HTTP::host] eq "orders.example.invalid" } { pool /Common/route_members } }"#,
            ),
        ] {
            let http = declaration.replace(SSL, "");
            for supported in [
                declaration,
                http.clone(),
                http.replace('\n', "\r\n"),
                http.replace(HTTP, " /Common/http { context all }"),
                http.replace(" pool /Common/base_members profiles", " profiles"),
                http.replace(
                    " pool /Common/route_members }",
                    " pool /Common/base_members }",
                ),
                http.replace(RULES, ""),
                http.replace(RULES, "").replace(HTTP, ""),
            ] {
                let held = supported.contains('\r')
                    || !supported.contains(RULES)
                    || (supported.contains(" if { ")
                        && !supported.contains(" pool /Common/base_members profiles"));
                check(
                    &base,
                    &supported,
                    if held {
                        "ACCEPTANCE_POSSIBLE"
                    } else {
                        "MODELED_PASS"
                    },
                );
            }
        }
    }
}

#[test]
fn no_rule_execution_or_speculation_outside_the_grammar() {
    for (from, to) in [
        ("    when", "  when"),
        ("HTTP_REQUEST", "HTTP_RESPONSE"),
        ("[HTTP::path]", "[HTTP::uri]"),
        ("starts_with", "contains"),
        ("/catalog", "/catalog?x"),
        ("/catalog", "/catalog/$value"),
        ("pool /Common/route_members }", "pool $target }"),
        (
            "pool /Common/route_members }",
            "pool /Common/route_members; return }",
        ),
        (
            "pool /Common/route_members }",
            "pool /Common/route_members } else { return }",
        ),
        (
            "\n}\nltm virtual",
            "\n    when CLIENT_ACCEPTED { return }\n}\nltm virtual",
        ),
        ("/Common/base_backend:9000", "/Common/base_backend:0"),
        (":9443", ":70000"),
        ("203.0.113.55", "192.0.2.42"),
        ("192.0.2.45", "192.0.2.42"),
        ("/Common/choice", "/External/choice"),
        (RULES, ""),
        (
            " /Common/base_members profiles",
            " /Common/route_members profiles",
        ),
    ] {
        let proposal = SERVICE.replace(from, to);
        assert_ne!(proposal, SERVICE);
        let out = predict(BASE, &proposal);
        assert!(
            !out.is_some_and(
                |v| v["result"]["prediction"] == "ACCEPTANCE_POSSIBLE" || v["strict"] == "PASS"
            ),
            "{proposal}"
        );
    }
    for (base, change) in [
        (
            format!("{BASE}ltm pool /Common/existing {{ }}\n"),
            SERVICE.to_owned(),
        ),
        (
            BASE.to_owned(),
            format!("{SERVICE}ltm pool /Common/extra {{ }}\n"),
        ),
        (
            BASE.to_owned(),
            SERVICE
                .replace(SSL, "")
                .replace("/Common/tcp { }", "/Common/tcp { } /Common/oneconnect { }"),
        ),
    ] {
        check(&base, &change, "UNKNOWN");
    }
}

#[test]
fn accepted_risky_forms_keep_their_review_and_detached_targets_still_matter() {
    let http = SERVICE.replace(SSL, "");
    for (proposal, warning) in [
        (
            http.replace("/Common/tcp", "/Common/fastL4"),
            "FASTL4_CONFLICT",
        ),
        (
            http.replace(RULES, " rules { /Common/choice /Common/choice }"),
            "DUPLICATE_REF",
        ),
    ] {
        let r = check(BASE, &proposal, "ACCEPTANCE_POSSIBLE");
        assert!(r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == warning));
    }
    let missing = http.replace("pool /Common/route_members }", "pool /Common/absent }");
    assert_ne!(missing, http);
    for proposal in [&missing, &missing.replace(RULES, "")] {
        check(BASE, proposal, "REJECTION_RISK");
        check(
            BASE,
            &proposal.replace("pool /Common/absent }", "pool /Common/route_members }"),
            if proposal.contains(RULES) {
                "MODELED_PASS"
            } else {
                "ACCEPTANCE_POSSIBLE"
            },
        );
    }
}

#[test]
fn client_event_and_http_event_have_different_profile_dependencies() {
    let http = event("    when HTTP_REQUEST { pool /Common/route_members }").replace(HTTP, "");
    let tcp = http.replace(SSL, "");
    for proposal in [
        http,
        tcp.clone(),
        tcp.replace("/Common/tcp", "/Common/fastL4"),
        tcp.replace("ip-protocol tcp", "ip-protocol udp")
            .replace("/Common/tcp", "/Common/udp"),
    ] {
        check(BASE, &proposal, "REJECTION_RISK");
        check(
            BASE,
            &proposal.replace("HTTP_REQUEST", "CLIENT_ACCEPTED"),
            if proposal.contains("/Common/tcp { }") {
                "MODELED_PASS"
            } else {
                "ACCEPTANCE_POSSIBLE"
            },
        );
    }
}

#[test]
fn listener_and_backend_references_are_distinct() {
    let http = SERVICE.replace(SSL, "");
    for (from, to) in [
        (
            "pool /Common/base_members profiles",
            "pool /Common/unlisted profiles",
        ),
        (RULES, " rules { /Common/unlisted }"),
        ("monitor /Common/http", "monitor /Common/not_present"),
        (
            "/Common/route_backend:9000 { address 192.0.2.45",
            "/Common/route_backend:9000 { address 192.0.2.46",
        ),
        (HTTP, ""),
        ("context clientside", "context serverside"),
    ] {
        let source = if from == "context clientside" {
            SERVICE
        } else {
            &http
        };
        let proposal = source.replace(from, to);
        assert_ne!(source, proposal);
        check(BASE, &proposal, "REJECTION_RISK");
    }
}
