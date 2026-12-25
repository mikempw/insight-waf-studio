//! Bounded configuration comparisons only. No HTTP header content,
//! network requests, or inference of trusted identity.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const RELEASE: &str = "17.5.1.6";
const BASE: &str = "sys provision ltm { level nominal }\n";
const NAME: &str = "/Common/edge_http";
const SETTINGS:&str="insert-xforwarded-for enabled accept-xff disabled oneconnect-transformations enabled proxy-type reverse redirect-rewrite matching request-chunking rechunk response-chunking rechunk";
const SERVICE:&str="ltm node /Common/east { address 192.0.2.13 }
ltm node /Common/west { address 192.0.2.14 }
ltm pool /Common/web { members { /Common/east:8080 { address 192.0.2.13 } /Common/west:8080 { address 192.0.2.14 } } monitor /Common/http }
ltm virtual /Common/shop { destination /Common/198.51.100.242:8081 ip-protocol tcp pool /Common/web profiles { /Common/tcp { } /Common/edge_http { } } source-address-translation { type automap } }
";
fn profile(settings: &str) -> String {
    format!("ltm profile http {NAME} {{ defaults-from /Common/http {settings} }}\n")
}
fn service(tls: bool, settings: &str) -> String {
    let mut s = profile(settings) + SERVICE;
    if tls {
        s = s.replace(
            " /Common/tcp { }",
            " /Common/tcp { } /Common/clientssl { context clientside }",
        );
    }
    s
}
fn run(mode: &str, base: &str, change: &str, undo: Option<&str>) -> Value {
    let request = json!({"source":"203.0.113.11","destination":"198.51.100.242","port":8081,"protocol":"tcp","uri":"/catalog","hostname":"store.example.invalid"});
    verify_with_flow(
        mode,
        base,
        change,
        "",
        RELEASE,
        0,
        undo,
        true,
        Some(&request.to_string()),
    )
}
fn audit(text: &str) -> Value {
    run("audit", text, "", None)
}
fn settings(t: &Value) -> &Value {
    let v = &t["http_options"];
    for key in ["native_verified", "traffic_verified", "headers_verified"] {
        assert_eq!(v[key], false);
    }
    assert!(v["reason"].as_str().is_some_and(|s| !s.is_empty()));
    if v["status"] == "UNRESOLVED" {
        for key in [
            "profile",
            "client_ssl",
            "insert_xforwarded_for",
            "oneconnect_transformations",
            "accept_xff",
            "proxy_type",
            "redirect_rewrite",
            "request_chunking",
            "response_chunking",
        ] {
            assert!(v[key].is_null(), "{v}");
        }
    }
    v
}
#[test]
fn exact_settings_depend_on_attachment_and_not_service_port() {
    for tls in [false, true] {
        for context in ["", "context all"] {
            let text = service(tls, SETTINGS)
                .replace("edge_http { }", &format!("edge_http {{ {context} }}"));
            let r = run("merge", BASE, &text, None);
            assert_eq!(r["status"], "PASS", "{}", r["findings"]);
            assert_eq!(r["native_verified"], false);
            assert_eq!(r["flow"]["review"], true);
            let t = &r["flow"]["after"];
            let o = settings(t);
            assert_eq!(o["status"], "CONFIGURED");
            assert_eq!(o["client_ssl"], tls);
            assert_eq!(o["profile"], NAME);
            assert_eq!(o["insert_xforwarded_for"], true);
            assert_eq!(o["accept_xff"], false);
            assert_eq!(o["oneconnect_transformations"], true);
            assert_eq!(o["proxy_type"], "reverse");
            assert_eq!(o["redirect_rewrite"], "matching");
            assert_eq!(o["request_chunking"], "rechunk");
            assert_eq!(o["response_chunking"], "rechunk");
            assert_eq!(t["member_count"], 2);
            assert!(!o.to_string().contains("store.example.invalid"));
            assert!(t.get("http_stack").is_none());
            assert_eq!(r["rollback_gate"]["verified"], true);
            assert_eq!(r["flow"]["rollback"]["matches_modeled_path"], true);
            assert!(r["flow"]["rollback"]["trace"].get("http_options").is_none());
        }
    }
}
#[test]
fn accepted_xff_is_not_a_trust_decision_or_inferred_insertion() {
    let r = audit(&service(false, "accept-xff enabled"));
    let trace = settings(&r["flow"]["before"]);
    assert_eq!(trace["accept_xff"], true);
    assert!(trace["reason"].as_str().unwrap().contains("proxies"));
    for k in [
        "insert_xforwarded_for",
        "oneconnect_transformations",
        "proxy_type",
        "redirect_rewrite",
        "request_chunking",
        "response_chunking",
    ] {
        assert!(trace[k].is_null());
    }
}
#[test]
fn stock_and_parent_only_profiles_keep_prior_behavior() {
    for text in [
        SERVICE.replace(NAME, "/Common/http"),
        service(false, ""),
        service(true, SETTINGS).replace("/Common/edge_http { }", "/Common/http { }"),
    ] {
        assert!(audit(&text)["flow"]["before"].get("http_options").is_none());
    }
}
#[test]
fn simple_reuse_keeps_its_separate_connection_diagnostic() {
    let text = service(true, SETTINGS)
        .replace("/Common/tcp { }", "/Common/tcp { } /Common/oneconnect { }");
    let r = run("merge", BASE, &text, None);
    let trace = &r["flow"]["after"];
    assert_eq!(settings(trace)["status"], "CONFIGURED");
    assert_eq!(trace["http_stack"]["status"], "CONFIGURED");
    assert_eq!(trace["http_stack"]["traffic_verified"], false);
    for side in ["client", "server"] {
        assert_eq!(trace["http_stack"][side]["http"], NAME);
        assert_eq!(
            trace["http_stack"][side]["oneconnect"],
            "/Common/oneconnect"
        );
    }
}
#[test]
fn effective_edits_and_undo_are_computed_on_profile_state() {
    let base = service(true, SETTINGS);
    let fields = "accept-xff enabled insert-xforwarded-for disabled response-chunking sustain";
    let tx = format!("modify ltm profile http {NAME} {fields}");
    let edit = format!("ltm profile http {NAME} {{ {fields} }}");
    for (mode, change) in [("merge", edit), ("transaction", tx)] {
        let r = run(mode, &base, &change, None);
        assert_eq!(
            r["status"], "PASS",
            "{mode} {} {}",
            r["findings"], r["generated_rollback"]
        );
        let f = &r["flow"];
        assert_eq!(f["changed_fields"], json!(["http_options"]));
        assert_eq!(settings(&f["before"]), settings(&f["rollback"]["trace"]));
        assert_eq!(f["rollback"]["matches_modeled_path"], true);
        let after = settings(&f["after"]);
        assert_eq!(after["accept_xff"], true);
        assert_eq!(after["insert_xforwarded_for"], false);
        assert_eq!(after["request_chunking"], "rechunk");
        assert_eq!(after["response_chunking"], "sustain");
        let undo = r["generated_rollback"]["script"].as_str().unwrap();
        for field in [
            "accept-xff disabled",
            "insert-xforwarded-for enabled",
            "response-chunking rechunk",
        ] {
            assert!(undo.contains(field), "{undo}");
        }
        let exact = run(mode, &base, &change, Some(undo));
        assert_eq!(exact["rollback_gate"]["verified"], true);
        let wrong = undo.replace("accept-xff disabled", "accept-xff enabled");
        assert_ne!(
            run(mode, &base, &change, Some(&wrong))["rollback_gate"]["verified"],
            true
        );
    }
}
#[test]
fn new_profile_undo_requires_listener_first_and_no_borrowed_defaults() {
    let text = service(false, SETTINGS);
    let r = run("merge", BASE, &text, None);
    let script = r["generated_rollback"]["script"].as_str().unwrap();
    let drop = "delete ltm profile http /Common/edge_http";
    assert!(script.find("delete ltm virtual").unwrap() < script.find(drop).unwrap());
    let unsafe_order = format!("{drop}\n{}", script.replace(drop, ""));
    for undo in [script.replace(drop, ""), unsafe_order] {
        let bad = run("merge", BASE, &text, Some(&undo));
        assert_ne!(bad["rollback_gate"]["verified"], true);
    }
    for field in ["accept-xff disabled", "response-chunking rechunk"] {
        let baseline = text.replace(field, "");
        let change = format!("ltm profile http {NAME} {{ {field} }}");
        assert_ne!(
            run("merge", &baseline, &change, None)["rollback_gate"]["verified"],
            true
        );
    }
}
#[test]
fn ambiguous_combinations_do_not_disclose_partial_profile_settings() {
    let valid = service(true, SETTINGS);
    for (from, to) in [
        ("edge_http { }", "edge_http { context clientside }"),
        ("edge_http { }", "edge_http { context serverside }"),
        ("edge_http { }", "edge_http { context all context all }"),
        ("edge_http { }", "edge_http { } /Common/http { }"),
        ("context clientside", "context serverside"),
        (" /Common/tcp { }", ""),
        (" /Common/tcp { }", " /Common/tcp { context clientside }"),
        (
            "defaults-from /Common/http",
            "defaults-from /Common/unknown",
        ),
        ("defaults-from /Common/http", "defaults-from /Common/tcp"),
        (
            "accept-xff disabled",
            "accept-xff enabled accept-xff disabled",
        ),
        ("accept-xff disabled", "accept-xff invalid"),
        ("response-chunking rechunk", "response-chunking invalid"),
        (
            "response-chunking rechunk",
            "response-chunking rechunk unknown-field enabled",
        ),
        (
            " source-address-translation",
            " rules { /Common/dynamic } source-address-translation",
        ),
    ] {
        let text = valid.replace(from, to);
        assert_ne!(text, valid);
        let r = audit(&text);
        assert_eq!(
            settings(&r["flow"]["before"])["status"],
            "UNRESOLVED",
            "{to}"
        );
    }
    for alias in [
        "ltm profile tcp /Common/edge_http { defaults-from /Common/tcp }",
        "ltm profile http /Common/http { defaults-from /Common/http }",
        "apm profile access /Common/edge_http { }",
    ] {
        let r = audit(&format!("{valid}{alias}"));
        assert_eq!(settings(&r["flow"]["before"])["status"], "UNRESOLVED");
    }
}

#[test]
fn measured_profile_rejections_are_distinct_from_missing_evidence() {
    for tls in [false, true] {
        let valid = service(tls, SETTINGS);
        for (from, to, code, id) in [
            (
                "request-chunking rechunk",
                "request-chunking preserve",
                "FIELD_VALUE",
                "01070281",
            ),
            (
                "response-chunking rechunk",
                "response-chunking selective",
                "FIELD_VALUE",
                "01070281",
            ),
            (
                "proxy-type reverse",
                "proxy-type explicit",
                "HTTP_OPTIONS_PROXY",
                "010717e8",
            ),
            (
                "edge_http { }",
                "edge_http { } /Common/http { }",
                "HTTP_OPTIONS_OVERLAP",
                "01070097",
            ),
            (
                "edge_http { }",
                "edge_http { context clientside }",
                "HTTP_CONTEXT_INCOMPLETE",
                "01070734",
            ),
            (
                "edge_http { }",
                "edge_http { context serverside }",
                "HTTP_CONTEXT_INCOMPLETE",
                "01070734",
            ),
        ] {
            let r = run("merge", BASE, &valid.replace(from, to), None);
            assert_eq!(r["forward_status"], "FAIL", "{to}: {}", r["findings"]);
            assert!(r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == code && f["f5_reference"]["message_id"] == id));
            assert_ne!(r["rollback_gate"]["verified"], true);
        }
        for (from, to, code) in [
            (
                "proxy-type reverse",
                "proxy-type transparent",
                "HTTP_OPTIONS_PROXY",
            ),
            ("defaults-from /Common/http", "", "HTTP_OPTIONS_PARENT"),
            ("/Common/tcp { }", "", "HTTP_OPTIONS_TRANSPORT"),
        ] {
            let r = run("merge", BASE, &valid.replace(from, to), None);
            assert_eq!(r["status"], "REVIEW", "{}", r["findings"]);
            assert_eq!(settings(&r["flow"]["after"])["status"], "UNRESOLVED");
            assert!(r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == code && f.get("f5_reference").is_none()));
            assert_ne!(r["rollback_gate"]["verified"], true);
        }
    }
}

#[test]
fn imported_profile_is_checked_when_service_is_attached() {
    for settings in [
        "accept-xff invalid",
        "proxy-type explicit",
        "response-chunking selective",
        "insert-xforwarded-for enabled unseen-field enabled",
        "insert-xforwarded-for enabled insert-xforwarded-for disabled",
    ] {
        let r = run("merge", &profile(settings), SERVICE, None);
        assert_ne!(r["status"], "PASS", "{settings}: {}", r["findings"]);
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
}

#[test]
fn proxy_resolver_cleanup_is_structural_only_and_must_be_last() {
    const RESOLVER: &str = "net dns-resolver /Common/public_dns";
    let bare = service(true, "proxy-type explicit");
    let linked = bare.replace(
        "proxy-type explicit",
        "proxy-type explicit explicit-proxy { dns-resolver /Common/public_dns }",
    );
    let proposal = format!("{RESOLVER} {{ }}\n{linked}");
    let cleanup="delete ltm virtual /Common/shop\ndelete ltm pool /Common/web\ndelete ltm node /Common/east\ndelete ltm node /Common/west\ndelete ltm profile http /Common/edge_http";
    let undo = format!("{cleanup}\ndelete {RESOLVER}");
    let r = run("merge", BASE, &proposal, Some(&undo));
    assert_eq!(
        r["manual_rollback"]["matches_baseline"], true,
        "{}",
        r["findings"]
    );
    assert_eq!(r["status"], "REVIEW");
    assert_ne!(r["rollback_gate"]["verified"], true);
    assert_eq!(settings(&r["flow"]["after"])["status"], "UNRESOLVED");
    for (base, text, script) in [
        (BASE.to_owned(), proposal.clone(), cleanup.to_owned()),
        (
            BASE.to_owned(),
            proposal.clone(),
            format!("delete {RESOLVER}\n{cleanup}"),
        ),
        (
            BASE.to_owned(),
            proposal.replace("public_dns { }", "public_dns { cache-size 1234 }"),
            undo.clone(),
        ),
        (format!("{RESOLVER} {{ }}"), proposal.clone(), undo.clone()),
        (
            BASE.to_owned(),
            proposal.clone(),
            undo.replace(
                "delete net dns-resolver /Common/public_dns",
                "delete net dns-resolver public_dns",
            ),
        ),
    ] {
        let failed = run("merge", &base, &text, Some(&script));
        assert_ne!(
            failed["manual_rollback"]["matches_baseline"], true,
            "{script} {}",
            failed["findings"]
        );
        assert_ne!(failed["rollback_gate"]["verified"], true);
    }
    assert_eq!(
        run("merge", BASE, &format!("{RESOLVER} {{ }}\n{bare}"), None)["status"],
        "FAIL"
    );
    let missing = run("merge", BASE, &linked, None);
    assert!(missing["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "UNRESOLVED" && f["message"].as_str().unwrap().contains(RESOLVER)));
}

#[test]
fn security_attachments_preserve_configuration_visibility_without_proving_enforcement() {
    let policies="asm policy /Common/guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/protect { controls { asm } requires { http } rules { inspect { ordinal 0 actions { 0 { asm enable policy /Common/guard } } } } strategy /Common/first-match }
apm policy access-policy /Common/login { type access-policy }
apm profile access /Common/gate { access-policy /Common/login log-settings { /Common/default-log-setting } }";
    let service=service(true, SETTINGS)
        .replace("edge_http { }","edge_http { } /Common/websecurity { } /Common/gate { }")
        .replace("source-address-translation","policies { /Common/protect { } } persist { /Common/cookie { default yes } } source-address-translation");
    let combined = format!("{policies}\n{service}");
    let r = run("merge", BASE, &combined, None);
    assert_eq!(r["status"], "REVIEW", "{}", r["findings"]);
    assert_ne!(r["rollback_gate"]["verified"], true);
    let t = &r["flow"]["after"];
    assert_eq!(settings(t)["status"], "CONFIGURED");
    assert_eq!(t["access"]["profile"], "/Common/gate");
    for (from, to) in [
        ("policies { /Common/protect", "policies { /Common/missing"),
        (
            "access-policy /Common/login log-settings",
            "access-policy /Common/missing log-settings",
        ),
        ("default yes", "default no"),
    ] {
        let held = audit(&combined.replace(from, to));
        assert_eq!(settings(&held["flow"]["before"])["status"], "UNRESOLVED");
    }
}

#[test]
fn removable_http_declarations_keep_operational_holds() {
    let run = |mode: &str, base: &str, change: &str, undo: Option<&str>| {
        verify_with_flow(mode, base, change, "", RELEASE, 0, undo, true, None)
    };
    for module in ["asm", "apm"] {
        let base = format!("sys global-settings {{ hostname lab.example.invalid }}\nsys provision {module} {{ level nominal }}\n{BASE}");
        let full = service(false, SETTINGS)
            .replace(
                "monitor /Common/http",
                "monitor /Common/http load-balancing-mode round-robin",
            )
            .replace("242:8081", "242:80");
        for (change, code) in [
            (
                full.replace("proxy-type reverse", "proxy-type transparent"),
                "HTTP_OPTIONS_PROXY",
            ),
            (
                full.replace(SETTINGS, "proxy-type transparent"),
                "HTTP_OPTIONS_PROXY",
            ),
            (
                full.replace(
                    &format!("defaults-from /Common/http {SETTINGS}"),
                    "insert-xforwarded-for enabled",
                ),
                "HTTP_OPTIONS_PARENT",
            ),
            (
                full.replace("/Common/tcp { } ", ""),
                "HTTP_OPTIONS_TRANSPORT",
            ),
        ] {
            for candidate in [
                change.clone(),
                change.replace("242:80 ", "242:443 ").replace(
                    "edge_http { } }",
                    "edge_http { } /Common/clientssl { context clientside } }",
                ),
            ] {
                let r = run("merge", &base, &candidate, None);
                assert_eq!(r["status"], "PASS", "{candidate} {}", r["findings"]);
                let undo = r["generated_rollback"]["script"].as_str().unwrap();
                assert_eq!(undo.lines().count(), 5);
                assert!(undo.starts_with("delete ltm virtual "));
                assert!(undo.contains("delete ltm profile http /Common/edge_http"));
                let exact = run("merge", &base, &candidate, Some(undo));
                assert_eq!(exact["rollback_gate"]["verified"], true);
                assert_eq!(exact["change_report"]["decision"], "BLOCK");
                assert_eq!(exact["change_report"]["factors"][0]["code"], code);
                let flow = json!({"source":"203.0.113.11","destination":"198.51.100.242",
                    "port":if candidate.contains(":443 ") {443} else {80},"protocol":"tcp","uri":"/"});
                let traced = verify_with_flow(
                    "merge",
                    &base,
                    &candidate,
                    "",
                    RELEASE,
                    0,
                    None,
                    true,
                    Some(&flow.to_string()),
                );
                assert_eq!(settings(&traced["flow"]["after"])["status"], "UNRESOLVED");
                for other in [
                    candidate.replace("242:", "242:8"),
                    candidate.replace("edge_http { }", "edge_http { } /Common/http { }"),
                    candidate.replace("type automap", "type none"),
                    candidate.replace("round-robin", "ratio-member"),
                    candidate.replace("edge_http", "EAST"),
                    candidate.replace("8080", "8081"),
                    candidate.replace(
                        "edge_http { defaults-from",
                        "edge_http { accept-xff enabled defaults-from",
                    ),
                ] {
                    if other != candidate {
                        let out = run("merge", &base, &other, None);
                        assert_ne!(out["status"], "PASS", "{other}");
                    }
                }
            }
        }
        let explicit = run(
            "merge",
            &base,
            &full.replace("proxy-type reverse", "proxy-type explicit"),
            None,
        );
        assert_eq!(explicit["forward_status"], "FAIL");
    }
}
