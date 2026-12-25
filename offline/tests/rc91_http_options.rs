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

const RESOLVER: &str = "net dns-resolver /Common/public_dns { }\n";
const BINDING: &str = "proxy-type explicit explicit-proxy { dns-resolver /Common/public_dns }";
fn explicit_service(tls: bool, full: bool) -> String {
    let options = if full {
        SETTINGS.replace("proxy-type reverse", BINDING)
    } else {
        BINDING.to_owned()
    };
    let mut change = format!("{RESOLVER}{}", service(false, &options))
        .replace(
            "monitor /Common/http",
            "monitor /Common/http load-balancing-mode round-robin",
        )
        .replace("242:8081", "242:80");
    if tls {
        change = change.replace("242:80 ", "242:443 ").replace(
            "edge_http { } }",
            "edge_http { } /Common/clientssl { context clientside } }",
        );
    }
    change
}
fn inventory(module: &str) -> String {
    format!("sys global-settings {{ hostname renamed.example.invalid }}\nsys provision {module} {{ level nominal }}\n{BASE}")
}

#[test]
fn explicit_proxy_inverse_keeps_resolution_and_traffic_unproven() {
    for base in [inventory("asm"), inventory("apm")] {
        for (tls, full) in [(false, false), (false, true), (true, false), (true, true)] {
            let change = explicit_service(tls, full);
            let request=json!({"source":"203.0.113.11","destination":"198.51.100.242","port":if tls {443} else {80},"protocol":"tcp","uri":"/"}).to_string();
            let generated = verify_with_flow(
                "merge",
                &base,
                &change,
                "",
                RELEASE,
                0,
                None,
                true,
                Some(&request),
            );
            let undo = generated["generated_rollback"]["script"].as_str().unwrap();
            let steps: Vec<_> = undo.lines().collect();
            assert_eq!(steps.len(), 6);
            assert_eq!(steps[0], "delete ltm virtual /Common/shop");
            assert!(steps[1..5].contains(&"delete ltm profile http /Common/edge_http"));
            assert_eq!(steps[5], "delete net dns-resolver /Common/public_dns");
            let graph = &generated["dependency_map"];
            let id = |kind: &str| {
                graph["objects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|k| k == kind)
                    .unwrap()
            };
            let resolver = id("net dns-resolver /Common/public_dns");
            let profile = id("ltm profile http /Common/edge_http");
            let vip = id("ltm virtual /Common/shop");
            for (owner, dependency) in [(vip, profile), (profile, resolver)] {
                assert!(graph["after"]["dependencies"][owner]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|k| k == dependency));
            }
            let supplied = verify_with_flow(
                "merge",
                &base,
                &change,
                "",
                RELEASE,
                0,
                Some(undo),
                true,
                Some(&request),
            );
            assert_eq!(supplied["manual_rollback"]["matches_baseline"], true);
            for result in [&generated, &supplied] {
                assert_eq!(result["status"], "PASS", "{result}");
                assert_eq!(result["rollback_gate"]["verified"], true);
                assert_eq!(result["native_verified"], false);
                assert_eq!(result["change_report"]["decision"], "BLOCK");
                let risk = &result["change_report"]["factors"][0];
                assert_eq!(risk["code"], "HTTP_OPTIONS_PROXY");
                assert_eq!(risk["points"], 80);
                assert!(risk["reason"]
                    .as_str()
                    .unwrap()
                    .contains("resolver is empty"));
                let options = settings(&result["flow"]["after"]);
                assert_eq!(options["status"], "UNRESOLVED");
                assert_eq!(options["traffic_verified"], false);
                assert_eq!(options["headers_verified"], false);
                assert!(options["proxy_type"].is_null());
            }
        }
    }
}

#[test]
fn proxy_undo_requires_all_new_objects_and_dependency_order() {
    let base = inventory("asm");
    let change = explicit_service(true, true);
    let check = |base: &str, script: Option<&str>| {
        verify_with_flow("merge", base, &change, "", RELEASE, 0, script, true, None)
    };
    let generated = check(&base, None);
    let undo = generated["generated_rollback"]["script"].as_str().unwrap();
    let steps: Vec<_> = undo.lines().collect();
    let blocked = |script: &str| {
        let r = check(&base, Some(script));
        assert_eq!(r["status"], "FAIL", "{script}");
        assert_ne!(r["rollback_gate"]["verified"], true);
    };
    for declaration in change.lines() {
        let populated = format!("{base}{declaration}\n");
        for supplied in [None, Some(undo)] {
            let r = check(&populated, supplied);
            assert_ne!(r["status"], "PASS", "{declaration}");
            assert_ne!(r["rollback_gate"]["verified"], true);
        }
    }
    for i in 0..steps.len() {
        let mut edited = steps.clone();
        let removed = edited.remove(i);
        blocked(&edited.join("\n"));
        blocked(&undo.replace(removed, &removed.replace("/Common/", "")));
        if i > 0 {
            edited.insert(0, removed);
            let early = edited.join("\n");
            blocked(&early);
            blocked(&format!(
                "create cli transaction\n{early}\nsubmit cli transaction"
            ));
        }
    }
    blocked(&undo.replace("public_dns", "stale"));
    blocked(&format!(
        "modify ltm virtual /Common/shop pool none\n{undo}"
    ));
    blocked(&format!("{undo}{undo}"));
}

#[test]
fn proxy_resolution_scope_does_not_transfer_to_other_services_or_versions() {
    let base = inventory("apm");
    let text = explicit_service(false, true);
    let check = |base: &str, change: &str, target: &str| {
        let tx = verify_with_flow("merge", base, change, "", target, 0, None, true, None);
        assert_ne!(tx["status"], "PASS", "{change}");
        assert_ne!(tx["rollback_gate"]["verified"], true);
    };
    for change in [
        text.replace(RESOLVER, ""),
        text.replace(BINDING, "proxy-type explicit"),
        text.replace("public_dns { }", "public_dns { cache-size 1234 }"),
        text.replace(
            "public_dns }",
            "public_dns dns-resolver /Common/duplicate }",
        ),
        text.replace("public_dns }", "public_dns { } }"),
        text.replace("public_dns }", "absent }"),
        text.replace("public_dns", "edge_http"),
        text.replace("edge_http", "HTTP"),
        text.replace("accept-xff disabled", "accept-xff enabled"),
        text.replace(
            "accept-xff disabled",
            "accept-xff disabled accept-xff disabled",
        ),
        text.replace("response-chunking rechunk", "response-chunking unchunk"),
        text.replace("proxy-type explicit", "proxy-type transparent"),
        text.replace("242:80 ", "242:443 "),
        text.replace("/Common/tcp { } ", ""),
        text.replace("type automap", "type none"),
        text.replace("8080", "8000"),
        text.replace("round-robin", "least-connections-member"),
        text.replace("edge_http { }", "edge_http { } /Common/websecurity { }"),
        format!("{}{RESOLVER}", text.replace(RESOLVER, "")),
        format!("{text}{RESOLVER}"),
        format!("{text}asm policy /Common/extra {{ }}\n"),
    ] {
        assert_ne!(change, text);
        check(&base, &change, RELEASE);
    }
    for input in [
        BASE.to_owned(),
        inventory("afm"),
        base.replace(".invalid", ".org"),
        base.replace("apm { level nominal", "apm { level none"),
    ] {
        check(&input, &text, RELEASE);
    }
    for target in ["17.5.1.5", "17.5.1.7", "17.5.1.06"] {
        check(&base, &text, target);
    }
}

fn protected_service(module: &str, cookie: bool) -> String {
    let (declarations, profile, policy) = match module {
        "asm" => (
            "asm policy /Common/protection { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/decide { controls { asm } requires { http } rules { apply { ordinal 0 actions { 0 { asm enable policy /Common/protection } } } } strategy /Common/first-match }",
            "/Common/websecurity",
            "policies { /Common/decide { } } ",
        ),
        "apm" => (
            "apm policy access-policy /Common/entrance { type access-policy }
apm profile access /Common/portal { access-policy /Common/entrance log-settings { /Common/default-log-setting } }",
            "/Common/portal",
            "",
        ),
        _ => unreachable!(),
    };
    let primary = if cookie {
        "persist { /Common/cookie { default yes } } "
    } else {
        ""
    };
    explicit_service(true, true)
        .replace("ltm virtual", &format!("{declarations}\nltm virtual"))
        .replace(
            "} source-address-translation",
            &format!("{profile} {{ }} }} {primary}{policy}source-address-translation"),
        )
}

#[test]
fn explicit_proxy_with_security_requires_the_provisioned_graph_and_keeps_the_hold() {
    for (module, other, caution) in [
        ("asm", "apm", "WAF enforcement"),
        ("apm", "asm", "authentication"),
    ] {
        for cookie in [false, true] {
            let text = protected_service(module, cookie);
            let base = inventory(module);
            let run = |baseline: &str, undo: Option<&str>| {
                verify_with_flow("merge", baseline, &text, "", RELEASE, 0, undo, true, None)
            };
            let tx = run(&base, None);
            assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
            let inverse = tx["generated_rollback"]["script"].as_str().unwrap();
            let lines: Vec<_> = inverse.lines().collect();
            assert_eq!(lines.len(), 8);
            assert_eq!(lines[0], "delete ltm virtual /Common/shop");
            assert_eq!(lines[7], "delete net dns-resolver /Common/public_dns");
            let wrap = |s: &str| format!("create cli transaction\n{s}\nsubmit cli transaction");
            let request = r#"{"source":"203.0.113.10","destination":"198.51.100.242","protocol":"tcp","port":443,"uri":"/"}"#;
            let trace = verify_with_flow(
                "merge",
                &base,
                &text,
                "",
                RELEASE,
                0,
                None,
                true,
                Some(request),
            );
            let options = settings(&trace["flow"]["after"]);
            assert_eq!(options["status"], "UNRESOLVED");
            assert_eq!(trace["change_report"]["decision"], "BLOCK");
            for checked in [
                &tx,
                &run(&base, Some(inverse)),
                &run(&base, Some(&wrap(inverse))),
            ] {
                assert_eq!(checked["status"], "PASS");
                assert_eq!(checked["rollback_gate"]["verified"], true);
                assert_eq!(checked["native_verified"], false);
                assert_eq!(checked["change_report"]["decision"], "BLOCK");
                let risk = &checked["change_report"]["factors"][0];
                assert_eq!(risk["code"], "HTTP_OPTIONS_PROXY");
                assert_eq!(risk["points"], 80);
                let msg = risk["reason"].as_str().unwrap();
                assert!(msg.contains(caution) && msg.contains("resolver is empty"));
            }
            for baseline in [
                inventory(other),
                base.replace("nominal", "minimum"),
                format!("{base}{RESOLVER}"),
                format!("{base}{}\n", text.lines().nth(5).unwrap()),
            ] {
                for supplied in [None, Some(inverse)] {
                    let r = run(&baseline, supplied);
                    assert_ne!(r["status"], "PASS");
                    assert_ne!(r["rollback_gate"]["verified"], true);
                }
            }
            let blocked = |bad: &str| {
                for undo in [bad, &wrap(bad)] {
                    let result = run(&base, Some(undo));
                    assert_eq!(result["status"], "FAIL", "{undo}");
                    assert_ne!(result["rollback_gate"]["verified"], true);
                }
            };
            for (i, line) in lines.iter().enumerate() {
                let mut partial = lines.clone();
                partial.remove(i);
                blocked(&partial.join("\n"));
                blocked(&inverse.replace(line, &line.replace("/Common/", "")));
                blocked(&inverse.replace(line, &line.replace("/Common/", "/Common/absent_")));
                if i > 0 {
                    partial.insert(0, line);
                    blocked(&partial.join("\n"));
                }
            }
            blocked(&format!(
                "modify ltm virtual /Common/shop pool none\n{inverse}"
            ));
        }
    }
}

#[test]
fn protected_proxy_does_not_grant_removal_to_drifted_or_unsupported_services() {
    for module in ["asm", "apm"] {
        let text = protected_service(module, true);
        let security = if module == "asm" {
            [
                text.replace(
                    "enable policy /Common/protection",
                    "enable policy /Common/other",
                ),
                text.replace("active policy-type", "inactive policy-type"),
                text.replace("policy-builder disabled", "policy-builder enabled"),
                text.replace("policies { /Common/decide", "policies { /Common/missing"),
            ]
        } else {
            [
                text.replace(
                    "access-policy /Common/entrance log-settings",
                    "access-policy /Common/bad log-settings",
                ),
                text.replace("/Common/default-log-setting", "/Common/other"),
                text.replace(
                    "type access-policy",
                    "type access-policy start-item /Common/a",
                ),
                text.replace("/Common/portal { }", "/Common/missing { }"),
            ]
        };
        for change in security.into_iter().chain([
            text.replace("default yes", "default no"),
            text.replace("242:443 ", "242:80 "),
            text.replace("context clientside", "context serverside"),
            text.replace("public_dns { }", "public_dns { cache-size 1234 }"),
            text.replace("public_dns", "edge_http"),
            text.replace("accept-xff disabled", "accept-xff enabled"),
            text.replace(RESOLVER, ""),
            format!("{text}{RESOLVER}"),
            format!("{text}ltm node /Common/extra {{ address 192.0.2.74 }}\n"),
        ]) {
            assert_ne!(text, change);
            let tx = verify_with_flow(
                "merge",
                &inventory(module),
                &change,
                "",
                RELEASE,
                0,
                None,
                true,
                None,
            );
            assert_ne!(tx["status"], "PASS", "{change}");
            assert_ne!(tx["rollback_gate"]["verified"], true);
        }
    }
}
