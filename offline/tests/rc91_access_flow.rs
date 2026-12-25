//! Static APM diagnostics. All requests and baselines are synthetic.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const BASE: &str = "sys provision apm { level nominal }\nsys provision ltm { level nominal }\n";
const GRAPH:&str="apm policy customization-group /Common/logout { source standard type logout }
apm policy agent ending-deny /Common/stop { customization-group /Common/logout }
apm policy policy-item /Common/deny { agents { /Common/stop { type ending-deny } } caption Deny item-type ending }
apm policy policy-item /Common/start { caption Start rules { { caption fallback next-item /Common/deny } } }
apm policy access-policy /Common/gate { default-ending /Common/deny items { /Common/start { } /Common/deny { } } start-item /Common/start }
apm profile access /Common/session { access-policy /Common/gate log-settings { /Common/default-log-setting } }
";
const SERVICE:&str="ltm node /Common/backend { address 192.0.2.22 }
ltm pool /Common/service { members { /Common/backend:8443 { address 192.0.2.22 } } monitor /Common/https }
ltm virtual /Common/front { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/service profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } /Common/session { } } }
";
const REQUEST: &str = r#"{"source":"192.0.2.19","destination":"198.51.100.91","port":443,"protocol":"tcp","hostname":"portal.example.invalid","uri":"/account?hidden=yes"}"#;
fn review(mode: &str, base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_with_flow(
        mode,
        base,
        change,
        "",
        "17.5.1.6",
        0,
        undo,
        true,
        Some(REQUEST),
    )
}
fn trace(text: &str) -> Value {
    let r = review("audit", text, "", None);
    assert_eq!(r["flow"]["status"], "BASELINE", "{}", r["findings"]);
    let before = &r["flow"]["before"];
    if let Some(a) = before.get("access") {
        assert_eq!(a["authentication_verified"], false);
        assert_eq!(a["native_verified"], false);
        assert_eq!(r["flow"]["review"], true);
        assert!(!a.to_string().contains("account"));
    }
    before.clone()
}
#[test]
fn selected_profile_is_a_configured_path_only() {
    let r = review("merge", BASE, &format!("{GRAPH}{SERVICE}"), None);
    let after = &r["flow"]["after"];
    assert_eq!(r["flow"]["status"], "INDETERMINATE");
    assert_eq!(r["flow"]["review"], true);
    assert_eq!(after["pool"], "/Common/service");
    let a = &after["access"];
    assert_eq!(a["status"], "BRANCHES");
    assert_eq!(a["profile"], "/Common/session");
    assert_eq!(a["policy"], "/Common/gate");
    assert_eq!(a["start_item"], "/Common/start");
    assert_eq!(a["default_ending"], "DENY");
    assert_eq!(a["endings"], json!(["DENY"]));
    assert_eq!(a["authentication_verified"], false);
    assert_eq!(a["native_verified"], false);
    let empty=GRAPH.replace("default-ending /Common/deny items { /Common/start { } /Common/deny { } } start-item /Common/start","type access-policy");
    let t = trace(&format!("{empty}{SERVICE}"));
    assert_eq!(t["access"]["status"], "EMPTY");
    assert!(t["access"]["default_ending"].is_null());
    assert_eq!(t["access"]["endings"], json!([]));
    let allow = GRAPH
        .replace("ending-deny", "ending-allow")
        .replace("{ customization-group /Common/logout }", "{ }");
    let t = trace(&format!("{allow}{SERVICE}"));
    assert_eq!(t["access"]["endings"], json!(["ALLOW"]));
}
#[test]
fn missing_cyclic_and_ambiguous_settings_hold_the_access_trace() {
    let source = format!("{GRAPH}{SERVICE}");
    for (from, to) in [
        ("source standard", "source missing"),
        ("source standard", "source modern"),
        (
            "customization-group /Common/logout }",
            "customization-group /Common/missing }",
        ),
        ("agents { /Common/stop", "agents { /Common/no_agent"),
        ("next-item /Common/deny", "next-item /Common/start"),
        (
            "next-item /Common/deny",
            "next-item /Common/deny next-item /Common/start",
        ),
        (
            "default-ending /Common/deny",
            "default-ending /Common/start",
        ),
        (" /Common/deny { } } start-item", " } start-item"),
        ("start-item /Common/start", "start-item /Common/missing"),
        (
            "access-policy /Common/gate log-settings",
            "access-policy /Partner/gate log-settings",
        ),
        (
            "log-settings { /Common/default-log-setting }",
            "log-settings { /Common/custom }",
        ),
        (" /Common/http { }", ""),
        (
            " /Common/session { }",
            " /Common/session { context serverside }",
        ),
        (
            " /Common/session { }",
            " /Common/session { } /Common/session { }",
        ),
        ("caption fallback", "caption fallback expression evil"),
    ] {
        let modified = source.replace(from, to);
        assert_ne!(source, modified);
        let t = trace(&modified);
        let a = &t["access"];
        assert_eq!(a["status"], "UNRESOLVED", "{from} -> {to}: {a}");
        assert_eq!(a["endings"], json!([]));
        assert!(a["start_item"].is_null() && a["default_ending"].is_null());
    }
    let collision = trace(&format!(
        "{source}ltm profile http /Common/session {{ defaults-from /Common/http }}"
    ));
    assert_eq!(collision["access"]["status"], "UNRESOLVED");
    assert!(collision["access"]["profile"].is_null());
    let second = source.replace(
        " /Common/session { }",
        " /Common/session { } /Common/other { }",
    );
    let multi = trace(&format!(
        "{second}apm profile access /Common/other {{ access-policy /Common/gate }}"
    ));
    assert_eq!(multi["access"]["status"], "UNRESOLVED");
    assert!(multi["access"]["profile"].is_null());
}
#[test]
fn explicit_profile_customizations_are_resolved_separately_from_the_deny_ending() {
    let mut declarations = String::new();
    let mut settings = String::from("type ltm-apm accept-languages { en } default-language en ");
    for suffix in [
        "logout",
        "eps",
        "errormap",
        "framework-installation",
        "general-ui",
    ] {
        let key = if suffix == "logout" {
            "customization"
        } else {
            suffix
        };
        let path = format!("/Common/profile_{suffix}");
        declarations.push_str(&format!(
            "apm policy customization-group {path} {{ source modern type {suffix} }}\n"
        ));
        settings.push_str(&format!("{key}-group {path} "));
    }
    let graph = GRAPH
        .replace("source standard", "source modern")
        .replace("log-settings {", &format!("{settings}log-settings {{"));
    let source = format!("{declarations}{graph}{SERVICE}");
    let a = trace(&source);
    assert_eq!(a["access"]["status"], "BRANCHES");
    assert_eq!(a["access"]["endings"], json!(["DENY"]));
    for (from, to) in [
        ("default-language en ", ""),
        (
            "customization-group /Common/profile_logout eps-group",
            "customization-group /Common/logout eps-group",
        ),
        ("accept-languages { en } ", ""),
        ("default-language en", "default-language fr"),
        ("eps-group /Common/profile_eps ", ""),
        ("eps-group /Common/profile_eps", "eps-group /Common/unknown"),
        (
            "eps-group /Common/profile_eps",
            "eps-group /Common/profile_logout",
        ),
        ("type general-ui", "type general-ui unexpected value"),
        ("customization-group /Common/logout }", "}"),
        (
            "customization-group /Common/logout }",
            "customization-group /Common/unknown }",
        ),
        (
            "customization-group /Common/logout }",
            "customization-group /Common/logout unexpected setting }",
        ),
        ("log-settings {", "unknown-override true log-settings {"),
    ] {
        let change = source.replace(from, to);
        assert_ne!(change, source);
        let t = trace(&change);
        assert_eq!(t["access"]["status"], "UNRESOLVED", "{from} -> {to}");
        assert_eq!(t["access"]["endings"], json!([]));
    }
}

#[test]
fn session_fixture_does_not_execute_or_disclose_aaa_inputs() {
    let session = include_str!("../../test/rc29-apm-session.conf").replace("\r\n", "\n");
    let source = format!(
        "{session}\n{}",
        SERVICE.replace("/Common/session", "/Common/qa_access")
    );
    let r = trace(&source);
    let a = &r["access"];
    assert_eq!(a["status"], "BRANCHES", "{a}");
    assert_eq!(a["endings"], json!(["ALLOW", "DENY"]));
    assert_eq!(a["default_ending"], "DENY");
    for secret in [
        "qa_authorized",
        "http://",
        "session.http.last.result",
        "mcget",
        "198.18.78.4",
        "hidden=yes",
    ] {
        assert!(!r.to_string().contains(secret), "{secret}");
    }
    for (from, to) in [
        ("last.result}] == 1", "last.result}] != 1"),
        ("next-item /Common/qa_allow", "next-item /Common/qa_deny"),
        ("next-item /Common/qa_check", "next-item /Common/qa_login"),
        ("server /Common/qa_http", "server /Common/other"),
    ] {
        let r = trace(&source.replace(from, to));
        assert_eq!(r["access"]["status"], "UNRESOLVED", "{from}");
    }
}

#[test]
fn dynamic_and_waf_attachments_do_not_authorize_traffic() {
    let with_rule = SERVICE.replace(
        "ip-protocol tcp",
        "ip-protocol tcp rules { /Common/session_rule }",
    );
    let r = trace(&format!(
        "{GRAPH}{with_rule}ltm rule /Common/session_rule {{ when HTTP_REQUEST {{ return }} }}"
    ));
    assert_eq!(r["access"]["status"], "UNRESOLVED");
    assert!(r["access"]["reason"].as_str().unwrap().contains("iRule"));
    let with_waf = SERVICE
        .replace(
            "/Common/session { }",
            "/Common/websecurity { } /Common/session { }",
        )
        .replace(
            "ip-protocol tcp",
            "ip-protocol tcp policies { /Common/security }",
        );
    let src=format!("{GRAPH}{with_waf}asm policy /Common/shield {{ active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }}\nltm policy /Common/security {{ controls {{ asm }} requires {{ http }} rules {{ protect {{ ordinal 0 actions {{ 0 {{ asm enable policy /Common/shield }} }} }} }} strategy /Common/first-match }}");
    let r = trace(&src);
    assert_eq!(r["access"]["status"], "BRANCHES");
    assert_eq!(r["waf"]["status"], "UNRESOLVED");
    assert_eq!(r["waf"]["enforcement_verified"], false);
    assert_eq!(r["outcome"], "UNRESOLVED_POLICY");
    assert!(r["pool"].is_null());
    assert!(r["warnings"].to_string().contains("APM and WAF"));
}

#[test]
fn attachment_changes_and_explicit_rollback_compare_the_same_access_fields() {
    let base = format!("{BASE}{GRAPH}{SERVICE}");
    let undo="modify ltm virtual /Common/front profiles replace-all-with { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } /Common/session { } }";
    let remove = undo.replace(" /Common/session { }", "");
    let r = review("transaction", &base, &remove, Some(undo));
    let f = &r["flow"];
    assert_eq!(f["before"]["access"]["status"], "BRANCHES");
    assert!(f["after"].get("access").is_none());
    assert!(f["after"]["warnings"].to_string().contains("not attached"));
    assert!(f["changed_fields"]
        .as_array()
        .unwrap()
        .contains(&json!("access")));
    assert_eq!(f["rollback"]["matches_modeled_path"], true);
    assert_eq!(f["rollback"]["trace"]["access"], f["before"]["access"]);
    let wrong = review("transaction", &base, &remove, Some(&remove));
    assert_eq!(wrong["flow"]["rollback"]["matches_modeled_path"], false);
    assert_eq!(wrong["rollback_gate"]["verified"], false);
    let unrelated = trace(&SERVICE.replace(" /Common/session { }", ""));
    assert!(unrelated.get("access").is_none());
    assert!(unrelated["warnings"].as_array().unwrap().is_empty());
}
