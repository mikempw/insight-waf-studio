//! Synthetic request decisions only. The settings mirror the RC.30 family
//! and the RC.91 combined and separate HTTP policy examples.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const ASM: &str = "/Common/shield";
const BIND: &str = "/Common/web_policy";
const MAIN: &str = "/Common/main";
const SHOP: &str = "/Common/shop_pool";
const ACTION: &str = "asm enable policy /Common/shield";
const GUARD:&str="asm policy /Common/shield { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }";
const PREFIX: &str = "http-uri path starts-with values { /shop }";
const HOST: &str = "http-host host equals values { orders.example.invalid }";
const FORWARD: &str = "forward select pool /Common/shop_pool";
const URL: &str = "/shop/cart?token=private-value";

fn config(controls: &str, rules: &str) -> String {
    format!("{GUARD}
ltm pool /Common/main {{ members {{ /Common/192.0.2.21:80 {{ }} }} }}
ltm pool /Common/shop_pool {{ members {{ /Common/192.0.2.22:80 {{ }} }} }}
ltm policy {BIND} {{ controls {{ {controls} }} requires {{ http }} rules {{ {rules} }} strategy /Common/first-match }}
ltm virtual /Common/web {{ destination /Common/198.51.100.21:80 ip-protocol tcp pool {MAIN} profiles {{ /Common/tcp {{ }} /Common/http {{ }} /Common/websecurity {{ }} }} policies {{ {BIND} {{ }} }} }}
")
}

fn combined() -> String {
    config("asm forwarding",&format!("protect {{ ordinal 0 conditions {{ 0 {{ {PREFIX} }} }} actions {{ 0 {{ {ACTION} }} 1 {{ {FORWARD} }} }} }}"))
}

fn separate() -> String {
    config("asm",&format!("protect {{ ordinal 0 conditions {{ 0 {{ {HOST} }} }} actions {{ 0 {{ {ACTION} }} }} }}"))
        .replace("ltm virtual",&format!("ltm policy /Common/forward {{ controls {{ forwarding }} requires {{ http }} rules {{ store {{ ordinal 0 conditions {{ 0 {{ {PREFIX} }} }} actions {{ 0 {{ {FORWARD} }} }} }} }} strategy /Common/first-match }}\nltm virtual"))
        .replace("policies { /Common/web_policy { } }","policies { /Common/web_policy { } /Common/forward { } }")
}

fn request(port: u16, host: &str, uri: &str) -> String {
    json!({"source":"203.0.113.87","destination":"198.51.100.21","protocol":"tcp","port":port,"hostname":host,"uri":uri}).to_string()
}

fn audit(base: &str, host: &str, uri: &str) -> Value {
    let req = request(
        if base.contains("100.21:443") { 443 } else { 80 },
        host,
        uri,
    );
    verify_with_flow("audit", base, "", "", "17.5.1.6", 0, None, true, Some(&req))["flow"].take()
}

fn trace(base: &str, host: &str, uri: &str) -> Value {
    let f = audit(base, host, uri);
    let t = &f["before"];
    assert_eq!(f["review"], true, "{f}");
    assert_eq!(t["outcome"], "UNRESOLVED_POLICY", "{f}");
    assert!(t["pool"].is_null() && t["rule"].is_null());
    let w = &t["waf"];
    assert_eq!(w["native_verified"], false);
    assert_eq!(w["enforcement_verified"], false);
    assert!(w["reason"].as_str().is_some_and(|s| !s.is_empty()));
    for text in ["private-value", "orders.example.invalid", "/shop/cart"] {
        assert!(!w.to_string().contains(text));
    }
    w.clone()
}

fn unknown(base: &str) {
    let w = trace(base, "orders.example.invalid", URL);
    assert_eq!(w["status"], "UNRESOLVED", "{base}\n{w}");
    for key in ["policy", "blocking", "ltm_policy", "rule", "candidate_pool"] {
        assert_eq!(w.get(key), Some(&Value::Null), "{key}: {w}");
    }
}

#[test]
fn combined_reports_candidate_only_and_ignores_query_for_path() {
    let b = combined();
    for base in [
        b.clone(),
        b.replace(
            &format!("0 {{ {ACTION} }} 1 {{ {FORWARD} }}"),
            &format!("0 {{ {FORWARD} }} 1 {{ {ACTION} }}"),
        ),
    ] {
        let w = trace(&base, "", URL);
        assert_eq!(w["status"], "SELECTED");
        assert_eq!(w["policy"], ASM);
        assert_eq!(w["ltm_policy"], BIND);
        assert_eq!(w["rule"], "protect");
        assert_eq!(w["candidate_pool"], SHOP);
        assert_eq!(w["blocking"], true);
        let miss = trace(&base, "", "/cart?next=/shop");
        assert_eq!(miss["status"], "NO_ACTION");
        assert_eq!(miss["ltm_policy"], BIND);
        assert!(miss["rule"].is_null() && miss["policy"].is_null() && miss["blocking"].is_null());
        assert_eq!(miss["candidate_pool"], MAIN);
    }
}

#[test]
fn transparent_policy_is_distinct_from_an_explicit_disable_or_unknown_mode() {
    let base = combined();
    let t = trace(
        &base.replace("blocking-mode enabled", "blocking-mode disabled"),
        "",
        URL,
    );
    assert_eq!(t["status"], "SELECTED");
    assert_eq!(t["blocking"], false);
    let unspecified = trace(
        &base.replace(GUARD, "asm policy /Common/shield { active }"),
        "",
        URL,
    );
    assert_eq!(unspecified["status"], "SELECTED");
    assert!(unspecified["blocking"].is_null());
    let disabled = trace(&base.replace(ACTION, "asm disable"), "", URL);
    assert_eq!(disabled["status"], "DISABLED");
    assert_eq!(disabled["rule"], "protect");
    assert_eq!(disabled["candidate_pool"], SHOP);
    assert!(disabled["policy"].is_null() && disabled["blocking"].is_null());
}

#[test]
fn independent_controls_evaluate_the_same_request_in_either_attachment_order() {
    let base = separate();
    for b in [
        base.clone(),
        base.replace(
            "/Common/web_policy { } /Common/forward { }",
            "/Common/forward { } /Common/web_policy { }",
        ),
    ] {
        for (name, path, status, pool) in [
            ("ORDERS.example.invalid", URL, "SELECTED", SHOP),
            ("orders.example.invalid", "/other", "SELECTED", MAIN),
            ("other.invalid", URL, "NO_ACTION", SHOP),
            ("other.invalid", "/other", "NO_ACTION", MAIN),
        ] {
            let w = trace(&b, name, path);
            assert_eq!(w["status"], status, "{w}");
            assert_eq!(w["candidate_pool"], pool);
            assert_eq!(w["ltm_policy"], BIND);
        }
    }
}

#[test]
fn fallback_rule_is_ordered_by_ordinal_and_never_selects_two_actions() {
    let base = combined().replace(
        "protect { ordinal 0",
        "exception { ordinal 1 actions { 0 { asm disable } } } protect { ordinal 0",
    );
    assert_eq!(trace(&base, "", URL)["status"], "SELECTED");
    let off = trace(&base, "", "/else");
    assert_eq!(off["status"], "DISABLED");
    assert_eq!(off["rule"], "exception");
    assert_eq!(off["candidate_pool"], MAIN);
    unknown(&base.replace("ordinal 1", "ordinal 0"));
    unknown(&base.replace("ordinal 1", ""));
    unknown(&base.replace("asm disable", "asm enable policy /Common/missing"));
}

#[test]
fn active_asm_global_http_and_https_bindings_match_without_request_fields() {
    let base = config(
        "asm",
        &format!("default_rule {{ actions {{ 0 {{ {ACTION} }} }} }}"),
    )
    .replace(
        "/Common/tcp { }",
        "/Common/tcp { } /Common/serverssl { context serverside }",
    );
    for tls in [false, true] {
        let b = if tls {
            base.replace("21:80 ip-protocol", "21:443 ip-protocol")
                .replace(
                    "/Common/tcp { }",
                    "/Common/tcp { } /Common/clientssl { context clientside }",
                )
        } else {
            base.clone()
        };
        for mode in ["enabled", "disabled"] {
            for builder in ["enabled", "disabled"] {
                let b = b
                    .replace("blocking-mode enabled", &format!("blocking-mode {mode}"))
                    .replace(
                        "policy-builder disabled",
                        &format!("policy-builder {builder}"),
                    );
                let w = trace(&b, "", "");
                assert_eq!(w["status"], "SELECTED");
                assert_eq!(w["blocking"], mode == "enabled");
                assert_eq!(w["client_ssl"], tls);
                assert_eq!(w["candidate_pool"], MAIN);
                if tls {
                    assert!(w["reason"].as_str().unwrap().contains("TLS"))
                }
                unknown(&b.replace("{ active", "{ inactive"));
            }
        }
    }
}

#[test]
fn unsupported_bindings_profiles_or_ambiguities_do_not_imply_coverage() {
    for (key, val) in [
        ("active policy-type", "inactive policy-type"),
        ("active policy-type", "active inactive policy-type"),
        ("policy-type security", "policy-type parent"),
        ("blocking-mode enabled", "blocking-mode unknown"),
        (
            "blocking-mode enabled",
            "blocking-mode enabled blocking-mode disabled",
        ),
        (ACTION, "asm enable policy /Common/missing"),
        (ACTION, "asm enable policy /Common/$dynamic"),
        (ACTION, "asm enable policy /Common/shield request"),
        (FORWARD, "asm disable"),
        (FORWARD, "forward select pool /Common/missing"),
        ("1 { forward", "0 { forward"),
        ("asm forwarding", "forwarding"),
        ("asm forwarding", "asm"),
        ("requires { http }", "requires { tcp }"),
        (
            "strategy /Common/first-match",
            "strategy /Common/best-match",
        ),
        (
            "strategy /Common/first-match",
            "strategy /Common/first-match status draft",
        ),
        ("/Common/websecurity { }", ""),
        (
            "/Common/websecurity { }",
            "/Common/websecurity { context clientside }",
        ),
        ("/Common/http { }", "/Common/http { context serverside }"),
        ("/Common/http { }", "/Common/http { } /Common/http { }"),
        ("/Common/http { }", ""),
        ("/Common/tcp { }", ""),
        (
            "policies { /Common/web_policy",
            "policies { /Common/missing",
        ),
        (
            "policies { /Common/web_policy",
            "rules { /Common/route } policies { /Common/web_policy",
        ),
        (PREFIX, "http-uri path contains values { /shop $dynamic }"),
    ] {
        unknown(&combined().replace(key, val))
    }
    unknown(&separate().replace("controls { forwarding }", "controls { asm forwarding }"));
    assert_eq!(trace(&combined(), "", "")["status"], "UNRESOLVED");
    assert_eq!(trace(&separate(), "", URL)["status"], "UNRESOLVED");
    assert_eq!(
        trace(&combined(), "", "/shop/../other")["status"],
        "UNRESOLVED"
    );
}

#[test]
fn inherit_stock_server_ssl_only_with_an_explicit_unchanged_parent() {
    let b = format!(
        "ltm profile server-ssl /Common/ssl {{ defaults-from /Common/serverssl }}\n{}",
        combined().replace(
            "/Common/tcp { }",
            "/Common/tcp { } /Common/ssl { context serverside }"
        )
    );
    assert_eq!(trace(&b, "", URL)["status"], "SELECTED");
    unknown(&b.replace(
        "defaults-from /Common/serverssl",
        "defaults-from /Common/serverssl renegotiation disabled",
    ));
    unknown(&b.replace(
        "defaults-from /Common/serverssl",
        "defaults-from /Common/another",
    ));
    unknown(&b.replace("context serverside", "context clientside"));
}

#[test]
fn websecurity_without_association_shows_a_gap_and_unrelated_http_does_not() {
    let b = combined().replace("policies { /Common/web_policy { } }", "");
    let gap = audit(&b, "", URL);
    assert_eq!(gap["before"]["outcome"], "POOL");
    assert_eq!(gap["before"]["waf"]["status"], "NO_ACTION");
    assert!(gap["before"]["waf"]["ltm_policy"].is_null());
    assert_eq!(gap["review"], true);
    let unrelated = audit(&b.replace("/Common/websecurity { }", ""), "", URL);
    assert!(unrelated["before"].get("waf").is_none());
}

#[test]
fn diff_and_rollback_include_waf_selection_without_upgrading_primary_result() {
    let b = combined();
    let command = "modify ltm virtual /Common/web policies none";
    let undo =
        "modify ltm virtual /Common/web policies replace-all-with { /Common/web_policy { } }";
    let r = verify_with_flow(
        "transaction",
        &b,
        command,
        "",
        "17.5.1.6",
        0,
        Some(undo),
        false,
        Some(&request(80, "", URL)),
    );
    let f = &r["flow"];
    assert_eq!(f["before"]["waf"]["status"], "SELECTED");
    assert_eq!(f["after"]["waf"]["status"], "NO_ACTION", "{r}");
    assert!(f["changed_fields"]
        .as_array()
        .unwrap()
        .contains(&json!("waf")));
    assert_eq!(f["rollback"]["trace"]["waf"], f["before"]["waf"]);
    assert_eq!(f["review"], true);
    assert_eq!(f["status"], "INDETERMINATE");
}
