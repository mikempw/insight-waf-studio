//! Synthetic HTTP request traces. They exercise the request interpreter,
//! independent of appliance acceptance and real packet forwarding.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const HOST: &str = "http-host host equals values { shop.example.invalid }";
const PATH: &str = "http-uri path starts-with values { /checkout/ } case-sensitive";
const FORWARD: &str = "forward select pool /Common/payments";
const DEFAULT: &str = "/Common/web";
const SHOP: &str = "/Common/payments";
const URI: &str = "/checkout/cart";
const NAME: &str = "shop.example.invalid";

fn attached() -> String {
    include_str!("../examples/flow.conf")
        .replace("policies none", "policies { /Common/store-routes { } }")
}
fn probe(base: &str, name: &str, uri: &str) -> Value {
    let request = json!({"source":"203.0.113.25","destination":"198.51.100.10","port":80,"protocol":"tcp","hostname":name,"uri":uri});
    verify_with_flow(
        "audit",
        base,
        "",
        "",
        "",
        0,
        None,
        false,
        Some(&request.to_string()),
    )["flow"]
        .take()
}
fn held(base: &str) {
    let f = probe(base, NAME, URI);
    assert_eq!(f["before"]["outcome"], "UNRESOLVED_POLICY", "{base}\n{f}");
    assert!(f["before"]["pool"].is_null());
    assert!(f["before"]["rule"].is_null());
    assert!(!f["before"]["warnings"].as_array().unwrap().is_empty());
    assert_eq!(f["review"], true);
}

#[test]
fn strategy_state_and_declared_scope_must_be_unambiguous() {
    for (key, replacement) in [
        ("strategy /Common/first-match", ""),
        ("first-match", "best-match"),
        ("first-match", "all-match"),
        ("first-match", "first-match\n strategy /Common/first-match"),
        ("status published", "status { published }"),
        ("status published", "status draft"),
        ("status published", "unsupported-option on"),
        ("/Common/store-routes", "/Common/Drafts/store-routes"),
        ("controls { forwarding }", "controls { asm }"),
        ("controls { forwarding }", "controls { forwarding asm }"),
        ("requires { http }", "requires { tcp }"),
        ("requires { http }", "requires { http http }"),
        (
            "policies { /Common/store-routes { } }",
            "policies { /Common/store-routes { } /Common/extra { } }",
        ),
        (
            "policies { /Common/store-routes { } }",
            "policies { /Common/store-routes { option x } }",
        ),
    ] {
        held(&attached().replace(key, replacement));
    }
}

#[test]
fn malformed_or_ambiguous_http_profile_context_never_routes() {
    for profile in [
        "",
        "/Common/http { context serverside }",
        "/Common/http { context clientside }",
        "/Common/http context serverside",
        "/Common/http { context client }",
        "/Common/http { context }",
        "/Common/http { context all context all }",
        "/Common/http { } /Common/http { }",
        "/Common/http { context { all } }",
        "/Common/http { opaque flag }",
    ] {
        held(&attached().replace("/Common/http { }", profile));
    }
}

#[test]
fn invalid_id_and_order_cannot_be_resolved_by_source_order() {
    let other =
        "other { ordinal 1 actions { 0 { forward select pool /Common/web } } }\n checkout {";
    for (key, replacement) in [
        ("checkout {", other),
        ("checkout {", "all {"),
        (
            "checkout {",
            "other { actions { 0 { forward select pool /Common/web } } }\n checkout {",
        ),
        (
            "checkout {",
            "checkout { ordinal 2 actions { 0 { forward select pool /Common/web } } }\n checkout {",
        ),
        ("ordinal 1", "ordinal 1 ordinal 3"),
        ("ordinal 1", "ordinal +1"),
        ("ordinal 1", "ordinal -1"),
        ("ordinal 1", "ordinal 4294967296"),
        ("0 { forward", "+0 { forward"),
        ("0 { http-host", "+0 { http-host"),
        ("1 { http-uri", "0 { http-uri"),
    ] {
        held(&attached().replace(key, replacement));
    }
}

#[test]
fn malformed_action_never_falls_through_even_if_condition_does_not_match() {
    for action in [
        "forward select select pool /Common/payments",
        "forward forward select pool /Common/payments",
        "forward request request select pool /Common/payments",
        "forward response select pool /Common/payments",
        "forward select pool /Common/payments pool /Common/web",
        "forward select pool payments",
        "forward select pool /Common/$dynamic",
        "forward select pool { /Common/payments }",
        "forward select",
        "select pool /Common/payments",
        "forward select pool /Common/payments } 1 { forward select pool /Common/web",
    ] {
        let b = attached().replace(FORWARD, action);
        held(&b);
        held(&b.replace("/checkout/", "/else/"));
    }
}

#[test]
fn malformed_operator_or_literal_never_becomes_a_default_route() {
    for condition in [
        "http-host path equals values { /checkout/cart }",
        "http-uri host equals values { shop.example.invalid }",
        "http-uri path all starts-with values { /checkout/ }",
        "http-uri path starts-with equals values { /checkout/ }",
        "http-uri path case-sensitive case-insensitive equals values { /checkout/cart }",
        "http-uri path request request equals values { /checkout/cart }",
        "http-uri path equals values { }",
        "http-uri path equals values { { /checkout/cart } }",
        "http-uri path equals values { /checkout/cart } values { /unrelated }",
        "http-uri path equals values { /checkout/cart $var }",
        "http-uri path equals values { /checkout/cart TCL:dynamic }",
        "http-uri path equals values { /checkout/cart [dynamic] }",
        "http-uri path equals values { /checkout/cart \"\" }",
        "http-uri path equals values { /checkout/cart \"unmodeled phrase\" }",
        "http-uri path equals values { /checkout/cart \\literal }",
    ] {
        held(&attached().replace(PATH, condition));
    }
}

#[test]
fn all_conditions_must_match_and_logs_omit_values() {
    let base = attached()
        .replace(
            HOST,
            "http-host host request equals values { other.invalid \"shop.example.invalid\" }",
        )
        .replace(FORWARD, "forward request select pool /Common/payments");
    for (host, uri, accepted) in [
        ("SHOP.example.invalid", "/checkout/cart?token=private", true),
        (NAME, "/Checkout/cart", false),
        ("else.invalid", URI, false),
        ("other.invalid", "/checkout/?next=//example/path%20", true),
    ] {
        let f = probe(&base, host, uri);
        let t = &f["before"];
        assert_eq!(f["review"], false, "{f}");
        assert_eq!(t["pool"], if accepted { SHOP } else { DEFAULT });
        let c = &t["rules_checked"][0];
        assert_eq!(c["matched"], accepted);
        assert_eq!(c["conditions"][0]["field"], "hostname");
        assert_eq!(c["conditions"][1]["field"], "path");
        assert_eq!(c["conditions"][1]["case_sensitive"], true);
        for fragment in ["invalid", "/checkout", "?next", "private", "token"] {
            assert!(!c.to_string().contains(fragment));
        }
    }
}

#[test]
fn path_omits_query_full_uri_includes_query_and_negation_covers_entire_list() {
    let uri = "/checkout/cart?token=private";
    for (predicate, expected) in [
        ("http-uri path equals values { /checkout/cart }", SHOP),
        ("http-uri all equals values { /checkout/cart }", DEFAULT),
        (
            "http-uri all equals values { /checkout/cart?token=private }",
            SHOP,
        ),
        ("http-uri path not contains values { token private }", SHOP),
        ("http-uri all not contains values { absent token }", DEFAULT),
        (
            "http-uri path case-insensitive ends-with values { /CART }",
            SHOP,
        ),
    ] {
        let f = probe(&attached().replace(PATH, predicate), NAME, uri);
        assert_eq!(f["before"]["pool"], expected, "{predicate} {f}");
        assert!(!f.to_string().contains("private"));
    }
}

#[test]
fn missing_inputs_and_uncertain_normalization_hold_the_trace() {
    for (h, u) in [
        ("", URI),
        (NAME, ""),
        (NAME, "/checkout/%2e%2e/cart"),
        (NAME, "//checkout/cart"),
        (NAME, "/checkout/../cart"),
        (NAME, "/checkout/\\cart"),
    ] {
        let f = probe(&attached(), h, u);
        assert_eq!(f["before"]["outcome"], "UNRESOLVED_POLICY", "{f}");
        assert!(f["before"]["pool"].is_null());
        assert_eq!(f["review"], true);
    }
}

#[test]
fn fallthrough_honors_numeric_order_and_stops_on_the_first_matching_rule() {
    let b = attached()
        .replace(
            "checkout {",
            "catch { ordinal 10 actions { 0 { forward select pool /Common/web } } }
  checkout {",
        )
        .replace("ordinal 1\n", "ordinal 2\n");
    let hit = probe(&b, NAME, URI);
    let t = &hit["before"];
    assert_eq!(t["rule"], "checkout", "{hit}");
    assert_eq!(t["rules_checked"].as_array().unwrap().len(), 1);
    assert_eq!(t["rules_checked"][0]["ordinal"], 2);
    let miss = probe(&b, NAME, "/other");
    let t = &miss["before"];
    assert_eq!(t["rule"], "catch");
    assert_eq!(t["rules_checked"][0]["matched"], false);
    assert_eq!(t["rules_checked"][1]["matched"], true);
    assert_eq!(t["rules_checked"][1]["conditions"], json!([]));
}

#[test]
fn trace_cap_does_not_change_the_decision() {
    let rules=(0..65).map(|i| format!("route{i} {{ ordinal {i} conditions {{ 0 {{ http-uri path equals values {{ /other }} }} }} actions {{ 0 {{ forward select pool /Common/web }} }} }}\n")).collect::<String>();
    let b = attached()
        .replace("ordinal 1", "ordinal 66")
        .replace("checkout {", &format!("{rules}checkout {{"));
    let f = probe(&b, NAME, URI);
    let t = &f["before"];
    assert_eq!(t["rules_truncated"], true, "{f}");
    assert_eq!(t["rules_checked"].as_array().unwrap().len(), 64);
    assert_eq!(t["rule"], "checkout");
    assert_eq!(t["pool"], SHOP);
}

#[test]
fn limit_applies_across_predicates_and_prevents_partial_results() {
    // The first condition has already consumed one literal comparison.
    let limits = |n| {
        attached().replace(
            PATH,
            &format!(
                "http-uri path equals values {{ {} }}",
                "/checkout/cart ".repeat(n)
            ),
        )
    };
    let f = probe(&limits(4095), NAME, URI);
    assert_eq!(f["before"]["pool"], SHOP);
    held(&limits(4096));
}
