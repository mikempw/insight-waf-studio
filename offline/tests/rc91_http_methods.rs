//! Synthetic method and request combinations. A matching configuration
//! cannot establish what a client sent or whether a WAF action ran.
use bigip_offline::{verify_requests, verify_with_flow};
use serde_json::{json, Value};

const BASE: &str = "sys global-settings { hostname lab.example.invalid }\n";
const VERSION: &str = "17.5.1.6";
const CONDITION: &str = "http-method all equals values { POST }";
const DEFAULT: &str = "/Common/start";
const SPECIAL: &str = "/Common/orders";
fn service(asm: bool) -> String {
    let mut text="ltm node /Common/node_a { address 192.0.2.8 }
ltm node /Common/node_b { address 192.0.2.9 }
ltm pool /Common/start { members { /Common/node_a:8181 { address 192.0.2.8 } } monitor /Common/http }
ltm pool /Common/orders { members { /Common/node_b:8181 { address 192.0.2.9 } } monitor /Common/http }
ltm policy /Common/store { controls { forwarding } requires { http } rules { custom { ordinal 0 conditions { 0 { http-method all equals values { POST } } } actions { 0 { forward select pool /Common/orders } } } common { ordinal 1 actions { 0 { forward select pool /Common/start } } } } strategy /Common/first-match }
ltm virtual /Common/catalog { destination /Common/198.51.100.33:8888 ip-protocol tcp pool /Common/start profiles { /Common/tcp { } /Common/http { } } policies { /Common/store { } } }
".to_owned();
    if asm {
        text=text.replace("ltm policy /Common/store", "asm policy /Common/guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }\nltm policy /Common/store")
 .replace("controls { forwarding","controls { asm forwarding")
 .replace("0 { forward select pool /Common/orders","0 { asm enable policy /Common/guard } 1 { forward select pool /Common/orders")
 .replace("0 { forward select pool /Common/start","0 { asm disable } 1 { forward select pool /Common/start")
 .replace("/Common/http { }","/Common/http { } /Common/clientssl { context clientside } /Common/websecurity { }");
    }
    text
}
fn request(method: &str) -> Value {
    let mut q = json!({"source":"203.0.113.44","destination":"198.51.100.33","protocol":"tcp","port":8888,"hostname":"shop.example.invalid","uri":"/catalog/bags?private-value"});
    if !method.is_empty() {
        q["method"] = json!(method);
    }
    q
}
fn candidate(text: &str, q: &Value) -> Value {
    verify_with_flow(
        "merge",
        BASE,
        text,
        "",
        VERSION,
        0,
        None,
        true,
        Some(&q.to_string()),
    )
}
fn trace(text: &str, method: &str) -> Value {
    let r = candidate(text, &request(method));
    assert_eq!(r["status"], "REVIEW", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], false);
    let f = &r["flow"];
    assert_eq!(f["review"], true);
    if method.is_empty() {
        assert!(f["request"].get("method").is_none());
    } else {
        assert_eq!(f["request"]["method"], method);
    }
    assert!(!f.to_string().contains("private-value"));
    f["after"].clone()
}
#[test]
fn literal_method_constraints_are_not_strict_approval() {
    let text = service(false);
    for method in ["GET", "POST", "HEAD", "PATCH", "PUT", "OPTIONS", "DELETE"] {
        let hit = method == "POST";
        let t = trace(&text, method);
        assert_eq!(t["pool"], if hit { SPECIAL } else { DEFAULT });
        let c = &t["rules_checked"][0]["conditions"][0];
        assert_eq!(c["matched"], hit);
        assert_eq!(c["field"], "method");
        assert_eq!(c["operator"], "equals");
        assert!(!c.to_string().contains(method));
    }
    let none = trace(&text, "");
    assert_eq!(none["outcome"], "UNRESOLVED_POLICY");
    assert!(none["pool"].is_null() && none["rule"].is_null());
}
#[test]
fn malformed_or_crosswired_requests_never_silently_default_to_get() {
    let text = service(false);
    for value in [
        json!(""),
        json!("post"),
        json!(" GET"),
        json!("OTHER"),
        json!("TRACE"),
        json!("GET\r\nX"),
        json!("POST GET"),
        json!(null),
        json!(["GET"]),
        json!(2),
    ] {
        let mut q = request("");
        q["method"] = value;
        let r = candidate(&text, &q);
        assert_eq!(r["status"], "ERROR", "{r}");
        assert!(r.get("flow").is_none());
    }
    for proto in ["udp", "sctp"] {
        let mut q = request("GET");
        q["protocol"] = json!(proto);
        q["hostname"] = json!("");
        q["uri"] = json!("");
        assert_eq!(candidate(&text, &q)["status"], "ERROR");
    }
}
#[test]
fn other_conditions_do_not_stand_in_for_an_http_method() {
    for asm in [true, false] {
        let app=service(asm).replace(CONDITION,&format!("{CONDITION} }} 1 {{ http-host host equals values {{ shop.example.invalid }} }} 2 {{ http-uri path starts-with values {{ /catalog }}"));
        for (q, hit) in [
            (request("POST"), true),
            (request("GET"), false),
            (
                {
                    let mut v = request("POST");
                    v["hostname"] = json!("elsewhere.example.invalid");
                    v
                },
                false,
            ),
            (
                {
                    let mut v = request("POST");
                    v["uri"] = json!("/elsewhere?q=/catalog");
                    v
                },
                false,
            ),
        ] {
            let r = candidate(&app, &q);
            let t = &r["flow"]["after"];
            let expected = if hit { SPECIAL } else { DEFAULT };
            if !asm {
                assert_eq!(t["pool"], expected, "{r}");
                continue;
            }
            assert_eq!(t["outcome"], "UNRESOLVED_POLICY");
            assert!(t["pool"].is_null());
            assert_eq!(
                t["waf"]["status"],
                if hit { "SELECTED" } else { "DISABLED" }
            );
            assert_eq!(t["waf"]["candidate_pool"], expected);
            assert_eq!(t["waf"]["enforcement_verified"], false);
            assert_eq!(t["waf"]["native_verified"], false);
        }
        let missing = trace(&app, "");
        if asm {
            assert_eq!(missing["waf"]["status"], "UNRESOLVED");
            assert!(missing["waf"]["candidate_pool"].is_null());
        }
    }
}
#[test]
fn unsupported_predicates_preserve_method_review_and_never_select_fallback() {
    for condition in [
        "http-method path equals values { POST }",
        "http-method response all equals values { POST }",
        "http-method proxy-request all equals values { POST }",
        "http-method all equals values { }",
        "http-method all equals values { MYSTERY }",
        "http-method all equals values { POST POST }",
        "http-method all invalid values { POST }",
        "http-method all equals values { POST } values { GET }",
        "http-method all equals values { [HTTP::method] }",
        "http-method all equals values { POST } not",
        "http-uri path equals http-method values { POST }",
        "http-method all equals equals values { POST }",
    ] {
        let text = service(false).replace(CONDITION, condition);
        let r = candidate(&text, &request("GET"));
        let t = &r["flow"]["after"];
        assert_eq!(t["outcome"], "UNRESOLVED_POLICY", "{condition}: {r}");
        assert!(t["pool"].is_null());
    }
}
#[test]
fn regression_rows_echo_the_method_but_do_not_certify_routing() {
    let text = service(false);
    for suite in [
   "source,destination,port,protocol,method\n203.0.113.44,198.51.100.33,8888,tcp,POST\n203.0.113.44,198.51.100.33,8888,tcp,GET\n203.0.113.44,198.51.100.33,8888,tcp,\n".to_owned(),
   json!([request("POST"),request("GET"),request("")]).to_string(),
 ]{
   let r=verify_requests("audit",&text,"","",VERSION,0,None,true,None,Some(&suite));
   assert_eq!(r["suite"]["summary"]["review"],3,"{r}");
   let rows=&r["suite"]["cases"];
   assert_eq!(rows[0]["request"]["method"],"POST");
   assert_eq!(rows[0]["before"]["pool"],SPECIAL);
   assert_eq!(rows[1]["before"]["pool"],DEFAULT);
   assert!(rows[2]["request"].get("method").is_none());
   assert_eq!(rows[2]["before"]["outcome"],"UNRESOLVED_POLICY");
 }
}

#[test]
fn operator_and_case_coverage_stays_explicit() {
    for (condition, method, pool) in [
        (
            "http-method all equals values { DELETE OPTIONS }",
            "DELETE",
            SPECIAL,
        ),
        (
            "http-method all not equals values { GET HEAD }",
            "HEAD",
            DEFAULT,
        ),
        (
            "http-method all not equals values { GET HEAD }",
            "POST",
            SPECIAL,
        ),
        (
            "http-method all equals values { QATEST }",
            "QATEST",
            SPECIAL,
        ),
        (
            "http-method all equals values { REPORT }",
            "REPORT",
            SPECIAL,
        ),
        (
            "http-method all case-sensitive equals values { post }",
            "POST",
            DEFAULT,
        ),
        (
            "http-method all case-insensitive equals values { post }",
            "POST",
            SPECIAL,
        ),
    ] {
        let t = trace(&service(false).replace(CONDITION, condition), method);
        assert_eq!(t["pool"], pool, "{condition} {t}");
    }
    let lower = trace(
        &service(false).replace("values { POST }", "values { post }"),
        "POST",
    );
    assert_eq!(lower["outcome"], "UNRESOLVED_POLICY");
    assert!(lower["pool"].is_null());
}

#[test]
fn a_broken_target_is_not_hidden_by_a_different_request() {
    for asm in [false, true] {
        let text = service(asm).replace("select pool /Common/orders", "select pool /Common/absent");
        for method in ["POST", "GET"] {
            let t = trace(&text, method);
            assert_eq!(t["outcome"], "UNRESOLVED_POLICY");
            assert!(t["pool"].is_null());
            if asm {
                assert_eq!(t["waf"]["status"], "UNRESOLVED");
            }
        }
    }
}

#[test]
fn even_a_matching_method_needs_an_explicit_unconditional_asm_choice() {
    let text = service(true);
    let fallback="common { ordinal 1 actions { 0 { asm disable } 1 { forward select pool /Common/start } } }";
    assert!(text.contains(fallback));
    for variant in [
        "",
        "common { ordinal 1 actions { 0 { forward select pool /Common/start } } }",
    ] {
        let tx = candidate(&text.replace(fallback, variant), &request("POST"));
        let code = if variant.is_empty() { "WAF_MISSING_FALLBACK" } else { "WAF_FALLBACK_ACTION" };
        assert_eq!(tx["status"], "FAIL");
        assert_eq!(tx["rollback_gate"]["verified"], false);
        assert!(tx["findings"].as_array().unwrap().iter().any(|f|
            f["code"] == code && f["level"] == "FAIL"));
        assert_eq!(tx["flow"]["review"], true);
        assert_eq!(tx["flow"]["request"]["method"], "POST");
        assert!(!tx["flow"].to_string().contains("private-value"));
        assert_eq!(tx["flow"]["status"], "NOT_RUN");
        assert!(tx["flow"]["after"].is_null());
        // The merge is blocked. Auditing an existing service still needs
        // to describe why its request cannot establish protection.
        let audit = verify_with_flow(
            "audit", &text.replace(fallback, variant), "", "", VERSION, 0,
            None, true, Some(&request("POST").to_string()),
        );
        let t = &audit["flow"]["before"];
        assert_eq!(t["waf"]["status"], "UNRESOLVED");
        assert!(t["pool"].is_null() && t["waf"]["candidate_pool"].is_null());
        assert_eq!(t["waf"]["enforcement_verified"], false);
    }
    let protected = trace(
        &text.replace("asm disable", "asm enable policy /Common/guard"),
        "GET",
    );
    assert_eq!(protected["waf"]["status"], "SELECTED");
    assert_eq!(protected["waf"]["rule"], "common");
    assert_eq!(protected["waf"]["candidate_pool"], DEFAULT);
}
