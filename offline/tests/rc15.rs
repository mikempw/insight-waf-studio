use bigip_offline::{irule, run};
use serde_json::Value;
fn has(v: Value, c: &str) -> bool {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == c)
}
fn rule(s: &str, c: &str) -> bool {
    has(irule(&format!("when HTTP_REQUEST {{ {s} }}"), ""), c)
}
#[test]
fn response() {
    assert!(rule(
        "HTTP::respond 200;HTTP::redirect /a",
        "IRULE_SECOND_RESPONSE"
    ))
}
#[test]
fn branches() {
    assert!(!rule(
        "if { $foo } { HTTP::respond 200 } else { HTTP::respond 400 }",
        "IRULE_SECOND_RESPONSE"
    ))
}
#[test]
fn collect() {
    assert!(rule(
        "HTTP::redirect /x\nHTTP::collect 64",
        "IRULE_LATE_COLLECT"
    ));
    assert!(rule(
        "HTTP::collect 20; HTTP::collect 10",
        "IRULE_REPEAT_COLLECT"
    ))
}
#[test]
fn headers() {
    assert!(rule(
        "HTTP::respond 401\nHTTP::header remove Test",
        "IRULE_LATE_HEADER"
    ))
}
fn policy(early: &str, late: &str, strategy: &str) -> bool {
    let r=format!("ltm policy /Common/p {{ strategy /Common/{strategy} rules {{ b {{ ordinal 2 {late} actions {{ 0 {{ forward select pool /Common/b }} }} }} a {{ ordinal 1 {early} actions {{ 0 {{ forward select pool /Common/a }} }} }} }} }}");
    has(run("audit", &r, ""), "POLICY_SHADOW")
}
const PATH: &str = "conditions { 0 { http-uri path starts-with values { /shop } } }";
const CART: &str = "conditions { 0 { http-uri path equals values { /shop/cart } } }";
#[test]
fn prefix() {
    assert!(policy(PATH, CART, "first-match"));
    assert!(!policy(CART, PATH, "first-match"))
}
#[test]
fn catchall() {
    assert!(policy("", CART, "first-match"));
    assert!(!policy("", CART, "best-match"))
}
#[test]
fn dynamic() {
    assert!(!policy(
        PATH,
        &CART.replace("/shop/cart", "/shop/$v"),
        "first-match"
    ))
}
#[test]
fn forwarding() {
    assert!(has(run("audit","ltm policy /Common/p { rules { a { actions { 0 { forward select pool /Common/p } 1 { forward reset } } } } }",""),"POLICY_MULTIPLE_FORWARD"))
}
