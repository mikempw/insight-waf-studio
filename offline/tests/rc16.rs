use bigip_offline::dispatch;
use serde_json::{json, Value};
const A: &str = include_str!("../examples/ha-a.conf");
const B: &str = include_str!("../examples/ha-b.conf");
fn pair(a: &str, b: &str) -> Value {
    dispatch(&json!({"operation":"ha","base":a,"peer":b}), 0)
}
fn code(r: Value, c: &str) -> bool {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["code"] == c)
}
#[test]
fn drift() {
    let r = pair(A, B);
    assert_eq!(r["difference_count"], 1, "{r}");
    assert_eq!(r["local"]["traffic_groups"][0]["preferred"], "/Common/a");
    assert_eq!(r["differences"][0]["object"], "ltm pool /Common/orders")
}
#[test]
fn aligned() {
    let r = pair(A, &B.replace("monitor /Common/tcp", "monitor /Common/http"));
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["native_verified"], false)
}
#[test]
fn missing() {
    assert!(code(
        pair(&A.replace("a /Common/b", "a /Common/missing"), B),
        "HA_ORDER_MEMBER"
    ))
}
#[test]
fn duplicate() {
    assert!(code(
        pair(&A.replace("192.0.2.21", "192.0.2.20"), B),
        "SYNC_DUPLICATE"
    ))
}
#[test]
fn self_same() {
    assert_eq!(pair(A, A)["status"], "FAIL")
}
#[test]
fn solo() {
    assert!(code(
        dispatch(&json!({"operation":"ha","base":A}), 0),
        "PEER_UNKNOWN"
    ))
}
#[test]
fn sync_only() {
    assert!(code(
        pair(A, &B.replace("sync-failover", "sync-only")),
        "PEER_GROUP"
    ))
}
#[test]
fn local_only() {
    let b =
        format!("{B}\nnet self /Common/local {{ traffic-group /Common/traffic-group-local-only }}");
    assert_eq!(pair(A, &b)["difference_count"], 1)
}
