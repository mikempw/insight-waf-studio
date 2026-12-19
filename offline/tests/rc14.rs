use bigip_offline::{dispatch, run};
use serde_json::{json, Value};
fn has(v: &Value, c: &str) -> bool {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == c)
}
const B:&str="ltm pool /Common/orders { service-down-action none slow-ramp-time 2 min-active-members 0 members { /Common/10.0.0.1:80 { ratio 1 priority-group 1 } } }";
#[test]
fn priority() {
    assert!(has(
        &run("audit", &B.replace("members 0", "members 2"), ""),
        "POOL_PRIORITY_CAPACITY"
    ))
}
#[test]
fn numbers() {
    for (x, c) in [
        ("ratio", "MEMBER_NUMBER"),
        ("priority-group", "MEMBER_NUMBER"),
        ("slow-ramp-time", "POOL_NUMBER"),
        ("reselect-tries", "POOL_NUMBER"),
    ] {
        let b = format!(
            "ltm pool /Common/p {{ members {{ /Common/10.1.2.3:80 {{ {x} -1 }} }} {x} -1 }}"
        );
        assert!(has(&run("audit", &b, ""), c), "{x}")
    }
}
#[test]
fn down() {
    assert!(has(
        &run("audit", &B.replace("action none", "action typo"), ""),
        "POOL_DOWN_ACTION"
    ))
}
#[test]
fn rollback() {
    let r=run("transaction",B,"modify ltm pool orders slow-ramp-time 30 service-down-action reselect\nmodify ltm pool orders members modify { /Common/10.0.0.1:80 { ratio 2 priority-group 4 } }");
    assert_eq!(r["rollback_gate"]["verified"], true, "{}", r["findings"])
}
#[test]
fn frequency() {
    let r = run(
        "audit",
        "ltm monitor http /Common/m { interval 10 up-interval 15 }",
        "",
    );
    assert!(has(&r, "MONITOR_CADENCE"))
}
#[test]
fn release_matrix() {
    let r = dispatch(
        &json!({"operation":"compatibility","base":"ltm rule /Common/a { when HTTP_REQUEST { if { [HTTP::has_responded] } { return } } }","targets":"13.1.0,14.0,17.5.1.6"}),
        0,
    );
    assert!(has(&r["releases"][0], "VERSION_IRULE"));
    assert!(!has(&r["releases"][1], "VERSION_IRULE"));
    assert_eq!(r["releases"][0]["distinct_codes"], json!(["VERSION_IRULE"]))
}
#[test]
fn normalized() {
    let r=run("audit","#TMSH-VERSION: 12.0\nltm rule /Common/a { when HTTP_REQUEST { set p [HTTP::uri -normalized] } }","");
    assert!(has(&r, "VERSION_IRULE"))
}
#[test]
fn unique() {
    let r = dispatch(
        &json!({"operation":"compatibility","base":B,"targets":"17.5,17.5.0"}),
        0,
    );
    assert_eq!(r["status"], "ERROR")
}
