use bigip_offline::run;
use serde_json::Value;
const BASE: &str = include_str!("../examples/bigip.conf");
fn merge(s: &str) -> Value {
    run("merge", BASE, s)
}
fn check(r: Value, status: &str, code: &str) {
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["status"], status, "{r}");
    if !code.is_empty() {
        assert!(
            r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["code"] == code),
            "{r}"
        );
    }
}
#[test]
fn inventory() {
    let r = run("inventory", BASE, "");
    assert_eq!(r["baseline_objects"], 7);
    assert_eq!(r["version"], "17.5.1.6");
}
#[test]
fn audit() {
    check(run("audit", BASE, ""), "REVIEW", "OPAQUE")
}
#[test]
fn overlay() {
    let r = merge(include_str!("../examples/change.conf"));
    assert_eq!(r["changes"].as_array().unwrap().len(), 2);
    assert_eq!(r["result_objects"], 8);
    check(r, "PASS", "")
}
#[test]
fn missing() {
    let r = merge(include_str!("../examples/broken.conf"));
    assert_eq!(r["findings"][0]["line"], 2);
    check(r, "REVIEW", "UNRESOLVED")
}
#[test]
fn modes() {
    check(
        merge(include_str!("../examples/conflict.conf")),
        "FAIL",
        "VIRTUAL_MODES",
    )
}
#[test]
fn collections() {
    check(
        merge(include_str!("../examples/review.conf")),
        "REVIEW",
        "COLLECTION_MERGE",
    )
}
#[test]
fn malformed() {
    for s in [
        "ltm pool /Common/a {",
        "ltm pool /Common/a { } }",
        "ltm pool /Common/a { description \"",
        "ltm p /a { }\0",
        "modify ltm pool /Common/x { }",
        "",
    ] {
        check(merge(s), "ERROR", "INPUT")
    }
}
#[test]
fn duplicate() {
    check(
        merge("ltm pool /Common/a { } ltm pool /Common/a { }"),
        "ERROR",
        "INPUT",
    )
}
#[test]
fn duplicate_endpoint() {
    check(
        merge("ltm pool /Common/p { members { /Common/app01:80 {} /Common/app01:http {} } }"),
        "FAIL",
        "DUPLICATE_MEMBER",
    )
}
#[test]
fn malformed_member() {
    check(
        merge("ltm pool /Common/p { members { /Common/app01:65536 {} } }"),
        "FAIL",
        "PORT",
    )
}
#[test]
fn bad_ip() {
    check(
        merge("ltm node /Common/x { address 192.0.2.312 }"),
        "FAIL",
        "ADDRESS",
    )
}
#[test]
fn rd_ipv6() {
    check(
        merge("ltm virtual /Tenant/v { destination /Tenant/2001:db8::a%3.443 pool none }"),
        "REVIEW",
        "UNKNOWN_RD",
    )
}
#[test]
fn unknown_member() {
    check(
        merge("ltm pool /Common/new { members { /Common/app09:80 {} } }"),
        "REVIEW",
        "UNRESOLVED",
    )
}
#[test]
fn implied() {
    check(merge("ltm pool /Common/new { members { /Common/app09:80 { address 192.0.2.9 } /Common/192.0.2.10:80 {} } }"),"PASS","")
}
#[test]
fn node_conflict() {
    let r = merge("ltm node /Common/app01 { address 192.0.2.51 }");
    assert_eq!(r["affected"].as_array().unwrap().len(), 2);
    check(r, "REVIEW", "ADDRESS_CONFLICT")
}
#[test]
fn snat() {
    check(
        merge(
            "ltm virtual /Common/shop { source-address-translation { type snat pool /Common/s } }",
        ),
        "REVIEW",
        "UNRESOLVED",
    )
}
#[test]
fn context() {
    check(
        merge("ltm virtual /Common/shop { profiles { /Common/http { context bad } } }"),
        "FAIL",
        "PROFILE_CONTEXT",
    )
}
#[test]
fn overlap() {
    check(
        merge("ltm virtual /Common/dup { destination 198.51.100.10:443 ip-protocol tcp }"),
        "REVIEW",
        "LISTENER_OVERLAP",
    )
}
#[test]
fn opaque() {
    let r = merge(
        "ltm rule /Common/request_log { when HTTP_REQUEST { log local0. \"secret <tag>\" } }",
    );
    assert!(!r.to_string().contains("secret"));
    assert_eq!(r["affected"][0], "ltm virtual /Common/shop");
    check(r, "REVIEW", "IRULE_STATIC")
}
#[test]
fn opaque_does_not_poison() {
    let r = merge(r#"ltm virtual /Common/shop { description "a # b with } and {" }"#);
    assert_eq!(r["forward_status"], "PASS");
    check(r, "FAIL", "ROLLBACK_REQUIRED")
}
#[test]
fn unknown_field() {
    check(
        merge("ltm virtual /Common/shop { pol /Common/red }"),
        "REVIEW",
        "UNMODELED_FIELD",
    )
}
#[test]
fn compare_deleted_pool() {
    let after = BASE.replace("ltm pool /Common/blue", "ltm pool /Common/renamed");
    check(run("compare", BASE, &after), "FAIL", "REMOVED_DEPENDENCY")
}
#[test]
fn compare_removed_rule() {
    let after = BASE.replace("ltm rule /Common/request_log", "ltm rule /Common/new");
    check(run("compare", BASE, &after), "REVIEW", "REMOVED_DEPENDENCY")
}
#[test]
fn compare_unchanged() {
    let r = run("compare", BASE, &format!("# note\n{BASE}"));
    assert_eq!(r["changes"].as_array().unwrap().len(), 0);
    check(r, "PASS", "")
}
#[test]
fn no_side_effects() {
    check(merge("ltm pool /Common/grean { }"), "PASS", "");
    check(
        merge(include_str!("../examples/broken.conf")),
        "REVIEW",
        "UNRESOLVED",
    )
}
#[test]
fn depth() {
    check(
        merge(&format!("ltm rule /Common/a {}", "{".repeat(1000))),
        "ERROR",
        "INPUT",
    )
}
#[test]
fn cross_partition() {
    check(
        merge("ltm virtual /Common/shop { pool /Other/blue }"),
        "REVIEW",
        "UNRESOLVED",
    )
}
#[test]
fn touched_tcl() {
    check(
        merge("ltm virtual /Common/shop { rules { /Common/not_here } }"),
        "REVIEW",
        "UNRESOLVED",
    )
}
#[test]
fn stock() {
    check(
        merge("ltm pool /Common/new { monitor /Common/http }"),
        "PASS",
        "",
    )
}
#[test]
fn secret() {
    let r = merge("ltm virtual /Common/shop { description \"never-print-this\" }");
    assert!(!r.to_string().contains("never-print-this"))
}
#[test]
fn route_preview() {
    let r = merge(include_str!("../examples/change.conf"));
    assert_eq!(r["changes"][1]["routing"]["pool"]["before"], "/Common/blue");
    assert_eq!(r["changes"][1]["routing"]["pool"]["after"], "/Common/green");
}
#[test]
fn empty_baseline() {
    check(run("merge", "", "ltm pool /Common/p { }"), "ERROR", "INPUT")
}
