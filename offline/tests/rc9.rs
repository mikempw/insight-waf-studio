use bigip_offline::verify_with_flow;
use serde_json::{json, Value};
const BASE: &str = include_str!("../examples/flow.conf");
const TX: &str = include_str!("../examples/flow.tmsh");
const BACK: &str = include_str!("../examples/flow-rollback.tmsh");
const REQ: &str = include_str!("../examples/request.json");
fn run(mode: &str, base: &str, change: &str, request: &str, undo: Option<&str>) -> Value {
    verify_with_flow(mode, base, change, "", "", 0, undo, false, Some(request))
}
fn tx(text: &str) -> Value {
    run("transaction", BASE, text, REQ, None)
}
fn audit(base: &str, req: &str) -> Value {
    run("audit", base, "", req, None)["flow"]["before"].take()
}
fn request(key: &str, value: Value) -> String {
    let mut q: Value = serde_json::from_str(REQ).unwrap();
    q[key] = value;
    q.to_string()
}
fn policy(base: &str, req: &str) -> Value {
    run("transaction", base, TX, req, None)["flow"]["after"].take()
}
fn vip(name: &str, dest: &str, opts: &str) -> String {
    format!("ltm virtual /Common/{name} {{ destination /Common/{dest} {opts} }}\n")
}
#[test]
fn checkout_and_undo() {
    let r = run("transaction", BASE, TX, REQ, Some(BACK));
    assert_eq!(r["status"], "PASS", "{r}");
    let f = &r["flow"];
    assert_eq!(f["status"], "CHANGED");
    assert_eq!(f["before"]["pool"], "/Common/web");
    assert_eq!(f["after"]["rule"], "checkout");
    assert_eq!(f["after"]["pool"], "/Common/payments");
    assert_eq!(f["after"]["members"].as_array().unwrap().len(), 2);
    assert_eq!(f["after"]["members"][1]["port"], 9000);
    assert_eq!(f["rollback"]["matches_modeled_path"], true);
    assert_eq!(f["rollback"]["trace"], f["before"]);
    assert_eq!(r["generated_rollback"]["script"], BACK);
    assert_eq!(r["rollback"]["matches_baseline"], true)
}
#[test]
fn host_path_and_query_privacy() {
    for (field, value, expected) in [
        ("hostname", "SHOP.EXAMPLE.INVALID", "payments"),
        ("hostname", "other.invalid", "web"),
        ("uri", "/Checkout/cart", "web"),
        ("uri", "/checkout/cart?token=secret", "payments"),
        ("uri", "/products?next=/checkout/", "web"),
    ] {
        let r = policy(BASE, &request(field, json!(value)));
        assert_eq!(r["pool"], format!("/Common/{expected}"), "{r}")
    }
    let r = run(
        "transaction",
        BASE,
        TX,
        &request("uri", json!("/checkout/cart?token=secret")),
        None,
    );
    assert!(!r.to_string().contains("secret"));
    assert_eq!(r["flow"]["request"]["query_supplied"], true);
}
#[test]
fn comparison_modes() {
    let merge = run(
        "merge",
        BASE,
        "ltm virtual /Common/store { pool /Common/payments }",
        REQ,
        None,
    );
    let compare = run(
        "compare",
        BASE,
        &BASE.replace("pool /Common/web\n", "pool /Common/payments\n"),
        REQ,
        None,
    );
    assert_eq!(merge["flow"], compare["flow"]);
    assert_eq!(merge["flow"]["status"], "CHANGED");
    assert_eq!(
        run("compare", BASE, BASE, REQ, None)["flow"]["status"],
        "UNCHANGED"
    );
    let a = run("audit", BASE, "", REQ, None);
    assert_eq!(a["flow"]["status"], "BASELINE");
    assert!(a["flow"]["after"].is_null());
}
#[test]
fn strict_preserves_both_results() {
    let r = verify_with_flow(
        "transaction",
        BASE,
        TX,
        "",
        "",
        0,
        Some(BACK),
        true,
        Some(REQ),
    );
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["flow"]["status"], "CHANGED");
    assert_eq!(r["generated_rollback"]["status"], "NOT_RUN");
    assert_eq!(r["flow"]["rollback"]["matches_modeled_path"], true)
}
#[test]
fn failed_or_cancelled_batches_hide_staged_routes() {
    for commands in [
        format!("{TX}delete ltm pool unknown"),
        format!("create cli transaction\n{TX}delete cli transaction"),
        "modify ltm virtual store pool missing".to_string(),
    ] {
        let r = tx(&commands);
        assert_eq!(r["flow"]["status"], "NOT_RUN", "{r}");
        assert!(r["flow"]["after"].is_null());
        assert_eq!(r["rollback"]["matches_baseline"], true);
    }
}
#[test]
fn rollback_differs() {
    let r = run(
        "transaction",
        BASE,
        TX,
        REQ,
        Some("modify ltm virtual store pool payments"),
    );
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["flow"]["rollback"]["matches_modeled_path"], false);
    assert_eq!(r["rollback"]["matches_baseline"], true)
}
#[test]
fn destination_source_service_priority() {
    let a = vip("wild", "any:http", "source 203.0.113.25/32");
    let b = vip("net", "198.51.100.0:80", "mask 255.255.255.0");
    let c = vip("target", "198.51.100.10:any", "source 203.0.113.0/24");
    let d = vip("exact", "198.51.100.10:80", "");
    let e = vip("both", "198.51.100.10:80", "source 203.0.113.0/24");
    let mut base = String::new();
    for (part, winner) in [
        (a, "wild"),
        (b, "net"),
        (d, "exact"),
        (c, "target"),
        (e, "both"),
    ] {
        base.push_str(&part);
        assert_eq!(
            audit(&base, REQ)["virtual"],
            format!("/Common/{winner}"),
            "{base}"
        );
    }
}
#[test]
fn ipv6_domain_and_masks() {
    let q =
        r#"{"source":"2001:db8:1::1%8","destination":"2001:db8::2%8","port":80,"protocol":"tcp"}"#;
    let base = vip("wrong", "2001:db8::2%1.80", "")
        + &vip(
            "v6",
            "2001:db8::%8.80",
            "mask ffff:ffff:ffff:ffff:: source 2001:db8:1::%8/64",
        );
    let result = audit(&base, q);
    assert_eq!(result["virtual"], "/Common/v6", "{result}");
    assert_eq!(result["match"]["destination_prefix"], 64);
    assert_eq!(audit(&base, REQ)["outcome"], "NO_MATCH");
}
#[test]
fn malformed_masks_and_ties() {
    let base = vip("a", "198.51.100.10:80", "") + &vip("b", "198.51.100.10:http", "");
    let r = audit(&base, REQ);
    assert_eq!(r["outcome"], "AMBIGUOUS");
    assert!(r["virtual"].is_null());
    assert_eq!(r["matching_listeners"], 2);
    let r = audit(&vip("a", "198.51.100.10:80", "mask 255.0.255.0"), REQ);
    assert_eq!(r["unresolved_count"], 1);
}
#[test]
fn vlan_include_exclude_and_omission() {
    let a = vip(
        "a",
        "198.51.100.10:80",
        "vlans-enabled vlans { /Common/app }",
    );
    let b = vip(
        "b",
        "198.51.100.10:80",
        "vlans-disabled vlans { /Common/app }",
    );
    let base = a + &b;
    assert_eq!(audit(&base, REQ)["outcome"], "AMBIGUOUS");
    assert_eq!(
        audit(&base, &request("vlan", json!("/Common/app")))["virtual"],
        "/Common/a"
    );
    assert_eq!(
        audit(&base, &request("vlan", json!("/Common/ext")))["virtual"],
        "/Common/b"
    )
}
#[test]
fn protocol_and_source_restrictions() {
    let a = vip("a", "198.51.100.10:80", "ip-protocol udp");
    let b = vip("b", "198.51.100.10:80", "source 203.0.113.128/25");
    let base = a + &b;
    assert_eq!(audit(&base, REQ)["outcome"], "NO_MATCH");
    let q = r#"{"source":"203.0.113.25","destination":"198.51.100.10","port":80,"protocol":"udp"}"#;
    assert_eq!(audit(&base, q)["virtual"], "/Common/a");
}
#[test]
fn no_match_and_reject_do_not_show_pass() {
    let r = tx("modify ltm virtual store destination 198.51.100.10:8080");
    assert_eq!(r["status"], "REVIEW", "{r}");
    assert_eq!(r["flow"]["after"]["outcome"], "NO_MATCH");
    assert_eq!(r["configuration_status"], "PASS");
    assert_eq!(r["flow"]["review"], true);
    assert_eq!(
        tx("modify ltm virtual store reject pool none")["flow"]["after"]["outcome"],
        "REJECT"
    );
    assert_eq!(
        tx("modify ltm virtual store disabled")["flow"]["after"]["outcome"],
        "DISABLED"
    );
    assert_eq!(
        tx("modify ltm virtual store ip-forward pool none")["flow"]["after"]["outcome"],
        "FORWARD"
    );
}
#[test]
fn unsupported_policy_never_falls_through() {
    for base in [
        BASE.replace("first-match", "best-match"),
        BASE.replace("http-uri path", "http-cookie"),
        BASE.replace("forward select", "redirect"),
        BASE.replace("/Common/http { }", ""),
    ] {
        let result = policy(&base, REQ);
        assert_eq!(result["outcome"], "UNRESOLVED_POLICY", "{result}");
        assert!(result["pool"].is_null());
    }
}
#[test]
fn first_match_in_ordinal_order() {
    let b = BASE.replace(
        "checkout {",
        "other { ordinal 3 actions { 0 { forward select pool /Common/web } } }\n checkout {",
    );
    assert_eq!(policy(&b, REQ)["rule"], "checkout");
    assert_eq!(
        policy(&b.replace("ordinal 3", "ordinal 0"), REQ)["rule"],
        "other"
    );
    assert_eq!(
        policy(&b.replace("ordinal 3", "ordinal 1"), REQ)["outcome"],
        "UNRESOLVED_POLICY"
    );
}
#[test]
fn operators_and_negation() {
    let b = BASE
        .replace(
            "equals values { shop.example.invalid }",
            "ends-with values { .invalid }",
        )
        .replace(
            "starts-with values { /checkout/ }",
            "not contains values { cart }",
        );
    assert_eq!(policy(&b, REQ)["pool"], "/Common/web");
    assert_eq!(
        policy(&b, &request("uri", json!("/pay")))["pool"],
        "/Common/payments"
    );
}
#[test]
fn missing_request_fields() {
    for k in ["hostname", "uri"] {
        let r = run("transaction", BASE, TX, &request(k, json!("")), None);
        assert_eq!(r["status"], "REVIEW");
        assert_eq!(r["flow"]["status"], "INDETERMINATE");
        assert!(r["flow"]["after"]["pool"].is_null())
    }
}
#[test]
fn irules_stay_indeterminate() {
    let base = include_str!("../examples/bigip.conf");
    let r = run(
        "transaction",
        base,
        include_str!("../examples/switch.tmsh"),
        &request("port", json!(443)),
        None,
    );
    assert_eq!(r["flow"]["status"], "INDETERMINATE");
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["flow"]["after"]["pool"], "/Common/green");
    assert_eq!(r["flow"]["after"]["irules"][0], "/Common/request_log")
}
#[test]
fn address_and_port_translation() {
    let r = tx("modify ltm virtual store translate-address disabled translate-port disabled");
    let t = &r["flow"]["after"];
    assert_eq!(t["members"][0]["address"], "198.51.100.10");
    assert_eq!(t["members"][0]["port"], 80);
    assert_eq!(r["flow"]["before"]["members"][0]["port"], 8080)
}
#[test]
fn snat_and_persistence() {
    let r=tx("create ltm snatpool e members add { 192.0.2.88 }\nmodify ltm virtual store source-address-translation { type snat pool e } persist replace-all-with { cookie { default yes } }");
    let t = &r["flow"]["after"];
    assert_eq!(t["snat"]["pool"], "/Common/e", "{r}");
    assert_eq!(t["snat"]["addresses"][0], "192.0.2.88");
    assert_eq!(t["persistence"][0], "/Common/cookie");
}
#[test]
fn empty_and_disabled_members() {
    let r = tx("modify ltm pool web members modify { web01:8080 { session user-disabled } }");
    assert_eq!(r["flow"]["after"]["outcome"], "NO_CANDIDATES", "{r}");
    assert_eq!(
        tx("modify ltm pool web members none")["flow"]["after"]["outcome"],
        "EMPTY_POOL"
    )
}
#[test]
fn explicit_request_validation() {
    for q in [
        request("port", json!(0)),
        request("port", json!(65536)),
        request("protocol", json!("udp")),
        request("protocol", json!("http")),
        request("source", json!("::1")),
        request("destination", json!("198.51.100.10%3")),
        request("hostname", json!("https://shop.invalid")),
        request("vlan", json!("foo")),
        request("uri", json!("bad")),
        request("new", json!("typo")),
        REQ.replace("\"port\":", "\"port\":1,\"port\":"),
        " ".repeat(16385),
    ] {
        let r = run("transaction", BASE, TX, &q, None);
        assert_eq!(r["status"], "ERROR");
        assert_eq!(r["findings"][0]["source"], "flow");
        assert!(r["flow"].is_null());
    }
}
#[test]
fn cli_flow_flag_and_exit() {
    let output = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_bigip-offline"))
            .args(args)
            .output()
            .unwrap()
    };
    let result = output(&[
        "transaction",
        "examples/flow.conf",
        "examples/flow.tmsh",
        "--rollback",
        "examples/flow-rollback.tmsh",
        "--flow",
        "examples/request.json",
    ]);
    assert_eq!(result.status.code(), Some(0));
    let cli: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(cli, run("transaction", BASE, TX, REQ, Some(BACK)));
    for args in [
        &[
            "inventory",
            "examples/flow.conf",
            "--flow",
            "examples/request.json",
        ][..],
        &[
            "audit",
            "examples/flow.conf",
            "--flow",
            "examples/request.json",
            "--flow",
            "examples/request.json",
        ][..],
    ] {
        assert_eq!(output(args).status.code(), Some(3));
    }
}

#[test]
fn draft_fails_before_flow() {
    let bad = BASE.replace("status published", "status draft");
    let report = run("transaction", &bad, TX, REQ, None);
    assert_eq!(report["status"], "FAIL");
    assert_eq!(report["flow"]["status"], "NOT_RUN");
    assert!(report["flow"]["after"].is_null());
}
#[test]
fn criteria_have_separate_decisions() {
    let r = policy(BASE, &request("uri", json!("/else")));
    let tests = &r["rules_checked"][0]["conditions"];
    assert_eq!(tests[0]["field"], "hostname");
    assert_eq!(tests[0]["matched"], true);
    assert_eq!(tests[1]["field"], "path");
    assert_eq!(tests[1]["matched"], false);
    assert_eq!(r["pool"], "/Common/web");
}
#[test]
fn named_virtual_address_and_disabled_address() {
    let base="ltm virtual-address /Common/shop { address 198.51.100.10 } ltm virtual /Common/v { destination /Common/shop:80 reject }";
    assert_eq!(audit(base, REQ)["virtual"], "/Common/v");
    let r = audit(
        &base.replace("address 198.51.100.10", "address 198.51.100.10 enabled no"),
        REQ,
    );
    assert_eq!(r["outcome"], "DISABLED", "{r}")
}
