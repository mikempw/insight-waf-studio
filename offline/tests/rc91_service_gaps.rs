use bigip_offline::verify_config;
const BASE:&str="sys global-settings { hostname studio.invalid }\nsys provision ltm { level nominal }\nsys provision apm { level nominal }\n";

fn assert_block(delta: &str, reason: &str) {
    let run = |base: &str| verify_config("merge", base, delta, "", "17.5.1.6", 0, None, true);
    let r = run(BASE);
    assert_eq!(r["status"], "FAIL", "{delta} {}", r["findings"]);
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert!(
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == reason && f["level"] == "FAIL"),
        "{delta} {}",
        r["findings"]
    );
    let partial = run(&BASE.replace("studio.invalid", "site.example"));
    assert!(
        !partial["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == reason && f["level"] == "FAIL"),
        "{delta}"
    );
}

#[test]
fn service_errors_require_a_companion_check_on_partial_exports() {
    for (delta,reason) in [
        ("ltm persistence cookie /Common/app { method passive }","COOKIE_NAME_REQUIRED"),
        ("ltm persistence source-addr /Common/tenant { mask 255.255.300.0 }","PERSIST_MASK"),
        ("ltm pool /Common/service { load-balancing-mode invalid-method }","POOL_BALANCE_MODE"),
        ("ltm node /Common/testa { address 192.0.2.53 state unknown }","ADMIN_STATE_SYNTAX"),
        ("ltm profile client-ssl /Common/secure { cert /Common/tenant.crt key /Common/tenant.key }","TLS_FILES_REQUIRED"),
        ("gtm link /Common/external { description lab }","LINK_DATACENTER"),
        ("analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.4 } }","ANALYTICS_TCP_PORT"),
        ("ltm profile analytics /Common/app { defaults-from /Common/team_base }","ANALYTICS_PARENT"),
    ] {assert_block(delta,reason);}
}

#[test]
fn repeated_scalar_keys_are_distinct_from_unrecognized_nested_options() {
    for (delta,reason) in [
        ("ltm persistence cookie /Common/order { method hash method insert }","COOKIE_METHOD_REPEAT"),
        ("ltm persistence source-addr /Common/client { timeout 40 timeout 180 }","PERSIST_REPEAT"),
        ("ltm profile http /Common/request { insert-xforwarded-for disabled insert-xforwarded-for enabled }","HTTP_OPTIONS_REPEAT"),
    ] {assert_block(delta,reason);}
    for delta in ["ltm persistence cookie /Common/order { method insert method { hash } }",
        "ltm persistence cookie /Common/order { cookie-name method method insert }",
        "ltm persistence cookie /Common/order { method insert cookie-name first cookie-name second }"] {
        let r=verify_config("merge",BASE,delta,"","17.5.1.6",0,None,true);
        assert!(!r["findings"].as_array().unwrap().iter().any(|f|f["code"]=="COOKIE_METHOD_REPEAT"));
    }
}
