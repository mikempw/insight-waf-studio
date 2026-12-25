//! Explicit links in a minimal synthetic inventory. A resolved reference
//! does not by itself qualify the target, its behavior or its lifecycle.
use bigip_offline::verify_config;
use serde_json::Value;

fn baseline(module: &str) -> String {
    format!("sys global-settings {{ hostname example.lab.invalid }}\nsys provision ltm {{ level nominal }}\nsys provision {module} {{ level nominal }}\n")
}

fn run(base: &str, text: &str) -> Value {
    verify_config("merge", base, text, "", "17.5.1.6", 0, None, true)
}

fn links(report: &Value, target: &str) -> Vec<Value> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            f["code"] == "UNRESOLVED" && f["message"].as_str().is_some_and(|m| m.contains(target))
        })
        .cloned()
        .collect()
}

fn expect_link(text: &str, target: &str, declaration: &str) {
    for module in ["asm", "apm"] {
        let lab = baseline(module);
        let result = run(&lab, text);
        let causes = links(&result, target);
        assert!(!causes.is_empty(), "{text}: {}", result["findings"]);
        assert!(
            causes.iter().all(|f| f["level"] == "FAIL"),
            "{text}: {causes:?}"
        );
        assert_eq!(result["forward_status"], "FAIL");
        assert_ne!(result["rollback_gate"]["verified"], true);
        assert_eq!(result["native_verified"], false);
        for with_target in [
            format!("{declaration}\n{text}"),
            format!("{text}\n{declaration}"),
        ] {
            let resolved = run(&lab, &with_target);
            assert!(
                links(&resolved, target).is_empty(),
                "{with_target}: {}",
                resolved["findings"]
            );
        }
        let prior = format!("{lab}ltm pool /Common/existing {{ }}\n");
        let held = run(&prior, text);
        assert!(links(&held, target).iter().all(|f| f["level"] == "REVIEW"));
    }
}

fn vip(options: &str) -> String {
    format!("ltm virtual /Common/store {{ destination /Common/10.15.6.8:9443 ip-protocol tcp {options} }}")
}

#[test]
fn only_linked_listener_dependencies_are_required() {
    for (options,definition) in [
        ("pool /Common/shop profiles { /Common/tcp { } }","ltm pool /Common/shop { }"),
        ("profiles { /Common/tcp { } /Common/shop { context all } }","ltm profile http /Common/shop { defaults-from /Common/http }"),
        ("profiles { /Common/tcp { } /Common/shop { context serverside } }","ltm profile server-ssl /Common/shop { defaults-from /Common/serverssl }"),
        ("profiles { /Common/tcp { } } persist { /Common/shop { default yes } }","ltm persistence source-addr /Common/shop { defaults-from /Common/source_addr }"),
        ("profiles { /Common/tcp { } } source-address-translation { type snat pool /Common/shop }","ltm snatpool /Common/shop { members { 192.0.2.222 } }"),
        ("profiles { /Common/tcp { } } vlans { /Common/shop } vlans-enabled","net vlan /Common/shop { tag 172 }"),
        ("profiles { /Common/tcp { } } rules { /Common/shop }","ltm rule /Common/shop { when CLIENT_ACCEPTED { return } }"),
        ("profiles { /Common/tcp { } } policies { /Common/shop { } /Common/alternate { } }","ltm policy /Common/shop { controls { forwarding } strategy /Common/first-match }"),
    ] {
        expect_link(&vip(options),"/Common/shop",definition);
    }
}

#[test]
fn monitor_lists_and_member_checks_are_resolved_by_monitor_type() {
    for service in [
        "ltm pool /Common/shop { monitor /Common/http and /Common/probe }",
        "ltm pool /Common/shop { monitor min 1 of { /Common/probe /Common/http } }",
        "ltm pool /Common/shop { members { /Common/web:8080 { address 192.0.2.33 monitor /Common/probe } } }",
        "ltm node /Common/web { address 192.0.2.33 monitor /Common/probe }"
    ] {
        expect_link(service,"/Common/probe","ltm monitor http /Common/probe { defaults-from /Common/http }");
    }
}

#[test]
fn explicit_parent_and_address_dependencies_resolve_before_or_after_the_owner() {
    for (s,d) in [
        ("ltm profile client-ssl /Common/front { defaults-from /Common/bind renegotiation disabled }","ltm profile client-ssl /Common/bind { defaults-from /Common/clientssl }"),
        ("ltm profile http /Common/front { defaults-from /Common/bind insert-xforwarded-for enabled }","ltm profile http /Common/bind { defaults-from /Common/http }"),
        ("ltm profile http /Common/front { defaults-from /Common/http proxy-type explicit explicit-proxy { dns-resolver /Common/bind } }","net dns-resolver /Common/bind { }"),
        ("ltm persistence cookie /Common/back { defaults-from /Common/bind method insert cookie-name Customer }","ltm persistence cookie /Common/bind { defaults-from /Common/cookie }"),
        ("ltm persistence source-addr /Common/back { defaults-from /Common/bind mask 255.255.255.0 timeout 180 }","ltm persistence source-addr /Common/bind { defaults-from /Common/source_addr }"),
        ("ltm monitor http /Common/child { defaults-from /Common/bind interval 7 timeout 22 }","ltm monitor http /Common/bind { defaults-from /Common/http }"),
        ("net self /Common/test { address 192.0.2.3/24 vlan /Common/bind allow-service none }","net vlan /Common/bind { tag 389 }"),
        ("ltm snatpool /Common/egress { members { /Common/bind } }","ltm snat-translation /Common/bind { address 192.0.2.3 }"),
    ] {
        expect_link(s,"/Common/bind",d);
    }
}

#[test]
fn static_route_references_do_not_require_executing_tcl() {
    expect_link(
        "ltm rule /Common/route {\n    when HTTP_REQUEST { pool /Common/orders }\n}",
        "/Common/orders",
        "ltm pool /Common/orders { }",
    );
    for (action, definition) in [
        (
            "forward select pool /Common/orders",
            "ltm pool /Common/orders { }",
        ),
        (
            "asm enable policy /Common/orders",
            "asm policy /Common/orders { }",
        ),
    ] {
        let policy=format!("ltm policy /Common/runtime {{ controls {{ asm forwarding }} requires {{ http }} rules {{ main {{ ordinal 0 actions {{ 0 {{ {action} }} }} }} }} strategy /Common/first-match }}");
        expect_link(&policy, "/Common/orders", definition);
    }
}

#[test]
fn unrelated_links_stay_uncertain_when_one_dependency_is_missing() {
    let lab = baseline("apm");
    let mixed = vip("pool /Common/unknown profiles { /Common/tcp { } /Common/analytics { } }");
    let r = run(&lab, &mixed);
    assert_eq!(links(&r, "/Common/unknown")[0]["level"], "FAIL");
    assert_eq!(links(&r, "/Common/analytics")[0]["level"], "REVIEW");
    for variant in [
        "ltm profile client-ssl /Common/front { cert /Common/site.crt defaults-from /Common/clientssl }",
        "ltm profile client-ssl /Common/front { defaults-from /Common/server renegotiation invalid }",
        "ltm rule /Common/route { when HTTP_REQUEST { log local0. hello ; pool /Common/other } }",
        "ltm virtual /Common/shop { destination /Common/0.0.0.0:443 ip-protocol tcp pool /Common/other }",
        "ltm virtual /Common/shop { destination /Common/255.255.255.255:443 ip-protocol tcp pool /Common/other }",
        "ltm virtual /Common/shop { destination /Common/10.1.2.3:443 ip-protocol tcp pool /Tenant/other }",
    ]{
        let r=run(&lab,variant);
        assert!(links(&r,"").iter().all(|f|f["level"]!="FAIL"),"{variant}: {}",r["findings"]);
    }
}
