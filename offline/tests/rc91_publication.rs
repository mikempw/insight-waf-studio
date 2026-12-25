//! A successful service-address comparison is never a DNS, traffic or
//! rollback verdict. Use independent names, addresses, ports and URI.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const CLEAN: &str = "sys provision ltm { level nominal }\nsys provision asm { level nominal }\n";
const SERVICE:&str="ltm node /Common/base_host { address 192.0.2.10 }
ltm pool /Common/base { members { /Common/base_host:9443 { address 192.0.2.10 } } monitor /Common/http }
ltm node /Common/stock_host { address 192.0.2.11 }
ltm pool /Common/stock { members { /Common/stock_host:9443 { address 192.0.2.11 } } monitor /Common/http }
asm policy /Common/firewall { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/routes { controls { asm forwarding } requires { http } rules { store { ordinal 0 conditions { 0 { http-uri path starts-with values { /catalog } } } actions { 0 { asm enable policy /Common/firewall } 1 { forward select pool /Common/stock } } } default_route { ordinal 1 actions { 0 { asm enable policy /Common/firewall } } } } strategy /Common/first-match }
ltm virtual /Common/portal { destination /Common/203.0.113.31:8443 ip-protocol tcp pool /Common/base profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } /Common/clientssl { context clientside } } policies { /Common/routes { } } }
gtm datacenter /Common/central { }
gtm monitor tcp /Common/probe { defaults-from /Common/tcp interval 5 timeout 16 }
gtm server /Common/centre { datacenter /Common/central product generic-host devices { front { addresses { 203.0.113.31 } } } virtual-servers { https { destination 203.0.113.31:8443 monitor /Common/probe } } }
gtm server /Common/backup { datacenter /Common/central product generic-host devices { remote { addresses { 203.0.113.32 } } } virtual-servers { reserve { destination 203.0.113.32:8443 monitor /Common/probe } } }
gtm pool a /Common/published { load-balancing-mode global-availability alternate-mode none fallback-mode none ttl 5 members { /Common/centre:https { member-order 1 } /Common/backup:reserve { member-order 0 } } }
gtm wideip a /Common/catalog.example.invalid { pools { /Common/published { order 0 } } }
ltm profile dns /Common/lookup { defaults-from /Common/dns }
ltm virtual /Common/resolver_a { destination /Common/198.51.100.20:53 ip-protocol udp profiles { /Common/udp { } /Common/lookup { } } }
ltm virtual /Common/resolver_b { destination /Common/198.51.100.20:53 ip-protocol tcp profiles { /Common/tcp { } /Common/lookup { } } }
";
const PREFIX: &str = "http-uri path starts-with values { /catalog }";
const HOST: &str = "http-host host equals values { catalog.example.invalid }";
fn inspect(change: &str, host: &str, uri: &str, undo: Option<&str>) -> Value {
    let req=json!({"source":"192.0.2.240","destination":"203.0.113.31","port":8443,"protocol":"tcp","hostname":host,"uri":uri}).to_string();
    let report = verify_with_flow(
        "merge",
        CLEAN,
        change,
        "",
        "17.5.1.6",
        0,
        undo,
        true,
        Some(&req),
    );
    assert_ne!(report["status"], "PASS");
    assert_eq!(report["native_verified"], false);
    assert_eq!(report["rollback_gate"]["verified"], false);
    report
}
fn after(change: &str) -> Value {
    let mut r = inspect(
        change,
        "CATALOG.Example.invalid",
        "/catalog/stock?trace=private",
        None,
    );
    assert_eq!(r["forward_status"], "REVIEW", "{}", r["findings"]);
    let trace = r["flow"]["after"].take();
    assert_eq!(trace["outcome"], "UNRESOLVED_POLICY");
    let p = &trace["publication"];
    for key in ["native_verified", "response_verified", "traffic_verified"] {
        assert_eq!(p[key], false, "{trace}");
    }
    assert!(!p.to_string().contains("private"));
    trace
}
fn undo(text: &str) -> Vec<String> {
    text.lines()
        .rev()
        .map(|l| format!("delete {}", l.split_once(" {").unwrap().0))
        .collect()
}

#[test]
fn compare_every_site_without_predicting_traffic_or_dns_answers() {
    for cfg in [
        SERVICE.to_owned(),
        SERVICE.replace(PREFIX, HOST),
        SERVICE.replace("blocking-mode enabled", "blocking-mode disabled"),
    ] {
        let t = after(&cfg);
        assert_eq!(t["waf"]["candidate_pool"], "/Common/stock");
        let p = &t["publication"];
        assert_eq!(p["status"], "MATCHED_ENDPOINT", "{t}");
        assert_eq!(p["wide_ip"], "/Common/catalog.example.invalid");
        assert_eq!(p["pool"], "/Common/published");
        assert_eq!(p["member"], "/Common/centre:https");
        assert_eq!(p["endpoint"], "203.0.113.31:8443");
    }
    let mut r = inspect(SERVICE, "catalog.example.invalid", "/elsewhere", None);
    let t = r["flow"]["after"].take();
    assert_eq!(t["waf"]["candidate_pool"], "/Common/base");
    assert_eq!(t["publication"]["status"], "MATCHED_ENDPOINT");
}
#[test]
fn distinguish_literal_host_address_and_port_without_leaking_user_input() {
    let r = inspect(SERVICE, "private.example.invalid", "/catalog", None);
    let p = &r["flow"]["after"]["publication"];
    assert_eq!(p["status"], "HOST_UNLISTED");
    assert!(!p.to_string().contains("private"));
    assert!(p["wide_ip"].is_null() && p["pool"].is_null());
    let addr = after(
        &SERVICE
            .replace("addresses { 203.0.113.31", "addresses { 203.0.113.33")
            .replace("destination 203.0.113.31", "destination 203.0.113.33"),
    );
    assert_eq!(addr["publication"]["status"], "ADDRESS_UNLISTED");
    assert!(addr["publication"]["member"].is_null());
    let port = after(&SERVICE.replace(
        "destination 203.0.113.31:8443",
        "destination 203.0.113.31:9443",
    ));
    assert_eq!(port["publication"]["status"], "PORT_DIFFERS");
    assert_eq!(port["publication"]["endpoint"], "203.0.113.31:9443");
}

#[test]
fn incomplete_or_ambiguous_inventory_cannot_show_a_match() {
    for (old, new) in [
        ("monitor /Common/probe", "monitor /Common/absent"),
        (" monitor /Common/probe", ""),
        ("/Common/backup:reserve", "/Common/backup:https"),
        ("member-order 1", "member-order 0"),
        ("203.0.113.32", "203.0.113.31"),
        (
            "198.51.100.20:53 ip-protocol udp",
            "198.51.100.20:5353 ip-protocol udp",
        ),
        ("/Common/clientssl { context clientside }", ""),
        (
            "default_route { ordinal 1 actions { 0 { asm enable policy /Common/firewall } } }",
            "",
        ),
        ("active policy-type", "inactive policy-type"),
    ] {
        let cfg = SERVICE.replace(old, new);
        assert_ne!(cfg, SERVICE);
        let r = inspect(&cfg, "catalog.example.invalid", "/catalog", None);
        let trace = &r["flow"]["after"];
        if trace.is_null() {
            assert_eq!(r["status"], "FAIL");
            continue;
        }
        assert_eq!(
            trace["publication"]["status"], "UNRESOLVED",
            "{old} {trace}"
        );
        for key in ["wide_ip", "pool", "member", "endpoint"] {
            assert!(trace["publication"][key].is_null());
        }
    }
}

#[test]
fn host_conditional_and_transparent_routes_guard_rollback_even_on_other_requests() {
    for cfg in [
        SERVICE.to_owned(),
        SERVICE.replace(PREFIX, HOST),
        SERVICE.replace("blocking-mode enabled", "blocking-mode disabled"),
    ] {
        let mut commands = undo(&cfg);
        let ok = inspect(
            &cfg,
            "unlisted.example.invalid",
            "/elsewhere",
            Some(&commands.join("\n")),
        );
        assert_eq!(
            ok["manual_rollback"]["matches_baseline"], true,
            "{}",
            ok["findings"]
        );
        assert_eq!(ok["manual_rollback"]["status"], "REVIEW");
        assert_eq!(ok["flow"]["rollback"]["matches_modeled_path"], true);
        assert!(ok["flow"]["changed_fields"]
            .as_array()
            .unwrap()
            .contains(&json!("publication")));
        let bad = commands.remove(
            commands
                .iter()
                .position(|c| c == "delete ltm pool /Common/stock")
                .unwrap(),
        );
        let missing = inspect(
            &cfg,
            "catalog.example.invalid",
            "/catalog",
            Some(&commands.join("\n")),
        );
        assert_eq!(missing["manual_rollback"]["matches_baseline"], false);
        commands.insert(0, bad);
        let early = inspect(
            &cfg,
            "unlisted.example.invalid",
            "/elsewhere",
            Some(&commands.join("\n")),
        );
        assert_eq!(early["manual_rollback"]["matches_baseline"], false);
        assert_eq!(early["manual_rollback"]["steps"][0]["status"], "FAILED");
    }
}

#[test]
fn inventory_shadows_and_broken_unselected_backends_hold_comparison() {
    for cfg in [
        format!("{SERVICE}gtm wideip a /Common/Catalog.example.invalid {{ pools {{ /Common/published {{ order 0 }} }} }}\n"),
        format!("{SERVICE}ltm profile http /Common/lookup {{ defaults-from /Common/http }}\n"),
        format!("{SERVICE}gtm monitor http /Common/probe {{ defaults-from /Common/http interval 5 timeout 16 }}\n"),
        SERVICE.replace("ltm node /Common/stock_host { address 192.0.2.11 }\n",""),
        SERVICE.replace("defaults-from /Common/dns","defaults-from /Common/hidden"),
    ] {
        let r=inspect(&cfg,"catalog.example.invalid","/elsewhere",None);
        let t=&r["flow"]["after"];
        if t.is_null() {
            assert_eq!(r["forward_status"],"FAIL");
        }else{
            assert_eq!(t["publication"]["status"],"UNRESOLVED","{t}");
        }
    }
}

#[test]
fn measured_draft_host_equality_does_not_mean_published_or_recoverable() {
    let draft = SERVICE.replace(PREFIX, HOST).replace(
        "strategy /Common/first-match }",
        "strategy /Common/first-match status draft }",
    );
    let reviewed = inspect(&draft, "catalog.example.invalid", "/catalog", None);
    assert_eq!(reviewed["forward_status"], "REVIEW");
    assert!(reviewed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "POLICY_DRAFT" && f["level"] != "FAIL"));
    assert_eq!(
        reviewed["flow"]["after"]["publication"]["status"],
        "UNRESOLVED"
    );
    assert_eq!(reviewed["flow"]["after"]["waf"]["status"], "UNRESOLVED");
    for other in [
        draft.replace("host equals", "host contains"),
        draft.replace(
            "catalog.example.invalid } } } actions",
            "*.example.invalid } } } actions",
        ),
        draft.replace(
            "enable policy /Common/firewall } } } } strategy",
            "disable } } } } strategy",
        ),
    ] {
        assert_ne!(other, draft);
        let not_covered = inspect(&other, "catalog.example.invalid", "/catalog", None);
        assert_eq!(
            not_covered["forward_status"], "FAIL",
            "{}",
            not_covered["findings"]
        );
        assert!(not_covered["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "POLICY_DRAFT" && f["level"] == "FAIL"));
    }
}
