//! Renamed synthetic services. Only the paired verify-merge receipts provide
//! appliance evidence. Forecasts never authorize recovery or deployment.
use serde_json::Value;
use studio_validation::predict;

const BASE:&str="sys global-settings { hostname demo.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const SERVICE:&str="ltm node /Common/app_main_node { address 192.0.2.71 }
ltm pool /Common/app_main { members { /Common/app_main_node:8080 { address 192.0.2.71 } } monitor /Common/http }
ltm node /Common/app_shop_node { address 192.0.2.72 }
ltm pool /Common/app_shop { members { /Common/app_shop_node:8080 { address 192.0.2.72 } } monitor /Common/http }
asm policy /Common/app_guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/app_front { controls { asm } requires { http } rules { protect { ordinal 0 conditions { 0 { http-uri path starts-with values { /shop } } } actions { 0 { asm enable policy /Common/app_guard } } } other { ordinal 1 actions { 0 { asm enable policy /Common/app_guard } } } } strategy /Common/first-match }
ltm policy /Common/app_routes { controls { forwarding } requires { http } rules { store { ordinal 0 conditions { 0 { http-uri path starts-with values { /shop } } } actions { 0 { forward select pool /Common/app_shop } } } } strategy /Common/first-match }
ltm virtual /Common/app_vip { destination /Common/198.51.100.97:443 ip-protocol tcp pool /Common/app_main profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } /Common/clientssl { context clientside } } policies { /Common/app_front { } /Common/app_routes { } } }
gtm datacenter /Common/publish_east { }
gtm datacenter /Common/publish_west { }
gtm monitor tcp /Common/publish_tcp { defaults-from /Common/tcp interval 5 timeout 16 }
gtm server /Common/publish_east_host { datacenter /Common/publish_east product generic-host devices { publish_east_device { addresses { 198.51.100.97 } } } virtual-servers { publish_east_service { destination 198.51.100.97:443 monitor /Common/publish_tcp } } }
gtm server /Common/publish_west_host { datacenter /Common/publish_west product generic-host devices { publish_west_device { addresses { 198.51.100.112 } } } virtual-servers { publish_west_service { destination 198.51.100.112:443 monitor /Common/publish_tcp } } }
gtm pool a /Common/publish_pool { load-balancing-mode global-availability alternate-mode none fallback-mode none ttl 5 members { /Common/publish_east_host:publish_east_service { member-order 0 } /Common/publish_west_host:publish_west_service { member-order 1 } } }
gtm wideip a /Common/shop.example.invalid { pools { /Common/publish_pool { order 0 } } }
ltm profile dns /Common/publish_query { defaults-from /Common/dns }
ltm virtual /Common/publish_listener_udp { destination /Common/203.0.113.53:53 ip-protocol udp profiles { /Common/udp { } /Common/publish_query { } } }
ltm virtual /Common/publish_listener_tcp { destination /Common/203.0.113.53:53 ip-protocol tcp profiles { /Common/tcp { } /Common/publish_query { } } }
";

fn check(base: &str, change: &str, expected: &str) -> Value {
    let r = predict(base, change).unwrap();
    assert_eq!(r["result"]["prediction"], expected, "{r}");
    assert_ne!(r["strict"], "PASS");
    for flag in ["eligible", "deploymentEnabled", "nativeVerified"] {
        assert_eq!(r[flag], false);
    }
    if expected == "ACCEPTANCE_POSSIBLE" {
        assert_eq!(r["result"]["code"], "DNS_WAF_SERVICE");
        assert!(r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "ROLLBACK_REQUIRED"));
    }
    r
}

fn by_host() -> String {
    let policy="ltm policy /Common/app_front { controls { asm forwarding } requires { http } rules { protect { ordinal 0 conditions { 0 { http-host host equals values { shop.example.invalid } } } actions { 0 { asm enable policy /Common/app_guard } 1 { forward select pool /Common/app_shop } } } other { ordinal 1 actions { 0 { asm enable policy /Common/app_guard } } } } strategy /Common/first-match }";
    let mut lines = SERVICE.lines().collect::<Vec<_>>();
    lines.splice(5..7, [policy]);
    lines.join("\n").replace(" /Common/app_routes { }", "")
}

#[test]
fn web_and_dns_hints_keep_the_full_recovery_hold() {
    for base in [BASE.to_owned(), BASE.replace(" asm ", " apm ")] {
        for app in [SERVICE.to_owned(), by_host()] {
            for (from, to, hint) in [
                (
                    "blocking-mode enabled",
                    "blocking-mode disabled",
                    "Blocking is disabled",
                ),
                ("{ active policy-type", "{ inactive policy-type", "inactive"),
                (
                    " /Common/clientssl { context clientside }",
                    "",
                    "without client SSL",
                ),
                (
                    "203.0.113.53:53 ip-protocol udp",
                    "203.0.113.53:5353 ip-protocol udp",
                    "UDP and TCP",
                ),
                (
                    "destination 198.51.100.97:443 monitor",
                    "destination 198.51.100.97:8443 monitor",
                    "listener port",
                ),
                ("198.51.100.97", "198.51.100.95", "service address"),
            ] {
                let text = if hint == "service address" {
                    let (web, dns) = app.split_once("gtm datacenter ").unwrap();
                    format!("{web}gtm datacenter {}", dns.replace(from, to))
                } else {
                    app.replace(from, to)
                };
                assert_ne!(text, app);
                let r = check(&base, &text, "ACCEPTANCE_POSSIBLE");
                assert!(
                    r["result"]["action"].as_str().unwrap().contains(hint),
                    "{r}"
                );
            }
            check(&base, &app, "ACCEPTANCE_POSSIBLE");
            let draft = app.replacen("first-match }", "first-match status draft }", 1);
            let r = check(&base, &draft, "ACCEPTANCE_POSSIBLE");
            assert!(r["result"]["action"].as_str().unwrap().contains("draft"));
            assert!(r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "POLICY_DRAFT"));
        }
        let alternate = by_host().replace("wideip a /Common/shop.", "wideip a /Common/other.");
        let r = check(&base, &alternate, "ACCEPTANCE_POSSIBLE");
        assert!(r["result"]["action"]
            .as_str()
            .unwrap()
            .contains("HTTP host"));
    }
}

#[test]
fn scope_does_not_mask_either_dependency_graph() {
    for app in [SERVICE.to_owned(), by_host()] {
        for (from, to) in [
            (
                "datacenter /Common/publish_east product",
                "datacenter /Common/publish_missing product",
            ),
            (
                "monitor /Common/publish_tcp }",
                "monitor /Common/publish_missing }",
            ),
            (
                "publish_east_host:publish_east_service",
                "publish_east_host:publish_west_service",
            ),
            (
                "publish_east_host:publish_east_service",
                "publish_missing:publish_east_service",
            ),
            (
                "pools { /Common/publish_pool",
                "pools { /Common/publish_unknown",
            ),
            (
                "forward select pool /Common/app_shop",
                "forward select pool /Common/app_unknown",
            ),
            (
                "enable policy /Common/app_guard",
                "enable policy /Common/app_unknown",
            ),
            (
                " other { ordinal 1 actions { 0 { asm enable policy /Common/app_guard } } }",
                "",
            ),
        ] {
            let text = app.replace(from, to);
            assert_ne!(text, app);
            check(BASE, &text, "REJECTION_RISK");
        }
    }
}

#[test]
fn unsupported_changes_cannot_receive_a_composed_prediction() {
    for change in [
        SERVICE.replace("/shop", "/unsupported/path"),
        SERVICE.replace("ordinal 0", "ordinal 9"),
        SERVICE.replace("192.0.2.71", "127.0.0.1"),
        SERVICE.replace("ttl 5", "ttl 000"),
        SERVICE.replace("global-availability", "unsupported"),
        SERVICE.replace(" /Common/app_routes { }", ""),
        SERVICE
            .replace("blocking-mode enabled", "blocking-mode disabled")
            .replace("active policy-type", "inactive policy-type"),
        SERVICE.to_owned() + "ltm pool /Common/app_extra { }\n",
    ] {
        let r = predict(BASE, &change).unwrap();
        assert!(
            !matches!(
                r["result"]["prediction"].as_str(),
                Some("ACCEPTANCE_POSSIBLE" | "MODELED_PASS")
            ),
            "{r}"
        );
    }
    for base in [
        BASE.replace(".invalid", ".org"),
        BASE.to_owned() + "ltm pool /Common/other_pool { }\n",
    ] {
        let r = predict(&base, SERVICE).unwrap();
        assert_ne!(r["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
    }
}

#[test]
fn structural_matching_accepts_renamed_services_without_issuing_traffic_claims() {
    for service in [SERVICE.to_owned(), by_host()] {
        let variant = service
            .replace("/Common/app_", "/Common/cust-")
            .replace("shop.example.invalid", "retail.example.invalid")
            .replace("198.51.100.97", "203.0.113.44")
            .replace("192.0.2.71", "192.0.2.91")
            .replace(":443", ":8443")
            .replace(":8080", ":9443")
            .replace("/shop", "/catalog");
        check(BASE, &variant, "ACCEPTANCE_POSSIBLE");
        check(BASE, &variant.replace('\n', "\r\n"), "ACCEPTANCE_POSSIBLE");
    }
    let split = SERVICE.replacen("/shop", "/different", 1);
    check(BASE, &split, "UNKNOWN");
}

#[test]
fn undo_for_a_standalone_http_host_rule_does_not_cover_dns_publication() {
    let service = by_host().replace(" /Common/clientssl { context clientside }", "");
    let (web, _) = service.split_once("gtm datacenter ").unwrap();
    let local = predict(BASE, web).unwrap();
    assert_eq!(local["strict"], "PASS");
    assert_eq!(local["nativeVerified"], false);
    let full = check(BASE, &service, "ACCEPTANCE_POSSIBLE");
    assert_eq!(full["strict"], "REVIEW");
    assert!(full["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "LTM_POLICY_SCOPE"));
    assert!(full["result"]["action"]
        .as_str()
        .unwrap()
        .contains("without client SSL"));
    let extra = service.replace("monitor /Common/http", "monitor /Common/unknown");
    let p = predict(BASE, &extra).unwrap();
    assert!(!matches!(
        p["result"]["prediction"].as_str(),
        Some("MODELED_PASS" | "ACCEPTANCE_POSSIBLE")
    ));
}

#[test]
fn separate_web_policy_undo_cannot_authorize_a_dns_publication() {
    let (web, _) = SERVICE.split_once("gtm datacenter ").unwrap();
    let local = bigip_offline::verify_config("merge", BASE, web, "", "17.5.1.6", 0, None, true);
    assert_eq!(local["rollback_gate"]["verified"], true);
    assert_eq!(local["change_report"]["decision"], "BLOCK");
    assert_eq!(
        local["change_report"]["factors"][0]["code"],
        "WAF_ATTACHMENT_SCOPE"
    );
    let full = check(BASE, SERVICE, "ACCEPTANCE_POSSIBLE");
    for code in ["WAF_ATTACHMENT_SCOPE", "FORWARD_POLICY_SCOPE", "DNS_SCOPE"] {
        assert!(full["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == code));
    }
    assert_eq!(full["strict"], "REVIEW");
}
