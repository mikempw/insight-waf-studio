//! Renamed topology tests. These check advisory scope, not live DNS.
use serde_json::Value;
use studio_validation::predict;
const LAB: &str = "sys global-settings { hostname demo.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const SERVICE: &str = "ltm node /Common/customer_node { address 192.0.2.27 }
ltm pool /Common/customer_pool { members { /Common/customer_node:8070 { address 192.0.2.27 } } monitor /Common/http }
ltm virtual /Common/customer_app { destination /Common/198.51.100.41:7443 ip-protocol tcp pool /Common/customer_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } } }
";
const DNS: &str = "gtm datacenter /Common/one { }
gtm datacenter /Common/two { }
gtm server /Common/agent { datacenter /Common/one product bigip devices { source { addresses { 198.51.100.40 } } } virtual-server-discovery disabled }
gtm monitor tcp /Common/check { defaults-from /Common/tcp interval 5 timeout 16 }
gtm server /Common/left { datacenter /Common/one product generic-host devices { primary { addresses { 198.51.100.41 } } } virtual-servers { a { destination 198.51.100.41:7443 monitor /Common/check } } }
gtm server /Common/right { datacenter /Common/two product generic-host devices { alternate { addresses { 198.51.100.42 } } } virtual-servers { b { destination 198.51.100.42:7443 monitor /Common/check } } }
gtm pool a /Common/endpoints { load-balancing-mode global-availability alternate-mode none fallback-mode none ttl 20 members { /Common/left:a { member-order 0 } /Common/right:b { member-order 1 } } }
gtm wideip a /Common/portal.example.invalid { pools { /Common/endpoints { order 0 } } }
ltm virtual /Common/query_tcp { destination /Common/203.0.113.50:53 ip-protocol tcp profiles { /Common/tcp { } /Common/dns { } } }
ltm virtual /Common/query_udp { destination /Common/203.0.113.50:53 ip-protocol udp profiles { /Common/udp { } /Common/dns { } } }
";
fn checked(change: &str, finding: Option<&str>) -> Value {
    let mut last = Value::Null;
    for profile in ["asm", "apm"] {
        let base = LAB.replace("provision asm", &format!("provision {profile}"));
        let p = predict(&base, change).unwrap();
        if let Some(code) = finding {
            assert_eq!(p["result"]["prediction"], "REJECTION_RISK");
            if code == "DNS_SITE_MONITOR" {
                assert_eq!(p["strict"], "REVIEW");
                assert_eq!(p["result"]["code"], code);
            } else {
                assert_eq!(p["strict"], "FAIL");
                assert_eq!(p["result"]["code"], "STRICT_FAILURE");
                assert!(
                    p["findings"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|entry| entry == code),
                    "{p}"
                );
            }
        } else {
            assert_eq!(p["strict"], "REVIEW", "{p}\n{change}");
            assert_eq!(
                p["result"]["prediction"], "ACCEPTANCE_POSSIBLE",
                "{p}\n{change}"
            );
        }
        for field in ["nativeVerified", "eligible", "deploymentEnabled"] {
            assert_eq!(p[field], false);
        }
        last = p["result"].clone();
    }
    last
}

#[test]
fn unrelated_or_incomplete_topologies_never_expand_the_order_scope() {
    let gap = DNS.replace("member-order 1", "member-order 3");
    for change in [
        gap.lines()
            .filter(|s| !s.contains("product bigip"))
            .collect::<Vec<_>>()
            .join("\n"),
        gap.lines()
            .filter(|s| !s.contains("query_tcp"))
            .collect::<Vec<_>>()
            .join("\n"),
        gap.replace(
            "query_udp { destination /Common/203.0.113.50:53",
            "query_udp { destination /Common/203.0.113.50:5353",
        ),
        gap.replace("198.51.100.40", "198.51.100.42"),
        gap.replace("198.51.100.40 ", ""),
        gap.replace("global-availability", "round-robin"),
        gap.replace("member-order 3", "member-order 03"),
        gap.replace("member-order 3", "member-order 65536"),
        gap.replace("member-order 0", "member-order 2"),
        gap.replace("member-order 3", "order unsupported"),
        gap.replace("member-order 3", "member-order 3 unknown on"),
        gap.replace("right:b", "left:a"),
        gap.replace(
            "addresses { 198.51.100.40 }",
            "addresses { 198.51.100.40 198.51.100.43 }",
        ),
    ] {
        if let Some(p) = predict(LAB, &change) {
            assert_ne!(
                p["result"]["prediction"], "ACCEPTANCE_POSSIBLE",
                "{p}\n{change}"
            );
            assert_ne!(p["result"]["prediction"], "MODELED_PASS", "{p}\n{change}");
        }
    }
}

#[test]
fn one_order_or_address_variation_at_a_time() {
    let secured=SERVICE.replace("ltm virtual /Common/customer_app","asm policy /Common/web { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }\nltm policy /Common/inspection { controls { asm } requires { http } rules { protect { ordinal 0 actions { 0 { asm enable policy /Common/web } } } } strategy /Common/first-match }\nltm virtual /Common/customer_app")
   .replace("/Common/http { } /Common/clientssl","/Common/http { } /Common/websecurity { } /Common/clientssl")
   .replace("context clientside } } }","context clientside } } policies { /Common/inspection { } } }");
    for local in ["", SERVICE, secured.as_str()] {
        let standard = format!("{local}{DNS}");
        let accepted = checked(&standard, None);
        assert!(accepted["action"]
            .as_str()
            .unwrap()
            .contains("does not prove site reachability"));
        let gap = standard.replace("member-order 1", "member-order 3");
        let predicted = checked(&gap, None);
        assert!(predicted["action"].as_str().unwrap().contains("gap"));
        for (change, code) in [
            (
                standard.replace("member-order 1", "member-order -1"),
                "DNS_SITE_ORDER_RANGE",
            ),
            (
                standard.replace("member-order 1", "order 1"),
                "DNS_SITE_ORDER_FIELD",
            ),
            (standard.replace("198.51.100.40 ", ""), "DNS_SITE_DEVICE"),
            (
                standard.replace(
                    "datacenter /Common/one product bigip",
                    "datacenter /Common/absent product bigip",
                ),
                "DNS_SITE_DATACENTER",
            ),
            (
                standard.replace("monitor /Common/check", "monitor /Common/other"),
                "DNS_SITE_MONITOR",
            ),
            (
                standard.replace("/Common/dns { }", "/Common/custom { }"),
                "UNRESOLVED",
            ),
            (standard.replace("right:b", "right:a"), "DNS_SITE_VIRTUAL"),
        ] {
            checked(&change, Some(code));
        }
    }
}

#[test]
fn member_preference_is_separate_from_declaration_order() {
    let service = format!("{SERVICE}{DNS}");
    let remote = service
        .replace("member-order 1", "member-order 2")
        .replace("member-order 0", "member-order 1")
        .replace("member-order 2", "member-order 0");
    let result = checked(&remote, None);
    assert!(result["action"]
        .as_str()
        .unwrap()
        .contains("preferred site is remote"));
    let balanced = service.replace("global-availability", "round-robin");
    assert!(checked(&balanced, None)["action"]
        .as_str()
        .unwrap()
        .contains("Round robin"));
    let reversed = service.replace(
        "/Common/left:a { member-order 0 } /Common/right:b { member-order 1 }",
        "/Common/right:b { member-order 1 } /Common/left:a { member-order 0 }",
    );
    assert!(!checked(&reversed, None)["action"]
        .as_str()
        .unwrap()
        .contains("preferred site is remote"));
}
