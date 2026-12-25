//! Avoid looking up recorded names or issuing any appliance operations.
use serde_json::Value;
use studio_validation::predict;

const SERVICE:&str="ltm node /Common/demo_origin { address 192.0.2.21 }
ltm pool /Common/demo_backend { members { /Common/demo_origin:8080 { address 192.0.2.21 } } monitor /Common/http }
asm policy /Common/demo_protect { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/demo_front { controls { asm } requires { http } rules { protect { ordinal 0 actions { 0 { asm enable policy /Common/demo_protect } } } } strategy /Common/first-match }
security firewall policy /Common/demo_filter { rules { allowed { action accept ip-protocol tcp source { addresses { 192.0.2.18 } } } other { action drop ip-protocol tcp } } }
ltm virtual /Common/demo_listener { destination /Common/198.51.100.21:443 ip-protocol tcp pool /Common/demo_backend fw-enforced-policy /Common/demo_filter profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } /Common/clientssl { context clientside } } policies { /Common/demo_front { } } }
gtm datacenter /Common/demo_primary { }
gtm datacenter /Common/demo_secondary { }
gtm monitor tcp /Common/demo_probe { defaults-from /Common/tcp interval 5 timeout 16 }
gtm server /Common/demo_local { datacenter /Common/demo_primary product generic-host devices { demo_first { addresses { 198.51.100.21 } } } virtual-servers { demo_primary_web { destination 198.51.100.21:443 monitor /Common/demo_probe } } }
gtm server /Common/demo_remote { datacenter /Common/demo_secondary product generic-host devices { demo_second { addresses { 198.51.100.22 } } } virtual-servers { demo_secondary_web { destination 198.51.100.22:443 monitor /Common/demo_probe } } }
gtm pool a /Common/demo_sites { load-balancing-mode global-availability alternate-mode none fallback-mode none ttl 5 members { /Common/demo_local:demo_primary_web { member-order 0 } /Common/demo_remote:demo_secondary_web { member-order 1 } } }
gtm wideip a /Common/service.example.invalid { pools { /Common/demo_sites { order 0 } } }
ltm profile dns /Common/demo_query { defaults-from /Common/dns }
ltm virtual /Common/demo_udp { destination /Common/203.0.113.7:53 ip-protocol udp profiles { /Common/udp { } /Common/demo_query { } } }
ltm virtual /Common/demo_tcp { destination /Common/203.0.113.7:53 ip-protocol tcp profiles { /Common/tcp { } /Common/demo_query { } } }
";

fn check(module: &str, change: &str) -> Value {
    let base=format!("sys global-settings {{ hostname check.example.invalid }}\nsys provision {module} {{ level nominal }}\nsys provision ltm {{ level nominal }}\n");
    let r = predict(&base, change).unwrap();
    assert_ne!(r["strict"], "PASS");
    for k in ["nativeVerified", "deploymentEnabled", "eligible"] {
        assert_eq!(r[k], false);
    }
    r
}

fn shared() -> String {
    SERVICE.replace("other { action drop ip-protocol tcp }","other { action drop ip-protocol tcp } dns_client { action accept ip-protocol udp source { addresses { 192.0.2.19 } } } other_dns { action drop ip-protocol udp }")
    .replace("ip-protocol udp profiles","ip-protocol udp fw-staged-policy /Common/demo_filter profiles")
    .replace("ip-protocol tcp profiles","ip-protocol tcp fw-enforced-policy /Common/demo_filter profiles")
}

#[test]
fn evaluate_filter_and_publication_without_promoting_recovery() {
    for module in ["asm", "apm"] {
        for change in [
            SERVICE.to_owned(),
            SERVICE.replace("fw-enforced-policy", "fw-staged-policy"),
            shared(),
        ] {
            let r = check(module, &change);
            assert_eq!(r["result"]["code"], "EDGE_SERVICE", "{r}");
            assert_eq!(r["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
            assert_eq!(r["strict"], "REVIEW");
            assert!(r["result"]["action"].as_str().unwrap().contains("AFM"));
            if change.contains("fw-staged-policy") {
                assert!(r["result"]["action"].as_str().unwrap().contains("Staged"))
            }
        }
    }
}
#[test]
fn broken_cross_module_references_will_not_inherit_the_component_advice() {
    for (old, bad) in [
        (
            "fw-enforced-policy /Common/demo_filter",
            "fw-enforced-policy /Common/missing_filter",
        ),
        (
            "fw-staged-policy /Common/demo_filter",
            "fw-staged-policy /Common/missing_filter",
        ),
        (
            "asm enable policy /Common/demo_protect",
            "asm enable policy /Common/missing_guard",
        ),
        (
            "monitor /Common/demo_probe",
            "monitor /Common/missing_probe",
        ),
        (
            "/Common/demo_local:demo_primary_web",
            "/Common/demo_local:missing_web",
        ),
        ("pools { /Common/demo_sites", "pools { /Common/missing_pool"),
        (
            "pool /Common/demo_backend fw",
            "pool /Common/missing_backend fw",
        ),
        ("context clientside", "context serverside"),
        (
            "action accept ip-protocol tcp",
            "action accept-decisive ip-protocol tcp",
        ),
    ] {
        let s = shared();
        let c = s.replacen(old, bad, 1);
        assert_ne!(s, c);
        let r = check("asm", &c);
        assert_eq!(r["result"]["prediction"], "REJECTION_RISK", "{old}: {r}");
    }
}

#[test]
fn no_positive_forecast_for_unknown_rule_grammar_or_missing_evidence() {
    for (s, t) in [
        (
            "action accept ip-protocol tcp",
            "action accept ip-protocol tcp unknown enabled",
        ),
        (
            "action accept ip-protocol tcp",
            "action accept ip-protocol tcp destination { ports { 65536 } }",
        ),
        (
            "action accept ip-protocol tcp",
            "action drop ip-protocol tcp",
        ),
        (
            "action accept ip-protocol tcp",
            "action accept ip-protocol tcp status disabled status disabled",
        ),
        ("192.0.2.18", "192.0.2.19/27"),
        ("other { action drop", "allowed { action drop"),
        ("192.0.2.18", "192.0.2.18 192.0.2.19"),
        (
            "policy-type security",
            "policy-type security undefined flag",
        ),
        (
            "clientssl { context clientside }",
            "clientssl { context all }",
        ),
    ] {
        let change = SERVICE.replace(s, t);
        let r = check("apm", &change);
        assert_ne!(r["result"]["prediction"], "ACCEPTANCE_POSSIBLE", "{t} {r}");
    }
    let r = check("avr", SERVICE);
    assert_ne!(r["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
}

#[test]
fn accepted_reversed_range_preserves_an_actionable_warning() {
    let change = SERVICE.replace(
        "ip-protocol tcp source",
        "ip-protocol tcp destination { ports { 443-53 } } source",
    );
    let r = check("asm", &change);
    assert_eq!(r["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
    assert_eq!(r["strict"], "REVIEW");
    assert!(r["result"]["action"].as_str().unwrap().contains("reversed"));
    let other = check("asm", &change.replace("443-53", "8000-20"));
    assert_ne!(other["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
}

#[test]
fn accepted_dns_binding_does_not_resolve_the_missing_reference() {
    let shared = shared().replace("fw-staged-policy", "fw-enforced-policy");
    for protocol in ["tcp", "udp"] {
        let change = shared.replace(
            &format!("ip-protocol {protocol} fw-enforced-policy /Common/demo_filter"),
            &format!("ip-protocol {protocol} fw-enforced-policy /Common/demo_missing"),
        );
        let r = check("apm", &change);
        assert_eq!(r["result"]["prediction"], "ACCEPTANCE_POSSIBLE", "{r}");
        assert_eq!(r["strict"], "REVIEW");
        assert!(r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "AFM_POLICY_REFERENCE"));
        assert!(r["result"]["action"]
            .as_str()
            .unwrap()
            .contains("undeclared"));
    }
}

#[test]
fn client_subnets_are_distinct_from_listener_source_prefixes() {
    for (source, code) in [
        ("10.60.2.21", "EDGE_SERVICE"),
        ("10.60.2.21/32", "EDGE_SERVICE"),
        ("10.60.2.0/24", "EDGE_SERVICE"),
        ("10.60.2.20/31", "EDGE_SERVICE"),
        ("10.60.2.21/24", "AFM_NETWORK"),
        ("10.60.2.21/33", "AFM_ADDRESS"),
        ("0.0.0.0/0", "EDGE_SERVICE"),
    ] {
        let result = check("asm", &SERVICE.replace("192.0.2.18", source));
        if code == "EDGE_SERVICE" {
            assert_eq!(result["result"]["code"], code, "{result}");
            assert_eq!(result["strict"], "REVIEW");
            assert_eq!(result["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
        } else {
            assert_eq!(result["strict"], "FAIL");
            assert_eq!(result["result"]["code"], "STRICT_FAILURE");
            assert_eq!(result["result"]["prediction"], "REJECTION_RISK");
            assert!(
                result["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry == code),
                "{result}"
            );
        }
        if source == "0.0.0.0/0" {
            assert!(result["result"]["action"]
                .as_str()
                .unwrap()
                .contains("every IPv4"));
        }
    }
}

#[test]
fn order_dependent_merge_outcomes_never_attest_an_effective_firewall_binding() {
    for mode in ["fw-enforced-policy", "fw-staged-policy"] {
        let service = shared()
            .replace("fw-staged-policy", mode)
            .replace("fw-enforced-policy", mode);
        for (target, web_first, dns_first) in [
            (
                "/Common/demo_listener",
                "REJECTION_RISK",
                "ACCEPTANCE_POSSIBLE",
            ),
            ("/Common/demo_udp", "ACCEPTANCE_POSSIBLE", "REJECTION_RISK"),
            (
                "/Common/demo_tcp",
                "ACCEPTANCE_POSSIBLE",
                "ACCEPTANCE_POSSIBLE",
            ),
        ] {
            let mut declarations: Vec<_> = service
                .lines()
                .map(|line| {
                    if line.starts_with(&format!("ltm virtual {target} ")) {
                        line.replace("/Common/demo_filter", "/Common/not_bound")
                    } else {
                        line.to_owned()
                    }
                })
                .collect();
            for expected in [web_first, dns_first] {
                let r = check("apm", &declarations.join("\n"));
                assert_eq!(r["result"]["prediction"], expected, "{r}");
                if expected == "REJECTION_RISK" {
                    assert_eq!(r["strict"], "FAIL");
                    assert_eq!(r["result"]["code"], "STRICT_FAILURE");
                } else {
                    assert_eq!(r["strict"], "REVIEW");
                    assert_eq!(r["result"]["code"], "EDGE_SERVICE");
                }
                assert!(r["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c == "AFM_POLICY_REFERENCE"));
                let index = declarations
                    .iter()
                    .position(|line| line.starts_with("ltm virtual /Common/demo_listener "))
                    .unwrap();
                let web = declarations.remove(index);
                declarations.push(web);
            }
        }
    }
}
