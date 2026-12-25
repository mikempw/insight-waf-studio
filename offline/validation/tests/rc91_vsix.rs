//! Renamed IPv6 service forecasts. These tests exercise static relationships.
//! They make no observation of a live gateway, route table or return path.
use serde_json::Value;
use studio_validation::predict;
const BASE:&str="sys global-settings { hostname isolated.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const SERVICE:&str="net vlan /Common/receive { tag 3010 }
net vlan /Common/backbone { tag 3020 }
net self /Common/border { address 2001:db8:41::7/64 vlan /Common/receive allow-service none }
net self /Common/internal { address 2001:db8:42::9/64 vlan /Common/backbone allow-service none }
net route /Common/toward { network 2001:db8:43::/64 gw 2001:db8:42::a }
ltm node /Common/first { address 2001:db8:43::b }
ltm node /Common/last { address 2001:db8:43:0:f000::d }
ltm pool /Common/targets { members { /Common/first:8081 { address 2001:db8:43::b } /Common/last:8081 { address 2001:db8:43:0:f000::d } } monitor /Common/http }
ltm virtual /Common/ingress { destination /Common/2001:db8:41::6.8443 source 2001:db8:41::/64 ip-protocol tcp pool /Common/targets profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } } source-address-translation { type automap } vlans { /Common/receive } vlans-enabled }
";
const NET: &str = "2001:db8:43::/64";
const GW: &str = "2001:db8:42::a";
const TLS: &str = " /Common/clientssl { context clientside }";

fn check(base: &str, proposal: &str, expected: &str, code: &str) -> Value {
    let result = predict(base, proposal).unwrap_or_else(|| panic!("{proposal}"));
    for flag in ["eligible", "nativeVerified", "deploymentEnabled"] {
        assert_eq!(result[flag], false);
    }
    let hint = &result["result"];
    assert_eq!(hint["prediction"], expected, "{proposal}\n{result}");
    assert_eq!(hint["code"], code, "{proposal}\n{result}");
    if expected == "MODELED_PASS" {
        assert_eq!(result["strict"], "PASS");
        assert_eq!(hint["scope"], "GATEWAY_SERVICE");
        assert!(hint["action"]
            .as_str()
            .unwrap()
            .contains("Traffic and return paths are unverified"));
    } else {
        assert_ne!(result["strict"], "PASS");
    }
    result
}

fn second(network: &str, via: &str) -> String {
    SERVICE.replace(
        "ltm node /Common/first",
        &format!("net route /Common/more {{ network {network} gw {via} }}\nltm node /Common/first"),
    )
}

#[test]
fn subnet_identifier_warning_survives_modeled_inverse() {
    let proposal = SERVICE
        .replace(".8443", ".443")
        .replace(":8081", ":8080")
        .replace(GW, "2001:db8:42::");
    let forecast = check(BASE, &proposal, "MODELED_PASS", "STRICT_PASS");
    assert!(forecast["result"]["action"]
        .as_str()
        .unwrap()
        .contains("all interface bits clear"));
}

#[test]
fn match_binary_prefixes_and_literal_host_routes() {
    for base in [BASE.to_owned(), BASE.replace(" asm ", " apm ")] {
        for (service, hint) in [
            (SERVICE.to_string(), "Both member addresses"),
            (
                SERVICE.replace(NET, "2001:0DB8:0043:0:0:0:0:0/64"),
                "Both member addresses",
            ),
            (
                SERVICE.replace(NET, "2001:db8:43::/65"),
                "Only the first member",
            ),
            (
                SERVICE.replace(NET, "2001:db8:43:0:8000::/65"),
                "Only the second member",
            ),
            (
                SERVICE.replace(NET, "2001:DB8:0043:0000::B/128"),
                "host route covers only the first",
            ),
            (
                second("2001:db8:43:0:f000:0:0:d/128", "2001:db8:42::10"),
                "host route overrides",
            ),
            (
                second("2001:db8:43:0:f000::d/128", "2001:db8:41::10"),
                "host route through the client",
            ),
            (
                SERVICE
                    .lines()
                    .filter(|l| !l.starts_with("net route "))
                    .collect::<Vec<_>>()
                    .join("\n"),
                "Neither member",
            ),
        ] {
            for candidate in [&service, &service.replace(TLS, "")] {
                let r = check(&base, candidate, "MODELED_PASS", "STRICT_PASS");
                assert!(
                    r["result"]["action"].as_str().unwrap().contains(hint),
                    "{r}"
                );
            }
        }
    }
}

// Structural failures now stop before the advisory classifier. Keep the
// detailed diagnosis as well as the rejection forecast and rollback hold.
fn rejected(proposal: &str, code: &str, diagnostic: &str, count: usize) {
    let result = check(BASE, proposal, "REJECTION_RISK", "STRICT_FAILURE");
    assert_eq!(result["strict"], "FAIL");
    let tx = bigip_offline::verify_config("merge", BASE, proposal, "", "17.5.1.6", 0, None, true);
    assert_eq!(tx["rollback_gate"]["verified"], false);
    let findings = tx["findings"].as_array().unwrap();
    assert_eq!(
        findings
            .iter()
            .filter(|f| f["level"] == "FAIL"
                && f["code"] == code
                && f["message"].as_str().unwrap().contains(diagnostic))
            .count(),
        count
    );
}

#[test]
fn detect_duplicate_destinations_self_alias_and_mixed_next_hops() {
    for (proposal, code, diagnostic, count) in [
        (
            second("2001:0DB8:43:0:0:0:0:0/64", "2001:db8:42::12"),
            "ROUTE_SCOPE",
            "01070734",
            2,
        ),
        (
            SERVICE.replace(GW, "2001:0db8:0042::0009"),
            "UNRESOLVED",
            "01070734",
            1,
        ),
        (
            SERVICE.replace(GW, "198.51.100.1"),
            "ROUTE_SCOPE",
            "01070750",
            1,
        ),
        (
            SERVICE.replace(NET, "192.0.2.0/24"),
            "ROUTE_SCOPE",
            "01070750",
            1,
        ),
        // Syntax refusals have no MCPD message ID.
        (
            SERVICE.replace(NET, "2001:db8:43::/129"),
            "ROUTE_SCOPE",
            "128 bits",
            1,
        ),
        (
            SERVICE.replace(NET, "2001:db8:43::12/64"),
            "ROUTE_SCOPE",
            "01070287",
            1,
        ),
        (
            SERVICE.replace(GW, "2001:db8:43::8"),
            "ROUTE_SCOPE",
            "01070330",
            1,
        ),
    ] {
        rejected(&proposal, code, diagnostic, count);
    }
}

#[test]
fn unsupported_controls_cannot_inherit_the_routing_advisory() {
    for proposal in [
        SERVICE.replace("2001:db8:42::a", "::ffff:192.0.2.9"),
        SERVICE.replace("2001:db8:42::a", "fe80::42"),
        SERVICE.replace("2001:db8:42::a", "2001:db8:42::a%3"),
        SERVICE.replace("2001:db8:43:0:f000::d", "192.0.2.29"),
        SERVICE.replace("2001:db8:43:0:f000::d", "2001:db8:0043:0:0:0:0:b"),
        SERVICE.replace("2001:db8:43::/64", "2001:db8:43::1/128"),
        SERVICE.replace("2001:db8:43::/64", "2001:db8:43::/66"),
        SERVICE.replace("source 2001:db8:41::/64", "source 2001:db8:41::/65"),
        second("2001:db8:43:0:f000::d/128", "2001:db8:42::10").replace("type automap", "type none"),
    ] {
        assert_ne!(proposal, SERVICE);
        if let Some(r) = predict(BASE, &proposal) {
            assert_ne!(r["result"]["scope"], "GATEWAY_SERVICE", "{r}");
            assert_ne!(r["result"]["prediction"], "ACCEPTANCE_POSSIBLE", "{r}");
        }
    }
}

#[test]
fn subnet_id_acceptance_does_not_prove_a_neighbor_or_extend_to_mixed_issues() {
    for service in [SERVICE.to_owned(), SERVICE.replace(TLS, "")] {
        let proposal = service.replace(GW, "2001:0DB8:0042:0:0:0:0:0");
        let r = check(BASE, &proposal, "ACCEPTANCE_POSSIBLE", "GATEWAY_SERVICE");
        assert_eq!(r["strict"], "REVIEW");
        assert!(r["result"]["action"]
            .as_str()
            .unwrap()
            .contains("all interface bits clear"));
        assert!(!r["result"]["action"]
            .as_str()
            .unwrap()
            .contains("broadcast"));
        for code in ["UNRESOLVED", "ROLLBACK_REQUIRED"] {
            assert!(r["findings"].as_array().unwrap().iter().any(|f| f == code));
        }
        for altered in [
            proposal.replace("tag 3020", "tag 3010"),
            proposal.replace("vlan /Common/backbone allow", "vlan /Common/missing allow"),
            proposal.replace(
                "pool /Common/targets profiles",
                "pool /Common/absent profiles",
            ),
            proposal.replace("2001:db8:42::9/64", "2001:db8:42::9/128"),
            proposal.replace("type automap", "type none"),
            proposal.replace(NET, "2001:db8:43::/65"),
            proposal.replace("2001:db8:43:0:f000::d", "192.0.2.6"),
        ] {
            assert_ne!(altered, proposal);
            assert!(
                !predict(BASE, &altered)
                    .is_some_and(|v| v["result"]["prediction"] == "ACCEPTANCE_POSSIBLE"),
                "{altered}"
            );
        }
    }
}

#[test]
fn narrower_networks_compute_their_own_split_and_aliases() {
    let change = SERVICE
        .replace("/64", "/72")
        .replace(":0:f000::d", ":0:dd::d");
    for (network, hint) in [
        ("2001:db8:43::/72", "Both member addresses"),
        ("2001:db8:43::/73", "Only the first member"),
        ("2001:db8:43:0:80::/73", "Only the second member"),
        ("2001:db8:43::b/128", "host route covers only the first"),
    ] {
        let result = check(
            BASE,
            &change.replace("2001:db8:43::/72", network),
            "MODELED_PASS",
            "STRICT_PASS",
        );
        assert!(result["result"]["action"].as_str().unwrap().contains(hint));
    }
    let duplicate = second("2001:DB8:43:0:0::/72", "2001:db8:42::e")
        .replace("/64", "/72")
        .replace(":0:f000::d", ":0:dd::d");
    rejected(&duplicate, "ROUTE_SCOPE", "01070734", 2);
}
