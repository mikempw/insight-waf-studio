//! A reversible declaration may still retain the wrong destination port
//! or leave a backend outside the supplied routing table. No packet probes.
use bigip_offline::{verify_requests, verify_with_flow};
use serde_json::{json, Value};

const BASE: &str = "sys provision ltm { level nominal }\n";
const NETWORK: &str = "net vlan /Common/from_users { tag 3141 }
net vlan /Common/to_servers { tag 3142 }
net self /Common/users { address 198.51.100.13/24 vlan /Common/from_users allow-service none }
net self /Common/servers { address 192.0.2.10/24 vlan /Common/to_servers allow-service none }
";
const ROUTE: &str = "net route /Common/general { network 203.0.113.0/24 gw 192.0.2.9 }\n";
const PARTIAL: &str = "net route /Common/narrow { network 203.0.113.128/25 gw 192.0.2.11 }\n";
const SERVICE: &str = "ltm node /Common/first { address 203.0.113.15 }
ltm node /Common/last { address 203.0.113.170 }
ltm pool /Common/site { members { /Common/first:9080 { address 203.0.113.15 } /Common/last:9080 { address 203.0.113.170 } } monitor /Common/http }
ltm virtual /Common/frontend { destination /Common/198.51.100.23:443 source 198.51.100.0/24 ip-protocol tcp pool /Common/site profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } } source-address-translation { type automap } vlans { /Common/from_users } vlans-enabled }
";
const REQUEST: &str = r#"{"source":"198.51.100.222","destination":"198.51.100.23","port":443,"protocol":"tcp","hostname":"portal.example.invalid","uri":"/","vlan":"/Common/from_users"}"#;
const DISABLE: &str = "modify ltm virtual /Common/frontend translate-port disabled";
const ENABLE: &str = "modify ltm virtual /Common/frontend translate-port enabled";
const PORT: &str = "DNAT_PORT_MISMATCH";
const ROUTING: &str = "EGRESS_ROUTE_MISSING";

fn risk(report: &Value, port: bool, routing: bool) {
    let r = &report["change_report"];
    for (code, expected) in [(PORT, port), (ROUTING, routing)] {
        let factors: Vec<_> = r["factors"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["code"] == code)
            .collect();
        assert_eq!(
            factors.len(),
            usize::from(expected),
            "{code} {} {}",
            report["findings"],
            r["factors"]
        );
        if expected {
            assert_eq!(factors[0]["points"], 80);
            assert_eq!(r["decision"], "BLOCK");
        }
    }
    assert_eq!(report["native_verified"], false);
}

fn reversible(mode: &str, base: &str, edit: &str, port: bool, routing: bool) {
    for trace in [None, Some(REQUEST)] {
        let run = |undo| verify_with_flow(mode, base, edit, "", "17.5.1.6", 0, undo, true, trace);
        let tx = run(None);
        assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
        let undo = tx["generated_rollback"]["script"].as_str().unwrap();
        if mode == "transaction" {
            assert_eq!(undo.trim(), ENABLE);
        }
        let supplied = run(Some(undo));
        assert_eq!(supplied["manual_rollback"]["matches_baseline"], true);
        for r in [&tx, &supplied] {
            risk(r, port, routing);
            assert_eq!(r["rollback_gate"]["verified"], true);
            if trace.is_some() {
                let after = &r["flow"]["after"];
                assert_eq!(after["outcome"], "POOL");
                assert_eq!(after["egress"]["traffic_verified"], false);
                assert_eq!(after["egress"]["reachability_verified"], false);
                assert_eq!(
                    after["egress"]["members"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|m| m["status"] == "NO_EXPORTED_ROUTE"),
                    routing
                );
            }
        }
    }
}
#[test]
fn affected_pool_checks_every_configured_destination_even_without_a_request() {
    for (routes, missing) in [("", true), (PARTIAL, true), (ROUTE, false)] {
        let declaration = format!("{NETWORK}{routes}{SERVICE}");
        reversible("merge", BASE, &declaration, false, missing);
        let original = format!("{BASE}{declaration}").replace(
            "vlans-enabled",
            "vlans-enabled translate-address enabled translate-port enabled",
        );
        reversible("transaction", &original, DISABLE, true, missing);
        if !missing {
            reversible(
                "transaction",
                &original.replace(":9080", ":443"),
                DISABLE,
                false,
                false,
            );
            // An exact match for the first member cannot hide the second.
            reversible(
                "transaction",
                &original.replacen(":9080", ":443", 1),
                DISABLE,
                true,
                false,
            );
        }
    }
}

#[test]
fn reenabled_port_does_not_keep_the_previous_or_rollback_risk() {
    let original = format!("{BASE}{NETWORK}{ROUTE}{SERVICE}").replace(
        "vlans-enabled",
        "vlans-enabled translate-address enabled translate-port disabled",
    );
    for undo in [None, Some(DISABLE)] {
        let r = verify_with_flow(
            "transaction",
            &original,
            ENABLE,
            "",
            "17.5.1.6",
            0,
            undo,
            true,
            Some(REQUEST),
        );
        assert_eq!(r["status"], "PASS", "{}", r["findings"]);
        assert_eq!(r["rollback_gate"]["verified"], true);
        assert_eq!(r["flow"]["before"]["dnat"]["members"][0]["port"], 443);
        assert_eq!(r["flow"]["after"]["dnat"]["members"][0]["port"], 9080);
        assert_eq!(
            r["flow"]["rollback"]["trace"]["dnat"],
            r["flow"]["before"]["dnat"]
        );
        risk(&r, false, false);
    }
}

#[test]
fn retained_address_is_not_a_route_check_for_the_member_pool() {
    let change = format!("{NETWORK}{SERVICE}").replace(
        "vlans-enabled",
        "vlans-enabled translate-address disabled translate-port disabled",
    );
    for trace in [None, Some(REQUEST)] {
        let r = verify_with_flow("merge", BASE, &change, "", "17.5.1.6", 0, None, true, trace);
        assert_eq!(r["status"], "PASS", "{}", r["findings"]);
        risk(&r, true, false);
        if trace.is_some() {
            let dnat = &r["flow"]["after"]["dnat"];
            assert_eq!(dnat["members"][0]["address"], "198.51.100.23");
            assert_eq!(dnat["members"][0]["configured_address"], "203.0.113.15");
        }
    }
}

#[test]
fn unrelated_matches_cannot_transfer_a_preexisting_hazard() {
    let existing = SERVICE.replace("vlans-enabled", "vlans-enabled translate-port disabled");
    let base = format!("{BASE}{NETWORK}{existing}");
    let other = SERVICE
        .replace("/Common/frontend", "/Common/other")
        .replace("198.51.100.23", "198.51.100.24")
        .replace("/Common/site", "/Common/local")
        .replace("/Common/first", "/Common/server_a")
        .replace("/Common/last", "/Common/server_b")
        .replace("203.0.113.", "192.0.2.");
    for trace in [None, Some(REQUEST)] {
        let r = verify_with_flow("merge", &base, &other, "", "17.5.1.6", 0, None, true, trace);
        assert_eq!(r["status"], "PASS", "{}", r["findings"]);
        risk(&r, false, false);
        if trace.is_some() {
            let after = &r["flow"]["after"];
            assert_eq!(after["virtual"], "/Common/frontend");
            assert_eq!(after["dnat"]["port_mode"], "DISABLED");
            assert_eq!(after["egress"]["members"][0]["status"], "NO_EXPORTED_ROUTE");
        }
    }
}

#[test]
fn forwarding_is_not_a_pool_destination_projection() {
    let change = format!("{NETWORK}{SERVICE}").replace(
        "vlans-enabled",
        "vlans-enabled ip-forward translate-port disabled",
    );
    for trace in [None, Some(REQUEST)] {
        let r = verify_with_flow("merge", BASE, &change, "", "17.5.1.6", 0, None, true, trace);
        risk(&r, false, false);
        if trace.is_some() {
            assert_eq!(
                r["flow"]["after"]["outcome"], "FORWARD",
                "{}",
                r["findings"]
            );
        }
    }
}

#[test]
fn policy_selected_endpoints_are_compared_only_for_matching_requests() {
    // The web member listens on the retained port and is directly connected.
    // Neither is true of the two checkout members.
    let base = format!(
        "{}{NETWORK}{PARTIAL}",
        include_str!("../examples/flow.conf")
    )
    .replace("192.0.2.10/24", "192.0.2.10/28")
    .replace("web01:8080", "web01:80");
    let edit =
        "modify ltm virtual /Common/store policies replace-all-with { /Common/store-routes { } }";
    let request = |uri: &str| json!({"source":"203.0.113.25","destination":"198.51.100.10","port":80,"protocol":"tcp","hostname":"shop.example.invalid","uri":uri});
    let ordinary = request("/");
    let checkout = request("/checkout/cart");
    for disabled in [false, true] {
        let base = if disabled {
            base.replace(
                "policies none",
                "policies none translate-address enabled translate-port disabled",
            )
        } else {
            base.clone()
        };
        for (q, mismatch) in [
            (None, false),
            (Some(&ordinary), false),
            (Some(&checkout), true),
        ] {
            let r = verify_with_flow(
                "transaction",
                &base,
                edit,
                "",
                "17.5.1.6",
                0,
                None,
                true,
                q.map(Value::to_string).as_deref(),
            );
            risk(&r, disabled && mismatch, mismatch);
            if q.is_some() {
                assert_eq!(
                    r["flow"]["after"]["pool"],
                    if mismatch {
                        "/Common/payments"
                    } else {
                        "/Common/web"
                    }
                );
            }
        }
        let suite = json!([ordinary, checkout]).to_string();
        let r = verify_requests(
            "transaction",
            &base,
            edit,
            "",
            "17.5.1.6",
            0,
            None,
            true,
            None,
            Some(&suite),
        );
        assert_eq!(
            r["suite"]["cases"][1]["after"]["pool"], "/Common/payments",
            "{}",
            r["findings"]
        );
        risk(&r, disabled, true);
    }
}
