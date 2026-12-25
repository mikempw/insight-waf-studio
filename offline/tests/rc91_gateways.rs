//! Compare only configured network declarations. No packet or gateway probe.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const BASE: &str = "sys provision ltm { level nominal }\n";
const NET: &str = "net vlan /Common/from_users { tag 3141 }
net vlan /Common/to_servers { tag 3142 }
net self /Common/users { address 198.51.100.13/24 vlan /Common/from_users allow-service none }
net self /Common/servers { address 192.0.2.10/24 vlan /Common/to_servers allow-service none }
";
const ROUTE: &str = "net route /Common/general { network 203.0.113.0/24 gw 192.0.2.9 }\n";
const SPECIAL: &str = "net route /Common/narrow { network 203.0.113.128/25 gw 192.0.2.11 }\n";
const APP:&str="ltm node /Common/first { address 203.0.113.15 }
ltm node /Common/last { address 203.0.113.170 }
ltm pool /Common/site { members { /Common/first:9080 { address 203.0.113.15 } /Common/last:9080 { address 203.0.113.170 } } monitor /Common/http }
ltm virtual /Common/frontend { destination /Common/198.51.100.23:443 source 198.51.100.0/24 ip-protocol tcp pool /Common/site profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } } source-address-translation { type automap } vlans { /Common/from_users } vlans-enabled }
";
fn request() -> Value {
    json!({"source":"198.51.100.222","destination":"198.51.100.23","port":443,"protocol":"tcp","hostname":"portal.example.invalid","uri":"/","vlan":"/Common/from_users"})
}
fn verify(base: &str, text: &str, undo: Option<&str>, request: &Value) -> Value {
    let result = verify_with_flow(
        "merge",
        base,
        text,
        "",
        "17.5.1.6",
        0,
        undo,
        true,
        Some(&request.to_string()),
    );
    assert_eq!(result["native_verified"], false);
    result
}
fn inspect(text: &str, undo: Option<&str>) -> Value {
    verify(BASE, text, undo, &request())
}
fn paths(text: &str) -> Value {
    let mut r = inspect(text, None);
    let t = &mut r["flow"]["after"];
    let e = t["egress"].take();
    for key in [
        "native_verified",
        "traffic_verified",
        "reachability_verified",
    ] {
        assert_eq!(e[key], false, "{} {}", r["findings"], e);
    }
    for i in 0..2 {
        assert_eq!(
            e["members"][i]["member"],
            r["flow"]["after"]["members"][i]["member"]
        );
        assert_eq!(
            e["members"][i]["address"],
            r["flow"]["after"]["members"][i]["address"]
        );
    }
    e
}
#[test]
fn routing_compares_each_member_by_longest_prefix_and_reports_connected_paths() {
    for routes in [format!("{ROUTE}{SPECIAL}"), format!("{SPECIAL}{ROUTE}")] {
        let e = paths(&format!("{NET}{routes}{APP}"));
        assert_eq!(e["status"], "CONFIGURED");
        assert_eq!(e["snat"], "AUTOMAP");
        for (i, name, gateway, prefix) in [
            (0, "general", "192.0.2.9", 24),
            (1, "narrow", "192.0.2.11", 25),
        ] {
            let m = &e["members"][i];
            assert_eq!(m["status"], "GATEWAY");
            assert_eq!(m["route"], format!("/Common/{name}"));
            assert_eq!(m["gateway"], gateway);
            assert_eq!(m["prefix"], prefix);
            assert_eq!(m["self_ip"], "/Common/servers");
            assert_eq!(m["vlan"], "/Common/to_servers");
        }
    }
    let mixed = paths(&format!(
        "{NET}{ROUTE}{}",
        APP.replace("203.0.113.15", "192.0.2.15")
    ));
    let direct = &mixed["members"][0];
    assert_eq!(direct["status"], "CONNECTED");
    assert!(direct["route"].is_null() && direct["gateway"].is_null());
    assert_eq!(mixed["members"][1]["status"], "GATEWAY");
    let partial = paths(&format!("{NET}{SPECIAL}{APP}"));
    assert_eq!(partial["status"], "REVIEW");
    assert_eq!(partial["members"][0]["status"], "NO_EXPORTED_ROUTE");
    assert_eq!(partial["members"][1]["status"], "GATEWAY");
}

#[test]
fn do_not_infer_a_usable_next_hop_or_an_available_backend() {
    let full = format!("{NET}{ROUTE}{APP}");
    for (from, to, status) in [
        ("gw 192.0.2.9", "gw 192.0.2.10", "MISSING_NEXT_HOP"),
        ("gw 192.0.2.9", "gw 192.0.2.0", "MISSING_NEXT_HOP"),
        ("gw 192.0.2.9", "gw 192.0.2.255", "MISSING_NEXT_HOP"),
        ("gw 192.0.2.9", "gw 203.0.113.99", "MISSING_NEXT_HOP"),
        ("gw 192.0.2.9", "gw 198.18.44.11", "MISSING_NEXT_HOP"),
        ("gw 192.0.2.9", "gw 198.51.100.9", "INGRESS_VLAN"),
        ("203.0.113.0/24", "203.0.113.1/24", "UNSUPPORTED"),
        (
            "vlan /Common/to_servers allow",
            "vlan /Common/missing allow",
            "VLAN_MISSING",
        ),
        ("tag 3142", "tag 3141", "AMBIGUOUS"),
    ] {
        let cfg = full.replace(from, to);
        let e = paths(&cfg);
        assert_eq!(e["status"], "REVIEW", "{to} {e}");
        for m in e["members"].as_array().unwrap() {
            assert_eq!(m["status"], status, "{to} {e}");
        }
        let mut req = request();
        req["down"] = json!([]);
        let tx = verify(BASE, &cfg, None, &req);
        assert_eq!(
            tx["flow"]["after"]["resilience"]["status"], "UNRESOLVED",
            "{to}"
        );
    }
    for additional in [
        "net self /Common/other { address 192.0.2.15/25 vlan /Common/to_servers allow-service none }",
        "net route /Common/second { network 203.0.113.0/24 gw 192.0.2.11 }",
    ]{
        let e=paths(&format!("{full}{additional}"));
        assert_eq!(e["members"][0]["status"],"AMBIGUOUS","{e}");
    }
}

#[test]
fn route_before_connected_self_and_vlan_is_mandatory() {
    for routes in [
        ROUTE.to_string(),
        format!("{}{SPECIAL}", ROUTE.replace(".0/24", ".0/25")),
    ] {
        let config = format!("{NET}{routes}{APP}");
        let good = inspect(&config, None);
        assert_eq!(good["status"], "PASS", "{}", good["findings"]);
        let script = good["generated_rollback"]["script"].as_str().unwrap();
        let result = inspect(&config, Some(script));
        assert_eq!(result["rollback_gate"]["verified"], true);
        assert_eq!(result["flow"]["rollback"]["matches_modeled_path"], true);
        let mut lines = script.lines().collect::<Vec<_>>();
        let position = lines
            .iter()
            .position(|c| *c == "delete net self /Common/servers")
            .unwrap();
        let first = lines
            .iter()
            .position(|c| c.starts_with("delete net route "))
            .unwrap();
        assert!(first < position);
        let local = lines.remove(position);
        lines.insert(first, local);
        let commands = lines.join("\n");
        for inverse in [
            commands.clone(),
            format!("create cli transaction\n{commands}\nsubmit cli transaction validate-only"),
        ] {
            let wrong = inspect(&config, Some(&inverse));
            assert_eq!(wrong["status"], "FAIL");
            assert_eq!(wrong["manual_rollback"]["matches_baseline"], false);
            assert_eq!(wrong["rollback_gate"]["verified"], false);
            assert!(wrong["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "ROUTE_DELETE_ORDER" && f["phase"] == "rollback"));
        }
    }
}

#[test]
fn service_access_and_snat_remain_separate_from_device_acceptance() {
    let full = format!("{NET}{ROUTE}{APP}");
    let inherited = inspect(&full.replace(" allow-service none", ""), None);
    assert_eq!(inherited["status"], "REVIEW");
    assert_eq!(inherited["forward_status"], "REVIEW");
    assert_eq!(inherited["rollback_gate"]["verified"], false);
    assert_eq!(
        inherited["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["code"] == "SELF_SERVICE_SCOPE")
            .count(),
        2
    );
    let none = paths(&full.replace("type automap", "type none"));
    assert_eq!(none["status"], "REVIEW");
    assert_eq!(none["snat"], "NONE");
    let pooled = paths(&format!(
        "ltm snatpool /Common/nat {{ members {{ 192.0.2.25 }} }}\n{}",
        full.replace("type automap", "type snat pool /Common/nat")
    ));
    assert_eq!(pooled["snat"], "POOL");
    assert_eq!(pooled["members"][0]["status"], "GATEWAY");
}

#[test]
fn adding_a_route_changes_the_configured_path_without_editing_the_pool() {
    let base = format!("{BASE}{NET}{ROUTE}{APP}");
    let result = verify(&base, SPECIAL, None, &request());
    let f = &result["flow"];
    assert!(
        f["changed_fields"]
            .as_array()
            .unwrap()
            .contains(&json!("egress")),
        "{f}"
    );
    assert_eq!(f["pool_changed"], false);
    assert_eq!(f["before"]["egress"]["members"][1]["gateway"], "192.0.2.9");
    assert_eq!(f["after"]["egress"]["members"][1]["gateway"], "192.0.2.11");
    assert_eq!(f["rollback"]["trace"]["egress"], f["before"]["egress"]);
}
