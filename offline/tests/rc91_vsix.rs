//! IPv6 configured egress only. No neighbor discovery or appliance packet tests.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const BASE: &str = "sys provision ltm { level nominal }\n";
const NETWORK: &str = "net vlan /Common/users { tag 1711 }
net vlan /Common/backends { tag 1712 }
net self /Common/front { address 2001:db8:101::1/64 vlan /Common/users allow-service none }
net self /Common/back { address 2001:db8:102::1/64 vlan /Common/backends allow-service none }
";
const PRIMARY: &str =
    "net route /Common/origins { network 2001:db8:103::/64 gw 2001:db8:102::2 }\n";
const NARROW: &str =
    "net route /Common/special { network 2001:db8:103:0:8000::/65 gw 2001:db8:102::3 }\n";
const ONE: &str =
    "net route /Common/exact { network 2001:db8:103:0:8000::a/128 gw 2001:0DB8:0102:0:0:0:0:4 }\n";
const SERVICE:&str="ltm node /Common/catalog_a { address 2001:db8:103::a }
ltm node /Common/catalog_b { address 2001:db8:103:0:8000::a }
ltm pool /Common/catalog { members { /Common/catalog_a:8443 { address 2001:db8:103::a } /Common/catalog_b:8443 { address 2001:db8:103:0:8000::a } } monitor /Common/http }
ltm virtual /Common/site { destination /Common/2001:db8:101::f.9443 source 2001:db8:101::/64 ip-protocol tcp pool /Common/catalog profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } } source-address-translation { type automap } vlans { /Common/users } vlans-enabled }
";
fn inspect(base: &str, config: &str, undo: Option<&str>) -> Value {
    let req = json!({"source":"2001:db8:101::b","destination":"2001:0DB8:0101:0:0:0:0:000F","port":9443,"protocol":"tcp","vlan":"/Common/users","down":[]});
    let out = verify_with_flow(
        "merge",
        base,
        config,
        "",
        "17.5.1.6",
        0,
        undo,
        true,
        Some(&req.to_string()),
    );
    assert_eq!(out["native_verified"], false);
    out
}
fn check(routes: &str) -> Value {
    inspect(BASE, &format!("{NETWORK}{routes}{SERVICE}"), None)
}

#[test]
fn most_specific_path_per_member_does_not_depend_on_text_order() {
    for paths in [
        format!("{ONE}{NARROW}{PRIMARY}"),
        format!("{PRIMARY}{NARROW}{ONE}"),
    ] {
        let result = check(&paths);
        assert_eq!(result["status"], "PASS", "{}", result["findings"]);
        let e = &result["flow"]["after"]["egress"];
        assert_eq!(e["status"], "CONFIGURED");
        assert_eq!(e["snat"], "AUTOMAP");
        for key in [
            "native_verified",
            "traffic_verified",
            "reachability_verified",
        ] {
            assert_eq!(e[key], false)
        }
        for (idx, len, name, hop) in [
            (0, 64, "origins", "2001:db8:102::2"),
            (1, 128, "exact", "2001:db8:102::4"),
        ] {
            let m = &e["members"][idx];
            assert_eq!(m["status"], "GATEWAY");
            assert_eq!(m["prefix"], len);
            assert_eq!(m["route"], format!("/Common/{name}"));
            assert_eq!(m["gateway"], hop);
            assert_eq!(m["self_ip"], "/Common/back");
            assert_eq!(m["vlan"], "/Common/backends");
        }
    }
    let partial = check(NARROW);
    let t = &partial["flow"]["after"];
    assert_eq!(t["egress"]["members"][0]["status"], "NO_EXPORTED_ROUTE");
    assert_eq!(t["egress"]["members"][1]["prefix"], 65);
    assert_eq!(t["resilience"]["status"], "UNRESOLVED");
    let changed = inspect(&format!("{BASE}{NETWORK}{PRIMARY}{SERVICE}"), ONE, None);
    let f = &changed["flow"];
    assert_eq!(f["before"]["egress"]["members"][1]["prefix"], 64);
    assert_eq!(f["after"]["egress"]["members"][1]["prefix"], 128);
    assert_eq!(f["rollback"]["trace"]["egress"], f["before"]["egress"]);
    assert!(f["changed_fields"]
        .as_array()
        .unwrap()
        .contains(&json!("egress")));
}

#[test]
fn normalized_ipv6_addresses_are_used_for_conflicts_and_next_hop_usability() {
    let expanded = PRIMARY.replace("2001:db8:103::", "2001:0DB8:0103:0:0:0:0:0");
    assert_eq!(check(&expanded)["status"], "PASS");
    let duplicate = expanded.replace("/Common/origins", "/Common/conflict");
    let alias = check(&format!("{PRIMARY}{duplicate}"));
    assert_eq!(alias["status"], "REVIEW");
    assert_eq!(
        alias["flow"]["after"]["egress"]["members"][0]["status"],
        "AMBIGUOUS"
    );
    for (old, new, status) in [
        (
            "2001:db8:102::2",
            "2001:0db8:0102:0:0:0:0:1",
            "MISSING_NEXT_HOP",
        ),
        ("2001:db8:102::2", "2001:db8:102::", "MISSING_NEXT_HOP"),
        ("2001:db8:102::2", "2001:db8:103::b", "MISSING_NEXT_HOP"),
        ("2001:db8:102::2", "2001:db8:104::2", "MISSING_NEXT_HOP"),
        ("2001:db8:102::2", "198.51.100.12", "UNSUPPORTED"),
        ("2001:db8:102::2", "fe80::1", "UNSUPPORTED"),
        ("2001:db8:102::2", "2001:db8:102::2%7", "UNSUPPORTED"),
        ("2001:db8:103::/64", "2001:db8:103::a/64", "UNSUPPORTED"),
        ("2001:db8:103::/64", "2001:db8:103::/129", "UNSUPPORTED"),
        ("2001:db8:103::/64", "203.0.113.0/24", "UNSUPPORTED"),
    ] {
        let r = check(&PRIMARY.replace(old, new));
        assert_ne!(r["status"], "PASS", "{new}");
        assert_eq!(r["rollback_gate"]["verified"], false);
        let trace = &r["flow"]["after"];
        assert_eq!(trace["egress"]["status"], "REVIEW", "{new}");
        assert_eq!(trace["egress"]["members"][0]["status"], status, "{new}");
        assert_eq!(trace["resilience"]["status"], "UNRESOLVED");
    }
}

#[test]
fn canonical_self_ip_and_backend_aliases_cannot_hide_collisions() {
    let cfg = format!("{NETWORK}{PRIMARY}{SERVICE}");
    for (from, to, code) in [
        (
            "2001:db8:102::1/64",
            "2001:0db8:101:0:0:0:0:0001/64",
            "DUPLICATE_SELF_IP",
        ),
        (
            "2001:db8:103:0:8000::a",
            "2001:0db8:103:0:0:0:0:000a",
            "DUPLICATE_NODE_ADDRESS",
        ),
        (
            "source 2001:db8:101::/64",
            "source 2001:db8:101::1/64",
            "SOURCE_HOST_BITS",
        ),
    ] {
        let r = inspect(BASE, &cfg.replace(from, to), None);
        assert_eq!(r["status"], "FAIL", "{code}");
        assert!(r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == code));
    }
    let client = check(&format!(
        "{PRIMARY}{}",
        ONE.replace("2001:0DB8:0102:0:0:0:0:4", "2001:db8:101::2")
    ));
    let paths = &client["flow"]["after"]["egress"];
    assert_eq!(paths["status"], "REVIEW");
    assert_eq!(paths["members"][0]["status"], "GATEWAY");
    assert_eq!(paths["members"][1]["status"], "INGRESS_VLAN");
}

#[test]
fn every_ipv6_gateway_route_must_be_removed_before_its_self_ip() {
    let config = format!("{NETWORK}{PRIMARY}{NARROW}{ONE}{SERVICE}");
    let result = inspect(BASE, &config, None);
    let clean = result["generated_rollback"]["script"].as_str().unwrap();
    let restored = inspect(BASE, &config, Some(clean));
    assert_eq!(restored["manual_rollback"]["matches_baseline"], true);
    assert_eq!(restored["rollback_gate"]["verified"], true);
    let commands = clean.lines().collect::<Vec<_>>();
    for i in 0..commands.len() {
        let mut bad = commands.clone();
        bad.remove(i);
        let missing = inspect(BASE, &config, Some(&bad.join("\n")));
        assert_eq!(missing["rollback_gate"]["verified"], false);
        assert_eq!(missing["manual_rollback"]["matches_baseline"], false);
    }
    // Remove two routes, forcing the numeric alias in the third to protect
    // the remaining path to the gateway even inside an explicit transaction.
    let mut lines = commands.clone();
    lines.retain(|c| {
        !matches!(
            *c,
            "delete net route /Common/exact" | "delete net self /Common/back"
        )
    });
    let at = lines
        .iter()
        .rposition(|c| c.starts_with("delete net route "))
        .unwrap()
        + 1;
    lines.insert(at, "delete net self /Common/back");
    lines.insert(at + 1, "delete net route /Common/exact");
    let bad = lines.join("\n");
    for undo in [
        bad.clone(),
        format!("create cli transaction\n{bad}\nsubmit cli transaction validate-only"),
    ] {
        let wrong = inspect(BASE, &config, Some(&undo));
        assert_eq!(wrong["status"], "FAIL");
        assert!(wrong["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "ROUTE_DELETE_ORDER" && f["phase"] == "rollback"));
        assert_eq!(wrong["rollback_gate"]["verified"], false);
    }
}

#[test]
fn unrelated_front_side_ambiguity_does_not_silently_qualify_the_ipv6_route() {
    let service = format!("{NETWORK}{PRIMARY}{SERVICE}");
    for local in [
        "fe80::1/64",
        "2001:db8:101::/64",
        "2001:db8:101::1%0/64",
        "ff02::1/64",
    ] {
        let result = inspect(BASE, &service.replace("2001:db8:101::1/64", local), None);
        assert_eq!(
            result["status"], "REVIEW",
            "{local}: {}",
            result["findings"]
        );
        assert_eq!(result["flow"]["after"]["egress"]["status"], "REVIEW");
        assert_eq!(result["rollback_gate"]["verified"], false);
    }
}

#[test]
fn dual_stack_inventories_never_compare_prefix_widths_across_families() {
    const OTHER: &str = "net vlan /Common/ipv4 { tag 1722 }
net self /Common/ipv4_source { address 192.0.2.1/24 vlan /Common/ipv4 allow-service none }
net route /Common/ipv4_path { network 203.0.113.0/24 gw 192.0.2.3 }
";
    let service = format!("{NETWORK}{PRIMARY}{SERVICE}");
    let r = inspect(&format!("{BASE}{OTHER}"), &service, None);
    assert_eq!(r["status"], "PASS", "{}", r["findings"]);
    let e = &r["flow"]["after"]["egress"];
    assert_eq!(e["status"], "CONFIGURED");
    for m in e["members"].as_array().unwrap() {
        assert_eq!(m["route"], "/Common/origins");
        assert_eq!(m["gateway"], "2001:db8:102::2");
    }
    let v4 = SERVICE
        .replace("2001:db8:101::f.9443", "192.0.2.101:9443")
        .replace("2001:db8:101::/64", "198.51.100.0/24")
        .replace("2001:db8:103::a", "203.0.113.20")
        .replace("2001:db8:103:0:8000::a", "203.0.113.21");
    let req = json!({"source":"198.51.100.5","destination":"192.0.2.101","port":9443,"protocol":"tcp","vlan":"/Common/users"});
    let base = format!("{BASE}{NETWORK}{PRIMARY}");
    let r = verify_with_flow(
        "merge",
        &base,
        &format!("{OTHER}{v4}"),
        "",
        "17.5.1.6",
        0,
        None,
        true,
        Some(&req.to_string()),
    );
    assert_eq!(r["status"], "PASS", "{}", r["findings"]);
    let e = &r["flow"]["after"]["egress"];
    assert_eq!(e["status"], "CONFIGURED");
    for m in e["members"].as_array().unwrap() {
        assert_eq!(m["route"], "/Common/ipv4_path");
        assert_eq!(m["gateway"], "192.0.2.3");
    }
    for (wrong, expected) in [
        (
            service.replace("2001:db8:103::a", "203.0.113.20"),
            "UNSUPPORTED",
        ),
        (
            service.replace("gw 2001:db8:102::2", "gw 192.0.2.3"),
            "UNSUPPORTED",
        ),
        (
            service.replace("2001:db8:102::1/64", "198.51.100.1/24"),
            "MISSING_NEXT_HOP",
        ),
    ] {
        let r = inspect(&format!("{BASE}{OTHER}"), &wrong, None);
        let t = &r["flow"]["after"];
        assert_eq!(t["egress"]["status"], "REVIEW", "{}", r["findings"]);
        assert_eq!(t["egress"]["members"][0]["status"], expected);
        assert_eq!(t["resilience"]["status"], "UNRESOLVED");
    }
}
