//! Synthetic listener selection and undo probes. These use modeled requests
//! only. Merge acceptance and live delivery are separate checks.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::{json, Value};

const TARGET: &str = "17.5.1.6";
const BASE:&str="sys global-settings { hostname lab.example.invalid }
sys provision ltm { level nominal }
net vlan /Common/outer { tag 111 }
net vlan /Common/inner { tag 112 }
ltm node /Common/blue_node { address 192.0.2.31 }
ltm node /Common/green_node { address 192.0.2.32 }
ltm pool /Common/blue { members { /Common/blue_node:8443 { address 192.0.2.31 } } monitor /Common/https }
ltm pool /Common/green { members { /Common/green_node:8443 { address 192.0.2.32 } } monitor /Common/https }
";
const VIP: &str = "198.51.100.80:443";
const OUTER: &str = "vlans { /Common/outer } vlans-enabled";
const INNER: &str = "vlans { /Common/inner } vlans-enabled";
const EXCLUDE: &str = "vlans { /Common/outer } vlans-disabled";

fn service(name: &str, destination: &str, pool: &str, scope: &str) -> String {
    format!("ltm virtual /Common/{name} {{ destination /Common/{destination} ip-protocol tcp pool /Common/{pool} profiles {{ /Common/tcp {{ }} /Common/http {{ }} /Common/clientssl {{ context clientside }} /Common/serverssl {{ context serverside }} }} {scope} }}\n")
}

fn request(source: &str, destination: &str, port: u16, vlan: &str) -> String {
    json!({"source":source,"destination":destination,"port":port,"vlan":vlan,"protocol":"tcp"})
        .to_string()
}

fn trace(base: &str, src: &str, dest: &str, port: u16, vlan: &str) -> Value {
    let q = request(src, dest, port, vlan);
    let r = verify_with_flow("audit", base, "", "", TARGET, 0, None, true, Some(&q));
    assert_eq!(r["native_verified"], false);
    r["flow"]["before"].clone()
}

fn chosen(path: &Value, vip: &str, pool: &str) {
    assert_eq!(path["outcome"], "POOL", "{path}");
    assert_eq!(path["virtual"], format!("/Common/{vip}"));
    assert_eq!(path["pool"], format!("/Common/{pool}"));
    assert_eq!(
        path["members"][0]["member"],
        format!("/Common/{pool}_node:8443")
    );
}

fn blocked(r: &Value, code: &str) {
    assert!(
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == code),
        "missing {code}: {}",
        r["findings"]
    );
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert_eq!(r["change_report"]["decision"], "BLOCK");
}

#[test]
fn linked_services_select_their_own_backend_on_disjoint_vlan_scopes() {
    let base = format!("{BASE}{}", service("outside", VIP, "blue", OUTER));
    for scope in [INNER, EXCLUDE] {
        let change = service("inside", VIP, "green", scope);
        let r = verify_config("merge", &base, &change, "", TARGET, 0, None, true);
        assert_eq!(r["status"], "PASS", "{}", r["findings"]);
        assert_eq!(
            r["generated_rollback"]["script"],
            "delete ltm virtual /Common/inside\n"
        );
        let state = format!("{base}{change}");
        for (vlan, vip, pool) in [
            ("/Common/inner", "inside", "green"),
            ("/Common/outer", "outside", "blue"),
        ] {
            chosen(
                &trace(&state, "203.0.113.1", "198.51.100.80", 443, vlan),
                vip,
                pool,
            );
        }
        let missing = trace(&state, "203.0.113.1", "198.51.100.80", 443, "");
        assert_eq!(missing["outcome"], "AMBIGUOUS");
        assert_eq!(missing["unresolved_count"], 2);
        assert!(missing["virtual"].is_null());
    }
}

#[test]
fn collision_after_partial_source_edit_is_not_hidden_by_the_old_definition() {
    let one = service("left", VIP, "blue", "source 203.0.113.0/25");
    let two = service("right", VIP, "green", "source 203.0.113.128/25");
    let base = format!("{BASE}{one}{two}");
    chosen(
        &trace(&base, "203.0.113.127", "198.51.100.80", 443, ""),
        "left",
        "blue",
    );
    chosen(
        &trace(&base, "203.0.113.128", "198.51.100.80", 443, ""),
        "right",
        "green",
    );
    for (mode, edit) in [
        (
            "merge",
            "ltm virtual /Common/right { source 203.0.113.0/25 }",
        ),
        (
            "transaction",
            "modify ltm virtual right source 203.0.113.0/25",
        ),
    ] {
        let r = verify_config(mode, &base, edit, "", TARGET, 0, None, true);
        blocked(&r, "LISTENER_CONFLICT");
        assert_eq!(r["status"], "FAIL");
    }
}

#[test]
fn same_numeric_and_named_service_cannot_be_resolved_by_name_or_input_order() {
    let first = service("first", VIP, "blue", OUTER);
    let second = service("second", "198.51.100.80:https", "green", OUTER);
    for (a, b) in [(&first, &second), (&second, &first)] {
        let base = format!("{BASE}{a}");
        let r = verify_config("merge", &base, b, "", TARGET, 0, None, true);
        blocked(&r, "LISTENER_CONFLICT");
        let p = trace(
            &format!("{base}{b}"),
            "203.0.113.1",
            "198.51.100.80",
            443,
            "/Common/outer",
        );
        assert_eq!(p["outcome"], "AMBIGUOUS");
        assert_eq!(p["matching_listeners"], 2);
        assert!(p["virtual"].is_null() && p["pool"].is_null());
    }
}

#[test]
fn source_specificity_is_checked_after_destination_and_before_service_port() {
    let state = format!(
        "{BASE}{}{}{}{}",
        service("default", "any:any", "blue", "source 203.0.113.0/24"),
        service("network", "198.51.100.0:any", "green", "mask 255.255.255.0"),
        service("host", VIP, "blue", ""),
        service(
            "clients",
            "198.51.100.80:any",
            "green",
            "source 203.0.113.0/25"
        )
    );
    for (src, dst, port, listener, pool, prefix, source, exact) in [
        (
            "203.0.113.7",
            "198.51.100.80",
            443,
            "clients",
            "green",
            32,
            25,
            false,
        ),
        (
            "203.0.113.129",
            "198.51.100.80",
            443,
            "host",
            "blue",
            32,
            0,
            true,
        ),
        (
            "203.0.113.129",
            "198.51.100.80",
            8443,
            "network",
            "green",
            24,
            0,
            false,
        ),
        (
            "203.0.113.7",
            "198.51.100.81",
            443,
            "network",
            "green",
            24,
            0,
            false,
        ),
        (
            "203.0.113.7",
            "198.51.101.80",
            443,
            "default",
            "blue",
            0,
            24,
            false,
        ),
    ] {
        let p = trace(&state, src, dst, port, "");
        chosen(&p, listener, pool);
        assert_eq!(p["match"]["destination_prefix"], prefix);
        assert_eq!(p["match"]["source_prefix"], source);
        assert_eq!(p["match"]["exact_port"], exact);
    }
}

#[test]
fn disabled_specific_listener_does_not_assume_delivery_through_wildcard() {
    let state = format!(
        "{BASE}{}{}",
        service("all", "any:any", "blue", ""),
        service("specific", VIP, "green", "disabled")
    );
    let p = trace(&state, "203.0.113.1", "198.51.100.80", 443, "");
    assert_eq!(p["outcome"], "DISABLED");
    assert_eq!(p["virtual"], "/Common/specific");
    assert!(p["pool"].is_null() && !p["warnings"].as_array().unwrap().is_empty());
    chosen(
        &trace(&state, "203.0.113.1", "198.51.100.80", 8443, ""),
        "all",
        "blue",
    );
}

#[test]
fn invalid_masks_and_incomplete_filters_cannot_hide_an_unresolved_competitor() {
    let fallback = service("fallback", "any:any", "blue", "");
    for (dst, scope) in [
        ("198.51.100.0:443", "mask 255.0.255.0"),
        (VIP, "source 203.0.113.0/33"),
        (VIP, "vlans-enabled vlans-disabled vlans { /Common/outer }"),
        (VIP, "vlans { /Common/outer }"),
        (VIP, "vlans none vlans-enabled"),
    ] {
        let candidate = service("unclear", dst, "green", scope);
        let p = trace(
            &format!("{BASE}{fallback}{candidate}"),
            "203.0.113.1",
            "198.51.100.80",
            443,
            "/Common/inner",
        );
        assert_eq!(p["outcome"], "AMBIGUOUS", "{scope}: {p}");
        assert!(p["virtual"].is_null());
        assert_eq!(p["unresolved_count"], 1);
    }
}

#[test]
fn ingress_specific_change_restores_the_previous_modeled_request_path() {
    let base = format!(
        "{BASE}{}{}",
        service("outside", VIP, "blue", OUTER),
        service("inside", VIP, "green", EXCLUDE)
    );
    let change = "modify ltm virtual inside pool blue";
    for (vlan, original, status) in [
        ("/Common/outer", "blue", "UNCHANGED"),
        ("/Common/inner", "green", "CHANGED"),
    ] {
        let q = request("203.0.113.1", "198.51.100.80", 443, vlan);
        let r = verify_with_flow(
            "transaction",
            &base,
            change,
            "",
            TARGET,
            0,
            Some("modify ltm virtual inside pool green"),
            true,
            Some(&q),
        );
        assert_eq!(r["rollback_gate"]["verified"], true, "{}", r["findings"]);
        let flow = &r["flow"];
        assert_eq!(flow["status"], status, "{flow}");
        assert_eq!(flow["before"]["pool"], format!("/Common/{original}"));
        assert_eq!(flow["after"]["pool"], "/Common/blue");
        assert_eq!(flow["rollback"]["matches_modeled_path"], true);
        assert_eq!(flow["rollback"]["trace"], flow["before"]);
    }
}

#[test]
fn a_clean_baseline_cannot_hide_an_unchecked_candidate() {
    let base = format!("{BASE}{}", service("store", VIP, "blue", ""));
    let q = request("203.0.113.2", "198.51.100.80", 443, "");
    let audit = verify_with_flow("audit", &base, "", "", TARGET, 0, None, true, Some(&q));
    assert_eq!(audit["flow"]["status"], "BASELINE");
    assert_eq!(audit["flow"]["review"], false);
    for (mode, change) in [
        ("merge", service("collision", VIP, "green", "")),
        (
            "transaction",
            "modify ltm virtual store pool green\ndelete ltm pool absent".to_owned(),
        ),
        (
            "transaction",
            "create cli transaction\nmodify ltm virtual store pool green\ndelete cli transaction"
                .to_owned(),
        ),
    ] {
        let original = verify_config(mode, &base, &change, "", TARGET, 0, None, true);
        let report = verify_with_flow(mode, &base, &change, "", TARGET, 0, None, true, Some(&q));
        let flow = &report["flow"];
        chosen(&flow["before"], "store", "blue");
        assert_eq!(flow["before"]["warnings"], json!([]));
        assert_eq!(flow["status"], "NOT_RUN");
        assert!(flow["after"].is_null() && flow["pool_changed"].is_null());
        assert_eq!(flow["review"], true);
        assert_eq!(report["status"], original["status"]);
        assert_eq!(report["rollback_gate"], original["rollback_gate"]);
        assert_eq!(
            report["change_report"]["decision"],
            original["change_report"]["decision"]
        );
        assert_eq!(report["findings"], original["findings"]);
    }
}

#[test]
fn source_precedence_over_an_exact_service_is_flagged_in_either_enumeration_order() {
    let q = request("203.0.113.25", "198.51.100.80", 443, "");
    // The model indexes by name. Reverse both names and declaration order.
    for (narrow, exact) in [("a", "z"), ("z", "a")] {
        let wildcard = service(
            narrow,
            "198.51.100.80:any",
            "green",
            "source 203.0.113.0/25",
        );
        let broad = service(exact, VIP, "blue", "source 203.0.113.0/24");
        let listeners = if narrow == "a" {
            format!("{wildcard}{broad}")
        } else {
            format!("{broad}{wildcard}")
        };
        let base = format!("{BASE}{listeners}");
        let r = verify_with_flow("audit", &base, "", "", TARGET, 0, None, true, Some(&q));
        let path = &r["flow"]["before"];
        chosen(path, narrow, "green");
        assert_eq!(path["match"]["source_prefix"], 25);
        assert_eq!(path["match"]["exact_port"], false);
        assert_eq!(path["matching_listeners"], 2);
        assert_eq!(path["warnings"].as_array().unwrap().len(), 1);
        assert!(path["warnings"][0]
            .as_str()
            .unwrap()
            .contains("over an exact service port"));
        assert_eq!(r["flow"]["review"], true);

        // An equal source scope resolves by port. An exact port on a less
        // specific destination does not compete at the selected prefix.
        let equal = format!("{BASE}{broad}{}", wildcard.replace("/25", "/24"));
        let tied = trace(&equal, "203.0.113.25", "198.51.100.80", 443, "");
        chosen(&tied, exact, "blue");
        assert_eq!(tied["warnings"], json!([]));
        let wide = format!(
            "{BASE}{wildcard}{}",
            broad.replace("198.51.100.80:443", "any:443")
        );
        let separate = trace(&wide, "203.0.113.25", "198.51.100.80", 443, "");
        chosen(&separate, narrow, "green");
        assert_eq!(separate["warnings"], json!([]));
    }
}

fn issue<'a>(report: &'a Value, code: &str) -> Option<&'a Value> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == code)
}

fn native_rejection(report: &Value, code: &str, id: &str) {
    blocked(report, code);
    assert_eq!(report["status"], "FAIL");
    assert_eq!(report["native_verified"], false);
    let finding = issue(report, code).unwrap();
    assert_eq!(finding["level"], "FAIL");
    assert_eq!(finding["f5_reference"]["message_id"], id);
}

#[test]
fn route_domain_qualified_source_cannot_hide_noncanonical_host_bits() {
    let other = service("other", "198.51.100.80:8443", "blue", "");
    let base = format!("{BASE}{other}");
    let bad = service("new", VIP, "green", "source 203.0.113.3%0/24");
    let report = verify_config("merge", &base, &bad, "", TARGET, 0, None, true);
    native_rejection(&report, "SOURCE_HOST_BITS", "0107166e");
    assert!(issue(&report, "LISTENER_CONFLICT").is_none());
    let q = request("203.0.113.1", "198.51.100.80", 8443, "");
    let trace = verify_with_flow("merge", &base, &bad, "", TARGET, 0, None, true, Some(&q));
    assert_eq!(trace["flow"]["status"], "NOT_RUN");
    assert_eq!(trace["flow"]["review"], true);
    for good in [
        bad.replace(".3%0/24", ".0%0/24"),
        bad.replace("%0/24", "%0/32"),
    ] {
        let ok = verify_config("merge", &base, &good, "", TARGET, 0, None, true);
        assert_eq!(ok["status"], "PASS", "{}", ok["findings"]);
        assert_eq!(ok["rollback_gate"]["verified"], true);
    }
    let old = verify_config("merge", &base, &bad, "", "17.5.1.5", 0, None, true);
    assert!(issue(&old, "SOURCE_HOST_BITS").is_none());
}

#[test]
fn duplicate_networks_and_wildcards_conflict_only_with_the_same_mask_and_scope() {
    for (addr, mask) in [
        ("0.0.0.0:443", "mask 0.0.0.0"),
        ("198.51.100.0:443", "mask 255.255.255.0"),
    ] {
        let a = service("one", addr, "blue", mask);
        let b = service("two", addr, "green", mask);
        for (first, second) in [(&a, &b), (&b, &a)] {
            let base = format!("{BASE}{first}");
            let r = verify_config("merge", &base, second, "", TARGET, 0, None, true);
            native_rejection(&r, "LISTENER_CONFLICT", "01070333");
            let old = verify_config("merge", &base, second, "", "17.5.1.5", 0, None, true);
            assert!(issue(&old, "LISTENER_CONFLICT").is_none());
        }
        let base = format!("{BASE}{a}");
        for other in [
            b.replace(":443", ":8443"),
            b.replace(mask, "mask 255.255.255.128"),
            b.replace(mask, "mask 255.0.255.0"),
            b.replace(mask, &format!("{mask} source 203.0.113.0/24")),
        ] {
            let r = verify_config("merge", &base, &other, "", TARGET, 0, None, true);
            assert!(issue(&r, "LISTENER_CONFLICT").is_none(), "{other}");
            assert_eq!(r["status"], "REVIEW", "{}", r["findings"]);
        }
    }
}

#[test]
fn changing_only_the_destination_or_mask_rechecks_network_alignment() {
    let base = format!(
        "{BASE}{}",
        service("site", "198.51.100.0:443", "blue", "mask 255.255.255.0")
    );
    for (mode, input) in [
        (
            "merge",
            "ltm virtual /Common/site { destination /Common/198.51.100.92:443 }",
        ),
        (
            "transaction",
            "modify ltm virtual site destination 198.51.100.92:443",
        ),
    ] {
        let r = verify_config(mode, &base, input, "", TARGET, 0, None, true);
        native_rejection(&r, "DESTINATION_HOST_BITS", "01070348");
    }
    let base = format!("{BASE}{}", service("site", VIP, "blue", ""));
    let mask = "ltm virtual /Common/site { mask 255.255.255.0 }";
    native_rejection(
        &verify_config("merge", &base, mask, "", TARGET, 0, None, true),
        "DESTINATION_HOST_BITS",
        "01070348",
    );
    let old = verify_config("merge", &base, mask, "", "17.5.1.5", 0, None, true);
    assert!(issue(&old, "DESTINATION_HOST_BITS").is_none());
}

#[test]
fn identical_vlan_exclusions_and_unrestricted_competitors_block_the_same_binding() {
    for scope in [EXCLUDE, "", "vlans { /Common/outer }"] {
        let a = service("left", VIP, "blue", scope);
        let b = service("right", VIP, "green", EXCLUDE);
        for (first, second) in [(&a, &b), (&b, &a)] {
            let base = format!("{BASE}{first}");
            native_rejection(
                &verify_config("merge", &base, second, "", TARGET, 0, None, true),
                "LISTENER_CONFLICT",
                "01070333",
            );
            let old = verify_config("merge", &base, second, "", "17.5.1.5", 0, None, true);
            assert!(issue(&old, "LISTENER_CONFLICT").is_none());
        }
    }
    let base = format!("{BASE}{}", service("left", VIP, "blue", EXCLUDE));
    for scope in [
        EXCLUDE.replace("outer", "inner"),
        format!("{EXCLUDE} source 203.0.113.0/25"),
    ] {
        let r = verify_config(
            "merge",
            &base,
            &service("right", VIP, "green", &scope),
            "",
            TARGET,
            0,
            None,
            true,
        );
        assert_eq!(r["status"], "REVIEW", "{}", r["findings"]);
        assert!(issue(&r, "LISTENER_CONFLICT").is_none());
    }
}
