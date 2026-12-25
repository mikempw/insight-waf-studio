//! Renamed listeners and priority pools. Tests exercise the configured
//! dependency graph and never infer availability from an accepted declaration.
use bigip_offline::verify_config;
use serde_json::Value;
const TARGET: &str = "17.5.1.6";
const BASE: &str =
    "sys global-settings { hostname lab.example.invalid }\nsys provision ltm { level nominal }\n";
const VIP4: &str = "198.51.100.91:8080";
const VIP6: &str = "2001:db8:1::91.8080";
const NET4: &str = "192.0.2.0/29";
const NET6: &str = "2001:db8:2::/64";
const UNDO:&str="delete ltm virtual /Common/site_front\ndelete ltm pool /Common/site_origin\ndelete ltm node /Common/site_b\ndelete ltm node /Common/site_a\n";
const BACK4: [&str; 2] = ["192.0.2.22", "192.0.2.23"];
const BACK6: [&str; 2] = ["2001:db8:3::22", "2001:db8:3::23"];
fn service(mode: &str, destination: &str, source: &str, [a, b]: [&str; 2]) -> String {
    let fields=format!("destination /Common/{destination} source {source} ip-protocol tcp pool /Common/site_origin");
    let profiles = "/Common/tcp { context all } /Common/http { context all }";
    if mode == "transaction" {
        format!("create ltm node /Common/site_a address {a}
create ltm node /Common/site_b address {b}
create ltm pool /Common/site_origin min-active-members 1 members add {{ /Common/site_a:8443 {{ priority-group 10 }} /Common/site_b:8443 {{ priority-group 5 }} }} monitor /Common/http
create ltm virtual /Common/site_front {fields} profiles add {{ {profiles} }} source-address-translation {{ type automap }}
")
    } else {
        format!("ltm node /Common/site_a {{ address {a} }}
ltm node /Common/site_b {{ address {b} }}
ltm pool /Common/site_origin {{ min-active-members 1 members {{ /Common/site_a:8443 {{ address {a} priority-group 10 }} /Common/site_b:8443 {{ address {b} priority-group 5 }} }} monitor /Common/http }}
ltm virtual /Common/site_front {{ {fields} profiles {{ {profiles} }} source-address-translation {{ type automap }} }}
")
    }
}
fn check(mode: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config(mode, BASE, change, "", TARGET, 0, undo, true)
}
fn finding<'a>(report: &'a Value, code: &str) -> Option<&'a Value> {
    report["findings"]
        .as_array()?
        .iter()
        .find(|f| f["code"] == code)
}

#[test]
fn same_family_needs_complete_recovery() {
    for mode in ["transaction", "merge"] {
        for (vip, source, nodes) in [(VIP4, NET4, BACK4), (VIP6, NET6, BACK6)] {
            let change = service(mode, vip, source, nodes);
            for undo in [None, Some(UNDO)] {
                let r = check(mode, &change, undo);
                assert_eq!(r["status"], "PASS", "{r}");
                assert_eq!(r["rollback_gate"]["verified"], true);
                assert_eq!(r["native_verified"], false);
            }
            let wrong = check(
                mode,
                &change,
                Some(UNDO.split("delete ltm node /Common/site_a").next().unwrap()),
            );
            assert_ne!(wrong["status"], "PASS");
            assert_eq!(wrong["rollback_gate"]["verified"], false);
        }
    }
}

#[test]
fn mixed_priority_pools_and_opposite_family_standby_members_need_connectivity_review() {
    for mode in ["transaction", "merge"] {
        for (vip, source, nodes) in [
            (VIP4, NET4, BACK6),
            (VIP6, NET6, BACK4),
            (VIP4, NET4, [BACK4[0], BACK6[1]]),
            (VIP6, NET6, [BACK6[0], BACK4[1]]),
        ] {
            let change = service(mode, vip, source, nodes);
            let r = check(mode, &change, None);
            assert_eq!(r["status"], "REVIEW", "{r}");
            assert!(finding(&r, "POOL_ADDRESS_FAMILY").is_some(), "{r}");
            assert_eq!(r["rollback_gate"]["verified"], false);
            assert!(finding(&r, "SNAT_FAMILY").is_none());
        }
    }
}

#[test]
fn source_family_and_domain_are_checked_against_the_effective_destination() {
    for (vip, net, nodes, other) in [(VIP4, NET4, BACK4, NET6), (VIP6, NET6, BACK6, NET4)] {
        let base = service("merge", vip, net, nodes);
        for mode in ["merge", "transaction"] {
            for wrong in [other.to_owned(), net.replace('/', "%9/")] {
                let patch = if mode == "merge" {
                    format!("ltm virtual /Common/site_front {{ source {wrong} }}")
                } else {
                    format!("modify ltm virtual /Common/site_front source {wrong}")
                };
                let r = verify_config(mode, &base, &patch, "", TARGET, 0, None, true);
                assert_ne!(r["forward_status"], "PASS", "{r}");
                assert_ne!(r["rollback_gate"]["verified"], true);
            }
        }
    }
}

#[test]
fn require_a_prefix_and_clear_host_bits_across_both_address_widths() {
    for mode in ["transaction", "merge"] {
        for (vip, net, host, nodes, prefix, width) in [
            (VIP4, "192.0.2.0", "192.0.2.4", BACK4, 29, 32),
            (VIP6, "2001:db8:2::", "2001:db8:2::4", BACK6, 64, 128),
        ] {
            for suffix in ["", "%0"] {
                for good in [
                    format!("{net}{suffix}/{prefix}"),
                    format!("{host}{suffix}/{width}"),
                    format!("{host}{suffix}/{}", width - 1),
                ] {
                    let report = check(mode, &service(mode, vip, &good, nodes), Some(UNDO));
                    assert_eq!(report["status"], "PASS", "{report}");
                    assert_eq!(report["rollback_gate"]["verified"], true);
                }
                for (source, code) in [
                    (format!("{host}{suffix}/{prefix}"), "SOURCE_HOST_BITS"),
                    (format!("{host}{suffix}/0"), "SOURCE_HOST_BITS"),
                    (format!("{host}{suffix}"), "SOURCE_LENGTH"),
                    (format!("{net}{suffix}"), "SOURCE_LENGTH"),
                ] {
                    let report = check(mode, &service(mode, vip, &source, nodes), Some(UNDO));
                    assert!(finding(&report, code).is_some(), "{source} {report}");
                    assert_eq!(report["forward_status"], "FAIL");
                    assert_ne!(report["rollback_gate"]["verified"], true);
                }
            }
            for (source, code) in [
                (format!("{net}/{}", width + 1), "SOURCE_PREFIX"),
                (format!("{net}/+{prefix}"), "SOURCE_SYNTAX"),
                (format!("{net}%+0/{prefix}"), "SOURCE_SYNTAX"),
            ] {
                let report = check(mode, &service(mode, vip, &source, nodes), None);
                assert!(finding(&report, code).is_some(), "{source} {report}");
                assert_ne!(report["status"], "PASS");
                assert_ne!(report["rollback_gate"]["verified"], true);
            }
        }
    }
}

#[test]
fn ipv6_destination_mask_and_source_edit_checks_use_the_effective_listener() {
    let baseline = service("merge", VIP6, NET6, BACK6);
    for mode in ["transaction", "merge"] {
        for (field, code) in [
            ("mask ffff:ffff:ffff:ffff::", "DESTINATION_HOST_BITS"),
            ("source 2001:db8:2::5/127", "SOURCE_HOST_BITS"),
            ("source 2001:db8:2::1", "SOURCE_LENGTH"),
        ] {
            let patch = if mode == "merge" {
                format!("ltm virtual /Common/site_front {{ {field} }}")
            } else {
                format!("modify ltm virtual /Common/site_front {field}")
            };
            let report = verify_config(mode, &baseline, &patch, "", TARGET, 0, None, true);
            assert!(finding(&report, code).is_some(), "{report}");
            assert_eq!(report["forward_status"], "FAIL");
            assert_ne!(report["rollback_gate"]["verified"], true);
            let historical = verify_config(mode, &baseline, &patch, "", "17.5.1.5", 0, None, true);
            assert!(finding(&historical, code).is_none(), "{historical}");
        }
    }
    let uncertain =
        service("merge", VIP6, NET6, BACK6).replace(" source ", " mask ffff::ffff:0 source ");
    let report = check("merge", &uncertain, None);
    assert!(finding(&report, "LISTENER_MASK").is_some());
    assert!(finding(&report, "DESTINATION_HOST_BITS").is_none());
}

#[test]
fn do_not_treat_noncanonical_route_domains_or_wildcards_as_all_sources() {
    for (vip, net, backend, wildcard, signed) in [
        (VIP4, NET4, BACK4, "any/24", "198.51.100.91%+0:8080"),
        (VIP6, NET6, BACK6, "any6/64", "2001:db8:1::91%+0.8080"),
    ] {
        for (proposal, code) in [
            (service("merge", signed, net, backend), "DESTINATION_SYNTAX"),
            (service("merge", vip, wildcard, backend), "SOURCE_SYNTAX"),
        ] {
            let report = check("merge", &proposal, None);
            assert!(finding(&report, code).is_some(), "{report}");
            assert_ne!(report["status"], "PASS");
            assert_ne!(report["rollback_gate"]["verified"], true);
        }
    }
}

#[test]
fn adding_a_standby_member_rechecks_the_existing_listener() {
    let base = service("merge", VIP6, NET6, BACK6);
    let change = "create ltm node /Common/site_c address 192.0.2.55
modify ltm pool /Common/site_origin members add { /Common/site_c:8443 { priority-group 1 } }";
    let report = verify_config("transaction", &base, change, "", TARGET, 0, None, true);
    let caution = finding(&report, "POOL_ADDRESS_FAMILY").unwrap();
    assert_eq!(caution["object"], "ltm virtual /Common/site_front");
    assert_eq!(report["status"], "REVIEW");
    assert_ne!(report["rollback_gate"]["verified"], true);
    let same = change.replace("192.0.2.55", "2001:db8:3::55");
    let control = verify_config("transaction", &base, &same, "", TARGET, 0, None, true);
    assert!(finding(&control, "POOL_ADDRESS_FAMILY").is_none());
    assert_eq!(control["status"], "PASS", "{control}");
}

#[test]
fn only_complete_new_priority_pairs_get_an_inverse_with_a_traffic_hold() {
    let base = format!("{BASE}sys provision asm {{ level nominal }}\n");
    for (vip, source, back) in [
        ("192.0.2.3:80", NET4, [BACK4[0], BACK6[1]]),
        ("2001:db8:2::3.80", NET6, BACK4),
    ] {
        let change = service("merge", vip, source, back);
        let run = |c: &str, script: Option<&str>| {
            verify_config("merge", &base, c, "", TARGET, 0, script, true)
        };
        let r = run(&change, None);
        assert_eq!(r["status"], "PASS", "{r}");
        assert_eq!(r["change_report"]["decision"], "BLOCK");
        assert_eq!(
            r["change_report"]["factors"][0]["code"],
            "POOL_ADDRESS_FAMILY"
        );
        assert_eq!(r["rollback_gate"]["verified"], true);
        assert_eq!(r["native_verified"], false);
        for line in UNDO.lines() {
            assert_eq!(
                run(&change, Some(&UNDO.replace(line, "")))["rollback_gate"]["verified"],
                false
            );
        }
        for bad in [
            change.replace("site_b:8443", "site_b:8444"),
            change.replace("monitor /Common/http", "monitor /Common/tcp"),
            change.replace("priority-group 5", "priority-group 0"),
            change.replace("site_b:8443", "site_a:8443"),
        ] {
            assert_ne!(run(&bad, None)["status"], "PASS");
        }
    }
}
