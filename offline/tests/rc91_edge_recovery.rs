//! A structural check is still blocked when AFM or GTM cannot be confirmed.
//! A premature delete is a rollback error even if later commands would
//! remove the remaining consumers and yield the same set of object names.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys provision ltm { level nominal }\nsys provision asm { level nominal }\n";
const DNS: &str = "ltm profile dns /Common/search_profile { defaults-from /Common/dns }\n";
const POLICY:&str="security firewall policy /Common/search_filter { rules { allow_tcp { action accept ip-protocol tcp } allow_udp { action accept ip-protocol udp } } }\n";
const UNDO_DNS: &str = "delete ltm profile dns /Common/search_profile";
const UNDO_FILTER: &str = "delete security firewall policy /Common/search_filter";
const UNDO_TCP: &str = "delete ltm virtual /Common/search_tcp";
const UNDO_UDP: &str = "delete ltm virtual /Common/search_udp";

fn inspect(input: &str, inverse: &[&str]) -> Value {
    verify_config(
        "merge",
        BASE,
        input,
        "",
        "17.5.1.6",
        0,
        Some(&inverse.join("\n")),
        true,
    )
}
fn assert_blocked_at(report: &Value, command: &str) {
    assert_eq!(report["forward_status"], "REVIEW", "{report}");
    assert_eq!(report["status"], "FAIL", "{report}");
    assert_eq!(report["manual_rollback"]["matches_baseline"], false);
    assert_eq!(report["rollback_gate"]["verified"], false);
    assert!(
        report["manual_rollback"]["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|step| step["status"] == "FAILED"
                && step["object"] == command.strip_prefix("delete ").unwrap()),
        "{report}"
    );
}

#[test]
fn both_query_transports_must_release_the_shared_policy_and_profile() {
    for mode in ["fw-enforced-policy", "fw-staged-policy"] {
        let mut service = format!("{POLICY}{DNS}");
        for proto in ["tcp", "udp"] {
            service.push_str(&format!("ltm virtual /Common/search_{proto} {{ destination /Common/203.0.113.242:53 ip-protocol {proto} {mode} /Common/search_filter profiles {{ /Common/{proto} {{ }} /Common/search_profile {{ }} }} }}\n"));
        }
        for (first, second) in [(UNDO_TCP, UNDO_UDP), (UNDO_UDP, UNDO_TCP)] {
            let correct = inspect(&service, &[first, second, UNDO_FILTER, UNDO_DNS]);
            assert_eq!(correct["status"], "REVIEW", "{correct}");
            assert_eq!(correct["manual_rollback"]["matches_baseline"], true);
            assert_eq!(correct["rollback_gate"]["verified"], false);
            assert_eq!(correct["native_verified"], false);
            for (early, last) in [(UNDO_DNS, UNDO_FILTER), (UNDO_FILTER, UNDO_DNS)] {
                assert_blocked_at(&inspect(&service, &[early, first, second, last]), early);
                assert_blocked_at(&inspect(&service, &[first, early, second, last]), early);
            }
        }
    }
}

#[test]
fn derived_dns_profile_cannot_lose_its_parent_mid_rehearsal() {
    let change = format!(
        "{DNS}ltm profile dns /Common/search_child {{ defaults-from /Common/search_profile }}\n"
    );
    let child = "delete ltm profile dns /Common/search_child";
    assert_blocked_at(&inspect(&change, &[UNDO_DNS, child]), UNDO_DNS);
    let correct = inspect(&change, &[child, UNDO_DNS]);
    assert_eq!(correct["status"], "REVIEW", "{correct}");
    assert_eq!(correct["manual_rollback"]["matches_baseline"], true);
    assert_eq!(correct["rollback_gate"]["verified"], false);
}

#[test]
fn quoted_or_short_query_reference_cannot_mask_an_early_profile_delete() {
    for name in [
        r#""/Common/search_profile""#,
        "search_profile",
        r#""search_profile""#,
    ] {
        let change = format!("{DNS}ltm virtual /Common/search_udp {{ destination /Common/203.0.113.7:53 ip-protocol udp profiles {{ /Common/udp {{ }} {name} {{ }} }} }}\n");
        assert_blocked_at(&inspect(&change, &[UNDO_DNS, UNDO_UDP]), UNDO_DNS);
    }
}

#[test]
fn unresolved_firewall_paths_do_not_hide_early_removal() {
    for mode in ["fw-enforced-policy", "fw-staged-policy"] {
        for name in [
            r#""/Common/search_filter""#,
            "search_filter",
            r#""search_filter""#,
        ] {
            let change = format!("{POLICY}ltm virtual /Common/search_tcp {{ destination /Common/203.0.113.7:53 ip-protocol tcp {mode} {name} profiles {{ /Common/tcp {{ }} }} }}\n");
            assert_blocked_at(&inspect(&change, &[UNDO_FILTER, UNDO_TCP]), UNDO_FILTER);
            let ordered = inspect(&change, &[UNDO_TCP, UNDO_FILTER]);
            assert_eq!(ordered["status"], "REVIEW");
            assert_eq!(ordered["rollback_gate"]["verified"], false);
        }
    }
}
