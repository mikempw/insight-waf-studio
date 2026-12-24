//! Regression tests for the RC.91 VE merge controls and related synthetic
//! edits. Configuration checks cannot attest to a committed device rollback.
use bigip_offline::verify_config;
use serde_json::Value;

const TARGET: &str = "17.5.1.6";
const VLAN: &str = "asm policy /Common/edge91_waf { }\nnet vlan /Common/vlan { tag 301 }\n";
const SERVICE: &str = "ltm profile server-ssl /Common/edge91_guard_tls { defaults-from /Common/serverssl }
ltm node /Common/edge91_a { address 192.0.2.81 }
ltm node /Common/edge91_b { address 192.0.2.82 }
ltm pool /Common/edge91_pool { members { /Common/edge91_a:8443 { address 192.0.2.81 } /Common/edge91_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }
ltm virtual /Common/edge91_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/edge91_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/edge91_guard_tls { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }
";
const LISTENER: &str = "ltm virtual /Common/shop { destination /Common/198.51.100.44:443 ip-protocol tcp profiles { /Common/tcp { } } }\n";
const UPDATE: &str = "ltm virtual /Common/shop { ip-protocol udp }\n";
const COMMAND: &str = "modify ltm virtual /Common/shop ip-protocol udp\n";

fn profiles() -> [String; 2] {
    ["asm", "apm"].map(|module| format!(
        "sys global-settings {{ hostname lab.example.invalid }}\nsys provision {module} {{ level nominal }}\nsys provision ltm {{ level nominal }}\n"
    ))
}

fn check(mode: &str, base: &str, change: &str, target: &str) -> Value {
    verify_config(mode, base, change, "", target, 0, None, true)
}

fn blocked<'a>(result: &'a Value, code: &str) -> &'a Value {
    assert_eq!(result["status"], "FAIL", "{}", result["findings"]);
    assert_eq!(result["forward_status"], "FAIL");
    assert_eq!(result["native_verified"], false);
    assert_eq!(result["change_report"]["decision"], "BLOCK");
    assert_eq!(result["rollback_gate"]["verified"], false);
    assert_ne!(result["generated_rollback"]["matches_baseline"], true);
    let mut findings = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["code"] == code);
    let issue = findings
        .next()
        .unwrap_or_else(|| panic!("missing {code} in {}", result["findings"]));
    assert!(findings.next().is_none(), "duplicate {code}");
    assert_eq!(issue["level"], "FAIL");
    issue
}

#[test]
fn both_profiles_block_reserved_vlan_and_incompatible_transport_before_undo() {
    let bad_service = SERVICE.replace("ip-protocol tcp", "ip-protocol udp");
    for base in profiles() {
        for (change, code, message) in [
            (VLAN, "RESERVED_VLAN_NAME", "01070088"),
            (bad_service.as_str(), "UDP_TCP_PROFILE", "01070734"),
        ] {
            for (baseline, target) in [
                (base.clone(), TARGET),
                (format!("#TMSH-VERSION: {TARGET}\n{base}"), ""),
            ] {
                let tx = check("merge", &baseline, change, target);
                let finding = blocked(&tx, code);
                assert_eq!(finding["f5_reference"]["message_id"], message);
                assert_eq!(finding["f5_reference"]["target"], TARGET);
                assert_eq!(finding["f5_reference"]["build"], "0.0.25");
                assert_eq!(tx["generated_rollback"]["status"], "NOT_RUN");
                assert!(tx["change_report"]["sha256"]["rollback"].is_null());
            }
        }
    }
}

#[test]
fn inherited_tcp_profile_is_checked_in_merges_and_transactions() {
    for base in profiles() {
        let existing = format!("{base}{LISTENER}");
        for (mode, input) in [("merge", UPDATE), ("transaction", COMMAND)] {
            let tx = check(mode, &existing, input, TARGET);
            let issue = blocked(&tx, "UDP_TCP_PROFILE");
            assert_eq!(issue["object"], "ltm virtual /Common/shop");
        }
        let create = "create ltm virtual /Common/shop destination /Common/198.51.100.44:443 ip-protocol udp profiles add { /Common/tcp { } /Common/http { } }\n";
        blocked(
            &check("transaction", &base, create, TARGET),
            "UDP_TCP_PROFILE",
        );
        let udp = existing
            .replace("ip-protocol tcp", "ip-protocol udp")
            .replace("/Common/tcp", "/Common/udp");
        let change = "ltm virtual /Common/shop { profiles { /Common/tcp { } } }\n";
        blocked(&check("merge", &udp, change, TARGET), "UDP_TCP_PROFILE");
    }
}

#[test]
fn known_good_controls_still_restore_the_modeled_baseline() {
    let vlan = VLAN.replace("/Common/vlan", "/Common/edge91_vlan");
    for base in profiles() {
        for change in [vlan.as_str(), SERVICE, LISTENER] {
            let tx = check("merge", &base, change, TARGET);
            assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
            assert_eq!(tx["rollback_gate"]["verified"], true);
            assert_eq!(tx["generated_rollback"]["matches_baseline"], true);
            assert_eq!(tx["native_verified"], false);
        }
    }
}

#[test]
fn other_releases_do_not_inherit_the_two_target_specific_diagnostics() {
    let bad_service = SERVICE.replace("ip-protocol tcp", "ip-protocol udp");
    for base in profiles() {
        for target in ["17.5.1.5", ""] {
            for (mode, baseline, change) in [
                ("merge", base.clone(), VLAN),
                ("merge", base.clone(), bad_service.as_str()),
                ("merge", format!("{base}{LISTENER}"), UPDATE),
                ("transaction", format!("{base}{LISTENER}"), COMMAND),
            ] {
                let tx = check(mode, &baseline, change, target);
                for issue in tx["findings"].as_array().unwrap() {
                    assert!(!matches!(
                        issue["code"].as_str(),
                        Some("RESERVED_VLAN_NAME" | "UDP_TCP_PROFILE")
                    ));
                }
                assert_eq!(tx["native_verified"], false);
            }
        }
    }
}
