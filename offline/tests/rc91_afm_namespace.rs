// These tests vary only the synthetic inventory. They cannot establish
// live provisioning, policy enforcement, or appliance rollback.
use bigip_offline::verify_config;
use serde_json::Value;

const LIST:&str="security firewall rule-list /Common/acls { rules { request { action accept ip-protocol tcp } } }\n";
const POLICY: &str =
    "security firewall policy /Common/corporate { rules { front { rule-list /Common/acls } } }\n";
const REMOVE_LIST: &str = "delete security firewall rule-list /Common/acls";
const REMOVE_POLICY: &str = "delete security firewall policy /Common/corporate";

fn base(module: &str) -> String {
    format!("sys global-settings {{ hostname lab.example.invalid }}\nsys provision {module} {{ level nominal }}\nsys provision ltm {{ level nominal }}\n")
}

fn check(base: &str, change: &str, undo: Option<&str>) -> Value {
    let tx = verify_config("merge", base, change, "", "17.5.1.6", 0, undo, true);
    assert_eq!(tx["native_verified"], false);
    assert_eq!(tx["rollback_gate"]["required"], true);
    tx
}

#[test]
fn accepted_declarations_dont_establish_a_usable_namespace() {
    for module in ["asm", "apm"] {
        for provision in [
            "",
            "sys provision afm { level none }\n",
            "sys provision afm { level minimum }\n",
        ] {
            let input = format!("{}{provision}", base(module));
            let change = format!("{LIST}{POLICY}");
            let both = format!("{REMOVE_POLICY}\n{REMOVE_LIST}");
            for (text, manual) in [(LIST, REMOVE_LIST), (change.as_str(), both.as_str())] {
                for supplied in [None, Some(manual)] {
                    let tx = check(&input, text, supplied);
                    assert_ne!(tx["status"], "PASS");
                    assert_eq!(tx["rollback_gate"]["verified"], false);
                    let messages = tx["findings"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter(|f| f["code"] == "OPAQUE")
                        .collect::<Vec<_>>();
                    assert_eq!(messages.len(), text.lines().count());
                    for finding in messages {
                        assert_eq!(finding["level"], "REVIEW");
                        let msg = finding["message"].as_str().unwrap();
                        assert!(
                            msg.contains("AFM provisioning")
                                && msg.contains("TMSH")
                                && msg.contains("object visibility")
                                && msg.contains("rollback")
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn nominal_inventory_allows_simple_new_objects_only_in_dependency_order() {
    for module in ["asm", "apm"] {
        let inventory = format!("{}sys provision afm {{ level nominal }}\n", base(module));
        for proto in ["tcp", "udp", "icmp"] {
            for action in ["accept", "drop"] {
                let change = format!("{LIST}{POLICY}")
                    .replace("tcp", proto)
                    .replace("accept", action);
                let tx = check(&inventory, &change, None);
                assert_eq!(tx["status"], "PASS");
                assert_eq!(tx["rollback_gate"]["verified"], true);
                let undo = tx["generated_rollback"]["script"].as_str().unwrap();
                assert_eq!(undo.trim_end(), format!("{REMOVE_POLICY}\n{REMOVE_LIST}"));
                assert_eq!(
                    check(&inventory, &change, Some(undo))["manual_rollback"]["matches_baseline"],
                    true
                );
                let premature = format!("{REMOVE_LIST}\n{REMOVE_POLICY}");
                for invalid in [REMOVE_LIST, REMOVE_POLICY, &premature] {
                    assert_eq!(
                        check(&inventory, &change, Some(invalid))["rollback_gate"]["verified"],
                        false
                    );
                }
            }
        }
    }
}

#[test]
fn unsupported_body_and_other_families_do_not_get_provisioning_guidance() {
    let blank = base("asm");
    let provisioned = format!("{blank}sys provision afm {{ level nominal }}\n");
    for (input, text) in [
        (&provisioned, LIST.replace("accept", "accept log yes")),
        (
            &blank,
            "security firewall address-list /Common/unrelated { }".to_owned(),
        ),
    ] {
        let tx = check(input, &text, None);
        assert_ne!(tx["status"], "PASS");
        assert_eq!(tx["rollback_gate"]["verified"], false);
        assert!(tx["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "OPAQUE"
                && f["message"]
                    == "Object is indexed only. Its body requires separate validation."));
    }
}
