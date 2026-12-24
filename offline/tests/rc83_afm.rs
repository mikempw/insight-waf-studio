use bigip_offline::verify_config;

const BASE: &str =
    "sys global-settings { hostname lab.example.invalid }\nsys provision afm { level nominal }\n";
const LIST:&str="security firewall rule-list /Common/filter { rules { allow { action accept ip-protocol tcp } } }\n";
const POLICY: &str =
    "security firewall policy /Common/guard { rules { group { rule-list /Common/filter } } }\n";
const VS:&str="ltm virtual /Common/front { destination /Common/192.0.2.42:8443 ip-protocol tcp profiles { /Common/tcp { } } fw-enforced-policy /Common/guard }\n";
fn check(base: &str, text: &str, undo: Option<&str>) -> serde_json::Value {
    verify_config("merge", base, text, "", "17.5.1.6", 0, undo, true)
}
#[test]
fn ordered_afm_rollback() {
    for mode in ["enforced", "staged"] {
        let input = format!("{LIST}{POLICY}{VS}").replace("enforced", mode);
        let r = check(BASE, &input, None);
        assert_eq!(r["status"], "PASS", "{r}");
        assert_eq!(r["native_verified"], false);
        assert_eq!(r["rollback_gate"]["verified"], true);
        let script = r["generated_rollback"]["script"].as_str().unwrap();
        assert!(
            script.find("delete ltm virtual").unwrap()
                < script.find("delete security firewall policy").unwrap()
        );
        assert!(
            script.find("delete security firewall policy").unwrap()
                < script.find("delete security firewall rule-list").unwrap()
        );
        let reversed = script.lines().rev().collect::<Vec<_>>().join("\n");
        assert_ne!(
            check(BASE, &input, Some(&reversed))["rollback_gate"]["verified"],
            true
        );
    }
}
#[test]
fn unsupported_firewall_cases_stay_blocked() {
    let input = format!("{LIST}{POLICY}{VS}");
    for change in [
        input.replace("accept", "reject"),
        input.replace("accept", "accept log yes"),
        input.replace("ip-protocol tcp }", "ip-protocol udp }"),
        format!("{POLICY}{LIST}{VS}"),
        format!("{POLICY}{VS}"),
        input.replace("allow {", "allow { action drop "),
        input.replace("fw-enforced", "fw-staged-policy /Common/guard fw-enforced"),
    ] {
        assert_ne!(check(BASE, &change, None)["status"], "PASS", "{change}");
    }
    for base in [
        "sys global-settings { hostname lab.example.invalid }\n",
        &BASE.replace("nominal", "none"),
    ] {
        assert_ne!(check(base, &input, None)["status"], "PASS");
    }
}

#[test]
fn only_disjoint_pairs_qualify() {
    let pair = format!("{LIST}{POLICY}{VS}")
        .replace("allow {", "deny { action drop ip-protocol udp } allow {");
    assert_eq!(check(BASE, &pair, None)["status"], "PASS");
    for input in [
        pair.replace("udp", "tcp"),
        pair.replace("deny", "allow"),
        pair.replace("drop", "accept"),
        pair.replace("udp", "icmp"),
    ] {
        assert_ne!(check(BASE, &input, None)["status"], "PASS");
    }
}
