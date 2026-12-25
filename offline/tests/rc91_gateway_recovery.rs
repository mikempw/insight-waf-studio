//! Only removal of the synthetic declaration graph is modeled. Neither a
//! successful inverse nor the static subnet establishes a live forwarding path.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname route-test.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const CHANGE:&str="net vlan /Common/client_net { tag 182 }
net vlan /Common/origin_net { tag 183 }
net self /Common/client_local { address 192.0.2.9/24 vlan /Common/client_net allow-service none }
net self /Common/origin_local { address 198.51.100.4/24 vlan /Common/origin_net allow-service none }
net route /Common/servers { network 203.0.113.0/24 gw 198.51.100.0 }
ltm node /Common/first { address 203.0.113.23 }
ltm node /Common/second { address 203.0.113.62 }
ltm pool /Common/backend { members { /Common/first:8080 { address 203.0.113.23 } /Common/second:8080 { address 203.0.113.62 } } monitor /Common/http }
ltm virtual /Common/application { destination /Common/192.0.2.39:80 source 192.0.2.0/24 ip-protocol tcp pool /Common/backend profiles { /Common/tcp { } /Common/http { } } source-address-translation { type automap } vlans { /Common/client_net } vlans-enabled }
";
fn run(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", "17.5.1.6", 0, undo, true)
}
fn implicit() -> String {
    CHANGE
        .replace("gw 198.51.100.0", "gw 198.51.100.22")
        .replace("39:80", "39:8181")
        .replace(":8080", ":9080")
        .replacen("allow-service none", "", 1)
}
fn ipv6() -> String {
    CHANGE
        .replace("192.0.2.", "2001:db8:1::")
        .replace("198.51.100.", "2001:db8:2::")
        .replace("203.0.113.", "2001:db8:3::")
        .replace("/24", "/64")
        .replace("39:80", "39.80")
        .replace("::0", "::")
}
#[test]
fn restored_objects_still_carry_a_traffic_block() {
    for (change, code) in [
        (CHANGE.to_string(), "UNRESOLVED"),
        (
            CHANGE.replace("gw 198.51.100.0", "gw 198.51.100.255"),
            "UNRESOLVED",
        ),
        (ipv6(), "UNRESOLVED"),
        (implicit(), "SELF_SERVICE_SCOPE"),
        (
            implicit().replace("allow-service none", ""),
            "SELF_SERVICE_SCOPE",
        ),
    ] {
        let generated = run(BASE, &change, None);
        assert_eq!(generated["status"], "PASS", "{}", generated["findings"]);
        let script = generated["generated_rollback"]["script"].as_str().unwrap();
        let steps: Vec<_> = script.lines().collect();
        assert_eq!(steps.len(), 9);
        for tx in [&generated, &run(BASE, &change, Some(script))] {
            assert_eq!(tx["rollback_gate"]["verified"], true);
            assert_eq!(tx["change_report"]["decision"], "BLOCK");
            assert_eq!(tx["native_verified"], false);
            assert_eq!(tx["generated_rollback"]["native_verified"], false);
            assert!(tx["change_report"]["factors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == code && f["points"] == 80));
        }
        for i in 0..steps.len() {
            let mut bad = steps.clone();
            let step = bad.remove(i);
            let omitted = run(BASE, &change, Some(&bad.join("\n")));
            assert_eq!(omitted["status"], "FAIL");
            assert_eq!(omitted["rollback_gate"]["verified"], false);
            if step == "delete net self /Common/origin_local" {
                bad.insert(0, step);
                let early = run(BASE, &change, Some(&bad.join("\n")));
                assert_eq!(early["status"], "FAIL");
                assert!(early["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["code"] == "ROUTE_DELETE_ORDER"));
            }
        }
    }
}
#[test]
fn no_shortcut_for_incomplete_or_ambiguous_routes() {
    for change in [
        CHANGE.replace("allow-service none", "allow-service all"),
        CHANGE.replace("allow-service none", ""),
        CHANGE.replace("gw 198.51.100.0", "gw 198.51.100.4"),
        CHANGE.replace("gw 198.51.100.0", "gw 198.51.100.0%2"),
        CHANGE.replace("gw 198.51.100.0", "gw 192.0.2.0"),
        CHANGE.replace("gw 198.51.100.0", "gw 198.18.12.8"),
        CHANGE.replace("origin_net allow-service", "client_net allow-service"),
        CHANGE.replace("tag 183", "tag 182"),
        CHANGE.replace("vlans-enabled", "vlans-disabled"),
        CHANGE.replace("type automap", "type none"),
        CHANGE.replace("203.0.113.62", "203.0.113.23"),
        CHANGE.replace("monitor /Common/http", "monitor /Common/https"),
        CHANGE.replace("gw 198.51.100.0", "gw 198.51.100.0 gw 198.51.100.0"),
        CHANGE.to_owned() + "net vlan /Common/extra { tag 981 }\n",
        ipv6().replace("/64", "/80"),
        ipv6().replace("gw 2001:db8:2::", "gw 198.51.100.0"),
        implicit().replace("allow-service none", "allow-service custom"),
        implicit().replace("gw 198.51.100.22", "gw 198.51.100.255"),
        implicit().replace("type automap", "type unknown"),
    ] {
        let result = run(BASE, &change, None);
        assert_ne!(result["status"], "PASS", "{change}");
        assert_eq!(result["rollback_gate"]["verified"], false);
    }
    for data in [CHANGE, &implicit(), &ipv6()] {
        let old = verify_config("merge", BASE, data, "", "17.5.1.5", 0, None, true);
        assert_ne!(old["status"], "PASS");
        let base = format!("{BASE}{}\n", data.lines().next().unwrap());
        assert_ne!(run(&base, data, None)["status"], "PASS");
    }
}
