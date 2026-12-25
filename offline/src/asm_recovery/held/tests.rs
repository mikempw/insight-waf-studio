use crate::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname qa-web.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const OFF:&str="ltm node /Common/front_n { address 192.0.2.65 }
ltm pool /Common/front_pool { members { /Common/front_n:8080 { address 192.0.2.65 } } monitor /Common/http }
ltm node /Common/shop_n { address 192.0.2.66 }
ltm pool /Common/shop_pool { members { /Common/shop_n:8080 { address 192.0.2.66 } } monitor /Common/http }
asm policy /Common/shield { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/front_map { controls { asm forwarding } requires { http } rules { store { ordinal 0 conditions { 0 { http-uri path starts-with values { /cart } } } actions { 0 { asm enable policy /Common/shield } 1 { forward select pool /Common/shop_pool } } } rest { ordinal 1 actions { 0 { asm disable } } } } strategy /Common/first-match }
ltm virtual /Common/front_vip { destination /Common/198.51.100.50:80 ip-protocol tcp pool /Common/front_pool profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } } policies { /Common/front_map { } } }
";
const INACTIVE: &str = r#"asm policy /Common/billing_guard { inactive policy-type security blocking-mode enabled policy-builder enabled encoding utf-8 }
ltm policy /Common/billing_control { controls { asm } requires { http } rules { gate { actions { 0 { asm enable policy /Common/billing_guard } } } } strategy /Common/first-match }
ltm node /Common/billing_a { address 192.0.2.22 }
ltm node /Common/billing_b { address 192.0.2.23 }
ltm pool /Common/billing_pool { members { /Common/billing_a:8443 { address 192.0.2.22 } /Common/billing_b:8443 { address 192.0.2.23 } } monitor /Common/https load-balancing-mode round-robin }
ltm virtual /Common/billing { destination /Common/198.51.100.52:80 ip-protocol tcp pool /Common/billing_pool profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } policies { /Common/billing_control { } } security-log-profiles { "/Common/Log illegal requests" } source-address-translation { type automap } }
"#;
fn run(base: &str, proposal: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, proposal, "", "17.5.1.6", 0, undo, true)
}

#[test]
fn reversible_graph_keeps_the_operational_hold() {
    for (input, code) in [(OFF, "ASM_DISABLED"), (INACTIVE, "ASM_ASSOCIATION")] {
        let tx = run(BASE, input, None);
        let script = tx["generated_rollback"]["script"].as_str().unwrap();
        for report in [&tx, &run(BASE, input, Some(script))] {
            assert_eq!(report["status"], "PASS");
            assert_eq!(report["rollback_gate"]["verified"], true);
            assert_eq!(report["native_verified"], false);
            assert_eq!(report["generated_rollback"]["native_verified"], false);
            assert_eq!(report["change_report"]["decision"], "BLOCK");
            assert!(report["change_report"]["factors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == code && f["points"] == 80));
        }
        let steps: Vec<_> = script.lines().collect();
        for i in 0..steps.len() {
            let mut damaged = steps.clone();
            let early = damaged.remove(i);
            let broken = run(BASE, input, Some(&damaged.join("\n")));
            assert_eq!(broken["rollback_gate"]["verified"], false);
            assert_eq!(broken["status"], "FAIL");
            if i > 0 {
                damaged.insert(0, early);
                let wrong = run(BASE, input, Some(&damaged.join("\n")));
                assert_eq!(wrong["status"], "FAIL", "{early}");
                assert_eq!(wrong["rollback_gate"]["verified"], false);
            }
        }
    }
}

#[test]
fn require_real_dependencies_and_explicit_provisioning() {
    for input in [OFF, INACTIVE] {
        for prior in [
            BASE.replace("provision asm", "provision apm"),
            BASE.replace("asm { level nominal", "asm { level none"),
            BASE.to_owned() + input.lines().next().unwrap() + "\n",
        ] {
            let r = run(&prior, input, None);
            assert_ne!(r["status"], "PASS");
            assert_eq!(r["rollback_gate"]["verified"], false);
        }
        let wrong = verify_config("merge", BASE, input, "", "17.5.1.5", 0, None, true);
        assert_ne!(wrong["status"], "PASS");
    }
    for input in [
        OFF.replace(
            "asm disable",
            "asm disable } 1 { asm enable policy /Common/shield",
        ),
        OFF.replace("asm disable", "asm disable extra"),
        OFF.replace("ordinal 1", "ordinal 1 ordinal 1"),
        OFF.replace("/cart", "$uri"),
        OFF.replace("pool /Common/shop_pool }", "pool /Common/absent }"),
        OFF.replace(
            "/Common/front_map { }",
            "/Common/front_map { } /Common/next { }",
        ),
        OFF.replace("first-match", "best-match"),
        OFF.replace("websecurity { }", "websecurity { unknown option }"),
        INACTIVE.replace("Log illegal requests", "Log unverified requests"),
        INACTIVE.replace("asm enable policy", "asm enable other policy"),
        INACTIVE.replace("policy-type security", "policy-type parent"),
        INACTIVE.replace("context serverside", "context clientside"),
        INACTIVE.replace("8443", "8444"),
    ] {
        let tx = run(BASE, &input, None);
        assert_ne!(tx["status"], "PASS", "{input}");
        assert_eq!(tx["rollback_gate"]["verified"], false);
    }
}
