//! Structural recovery of a newly declared WAF attachment, without
//! exercising a browser, a TLS connection or live enforcement.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname inventory.example.invalid }
sys provision ltm { level nominal }
sys provision asm { level nominal }
";
const GUARD:&str="asm policy /Common/gate { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/protect { controls { asm } requires { http } rules { always { ordinal 0 actions { 0 { asm enable policy /Common/gate } } } } strategy /Common/first-match }
";
const FRONT:&str="ltm profile http /Common/front { defaults-from /Common/http accept-xff enabled }
ltm node /Common/a { address 192.0.2.91 }
ltm node /Common/b { address 192.0.2.92 }
ltm pool /Common/origin { members { /Common/a:8080 { address 192.0.2.91 } /Common/b:8080 { address 192.0.2.92 } } monitor /Common/http load-balancing-mode round-robin }
ltm virtual /Common/site { destination /Common/198.51.100.8:443 ip-protocol tcp pool /Common/origin profiles { /Common/tcp { } /Common/front { } /Common/clientssl { context clientside } /Common/websecurity { } } persist { /Common/cookie { default yes } } policies { /Common/protect { } } source-address-translation { type automap } }
";
const BRIDGE:&str="ltm node /Common/a { address 192.0.2.91 }
ltm pool /Common/origin { members { /Common/a:8443 { address 192.0.2.91 } } monitor /Common/https }
ltm profile client-ssl /Common/in1 { defaults-from /Common/clientssl server-name web.example.invalid sni-default true }
ltm profile client-ssl /Common/in2 { defaults-from /Common/clientssl server-name queue.example.invalid sni-default false }
ltm profile server-ssl /Common/out1 { defaults-from /Common/serverssl server-name web.example.invalid sni-default true }
ltm profile server-ssl /Common/out2 { defaults-from /Common/serverssl server-name queue.example.invalid sni-default false }
ltm virtual /Common/site { destination /Common/198.51.100.8:443 ip-protocol tcp pool /Common/origin policies { /Common/protect } profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/in1 { context clientside } /Common/in2 { context clientside } /Common/out1 { context serverside } /Common/out2 { context serverside } } serverssl-use-sni enabled source-address-translation { type automap } }
";

fn run(base: &str, change: &str, undo: Option<&str>) -> Value {
    let result = verify_config("merge", base, change, "", "17.5.1.6", 0, undo, true);
    assert_eq!(result["native_verified"], false);
    result
}

#[test]
fn every_removed_dependency_requires_its_consumer_to_be_gone() {
    for stack in [BRIDGE, FRONT] {
        let change = GUARD.to_owned() + stack;
        let tx = run(BASE, &change, None);
        assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
        assert_eq!(tx["change_report"]["decision"], "REVIEW");
        assert_eq!(tx["generated_rollback"]["native_verified"], false);
        let script = tx["generated_rollback"]["script"].as_str().unwrap();
        let manual = run(BASE, &change, Some(script));
        assert_eq!(manual["rollback_gate"]["verified"], true);
        assert_eq!(manual["manual_rollback"]["matches_baseline"], true);
        let steps = script.lines().collect::<Vec<_>>();
        assert_eq!(steps.len(), change.lines().count());
        assert_eq!(steps[0], "delete ltm virtual /Common/site");
        for i in 0..steps.len() {
            let mut incomplete = steps.clone();
            let early = incomplete.remove(i);
            let missing = run(BASE, &change, Some(&incomplete.join("\n")));
            assert_eq!(missing["status"], "FAIL");
            assert_eq!(missing["rollback_gate"]["verified"], false);
            if i > 0 {
                incomplete.insert(0, early);
                let premature = run(BASE, &change, Some(&incomplete.join("\n")));
                assert_eq!(premature["status"], "FAIL", "{early}");
                assert_eq!(premature["rollback_gate"]["verified"], false);
            }
        }
        let apm = run(
            &BASE.replace("provision asm", "provision apm"),
            &change,
            Some(script),
        );
        assert_eq!(apm["status"], "REVIEW");
        assert_eq!(apm["rollback_gate"]["verified"], false);
    }
}

#[test]
fn original_state_scope_and_ambiguous_attachments_stay_held() {
    for stack in [BRIDGE, FRONT] {
        let change = GUARD.to_owned() + stack;
        let base = BASE.to_owned() + "ltm node /Common/prior { address 192.0.2.97 }\n";
        assert_ne!(run(&base, &change, None)["status"], "PASS");
        let shadowed = base.replace("/Common/prior", "/Common/a");
        let edited = run(&shadowed, &change, None);
        assert_ne!(edited["status"], "PASS");
        assert_eq!(edited["rollback_gate"]["verified"], false);
        assert_ne!(
            run(&BASE.replace("level nominal", "level none"), &change, None)["status"],
            "PASS"
        );
        assert_ne!(
            verify_config("merge", BASE, &change, "", "17.5.1.5", 0, None, true)["status"],
            "PASS"
        );
        let (profile, rest) = stack.split_once('\n').unwrap();
        let existing = format!("{BASE}{profile}\n");
        assert_ne!(
            run(&existing, &(GUARD.to_owned() + rest), None)["status"],
            "PASS"
        );
    }
    for unsupported in [
        FRONT.replace("accept-xff enabled", "proxy-type transparent"),
        FRONT.replace("default yes", "default no"),
        FRONT.replace(
            "accept-xff enabled",
            "accept-xff enabled accept-xff enabled",
        ),
        FRONT.replace("front { }", "front { context serverside }"),
        BRIDGE.replacen("queue.example.invalid", "back.example.invalid", 1),
        BRIDGE.replace("queue.example.invalid", "web.example.invalid"),
        BRIDGE.replace("sni-default false", "sni-default true"),
        BRIDGE.replace("out2 { context serverside", "out2 { context clientside"),
        BRIDGE.replace("server-name web.", "server-name *."),
    ] {
        let report = run(BASE, &(GUARD.to_owned() + &unsupported), None);
        assert_ne!(report["status"], "PASS", "{unsupported}");
        assert_eq!(report["rollback_gate"]["verified"], false);
    }
}
