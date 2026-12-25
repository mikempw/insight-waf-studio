// Renamed modeled services. The paired evidence applies to the original
// merges only, never to these requests or to their inverse commands.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname test.example.invalid }
sys provision ltm { level nominal }
sys provision asm { level nominal }
";
const HOST: &str = "http-host host equals values { billing.example.invalid }";
const PATH: &str = "http-uri path starts-with values { /payments }";
const SERVICE:&str = "ltm node /Common/ledger { address 192.0.2.31 }
ltm node /Common/orders { address 192.0.2.32 }
ltm pool /Common/general { members { /Common/ledger:7070 { address 192.0.2.31 } } monitor /Common/http }
ltm pool /Common/bills { members { /Common/orders:7070 { address 192.0.2.32 } } monitor /Common/http }
ltm policy /Common/dispatch { controls { forwarding } requires { http } rules { invoice { ordinal 0 conditions { 0 { http-uri path starts-with values { /payments } } } actions { 0 { forward select pool /Common/bills } } } } strategy /Common/best-match }
ltm virtual /Common/storefront { destination /Common/198.51.100.113:8800 ip-protocol tcp pool /Common/general profiles { /Common/tcp { } /Common/http { } } policies { /Common/dispatch { } } }
";
fn guarded() -> String {
    SERVICE.replace("ltm policy /Common/dispatch","asm policy /Common/defense { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }\nltm policy /Common/dispatch")
        .replace("controls { forwarding","controls { asm forwarding")
        .replace("0 { forward select","0 { asm enable policy /Common/defense } 1 { forward select")
        .replace("/Common/http { }","/Common/http { } /Common/websecurity { }")
        .replace("} strategy /Common/best-match","otherwise { ordinal 10 actions { 0 { asm enable policy /Common/defense } } } } strategy /Common/first-match")
}

fn verify(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", "17.5.1.6", 0, undo, true)
}

fn reversible(change: &str) {
    for base in [BASE.to_owned(), BASE.replace("asm", "apm")] {
        let tx = verify(&base, change, None);
        assert_eq!(tx["status"], "PASS", "{tx}");
        assert_eq!(tx["rollback_gate"]["verified"], true);
        assert_eq!(tx["native_verified"], false);
        assert_eq!(tx["generated_rollback"]["matches_baseline"], true);
        let script = tx["generated_rollback"]["script"].as_str().unwrap();
        assert_eq!(
            verify(&base, change, Some(script))["rollback_gate"]["verified"],
            true
        );
        let steps = script.lines().collect::<Vec<_>>();
        assert_eq!(steps.len(), change.lines().count());
        assert_eq!(steps[0], "delete ltm virtual /Common/storefront");
        assert_eq!(steps[1], "delete ltm policy /Common/dispatch");
        for i in 0..steps.len() {
            let mut broken = steps.clone();
            let step = broken.remove(i);
            assert_eq!(
                verify(&base, change, Some(&broken.join("\n")))["rollback_gate"]["verified"],
                false,
                "omitted {step}"
            );
            if i == 1 || step.starts_with("delete asm policy") || step.ends_with("/Common/bills") {
                broken.insert(usize::from(i != 1), step);
                assert_eq!(
                    verify(&base, change, Some(&broken.join("\n")))["rollback_gate"]["verified"],
                    false,
                    "premature {step}"
                );
            }
        }
    }
}

#[test]
fn one_explicit_forward_target_cannot_compete_with_another_rule() {
    for strategy in ["best-match", "all-match"] {
        for condition in [
            HOST.to_string(),
            PATH.to_string(),
            format!("{HOST} }} 1 {{ {PATH}"),
        ] {
            reversible(
                &SERVICE
                    .replace("best-match", strategy)
                    .replace(PATH, &condition),
            );
        }
    }
}

#[test]
fn the_same_blocking_guard_leads_every_branch() {
    let first = guarded();
    let adjacent = first.replace("ordinal 10", "ordinal 1");
    reversible(&first);
    reversible(&adjacent.replace(PATH, HOST));
    reversible(&adjacent.replace("otherwise { ordinal 1 actions { 0 { asm enable policy /Common/defense }","otherwise { ordinal 1 actions { 0 { asm enable policy /Common/defense } 1 { forward select pool /Common/general }"));
}

#[test]
fn unresolved_selectors_order_guards_and_dependencies_stay_held() {
    for change in [
        SERVICE.replace("} strategy","also { ordinal 1 actions { 0 { forward select pool /Common/general } } } } strategy"),
        SERVICE.replace("ordinal 0 ",""),
        SERVICE.replace("forward select","forward"),
        SERVICE.replace(PATH,"http-uri host equals values { billing.example.invalid }"),
        SERVICE.replace("/payments","/pay/../ments"),
        SERVICE.replace("monitor /Common/http","monitor /Common/tcp"),
        SERVICE.replace("/Common/bills","/Common/GENERAL"),
        SERVICE.replace("198.51.100.113","192.0.2.31"),
        SERVICE.replace("dispatch { controls","dispatch { status draft controls"),
        SERVICE.replace("/Common/http { }","/Common/http { } /Common/clientssl { context clientside }"),
        guarded().replace("first-match","best-match"),
        guarded().replace("blocking-mode enabled","blocking-mode disabled"),
        guarded().replace("ordinal 10","ordinal 0"),
        guarded().replace("otherwise { ordinal 10 actions { 0 { asm enable policy /Common/defense }","otherwise { ordinal 1 actions { 0 { asm disable }"),
        guarded().replace("otherwise { ordinal 10 actions { 0 { asm enable policy /Common/defense }","otherwise { ordinal 1 actions { 0 { asm enable policy /Common/defense } 1 { forward select pool /Common/bills }"),
        guarded().replace(" /Common/websecurity { }",""),
    ]{
        let result=verify(BASE,&change,None);
        assert_ne!(result["status"],"PASS","{change}");
        assert_eq!(result["rollback_gate"]["verified"],false,"{change}");
    }
    for change in [SERVICE.to_owned(), guarded()] {
        assert_ne!(
            verify(&BASE.replace("nominal", "minimum"), &change, None)["status"],
            "PASS"
        );
        assert_ne!(
            verify_config("merge", BASE, &change, "", "17.5.1.5", 0, None, true)["status"],
            "PASS"
        );
    }
}

#[test]
fn modeled_creation_cannot_verify_a_runtime_route_or_enforcement() {
    let request = serde_json::json!({"source":"203.0.113.25","destination":"198.51.100.113","port":8800,"protocol":"tcp","hostname":"billing.example.invalid","uri":"/payments"});
    for change in [
        SERVICE.to_string(),
        SERVICE.replace("best-match", "all-match"),
        guarded(),
    ] {
        let result = bigip_offline::verify_with_flow(
            "merge",
            BASE,
            &change,
            "",
            "17.5.1.6",
            0,
            None,
            true,
            Some(&request.to_string()),
        );
        assert_eq!(result["configuration_status"], "PASS", "{result}");
        assert_eq!(result["status"], "REVIEW");
        assert_eq!(result["rollback_gate"]["verified"], false);
        assert_eq!(result["flow"]["review"], true);
        let after = &result["flow"]["after"];
        assert_eq!(after["outcome"], "UNRESOLVED_POLICY");
        assert_eq!(after["pool"], Value::Null);
        if change.contains("asm policy") {
            assert_eq!(after["waf"]["enforcement_verified"], false);
        } else {
            assert!(after["rule"].is_null());
        }
    }
}
