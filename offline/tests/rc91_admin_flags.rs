//! Paired syntax observations support a whole-service declaration. The only
//! inverse exercised here removes new objects; no state flag is written back.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname customer-lab.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const SERVICE:&str="ltm node /Common/blue { address 10.10.2.3 }
ltm node /Common/green { address 10.10.2.4 }
ltm pool /Common/apps { min-active-members 1 monitor /Common/http members { /Common/green:7070 { priority-group 10 } /Common/blue:7070 { priority-group 5 } } }
ltm virtual /Common/front { destination /Common/10.20.3.4:80 ip-protocol tcp pool /Common/apps profiles { /Common/http { } /Common/tcp { } } }
";
const REQUEST: &str =
    r#"{"source":"192.0.2.88","destination":"10.20.3.4","port":80,"protocol":"tcp","uri":"/"}"#;

fn merge(base: &str, text: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, text, "", "17.5.1.6", 0, undo, true)
}

fn blocked(r: &Value) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_ne!(r["rollback_gate"]["verified"], true, "{r}");
}

#[test]
fn one_observed_flag_supports_only_removing_new_objects_without_assuming_health() {
    for flag in [
        "state up",
        "state down",
        "state disabled",
        "state checking",
        "state unchecked",
        "session monitor-disabled",
        "session monitor-enabled",
    ] {
        for text in [
            SERVICE.replace("address 10.10.2.4", &format!("{flag} address 10.10.2.4")),
            SERVICE.replace("priority-group 10", &format!("priority-group 10 {flag}")),
        ] {
            let r = merge(BASE, &text, None);
            let traced = verify_with_flow(
                "merge",
                BASE,
                &text,
                "",
                "17.5.1.6",
                0,
                None,
                true,
                Some(REQUEST),
            );
            assert_eq!(r["status"], "PASS", "{flag}: {r}");
            assert_eq!(r["rollback_gate"]["verified"], true);
            assert_eq!(r["native_verified"], false);
            assert_eq!(r["change_report"]["decision"], "BLOCK");
            assert!(r["change_report"]["factors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "RUNTIME_STATUS"));
            assert_eq!(traced["forward_status"], "PASS");
            assert_eq!(traced["change_report"]["decision"], "BLOCK");
            let after = &traced["flow"]["after"];
            for proof in ["health_verified", "traffic_verified", "native_verified"] {
                assert_eq!(after["availability"][proof], false);
            }
            if !matches!(flag, "session monitor-enabled" | "state up") {
                assert_eq!(traced["status"], "REVIEW");
                assert_eq!(traced["rollback_gate"]["verified"], false);
                assert_eq!(after["availability"]["status"], "UNRESOLVED");
                assert!(after["priority"]["active_members"].is_null());
                assert!(after["availability"]["members"][0]["candidate"].is_null());
            }
            let undo = r["generated_rollback"]["script"].as_str().unwrap();
            let steps: Vec<_> = undo.lines().collect();
            assert_eq!(steps.len(), 4);
            assert_eq!(steps[0], "delete ltm virtual /Common/front");
            assert_eq!(steps[1], "delete ltm pool /Common/apps");
            assert!(steps
                .iter()
                .all(|s| s.starts_with("delete ltm ") && !s.contains(flag)));
            let replay = merge(BASE, &text, Some(undo));
            assert_eq!(replay["manual_rollback"]["matches_baseline"], true);
            assert_eq!(replay["rollback_gate"]["verified"], true);
            assert_eq!(replay["change_report"]["decision"], "BLOCK");
            for i in 0..steps.len() {
                let mut omitted = steps.clone();
                omitted.remove(i);
                blocked(&merge(BASE, &text, Some(&omitted.join("\n"))));
            }
        }
    }
}

#[test]
fn unknown_repeated_or_partial_status_is_never_promoted() {
    let text = SERVICE.replace("priority-group 5", "state disabled priority-group 5");
    for (from, to) in [
        ("state disabled", "state unknown"),
        ("state disabled", "session disabled"),
        ("state disabled", "state disabled state up"),
        ("state disabled", "state disabled session monitor-disabled"),
        ("address 10.10.2.4", "address 10.10.2.4 state checking"),
        ("priority-group 5", "priority-group 15"),
        ("/Common/blue:7070", "/Common/blue:6060"),
        ("min-active-members 1", "min-active-members 2"),
        ("/Common/http { }", "/Common/http { context all }"),
        (
            "ip-protocol tcp",
            "ip-protocol tcp translate-address disabled",
        ),
    ] {
        let altered = text.replace(from, to);
        assert_ne!(text, altered);
        blocked(&merge(BASE, &altered, None));
    }
    for base in [
        BASE.replace("customer-lab.invalid","prod.example.org"),
        BASE.replace("sys provision asm { level nominal }\n",""),
        format!("{BASE}ltm node /Common/blue {{ address 10.10.2.3 }}\n"),
        format!("{BASE}ltm pool /Common/apps {{ members {{ /Common/blue:7070 {{ priority-group 5 }} }} }}\n"),
    ]{blocked(&merge(&base,&text,None));}
    blocked(&verify_config(
        "merge", BASE, &text, "", "17.5.1.5", 0, None, true,
    ));
    blocked(&verify_config(
        "compare", BASE, &text, "", "17.5.1.6", 0, None, true,
    ));
}
