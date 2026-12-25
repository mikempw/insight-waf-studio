//! The default ending agent adds no named UI to the rollback inventory.
//! Only configuration restoration is checked. The access flow stays unresolved.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname routing.example.invalid }
sys provision apm { level nominal }
sys provision ltm { level nominal }
";
const SERVICE: &str = "apm policy agent ending-deny /Common/deny_agent { }
apm policy policy-item /Common/end { agents { /Common/deny_agent { type ending-deny } } caption Deny item-type ending }
apm policy policy-item /Common/start { caption Start rules { { caption fallback next-item /Common/end } } }
apm policy access-policy /Common/portal { default-ending /Common/end items { /Common/start { } /Common/end { } } start-item /Common/start }
apm profile access /Common/profile { access-policy /Common/portal log-settings { /Common/default-log-setting } }
ltm node /Common/node1 { address 192.0.2.56 }
ltm pool /Common/farm { members { /Common/node1:8443 { address 192.0.2.56 } } monitor /Common/https }
ltm virtual /Common/incoming { destination /Common/198.51.100.56:443 ip-protocol tcp pool /Common/farm profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } /Common/profile { } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }
";

fn run(base: &str, text: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, text, "", "17.5.1.6", 0, undo, true)
}

fn trace(text: &str) -> Value {
    let port = if text.contains(".56:9443 ") {
        9443
    } else {
        443
    };
    let request = format!(
        r#"{{"source":"192.0.2.25","destination":"198.51.100.56","port":{port},"protocol":"tcp","hostname":"portal.example.invalid","uri":"/"}}"#
    );
    verify_with_flow(
        "merge",
        BASE,
        text,
        "",
        "17.5.1.6",
        0,
        None,
        true,
        Some(&request),
    )
}

#[test]
fn exact_default_agent_removal_retains_deny_risk_and_no_session_claim() {
    let hook = "ltm rule /Common/hook {\n    when HTTP_REQUEST { return }\n}\n";
    for text in [
        SERVICE.to_owned(),
        SERVICE.replace(
            "log-settings",
            "accept-languages { en } default-language en log-settings",
        ),
        SERVICE
            .replace(".56:443 ", ".56:9443 ")
            .replace("node1:8443 ", "node1:443 "),
    ] {
        for with_hook in [false, true] {
            let text = if with_hook {
                text.replace("ltm virtual", &format!("{hook}ltm virtual"))
                    .replace(
                        "ip-protocol tcp pool",
                        "ip-protocol tcp source 192.0.2.0/24 rules { /Common/hook } pool",
                    )
            } else {
                text.clone()
            };
            let tx = run(BASE, &text, None);
            assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
            let script = tx["generated_rollback"]["script"].as_str().unwrap();
            assert!(!script.contains("customization-group"));
            assert_eq!(script.lines().count(), if with_hook { 9 } else { 8 });
            for report in [&tx, &run(BASE, &text, Some(script))] {
                assert_eq!(report["status"], "PASS");
                assert_eq!(report["rollback_gate"]["verified"], true);
                assert_eq!(report["native_verified"], false);
                assert_eq!(report["change_report"]["decision"], "BLOCK");
                assert!(report["change_report"]["factors"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["code"] == "APM_PAIR"
                        && f["points"] == 80
                        && f["reason"].as_str().unwrap().contains("Deny")));
            }
            let report = trace(&text);
            assert_eq!(report["status"], "REVIEW");
            let access = &report["flow"]["after"]["access"];
            assert_eq!(access["status"], "UNRESOLVED");
            assert_eq!(access["authentication_verified"], false);
        }
    }
}

#[test]
fn missing_or_reordered_inverse_does_not_restore_the_graph() {
    let tx = run(BASE, SERVICE, None);
    let script = tx["generated_rollback"]["script"].as_str().unwrap();
    let lines = script.lines().collect::<Vec<_>>();
    for i in 0..lines.len() {
        let mut changed = lines.clone();
        let deleted = changed.remove(i);
        let report = run(BASE, SERVICE, Some(&changed.join("\n")));
        assert_eq!(report["rollback_gate"]["verified"], false);
        if deleted.starts_with("delete apm ") {
            changed.insert(0, deleted);
            let early = run(BASE, SERVICE, Some(&changed.join("\n")));
            assert_eq!(early["rollback_gate"]["verified"], false);
            assert_eq!(early["manual_rollback"]["steps"][0]["status"], "FAILED");
        }
    }
}

#[test]
fn no_invented_agent_ui_or_access_context() {
    for baseline in [
        BASE.replace(" apm ", " asm "),
        BASE.replace("apm { level nominal", "apm { level none"),
        format!("{BASE}apm policy agent ending-deny /Common/deny_agent {{ }}\n"),
    ] {
        assert_ne!(run(&baseline, SERVICE, None)["status"], "PASS");
    }
    for text in [
        format!("apm policy customization-group /Common/ui {{ source standard type logout }}\n{SERVICE}"),
        SERVICE.replace("deny_agent { }", "deny_agent { customization-group /Common/absent }"),
        SERVICE.replace("deny_agent { }", "deny_agent { extra option }"),
        SERVICE.replace("type ending-deny", "type ending-allow"),
        SERVICE.replace("next-item /Common/end", "next-item /Common/start"),
        SERVICE.replace("log-settings { /Common/default-log-setting }", ""),
        SERVICE.replace("log-settings", "default-language en log-settings"),
        SERVICE.replace("/Common/profile { }", "/Common/profile { context serverside }"),
        SERVICE.replace("node1:8443", "node1:9443").replace(".56:443 ", ".56:8443 "),
    ] {
        let report = run(BASE, &text, None);
        assert_ne!(report["status"], "PASS", "{text}");
        assert_ne!(report["rollback_gate"]["verified"], true, "{text}");
    }
}
