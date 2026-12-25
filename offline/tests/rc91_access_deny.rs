//! Only the new HTTPS service declarations and their removal are covered.
//! No user identity, authentication or session behavior is modeled.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname traffic.example.invalid }
sys provision apm { level nominal }
sys provision ltm { level nominal }
";
const SERVICE:&str="apm policy customization-group /Common/notice { source standard type logout }
apm policy agent ending-deny /Common/not_allowed { customization-group /Common/notice }
apm policy policy-item /Common/stop { agents { /Common/not_allowed { type ending-deny } } caption Deny item-type ending }
apm policy policy-item /Common/first { caption Start rules { { caption fallback next-item /Common/stop } } }
apm policy access-policy /Common/check { default-ending /Common/stop items { /Common/first { } /Common/stop { } } start-item /Common/first }
apm profile access /Common/sign_in { access-policy /Common/check log-settings { /Common/default-log-setting } }
ltm node /Common/host { address 192.0.2.33 }
ltm pool /Common/backend { members { /Common/host:8443 { address 192.0.2.33 } } monitor /Common/https }
ltm virtual /Common/page { destination /Common/198.51.100.32:443 ip-protocol tcp pool /Common/backend profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } /Common/sign_in { } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }
";

fn run(base: &str, service: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, service, "", "17.5.1.6", 0, undo, true)
}

#[test]
fn strict_deny_inverse_preserves_the_service_block() {
    let generated = run(BASE, SERVICE, None);
    assert_eq!(generated["status"], "PASS", "{}", generated["findings"]);
    let script = generated["generated_rollback"]["script"].as_str().unwrap();
    for tx in [&generated, &run(BASE, SERVICE, Some(script))] {
        assert_eq!(tx["status"], "PASS");
        assert_eq!(tx["native_verified"], false);
        assert_eq!(tx["rollback_gate"]["verified"], true);
        assert_eq!(tx["change_report"]["decision"], "BLOCK");
        assert!(tx["change_report"]["factors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "APM_PAIR"
                && f["points"] == 80
                && f["reason"].as_str().unwrap().contains("Deny")));
    }
    let commands: Vec<_> = script.lines().collect();
    let chain: Vec<_> = commands
        .iter()
        .filter(|s| s.contains(" apm ") || s.contains(" virtual "))
        .map(|s| s.split(' ').next_back().unwrap())
        .collect();
    assert_eq!(
        chain,
        [
            "/Common/page",
            "/Common/sign_in",
            "/Common/check",
            "/Common/first",
            "/Common/stop",
            "/Common/not_allowed",
            "/Common/notice"
        ]
    );
    for i in 0..commands.len() {
        let mut lines = commands.clone();
        let line = lines.remove(i);
        let bad = run(BASE, SERVICE, Some(&lines.join("\n")));
        assert_eq!(bad["status"], "FAIL");
        assert_eq!(bad["rollback_gate"]["verified"], false);
        if !line.starts_with("delete apm ") {
            continue;
        }
        lines.insert(0, line);
        let early = run(BASE, SERVICE, Some(&lines.join("\n")));
        assert_eq!(early["status"], "FAIL");
        assert_eq!(early["manual_rollback"]["steps"][0]["status"], "FAILED");
    }
}
#[test]
fn missing_provisioning_and_unknown_bindings_stay_out_of_scope() {
    for base in [
        BASE.replace(" apm ", " asm "),
        BASE.replace("ltm { level nominal", "ltm { level none"),
        format!("{BASE}ltm node /Common/prior {{ address 192.0.2.200 }}\n"),
    ] {
        assert_ne!(run(&base, SERVICE, None)["status"], "PASS");
    }
    for change in [
        SERVICE.replace("source standard", "source modern"),
        SERVICE.replace(
            "customization-group /Common/notice }",
            "customization-group /Common/missing }",
        ),
        SERVICE.replace("customization-group /Common/notice }", "}"),
        SERVICE.replace("log-settings { /Common/default-log-setting }", ""),
        SERVICE.replace("default-log-setting", "other-log-setting"),
        SERVICE.replace("next-item /Common/stop", "next-item /Common/first"),
        SERVICE.replace("caption fallback", "expr true caption fallback"),
        SERVICE.replace("type ending-deny", "type ending-allow"),
        SERVICE.replace("type ending-deny", "type ending-deny extra enabled"),
        SERVICE.replace(
            "default-ending /Common/stop",
            "default-ending /Common/first",
        ),
        SERVICE.replace(
            "access-policy /Common/check log",
            "access-policy /Common/other log",
        ),
        SERVICE.replace(" /Common/sign_in { }", ""),
        SERVICE.replace(
            " /Common/sign_in { }",
            " /Common/sign_in { } /Common/sign_in { }",
        ),
        SERVICE.replace(
            " /Common/sign_in { }",
            " /Common/sign_in { context clientside }",
        ),
        SERVICE.replace(" /Common/tcp { }", " /Common/fastL4 { }"),
        SERVICE.replace("/Common/sign_in", "/Common/notice"),
        SERVICE.replace(
            "pool /Common/backend profiles",
            "source 192.0.2.0/24 rules { /Common/hook } pool /Common/backend profiles",
        ) + "ltm rule /Common/hook {\n    when HTTP_REQUEST { log local0. \"unexpected\" }\n}\n",
    ] {
        assert_ne!(run(BASE, &change, None)["status"], "PASS", "{change}");
    }
    let other = verify_config("merge", BASE, SERVICE, "", "17.5.1.5", 0, None, true);
    assert_ne!(other["status"], "PASS");
}
