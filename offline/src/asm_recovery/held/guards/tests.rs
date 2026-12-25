use crate::verify_config;
use serde_json::Value;
const BASE: &str = "sys global-settings { hostname lab.demo.invalid }
sys provision ltm { level nominal }
sys provision asm { level nominal }
";

const PATH: &str = "http-uri path starts-with values { /sale }";
const ENABLE: &str = "0 { asm enable policy /Common/securityPolicy }";
const ROUTE: &str = "0 { forward select pool /Common/secondary }";
const TLS: &str = "/Common/clientssl { context clientside }";
const SET:&str="ltm node /Common/alpha { address 10.101.0.1 }
ltm pool /Common/primary { members { /Common/alpha:8080 { address 10.101.0.1 } } monitor /Common/http }
ltm node /Common/beta { address 10.101.0.2 }
ltm pool /Common/secondary { members { /Common/beta:8080 { address 10.101.0.2 } } monitor /Common/http }
asm policy /Common/securityPolicy { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/checkPolicy { controls { asm } requires { http } rules { sale { ordinal 0 conditions { 0 { http-uri path starts-with values { /sale } } } actions { 0 { asm enable policy /Common/securityPolicy } } } fallback { ordinal 1 actions { 0 { asm enable policy /Common/securityPolicy } } } } strategy /Common/first-match }
ltm policy /Common/routePolicy { controls { forwarding } requires { http } rules { sale { ordinal 0 conditions { 0 { http-uri path starts-with values { /sale } } } actions { 0 { forward select pool /Common/secondary } } } } strategy /Common/first-match }
ltm virtual /Common/site { destination /Common/10.101.1.1:80 ip-protocol tcp pool /Common/primary profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } } policies { /Common/checkPolicy { } /Common/routePolicy { } } }
";
fn check(base: &str, input: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, input, "", "17.5.1.6", 0, undo, true)
}
fn assert_blocked(report: &Value, code: &str) {
    assert_eq!(report["status"], "PASS", "{}", report["findings"]);
    assert_eq!(report["rollback_gate"]["verified"], true);
    assert_eq!(report["native_verified"], false);
    assert_eq!(report["change_report"]["decision"], "BLOCK");
    assert!(report["change_report"]["factors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == code && f["points"] == 80));
}
fn plain() -> String {
    SET.lines()
        .filter(|l| !l.starts_with("asm ") && !l.starts_with("ltm policy /Common/check"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("/Common/websecurity { } ", "")
        .replace("/Common/checkPolicy { } ", "")
        .replace(PATH, "http-method all equals values { post }")
}

#[test]
fn both_policies_are_removed_before_their_dependencies() {
    for (scenario, code) in [
        (SET.to_string(), "WAF_ATTACHMENT_SCOPE"),
        (SET.replace("ordinal 1", "ordinal 0"), "POLICY_ORDINAL"),
        (
            SET.replacen("ordinal 0 conditions", "ordinal 1 conditions", 1)
                .replacen("ordinal 1 actions", "ordinal 0 actions", 1),
            "POLICY_SHADOW",
        ),
        (
            SET.replacen(ENABLE, &format!("{ENABLE} 1 {{ asm disable }}"), 1),
            "WAF_CONFLICT",
        ),
        (SET.replace("/Common/checkPolicy { } ", ""), "WAF_COVERAGE"),
        (
            SET.replace("blocking-mode enabled", "blocking-mode disabled"),
            "ASM_TRANSPARENT",
        ),
        (
            SET.replace("active policy-type", "inactive policy-type"),
            "ASM_ASSOCIATION",
        ),
        (
            SET.replacen("first-match", "all-match", 1),
            "POLICY_STRATEGY",
        ),
        (
            SET.replacen("first-match", "first-match status draft", 1),
            "POLICY_DRAFT",
        ),
        (
            SET.replace(":80 ip", ":443 ip").replace(
                "/Common/websecurity { }",
                &format!("/Common/websecurity {{ }} {TLS}"),
            ),
            "WAF_ATTACHMENT_SCOPE",
        ),
        (plain(), "POLICY_METHOD_CASE"),
    ] {
        let tx = check(BASE, &scenario, None);
        assert_blocked(&tx, code);
        let script = tx["generated_rollback"]["script"].as_str().unwrap();
        let replay = check(BASE, &scenario, Some(script));
        assert_blocked(&replay, code);
        assert_eq!(replay["manual_rollback"]["matches_baseline"], true);
        let lines: Vec<_> = script.lines().collect();
        assert_eq!(lines.len(), scenario.lines().count());
        for i in 0..lines.len() {
            let mut partial = lines.clone();
            let early = partial.remove(i);
            let damaged = check(BASE, &scenario, Some(&partial.join("\n")));
            assert_eq!(damaged["rollback_gate"]["verified"], false, "{early}");
            if i > 0 && !(code == "WAF_COVERAGE" && early.ends_with("/Common/checkPolicy")) {
                partial.insert(0, early);
                let bad = check(BASE, &scenario, Some(&partial.join("\n")));
                assert_eq!(bad["rollback_gate"]["verified"], false, "{early}");
            }
        }
    }
}
#[test]
fn ambiguous_targets_and_unprovisioned_guards_are_outside_the_graph() {
    for input in [
        SET.replacen(PATH, "http-uri path starts-with values { /different }", 1),
        SET.replace(ROUTE, "0 { forward select pool /Common/primary }"),
        SET.replace(ROUTE, "0 { forward select pool /Common/unknown }"),
        SET.replace(ENABLE, "0 { asm enable policy /Common/other }"),
        SET.replace(
            ENABLE,
            "0 { asm enable policy /Common/securityPolicy extra }",
        ),
        SET.replace("ordinal 1", "ordinal 1 ordinal 0"),
        SET.replace("ordinal 1", "ordinal 9"),
        SET.replace("/sale", "$dynamic"),
        SET.replace("ordinal 1", "ordinal 0")
            .replace("active policy-type", "inactive policy-type"),
        SET.replace("routePolicy { }", "routePolicy { } /Common/another { }"),
        SET.replace("10.101.0.2", "10.101.0.1"),
        plain().replace("post", "mystery"),
    ] {
        let r = check(BASE, &input, None);
        assert_ne!(r["status"], "PASS", "{input}");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
    for base in [
        BASE.replace("asm", "apm"),
        BASE.replace("asm { level nominal", "asm { level none"),
        format!("{BASE}{}\n", SET.lines().next().unwrap()),
    ] {
        assert_ne!(check(&base, SET, None)["status"], "PASS");
    }
    assert_blocked(
        &check(&BASE.replace("asm", "apm"), &plain(), None),
        "POLICY_METHOD_CASE",
    );
    assert_ne!(
        verify_config("merge", BASE, SET, "", "17.5.1.5", 0, None, true)["status"],
        "PASS"
    );
}
