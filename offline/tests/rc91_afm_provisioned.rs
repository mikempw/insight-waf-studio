//! Synthetic inventory only. AFM was not nominal in either recorded profile.
use bigip_offline::verify_config;
use serde_json::Value;

const AFM: &str = "sys provision afm { level nominal }\n";
const BASE: &str = "sys global-settings { hostname dev.example.invalid }
sys provision afm { level nominal }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const CHANGE:&str="ltm node /Common/app_node { address 10.2.3.4 }
ltm pool /Common/app_pool { members { /Common/app_node:9443 { address 10.2.3.4 } } monitor /Common/http }
security firewall rule-list /Common/allowlist { rules { blue { action accept ip-protocol tcp source { addresses { 10.4.1.8 } ports { 50000-50021 } } destination { ports { 8443 } } } rest { action drop ip-protocol tcp } } }
security firewall policy /Common/filter { rules { apply { rule-list /Common/allowlist } } }
ltm virtual /Common/edge { destination /Common/10.3.4.5:8443 ip-protocol tcp pool /Common/app_pool fw-enforced-policy /Common/filter profiles { /Common/tcp { } /Common/http { } } }
";
fn verify(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", "17.5.1.6", 0, undo, true)
}

fn hold(r: &Value) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_ne!(r["rollback_gate"]["verified"], true, "{r}");
}

fn exercise(change: &str) {
    let result = verify(BASE, change, None);
    assert_eq!(result["status"], "PASS", "{result}");
    assert_eq!(result["native_verified"], false);
    assert_eq!(result["rollback_gate"]["verified"], true);
    let undo = result["generated_rollback"]["script"].as_str().unwrap();
    let steps: Vec<_> = undo.lines().collect();
    let mut expected: Vec<_> = change
        .lines()
        .map(|line| format!("delete {}", line.split_once(" {").unwrap().0))
        .collect();
    expected.sort();
    let mut sorted = steps.clone();
    sorted.sort();
    assert_eq!(sorted, expected);
    assert_eq!(steps[0], "delete ltm virtual /Common/edge");
    let full = verify(BASE, change, Some(undo));
    assert_eq!(full["status"], "PASS", "{full}");
    assert_eq!(full["manual_rollback"]["matches_baseline"], true);
    assert_eq!(full["native_verified"], false);
    for (index, step) in steps.iter().enumerate() {
        let mut missing = steps.clone();
        missing.remove(index);
        let partial = verify(BASE, change, Some(&missing.join("\n")));
        hold(&partial);
        assert_eq!(partial["manual_rollback"]["matches_baseline"], false);
        if step.starts_with("delete security firewall ") {
            missing.insert(0, step);
            let wrong = verify(BASE, change, Some(&missing.join("\n")));
            hold(&wrong);
            assert!(wrong.to_string().contains("AFM_DELETE_ORDER"), "{wrong}");
        }
    }
    hold(&verify(&BASE.replace(AFM, ""), change, Some(undo)));
}

#[test]
fn enforced_staged_and_ipv6_services_require_every_delete_in_dependency_order() {
    exercise(CHANGE);
    exercise(
        &CHANGE
            .replace("enforced", "staged")
            .replace("10.2.3.4", "2001:db8:2::4")
            .replace("10.4.1.8", "2001:db8:4::8")
            .replace("10.3.4.5:8443", "2001:db8:3::5.8443"),
    );
    exercise(
        &CHANGE
            .replace("tcp", "udp")
            .replace("/Common/udp { } /Common/http { }", "/Common/udp { }")
            .replace("monitor /Common/http", "monitor /Common/udp"),
    );
}

#[test]
fn protected_https_requires_the_complete_security_chain_and_nominal_asm() {
    let change=CHANGE.replace("ltm virtual","asm policy /Common/guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/inspect { controls { asm } requires { http } rules { secure { ordinal 0 actions { 0 { asm enable policy /Common/guard } } } } strategy /Common/first-match }
ltm virtual").replace("profiles {","policies { /Common/inspect { } } profiles {").replace("/Common/http { }","/Common/http { } /Common/clientssl { context clientside } /Common/websecurity { }");
    exercise(&change);
    hold(&verify(&BASE.replace("asm", "apm"), &change, None));
    for (from, to) in [
        ("policy /Common/guard }", "policy /Common/missing }"),
        (" /Common/websecurity { }", ""),
        ("blocking-mode enabled", "blocking-mode disabled"),
    ] {
        hold(&verify(BASE, &change.replace(from, to), None));
    }
}

#[test]
fn no_implicit_provisioning_or_undeclared_baseline_coverage() {
    for base in [
        BASE.replace(AFM, ""),
        BASE.replace("afm { level nominal", "afm { level minimum"),
        BASE.replace("ltm { level nominal", "ltm { level none"),
        BASE.replace(".invalid", ".org"),
        format!("{BASE}ltm pool /Common/other {{ }}\n"),
    ] {
        hold(&verify(&base, CHANGE, None));
    }
    hold(&verify(
        &BASE.replace(AFM, ""),
        &format!("{AFM}{CHANGE}"),
        None,
    ));
    hold(&verify_config(
        "merge", BASE, CHANGE, "", "17.5.1.5", 0, None, true,
    ));
    let without_listener = CHANGE.split_once("ltm virtual").unwrap().0;
    hold(&verify(BASE, without_listener, None));
    hold(&verify(BASE, CHANGE.lines().nth(2).unwrap(), None));
}

#[test]
fn ambiguous_selectors_and_unbound_policies_never_grant_modeled_recovery() {
    for (from, to) in [
        ("50000-50021", "50000-49999"),
        ("50000-50021", "50000 50000"),
        ("50000-50021", "50000-50021 50000"),
        ("50000-50021", "0"),
        ("50000-50021", "65536"),
        ("50000-50021", "http"),
        ("10.4.1.8", "10.4.1.9/31"),
        ("10.4.1.8", "10.4.1.8 10.4.1.8"),
        ("10.4.1.8", "2001:db8::8"),
        ("action accept", "action accept schedule /Common/weekly"),
        ("rest {", "blue {"),
        ("ip-protocol tcp source", "ip-protocol any source"),
        ("ip-protocol tcp source", "source"),
        ("ip-protocol tcp source", "ip-protocol udp source"),
        ("ports { 8443 }", "port-lists { /Common/web }"),
        (
            "rule-list /Common/allowlist }",
            "rule-list /Common/absent }",
        ),
        (
            "policy /Common/filter profiles",
            "policy /Common/other profiles",
        ),
        ("profiles {", "fw-staged-policy /Common/filter profiles {"),
        ("app_node:9443", "other:9443"),
        ("9443 { address 10.2.3.4", "9443 { address 10.2.3.5"),
    ] {
        let change = CHANGE.replace(from, to);
        assert_ne!(change, CHANGE);
        hold(&verify(BASE, &change, None));
    }
}
