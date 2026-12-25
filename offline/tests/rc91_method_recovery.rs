// Synthetic names and addresses, independent of the paired receipt index.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname route.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const SERVICE:&str="ltm node /Common/a { address 192.0.2.42 }
ltm node /Common/b { address 192.0.2.43 }
ltm pool /Common/invoices { members { /Common/a:7080 { address 192.0.2.42 } } monitor /Common/http }
ltm pool /Common/payments { members { /Common/b:7080 { address 192.0.2.43 } } monitor /Common/http }
ltm policy /Common/dispatcher { controls { forwarding } requires { http } rules { pay { ordinal 0 conditions { 0 { http-method all equals values { PUT } } 1 { http-host host equals values { billing.example.invalid } } 2 { http-uri path starts-with values { /payments } } } actions { 0 { forward select pool /Common/payments } } } otherwise { ordinal 1 actions { 0 { forward select pool /Common/invoices } } } } strategy /Common/first-match }
ltm virtual /Common/edge { destination /Common/198.51.100.29:7443 ip-protocol tcp pool /Common/invoices profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } } policies { /Common/dispatcher { } } }
";
fn secured() -> String {
    SERVICE.replace("ltm policy /Common/dispatcher","asm policy /Common/protect { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }\nltm policy /Common/dispatcher")
        .replace("controls { forwarding","controls { asm forwarding")
        .replace("0 { forward select","0 { asm enable policy /Common/protect } 1 { forward select")
        .replace("/Common/http { }","/Common/http { } /Common/websecurity { }")
}
fn verify(base: &str, proposal: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, proposal, "", "17.5.1.6", 0, undo, true)
}
#[test]
fn paired_shape_releases_both_branches_only_after_their_consumer() {
    for proposal in [SERVICE.to_owned(), secured()] {
        for base in [BASE.to_owned(), BASE.replace("asm", "apm")] {
            let tx = verify(&base, &proposal, None);
            assert_eq!(tx["status"], "PASS", "{tx}");
            assert_eq!(tx["rollback_gate"]["verified"], true);
            assert_eq!(tx["native_verified"], false);
            assert_eq!(tx["generated_rollback"]["matches_baseline"], true);
            let script = tx["generated_rollback"]["script"].as_str().unwrap();
            assert_eq!(
                verify(&base, &proposal, Some(script))["rollback_gate"]["verified"],
                true
            );
            let lines = script.lines().collect::<Vec<_>>();
            assert_eq!(lines.len(), proposal.lines().count());
            assert_eq!(lines[0], "delete ltm virtual /Common/edge");
            assert_eq!(lines[1], "delete ltm policy /Common/dispatcher");
            for (i, line) in lines.iter().enumerate() {
                let mut missing = lines.clone();
                missing.remove(i);
                assert_eq!(
                    verify(&base, &proposal, Some(&missing.join("\n")))["rollback_gate"]
                        ["verified"],
                    false,
                    "{line}"
                );
                if line.starts_with("delete ltm pool ") || line.starts_with("delete asm policy ") {
                    missing.insert(1, line);
                    assert_eq!(
                        verify(&base, &proposal, Some(&missing.join("\n")))["rollback_gate"]
                            ["verified"],
                        false,
                        "{line}"
                    );
                }
            }
        }
    }
}
#[test]
fn unsupported_services_never_gain_a_generated_rollback() {
    for change in [
        SERVICE.replace("/Common/payments", "/Common/INVOICES"),
        SERVICE.replace("/Common/payments", "/Common/NONE"),
        SERVICE.replace("/Common/b", "/Common/A"),
        SERVICE.replace("PUT", "post"),
        SERVICE.replace("PUT", "MYSTERY"),
        SERVICE.replace("PUT", "PUT PUT"),
        SERVICE.replace("0 { http-method", "1 { http-method"),
        SERVICE.replace("first-match", "all-match"),
        SERVICE.replace("ordinal 1", "ordinal 0"),
        SERVICE.replace(
            "clientssl { context clientside",
            "clientssl { context serverside",
        ),
        SERVICE.replace(
            "policy /Common/dispatcher {",
            "policy /Common/dispatcher { status draft",
        ),
        SERVICE.replace("address 192.0.2.43 } }", "address 192.0.2.44 } }"),
        SERVICE.replace("/Common/dispatcher { }", "/Common/unresolved { }"),
        SERVICE.replace("monitor /Common/http", "monitor /Common/tcp"),
        secured().replace("blocking-mode enabled", "blocking-mode disabled"),
        secured().replace("policy-builder disabled", "policy-builder enabled"),
        secured().replace("asm enable policy /Common/protect", "asm disable"),
        secured().replace(" /Common/websecurity { }", ""),
    ] {
        assert_ne!(change, SERVICE);
        let tx = verify(BASE, &change, None);
        assert_ne!(tx["status"], "PASS", "{change}");
        assert_eq!(tx["rollback_gate"]["verified"], false);
    }
    for base in [
        BASE.replace("nominal", "minimum"),
        format!("{BASE}ltm node /Common/other {{ address 192.0.2.44 }}\n"),
    ] {
        assert_ne!(verify(&base, SERVICE, None)["status"], "PASS");
    }
    assert_ne!(
        verify_config("merge", BASE, SERVICE, "", "17.5.1.5", 0, None, true)["status"],
        "PASS"
    );
}
