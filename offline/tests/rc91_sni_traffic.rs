//! Synthetic boundary checks for existing paired SNI observations.
use bigip_offline::verify_config;

const SERVICE: &str = "ltm node /Common/app { address 192.0.2.23 }
ltm pool /Common/backend { members { /Common/app:8443 { } } monitor /Common/tcp }
ltm profile client-ssl /Common/secure { defaults-from /Common/clientssl sni-default true sni-require true }
ltm virtual /Common/store { destination /Common/198.51.100.61:443 ip-protocol tcp pool /Common/backend profiles { /Common/tcp { } /Common/http { } } source-address-translation { type automap } }
";

#[test]
fn tls_holds_need_exact_new_service_and_actual_profile_removal() {
    let h2=SERVICE.replace("sni-default true sni-require true","renegotiation disabled")
        .replace("/Common/http { } }","/Common/http { context all } /Common/http2 { context clientside } /Common/secure { context clientside } } serverssl-use-sni enabled");
    let duplicate=SERVICE.replace("client-ssl /Common/secure { defaults-from /Common/clientssl sni-default true sni-require true }",
        "server-ssl /Common/primary { defaults-from /Common/serverssl server-name a.invalid sni-default true }
ltm profile server-ssl /Common/fallback { defaults-from /Common/serverssl server-name A.invalid sni-default false }")
        .replace("/Common/http { }","/Common/http { } /Common/clientssl { context clientside } /Common/primary { context serverside } /Common/fallback { context serverside }");
    for module in ["asm", "apm"] {
        let base=format!("sys global-settings {{ hostname lab.example.invalid }}\nsys provision ltm {{ level nominal }}\nsys provision {module} {{ level nominal }}\n");
        for (input, code) in [
            (SERVICE, "SNI_DETACHED"),
            (h2.as_str(), "VERSION_SNI_GATEWAY"),
            (duplicate.as_str(), "SNI_DUPLICATE_NAME"),
        ] {
            let run = |baseline: &str, change: &str, undo: Option<&str>| {
                verify_config("merge", baseline, change, "", "17.5.1.6", 0, undo, true)
            };
            let tx = run(&base, input, None);
            assert_eq!(tx["status"], "PASS", "{tx}");
            assert_eq!(tx["native_verified"], false);
            assert_eq!(tx["change_report"]["decision"], "BLOCK");
            let first = &tx["change_report"]["factors"][0];
            assert_eq!(first["code"], code);
            assert_eq!(first["points"], 80);
            let script = tx["generated_rollback"]["script"].as_str().unwrap();
            assert_eq!(
                run(&base, input, Some(script))["rollback_gate"]["verified"],
                true
            );
            let truncated = script
                .lines()
                .filter(|line| !line.contains("profile"))
                .collect::<Vec<_>>()
                .join("\n");
            assert_ne!(
                run(&base, input, Some(&truncated))["rollback_gate"]["verified"],
                true
            );
            for (baseline, change) in [
                (
                    format!("{base}ltm node /Common/app {{ address 192.0.2.23 }}\n"),
                    input.to_string(),
                ),
                (
                    base.clone(),
                    input.replace("/Common/tcp { }", "/Common/tcp { context all }"),
                ),
                (
                    base.clone(),
                    input.replace("monitor /Common/tcp", "monitor /Common/http"),
                ),
            ] {
                let other = run(&baseline, &change, None);
                assert_ne!(other["status"], "PASS", "{other}");
                assert!(other["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["code"] == code));
            }
        }
    }
}
