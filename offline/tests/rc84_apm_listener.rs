use bigip_offline::verify_config;
use serde_json::Value;
const RELEASE: &str = "17.5.1.6";
const BASE: &str = "sys provision apm { level nominal }\n";
const SERVICE: &str = "apm policy access-policy /Common/gate { type access-policy }
apm profile access /Common/session { access-policy /Common/gate log-settings { /Common/default-log-setting } }
ltm node /Common/one { address 192.0.2.81 }
ltm node /Common/two { address 192.0.2.82 }
ltm pool /Common/origin { members { /Common/one:8443 { address 192.0.2.81 } /Common/two:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }
ltm virtual /Common/site { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/origin profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } /Common/session { } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }
";
fn with_hook() -> String {
    String::from("ltm rule /Common/check {\n    when HTTP_REQUEST { return }\n}\n")
        + &SERVICE.replace(
            "ip-protocol tcp",
            "ip-protocol tcp source 192.0.2.0/24 rules { /Common/check }",
        )
}
fn run(change: &str) -> Value {
    verify_config("merge", BASE, change, "", RELEASE, 0, None, true)
}
fn verified(change: &str) {
    let r = run(change);
    assert_eq!(
        r["status"], "PASS",
        "{} {}",
        r["findings"], r["generated_rollback"]
    );
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["generated_rollback"]["matches_baseline"], true);
    let commands: Vec<_> = r["generated_rollback"]["script"]
        .as_str()
        .unwrap()
        .lines()
        .collect();
    assert_eq!(commands[0], "delete ltm virtual /Common/site");
    let at = |cmd: &str| commands.iter().position(|line| *line == cmd).unwrap();
    assert!(
        at("delete apm profile access /Common/session")
            < at("delete apm policy access-policy /Common/gate")
    );
}
#[test]
fn tls_and_cookie_attachments() {
    for client in [true, false] {
        for cookie in [true, false] {
            let mut change = SERVICE.to_owned();
            if !client {
                change = change.replace("/Common/clientssl { context clientside } ", "");
            }
            if !cookie {
                change = change.replace("persist { /Common/cookie { default yes } } ", "");
            }
            verified(&change);
        }
    }
}
#[test]
fn single_return_hook_variants() {
    for event in ["CLIENT_ACCEPTED", "HTTP_REQUEST"] {
        for source in ["192.0.2.0/24", "192.0.2.128/25"] {
            for persist in ["cookie", "source_addr"] {
                let service = with_hook()
                    .replace("HTTP_REQUEST", event)
                    .replace("192.0.2.0/24", source)
                    .replace("cookie", persist);
                verified(&service);
                let dedicated = String::from(
                    "ltm profile server-ssl /Common/outbound { defaults-from /Common/serverssl }\n",
                ) + &service.replace("/Common/serverssl {", "/Common/outbound {");
                verified(&dedicated);
            }
        }
    }
}
#[test]
fn unsupported_listener_contexts_keep_access_review() {
    let service = with_hook();
    for (from, to) in [
        ("HTTP_REQUEST", "HTTP_RESPONSE"),
        ("192.0.2.0/24", "192.0.2.0/26"),
        ("192.0.2.0/24", "192.0.2.1/24"),
        ("source 192.0.2.0/24 ", ""),
        ("rules { /Common/check } ", ""),
        ("ip-protocol tcp", "ip-protocol udp"),
        (":443 ", ":80 "),
        ("/Common/http { } ", ""),
        ("/Common/tcp { } ", ""),
        ("/Common/clientssl { context clientside } ", ""),
        ("context serverside", "context clientside"),
        ("/Common/session { }", "/Common/session { context all }"),
        ("persist { /Common/cookie { default yes } } ", ""),
        ("source-address-translation { type automap }", ""),
        ("monitor /Common/https", "monitor /Common/http"),
    ] {
        let change = service.replace(from, to);
        assert_ne!(change, service);
        let r = run(&change);
        assert_ne!(r["status"], "PASS", "{from}");
        assert!(
            r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "ACCESS_PROFILE_REVIEW"),
            "{from} {}",
            r["findings"]
        );
    }
}

#[test]
fn require_supported_target_and_provisioning() {
    for (base, target) in [
        ("sys global-settings { hostname example.invalid }", RELEASE),
        ("sys provision apm { level none }", RELEASE),
        (BASE, "17.5.1.5"),
    ] {
        let r = verify_config("merge", base, SERVICE, "", target, 0, None, true);
        assert_ne!(r["status"], "PASS");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
}

#[test]
fn never_infer_defaults_or_existing_access_profile_state() {
    let (access, ltm) = SERVICE.split_at(SERVICE.find("ltm node").unwrap());
    for (base, change) in [
        (format!("{BASE}{access}"), ltm),
        (
            format!("{BASE}ltm profile http /Common/http {{ insert-xforwarded-for enabled }}\n"),
            SERVICE,
        ),
        (
            format!("{BASE}ltm profile http /Common/session {{ defaults-from /Common/http }}\n"),
            SERVICE,
        ),
    ] {
        let r = verify_config("merge", &base, change, "", RELEASE, 0, None, true);
        assert_ne!(r["status"], "PASS", "{base}");
        assert!(
            r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "ACCESS_PROFILE_REVIEW"),
            "{}",
            r["findings"]
        );
    }
}
