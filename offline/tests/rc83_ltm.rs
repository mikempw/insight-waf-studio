use bigip_offline::verify_config;
use serde_json::Value;

const RELEASE: &str = "17.5.1.6";
const BASE: &str = "sys global-settings { hostname lab.example.invalid }\n";
const RULE: &str = "ltm rule /Common/hook {\n    when HTTP_REQUEST { return }\n}\n";
const SERVICE: &str = "ltm policy /Common/route { controls { forwarding } requires { http } rules { select_pool { actions { 0 { forward select pool /Common/backend } } } } strategy /Common/first-match }
ltm node /Common/server { address 192.0.2.81 }
ltm pool /Common/backend { members { /Common/server:8443 { address 192.0.2.81 } } monitor /Common/https load-balancing-mode round-robin }
ltm virtual /Common/web { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/backend profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/source_addr { default yes } } policies { /Common/route { } } source-address-translation { type automap } }
";

fn check(base: &str, change: &str, target: &str) -> Value {
    verify_config("merge", base, change, "", target, 0, None, true)
}

fn verified(r: &Value) -> &str {
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["generated_rollback"]["matches_baseline"], true);
    assert_eq!(r["generated_rollback"]["native_verified"], false);
    r["generated_rollback"]["script"].as_str().unwrap()
}

#[test]
fn listener_before_policy_before_pool_before_node() {
    for p in ["source_addr", "cookie"] {
        let change = SERVICE.replace("source_addr", p);
        let r = check(BASE, &change, RELEASE);
        assert_eq!(verified(&r), "delete ltm virtual /Common/web\ndelete ltm policy /Common/route\ndelete ltm pool /Common/backend\ndelete ltm node /Common/server\n");
    }
}

#[test]
fn return_only_hook_removed_after_listener() {
    for event in ["HTTP_REQUEST", "HTTP_RESPONSE", "CLIENT_ACCEPTED"] {
        let change = RULE.replace("HTTP_REQUEST", event)
            + &SERVICE.replace("policies {", "rules { /Common/hook } policies {");
        let r = check(BASE, &change, RELEASE);
        let undo = verified(&r);
        assert!(
            undo.find("delete ltm virtual /Common/web").unwrap()
                < undo.find("delete ltm rule /Common/hook").unwrap()
        );
        assert!(!undo.contains("return"));
    }
}

#[test]
fn malformed_or_unmodeled_policy_is_held() {
    for change in [
        SERVICE.replace(
            "forward select pool",
            "forward select pool /Common/missing fallback-pool",
        ),
        SERVICE.replace("/Common/http { }", ""),
        SERVICE.replace("rules { select_pool", "rules { all"),
        SERVICE.replace(
            "forward select pool /Common/backend",
            "forward select pool /Common/missing",
        ),
        SERVICE.replace("first-match", "last-match"),
        SERVICE.replace("actions {", "conditions { 0 { http-uri } } actions {"),
        SERVICE.replace("ip-protocol tcp", "ip-protocol udp"),
    ] {
        assert_ne!(check(BASE, &change, RELEASE)["status"], "PASS", "{change}");
    }
    assert_ne!(check(BASE, SERVICE, "17.5.1.5")["status"], "PASS");
}

#[test]
fn tcl_token_equivalence_is_insufficient() {
    for change in [
        RULE.replace("when HTTP_REQUEST", "when\nHTTP_REQUEST"),
        RULE.replace("HTTP_REQUEST {", "HTTP_REQUEST{"),
        RULE.replace("return", "# comment\nreturn"),
        RULE.replace("return", "return; log local0. debug"),
        RULE.replace("HTTP_REQUEST", "CLIENTSSL_HANDSHAKE"),
        RULE.replace("/Common/hook", "/Common/all"),
    ] {
        assert_ne!(check(BASE, &change, RELEASE)["status"], "PASS", "{change}");
    }
    assert_ne!(check(BASE, RULE, "17.5.1.5")["status"], "PASS");
    let split_event = RULE.replace("when HTTP_REQUEST", "when\nHTTP_REQUEST");
    assert_ne!(check(&split_event, RULE, RELEASE)["status"], "PASS");
    let old = RULE.replace("return", "log local0. debug");
    assert_ne!(check(&old, RULE, RELEASE)["status"], "PASS");
}

#[test]
fn manual_undo_must_release_listener_and_forwarding_policy_first() {
    let service =
        RULE.to_owned() + &SERVICE.replace("policies {", "rules { /Common/hook } policies {");
    let commands = [
        "delete ltm virtual /Common/web",
        "delete ltm rule /Common/hook",
        "delete ltm policy /Common/route",
        "delete ltm pool /Common/backend",
        "delete ltm node /Common/server",
    ];
    for order in [
        [0, 1, 2, 3, 4],
        [1, 0, 2, 3, 4],
        [2, 0, 1, 3, 4],
        [0, 1, 3, 2, 4],
    ] {
        let undo = order.map(|i| commands[i]).join("\n");
        let r = verify_config("merge", BASE, &service, "", RELEASE, 0, Some(&undo), true);
        assert_eq!(
            r["rollback_gate"]["verified"],
            order == [0, 1, 2, 3, 4],
            "{undo} {}",
            r["findings"]
        );
    }
}

#[test]
fn custom_http_with_asm_and_return_only_rule() {
    let header = "ltm profile http /Common/custom { defaults-from /Common/http insert-xforwarded-for enabled }\nasm policy /Common/shield { active }\n";
    let change = format!("{header}{RULE}{SERVICE}")
        .replace("controls { forwarding }", "controls { asm }")
        .replace(
            "forward select pool /Common/backend",
            "asm enable policy /Common/shield",
        )
        .replace(
            "/Common/http { }",
            "/Common/custom { } /Common/websecurity { }",
        )
        .replace("policies {", "rules { /Common/hook } policies {");
    let r = check(BASE, &change, RELEASE);
    let undo = verified(&r);
    assert!(
        undo.find("delete ltm virtual /Common/web").unwrap()
            < undo.find("delete ltm profile http /Common/custom").unwrap()
    );
    for other in [
        change.replace("enabled", "disabled"),
        change.replace("/Common/custom", "/Common/http"),
        change.replace(
            "insert-xforwarded-for enabled",
            "insert-xforwarded-for enabled oneconnect-transformations enabled",
        ),
    ] {
        assert_ne!(check(BASE, &other, RELEASE)["status"], "PASS");
    }
}

#[test]
fn return_only_requires_a_complete_stanza() {
    for change in [
        RULE.replace("hook {", "hook{"),
        RULE.replace("hook {", "hook\n{"),
        RULE.replace("hook {", "hook # comment\n{"),
        format!("{}ltm pool /Common/other {{ }}", RULE.trim_end()),
        format!("ltm pool /Common/other {{ }}{RULE}"),
    ] {
        let r = check(BASE, &change, RELEASE);
        assert_eq!(r["status"], "REVIEW", "{change}");
        assert!(r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "IRULE_STATIC"));
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
    for valid in [RULE, RULE.trim_end()] {
        let result = check(BASE, valid, RELEASE);
        assert_eq!(verified(&result), "delete ltm rule /Common/hook\n");
    }
}
