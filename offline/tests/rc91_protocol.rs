//! RC.91 protocol-discard controls plus synthetic address and release boundaries.
//! These tests exercise the local classifier only. A discarded transaction
//! cannot establish live traffic behavior or committed recovery.
use bigip_offline::verify_config;
use serde_json::Value;

const RELEASE: &str = "17.5.1.6";
const BASE: &str = "sys global-settings { hostname lab.example.invalid }\n";
const NODE: &str = "create ltm node /Common/qa_backend_a address 192.0.2.101";
const POOL: &str = "create ltm pool /Common/qa_origin members add { /Common/qa_backend_a:8080 { } } monitor /Common/tcp";

fn listener(protocol: &str, profiles: &str) -> String {
    let entries = profiles
        .split_ascii_whitespace()
        .map(|item| {
            let (name, context) = item.split_once(':').unwrap_or((item, "all"));
            format!("/Common/{name} {{ context {context} }}")
        })
        .collect::<Vec<_>>()
        .join(" ");
    format!("{NODE}\n{POOL}\ncreate ltm virtual /Common/qa_vip destination /Common/198.51.100.10:443 ip-protocol {protocol} pool /Common/qa_origin profiles add {{ {entries} }}")
}

fn batch(node: &str, member: &str, address: &str) -> String {
    let node = NODE.replace("192.0.2.101", node);
    let pool = POOL.replace(
        "qa_backend_a:8080 { }",
        &format!("{member}:8080 {{ address {address} }}"),
    );
    format!("{node}\n{pool}")
}

fn check(commands: &str, release: &str) -> Value {
    let tx = verify_config("transaction", BASE, commands, "", release, 0, None, true);
    assert_eq!(tx["native_verified"], false);
    assert_eq!(tx["mode"], "transaction");
    assert_eq!(tx["target_version"], release);
    assert_eq!(tx["staged_count"], commands.lines().count());
    tx
}

fn has(tx: &Value, code: &str, level: &str) -> bool {
    tx["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == code && f["level"] == level)
}

fn blocked(tx: &Value, code: &str) {
    assert_eq!(tx["status"], "FAIL", "{code}: {}", tx["findings"]);
    assert!(has(tx, code, "FAIL"), "missing {code}: {}", tx["findings"]);
    assert_eq!(tx["change_report"]["decision"], "BLOCK");
    assert_eq!(tx["rollback_gate"]["verified"], false);
}

#[test]
fn rejected_transport_and_context_controls_block_the_complete_transaction() {
    for (protocol, profiles, code) in [
        ("tcp", "udp", "TCP_UDP_PROFILE"),
        ("udp", "tcp", "UDP_TCP_PROFILE"),
        ("tcp", "tcp udp", "TCP_UDP_PROFILE"),
        ("udp", "udp tcp", "UDP_TCP_PROFILE"),
        ("udp", "udp http", "UDP_HTTP_PROFILE"),
        ("tcp", "tcp clientssl:serverside", "SSL_CONTEXT"),
        ("tcp", "tcp serverssl:clientside", "SSL_CONTEXT"),
        ("tcp", "tcp:clientside", "TCP_CONTEXT_INCOMPLETE"),
        ("tcp", "tcp:serverside", "TCP_CONTEXT_INCOMPLETE"),
        ("tcp", "tcp http:clientside", "HTTP_CONTEXT_INCOMPLETE"),
    ] {
        blocked(&check(&listener(protocol, profiles), RELEASE), code);
    }
}

#[test]
fn valid_contexts_remain_usable_and_udp_tls_keeps_its_review() {
    for (protocol, profiles) in [
        ("tcp", "tcp"),
        ("udp", "udp"),
        ("tcp", "tcp http"),
        ("tcp", "tcp clientssl:clientside"),
        ("tcp", "tcp serverssl:serverside"),
        ("tcp", "tcp clientssl"),
        ("tcp", "tcp serverssl"),
        ("tcp", "http"),
        ("tcp", "tcp http clientssl:clientside serverssl:serverside"),
    ] {
        let tx = check(&listener(protocol, profiles), RELEASE);
        assert!(
            matches!(tx["status"].as_str(), Some("PASS" | "REVIEW")),
            "{profiles}: {}",
            tx["findings"]
        );
        assert!(!has(&tx, "TLS_TRANSPORT_CONTEXT", "REVIEW"));
    }
    for (profiles, code) in [
        ("udp clientssl:clientside", "UDP_CLIENTSSL_REVIEW"),
        ("udp serverssl:serverside", "UDP_SERVERSSL_REVIEW"),
    ] {
        let tx = check(&listener("udp", profiles), RELEASE);
        assert_eq!(tx["status"], "REVIEW", "{}", tx["findings"]);
        assert!(has(&tx, code, "REVIEW"));
        assert_eq!(tx["rollback_gate"]["verified"], false);
    }
}

#[test]
fn conflicting_and_duplicate_inline_members_are_distinct_failures() {
    for (member, address, code) in [
        ("qa_backend_a", "192.0.2.102", "ADDRESS_CONFLICT"),
        ("qa_backend_b", "192.0.2.101", "POOL_MEMBER_DUPLICATE"),
        ("qa_backend_b", "192.0.2.101%0", "POOL_MEMBER_DUPLICATE"),
    ] {
        let commands = batch("192.0.2.101", member, address);
        blocked(&check(&commands, RELEASE), code);
        assert!(!has(&check(&commands, "17.5.1.5"), code, "FAIL"));
    }
}

#[test]
fn address_matching_uses_the_canonical_ip_and_route_domain() {
    for (node, member, address) in [
        ("192.0.2.101", "qa_backend_a", "192.0.2.101"),
        ("192.0.2.101", "qa_backend_a", "192.0.2.101%0"),
        ("192.0.2.101%9", "qa_backend_a", "192.0.2.101%9"),
        ("192.0.2.101%9", "qa_backend_b", "192.0.2.101%10"),
        ("192.0.2.101", "qa_backend_b", "192.0.2.102"),
        ("2001:db8::1", "qa_backend_a", "2001:0db8:0:0:0:0:0:1"),
    ] {
        let tx = check(&batch(node, member, address), RELEASE);
        assert_ne!(
            tx["status"], "FAIL",
            "{node}/{member}/{address}: {}",
            tx["findings"]
        );
        for code in ["ADDRESS_CONFLICT", "POOL_MEMBER_DUPLICATE"] {
            assert!(
                !has(&tx, code, "FAIL") && !has(&tx, code, "REVIEW"),
                "{node}/{member}/{address}: {}",
                tx["findings"]
            );
        }
        if node == address && member == "qa_backend_a" && !node.contains('%') {
            assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
            assert_eq!(tx["rollback_gate"]["verified"], true);
        }
    }
}

#[test]
fn nearby_release_never_inherits_release_specific_profile_findings() {
    for (protocol, profiles, code) in [
        ("tcp", "udp", "TCP_UDP_PROFILE"),
        ("udp", "tcp", "UDP_TCP_PROFILE"),
        ("udp", "udp http", "UDP_HTTP_PROFILE"),
        ("tcp", "tcp:serverside", "TCP_CONTEXT_INCOMPLETE"),
        ("tcp", "tcp http:clientside", "HTTP_CONTEXT_INCOMPLETE"),
        ("udp", "udp clientssl:clientside", "UDP_CLIENTSSL_REVIEW"),
        ("udp", "udp serverssl:serverside", "UDP_SERVERSSL_REVIEW"),
    ] {
        for release in ["17.5.1.5", "17.5.1.7"] {
            let tx = check(&listener(protocol, profiles), release);
            // Unsupported datagram TLS is a local hold, never a borrowed
            // rejection or acceptance from a different TMOS release.
            assert!(!has(&tx, code, "FAIL"), "{}", tx["findings"]);
            assert!(tx["findings"].as_array().unwrap().iter().all(|f|
                f["f5_reference"].is_null() && f["level"] != "FAIL"
            ), "{}", tx["findings"]);
            assert_eq!(
                has(&tx, code, "REVIEW"),
                code == "UDP_CLIENTSSL_REVIEW",
                "{}",
                tx["findings"]
            );
            if code == "UDP_CLIENTSSL_REVIEW" {
                assert_eq!(tx["status"], "REVIEW");
                assert_eq!(tx["rollback_gate"]["verified"], false);
                assert_eq!(tx["change_report"]["decision"], "BLOCK");
            }
        }
    }
}
