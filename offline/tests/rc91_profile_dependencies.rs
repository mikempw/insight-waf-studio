//! Reconstruct test/rc91-contexts.mjs in native Rust. The input digest binds
//! both harnesses without requiring Node, a network, or appliance credentials.
use bigip_offline::verify_config;
use ring::digest::{digest, SHA256};
use serde_json::Value;

const TARGET: &str = "17.5.1.6";
const WEB: &str = " /Common/websecurity { }";
const HTTP: &str = " /Common/http { }";
const COOKIE: &str = " persist { /Common/cookie { default yes } }";
const FULL: &str = "asm policy /Common/ctx91_guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/ctx91_enforce { controls { asm } requires { http } rules { qa_default { actions { 0 { asm enable policy /Common/ctx91_guard } } } } strategy /Common/first-match }
apm policy access-policy /Common/ctx91_ap { type access-policy }
apm profile access /Common/ctx91_access { access-policy /Common/ctx91_ap log-settings { /Common/default-log-setting } }
security firewall policy /Common/ctx91_edge { rules { qa_allow { action accept ip-protocol tcp } qa_drop { action drop ip-protocol udp } } }
gtm pool a /Common/ctx91_dnspool { ttl 30 load-balancing-mode fallback-ip fallback-ip 198.51.100.91 }
gtm wideip a /Common/qa.example.invalid { pools { /Common/ctx91_dnspool { } } }
net vlan /Common/ctx91_vlan { tag 312 }
ltm profile server-ssl /Common/ctx91_guard_tls { defaults-from /Common/serverssl }
ltm node /Common/ctx91_a { address 192.0.2.81 }
ltm node /Common/ctx91_b { address 192.0.2.82 }
ltm pool /Common/ctx91_pool { members { /Common/ctx91_a:8443 { address 192.0.2.81 } /Common/ctx91_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }
ltm virtual /Common/ctx91_service { destination /Common/198.51.100.91:443 ip-protocol tcp fw-enforced-policy /Common/ctx91_edge pool /Common/ctx91_pool profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/ctx91_guard_tls { context serverside } /Common/ctx91_access { } } persist { /Common/cookie { default yes } } policies { /Common/ctx91_enforce { } } source-address-translation { type automap } vlans { /Common/ctx91_vlan } vlans-enabled }
";

fn linked(mask: u8) -> String {
    let mut change = FULL.to_owned();
    for (bit, headers, links) in [
        (
            1,
            &["asm policy ", "ltm policy "][..],
            &[WEB, " policies { /Common/ctx91_enforce { } }"][..],
        ),
        (2, &["apm "][..], &[" /Common/ctx91_access { }"][..]),
        (
            4,
            &["security firewall "][..],
            &[" fw-enforced-policy /Common/ctx91_edge"][..],
        ),
        (8, &["gtm "][..], &[][..]),
        (
            16,
            &["net vlan "][..],
            &[" vlans { /Common/ctx91_vlan } vlans-enabled"][..],
        ),
    ] {
        if mask & bit == 0 {
            change = change
                .split_inclusive('\n')
                .filter(|line| !headers.iter().any(|h| line.starts_with(h)))
                .collect();
            for link in links {
                change = change.replace(link, "");
            }
        }
    }
    change
}

fn listener(bundle: &str) -> String {
    let profiles = bundle
        .split_ascii_whitespace()
        .map(|spec| match spec.split_once(':') {
            Some((name, side)) => format!("/Common/{name} {{ context {side} }}"),
            None => format!("/Common/{spec} {{ }}"),
        })
        .collect::<Vec<_>>()
        .join(" ");
    format!("ltm virtual /Common/ctx91_listener {{ destination /Common/198.51.100.96:443 ip-protocol tcp profiles {{ {profiles} }} }}\n")
}

fn cases() -> Vec<String> {
    let mut rows = vec![];
    for mask in 0..32 {
        let base = linked(mask);
        rows.push(base.clone());
        for name in ["tcp", "http"] {
            for side in ["clientside", "serverside"] {
                rows.push(base.replace(
                    &format!("/Common/{name} {{ }}"),
                    &format!("/Common/{name} {{ context {side} }}"),
                ));
            }
        }
        let mut scoped = base.replace(COOKIE, "");
        if mask & 1 == 0 {
            scoped = scoped.replace("profiles {", &format!("profiles {{{WEB}"));
        }
        rows.push(scoped.clone());
        rows.push(scoped.replace(HTTP, ""));
    }
    for bundle in [
        "tcp:all",
        "tcp:clientside",
        "tcp:serverside",
        "tcp http",
        "tcp:all http:all",
        "tcp:all http:clientside",
        "tcp:all http:serverside",
        "tcp:clientside http:all",
        "tcp:serverside http:all",
        "websecurity",
        "tcp websecurity",
        "tcp clientssl:clientside websecurity",
        "tcp serverssl:serverside websecurity",
        "tcp clientssl:clientside serverssl:serverside websecurity",
        "tcp http clientssl:clientside serverssl:serverside websecurity",
        "http websecurity",
    ] {
        rows.push(listener(bundle));
    }
    assert_eq!(rows.len(), 240);
    assert_eq!(
        hash(&rows.join("\0")),
        "e66522f26304471417aed03ac83cdddb39c9edd9854c373a8cd4573428cb07cc"
    );
    rows
}

fn hash(s: &str) -> String {
    digest(&SHA256, s.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn profiles() -> [String; 2] {
    ["asm","apm"].map(|module| format!("sys global-settings {{ hostname lab.example.invalid }}\nsys provision {module} {{ level nominal }}\nsys provision ltm {{ level nominal }}\n"))
}

fn check(base: &str, proposal: &str) -> Value {
    verify_config("merge", base, proposal, "", TARGET, 0, None, true)
}

// Both 17.5.1.6 build 0.0.25 receipts agreed on these 240 inputs.
// Keep the expectations independent of the engine's forecast. A pre-existing
// ASM or access dependency already blocks some missing-HTTP cases.
fn dependency(index: usize) -> Option<&'static str> {
    let variant = if index < 224 { index % 7 } else { index };
    match variant {
        1 | 2 | 225 | 226 | 231 | 232 => Some("TCP_CONTEXT_INCOMPLETE"),
        3 | 4 | 229 | 230 => Some("HTTP_CONTEXT_INCOMPLETE"),
        6 if index / 7 & 1 != 0 => Some("ASM_HTTP_REQUIRED"),
        6 if index / 7 & 2 != 0 => Some("ACCESS_HTTP_REQUIRED"),
        6 | 233..=237 => Some("WEBSECURITY_HTTP_PROFILE"),
        0 | 5 | 224 | 227 | 228 | 238 | 239 => None,
        _ => panic!("unexpected context fixture {index}"),
    }
}

fn findings<'a>(tx: &'a Value, code: &str) -> Vec<&'a Value> {
    tx["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == code)
        .collect()
}

#[test]
fn every_profile_check_is_bound_to_the_exact_baseline_and_rollback_gate() {
    let proposals = cases();
    for base in profiles() {
        for (index, proposal) in proposals.iter().enumerate() {
            let tx = check(&base, proposal);
            let review = &tx["change_report"];
            assert_eq!(tx["strict"], true);
            assert_eq!(tx["native_verified"], false);
            assert_eq!(review["sha256"]["baseline"], hash(&base));
            assert_eq!(review["sha256"]["proposal"], hash(proposal));
            assert_eq!(tx["rollback_gate"]["required"], true);
            if let Some(code) = dependency(index) {
                let hits = findings(&tx, code);
                assert_eq!(hits.len(), 1, "case {index}: {}", tx["findings"]);
                assert_eq!(tx["rollback_gate"]["verified"], false);
                if matches!(code, "ASM_HTTP_REQUIRED" | "ACCESS_HTTP_REQUIRED") {
                    assert_eq!(tx["status"], "FAIL");
                    assert_eq!(hits[0]["level"], "FAIL");
                    assert!(findings(&tx, "WEBSECURITY_HTTP_PROFILE").is_empty());
                } else {
                    assert_eq!(tx["status"], "FAIL");
                    assert_eq!(hits[0]["f5_reference"]["message_id"], "01070734");
                }
            } else {
                assert!(
                    matches!(tx["status"].as_str(), Some("PASS" | "REVIEW")),
                    "case {index}: {}",
                    tx["findings"]
                );
            }
            assert_eq!(
                tx["rollback_gate"]["verified"],
                tx["status"] == "PASS",
                "case {index}"
            );
            if tx["status"] == "PASS" {
                assert_eq!(tx["generated_rollback"]["matches_baseline"], true);
                assert_eq!(tx["generated_rollback"]["native_verified"], false);
            } else {
                assert_eq!(review["decision"], "BLOCK");
            }
        }
    }
}

#[test]
fn missing_http_in_a_tcp_web_security_pair_does_not_gain_rollback_proof() {
    for base in profiles() {
        let bad = check(&base, &listener("tcp websecurity"));
        assert_eq!(bad["status"], "FAIL");
        assert!(bad["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "WEBSECURITY_HTTP_PROFILE"));
        let good = check(&base, &listener("tcp http websecurity"));
        assert_eq!(good["status"], "PASS");
        assert_eq!(good["rollback_gate"]["verified"], true);
    }
}

#[test]
fn split_and_custom_contexts_do_not_inherit_stock_rejections() {
    let base = format!("{}ltm profile tcp /Common/back_tcp {{ defaults-from /Common/tcp }}\nltm profile http /Common/back_http {{ defaults-from /Common/http }}\n",profiles()[0]);
    for (bundle, code) in [
        (
            "tcp:clientside back_tcp:serverside http",
            "TCP_CONTEXT_INCOMPLETE",
        ),
        (
            "tcp back_http:clientside http:serverside",
            "HTTP_CONTEXT_INCOMPLETE",
        ),
        ("tcp back_http websecurity", "WEBSECURITY_HTTP_PROFILE"),
    ] {
        let report = check(&base, &listener(bundle));
        assert!(
            findings(&report, code).is_empty(),
            "{bundle}: {}",
            report["findings"]
        );
        assert_ne!(report["status"], "FAIL");
    }
    for (bundle, code) in [
        ("back_tcp:clientside http", "TCP_CONTEXT_INCOMPLETE"),
        ("tcp back_http:serverside", "HTTP_CONTEXT_INCOMPLETE"),
    ] {
        let report = check(&base, &listener(bundle));
        let hits = findings(&report, code);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["level"], "REVIEW");
        assert!(hits[0].get("f5_reference").is_none());
        assert_eq!(report["rollback_gate"]["verified"], false);
    }
}

#[test]
fn partial_merges_and_transactions_check_the_resulting_listener_once() {
    let base = format!("{}{}", profiles()[0], listener("tcp http websecurity"));
    for (profiles, code) in [
        (
            "/Common/tcp { context serverside } /Common/http { }",
            "TCP_CONTEXT_INCOMPLETE",
        ),
        (
            "/Common/tcp { } /Common/http { context clientside }",
            "HTTP_CONTEXT_INCOMPLETE",
        ),
        (
            "/Common/tcp { } /Common/clientssl { context clientside } /Common/websecurity { }",
            "WEBSECURITY_HTTP_PROFILE",
        ),
    ] {
        let attachments = format!("{{ {profiles} }}");
        for (mode,proposal) in [
            ("merge",format!("ltm virtual /Common/ctx91_listener {{ profiles {attachments} }}\n")),
            ("transaction",format!("modify ltm virtual /Common/ctx91_listener profiles replace-all-with {attachments}")),
        ] {
            let report=verify_config(mode,&base,&proposal,"",TARGET,0,None,true);
            assert_eq!(report["status"],"FAIL","{mode}: {}",report["findings"]);
            assert_eq!(findings(&report,code).len(),1,"{mode}: {}",report["findings"]);
            assert_eq!(report["rollback_gate"]["verified"],false);
            let other=verify_config(mode,&base,&proposal,"","17.5.1.5",0,None,true);
            assert!(findings(&other,code).is_empty());
        }
    }
}

#[test]
fn new_transaction_does_not_duplicate_the_shared_diagnostic() {
    for (bundle, code) in [
        ("tcp:clientside", "TCP_CONTEXT_INCOMPLETE"),
        ("tcp:all http:clientside", "HTTP_CONTEXT_INCOMPLETE"),
    ] {
        let proposed = listener(bundle);
        let body = proposed.trim_end().strip_suffix(" }").unwrap();
        let command = format!(
            "create {}",
            body.replacen(" { destination", " destination", 1)
                .replace(" profiles {", " profiles add {")
        );
        let report = verify_config(
            "transaction",
            &profiles()[0],
            &command,
            "",
            TARGET,
            0,
            None,
            true,
        );
        assert_eq!(findings(&report, code).len(), 1, "{}", report["findings"]);
        assert_eq!(report["status"], "FAIL");
    }
}
