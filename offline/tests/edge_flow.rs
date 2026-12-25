//! Synthetic probes of three independent listeners. No DNS question, TLS
//! handshake, packet, WAF request or live firewall decision is executed.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const BASE: &str = "sys provision ltm { level nominal }\nsys provision asm { level nominal }\n";
const FILTER:&str="security firewall policy /Common/filter { rules { trusted_tcp { action accept ip-protocol tcp source { addresses { 192.0.2.8 } } } rest_tcp { action drop ip-protocol tcp } trusted_udp { action accept ip-protocol udp source { addresses { 192.0.2.8 } } } rest_udp { action drop ip-protocol udp } } }\n";
const WEB:&str="ltm node /Common/server { address 192.0.2.111 }
ltm pool /Common/origin { members { /Common/server:8080 { address 192.0.2.111 } } monitor /Common/http }
asm policy /Common/guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/front { controls { asm } requires { http } rules { protect { ordinal 0 actions { 0 { asm enable policy /Common/guard } } } } strategy /Common/first-match }
ltm virtual /Common/web { destination /Common/198.51.100.111:443 ip-protocol tcp pool /Common/origin fw-enforced-policy /Common/filter profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } /Common/clientssl { context clientside } } policies { /Common/front { } } }
";
const SITE:&str="gtm datacenter /Common/east { }
gtm monitor tcp /Common/probe { defaults-from /Common/tcp interval 5 timeout 16 }
gtm server /Common/host { datacenter /Common/east product generic-host devices { device { addresses { 198.51.100.111 } } } virtual-servers { site { destination 198.51.100.111:443 monitor /Common/probe } } }
gtm pool a /Common/pub { load-balancing-mode global-availability alternate-mode none fallback-mode none ttl 5 members { /Common/host:site { member-order 0 } } }
gtm wideip a /Common/edge91.example.invalid { pools { /Common/pub { order 0 } } }
";
const DNS:&str="ltm profile dns /Common/query { defaults-from /Common/dns }
ltm virtual /Common/udp_query { destination /Common/203.0.113.53:53 ip-protocol udp fw-enforced-policy /Common/filter profiles { /Common/udp { } /Common/query { } } }
ltm virtual /Common/tcp_query { destination /Common/203.0.113.53:53 ip-protocol tcp fw-enforced-policy /Common/filter profiles { /Common/tcp { } /Common/query { } } }
";
fn inventory() -> String {
    format!("{FILTER}{WEB}{SITE}{DNS}")
}
fn probe(service: &str, client: u8) -> String {
    let source = format!("192.0.2.{client}");
    if service == "web" {
        json!({"source":source,"destination":"198.51.100.111","protocol":"tcp","port":443,"hostname":"edge91.example.invalid","uri":"/shop?private=yes"}).to_string()
    } else {
        json!({"source":source,"destination":"203.0.113.53","protocol":service,"port":53})
            .to_string()
    }
}
fn trace(text: &str, service: &str, client: u8) -> Value {
    let r = verify_with_flow(
        "audit",
        text,
        "",
        "",
        "17.5.1.6",
        0,
        None,
        true,
        Some(&probe(service, client)),
    );
    assert_eq!(r["flow"]["status"], "BASELINE", "{r}");
    assert_eq!(r["native_verified"], false);
    r["flow"]["before"].clone()
}
fn dns(t: &Value, protocol: &str, status: &str) {
    let d = &t["dns"];
    assert_eq!(d["status"], status, "{t}");
    assert_eq!(d["transport"], protocol);
    assert_eq!(d["wide_ip_count"], 1);
    for key in ["native_verified", "traffic_verified", "response_verified"] {
        assert_eq!(d[key], false);
    }
    for value in [
        "192.0.2.",
        "edge91.example.invalid",
        "198.51.100.",
        "private",
    ] {
        assert!(!d.to_string().contains(value));
    }
    assert!(t["pool"].is_null());
    assert!(t.get("waf").is_none());
    assert!(t["warnings"].as_array().unwrap().contains(&d["reason"]));
}

#[test]
fn a_shared_enforced_policy_can_stop_dns_and_https_independently() {
    let text = inventory();
    for service in ["udp", "tcp", "web"] {
        for client in [8, 9] {
            let r = verify_with_flow(
                "merge",
                BASE,
                &text,
                "",
                "17.5.1.6",
                0,
                None,
                true,
                Some(&probe(service, client)),
            );
            assert_eq!(r["status"], "REVIEW", "{r}");
            assert_eq!(r["flow"]["review"], true);
            assert_ne!(r["rollback_gate"]["verified"], true);
            assert_eq!(r["flow"]["before"]["outcome"], "NO_MATCH");
            let t = &r["flow"]["after"];
            let fw = &t["firewall"];
            assert_eq!(
                fw["enforced"]["action"],
                if client == 8 { "accept" } else { "drop" }
            );
            assert_eq!(fw["traffic_verified"], false);
            assert!(fw["staged"].is_null());
            if service != "web" {
                dns(
                    t,
                    service,
                    if client == 8 { "CANDIDATE" } else { "BLOCKED" },
                );
                assert_eq!(t["dns"]["profile"], "/Common/query");
                assert_eq!(
                    t["outcome"],
                    if client == 8 { "NO_POOL" } else { "AFM_DROP" }
                );
            } else if client == 8 {
                assert!(t.get("dns").is_none());
                assert_eq!(t["waf"]["status"], "SELECTED");
                assert_eq!(t["waf"]["client_ssl"], true);
                assert_eq!(t["waf"]["candidate_pool"], "/Common/origin");
                assert_eq!(t["waf"]["enforcement_verified"], false);
            } else {
                assert_eq!(t["outcome"], "AFM_DROP");
                assert!(t.get("waf").is_none());
                assert!(t.get("dns").is_none());
            }
        }
    }
}

#[test]
fn staging_and_port_exceptions_do_not_grant_other_paths() {
    let udp_staged = inventory().replace("udp fw-enforced-policy", "udp fw-staged-policy");
    let udp = trace(&udp_staged, "udp", 9);
    dns(&udp, "udp", "CANDIDATE");
    assert_eq!(udp["firewall"]["staged"]["action"], "drop");
    dns(&trace(&udp_staged, "tcp", 9), "tcp", "BLOCKED");
    assert_eq!(trace(&udp_staged, "web", 9)["outcome"], "AFM_DROP");
    let staged = inventory().replace("fw-enforced-policy", "fw-staged-policy");
    let t = trace(&staged, "web", 9);
    assert_eq!(t["firewall"]["staged"]["action"], "drop");
    assert_eq!(t["waf"]["status"], "SELECTED");
    let no_filter = inventory().replace("fw-enforced-policy /Common/filter ", "");
    dns(&trace(&no_filter, "udp", 9), "udp", "CANDIDATE");
    for port in [53, 443] {
        let text = inventory().replace(
            "tcp source",
            &format!("tcp destination {{ ports {{ {port} }} }} source"),
        );
        dns(&trace(&text, "udp", 8), "udp", "CANDIDATE");
        dns(
            &trace(&text, "tcp", 8),
            "tcp",
            if port == 53 { "CANDIDATE" } else { "BLOCKED" },
        );
        let web = trace(&text, "web", 8);
        if port == 443 {
            assert_eq!(web["waf"]["status"], "SELECTED");
        } else {
            assert_eq!(web["outcome"], "AFM_DROP");
            assert!(web.get("waf").is_none());
        }
    }
}

#[test]
fn missing_or_ambiguous_dns_and_firewall_profiles_are_held() {
    for text in [
        inventory().replace("defaults-from /Common/dns", "defaults-from /Common/absent"),
        inventory().replace("/Common/query { }", "/Common/unknown { }"),
        inventory().replace("/Common/udp { }", "/Common/tcp { }"),
        inventory().replace(
            "udp fw-enforced-policy /Common/filter",
            "udp fw-enforced-policy /Common/missing",
        ),
        inventory().replace("/Common/query { }", "/Common/query { } /Common/dns { }"),
        inventory().replace(
            "defaults-from /Common/dns",
            "defaults-from /Common/dns defaults-from /Common/dns",
        ),
        format!(
            "{}ltm profile http /Common/query {{ defaults-from /Common/http }}\n",
            inventory()
        ),
    ] {
        dns(&trace(&text, "udp", 8), "udp", "UNRESOLVED");
    }
    let reject = inventory().replace("action drop", "action reject");
    let t = trace(&reject, "udp", 9);
    dns(&t, "udp", "BLOCKED");
    assert_eq!(t["outcome"], "AFM_REJECT");
    let builtin = inventory().replace("/Common/query { }", "/Common/dns { }");
    dns(&trace(&builtin, "udp", 8), "udp", "CANDIDATE");
    let shifted = inventory().replace("53:53 ip-protocol udp", "53:5353 ip-protocol udp");
    let t = trace(&shifted, "udp", 8);
    assert_eq!(t["outcome"], "NO_MATCH");
    assert!(t.get("dns").is_none());
}

#[test]
fn a_declared_listener_cannot_certify_publication_or_https_decryption() {
    let broken = inventory().replace("pools { /Common/pub", "pools { /Common/missing");
    let t = trace(&broken, "udp", 8);
    dns(&t, "udp", "CANDIDATE");
    assert!(t["dns"]["reason"]
        .as_str()
        .unwrap()
        .contains("do not prove"));
    let clear = inventory().replace(" /Common/clientssl { context clientside }", "");
    let web = trace(&clear, "web", 8);
    let waf = &web["waf"];
    assert_eq!(waf["client_ssl"], false);
    assert_eq!(waf["status"], "SELECTED");
    assert_eq!(waf["enforcement_verified"], false);
    assert!(waf["reason"]
        .as_str()
        .unwrap()
        .contains("plaintext HTTP on port 443"));
    assert!(web["warnings"].as_array().unwrap().contains(&waf["reason"]));
    let wrong = inventory().replace("context clientside", "context serverside");
    assert_eq!(trace(&wrong, "web", 8)["waf"]["status"], "UNRESOLVED");
}
