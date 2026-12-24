//! Synthetic listener probes. No test here provisions AFM or sends packets.
use bigip_offline::{verify_requests, verify_with_flow};
use serde_json::{json, Value};

const REQUEST: &str =
    r#"{"source":"192.0.2.8","destination":"198.51.100.98","port":80,"protocol":"tcp"}"#;
const FALLBACK: &str = "fallback { action drop ip-protocol tcp }";
const ALLOW: &str = "clients { action accept ip-protocol tcp }";
const POLICY: &str = "/Common/filter";
const LIST: &str = "/Common/rules";

fn service(rules: &str) -> String {
    format!("ltm pool /Common/main {{ members {{ /Common/192.0.2.71:8080 {{ }} }} }}
security firewall policy {POLICY} {{ rules {{ {rules} }} }}
ltm virtual /Common/edge {{ destination /Common/198.51.100.98:80 ip-protocol tcp pool /Common/main profiles {{ /Common/tcp {{ }} }} fw-enforced-policy {POLICY} }}
")
}

fn probe(base: &str, req: &str) -> Value {
    let r = verify_with_flow("audit", base, "", "", "17.5.1.6", 0, None, true, Some(req));
    let trace = &r["flow"]["before"];
    assert_eq!(r["flow"]["review"], true, "{r}");
    assert_eq!(trace["firewall"]["native_verified"], false);
    assert_eq!(trace["firewall"]["traffic_verified"], false);
    assert!(trace["warnings"].to_string().contains("provisioning"));
    trace.clone()
}

fn hidden(t: &Value, outcome: &str) {
    assert_eq!(t["outcome"], outcome, "{t}");
    assert!(t["pool"].is_null() && t["default_pool"].is_null());
    assert_eq!(t["members"], json!([]));
    assert!(t.get("waf").is_none() && t.get("priority").is_none());
}

fn held(base: &str) {
    let t = probe(base, REQUEST);
    hidden(&t, "UNRESOLVED_FIREWALL");
    let entry = &t["firewall"]["enforced"];
    assert_eq!(entry["status"], "UNRESOLVED");
    assert!(entry["action"].is_null() && entry["rule"].is_null());
}

#[test]
fn rc30_style_inline_and_linked_bindings_support_both_address_families() {
    for v6 in [false, true] {
        for proto in ["tcp", "udp"] {
            for staged in [false, true] {
                for linked in [false, true] {
                    let mut base = if linked {
                        format!(
                            "security firewall rule-list {LIST} {{ rules {{ {ALLOW} }} }}\n{}",
                            service("attach { rule-list /Common/rules }")
                        )
                    } else {
                        service(ALLOW)
                    };
                    let mut request = REQUEST.replace("tcp", proto);
                    base = base.replace("tcp", proto);
                    if staged {
                        base = base.replace("fw-enforced", "fw-staged");
                    }
                    if v6 {
                        base = base
                            .replace(
                                "198.51.100.98:80",
                                "2001:db8:1::24.80 source 2001:db8:3::/64",
                            )
                            .replace("192.0.2.71:8080", "2001:db8:2::7.8080");
                        request = request
                            .replace("198.51.100.98", "2001:db8:1::24")
                            .replace("192.0.2.8", "2001:db8:3::5");
                    }
                    let t = probe(&base, &request);
                    let mode = if staged { "staged" } else { "enforced" };
                    let e = &t["firewall"][mode];
                    assert_eq!(t["pool"], "/Common/main", "{t}");
                    assert_eq!(e["status"], "MATCH");
                    assert_eq!(e["policy"], POLICY);
                    assert_eq!(e["rule"], "clients");
                    assert_eq!(
                        e["rule_list"],
                        if linked { json!(LIST) } else { Value::Null }
                    );
                    assert_eq!(e["checked"], 1);
                    assert_eq!(e["action"], "accept");
                }
            }
        }
    }
}

#[test]
fn explicit_denials_or_unresolved_enforcement_hide_downstream_waf() {
    let base=format!("asm policy /Common/shield {{ active }}
ltm policy /Common/asm_binding {{ controls {{ asm }} requires {{ http }} rules {{ inspect {{ actions {{ 0 {{ asm enable policy /Common/shield }} }} }} }} strategy /Common/first-match }}
{}",service(ALLOW).replace("profiles {","policies { /Common/asm_binding { } } profiles { /Common/http { } /Common/websecurity { }"));
    for action in [
        "accept",
        "accept-decisively",
        "accept-decisive",
        "reject",
        "drop",
        "unknown",
    ] {
        let b = base.replace("action accept", &format!("action {action}"));
        let t = probe(&b, REQUEST);
        match action {
            "drop" => hidden(&t, "AFM_DROP"),
            "reject" => hidden(&t, "AFM_REJECT"),
            "unknown" | "accept-decisive" => hidden(&t, "UNRESOLVED_FIREWALL"),
            _ => assert_eq!(t["waf"]["status"], "SELECTED"),
        }
        let staged = probe(&b.replace("fw-enforced", "fw-staged"), REQUEST);
        assert_eq!(staged["waf"]["candidate_pool"], "/Common/main");
        assert!(staged["firewall"]["enforced"].is_null());
    }
}

#[test]
fn dual_policies_cannot_overrule_each_other() {
    let b = format!(
        "security firewall policy /Common/trial {{ rules {{ {FALLBACK} }} }}\n{}",
        service(ALLOW).replace(
            "fw-enforced-policy",
            "fw-staged-policy /Common/trial fw-enforced-policy"
        )
    );
    let t = probe(&b, REQUEST);
    assert_eq!(t["firewall"]["staged"]["action"], "drop");
    assert_eq!(t["firewall"]["enforced"]["action"], "accept");
    assert_eq!(t["pool"], "/Common/main");
    let missing = probe(
        &b.replace(
            "fw-staged-policy /Common/trial",
            "fw-staged-policy /Common/absent",
        ),
        REQUEST,
    );
    assert_eq!(missing["firewall"]["staged"]["status"], "UNRESOLVED");
    assert_eq!(missing["pool"], "/Common/main");
    let swapped = b
        .replace("fw-staged-policy", "fw-temp")
        .replace("fw-enforced-policy", "fw-staged-policy")
        .replace("fw-temp", "fw-enforced-policy");
    hidden(&probe(&swapped, REQUEST), "AFM_DROP");
}

#[test]
fn first_enabled_match_follows_declaration_order_and_protocol() {
    let skip =
        "aaa { action reject ip-protocol tcp status disabled } bbb { action drop ip-protocol udp }";
    let b = service(&format!("{skip} {ALLOW} {FALLBACK}"));
    let t = probe(&b, REQUEST);
    assert_eq!(t["firewall"]["enforced"]["checked"], 3);
    assert_eq!(t["firewall"]["enforced"]["rule"], "clients");
    hidden(
        &probe(&b.replace("status disabled", "status enabled"), REQUEST),
        "AFM_REJECT",
    );
    hidden(
        &probe(&service(&format!("{FALLBACK} {ALLOW}")), REQUEST),
        "AFM_DROP",
    );
    let any = probe(&service("first { action accept ip-protocol any }"), REQUEST);
    assert_eq!(any["pool"], "/Common/main");
    let miss = probe(&service(skip), REQUEST);
    hidden(&miss, "UNRESOLVED_FIREWALL");
    assert_eq!(miss["firewall"]["enforced"]["status"], "NO_MATCH");
}

#[test]
fn source_and_destination_addresses_and_ports_are_conjunctive() {
    let scoped="clients { action accept ip-protocol tcp source { addresses { 192.0.2.8/31 192.0.2.16 } ports { 8080-8085 9200 } } destination { addresses { 198.51.100.98 } ports { 80 } } }";
    let b = service(&format!("{scoped} {FALLBACK}"));
    held(&b);
    for (address, port, expected) in [
        ("192.0.2.8", 8080, "POOL"),
        ("192.0.2.9", 8085, "POOL"),
        ("192.0.2.16", 9200, "POOL"),
        ("192.0.2.8", 8086, "AFM_DROP"),
        ("192.0.2.10", 8081, "AFM_DROP"),
    ] {
        let q = REQUEST.replace("192.0.2.8", address).replace(
            "\"port\":80",
            &format!("\"source_port\":{port},\"port\":80"),
        );
        let t = probe(&b, &q);
        assert_eq!(t["outcome"], expected, "{t}");
    }
    // Missing source port is irrelevant for an explicitly disjoint destination.
    hidden(
        &probe(&b.replace("ports { 80 }", "ports { 443 }"), REQUEST),
        "AFM_DROP",
    );
}

#[test]
fn linked_rule_list_preserves_inner_and_outer_fallthrough() {
    let b=format!("security firewall address-list /Common/staff {{ addresses {{ 192.0.2.8/31 }} }}
security firewall port-list /Common/ports {{ ports {{ 80 443 }} }}
security firewall rule-list {LIST} {{ rules {{ grant {{ action accept ip-protocol tcp source {{ address-lists {{ /Common/staff }} }} destination {{ port-lists {{ /Common/ports }} }} }} }} }}
{}",service(&format!("check {{ rule-list {LIST} }} {FALLBACK}")));
    let hit = probe(&b, REQUEST);
    assert_eq!(hit["firewall"]["enforced"]["rule_list"], LIST);
    assert_eq!(hit["firewall"]["enforced"]["rule"], "grant");
    let miss = probe(&b, &REQUEST.replace("192.0.2.8", "192.0.2.10"));
    hidden(&miss, "AFM_DROP");
    assert_eq!(miss["firewall"]["enforced"]["checked"], 2);
    assert!(miss["firewall"]["enforced"]["rule_list"].is_null());
    for name in [
        "rule-list /Common/rules",
        "address-list /Common/staff",
        "port-list /Common/ports",
    ] {
        held(&b.replacen(name, &format!("{name}_absent"), 1));
    }
}

#[test]
fn decisively_requires_the_exact_single_token_and_respects_selectors() {
    let base = service(&format!("client {{ action accept-decisively ip-protocol tcp source {{ addresses {{ 192.0.2.8 }} }} }} {FALLBACK}"));
    for mode in ["enforced", "staged"] {
        let b = base.replace("fw-enforced", &format!("fw-{mode}"));
        let hit = probe(&b, REQUEST);
        assert_eq!(hit["firewall"][mode]["action"], "accept-decisively");
        assert_eq!(hit["pool"], "/Common/main");
        let miss = probe(&b, &REQUEST.replace("0.2.8", "0.2.9"));
        assert_eq!(miss["firewall"][mode]["action"], "drop");
    }
    held(&base.replace("accept-decisively", "accept decisively"));
    held(&base.replace("accept-decisively", "accept-decisive"));
}

#[test]
fn rejected_decisive_and_noncanonical_selectors_cannot_imply_a_match() {
    for (action, source) in [("accept-decisive", "192.0.2.8"), ("accept", "192.0.2.9/31")] {
        let rules = format!(
            "clients {{ action {action} ip-protocol tcp source {{ addresses {{ {source} }} }} }} {FALLBACK}"
        );
        let base = service(&rules);
        held(&base);
        let staged = probe(&base.replace("fw-enforced", "fw-staged"), REQUEST);
        assert_eq!(staged["firewall"]["staged"]["status"], "UNRESOLVED");
        assert!(staged["firewall"]["staged"]["action"].is_null());
        assert_eq!(staged["pool"], "/Common/main");
    }
}

#[test]
fn malformed_and_ambiguous_rules_do_not_reach_later_actions() {
    for change in [
        "action unknown ip-protocol tcp",
        "action accept ip-protocol unknown",
        "action accept action drop ip-protocol tcp",
        "action accept ip-protocol tcp status scheduled",
        "action accept ip-protocol tcp source { addresses { 192.0.2.999 } }",
        "action accept ip-protocol tcp source { addresses { 192.0.2.9/31 } }",
        "action accept ip-protocol tcp source { addresses { 192.0.2.8/33 } }",
        "action accept ip-protocol tcp destination { ports { 65536 } }",
        "action accept ip-protocol tcp destination { ports { 80-70 } }",
        "action accept ip-protocol tcp destination { ports { } }",
        "action accept ip-protocol tcp destination { ports { 80 } ports { 443 } }",
        "rule-list /Common/nonexistent",
    ] {
        held(&service(&format!("first {{ {change} }} {ALLOW}")))
    }
    held(&service(&format!("{ALLOW} {ALLOW}")));
    held(&service(&format!(
        "first {{ action accept ip-protocol tcp }} {}",
        (0..128)
            .map(|i| format!("item{i} {{ action accept ip-protocol tcp }}"))
            .collect::<String>()
    )));
    held(&service(&format!(
        "first {{ action accept ip-protocol tcp source {{ addresses {{ {} }} }} }}",
        "192.0.2.8 ".repeat(1025)
    )));
}

#[test]
fn network_and_route_domain_uncertainty_cannot_be_ignored() {
    let b = service(ALLOW);
    for companion in [
        "net route-domain /Common/0 { id 0 fw-enforced-policy /Common/outer }",
        "security firewall global-rules { enforced-policy /Common/outer }",
    ] {
        let r = verify_with_flow(
            "audit",
            &b,
            "",
            companion,
            "17.5.1.6",
            0,
            None,
            true,
            Some(REQUEST),
        );
        hidden(&r["flow"]["before"], "UNRESOLVED_FIREWALL");
    }
    let scoped =
        service("allow { action accept ip-protocol tcp source { addresses { 192.0.2.8 } } }")
            .replace("100.98:80", "100.98%2:80");
    let q = REQUEST
        .replace("100.98", "100.98%2")
        .replace("0.2.8", "0.2.8%2");
    hidden(&probe(&scoped, &q), "UNRESOLVED_FIREWALL");
    assert_eq!(
        probe(&scoped.replace("0.2.8", "0.2.8%2"), &q)["outcome"],
        "POOL"
    );
    let duplicate = verify_with_flow(
        "audit",
        &b,
        "",
        &b,
        "17.5.1.6",
        0,
        None,
        true,
        Some(REQUEST),
    );
    assert_eq!(duplicate["status"], "ERROR");
    assert!(duplicate.get("flow").is_none());
}

#[test]
fn source_port_is_optional_but_typed_and_bounded() {
    let b = service(ALLOW);
    let base = verify_with_flow("audit", &b, "", "", "", 0, None, true, Some(REQUEST));
    assert!(base["flow"]["request"].get("source_port").is_none());
    for p in ["0", "65536", "-1", "3.5", "null", "\"80\""] {
        let q = REQUEST.replace("\"port\":80", &format!("\"source_port\":{p},\"port\":80"));
        let report = verify_with_flow("audit", &b, "", "", "", 0, None, true, Some(&q));
        assert_eq!(report["status"], "ERROR");
    }
    let csv = "source,destination,port,protocol,source_port\n192.0.2.8,198.51.100.98,80,tcp,8080\n";
    let suite = verify_requests("audit", &b, "", "", "", 0, None, true, None, Some(csv));
    assert_eq!(suite["suite"]["cases"][0]["request"]["source_port"], 8080);
    assert_eq!(
        suite["suite"]["cases"][0]["before"]["firewall"]["enforced"]["action"], "accept",
        "{suite}"
    );
}

#[test]
fn comparison_and_manual_restore_recompute_the_enforced_decision() {
    let b = format!(
        "security firewall policy /Common/deny {{ rules {{ {FALLBACK} }} }}\n{}",
        service(ALLOW)
    );
    let c = b.replace(
        "fw-enforced-policy /Common/filter",
        "fw-enforced-policy /Common/deny",
    );
    let undo = "modify ltm virtual /Common/edge fw-enforced-policy /Common/filter";
    let r = verify_with_flow(
        "compare",
        &b,
        &c,
        "",
        "17.5.1.6",
        0,
        Some(undo),
        false,
        Some(REQUEST),
    );
    let f = &r["flow"];
    assert_eq!(f["before"]["pool"], "/Common/main");
    hidden(&f["after"], "AFM_DROP");
    assert!(f["changed_fields"]
        .as_array()
        .unwrap()
        .contains(&json!("firewall")));
    assert_eq!(
        f["rollback"]["trace"]["firewall"], f["before"]["firewall"],
        "{r}"
    );
    assert_eq!(f["rollback"]["matches_modeled_path"], true);
    assert_eq!(f["status"], "INDETERMINATE");
    assert_eq!(f["review"], true);
}
