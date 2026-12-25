//! Synthetic flow and dependency replays only. A structural delete never
//! proves that AFM was provisioned, that the rule fired, or that undo worked live.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::{json, Value};

const V: &str = "17.5.1.6";
const BASE: &str = "sys global-settings { hostname pair.example.invalid }\n";
const SRC: &str = "security firewall port-list /Common/client_ports";
const DST: &str = "security firewall port-list /Common/web_ports";
const RULES: &str = "security firewall rule-list /Common/rules";
const FILTER: &str = "security firewall policy /Common/guard";
const VIP: &str = "ltm virtual /Common/vip";
const CHANGE:&str="security firewall port-list /Common/client_ports { ports { 49100-49102 50101 } }
security firewall port-list /Common/web_ports { ports { 8442-8444 } }
security firewall rule-list /Common/rules { rules { allow { action accept ip-protocol tcp source { addresses { 192.0.2.17 } port-lists { /Common/client_ports } } destination { port-lists { /Common/web_ports } } } backup { action drop ip-protocol tcp } } }
security firewall policy /Common/guard { rules { delegate { rule-list /Common/rules } } }
ltm pool /Common/app { members { /Common/192.0.2.81:8080 { } } }
ltm virtual /Common/vip { destination /Common/198.51.100.90:8443 ip-protocol tcp pool /Common/app profiles { /Common/tcp { } } fw-enforced-policy /Common/guard }
";
const UNDO: &str = "delete ltm virtual /Common/vip
delete security firewall policy /Common/guard
delete security firewall rule-list /Common/rules
delete security firewall port-list /Common/client_ports
delete security firewall port-list /Common/web_ports
delete ltm pool /Common/app
";
fn merge(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", V, 0, undo, true)
}
fn trace(text: &str, src: Option<u16>) -> Value {
    let mut req = json!({"source":"192.0.2.17","destination":"198.51.100.90","port":8443,"protocol":if text.contains("ip-protocol udp"){"udp"}else{"tcp"}});
    if let Some(n) = src {
        req["source_port"] = json!(n);
    }
    let r = verify_with_flow(
        "audit",
        text,
        "",
        "",
        V,
        0,
        None,
        true,
        Some(&req.to_string()),
    );
    let t = &r["flow"]["before"];
    assert_eq!(t["firewall"]["native_verified"], false, "{r}");
    assert_eq!(t["firewall"]["traffic_verified"], false);
    t.clone()
}
fn has(r: &Value, code: &str) -> bool {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == code)
}

#[test]
fn port_lists_route_through_every_reference_but_undo_is_structural_only() {
    for stage in ["enforced", "staged"] {
        let change = CHANGE.replace("enforced", stage);
        for (list, port) in [(SRC, 50444), (DST, 443)] {
            let r = merge(&change, &format!("{list} {{ ports {{ {port} }} }}"), None);
            assert_eq!(r["affected_via"][RULES], list, "{r}");
            assert_eq!(r["affected_via"][FILTER], RULES);
            assert_eq!(r["affected_via"][VIP], FILTER);
            assert_eq!(r["dependency_map"]["indirect"], 1);
        }
        let r = merge(BASE, &change, Some(UNDO));
        assert_eq!(r["status"], "REVIEW", "{r}");
        assert_eq!(r["manual_rollback"]["matches_baseline"], true);
        assert!(has(&r, "UNDO_STRUCTURE_ONLY"));
        assert_eq!(r["rollback_gate"]["verified"], false);
        assert_eq!(r["native_verified"], false);
        for (i, j) in [(0, 1), (1, 2), (2, 3), (2, 4)] {
            let mut cmds: Vec<_> = UNDO.lines().collect();
            cmds.swap(i, j);
            let wrong = cmds.join("\n");
            for script in [
                wrong.clone(),
                format!("create cli transaction\n{wrong}\nsubmit cli transaction"),
            ] {
                let r = merge(BASE, &change, Some(&script));
                assert!(has(&r, "AFM_DELETE_ORDER"), "{r}");
                assert_eq!(r["manual_rollback"]["matches_baseline"], false);
                assert_eq!(r["rollback_gate"]["verified"], false);
            }
        }
    }
}

#[test]
fn no_preexisting_or_unsupported_list_delete_or_implicit_undo() {
    let item = format!("{SRC} {{ ports {{ 12345 }} }}");
    let attempted = format!("delete {SRC}");
    let update = merge(&item, &item.replace("12345", "12346"), Some(&attempted));
    assert!(has(&update, "TRANSACTION"), "{update}");
    for body in [
        "ports { 99999 }",
        "ports { 90-80 }",
        "ports { 222 } custom unmodeled",
        "port-lists { /Common/other }",
    ] {
        let r = merge(BASE, &format!("{SRC} {{ {body} }}"), Some(&attempted));
        assert_ne!(r["status"], "PASS");
        assert_ne!(r["manual_rollback"]["matches_baseline"], true);
    }
    let omit = UNDO.replace(&format!("{attempted}\n"), "");
    let r = merge(BASE, CHANGE, Some(&omit));
    assert_eq!(r["manual_rollback"]["residual_objects"], json!([SRC]));
    assert_eq!(r["rollback_gate"]["verified"], false);
    let forward = verify_config("transaction", &item, &attempted, "", V, 0, None, true);
    assert_eq!(forward["status"], "FAIL");
}

#[test]
fn configured_port_bounds_and_omitted_source_are_independent_of_health() {
    for proto in ["tcp", "udp"] {
        for stage in ["enforced", "staged"] {
            let text = CHANGE.replace("tcp", proto).replace("enforced", stage);
            for (source, action) in [
                (49099, "drop"),
                (49100, "accept"),
                (49101, "accept"),
                (49102, "accept"),
                (49103, "drop"),
                (50101, "accept"),
            ] {
                let t = trace(&text, Some(source));
                assert_eq!(t["firewall"][stage]["action"], action, "{t}");
                assert_eq!(
                    t["outcome"],
                    if action == "accept" || stage == "staged" {
                        "POOL"
                    } else {
                        "AFM_DROP"
                    }
                );
            }
            let t = trace(&text, None);
            assert_eq!(t["firewall"][stage]["status"], "UNRESOLVED");
            assert!(t["firewall"][stage]["reason"]
                .as_str()
                .unwrap()
                .contains("source port"));
            assert_eq!(
                t["outcome"],
                if stage == "staged" {
                    "POOL"
                } else {
                    "UNRESOLVED_FIREWALL"
                }
            );
            let disjoint = trace(&text.replace("8442-8444", "443"), None);
            assert_eq!(disjoint["firewall"][stage]["action"], "drop");
        }
    }
}

#[test]
fn missing_or_ambiguous_selector_never_unlocks_a_configured_application() {
    for target in [SRC, DST] {
        let missing = CHANGE.replacen(target, &format!("{target}_unused"), 1);
        let r = merge(BASE, &missing, None);
        assert!(has(&r, "AFM_PORT_LIST_REFERENCE"), "{r}");
        assert_eq!(r["status"], "REVIEW");
        assert_eq!(
            trace(&missing, Some(49101))["outcome"],
            "UNRESOLVED_FIREWALL"
        );
    }
    for spelling in [
        "0999",
        "49102-49100",
        "49101 { bad x }",
        "65536",
        "0",
        "http",
        "500-510-520",
    ] {
        let t = trace(&CHANGE.replace("49100-49102", spelling), Some(50101));
        assert_eq!(t["outcome"], "UNRESOLVED_FIREWALL", "{t}");
        assert!(t["pool"].is_null() && t["waf"].is_null());
    }
}

// Include a separate ASM policy and a direct firewall policy on the
// same TLS listener. A staged drop never suppresses configured selection.
#[test]
fn waf_preview_stays_behind_the_enforced_port_gate() {
    let text=CHANGE
  .replace("security firewall rule-list /Common/rules","security firewall policy /Common/guard")
  .replace("security firewall policy /Common/guard { rules { delegate { rule-list /Common/rules } } }", "asm policy /Common/inspect { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/attach { controls { asm } requires { http } rules { protect { ordinal 0 actions { 0 { asm enable policy /Common/inspect } } } } strategy /Common/first-match }")
  .replace("profiles { /Common/tcp { } }","policies { /Common/attach { } } profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/websecurity { } }");
    let picked = trace(&text, Some(49100));
    assert_eq!(picked["waf"]["status"], "SELECTED", "{picked}");
    assert_eq!(picked["waf"]["enforcement_verified"], false);
    for absent in [None, Some(49099)] {
        let denied = trace(&text, absent);
        assert!(denied.get("waf").is_none() && denied["pool"].is_null());
        let staged = trace(&text.replace("fw-enforced", "fw-staged"), absent);
        assert_eq!(staged["waf"]["status"], "SELECTED");
    }
    let early = UNDO
        .replace("delete security firewall rule-list /Common/rules\n", "")
        .replace(
            "delete security firewall policy /Common/guard\n",
            "delete ltm policy /Common/attach\ndelete asm policy /Common/inspect\n",
        )
        .to_owned()
        + "delete security firewall policy /Common/guard\n";
    let r = merge(BASE, &text, Some(&early));
    assert!(has(&r, "AFM_DELETE_ORDER"), "{r}");
}

#[test]
fn extra_selector_syntax_does_not_hide_a_referenced_list() {
    let early = format!("delete {SRC}\n{UNDO}");
    for alternate in [
        "client_ports",
        "\"/Common/client_ports\"",
        "/Common/client_ports { }",
        "/Common/client_ports { custom option }",
    ] {
        let text = CHANGE.replace(
            "port-lists { /Common/client_ports }",
            &format!("port-lists {{ {alternate} }}"),
        );
        let r = merge(BASE, &text, Some(&early));
        assert!(has(&r, "AFM_DELETE_ORDER"), "{r}");
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
}

#[test]
fn refused_merge_list_cannot_supply_a_configured_packet_decision() {
    let request = r#"{"source":"192.0.2.17","source_port":49100,"destination":"198.51.100.90","port":8443,"protocol":"tcp"}"#;
    for mode in ["enforced", "staged"] {
        let text = CHANGE.replace("fw-enforced", &format!("fw-{mode}"));
        let r = verify_with_flow(
            "merge",
            BASE,
            &text,
            "",
            V,
            0,
            Some(UNDO),
            true,
            Some(request),
        );
        let after = &r["flow"]["after"];
        assert_eq!(r["status"], "REVIEW", "{r}");
        assert!(has(&r, "AFM_PORT_LIST_FORMAT"));
        assert_eq!(r["manual_rollback"]["matches_baseline"], true);
        assert_eq!(r["rollback_gate"]["verified"], false);
        assert_eq!(after["firewall"][mode]["status"], "UNRESOLVED");
        assert_eq!(
            after["outcome"],
            if mode == "staged" {
                "POOL"
            } else {
                "UNRESOLVED_FIREWALL"
            }
        );
        let imported = trace(&text, Some(49100));
        assert_eq!(imported["firewall"][mode]["status"], "MATCH");
    }
}
