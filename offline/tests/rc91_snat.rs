//! Local SNAT graph and recovery tests. No live address selection is inferred.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::{json, Value};

const TARGET: &str = "17.5.1.6";
const BASE: &str = "sys provision ltm { level nominal }\n";
const NAMED: &str = "ltm snat-translation /Common/client { address 192.0.2.18 }\n";
const POOL: &str = "ltm snatpool /Common/egress { members { /Common/client } }\n";
const TRANSLATE: &str = "type snat pool /Common/egress";
const REQUEST: &str =
    r#"{"source":"192.0.2.8","destination":"198.51.100.41","port":80,"protocol":"tcp"}"#;

fn listener(mode: &str) -> String {
    format!("ltm pool /Common/p {{ members {{ /Common/192.0.2.8:8080 {{ }} }} monitor /Common/http }}
ltm virtual /Common/site {{ destination /Common/198.51.100.41:80 ip-protocol tcp pool /Common/p profiles {{ /Common/tcp {{ }} /Common/http {{ }} }} source-address-translation {{ {mode} }} }}
")
}

fn service(members: &str) -> String {
    format!(
        "{NAMED}{}{}",
        POOL.replace("/Common/client", members),
        listener(TRANSLATE)
    )
}

fn check(change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", BASE, change, "", TARGET, 0, undo, true)
}

fn audit(config: &str) -> Value {
    verify_with_flow(
        "audit",
        config,
        "",
        "",
        TARGET,
        0,
        None,
        true,
        Some(REQUEST),
    )["flow"]["before"]
        .clone()
}

fn held_early_removal(change: &str, target: &str) {
    let r = check(change, None);
    assert_eq!(r["status"], "PASS", "{r}");
    let undo = r["generated_rollback"]["script"].as_str().unwrap();
    let early = format!("delete {target}");
    assert!(undo.lines().any(|line| line == early));
    assert_ne!(undo.lines().next().unwrap(), early);
    let retry = check(change, Some(undo));
    assert_eq!(retry["rollback_gate"]["verified"], true, "{retry}");
    assert_eq!(retry["native_verified"], false);
    let wrong = std::iter::once(early.as_str())
        .chain(undo.lines().filter(|line| **line != early))
        .collect::<Vec<_>>()
        .join("\n");
    let bad = check(change, Some(&wrong));
    assert_eq!(bad["forward_status"], "PASS");
    assert_eq!(bad["rollback_gate"]["verified"], false, "{bad}");
    assert_eq!(bad["manual_rollback"]["steps"][0]["status"], "FAILED");
    assert!(bad["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "TRANSACTION"
            && f["phase"] == "rollback"
            && f["message"].as_str().unwrap().contains("SNAT")));
}

#[test]
fn standalone_recovery_releases_the_listener_pool_and_translation_in_order() {
    for member in [
        "/Common/client",
        "192.0.2.18",
        "192.0.2.18%0",
        "/Common/192.0.2.18",
    ] {
        let change = service(member);
        held_early_removal(&change, "ltm snatpool /Common/egress");
        held_early_removal(&change, "ltm snat-translation /Common/client");
    }
    for (mode, target) in [
        ("snatpool /Common/egress", "ltm snatpool /Common/egress"),
        (
            "translation /Common/client",
            "ltm snat-translation /Common/client",
        ),
    ] {
        let declaration = if mode.starts_with("snatpool") {
            POOL.replace("/Common/client", "192.0.2.19")
        } else {
            NAMED.to_owned()
        };
        let change =
            format!("{declaration}ltm snat /Common/out {{ origins {{ 192.0.2.16/32 }} {mode} }}\n");
        held_early_removal(&change, target);
    }
}

#[test]
fn independent_translation_can_be_removed_without_detaching_a_different_address() {
    let change = service("192.0.2.19");
    let r = check(&change, None);
    let script = r["generated_rollback"]["script"].as_str().unwrap();
    let first = "delete ltm snat-translation /Common/client";
    let reordered = std::iter::once(first)
        .chain(script.lines().filter(|s| *s != first))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        check(&change, Some(&reordered))["rollback_gate"]["verified"],
        true
    );
}

#[test]
fn undo_restores_original_automap_before_removing_new_resources() {
    let base = listener("type automap");
    let merge=format!("{NAMED}{POOL}ltm virtual /Common/site {{ source-address-translation {{ {TRANSLATE} }} }}\n");
    let batch=format!("create ltm snat-translation /Common/client address 192.0.2.18\ncreate ltm snatpool /Common/egress members add {{ /Common/client }}\nmodify ltm virtual /Common/site source-address-translation {{ {TRANSLATE} }}\n");
    let restore = "modify ltm virtual /Common/site source-address-translation { type automap }\n";
    let pool = "delete ltm snatpool /Common/egress\n";
    let named = "delete ltm snat-translation /Common/client\n";
    for (mode, change) in [("merge", merge), ("transaction", batch)] {
        let r = verify_config(mode, &base, &change, "", TARGET, 0, None, true);
        assert_eq!(
            r["generated_rollback"]["script"],
            format!("{restore}{pool}{named}"),
            "{r}"
        );
        assert_eq!(r["rollback_gate"]["verified"], true);
        for wrong in [
            format!("{pool}{restore}{named}"),
            format!("{restore}{named}{pool}"),
            format!("{restore}{pool}"),
        ] {
            let r = verify_config(mode, &base, &change, "", TARGET, 0, Some(&wrong), true);
            assert_eq!(r["manual_rollback"]["matches_baseline"], false);
            assert_eq!(r["rollback_gate"]["verified"], false);
        }
    }
}

#[test]
fn a_new_translation_address_changes_the_trace_even_when_the_member_name_is_unchanged() {
    let base = service("/Common/client 192.0.2.19");
    let change = NAMED.replace("192.0.2.18", "192.0.2.20");
    let undo = "modify ltm snat-translation /Common/client address 192.0.2.18";
    let report = verify_with_flow(
        "merge",
        &base,
        &change,
        "",
        TARGET,
        0,
        Some(undo),
        true,
        Some(REQUEST),
    );
    let flow = &report["flow"];
    assert_eq!(flow["status"], "CHANGED", "{report}");
    assert_eq!(flow["changed_fields"], json!(["snat"]));
    assert_eq!(
        flow["before"]["snat"]["addresses"],
        json!(["/Common/client", "192.0.2.19"])
    );
    assert_eq!(
        flow["before"]["snat"]["configured_addresses"],
        json!(["192.0.2.18", "192.0.2.19"])
    );
    assert_eq!(
        flow["after"]["snat"]["configured_addresses"],
        json!(["192.0.2.20", "192.0.2.19"])
    );
    assert_eq!(flow["rollback"]["matches_modeled_path"], true);
    assert_eq!(report["manual_rollback"]["matches_baseline"], true);
}

#[test]
fn unresolved_or_ambiguous_translation_members_cannot_claim_resolved_addresses() {
    for members in [
        "/Common/client /Common/client",
        "/Common/client /Common/missing",
        "/Common/client 192.0.2.18%0",
        "/Common/client 192.0.2.19%777",
        "/Common/client 2001:db8::25",
        "/Common/client 192.0.2.999",
        "/Common/client { unexpected value }",
    ] {
        let trace = audit(&service(members));
        assert!(trace["snat"]["configured_addresses"].is_null(), "{trace}");
        assert!(!trace["warnings"].as_array().unwrap().is_empty(), "{trace}");
    }
    for member in ["/Common/client", "192.0.2.18"] {
        let disabled =
            service(member).replace("address 192.0.2.18 }", "address 192.0.2.18 disabled }");
        let report = check(&disabled, None);
        assert!(report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "SNAT_DISABLED"));
        assert_ne!(report["rollback_gate"]["verified"], true);
        assert!(audit(&disabled)["snat"]["configured_addresses"].is_null());
    }
}

#[test]
fn malformed_source_settings_do_not_infer_a_selected_translation_mode() {
    for mode in [
        "type snat",
        "type snat pool none",
        "pool /Common/egress",
        "type automap pool /Common/egress",
        "type none pool /Common/egress",
        "type none type automap",
        "type automap extra value",
        "type snat pool /Common/egress pool /Common/egress",
        "",
    ] {
        let trace = audit(&listener(mode));
        assert_eq!(trace["snat"], json!({"type":"unknown"}), "{mode} {trace}");
        assert!(!trace["warnings"].as_array().unwrap().is_empty());
    }
}

fn has(r: &Value, code: &str) -> bool {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == code)
}

#[test]
fn accepted_ambiguous_modes_and_identical_members_are_not_proven_recoverable() {
    let members = POOL.replace("/Common/client", "192.0.2.18 192.0.2.19");
    for mode in [
        "type automap pool /Common/egress",
        "type none pool /Common/egress",
        "pool /Common/egress",
    ] {
        let input = format!("{members}{}", listener(mode));
        let report = check(&input, None);
        assert_eq!(report["status"], "REVIEW", "{report}");
        assert_ne!(report["rollback_gate"]["verified"], true);
        assert!(has(
            &report,
            if mode.starts_with("type") {
                "SNAT_MODE_REVIEW"
            } else {
                "SNAT"
            }
        ));
    }
    let repeated = service("192.0.2.18 192.0.2.18").replace(NAMED, "");
    let held = check(&repeated, None);
    assert_eq!(held["status"], "REVIEW", "{held}");
    assert!(has(&held, "SNAT_DUPLICATE_REVIEW"));
    let historical = verify_config("merge", BASE, &repeated, "", "17.5.1.5", 0, None, true);
    assert_eq!(historical["status"], "FAIL", "{historical}");
    let alias = check(&repeated.replacen("192.0.2.18 ", "192.0.2.18%0 ", 1), None);
    assert!(has(&alias, "SNAT_DUPLICATE"));
    assert_eq!(alias["status"], "FAIL");
}

#[test]
fn family_caution_compares_configured_backend_members_not_client_address() {
    let v6 = service("2001:db8::25").replace(NAMED, "");
    let report = check(&v6, None);
    assert!(has(&report, "SNAT_FAMILY"), "{report}");
    assert_eq!(report["status"], "REVIEW");
    let mixed = v6.replace("2001:db8::25", "192.0.2.19 2001:db8::25");
    assert_eq!(check(&mixed, None)["status"], "PASS");
    assert!(audit(&mixed)["warnings"]
        .to_string()
        .contains("address families differ"));
    let backed = v6.replace("192.0.2.8:8080", "2001:db8::8.8080");
    assert!(!has(&check(&backed, None), "SNAT_FAMILY"));
}

#[test]
fn distinguish_repeated_names_from_a_named_literal_collision_in_both_orders() {
    let repeated = check(&service("/Common/client /Common/client"), None);
    assert_eq!(repeated["status"], "REVIEW");
    assert!(has(&repeated, "SNAT_DUPLICATE_REVIEW"));
    let shared = format!(
        "{}{}",
        NAMED.replace("/client", "/second"),
        service("/Common/client /Common/second")
    );
    let conflict = check(&shared, None);
    assert_eq!(conflict["status"], "REVIEW");
    assert!(has(&conflict, "SNAT_TRANSLATION_DUPLICATE"));
    for members in [
        "/Common/client 192.0.2.18",
        "192.0.2.18 /Common/client",
        "192.0.2.18%0 /Common/client",
    ] {
        let change = service(members);
        let reversed = format!("{}{NAMED}", change.replace(NAMED, ""));
        for input in [change, reversed] {
            let r = check(&input, None);
            assert!(has(&r, "SNAT_DUPLICATE"), "{r}");
            assert_eq!(r["status"], "FAIL");
            assert_ne!(r["rollback_gate"]["verified"], true);
        }
    }
    let base = service("/Common/client 192.0.2.19");
    let moved = NAMED.replace("192.0.2.18", "192.0.2.19");
    let collision = verify_config("merge", &base, &moved, "", TARGET, 0, None, true);
    assert!(has(&collision, "SNAT_DUPLICATE"), "{collision}");
    assert_eq!(collision["status"], "FAIL");
}
