//! Profile order tests use a renamed synthetic service. Both generated and
//! supplied undo must still restore the modeled baseline after parsing.
use bigip_offline::verify_config;
use serde_json::Value;

const RELEASE: &str = "17.5.1.6";
const SETUP: &str = "create ltm node /Common/warehouse address 192.0.2.77
create ltm pool /Common/billing members add { /Common/warehouse:9443 }\n";
const UNDO: &str = "delete ltm virtual /Common/sales
delete ltm pool /Common/billing
delete ltm node /Common/warehouse\n";
const CLIENT: &str = "/Common/clientssl { context clientside }";
const SERVER: &str = "/Common/serverssl { context serverside }";
const TCP: &str = "/Common/tcp { context all }";
const HTTP: &str = "/Common/http { context all }";
const BARE_TCP: &str = "/Common/tcp";
const BARE_HTTP: &str = "/Common/http";
fn create(profiles: &str) -> String {
    format!("{SETUP}create ltm virtual /Common/sales destination /Common/198.51.100.17:9443 ip-protocol tcp pool /Common/billing profiles add {{ {profiles} }} source-address-translation {{ type automap }}\n")
}
fn replace(profiles: &str) -> String {
    format!("modify ltm virtual /Common/sales profiles replace-all-with {{ {profiles} }}\n")
}
fn base(profile: &str) -> String {
    format!("sys global-settings {{ hostname edge.example.invalid }}\nsys provision ltm {{ level nominal }}\nsys provision {profile} {{ level nominal }}\n")
}
fn verify(config: &str, batch: &str, inverse: Option<&str>) -> Value {
    let r = verify_config("transaction", config, batch, "", RELEASE, 0, inverse, true);
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["applied"], false);
    r
}
fn passed(r: &Value) {
    assert_eq!(r["status"], "PASS", "{}", r["findings"]);
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["generated_rollback"]["script"], UNDO);
}
fn rejected(r: &Value, line: usize, id: &str) {
    assert_eq!(r["forward_status"], "FAIL", "{}", r["findings"]);
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert_eq!(r["change_report"]["decision"], "BLOCK");
    let findings = r["findings"].as_array().unwrap();
    let issue = findings
        .iter()
        .find(|f| f["code"] == "TLS_TRANSPORT_CONTEXT")
        .expect("typed transport rejection");
    assert_eq!(issue["line"], line);
    assert_eq!(issue["level"], "FAIL");
    assert_eq!(issue["f5_reference"]["mode"], "transaction");
    assert_eq!(issue["f5_reference"]["message_id"], id);
}

#[test]
fn http_before_explicit_tcp_or_at_the_end_remains_usable() {
    let base = base("asm");
    for (front, back) in [(CLIENT, SERVER), (SERVER, CLIENT)] {
        for profiles in [
            format!("{BARE_HTTP} {TCP} {front} {back}"),
            format!("{TCP} {front} {back} {BARE_HTTP}"),
            format!("{front} {BARE_HTTP} {TCP} {back}"),
        ] {
            let cmd = create(&profiles);
            passed(&verify(&base, &cmd, None));
            let standalone = verify(&base, &cmd, Some(UNDO));
            assert_eq!(standalone["manual_rollback"]["matches_baseline"], true);
            assert_eq!(standalone["rollback_gate"]["verified"], true);
        }
    }
}
#[test]
fn bare_http_before_either_directional_tls_profile_is_diagnosed_at_the_edit() {
    let base = base("apm");
    for (front, back) in [(CLIENT, SERVER), (SERVER, CLIENT)] {
        let bad = format!("{TCP} {BARE_HTTP} {front} {back}");
        let good = bad.replace(BARE_HTTP, HTTP);
        let cmd = create(&bad);
        rejected(&verify(&base, &cmd, None), 3, "01070734");
        rejected(
            &verify(
                &base,
                &format!("create cli transaction\n{cmd}submit cli transaction validate-only\n"),
                None,
            ),
            4,
            "01070734",
        );
        let fixed = format!("{cmd}{}", replace(&good));
        passed(&verify(&base, &fixed, None));
        let unsafe_undo = format!("{}{UNDO}", replace(&bad));
        let inverse = verify(&base, &create(&good), Some(&unsafe_undo));
        assert_eq!(inverse["rollback_gate"]["verified"], false);
        assert!(inverse["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "TLS_TRANSPORT_CONTEXT"
                && f["phase"] == "rollback"
                && f["line"] == 1));
    }
}

#[test]
fn two_bare_names_require_ordered_checks_without_duplicate_findings() {
    let base = base("apm");
    for (a, b) in [(CLIENT, SERVER), (SERVER, CLIENT)] {
        for p in [
            format!("{BARE_TCP} {a} {HTTP} {b}"),
            format!("{a} {BARE_TCP} {b} {HTTP}"),
            format!("{BARE_TCP} {a} {BARE_HTTP} {b}"),
            format!("{BARE_HTTP} {a} {BARE_TCP} {b}"),
            format!("{BARE_HTTP} {BARE_TCP} {a} {b}"),
        ] {
            let r = verify(&base, &create(&p), None);
            rejected(&r, 3, "01070734");
            let errors = r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|f| f["code"] == "TLS_TRANSPORT_CONTEXT")
                .count();
            assert_eq!(errors, 1);
        }
        for p in [
            format!("{a} {b} {BARE_TCP} {BARE_HTTP}"),
            format!("{a} {b} {BARE_HTTP} {BARE_TCP}"),
            format!("{BARE_TCP} {HTTP} {a} {b}"),
        ] {
            passed(&verify(&base, &create(&p), None));
        }
    }
}

#[test]
fn preserve_raw_tcp_across_unrelated_pool_edits_and_standalone_undo() {
    let base = base("asm");
    let good = format!("{HTTP} /Common/tcp {{ }} {CLIENT} {SERVER}");
    let bad = format!("{HTTP} {BARE_TCP} {CLIENT} {SERVER}");
    let cmd = create(&good);
    let pool = "modify ltm virtual /Common/sales pool /Common/billing\n";
    let staged = format!("{cmd}{}{pool}", replace(&bad));
    rejected(&verify(&base, &staged, None), 4, "01070734");
    let corrected = format!("{staged}{}", replace(&good));
    passed(&verify(&base, &corrected, None));
    let undo = format!("{}{UNDO}", replace(&bad));
    let r = verify(&base, &cmd, Some(&undo));
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert!(r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["phase"] == "rollback"
            && f["line"] == 1
            && f["code"] == "TLS_TRANSPORT_CONTEXT"));
}

#[test]
fn placement_before_a_single_tls_side_matters_but_clear_tcp_and_http_need_no_tls() {
    let base = base("asm");
    for side in [CLIENT, SERVER] {
        for p in [
            format!("{BARE_TCP} {side} {HTTP}"),
            format!("{BARE_HTTP} {side} {TCP}"),
            format!("{BARE_TCP} {BARE_HTTP} {side}"),
            format!("{BARE_HTTP} {BARE_TCP} {side}"),
        ] {
            rejected(&verify(&base, &create(&p), None), 3, "01070734");
        }
        for p in [
            format!("{side} {BARE_TCP} {BARE_HTTP}"),
            format!("{side} {BARE_HTTP} {BARE_TCP}"),
            format!("{BARE_TCP} {HTTP} {side}"),
            format!("{BARE_HTTP} {TCP} {side}"),
        ] {
            passed(&verify(&base, &create(&p), None));
        }
    }
    passed(&verify(
        &base,
        &create(&format!("{BARE_TCP} {BARE_HTTP}")),
        None,
    ));
    passed(&verify(
        &base,
        &create(&format!("{BARE_HTTP} {BARE_TCP}")),
        None,
    ));
}

#[test]
fn split_commands_and_ambiguous_inventory_cannot_claim_the_observed_id() {
    let base = base("apm");
    let invalid = format!("{TCP} {BARE_HTTP} {CLIENT} {SERVER}");
    let split = format!(
        "{}modify ltm virtual /Common/sales profiles add {{ {CLIENT} {SERVER} }}\n",
        create(&format!("{TCP} {BARE_HTTP}"))
    );
    let shadow =
        format!("{base}ltm profile http /Common/clientssl {{ defaults-from /Common/http }}\n");
    for (b, script) in [(&base, split), (&shadow, create(&invalid))] {
        let result = verify(b, &script, None);
        assert!(!result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "TLS_TRANSPORT_CONTEXT" && !f["f5_reference"].is_null()));
        assert_eq!(result["rollback_gate"]["verified"], false);
    }
}

#[test]
fn explicit_ssl_side_errors_carry_the_measured_diagnostic_on_both_attachments() {
    let base = base("asm");
    let stacked=format!("{TCP} {HTTP} /Common/clientssl {{ context serverside }} /Common/serverssl {{ context clientside }}");
    let result = verify(&base, &create(&stacked), None);
    assert_eq!(result["status"], "FAIL");
    let issues: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == "SSL_CONTEXT")
        .collect();
    assert_eq!(issues.len(), 2);
    for issue in issues {
        assert_eq!(issue["level"], "FAIL");
        assert_eq!(issue["line"], 3);
        assert_eq!(issue["f5_reference"]["message_id"], "01070734");
    }
}

#[test]
fn bare_ssl_followed_by_opposite_context_is_distinct_from_empty_settings() {
    let base = base("apm");
    for (first, next) in [("/Common/clientssl", SERVER), ("/Common/serverssl", CLIENT)] {
        let bad = format!("{TCP} {HTTP} {first} {next}");
        let good = format!("{TCP} {HTTP} {first} {{ }} {next}");
        let cmd = create(&good);
        let result = verify(&base, &create(&bad), None);
        assert_eq!(result["status"], "FAIL");
        assert!(result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "SSL_CONTEXT"
                && f["level"] == "FAIL"
                && f["f5_reference"]["message_id"] == "01070734"));
        passed(&verify(&base, &cmd, None));
        passed(&verify(
            &base,
            &create(&format!("{TCP} {HTTP} {next} {first}")),
            None,
        ));
        let undo = format!("{}{UNDO}", replace(&bad));
        let inverse = verify(&base, &cmd, Some(&undo));
        assert_eq!(inverse["rollback_gate"]["verified"], false);
        assert!(inverse["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["phase"] == "rollback" && f["line"] == 1 && f["code"] == "SSL_CONTEXT"));
        for untested in [
            format!("{TCP} {first} {next} {HTTP}"),
            format!("{TCP} {first} {next}"),
        ] {
            let held = verify(&base, &create(&untested), None);
            assert_eq!(held["status"], "REVIEW", "{}", held["findings"]);
            assert_eq!(held["rollback_gate"]["verified"], false);
            assert!(held["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "SSL_CONTEXT" && f["f5_reference"].is_null()));
        }
    }
}
