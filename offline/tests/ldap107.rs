//! This is a recorded, discarded TMSH rejection. No direct LDAP declaration
//! or directory authentication was exercised in the 1.07 trial.
use bigip_offline::verify_config;
use serde_json::Value;

const TARGET: &str = "17.5.1.6";
const BASE: &str = "sys global-settings { hostname lab.example.invalid }
sys provision apm { level nominal }
sys provision ltm { level nominal }
";
const DIRECT: &str =
    "create apm aaa ldap /Common/qa_directory use-pool disabled address 192.0.2.17";
const UNDO: &str = "delete apm aaa ldap /Common/qa_directory";

fn diagnostic(r: &Value) -> Option<&Value> {
    r["findings"]
        .as_array()?
        .iter()
        .find(|f| f["code"] == "LDAP_ADMIN_DN" || f["f5_reference"]["message_id"] == "01071175")
}

#[test]
fn direct_ldap_transaction_rejection_agrees_with_the_discarded_apm_trial() {
    let receipt: Value =
        serde_json::from_str(include_str!("../../evidence/original-107.json")).unwrap();
    assert_eq!(
        receipt["scope"],
        "70fbac5153409d4f4a259d6495a78d3f4aa8113282004a5f88a660a2dd38c1aa"
    );
    assert!(include_str!("../../test/access107.mjs").contains(DIRECT));
    let apm = &receipt["results"][1];
    assert_eq!(apm["modules"], "apm,ltm");
    assert_eq!(apm["version"], TARGET);
    assert_eq!(apm["build"], "0.0.25");
    assert_eq!(apm["validationOnly"], true);
    assert_eq!(apm["status"], "DISCARDED");
    let observed = apm["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "ldap-direct")
        .unwrap();
    assert_eq!(observed["forward"], "REJECTED 01071175:3");
    assert_eq!(observed["combined"], "SKIPPED");

    for strict in [true, false] {
        for suffix in ["", "\n", "\r\n"] {
            let r = verify_config(
                "transaction",
                BASE,
                &format!("{DIRECT}{suffix}"),
                "",
                TARGET,
                0,
                Some(UNDO),
                strict,
            );
            assert_eq!(r["status"], "FAIL");
            assert_eq!(r["forward_status"], "FAIL");
            assert_eq!(r["staged_count"], 0);
            assert_eq!(r["steps"][0]["object"], ""); // No staged object.
            assert_eq!(r["steps"][0]["status"], "FAILED");
            assert_eq!(r["rollback_gate"]["verified"], false);
            assert_eq!(r["manual_rollback"]["status"], "NOT_RUN");
            assert_eq!(r["generated_rollback"]["status"], "NOT_RUN");
            assert_eq!(r["applied"], false);
            assert_eq!(r["native_verified"], false);
            // The pinned engine stops at its supported grammar. Only the
            // separate lab record establishes the specific device reason.
            assert!(diagnostic(&r).is_none());
            assert!(r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["level"] == "FAIL" && f["code"] == "TRANSACTION"));
        }
    }
}

#[test]
fn other_commands_and_inventories_cannot_borrow_the_diagnostic() {
    let check = |base: &str, command: &str, release: &str| {
        let r = verify_config("transaction", base, command, "", release, 0, None, true);
        assert!(diagnostic(&r).is_none(), "{}", r["findings"]);
        assert_ne!(r["status"], "PASS");
        assert_ne!(r["rollback_gate"]["verified"], true);
    };
    for cmd in [
        format!("tmsh {DIRECT}"),
        format!("tmsh -c '{DIRECT}'"),
        format!("{DIRECT} # extra"),
        format!("{DIRECT};"),
        format!("{DIRECT}\n{UNDO}"),
        format!("create cli transaction\n{DIRECT}\nsubmit cli transaction validate-only"),
        DIRECT.replace("qa_directory", "other"),
        DIRECT.replace("192.0.2.17", "192.0.2.18"),
        DIRECT.replace(
            "use-pool disabled address 192.0.2.17",
            "address 192.0.2.17 use-pool disabled",
        ),
        DIRECT.replace("disabled", "enabled"),
        DIRECT.replace("address", "server"),
        DIRECT.replace("create", "modify"),
        format!("{DIRECT} admin-dn example"),
    ] {
        check(BASE, &cmd, TARGET);
    }
    for base in [
        BASE.replace("apm", "asm"),
        BASE.replace("nominal", "none"),
        BASE.replace("nominal", "minimum"),
        format!("{BASE}sys provision swg {{ level nominal }}\n"),
        format!("{BASE}apm aaa ldap /Common/qa_directory {{ }}\n"),
        format!("#TMSH-VERSION: 17.5.1.5\n{BASE}"),
    ] {
        check(&base, DIRECT, TARGET);
    }
    for target in ["", "17.5.1.5", "17.5.1.7"] {
        check(BASE, DIRECT, target);
    }
}

#[test]
fn two_field_declaration_remains_review_only() {
    let declaration =
        "apm aaa ldap /Common/qa_directory { use-pool disabled address 192.0.2.17 }\n";
    let r = verify_config("merge", BASE, declaration, "", TARGET, 0, None, true);
    assert_eq!(r["status"], "REVIEW");
    assert!(diagnostic(&r).is_none());
    assert_eq!(r["rollback_gate"]["verified"], false);
}
