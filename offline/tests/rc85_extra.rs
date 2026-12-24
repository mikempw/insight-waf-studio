use bigip_offline::verify_config;
use serde_json::Value;

const HOST: &str = "sys global-settings { hostname lab.example.invalid }\n";
const RELEASE: &str = "17.5.1.6";
const NAPT:&str="ltm lsn-pool /Common/qa_pool { mode napt members { 192.0.2.0/28 } translation-port-range 4000-5000 client-connection-limit 100 }";
const PEM:&str="pem policy /Common/qa_subscriber { status enabled rules { qa_gate { precedence 10 gate-status enabled } } }";
const AVR: &str = "ltm profile analytics /Common/qa_avr { defaults-from /Common/analytics }";
const DOS: &str = "security dos profile /Common/qa_dos { description qa }";
const CATEGORY: &str = "sys url-db url-category /Common/qa_category { display-name qa }";

fn baseline(module: &str) -> String {
    format!("{HOST}sys provision {module} {{ level nominal }}\n")
}

fn verify(base: &str, input: &str, target: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, input, "", target, 0, undo, true)
}

fn held(r: Value) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], false, "{r}");
}

#[test]
fn exact_single_object_inverse_requires_nominal_baseline_and_target() {
    for (module, text) in [
        ("avr", AVR),
        (
            "cgnat",
            "ltm lsn-pool /Common/qa_lsn { members { 192.0.2.0/28 } }",
        ),
        ("cgnat", NAPT),
        ("pem", "pem policy /Common/qa_pem { description qa }"),
        ("pem", PEM),
        (
            "afm",
            "security firewall policy /Common/qa_fw { description qa }",
        ),
        (
            "fps",
            "security anti-fraud profile /Common/qa_fps { description qa }",
        ),
        ("dos", DOS),
        ("asm", DOS),
        (
            "asm",
            "security log profile /Common/qa_log { description qa }",
        ),
        ("urldb", CATEGORY),
        ("asm", CATEGORY),
    ] {
        let base = baseline(module);
        let undo = format!("delete {}\n", text.split_once(" {").unwrap().0);
        let r = verify(&base, text, RELEASE, None);
        assert_eq!(r["status"], "PASS", "{text} {r}");
        assert_eq!(r["native_verified"], false);
        assert_eq!(r["generated_rollback"]["script"], undo);
        assert_eq!(r["generated_rollback"]["matches_baseline"], true);
        assert_eq!(r["rollback_gate"]["verified"], true);
        let manual = verify(&base, text, RELEASE, Some(&undo));
        assert_eq!(manual["manual_rollback"]["status"], "PASS", "{manual}");
        assert_eq!(manual["manual_rollback"]["matches_baseline"], true);
        assert_eq!(manual["rollback_gate"]["verified"], true);
        for invalid in [
            HOST.to_owned(),
            base.replace("nominal", "none"),
            base.replace("nominal", "nominal level none"),
        ] {
            held(verify(&invalid, text, RELEASE, Some(&undo)));
        }
        held(verify(&base, text, "17.5.1.5", Some(&undo)));
        held(verify(
            &base,
            text,
            RELEASE,
            Some(&undo.replace("/Common/qa_", "/Common/missing_")),
        ));
        held(verify(
            &base,
            &text.replace("/Common/qa_", "/Tenant/qa_"),
            RELEASE,
            None,
        ));
        held(verify(
            &base,
            &text.replacen(" {", " { unknown enabled", 1),
            RELEASE,
            None,
        ));
        held(verify(&format!("{base}{text}\n"), text, RELEASE, None));
        held(verify(
            &base,
            &format!("{text}\nltm node /Common/other {{ address 192.0.2.55 }}"),
            RELEASE,
            None,
        ));
        let forward = verify_config(
            "transaction",
            &format!("{base}{text}\n"),
            &undo,
            "",
            RELEASE,
            0,
            None,
            true,
        );
        assert_eq!(forward["status"], "FAIL", "{forward}");
    }
}

#[test]
fn shared_modules_cannot_override_explicit_disable_or_create_their_own_baseline() {
    for (module, text) in [("dos", DOS), ("urldb", CATEGORY)] {
        let base = format!(
            "{}sys provision {module} {{ level none }}\n",
            baseline("asm")
        );
        held(verify(&base, text, RELEASE, None));
        let candidate = format!("sys provision {module} {{ level nominal }}\n{text}");
        held(verify(HOST, &candidate, RELEASE, None));
    }
}

#[test]
fn references_collisions_and_edits_are_not_standalone() {
    for existing in [
        "ltm profile tcp /Common/qa_avr { defaults-from /Common/tcp }",
        "ltm profile analytics /Common/analytics { }",
        "ltm virtual /Common/web { profiles { /Common/qa_avr { } } }",
        "ltm virtual /Common/web { profiles { qa_avr { } } }",
        "ltm virtual /Common/web { profiles { \"/Common/qa_avr\" { } } }",
    ] {
        held(verify(
            &format!("{}{existing}\n", baseline("avr")),
            AVR,
            RELEASE,
            None,
        ));
    }
    for reserved in ["all", "none", "default", "analytics", "http"] {
        held(verify(
            &baseline("avr"),
            &AVR.replace("qa_avr", reserved),
            RELEASE,
            None,
        ));
    }
    let old = format!("{}{DOS}\n", baseline("dos"));
    let changed = DOS.replace("description qa", "description edited");
    let r = verify(
        &old,
        &changed,
        RELEASE,
        Some("delete security dos profile /Common/qa_dos"),
    );
    assert!(r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "EXISTING_DECLARATION"));
    held(r);
}

#[test]
fn additional_fields_and_unobserved_values_require_review() {
    for (module, input, from, to) in [
        ("avr", AVR, "/Common/analytics", "/Common/custom"),
        (
            "dos",
            DOS,
            "description qa",
            "description qa description qa",
        ),
        ("pem", PEM, "precedence 10", "precedence -1"),
        ("pem", PEM, "gate-status enabled", "gate-status disabled"),
        ("urldb", CATEGORY, "display-name qa", ""),
        ("cgnat", NAPT, "4000-5000", "4000:5000"),
        ("cgnat", NAPT, "4000-5000", "5000-4000"),
        ("cgnat", NAPT, "192.0.2.0/28", "192.0.2.1/28"),
        ("cgnat", NAPT, "192.0.2.0/28", "192.0.2.0/28 { }"),
        ("cgnat", NAPT, "192.0.2.0/28", "224.0.0.0/28"),
        ("cgnat", NAPT, "192.0.2.0/28", "192.0.2.0/28 192.0.2.16/28"),
        ("cgnat", NAPT, "limit 100", "limit -1"),
    ] {
        let changed = input.replace(from, to);
        assert_ne!(input, changed);
        held(verify(&baseline(module), &changed, RELEASE, None));
    }
}

#[test]
fn contradictory_module_aliases_block_shared_namespaces() {
    for alias in ["/Common/dos", "\"dos\"", "DOS"] {
        let base = format!(
            "{}sys provision {alias} {{ level none }}\n",
            baseline("asm")
        );
        held(verify(&base, DOS, RELEASE, None));
    }
}
