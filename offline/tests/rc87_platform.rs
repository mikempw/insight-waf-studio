use bigip_offline::verify_config;
use serde_json::Value;

const BASE:&str="sys global-settings { hostname studio.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const NTP: &str = "sys ntp { servers { time.example.invalid } }\n";
const OLD_NTP: &str = "sys ntp { servers none }\n";
const UNDO_NTP: &str = "modify sys ntp servers none\n";
const SCHEDULE: &str = "sys url-db download-schedule urldb { status false }\n";
const OLD_SCHEDULE: &str = "sys url-db download-schedule urldb { status true }\n";
const UNDO_SCHEDULE: &str = "modify sys url-db download-schedule urldb status true\n";

fn verify(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", "17.5.1.6", 0, undo, true)
}
fn held(r: Value) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_ne!(r["rollback_gate"]["verified"], true, "{r}");
}

#[test]
fn explicit_original_settings_restore_without_deletion() {
    for (original, text, undo, marker) in [
        (OLD_NTP, NTP, UNDO_NTP, ""),
        (OLD_SCHEDULE, SCHEDULE, UNDO_SCHEDULE, ""),
        (
            OLD_SCHEDULE,
            SCHEDULE,
            UNDO_SCHEDULE,
            "sys provision urldb { level nominal }\n",
        ),
    ] {
        let base = format!("{BASE}{marker}{original}");
        let r = verify(&base, text, None);
        assert_eq!(r["status"], "PASS", "{r}");
        assert_eq!(r["generated_rollback"]["script"], undo);
        assert_eq!(r["generated_rollback"]["matches_baseline"], true);
        assert_eq!(r["rollback_gate"]["verified"], true);
        assert_eq!(r["native_verified"], false);
        if text == SCHEDULE {
            assert!(r["scope"].as_str().unwrap().contains("ModuleNotLicensed"))
        }
        let manual = verify(&base, text, Some(undo));
        assert_eq!(
            manual["manual_rollback"]["matches_baseline"], true,
            "{manual}"
        );
        assert_eq!(manual["rollback_gate"]["verified"], true);
        held(verify(&base, text, Some("")));
        held(verify(&base, text, Some(&format!("{undo}{undo}"))));
        held(verify(
            &base,
            text,
            Some(&format!(
                "create cli transaction\n{undo}submit cli transaction"
            )),
        ));
        held(verify(&base, text, Some(&undo.replace("modify", "delete"))));
        held(verify(BASE, text, None));
        held(verify(BASE, text, Some(undo)));
        held(verify(&base.replace("nominal", "none"), text, None));
        held(verify(
            &base,
            &format!("{text}ltm node /Common/x {{ address 192.0.2.1 }}"),
            None,
        ));
        held(verify_config(
            "merge", &base, text, "", "17.5.1.5", 0, None, true,
        ));
        held(verify_config(
            "transaction",
            &base,
            undo,
            "",
            "17.5.1.6",
            0,
            None,
            true,
        ));
        held(verify(
            &format!("#TMSH-VERSION: 17.5.1.5\n{base}"),
            text,
            None,
        ));
    }
}

#[test]
fn no_inferred_defaults_or_unverified_fields() {
    for (original,text) in [
        ("sys ntp { }",NTP),
        ("sys ntp { servers { existing.example.invalid } }",NTP),
        ("sys ntp { servers none timezone UTC }",NTP),
        (OLD_NTP,"sys ntp { servers { a.example.invalid b.example.invalid } }"),
        (OLD_NTP,"sys ntp { servers { x..invalid } }"),
        (OLD_NTP,"sys ntp { servers { bad;word.invalid } }"),
        (OLD_NTP,"sys ntp { servers { a.invalid } servers none }"),
        (OLD_SCHEDULE,"sys url-db download-schedule urldb { status true }"),
        (OLD_SCHEDULE,"sys url-db download-schedule urldb { status false extra value }"),
        ("sys url-db download-schedule urldb { }",SCHEDULE),
        ("sys url-db download-schedule urldb { status false }",SCHEDULE),
        ("sys provision urldb { level none }\nsys url-db download-schedule urldb { status true }",SCHEDULE),
    ]{
        held(verify(&format!("{BASE}{original}"),text,None));
    }
}

#[test]
fn residue_and_unproven_singletons_keep_the_hold() {
    for proposal in [
        "analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514 }",
        "sys provision sslo { level nominal }",
    ]{
        let r=verify(BASE,proposal,None);
        assert!(r["findings"].as_array().unwrap().iter().any(|f|f["code"]=="FIRST_USE_RESIDUE"));
        held(r);
    }
}
