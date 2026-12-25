//! Reorder only explicit values from the supplied listing. The command
//! grammar and inverse remain those of test/rc46-platform.mjs and the
//! validation-only RC.91 prior trials. These are local model checks.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "#TMSH-VERSION: 17.5.1.6
sys global-settings { hostname lab.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const NTP: &str = "sys ntp { servers none }\n";
const SCHEDULE: &str = "sys url-db download-schedule urldb { status true }\n";
const EDIT: &str = "analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514 }\n";
const UNDO: &str = "modify analytics global-settings offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0\n";
const FIELDS: [&str; 3] = [
    "offbox-protocol none",
    "offbox-tcp-addresses none",
    "offbox-tcp-port 0",
];

fn check(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", "17.5.1.6", 0, undo, true)
}

fn held(r: Value) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_ne!(r["rollback_gate"]["verified"], true);
}

fn restored(base: &str, change: &str, undo: &str) {
    let generated = check(base, change, None);
    assert_eq!(generated["status"], "PASS", "{generated}");
    assert_eq!(generated["generated_rollback"]["script"], undo);
    assert_eq!(generated["generated_rollback"]["matches_baseline"], true);
    assert_eq!(generated["generated_rollback"]["native_verified"], false);
    assert_eq!(generated["rollback_gate"]["verified"], true);
    let r = check(base, change, Some(undo));
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["manual_rollback"]["matches_baseline"], true);
    assert_eq!(
        r["manual_rollback"]["residual_objects"],
        serde_json::json!([])
    );
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["changes"].as_array().unwrap().len(), 1);
    assert_eq!(r["changes"][0]["action"], "update");
}

#[test]
fn exact_prior_in_any_listing_order_uses_the_observed_inverse() {
    for module in ["asm", "apm"] {
        let lab = BASE.replace("asm", module);
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let fields = order.map(|i| FIELDS[i]).join("\n    ");
            let listing = format!("analytics global-settings {{\n    {fields}\n}}\n");
            restored(&format!("{lab}{listing}"), EDIT, UNDO);
            let snapshot = format!("{lab}{NTP}{listing}{SCHEDULE}");
            restored(&snapshot, EDIT, UNDO);
            for invalid in [
                UNDO.replace("port 0", "port 514"),
                UNDO.replace("offbox-protocol none ", ""),
                UNDO.replace("protocol none", "protocol tcp"),
                UNDO.replace("offbox-tcp-addresses none", "offbox-protocol none"),
                UNDO.replace(
                    "offbox-protocol none offbox-tcp-addresses none",
                    "offbox-tcp-addresses none offbox-protocol none",
                ),
                format!("{UNDO}modify sys ntp servers none\n"),
            ] {
                held(check(&snapshot, EDIT, Some(&invalid)));
            }
        }
    }
}

#[test]
fn unchanged_readbacks_do_not_grant_cross_object_edits() {
    let prior="analytics global-settings { offbox-tcp-port 0 offbox-tcp-addresses none offbox-protocol none }\n";
    let ntp = "sys ntp { servers { time.example.invalid } }\n";
    let schedule = "sys url-db download-schedule urldb { status false }\n";
    for module in ["asm", "apm"] {
        let lab = BASE.replace("asm", module);
        let snapshot = format!("{lab}{prior}{SCHEDULE}{NTP}");
        restored(&snapshot, ntp, "modify sys ntp servers none\n");
        restored(
            &snapshot,
            schedule,
            "modify sys url-db download-schedule urldb status true\n",
        );
        for unrelated in [
            "sys ntp { }",
            "sys ntp { servers none timezone UTC }",
            "sys url-db download-schedule urldb { }",
            "sys url-db download-schedule urldb { status false }",
            "sys provision sslo { level none }",
            "ltm pool /Common/another { }",
        ] {
            held(check(&format!("{lab}{prior}{unrelated}"), EDIT, None));
        }
        held(check(&snapshot, &format!("{EDIT}{ntp}"), None));
        held(check(&snapshot, &format!("{EDIT}{schedule}"), None));
        held(check(&snapshot, EDIT, Some("modify sys ntp servers none")));
        held(check(
            &snapshot.replace("offbox-protocol none", "offbox-protocol tcp"),
            ntp,
            None,
        ));
        held(check(
            &snapshot.replace("level nominal", "level minimum"),
            EDIT,
            None,
        ));
        held(check(&snapshot.replace("17.5.1.6", "17.5.1.5"), EDIT, None));
    }
}

#[test]
fn absent_partial_duplicate_or_observed_defaults_alone_never_prove_first_use_recovery() {
    let base = format!("{BASE}{NTP}{SCHEDULE}");
    for prior in [
        "",
        "offbox-tcp-addresses none offbox-protocol none",
        "offbox-tcp-port 0 offbox-protocol none offbox-protocol none",
        "offbox-tcp-port 0 offbox-tcp-addresses none offbox-protocol tcp",
        "offbox-tcp-port 514 offbox-tcp-addresses none offbox-protocol none",
        "offbox-tcp-port 0 offbox-tcp-addresses { } offbox-protocol none",
        "offbox-tcp-port 0 offbox-tcp-addresses none offbox-protocol none extra value",
    ] {
        let supplied = format!("{base}analytics global-settings {{ {prior} }}\n");
        held(check(&supplied, EDIT, None));
        held(check(&supplied, EDIT, Some(UNDO)));
    }
    for (change,undo) in [
        (EDIT,UNDO),
        ("analytics global-settings { offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0 }",UNDO),
        ("sys provision sslo { level nominal }","modify sys provision sslo level none")
    ]{
        for rollback in [None,Some(undo)]{
            let r=check(&base,change,rollback);
            assert!(r["findings"].as_array().unwrap().iter().any(|f|f["code"]=="FIRST_USE_RESIDUE"));
            held(r);
        }
    }
    let change = "sys provision sslo { level nominal }";
    let base = format!("{base}sys provision sslo {{ level none }}\n");
    held(check(&base, change, None));
    held(check(
        &base,
        change,
        Some("modify sys provision sslo level none"),
    ));
}

#[test]
fn reverse_edits_require_the_exact_populated_stanza_and_inverse() {
    let active_ntp = "sys ntp { servers { time.example.invalid } }\n";
    let inactive = "sys url-db download-schedule urldb { status false }\n";
    let reset = "analytics global-settings { offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0 }\n";
    for module in ["asm", "apm"] {
        let lab = BASE.replace("asm", module);
        for (stanza, change, undo, missing, wrong) in [
            (active_ntp, NTP, "modify sys ntp servers replace-all-with { time.example.invalid }\n",
             "time.example.invalid", "other.example.invalid"),
            (inactive, SCHEDULE, "modify sys url-db download-schedule urldb status false\n",
             "false", "true"),
            (EDIT, reset, "modify analytics global-settings offbox-protocol tcp offbox-tcp-addresses replace-all-with { 192.0.2.18 } offbox-tcp-port 514\n",
             "192.0.2.18", "192.0.2.19"),
        ] {
            let base = format!("{lab}{stanza}");
            restored(&base, change, undo);
            for script in [
                undo.replace(missing, wrong),
                undo.replace(missing, ""),
                undo.replace(missing, &format!("{missing} {wrong}")),
                undo.replace(missing, &format!("{{ {missing} }}")),
                format!("{undo}{undo}"),
                undo.replace("modify", "delete"),
            ] {
                held(check(&base, change, Some(&script)));
            }
            if undo.contains("replace-all-with") {
                held(check(&base, change, Some(&undo.replace("replace-all-with", "add"))));
            }
            for prior in [
                String::new(),
                stanza.replace(missing, wrong),
                stanza.replace(missing, ""),
                stanza.replace(missing, &format!("{missing} {wrong}")),
                format!("{stanza}{stanza}"),
            ] {
                let b = format!("{lab}{prior}");
                held(check(&b, change, None));
                held(check(&b, change, Some(undo)));
            }
            held(check(&base, &format!("{change}ltm pool /Common/other {{ }}"), None));
            held(check(&base.replace("17.5.1.6", "17.5.1.5"), change, None));
        }
    }
}
