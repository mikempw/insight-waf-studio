//! Local transaction replay for the six literal commands from test/rc46-platform.mjs.
//! Supplying a prior listing is a test input, never evidence of a live readback.
use bigip_offline::verify_config;
use ring::digest::{digest, SHA256};
use serde_json::{json, Value};

const RELEASE: &str = "17.5.1.6";
const HEADER: &str = "#TMSH-VERSION: 17.5.1.6\n";
const PROFILES: [&str; 2] = ["asm", "apm"];
const LAB: &str = "sys global-settings { hostname lab.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";

struct Setting {
    key: &'static str,
    prior: [&'static str; 2],
    write: [&'static str; 2],
    wrong: &'static str,
}

const SETTINGS: [Setting; 3] = [
    Setting {
        key: "sys ntp",
        prior: ["servers none", "servers { time.example.invalid }"],
        write: ["modify sys ntp servers none", "modify sys ntp servers replace-all-with { time.example.invalid }"],
        wrong: "servers { other.example.invalid }",
    },
    Setting {
        key: "sys url-db download-schedule urldb",
        prior: ["status true", "status false"],
        write: ["modify sys url-db download-schedule urldb status true", "modify sys url-db download-schedule urldb status false"],
        wrong: "status enabled",
    },
    Setting {
        key: "analytics global-settings",
        prior: [
            "offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0",
            "offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514",
        ],
        write: [
            "modify analytics global-settings offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0",
            "modify analytics global-settings offbox-protocol tcp offbox-tcp-addresses replace-all-with { 192.0.2.18 } offbox-tcp-port 514",
        ],
        wrong: "offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 515",
    },
];

fn run(base: &str, command: &str, undo: Option<&str>, release: &str) -> Value {
    verify_config("transaction", base, command, "", release, 0, undo, true)
}

fn hash(s: &str) -> String {
    digest(&SHA256, s.as_bytes())
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn held(base: &str, command: &str, undo: Option<&str>, release: &str) {
    let r = run(base, command, undo, release);
    assert!(
        matches!(r["status"].as_str(), Some("ERROR" | "FAIL" | "REVIEW")),
        "unexpected {} on {release:?} {base:?} {command:?} {undo:?}",
        r["status"]
    );
    assert_ne!(r["rollback_gate"]["verified"], true);
    assert_ne!(r["change_report"]["decision"], "READY_FOR_REVIEW");
    assert_ne!(r["native_verified"], true);
    assert_ne!(r["applied"], true);
}

#[test]
fn both_directions_restore_explicit_values_and_keep_the_live_restore_block() {
    for module in PROFILES {
        let lab = LAB.replace("asm", module);
        for setting in &SETTINGS {
            for i in [0, 1] {
                let command = setting.write[1 - i];
                let undo = format!("{}\n", setting.write[i]);
                for header in ["", HEADER] {
                    let base = format!("{header}{lab}{} {{ {} }}\n", setting.key, setting.prior[i]);
                    for supplied in [None, Some(undo.as_str())] {
                        let r = run(&base, command, supplied, RELEASE);
                        assert_eq!(r["status"], "PASS", "{module} {command}: {}", r["findings"]);
                        assert_eq!(r["forward_status"], "PASS");
                        assert_eq!(r["strict"], true);
                        assert_eq!(r["native_verified"], false);
                        assert_eq!(r["applied"], false);
                        assert_eq!(r["staged_count"], 1);
                        assert_eq!(r["rollback"]["status"], "PASS");
                        assert_eq!(r["rollback"]["matches_baseline"], true);
                        assert_eq!(r["rollback"]["residual_objects"], json!([]));
                        assert_eq!(r["rollback_gate"]["verified"], true);
                        assert_eq!(r["rollback_gate"]["required"], true);
                        assert_eq!(
                            r["rollback_gate"]["source"],
                            if supplied.is_some() {
                                "supplied"
                            } else {
                                "generated"
                            }
                        );
                        let generated = &r["generated_rollback"];
                        assert_eq!(generated["status"], "PASS");
                        assert_eq!(generated["matches_baseline"], true);
                        assert_eq!(generated["script"], undo);
                        assert_eq!(generated["native_verified"], false);
                        assert_eq!(generated["command_count"], 1);
                        if supplied.is_some() {
                            let manual = &r["manual_rollback"];
                            assert_eq!(manual["status"], "PASS");
                            assert_eq!(manual["matches_baseline"], true);
                            assert_eq!(manual["residual_objects"], json!([]));
                        }
                        let report = &r["change_report"];
                        assert_eq!(report["sha256"]["baseline"], hash(&base));
                        assert_eq!(report["sha256"]["proposal"], hash(command));
                        assert_eq!(report["sha256"]["rollback"], hash(&undo));
                        assert_eq!(report["decision"], "BLOCK");
                        assert!(report["factors"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|f| f["code"] == "PLATFORM_RECOVERY"
                                && f["points"] == 80
                                && f["reason"].as_str().is_some_and(|s| !s.is_empty())));
                    }
                }
            }
        }
    }
}

#[test]
fn single_edit_and_inverse_cannot_be_replaced_by_noops_batches_or_other_settings() {
    for module in PROFILES {
        let lab = LAB.replace("asm", module);
        for (idx, setting) in SETTINGS.iter().enumerate() {
            let other = SETTINGS[(idx + 1) % SETTINGS.len()].write[0];
            for i in [0, 1] {
                let base = format!("{lab}{} {{ {} }}\n", setting.key, setting.prior[i]);
                let command = setting.write[1 - i];
                let undo = setting.write[i];
                held(&base, undo, None, RELEASE);
                held(&base, undo, Some(command), RELEASE);
                for bad in [
                    "",
                    command,
                    other,
                    &format!("{undo}\n{undo}"),
                    &format!("{undo}\n{other}"),
                    &format!("{undo} extra"),
                ] {
                    held(&base, command, Some(bad), RELEASE);
                }
                for bad in [
                    format!("create cli transaction\n{command}\nsubmit cli transaction"),
                    format!("{command}; {undo}"),
                    format!("# test\n{command}"),
                    format!("{command}\n{command}"),
                    format!("{command}\n{undo}"),
                    format!("{other}\n{command}"),
                    format!("{command} extra"),
                    format!("{command}\n{undo}\n{command}"),
                ] {
                    held(&base, &bad, None, RELEASE);
                    held(&base, &bad, Some(undo), RELEASE);
                }
            }
        }
    }
}

#[test]
fn wrappers_prefixes_and_extra_whitespace_are_held_on_either_side() {
    fn altered(command: &str) -> [String; 6] {
        [
            format!("tmsh -c '{command}'"),
            format!("tmsh {command}"),
            format!(" {command}"),
            format!("{command} "),
            format!("{command}\n\n"),
            command.replacen(' ', "  ", 1),
        ]
    }
    for module in PROFILES {
        let lab = LAB.replace("asm", module);
        for s in &SETTINGS {
            for i in [0, 1] {
                let base = format!("{lab}{} {{ {} }}\n", s.key, s.prior[i]);
                let command = s.write[1 - i];
                let undo = s.write[i];
                for bad in altered(command) {
                    held(&base, &bad, None, RELEASE);
                    held(&base, &bad, Some(undo), RELEASE);
                }
                for bad in altered(undo) {
                    held(&base, command, Some(&bad), RELEASE);
                }
            }
        }
    }
}

#[test]
fn prior_is_explicit_complete_and_unique() {
    for module in PROFILES {
        let lab = LAB.replace("asm", module);
        for s in &SETTINGS {
            for i in [0, 1] {
                let key = s.key;
                let value = s.prior[i];
                for missing in [
                    String::new(),
                    format!("{key} {{ }}\n"),
                    format!("{key} {{ {} }}\n", s.wrong),
                    format!("{key} {{ {value} {value} }}\n"),
                    format!("{key} {{ {value} }}\n{key} {{ {value} }}\n"),
                    format!("{key} {{ {value} extra enabled }}\n"),
                ] {
                    for undo in [None, Some(s.write[i])] {
                        held(&format!("{lab}{missing}"), s.write[1 - i], undo, RELEASE);
                    }
                }
            }
        }
    }
}

#[test]
fn unknown_inventory_and_conflicting_release_evidence_stay_held() {
    for module in PROFILES {
        let lab = LAB.replace("asm", module);
        for s in &SETTINGS {
            let prior = format!("{} {{ {} }}\n", s.key, s.prior[0]);
            let base = format!("{lab}{prior}");
            let command = s.write[1];
            for other in [
                String::new(),
                lab.replace(module, "afm"),
                lab.replace("ltm", "gtm"),
                lab.replace("nominal", "none"),
                lab.replace("hostname lab.example.invalid", "unsupported value"),
                lab.replace(
                    "hostname lab.example.invalid",
                    "hostname lab.example.invalid hostname other.example.invalid",
                ),
                format!("{lab}sys provision gtm {{ level nominal }}\n"),
                format!("{lab}sys provision urldb {{ level nominal }}\n"),
                format!("{lab}ltm node /Common/extra {{ address 192.0.2.42 }}\n"),
            ] {
                held(&format!("{other}{prior}"), command, None, RELEASE);
            }
            for version in [
                "",
                "17.5.1.5",
                "17.5.1.7",
                "17.5.1",
                "17.5.1.06",
                " 17.5.1.6",
            ] {
                held(&base, command, None, version);
            }
            let conflict = "#TMSH-VERSION: 17.5.1.5\n";
            for headers in [
                conflict.to_string(),
                format!("{HEADER}{conflict}"),
                format!("{conflict}{HEADER}"),
            ] {
                held(&format!("{headers}{base}"), command, None, RELEASE);
                held(&base, &format!("{headers}{command}"), None, RELEASE);
                held(
                    &base,
                    command,
                    Some(&format!("{headers}{}", s.write[0])),
                    RELEASE,
                );
            }
        }
    }
}

#[test]
fn malformed_groups_and_unmeasured_values_cannot_be_parsed_as_literal_edits() {
    for module in PROFILES {
        let lab = LAB.replace("asm", module);
        for (idx, literal) in [(0, "time.example.invalid"), (2, "192.0.2.18")] {
            let s = &SETTINGS[idx];
            let base = format!("{lab}{} {{ {} }}\n", s.key, s.prior[0]);
            let list = format!("{{ {literal} }}");
            for altered in [
                "{ }",
                "{ { } }",
                literal,
                "{ other.example.invalid }",
                "{ 192.0.2.19 }",
                &format!("{{ {{ {literal} }} }}"),
                &format!("{{ {literal} {literal} }}"),
                &format!("{list} {{ }}"),
            ] {
                let bad = s.write[1].replace(&list, altered);
                held(&base, &bad, None, RELEASE);
                let populated = format!("{lab}{} {{ {} }}\n", s.key, s.prior[1]);
                held(&populated, s.write[0], Some(&bad), RELEASE);
                held(
                    &populated.replace(&list, altered),
                    s.write[0],
                    None,
                    RELEASE,
                );
            }
            held(
                &base,
                &s.write[1].replace("replace-all-with", "add"),
                None,
                RELEASE,
            );
        }
        for (idx, from, to) in [
            (0, "servers none", "servers { none }"),
            (1, "status true", "status { true }"),
            (1, "status true", "status enabled"),
            (2, "offbox-tcp-port 0", "offbox-tcp-port 515"),
            (2, "offbox-tcp-addresses none ", ""),
        ] {
            let s = &SETTINGS[idx];
            let base = format!("{lab}{} {{ {} }}\n", s.key, s.prior[0]);
            held(&base.replace(from, to), s.write[1], None, RELEASE);
            held(
                &base,
                s.write[1],
                Some(&s.write[0].replace(from, to)),
                RELEASE,
            );
        }
    }
}
