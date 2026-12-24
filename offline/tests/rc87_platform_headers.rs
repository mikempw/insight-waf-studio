use bigip_offline::verify_config;

const BASE: &str = "sys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const RELEASE: &str = "17.5.1.6";
const VALID: &str = "#TMSH-VERSION: 17.5.1.6\n";
const MISMATCH: &str = "#TMSH-VERSION: 17.5.1.5\n";
const TRANSITIONS: [(&str, &str, &str); 2] = [
    (
        "sys ntp { servers none }",
        "sys ntp { servers { time.example.invalid } }",
        "modify sys ntp servers none",
    ),
    (
        "sys url-db download-schedule urldb { status true }",
        "sys url-db download-schedule urldb { status false }",
        "modify sys url-db download-schedule urldb status true",
    ),
];

#[test]
fn conflicting_or_malformed_headers_hold_generated_and_supplied_platform_rollback() {
    for (original, change, undo) in TRANSITIONS {
        let base = format!("{VALID}{BASE}{original}\n");
        for supplied in [None, Some(undo)] {
            for (file, source, expected_line) in [
                (
                    format!("{}{MISMATCH}{BASE}{original}", "# comment\n".repeat(20)),
                    "baseline",
                    21,
                ),
                (format!("{VALID}{MISMATCH}{BASE}{original}"), "baseline", 2),
                (
                    format!("#TMSH-VERSION: unknown\n{BASE}{original}"),
                    "baseline",
                    1,
                ),
                (
                    format!("#TMSH-VERSION 17.5.1.6\n{BASE}{original}"),
                    "baseline",
                    1,
                ),
                (format!("\u{feff}{MISMATCH}{change}"), "candidate", 1),
                (
                    format!("{change}\n  #tmsh-version: 17.5.1.5"),
                    "candidate",
                    2,
                ),
            ] {
                let r = verify_config(
                    "merge",
                    if source == "baseline" { &file } else { &base },
                    if source == "candidate" { &file } else { change },
                    "",
                    RELEASE,
                    0,
                    supplied,
                    true,
                );
                assert_eq!(r["status"], "ERROR", "{source} {r}");
                assert_eq!(r["findings"][0]["source"], source);
                assert_eq!(r["findings"][0]["line"], expected_line);
                assert_ne!(r["rollback_gate"]["verified"], true);
            }
        }
        let r = verify_config(
            "merge",
            &base,
            change,
            "",
            RELEASE,
            0,
            Some(&format!("{MISMATCH}{undo}")),
            true,
        );
        assert_eq!(r["status"], "ERROR");
        assert_eq!(r["findings"][0]["source"], "rollback");
    }
}

#[test]
fn matching_headers_and_unrelated_comments_keep_recovery() {
    for (original, change, undo) in TRANSITIONS {
        let base = format!("\u{feff}{VALID}{BASE}{original}\n# unrelated\n{VALID}");
        let candidate = format!("{VALID}{change}");
        let supplied = format!("{VALID}{undo}");
        for rollback in [None, Some(supplied.as_str())] {
            let r = verify_config("merge", &base, &candidate, "", RELEASE, 0, rollback, true);
            assert_eq!(r["status"], "PASS", "{r}");
            assert_eq!(r["rollback_gate"]["verified"], true);
        }
    }
}
