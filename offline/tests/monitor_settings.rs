//! Synthetic declarations and explicit undo scripts exercise the bounded
//! monitor model. A successful replay does not establish a healthy backend.
use bigip_offline::verify_config;
use serde_json::Value;

const VERSION: &str = "17.5.1.6";
const BASE: &str =
    "sys global-settings { hostname lab.example.invalid }\nsys provision ltm { level nominal }\n";
const TYPED: [&str; 3] = ["http", "https", "tcp"];
const STANDARD: &str = "interval 5 timeout 16";
const NODE: &str = "ltm node /Common/target { address 192.0.2.24 }\n";
const POOL:&str="ltm pool /Common/app { members { /Common/target:9080 { address 192.0.2.24 } } monitor /Common/status }\n";

fn monitor(kind: &str, name: &str, parent: &str, settings: &str) -> String {
    format!("ltm monitor {kind} /Common/{name} {{ defaults-from /Common/{parent} {settings} }}\n")
}
fn standalone(kind: &str, settings: &str) -> String {
    format!("{}{NODE}{POOL}", monitor(kind, "status", kind, settings))
}
fn hierarchy(kind: &str, settings: &str, overrides: &str) -> String {
    format!(
        "{}{}{NODE}{POOL}",
        monitor(kind, "parent", kind, settings),
        monitor(kind, "status", "parent", overrides)
    )
}
fn undo(kind: &str) -> String {
    format!("delete ltm pool /Common/app\ndelete ltm node /Common/target\ndelete ltm monitor {kind} /Common/status\n")
}
fn review(base: &str, change: &str, inverse: Option<&str>) -> Value {
    verify_config("merge", base, change, "", VERSION, 0, inverse, true)
}
fn has(report: &Value, code: &str) -> bool {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == code)
}
fn held(report: &Value, code: &str) {
    assert!(has(report, code), "{code} missing from {report}");
    assert_ne!(report["status"], "PASS");
    assert_eq!(report["rollback_gate"]["verified"], false);
}
fn passed(report: &Value) {
    assert_eq!(report["status"], "PASS", "{report}");
    assert_eq!(report["rollback_gate"]["verified"], true);
    assert_eq!(report["native_verified"], false);
}

#[test]
fn resolve_custom_parent_and_retained_child_timing() {
    for kind in TYPED {
        for child in ["timeout 2", "interval 20"] {
            held(
                &review(BASE, &hierarchy(kind, STANDARD, child), None),
                "MONITOR_TIMING",
            );
        }
        let base = format!("{BASE}{}", hierarchy(kind, STANDARD, "timeout 6"));
        let edit = monitor(kind, "parent", kind, "interval 10");
        let restore = format!("modify ltm monitor {kind} /Common/parent interval 5");
        held(&review(&base, &edit, Some(&restore)), "MONITOR_TIMING");
        let partial = format!("{BASE}{}", monitor(kind, "parent", kind, STANDARD));
        held(
            &review(
                &partial,
                &monitor(kind, "status", "parent", "timeout 3"),
                None,
            ),
            "MONITOR_TIMING",
        );
    }
}

#[test]
fn attached_prior_monitor_is_checked_without_blocking_unrelated_pools() {
    let base = format!(
        "{BASE}{}{}",
        monitor("tcp", "parent", "tcp", STANDARD),
        monitor("tcp", "status", "parent", "timeout 2")
    );
    held(
        &review(&base, &format!("{NODE}{POOL}"), None),
        "MONITOR_TIMING",
    );
    passed(&review(
        &base,
        &format!("{NODE}{}", POOL.replace("/Common/status", "/Common/tcp")),
        None,
    ));
}

#[test]
fn manual_undo_cannot_validate_unbounded_payloads_or_destinations() {
    for setting in [
        "destination 192.0.2.5%bad:80",
        "destination *:65536",
        r#"recv "[invalid""#,
        r#"send "[X]" recv "okay""#,
    ] {
        let r = review(
            BASE,
            &standalone("http", &format!("{STANDARD} {setting}")),
            Some(&undo("http")),
        );
        assert_ne!(r["status"], "PASS", "{r}");
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
}
#[test]
fn unsupported_target_cannot_gain_extended_monitor_recovery() {
    let r = verify_config(
        "merge",
        BASE,
        &standalone("https", "interval 5 timeout 16 up-interval 10"),
        "",
        "17.5.1.5",
        0,
        None,
        true,
    );
    assert_eq!(r["rollback_gate"]["verified"], false);
}
#[test]
fn timing_and_no_surprise_recovery() {
    for kind in TYPED {
        for setting in [
            "interval 5 timeout 0",
            "interval 0 timeout 15",
            "interval 5 timeout 5",
        ] {
            let r = review(BASE, &standalone(kind, setting), None);
            let code = if setting.contains('0') {
                "MONITOR_ZERO"
            } else {
                "MONITOR_TIMING"
            };
            held(&r, code);
        }
        let first = format!("{BASE}{}", standalone(kind, STANDARD));
        let r = review(&first, &monitor(kind, "status", kind, "timeout 17"), None);
        assert_eq!(r["rollback_gate"]["verified"], false);
        assert!(
            r["generated_rollback"]["script"].is_null(),
            "Do not remove pre-existing monitors"
        );
    }
}

const PATTERN: &str = r#"send "GET /status HTTP/1.0\r\n\r\n" recv "online""#;
#[test]
fn typed_checks_with_new_settings_restore_only_created_objects() {
    for kind in TYPED {
        let exchange = if kind == "tcp" {
            r#"send "ping" recv "online""#
        } else {
            PATTERN
        };
        for extra in [
            "up-interval 10",
            "up-interval 0",
            "up-interval 20",
            "time-until-up 90",
            "manual-resume enabled time-until-up 5",
            "destination *:*",
            "destination *:9080",
            "destination 192.0.2.15:9080 transparent enabled",
            r#"send "" recv "online""#,
            r#"recv "online""#,
            exchange,
        ] {
            let change = standalone(kind, &format!("{STANDARD} {extra}"));
            let r = review(BASE, &change, None);
            passed(&r);
            assert_eq!(r["generated_rollback"]["script"], undo(kind));
            assert!(!r.to_string().contains("online"));
            passed(&review(BASE, &change, Some(&undo(kind))));
        }
        let inherited = hierarchy(kind, &format!("{STANDARD} {exchange}"), "reverse enabled");
        let r = review(BASE, &inherited, None);
        passed(&r);
        let inverse = r["generated_rollback"]["script"].as_str().unwrap();
        assert!(inverse.find("/Common/status").unwrap() < inverse.find("/Common/parent").unwrap());
        assert!(!inverse.contains("send"));
        let bad = format!("delete ltm monitor {kind} /Common/parent\n{}", undo(kind));
        held(&review(BASE, &inherited, Some(&bad)), "TRANSACTION");
    }
}
#[test]
fn invalid_settings_block_generated_and_supplied_rollback() {
    for kind in TYPED {
        for (settings, code) in [
            ("up-interval -1", "MONITOR_NUMBER"),
            ("time-until-up -1", "MONITOR_NUMBER"),
            ("destination *:65536", "MONITOR_DESTINATION"),
            ("transparent enabled", "MONITOR_TRANSPARENT"),
            ("reverse enabled", "MONITOR_RECV"),
            (
                r#"send "ping" recv "alive" reverse enabled time-until-up 5"#,
                "MONITOR_REVERSE_DELAY",
            ),
        ] {
            let change = standalone(kind, &format!("{STANDARD} {settings}"));
            for undo in [None, Some(undo(kind))] {
                let r = review(BASE, &change, undo.as_deref());
                held(&r, code);
                assert_eq!(r["forward_status"], "FAIL");
            }
        }
    }
}

#[test]
fn child_inherits_response_controls_until_explicitly_cleared() {
    for kind in TYPED {
        let pattern = r#"send "status" recv "live""#;
        let drain = r#"recv-disable "draining""#;
        let reversed = "reverse enabled";
        let draining = format!("{STANDARD} {pattern} {drain}");
        let reverse = format!("{STANDARD} {pattern} {reversed}");
        for (parent, child, code) in [
            (draining.as_str(), reversed, "MONITOR_REVERSE"),
            (reverse.as_str(), drain, "MONITOR_REVERSE"),
            (reverse.as_str(), "time-until-up 9", "MONITOR_REVERSE_DELAY"),
            (STANDARD, drain, "MONITOR_RECV"),
        ] {
            let r = review(BASE, &hierarchy(kind, parent, child), None);
            held(&r, code);
            assert_eq!(r["forward_status"], "FAIL");
            assert!(!r.to_string().contains("draining"));
        }
        for (parent, child) in [
            (draining.as_str(), r#"recv-disable "" reverse enabled"#),
            (STANDARD, r#"recv "good" reverse enabled"#),
            (STANDARD, r#"recv "good" recv-disable "draining""#),
        ] {
            let change = hierarchy(kind, parent, child);
            let r = review(BASE, &change, None);
            passed(&r);
            assert!(!r.to_string().contains("draining"));
            let script = r["generated_rollback"]["script"].as_str().unwrap();
            passed(&review(BASE, &change, Some(script)));
        }
    }
}

#[test]
fn cadence_is_a_review_rather_than_a_device_rejection() {
    for kind in TYPED {
        let r = review(
            BASE,
            &hierarchy(kind, "interval 6 timeout 19", "up-interval 7"),
            None,
        );
        held(&r, "MONITOR_CADENCE");
        assert_eq!(r["forward_status"], "REVIEW");
        passed(&review(
            BASE,
            &hierarchy(kind, "interval 6 timeout 19", "up-interval 12"),
            None,
        ));
    }
}
