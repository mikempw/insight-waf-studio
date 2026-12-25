//! Synthetic, renamed services based on the paired monitor declarations.
//! Forecasts never identify an actual probe result, availability or recovery.
use serde_json::Value;
use studio_validation::{predict, VERSION};

const BASE: &str = "sys global-settings { hostname probes.invalid }\nsys provision ltm { level nominal }\nsys provision asm { level nominal }\n";
const KINDS: [&str; 3] = ["http", "https", "tcp"];

fn service(kind: &str, settings: &str, ancestor: Option<&str>) -> String {
    let mut text = String::new();
    let mut parent = format!("/Common/{kind}");
    if let Some(fields) = ancestor {
        text.push_str(&format!(
            "ltm monitor {kind} /Common/store_parent {{ defaults-from {parent} {fields} }}\n"
        ));
        parent = "/Common/store_parent".to_owned();
    }
    text.push_str(&format!(
        "ltm monitor {kind} /Common/store_probe {{ defaults-from {parent} {settings} }}\n"
    ));
    let port = if kind == "https" { 8443 } else { 8080 };
    let mut members = String::new();
    for (suffix, n, priority) in [("a", 71, 10), ("b", 72, 10), ("c", 73, 5)] {
        text.push_str(&format!(
            "ltm node /Common/store_{suffix} {{ address 192.0.2.{n} }}\n"
        ));
        members.push_str(&format!(
            "/Common/store_{suffix}:{port} {{ address 192.0.2.{n} priority-group {priority} }} "
        ));
    }
    text.push_str(&format!("ltm pool /Common/store_pool {{ members {{ {members}}} min-active-members 1 monitor /Common/store_probe }}\n"));
    let tls = if kind == "https" {
        "/Common/serverssl { context serverside } "
    } else {
        ""
    };
    text.push_str(&format!("ltm virtual /Common/store_vip {{ destination /Common/198.51.100.171:80 ip-protocol tcp pool /Common/store_pool profiles {{ {tls}/Common/tcp {{ }} /Common/http {{ }} }} }}\n"));
    text
}

fn exchange(kind: &str) -> &'static str {
    if kind == "tcp" {
        r#"send "ping" recv "ready""#
    } else {
        r#"send "GET /ready HTTP/1.0\r\n\r\n" recv "ready""#
    }
}

fn assert_prediction(change: &str, expected: &str) -> Value {
    let mut result = Value::Null;
    for base in [BASE.to_owned(), BASE.replace("asm", "apm")] {
        result =
            predict(&base, change).expect("expected an advisory for the supported monitor shape");
        assert_eq!(result["result"]["prediction"], expected, "{result}");
        for key in ["nativeVerified", "eligible", "deploymentEnabled"] {
            assert_eq!(result[key], false);
        }
        let tx = bigip_offline::verify_config("merge", &base, change, "", VERSION, 0, None, true);
        assert_eq!(result["strict"], tx["status"]);
        assert_eq!(result["strict"], tx["forward_status"]);
        assert_eq!(
            result["proposal"],
            tx["change_report"]["sha256"]["proposal"]
        );
        assert_eq!(
            result["baseline"],
            tx["change_report"]["sha256"]["baseline"]
        );
        assert_eq!(tx["rollback_gate"]["verified"], expected == "MODELED_PASS");
        assert_eq!(tx["native_verified"], false);
        let message = result["result"]["action"].as_str().unwrap();
        for key in ["/ready", "ping", "/Common/store", "198.51.100.", "192.0.2."] {
            assert!(!message.contains(key));
        }
    }
    result
}

#[test]
fn zero_fields_keep_operational_blocks_and_timing_warnings_include_children() {
    for kind in KINDS {
        for fields in ["interval 0 timeout 16", "interval 5 timeout 0"] {
            let change = service(kind, fields, None);
            let out = assert_prediction(&change, "MODELED_PASS");
            assert_eq!(out["strict"], "PASS");
            let tx = bigip_offline::verify_config("merge", BASE, &change, "", VERSION, 0, None, true);
            assert_eq!(tx["change_report"]["decision"], "BLOCK");
            assert!(tx["change_report"]["factors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["code"] == "MONITOR_ZERO" && v["points"] == 80));
        }
        for (fields, parent) in [
            ("interval 5 timeout 5", None),
            ("interval 10 timeout 5", None),
            ("interval 20", Some("interval 5 timeout 16")),
            ("timeout 3", Some("interval 5 timeout 16")),
        ] {
            let out = assert_prediction(&service(kind, fields, parent), "WARNING_RISK");
            assert_eq!(out["result"]["code"], "MONITOR_TIMING");
        }
    }
}

#[test]
fn invalid_probe_combinations_keep_the_advisory_and_recovery_gates_blocked() {
    for kind in KINDS {
        for fields in [
            "interval -1 timeout 16",
            "interval 5 timeout -1",
            "interval 5 timeout 16 up-interval -1",
            "interval 5 timeout 16 time-until-up -1",
            "interval 5 timeout 16 destination *:65536",
            "interval 5 timeout 16 transparent enabled",
            "interval 5 timeout 16 reverse enabled",
            &format!(
                "interval 5 timeout 16 {} reverse enabled time-until-up 5",
                exchange(kind)
            ),
        ] {
            let out = assert_prediction(&service(kind, fields, None), "REJECTION_RISK");
            assert_eq!(out["strict"], "FAIL");
        }
    }
}

#[test]
fn configured_request_settings_do_not_establish_service_delivery() {
    for kind in KINDS {
        let port = if kind == "https" { 8443 } else { 8080 };
        let parent = format!("interval 5 timeout 16 {}", exchange(kind));
        for fields in [
            "up-interval 10",
            "up-interval 0",
            "up-interval 20",
            "time-until-up 60",
            "manual-resume enabled time-until-up 5",
            "destination *:*",
            &format!("destination 192.0.2.61:{port} transparent enabled"),
            &format!("{} reverse enabled", exchange(kind)),
        ] {
            let settings = format!("interval 5 timeout 16 {fields}");
            assert_prediction(&service(kind, &settings, None), "MODELED_PASS");
        }
        assert_prediction(
            &service(kind, "reverse enabled", Some(&parent)),
            "MODELED_PASS",
        );
    }
}

#[test]
fn measured_uneven_schedules_have_an_inverse_but_unseen_timings_remain_held() {
    for kind in KINDS {
        for (settings, parent) in [
            ("interval 6 timeout 19 up-interval 7", None),
            ("interval 6 timeout 19 up-interval 4", None),
            ("interval 6 timeout 19 up-interval 23", None),
            ("up-interval 7", Some("interval 6 timeout 19")),
        ] {
            let change = service(kind, settings, parent);
            let out = assert_prediction(&change, "MODELED_PASS");
            assert_eq!(out["strict"], "PASS");
            let up = settings.split_ascii_whitespace().last().unwrap();
            let unseen = change.replace(&format!("up-interval {up} "), "up-interval 13 ");
            let held = assert_prediction(&unseen, "ACCEPTANCE_POSSIBLE");
            assert_eq!(held["strict"], "REVIEW");
            assert_eq!(held["result"]["code"], "MONITOR_CADENCE");
            let aligned = change.replace(&format!("up-interval {up} "), "up-interval 6 ");
            let comparison = assert_prediction(&aligned, "MODELED_PASS");
            assert_ne!(comparison["proposal"], out["proposal"]);
        }
        assert_prediction(
            &service(kind, "timeout 6", Some("interval 6 timeout 19")),
            "WARNING_RISK",
        );
    }
}

#[test]
fn cadence_does_not_approve_unrelated_settings_or_customer_inventory() {
    let simple = service("http", "interval 6 timeout 19 up-interval 7", None);
    let base = BASE.replace("probes.invalid", "customer.example");
    let result = predict(&base, &simple).unwrap();
    assert_eq!(result["result"]["prediction"], "UNKNOWN");
    for text in [
        simple.replace("up-interval 7", "up-interval 7 transparent disabled"),
        simple.replace("up-interval 7", r#"up-interval 7 recv "up-interval 7""#),
        simple.replace("monitor /Common/store_probe", "monitor /Common/http"),
        simple.replace("interval 6 timeout", "interval 06 timeout"),
    ] {
        assert_prediction(&text, "UNKNOWN");
    }
    let missing = simple.replace("store_probe {", "different_probe {");
    let result = predict(BASE, &missing).unwrap();
    assert_ne!(result["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
    assert_ne!(result["result"]["prediction"], "MODELED_PASS");
}

#[test]
fn inherited_drain_and_reverse_settings_respect_an_explicit_reset() {
    for kind in KINDS {
        let normal = "interval 6 timeout 19";
        let exchange = exchange(kind);
        let send = exchange.split_once(" recv ").unwrap().0;
        let drain = r#"recv-disable "drained""#;
        let parent = format!("{normal} {exchange} {drain}");
        let reversed = format!("{normal} {exchange} reverse enabled");
        for fields in [
            format!("{normal} {drain}"),
            format!("{normal} {send} {drain}"),
            format!("{normal} {send} reverse enabled"),
            format!("{parent} reverse enabled"),
        ] {
            assert_prediction(&service(kind, &fields, None), "REJECTION_RISK");
        }
        for (fields, ancestor) in [
            ("reverse enabled", parent.as_str()),
            (drain, reversed.as_str()),
            ("time-until-up 12", reversed.as_str()),
        ] {
            assert_prediction(&service(kind, fields, Some(ancestor)), "REJECTION_RISK");
        }
        for fields in [
            parent.clone(),
            format!(r#"{normal} recv "ready" {drain}"#),
            format!(r#"{normal} recv "ready" reverse enabled"#),
        ] {
            assert_prediction(&service(kind, &fields, None), "MODELED_PASS");
        }
        assert_prediction(
            &service(kind, r#"recv-disable "" reverse enabled"#, Some(&parent)),
            "MODELED_PASS",
        );
    }
}
