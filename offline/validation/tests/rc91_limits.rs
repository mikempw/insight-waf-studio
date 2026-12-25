//! Renamed, synthetic variants of the paired pool-control matrix. These
//! exercise forecasts, never real congestion, admission, traffic or recovery.
use studio_validation::{predict, VERSION};

const PLATFORM: &str = "sys global-settings { hostname caps.invalid }\nsys provision ltm { level nominal }\nsys provision asm { level nominal }\n";
const QUEUE: &str = "queue-on-connection-limit enabled queue-depth-limit 40 queue-time-limit 500";

fn service(pool: &str, immediate: Option<&str>) -> String {
    let mut text = String::new();
    let mut members = String::new();
    for (i, group) in [(71, 10), (72, 10), (73, 5)] {
        text.push_str(&format!(
            "ltm node /Common/store_{i} {{ address 192.0.2.{i} }}\n"
        ));
        members.push_str(&format!("/Common/store_{i}:8080 {{ address 192.0.2.{i} connection-limit 20 priority-group {group} }} "));
    }
    text.push_str(&format!("ltm pool /Common/store_pool {{ members {{ {members}}} min-active-members 1 monitor /Common/http {pool} }}\n"));
    let action = immediate
        .map(|a| format!("service-down-immediate-action {a} "))
        .unwrap_or_default();
    text.push_str(&format!("ltm virtual /Common/store_vip {{ destination /Common/198.51.100.171:80 ip-protocol tcp {action}pool /Common/store_pool profiles {{ /Common/tcp {{ }} /Common/http {{ }} }} }}\n"));
    text
}

fn assert_forecast(text: &str, expected: &str) {
    for base in [PLATFORM.to_owned(), PLATFORM.replace("asm", "apm")] {
        let advisory = predict(&base, text).unwrap_or_else(|| panic!("No advisory for {text}"));
        assert_eq!(
            advisory["result"]["prediction"], expected,
            "{advisory}\n{text}"
        );
        let tx = bigip_offline::verify_config("merge", &base, text, "", VERSION, 0, None, true);
        assert_eq!(tx["forward_status"], advisory["strict"]);
        assert_eq!(tx["rollback_gate"]["verified"], expected == "MODELED_PASS");
        assert_eq!(
            tx["change_report"]["sha256"]["proposal"],
            advisory["proposal"]
        );
        assert_eq!(
            tx["change_report"]["sha256"]["baseline"],
            advisory["baseline"]
        );
        for key in ["nativeVerified", "deploymentEnabled", "eligible"] {
            assert_eq!(advisory[key], false);
        }
    }
}

#[test]
fn queue_requires_limits_and_cannot_be_inferred_from_depth_or_time() {
    let regular = service(QUEUE, None);
    assert_forecast(&regular, "MODELED_PASS");
    assert_forecast(
        &regular.replace(" connection-limit 20", ""),
        "REJECTION_RISK",
    );
    assert_forecast(&regular.replace("enabled", "invalid"), "REJECTION_RISK");
    for settings in [
        "queue-on-connection-limit enabled",
        "queue-on-connection-limit disabled queue-depth-limit 40 queue-time-limit 500",
        "queue-depth-limit 40",
        "queue-time-limit 500",
        "queue-on-connection-limit enabled queue-depth-limit 0 queue-time-limit 0",
    ] {
        assert_forecast(&service(settings, None), "MODELED_PASS");
    }
}

#[test]
fn queue_timing_and_depth_do_not_share_the_retry_ceiling() {
    for (setting, max) in [
        ("queue-depth-limit", u32::MAX),
        ("queue-time-limit", u32::MAX),
        ("slow-ramp-time", u32::MAX),
        ("reselect-tries", u32::from(u16::MAX)),
    ] {
        for n in [-1, 0, 1, 65535, 65536, i64::from(max), i64::from(max) + 1] {
            let options = match setting {
                "queue-depth-limit" => QUEUE.replace("40", &n.to_string()),
                "queue-time-limit" => QUEUE.replace("500", &n.to_string()),
                "slow-ramp-time" => {
                    format!("{setting} {n} reselect-tries 2 service-down-action reselect")
                }
                _ => format!("slow-ramp-time 30 {setting} {n} service-down-action reselect"),
            };
            let expected = if (0..=i64::from(max)).contains(&n) {
                "MODELED_PASS"
            } else {
                "REJECTION_RISK"
            };
            assert_forecast(&service(&options, None), expected);
        }
    }
}

#[test]
fn a_single_positive_pool_or_node_cap_is_distinct_from_listener_admission() {
    let base = service(QUEUE, None).replace(" connection-limit 20", "");
    let vip = base.replace("ip-protocol tcp", "connection-limit 60 ip-protocol tcp");
    let member = |n| {
        base.replace(
            "priority-group 5",
            &format!("connection-limit {n} priority-group 5"),
        )
    };
    let node = |n| {
        base.replacen(
            "address 192.0.2.71",
            &format!("connection-limit {n} address 192.0.2.71"),
            1,
        )
    };
    for row in [&base, &vip, &member(0), &node(0)] {
        assert_forecast(row, "REJECTION_RISK");
        assert_forecast(&row.replace("enabled", "disabled"), "MODELED_PASS");
    }
    for row in [member(20), node(20)] {
        assert_forecast(&row, "MODELED_PASS");
    }
}

#[test]
fn immediate_listener_actions_and_pool_down_actions_are_distinct() {
    let options = ["none", "drop", "reset", "reselect", "invalid"];
    for down in options {
        let setting = format!("service-down-action {down} reselect-tries 2");
        for immediate in options {
            let ok = down != "invalid" && matches!(immediate, "none" | "drop" | "reset");
            assert_forecast(
                &service(&setting, Some(immediate)),
                if ok { "MODELED_PASS" } else { "REJECTION_RISK" },
            );
        }
        let expected = if down == "invalid" {
            "REJECTION_RISK"
        } else {
            "MODELED_PASS"
        };
        assert_forecast(&service(&format!("{QUEUE} {setting}"), None), expected);
        assert_forecast(
            &service(&setting.replace("tries 2", "tries 0"), None),
            expected,
        );
    }
}
