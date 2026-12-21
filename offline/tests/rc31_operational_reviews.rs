use bigip_offline::verify_config;
use serde_json::Value;

fn review(change: &str) -> Value {
    verify_config(
        "merge",
        "sys global-settings { hostname lab.example.invalid }\n",
        change,
        "",
        "17.5.1.6",
        0,
        None,
        true,
    )
}

fn held<'a>(r: &'a Value, code: &str) -> &'a Value {
    assert_eq!(r["status"], "REVIEW", "{r}");
    assert_ne!(r["rollback_gate"]["verified"], true);
    let finding = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == code)
        .unwrap();
    assert_eq!(finding["level"], "REVIEW");
    assert!(finding["remediation"].is_string());
    finding
}

#[test]
fn wide_masks_and_unverified_combinations_stay_held() {
    let vip = |options: &str| {
        review(&format!("ltm virtual /Common/v {{ destination /Common/198.51.100.91:443 ip-protocol tcp {options} }}"))
    };
    let mode = "rate-limit 100 rate-limit-mode object-source-destination";
    for side in ["src", "dst"] {
        for width in [33u32, 64, 128, 129, 255, 256, 65535, 65536, u32::MAX] {
            let field = format!("rate-limit-{side}-mask {width}");
            let r = vip(&format!("{mode} {field}"));
            assert!(held(&r, "RATE_MASK_SCOPE")["message"]
                .as_str()
                .unwrap()
                .contains(&field));
        }
        for bad in ["-1", "4294967296"] {
            let r = vip(&format!("{mode} rate-limit-{side}-mask {bad}"));
            assert_eq!(r["forward_status"], "FAIL");
        }
    }
    for (options, hint) in [
        ("rate-limit 100 rate-limit-mode object rate-limit-src-mask 24","mode"),
        ("rate-limit 0 rate-limit-mode object-source-destination rate-limit-src-mask 24","positive"),
        ("rate-limit 100 rate-limit-mode object-source-destination rate-limit-src-mask 24 rate-limit-dst-mask 24","Simultaneous")
    ] {
        let r = vip(options);
        assert!(held(&r, "RATE_MASK_SCOPE")["message"].as_str().unwrap().contains(hint));
    }
}

#[test]
fn capacity_review_reports_actual_threshold_and_configured_count() {
    for n in [
        3u32,
        255,
        256,
        65535,
        65536,
        2147483647,
        2147483648,
        u32::MAX,
    ] {
        let r = review(&format!("ltm pool /Common/p {{ min-active-members {n} members {{ /Common/192.0.2.1:80 {{ priority-group 10 }} /Common/192.0.2.2:80 {{ priority-group 5 }} }} }}"));
        let f = held(&r, "POOL_PRIORITY_CAPACITY");
        assert!(f["message"]
            .as_str()
            .unwrap()
            .contains(&format!("{n} but the pool has 2")));
    }
}

#[test]
fn zero_monitor_and_native_timing_warnings_remain_separate() {
    for (interval, timeout) in [(0, 16), (5, 0), (5, 4), (5, 5)] {
        let r = review(&format!("ltm monitor https /Common/probe {{ defaults-from /Common/https interval {interval} timeout {timeout} }}"));
        if interval == 0 || timeout == 0 {
            held(&r, "MONITOR_ZERO");
        }
        if timeout <= interval {
            held(&r, "MONITOR_TIMING");
        }
    }
}
