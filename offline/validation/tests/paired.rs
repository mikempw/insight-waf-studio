//! Synthetic boundary tests for the independent-declaration forecast.
//! These checks never connect to a VE and supply no appliance verdict.
use studio_validation::{predict, VERSION};

const BASE: &str = "sys global-settings { hostname lab.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const FILTER: &str = "apm url-filter /Common/branch_filter { description demo }\n";
const SERVICE: &str = "ltm pool /Common/services { }\nltm virtual /Common/front { destination /Common/198.51.100.41:443 pool /Common/services }\n";

fn independent(base: &str, change: &str) -> bool {
    let Some(report) = predict(base, change) else {
        return false;
    };
    for key in ["nativeVerified", "deploymentEnabled", "eligible"] {
        assert_eq!(report[key], false);
    }
    if report["result"]["code"] != "INDEPENDENT_DECLARATIONS" {
        return false;
    }
    assert_eq!(report["strict"], "REVIEW");
    assert_eq!(report["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
    let tx = bigip_offline::verify_config("merge", base, change, "", VERSION, 0, None, true);
    assert_eq!(tx["rollback_gate"]["verified"], false);
    for key in ["proposal", "baseline"] {
        assert_eq!(report[key], tx["change_report"]["sha256"][key]);
    }
    true
}

#[test]
fn supported_profiles_and_both_orders_retain_the_strict_hold() {
    for base in [BASE.to_string(), BASE.replace("asm", "apm")] {
        for pair in [format!("{FILTER}{SERVICE}"), format!("{SERVICE}{FILTER}")] {
            assert!(independent(&base, &pair));
            assert!(independent(&base, &pair.replace('\n', "\r\n")));
        }
    }
}

#[test]
fn parsing_and_size_limits_apply_before_splitting() {
    let pair = format!("{FILTER}{SERVICE}");
    assert!(independent(BASE, &format!("{pair:<4096}")));
    assert!(independent(
        BASE,
        &pair.replace("branch_filter", &"a".repeat(63))
    ));
    for invalid in [
        format!("{pair:<4097}"),
        pair.replace("branch_filter", &"a".repeat(64)),
        pair.replace("description demo", "description demo extra yes"),
        pair.replace("description demo", "description \"demo\""),
        pair.replace("description demo", "description café"),
        pair.replace('\n', " "),
        format!("{pair}\n\n\n\n"),
        format!("{pair}# opaque suffix\n"),
        format!("{pair}\0"),
    ] {
        assert!(!independent(BASE, &invalid));
    }
}

#[test]
fn listener_stays_in_the_demo_partition_and_address_space() {
    let pair = format!("{SERVICE}{FILTER}");
    let original = "/Common/198.51.100.41:443";
    for safe in ["/Common/192.0.2.1:1", "/Common/203.0.113.10:65535"] {
        assert!(independent(BASE, &pair.replace(original, safe)));
    }
    for other in [
        "/Other/198.51.100.41:443",
        "/Common/sub/198.51.100.41:443",
        "198.51.100.41:443",
        "/Common/127.0.0.1:443",
        "/Common/0.0.0.0:80",
        "/Common/2001:db8::1.443",
        "/Common/198.51.100.41:0",
        "/Common/198.51.100.41:65536",
        "/Common/198.51.100.41:0443",
        "/Common/198.51.100.41:any",
        "/Common/198.51.100.41:https",
    ] {
        assert!(
            !independent(BASE, &pair.replace(original, other)),
            "{other}"
        );
    }
}

#[test]
fn malformed_hostnames_and_unqualified_provisioning_cannot_use_a_pair() {
    let pair = format!("{SERVICE}{FILTER}");
    let host = "lab.example.invalid";
    for invalid in [
        ".invalid",
        "../../.invalid",
        "x..invalid",
        "x-.invalid",
        "-x.invalid",
        "x#.invalid",
        "x/y.invalid",
        &format!("{}.invalid", "a".repeat(64)),
        &format!("{}invalid", "x.".repeat(124)),
    ] {
        assert!(
            !independent(&BASE.replace(host, invalid), &pair),
            "{invalid}"
        );
    }
    for invalid in [
        BASE.replace("sys provision ltm { level nominal }\n", ""),
        BASE.replace("sys provision asm { level nominal }\n", ""),
        BASE.replace("asm", "afm"),
        BASE.replace("ltm", "apm"),
        format!("{BASE}sys provision apm {{ level nominal }}\n"),
        format!("{BASE}sys provision asm {{ level nominal }}\n"),
    ] {
        assert!(!independent(&invalid, &pair), "{invalid}");
    }
}

#[test]
fn incomplete_bindings_shared_families_and_extra_objects_stay_outside() {
    let pair = format!("{FILTER}{SERVICE}");
    for invalid in [
        pair.replace("pool /Common/services }", "pool /Common/missing }"),
        pair.replace("/Common/services", "/Other/services"),
        pair.replace("/Common/front", "/Other/front"),
        format!(
            "{FILTER}{}",
            FILTER.replace("branch_filter", "other_filter")
        ),
        format!("{pair}ltm node /Common/extra {{ address 192.0.2.10 }}\n"),
        format!("{FILTER}net vlan /Common/v {{ tag 4095 }}\n"),
        format!("{FILTER}sys provision sslo {{ level minimum }}\n"),
        format!("{FILTER}unknown kind /Common/c {{ }}\n"),
    ] {
        assert!(!independent(BASE, &invalid));
    }
    for baseline in [
        format!("{BASE}ltm node /Common/extra {{ address 192.0.2.10 }}\n"),
        format!("{BASE}{FILTER}"),
        BASE.replace("lab.example.invalid", "other.example.org"),
        BASE.replace("level nominal", "level minimum"),
        format!("{BASE:<2049}"),
    ] {
        assert!(!independent(&baseline, &pair));
    }
}
