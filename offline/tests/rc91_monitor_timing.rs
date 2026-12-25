//! Zero timings were accepted in two complete service shapes. Offline
//! deletion checks never establish probe behavior or a safe deployment.
use bigip_offline::verify_config;
use serde_json::Value;
const BASE: &str = "sys global-settings { hostname timing.example.invalid }
sys provision ltm { level nominal }
sys provision asm { level nominal }
";
const SERVICE:&str="ltm monitor https /Common/check { defaults-from /Common/https interval 0 timeout 16 }
ltm node /Common/green { address 10.1.2.11 }
ltm node /Common/blue { address 10.1.2.12 }
ltm pool /Common/store { members { /Common/green:9443 { address 10.1.2.11 } /Common/blue:9443 { address 10.1.2.12 } } monitor /Common/check load-balancing-mode round-robin }
ltm virtual /Common/storefront { destination /Common/10.3.2.1:443 ip-protocol tcp pool /Common/store profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }
";
fn verify(base: &str, change: &str, rollback: Option<&str>) -> Value {
    verify_config("merge", base, change, "", "17.5.1.6", 0, rollback, true)
}
fn held(r: &Value) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_ne!(r["rollback_gate"]["verified"], true);
}
#[test]
fn creation_only_rollback_keeps_zero_timing_blocked() {
    for profile in ["asm", "apm"] {
        let base = BASE.replace("asm", profile);
        for fields in ["interval 0 timeout 16", "interval 5 timeout 0"] {
            let text = SERVICE.replace("interval 0 timeout 16", fields);
            let r = verify(&base, &text, None);
            assert_eq!(r["status"], "PASS", "{r}");
            assert_eq!(r["rollback_gate"]["verified"], true);
            assert_eq!(r["native_verified"], false);
            assert_eq!(r["change_report"]["decision"], "BLOCK");
            assert!(r["change_report"]["factors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "MONITOR_ZERO" && f["points"] == 80));
            let script = r["generated_rollback"]["script"].as_str().unwrap();
            let commands = script.lines().collect::<Vec<_>>();
            assert_eq!(commands.len(), 5);
            assert!(commands.iter().all(|s| s.starts_with("delete ltm ")));
            assert_eq!(commands[0], "delete ltm virtual /Common/storefront");
            assert_eq!(commands[1], "delete ltm pool /Common/store");
            let full = verify(&base, &text, Some(script));
            assert_eq!(full["manual_rollback"]["matches_baseline"], true);
            assert_eq!(full["rollback_gate"]["verified"], true);
            assert_eq!(full["change_report"]["decision"], "BLOCK");
            for index in 0..commands.len() {
                let mut left = commands.clone();
                let removed = left.remove(index);
                held(&verify(&base, &text, Some(&left.join("\n"))));
                if removed.starts_with("delete ltm monitor") {
                    left.insert(0, removed);
                    held(&verify(&base, &text, Some(&left.join("\n"))));
                }
            }
        }
    }
}

#[test]
fn timing_observations_do_not_qualify_other_settings_or_exports() {
    for (from, to) in [
        ("interval 0", "interval 00"),
        ("timeout 16", "timeout 5"),
        ("timeout 16", "timeout 0"),
        ("timeout 16", "timeout 16 manual-resume enabled"),
        ("timeout 16", "timeout 16 timeout 16"),
        (
            "defaults-from /Common/https",
            "defaults-from /Common/missing",
        ),
        ("10.1.2.12 } } monitor", "10.1.2.11 } } monitor"),
        ("blue:9443", "blue:9080"),
        ("/Common/serverssl { context serverside }", ""),
        ("type automap", "type none"),
        (
            "load-balancing-mode round-robin",
            "load-balancing-mode least-connections-member",
        ),
    ] {
        let altered = SERVICE.replace(from, to);
        assert_ne!(altered, SERVICE);
        held(&verify(BASE, &altered, None));
    }
    let existing =
        "ltm monitor https /Common/check { defaults-from /Common/https interval 5 timeout 16 }";
    for base in [
        BASE.replace(".invalid", ".org"),
        BASE.replace("sys provision ltm { level nominal }", ""),
        format!("{BASE}ltm pool /Common/other {{ }}\n"),
        format!("{BASE}{existing}\n"),
    ] {
        held(&verify(&base, SERVICE, None));
    }
    held(&verify_config(
        "merge", BASE, SERVICE, "", "17.5.1.5", 0, None, true,
    ));
    for fields in ["interval 5 timeout 4", "interval 5 timeout 5"] {
        let r = verify(
            BASE,
            &SERVICE.replace("interval 0 timeout 16", fields),
            None,
        );
        held(&r);
        assert!(r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "MONITOR_TIMING"));
    }
}
