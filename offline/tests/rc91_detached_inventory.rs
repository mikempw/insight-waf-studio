//! Existing paired declarations in a distinct, explicitly provisioned lab.
//! No assertion of native provisioning, readback or VE recovery.
use bigip_offline::verify_config;
use serde_json::Value;

const HOST: &str = "sys global-settings { hostname lab.example.invalid }\n";
const LEVELS: &str = "sys provision avr { level nominal }\nsys provision pem { level nominal }\nsys provision cgnat { level nominal }\n";
const PROPOSAL: &str = "pem policy /Common/rc91_pem { description qa }\nltm lsn-pool /Common/rc91_lsn { members { 192.0.2.0/28 } }\nltm profile analytics /Common/rc91_avr { defaults-from /Common/analytics }\n";
const RELEASE: &str = "17.5.1.6";

fn check(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", RELEASE, 0, undo, true)
}
fn held(tx: Value) {
    assert_ne!(tx["status"], "PASS");
    assert_ne!(tx["rollback_gate"]["verified"], true);
}

#[test]
fn paired_profiles_remain_held_but_explicit_inventory_supports_detached_undo() {
    for module in ["asm", "apm"] {
        let original = format!("{HOST}sys provision {module} {{ level nominal }}\nsys provision ltm {{ level nominal }}\n");
        let base = format!("{original}{LEVELS}");
        let result = check(&base, PROPOSAL, None);
        assert_eq!(result["status"], "PASS", "{}", result["findings"]);
        assert_eq!(result["native_verified"], false);
        let script = result["generated_rollback"]["script"].as_str().unwrap();
        let manual = check(&base, PROPOSAL, Some(script));
        assert_eq!(manual["manual_rollback"]["matches_baseline"], true);
        assert_eq!(manual["rollback_gate"]["verified"], true);
        assert_eq!(script.lines().count(), 3);
        for line in script.lines() {
            held(check(&base, PROPOSAL, Some(&script.replace(line, ""))));
        }
        held(check(&original, PROPOSAL, Some(script)));
        held(check(&original, &format!("{LEVELS}{PROPOSAL}"), None));
        for level in LEVELS.lines() {
            held(check(&base.replace(level, ""), PROPOSAL, None));
            held(check(&base.replace(level, &level.replace("nominal", "none")), PROPOSAL, None));
        }
        for bad in [
            base.replace("lab.example.invalid", "production.example"),
            format!("{base}ltm pool /Common/existing {{ }}\n"),
            format!("{base}sys provision avr {{ level nominal }}\n"),
            base.replace("provision pem", "provision malformed pem"),
        ] {
            held(check(&bad, PROPOSAL, None));
        }
        for bad in [
            PROPOSAL.replace("rc91_pem", "RC91_AVR"),
            PROPOSAL.replace("description qa", "description rc91_avr"),
            PROPOSAL.replace("description qa", "description qa unknown enabled"),
            PROPOSAL.replace("192.0.2.0", "192.0.2.1"),
            format!("{PROPOSAL}pem policy /Common/second {{ description qa }}\n"),
            format!("{PROPOSAL}ltm node /Common/peer {{ address 192.0.2.12 }}\n"),
        ] {
            held(check(&base, &bad, None));
        }
        held(verify_config("merge", &base, PROPOSAL, "", "17.5.1.5", 0, None, true));
    }
}
