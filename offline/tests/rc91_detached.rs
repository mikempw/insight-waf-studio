use bigip_offline::verify_config;

const LAB:&str="sys global-settings { hostname lab.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const REV: &str = "17.5.1.6";
const GROUP: &str = "cm device-group /Common/peers { type sync-only }";
const APP: &str = "sys application service /Common/app { template none }";
const TENANT: &str = "auth partition tenant { description testing }";
const DOS: &str = "security dos profile /Common/safety { description local }";

#[test]
fn disjoint_creations_round_trip_in_the_modeled_inventory() {
    let change = format!("{TENANT}\n{GROUP}\n{APP}\n");
    for base in [LAB.to_string(), LAB.replace("asm", "apm")] {
        let run = |undo: Option<&str>| verify_config("merge", &base, &change, "", REV, 0, undo, true);
        let tx = run(None);
        assert_eq!(tx["status"], "PASS", "{tx}");
        assert_eq!(tx["native_verified"], false);
        let undo = tx["generated_rollback"]["script"].as_str().unwrap();
        assert_eq!(undo.lines().count(), 3);
        assert_eq!(run(Some(undo))["manual_rollback"]["matches_baseline"], true);
        for line in undo.lines() {
            let incomplete = undo.replace(line, "");
            assert_ne!(run(Some(&incomplete))["rollback_gate"]["verified"], true);
        }
    }
}

#[test]
fn isolation_does_not_transfer_to_residents_collisions_or_unreadable_namespaces() {
    let ok = |base: &str, change: &str| {
        let tx = verify_config("merge", base, change, "", REV, 0, None, true);
        tx["status"] == "PASS" || tx["rollback_gate"]["verified"] == true
    };
    let shared = format!("{APP}\n{DOS}");
    assert!(ok(LAB, &shared));
    assert!(!ok(&LAB.replace("asm", "apm"), &shared));
    assert!(!ok(&LAB.replace(".invalid", ".net"), &shared));
    assert!(!ok(&format!("{LAB}cm device /Common/existing {{ }}\n"), &shared));
    for other in [
        GROUP.replace("peers", "tenant"),
        GROUP.replace("peers", "TENANT"),
        GROUP.replace("sync-only", "sync-failover"),
        APP.replace("/Common/", "/tenant/"),
        APP.replace("template none", "template /Common/custom"),
        TENANT.replace("tenant", "sibling"),
        "ltm profile analytics /Common/analytics_profile { defaults-from /Common/analytics }".into(),
        "ltm lsn-pool /Common/translations { members { 192.0.2.0/28 } }".into(),
        "sys provision avr { level nominal }".into(),
    ] {
        assert!(!ok(LAB, &format!("{TENANT}\n{other}")), "{other}");
    }
}
