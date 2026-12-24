//! Explicit prior fields in a local lab baseline. There is no implicit
//! upgrade from a device's effective defaults to a persisted settings object.
use bigip_offline::verify_config;

const LAB: &str="sys global-settings { hostname prior.invalid }\nsys provision apm { level nominal }\nsys provision ltm { level nominal }\n";
const EXAMPLES: [(&str, &str, &str); 3] = [
    (
        "sys ntp",
        "servers none",
        "servers { time.example.invalid }",
    ),
    (
        "sys url-db download-schedule urldb",
        "status true",
        "status false",
    ),
    (
        "analytics global-settings",
        "offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0",
        "offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514",
    ),
];
fn verify(base: &str, proposal: &str, undo: Option<&str>, version: &str) -> serde_json::Value {
    verify_config("merge", base, proposal, "", version, 0, undo, true)
}
#[test]
fn explicit_updates_restore_a_complete_modeled_prior_only() {
    for (key, before, after) in EXAMPLES {
        let base = format!("{LAB}{key} {{ {before} }}\n");
        let change = format!("{key} {{ {after} }}\n");
        let undo = format!("modify {key} {before}\n");
        for inverse in [None, Some(undo.as_str())] {
            let tx = verify(&base, &change, inverse, "17.5.1.6");
            assert_eq!(tx["status"], "PASS", "{key} {}", tx["findings"]);
            assert_eq!(tx["generated_rollback"]["script"], undo);
            assert_eq!(tx["generated_rollback"]["matches_baseline"], true);
            assert_eq!(tx["rollback_gate"]["verified"], true);
            assert_eq!(tx["native_verified"], false);
        }
        for bad in [
            format!("delete {key}"),
            format!("modify {key} {after}"),
            format!("{undo}{undo}"),
        ] {
            let tx = verify(&base, &change, Some(&bad), "17.5.1.6");
            assert_ne!(tx["status"], "PASS");
            assert_ne!(tx["rollback_gate"]["verified"], true);
        }
    }
}
#[test]
fn do_not_transfer_a_single_prior_to_missing_or_different_contexts() {
    for (key, before, after) in EXAMPLES {
        let base = format!("{LAB}{key} {{ {before} }}\n");
        let change = format!("{key} {{ {after} }}\n");
        for invalid in [
            LAB.to_owned(),
            format!("{LAB}{key} {{ }}\n"),
            format!("{base}sys provision asm {{ level nominal }}\n"),
            format!("{base}sys provision urldb {{ level nominal }}\n"),
            base.replace("apm { level nominal", "apm { level none"),
            base.replace("sys provision ltm { level nominal }\n", ""),
            base.replace(before, &format!("{before} extra unknown")),
        ] {
            let tx = verify(&invalid, &change, None, "17.5.1.6");
            assert_ne!(tx["status"], "PASS");
            assert_ne!(tx["rollback_gate"]["verified"], true);
        }
        assert_ne!(verify(&base, &change, None, "17.5.1.5")["status"], "PASS");
        if key == "sys ntp" {
            assert_ne!(
                verify(
                    &base,
                    &change.replace("time.example", "other.example"),
                    None,
                    "17.5.1.6"
                )["status"],
                "PASS"
            );
        }
    }
}
