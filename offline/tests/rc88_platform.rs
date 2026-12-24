use bigip_offline::verify_config;
use serde_json::Value;

const RELEASE: &str = "17.5.1.6";
const LAB:&str="sys global-settings { hostname lab.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const PRIOR:&str="analytics global-settings { offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0 }\n";
const EDIT:&str="analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514 }\n";
const UNDO:&str="modify analytics global-settings offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0";

fn check(original: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", original, change, "", RELEASE, 0, undo, true)
}

fn held(r: Value) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_ne!(r["rollback_gate"]["verified"], true);
}

#[test]
fn existing_analytics_readback_supports_only_the_exercised_inverse() {
    let base = format!("{LAB}{PRIOR}");
    for undo in [Some(UNDO), None] {
        let r = check(&base, EDIT, undo);
        assert_eq!(r["status"], "PASS", "{r}");
        assert_eq!(r["rollback_gate"]["verified"], true);
        assert_eq!(r["generated_rollback"]["script"], format!("{UNDO}\n"));
        assert_eq!(r["generated_rollback"]["matches_baseline"], true);
        assert_eq!(r["native_verified"], false);
        if undo.is_some() {
            assert_eq!(r["manual_rollback"]["matches_baseline"], true);
        }
    }
    for invalid in [
        UNDO.replace("port 0", "port 1"),
        UNDO.replace("offbox-tcp-addresses none ", ""),
        UNDO.replace("protocol none", "protocol tcp"),
        format!("{UNDO}\n{UNDO}"),
        format!("{UNDO} extra"),
        "delete analytics global-settings".to_owned(),
    ] {
        held(check(&base, EDIT, Some(&invalid)))
    }
}

#[test]
fn first_use_empty_or_partial_analytics_never_assumes_previous_settings() {
    for undo in [None, Some(UNDO)] {
        let r = check(LAB, EDIT, undo);
        assert!(r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "FIRST_USE_RESIDUE"));
        held(r);
        for original in [
            "analytics global-settings { }".to_owned(),
            PRIOR.replace("offbox-tcp-port 0 ", ""),
            PRIOR.replace("offbox-protocol none", "offbox-protocol tcp"),
            PRIOR.replace("port 0", "port 514"),
            format!("{PRIOR}sys provision avr {{ level nominal }}"),
            format!("{PRIOR}sys provision urldb {{ level nominal }}"),
            format!("{PRIOR}#TMSH-VERSION: 17.5.1.5\n"),
        ] {
            held(check(&format!("{LAB}{original}"), EDIT, undo))
        }
        for other in [
            EDIT.replace("tcp ", "udp "),
            EDIT.replace("514", "515"),
            EDIT.replace("192.0.2.18", "192.0.2.19"),
            EDIT.replace("192.0.2.18", "192.0.2.18 192.0.2.19"),
            format!("{EDIT}ltm pool /Common/other {{ }}"),
        ] {
            held(check(&format!("{LAB}{PRIOR}"), &other, undo))
        }
    }
}

#[test]
fn redundant_sslo_is_never_a_reason_to_disable_the_module() {
    let change = "sys provision sslo { level nominal }\n";
    for extra in ["","sys provision avr { level nominal }\nsys provision cgnat { level nominal }\nsys provision pem { level nominal }\n"]{
  let base=format!("{LAB}{extra}{change}");
  let r=check(&base,change,None);
  assert_eq!(r["changes"][0]["action"],"unchanged");
  assert_eq!(r["rollback_gate"]["status"],"NO_CHANGE");
  assert!(r["generated_rollback"].get("script").is_none());
  held(r);
  held(check(&base,change,Some("modify sys provision sslo level none")));
 }
}
