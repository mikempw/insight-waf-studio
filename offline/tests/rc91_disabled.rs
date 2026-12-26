//! A synthetic module change cannot inherit an appliance verdict or authorize undo.
use bigip_offline::verify_config;
use serde_json::Value;

const NODE: &str = "ltm node /Common/origin { address 192.0.2.81 connection-limit 12 }";
const OFF: &str = "sys provision ltm { level none }\n";
const ASM_OFF: &str = "sys provision asm { level none }\nsys provision ltm { level nominal }\n";
const WAF: &str = "ltm virtual /Common/web { destination /Common/192.0.2.1:80 ip-protocol tcp profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } } }";
const PAIR: &str = "create asm policy /Common/sample active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8\ndelete asm policy /Common/sample";
const ADD: &str = "create ltm node /Common/keep address 192.0.2.99";
const DROP: &str = "delete ltm node /Common/keep";

fn run(mode: &str, base: &str, text: &str, undo: Option<&str>, strict: bool) -> Value {
    verify_config(mode, base, text, "", "17.5.1.6", 0, undo, strict)
}

fn held(r: &Value, object: &str) {
    assert!(r["findings"].as_array().unwrap().iter().any(|f|
        f["code"] == "MODULE_DISABLED" && f["object"] == object && f["level"] == "REVIEW"
    ), "{}", r["findings"]);
    assert_eq!(r["status"], "REVIEW");
    assert_ne!(r["rollback_gate"]["verified"], true);
    assert_ne!(r["native_verified"], true);
}

#[test]
fn imported_levels_cannot_supply_implicit_traffic_authority() {
    for header in [
        "ltm { level none }",
        "ltm { level \"none\" }",
        "ltm { level nominal level none }",
        "ltm { level none level nominal }",
        "ltm { level invalid }",
        "ltm shadow { level none }",
        "/Common/ltm { level none }",
        "\"ltm\" { level none }",
        "ltm { level nominal }\nsys provision /Common/ltm { level none }",
    ] {
        let base = format!("sys provision {header}");
        for strict in [true, false] {
            held(&run("merge", &base, NODE, None, strict), "ltm node /Common/origin");
            held(&run("transaction", &base, ADD, Some(DROP), strict), "ltm node /Common/keep");
        }
    }
    for base in [ASM_OFF, "sys provision ltm { level nominal }", "sys provision ltm { level minimum }"] {
        let tx = run("transaction", base, ADD, Some(DROP), true);
        assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
        assert_eq!(tx["rollback_gate"]["verified"], true);
    }
}

#[test]
fn removal_and_temporary_steps_cannot_escape_module_checks() {
    let base = format!("{OFF}{NODE}\n");
    for cmd in ["modify ltm node /Common/origin connection-limit 16", "delete ltm node /Common/origin"] {
        held(&run("transaction", &base, cmd, None, true), "ltm node /Common/origin");
    }
    held(&run("compare", &base, OFF, None, true), "ltm node /Common/origin");
    held(&run("transaction", OFF, &format!("{ADD}\n{DROP}"), None, true), "ltm node /Common/keep");
    let transient = format!("{PAIR}\n{ADD}");
    for strict in [true, false] {
        held(&run("transaction", ASM_OFF, &transient, Some(DROP), strict), "asm policy /Common/sample");
        let undo = format!("{PAIR}\n{DROP}");
        let tx = run("transaction", ASM_OFF, ADD, Some(&undo), strict);
        held(&tx, "asm policy /Common/sample");
        assert_eq!(tx["forward_status"], "PASS");
        assert!(tx["findings"].as_array().unwrap().iter().any(|f|
            f["code"] == "MODULE_DISABLED" && f["phase"] == "rollback"));
    }
}

#[test]
fn websecurity_is_checked_on_both_sides_of_the_edit() {
    let base = format!("{ASM_OFF}{WAF}\n");
    held(&run("merge", ASM_OFF, WAF, None, true), "ltm virtual /Common/web");
    for cmd in [
        "modify ltm virtual /Common/web profiles delete { /Common/websecurity }",
        "delete ltm virtual /Common/web"
    ] {
        held(&run("transaction", &base, cmd, None, true), "ltm virtual /Common/web");
    }
    // A pre-existing, unrelated listener must not block an independent edit.
    assert_eq!(run("transaction", &base, ADD, Some(DROP), true)["status"], "PASS");
}
