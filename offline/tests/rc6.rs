use bigip_offline::{analyze_with_rollback, run};
use serde_json::{json, Value};
const BASE: &str = include_str!("../examples/bigip.conf");
const SWITCH: &str = include_str!("../examples/switch.tmsh");
const IMPACT: &str = include_str!("../examples/impact.tmsh");
const BACK: &str = include_str!("../examples/rollback.tmsh");
fn tx(change: &str) -> Value {
    run("transaction", BASE, change)
}
fn replay(base: &str, change: &str) -> String {
    let r = run("transaction", base, change);
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["generated_rollback"]["status"], "PASS", "{r}");
    assert_eq!(r["generated_rollback"]["native_verified"], false);
    let text = r["generated_rollback"]["script"].as_str().unwrap();
    let check = analyze_with_rollback("transaction", base, change, "", "", 0, Some(text));
    assert_eq!(
        check["manual_rollback"]["matches_baseline"], true,
        "{check}"
    );
    assert_eq!(check["manual_rollback"]["status"], "PASS", "{check}");
    text.to_string()
}
#[test]
fn switch_plan() {
    assert_eq!(replay(BASE, SWITCH), BACK)
}
#[test]
fn recreate_chain() {
    let text = replay(
        BASE,
        "delete ltm virtual shop;delete ltm pool blue;delete ltm node app01",
    );
    assert!(text.starts_with("create ltm node /Common/app01 "));
    assert!(text
        .lines()
        .nth(1)
        .unwrap()
        .starts_with("create ltm pool /Common/blue "));
    assert!(text
        .lines()
        .last()
        .unwrap()
        .starts_with("create ltm virtual /Common/shop "));
}
#[test]
fn member_list() {
    assert!(replay(BASE, IMPACT).contains("members replace-all-with"))
}
#[test]
fn quorum() {
    // Both 17.5.1.6 VEs rejected "and" inside the braces (01070022).
    let src = BASE.replace(
        "monitor /Common/tcp",
        "monitor min 1 of { /Common/http /Common/tcp }",
    );
    assert!(replay(&src, "modify ltm pool blue monitor http")
        .contains("min 1 of { /Common/http /Common/tcp }"))
}
#[test]
fn no_op_and_repeated_edits() {
    assert_eq!(
        tx("create ltm pool tmp;delete ltm pool tmp")["generated_rollback"]["status"],
        "NO_CHANGES"
    );
    let plan = replay(
        BASE,
        "modify ltm pool blue monitor http;modify ltm pool blue monitor https",
    );
    assert_eq!(plan, "modify ltm pool /Common/blue monitor /Common/tcp\n")
}
#[test]
fn default_not_inferred() {
    let r = tx("modify ltm virtual shop disabled");
    assert_eq!(r["forward_status"], "PASS");
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["generated_rollback"]["status"], "UNAVAILABLE");
    assert!(r["generated_rollback"]["script"].is_null());
    assert_eq!(r["rollback"]["status"], "PASS");
}
#[test]
fn explicit_flags() {
    let base = BASE.replace("ip-protocol tcp", "ip-protocol tcp enabled");
    assert_eq!(
        replay(&base, "modify ltm virtual shop disabled"),
        "modify ltm virtual /Common/shop enabled\n"
    )
}
#[test]
fn no_free_text_leak() {
    let base = BASE.replace(
        "monitor /Common/tcp",
        "monitor /Common/tcp description \"do-not-copy\"",
    );
    let r = run(
        "transaction",
        &base,
        "modify ltm pool blue description \"new-private\"",
    );
    assert_eq!(r["generated_rollback"]["status"], "UNAVAILABLE");
    assert!(!r.to_string().contains("do-not-copy"));
    assert!(!r.to_string().contains("new-private"));
    let r = run(
        "transaction",
        &base,
        "delete ltm virtual shop;delete ltm pool blue",
    );
    assert!(r["generated_rollback"]["script"].is_null());
    let plan = replay(&base, "modify ltm pool blue monitor http");
    assert!(!plan.contains("do-not-copy"))
}
#[test]
fn nested_free_text_is_not_emitted() {
    let base = BASE.replace("app01:8080 {", "app01:8080 { description \"private\" ");
    let r = run("transaction", &base, IMPACT);
    assert_eq!(r["generated_rollback"]["status"], "UNAVAILABLE");
    assert!(!r.to_string().contains("private"));
}
#[test]
fn failed_cancelled_review() {
    for c in [
        "delete ltm pool blue",
        "create cli transaction;create ltm pool p;delete cli transaction",
        "modify ltm pool blue unsupported yes",
    ] {
        let r = tx(c);
        assert_eq!(r["generated_rollback"]["status"], "NOT_RUN", "{r}");
        assert!(r["generated_rollback"]["script"].is_null())
    }
}
#[test]
fn manual_failure_stays_failed() {
    let r = analyze_with_rollback(
        "transaction",
        BASE,
        SWITCH,
        "",
        "",
        0,
        Some("modify ltm virtual shop pool blue"),
    );
    assert_eq!(r["generated_rollback"]["status"], "PASS");
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["manual_rollback"]["status"], "FAIL");
}
#[test]
fn virtual_paths() {
    let r = tx(SWITCH);
    let impact = &r["virtual_impact"];
    assert_eq!(impact["direct"], 1);
    assert_eq!(impact["indirect"], 0);
    let v = &impact["servers"][0];
    assert_eq!(v["before"]["pool"], "/Common/blue");
    assert_eq!(v["after"]["pool"], "/Common/green");
    assert_eq!(
        v["after"]["path"],
        json!([
            "ltm node /Common/app02",
            "ltm pool /Common/green",
            "ltm virtual /Common/shop"
        ])
    );
}
#[test]
fn indirect() {
    let r = tx(IMPACT);
    assert_eq!(r["virtual_impact"]["indirect"], 1);
    assert_eq!(r["virtual_impact"]["servers"][0]["action"], "dependent");
    let r = tx("modify ltm node app01 connection-limit 100");
    assert_eq!(
        r["virtual_impact"]["servers"][0]["before"]["path"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}
#[test]
fn merge_compare_and_noop() {
    let m = run("merge", BASE, include_str!("../examples/change.conf"));
    assert_eq!(m["virtual_impact"]["count"], 1);
    let r = run(
        "compare",
        BASE,
        BASE.split("ltm virtual /Common/shop").next().unwrap(),
    );
    let v = &r["virtual_impact"]["servers"][0];
    assert_eq!(v["action"], "delete");
    assert!(v["after"].is_null());
    assert_eq!(
        tx("modify ltm virtual shop pool blue")["virtual_impact"]["count"],
        0
    );
}
#[test]
fn stale_graph_is_replaced() {
    let r = tx("modify ltm node app01 connection-limit 100; modify ltm pool blue members none");
    let v = &r["virtual_impact"]["servers"][0];
    assert_eq!(v["before"]["path"][0], "ltm node /Common/app01");
    assert_eq!(v["after"]["path"][0], "ltm pool /Common/blue");
}
#[test]
fn shared_pool_paths() {
    let src = format!(
        "{BASE}\nltm virtual /Tenant/b {{ destination /Tenant/192.0.2.15:443 pool /Common/blue }}"
    );
    let r = run("transaction", &src, IMPACT);
    assert_eq!(r["virtual_impact"]["count"], 2);
    assert_eq!(r["virtual_impact"]["indirect"], 2)
}
#[test]
fn cli_rollback_no_overwrite() {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!("rc6-write-test-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("rollback.tmsh");
    let save = |change: &str| {
        let result = Command::new(env!("CARGO_BIN_EXE_bigip-offline"))
            .args([
                "transaction",
                "examples/bigip.conf",
                change,
                "--write-rollback",
            ])
            .arg(&file)
            .output()
            .unwrap();
        (
            result.status.code(),
            serde_json::from_slice::<Value>(&result.stdout).unwrap(),
        )
    };
    assert_eq!(save("examples/fail.tmsh").0, Some(1));
    assert!(!file.exists());
    let (code, r) = save("examples/switch.tmsh");
    assert_eq!(code, Some(0));
    assert_eq!(r["rollback_written"], true);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), BACK);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o077,
            0
        )
    }
    assert_eq!(save("examples/impact.tmsh").0, Some(3));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), BACK);
    std::fs::remove_file(&file).unwrap();
    let input = dir.join("defaults.tmsh");
    std::fs::write(&input, "modify ltm virtual shop disabled").unwrap();
    assert_eq!(save(input.to_str().unwrap()).0, Some(1));
    assert!(!file.exists());
    std::fs::remove_dir_all(dir).unwrap();
}
