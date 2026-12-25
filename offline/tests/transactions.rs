use bigip_offline::{analyze_with_rollback, run};
use serde_json::{json, Value};
const BASE: &str = include_str!("../examples/bigip.conf");
const SWITCH: &str = include_str!("../examples/switch.tmsh");
const BACK: &str = include_str!("../examples/rollback.tmsh");
fn tx(input: &str) -> Value {
    run("transaction", BASE, input)
}
fn restore(input: &str, undo: &str) -> Value {
    analyze_with_rollback("transaction", BASE, input, "", "", 0, Some(undo))
}
fn pass(r: &Value) {
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback"]["matches_baseline"], true);
    assert_eq!(r["rollback"]["status"], "PASS");
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["applied"], false);
}
#[test]
fn blue_green() {
    let r = restore(SWITCH, BACK);
    pass(&r);
    assert_eq!(r["manual_rollback"]["status"], "PASS");
    assert_eq!(r["changes"][2]["routing"]["pool"]["before"], "/Common/blue");
    assert_eq!(r["changes"][2]["routing"]["pool"]["after"], "/Common/green");
    assert_eq!(r["rollback"]["steps"][0]["undo_step"], 4);
    assert_eq!(
        r["rollback"]["steps"][2]["object"],
        "ltm node /Common/app02"
    );
}
#[test]
fn partial_failure() {
    let r = restore(include_str!("../examples/fail.tmsh"), BACK);
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["staged_count"], 2);
    assert_eq!(r["steps"][2]["status"], "FAILED");
    assert_eq!(r["steps"][3]["status"], "SKIPPED");
    assert_eq!(r["rollback"]["steps"].as_array().unwrap().len(), 2);
    assert_eq!(r["rollback"]["matches_baseline"], true);
    assert_eq!(r["manual_rollback"]["status"], "NOT_RUN");
}
#[test]
fn absent_rollback() {
    let r = restore(SWITCH, " \n# comment");
    assert_eq!(r["status"], "ERROR");
    assert_eq!(r["rollback"]["status"], "PASS");
    assert_eq!(r["manual_rollback"]["status"], "ERROR");
}
#[test]
fn extra_object() {
    let r = restore(
        SWITCH,
        "modify ltm virtual shop pool blue;delete ltm pool green",
    );
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["forward_status"], "PASS");
    assert_eq!(
        r["manual_rollback"]["residual_objects"],
        json!(["ltm node /Common/app02"])
    );
    assert_eq!(r["rollback"]["matches_baseline"], true);
}
#[test]
fn changed_same_size() {
    let r = restore(
        "modify net vlan frontend tag 100",
        "modify net vlan frontend tag 102",
    );
    assert_eq!(r["status"], "FAIL");
    assert_eq!(
        r["manual_rollback"]["residual_objects"],
        json!(["net vlan /Common/frontend"])
    );
    pass(&restore(
        "modify net vlan frontend tag 100",
        "modify net vlan frontend tag 101",
    ));
}
#[test]
fn wrong_undo_preconditions() {
    let r = restore(
        SWITCH,
        "modify ltm virtual shop pool blue\ndelete ltm pool absent",
    );
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["manual_rollback"]["steps"][1]["status"], "FAILED");
    assert_eq!(r["rollback"]["matches_baseline"], true);
    assert!(r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["source"] == "rollback" && v["line"] == 2));
}
#[test]
fn ordered_repeated_edits() {
    let r=tx("modify ltm virtual shop disabled; modify /ltm virtual shop enabled; modify ltm virtual shop disabled");
    assert_eq!(r["forward_status"], "PASS");
    assert_eq!(r["rollback"]["matches_baseline"], true);
    assert_eq!(r["rollback_gate"]["status"], "BLOCKED");
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["changes"].as_array().unwrap().len(), 1);
    assert_eq!(r["rollback"]["steps"].as_array().unwrap().len(), 3);
}
#[test]
fn dependency_at_submit() {
    let r=tx("modify ltm virtual shop pool green; create ltm pool green monitor tcp; delete ltm pool blue");
    pass(&r);
    let r = tx("delete ltm pool blue");
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["rollback"]["status"], "PASS");
    assert_eq!(tx("modify ltm virtual shop pool typo")["status"], "FAIL");
    assert_eq!(tx("delete ltm node app01")["status"], "FAIL");
}
#[test]
fn line_and_comment() {
    let r=tx("# start\n tmsh create ltm pool flex description \"{}; # a secret 🟢\" \\\nmonitor tcp # end ;\n tmsh modify ltm virtual shop pool flex");
    pass(&r);
    assert_eq!(r["steps"][1]["line"], 4);
    assert!(!r.to_string().contains("secret"));
}
#[test]
fn cli_string() {
    pass(&tx("tmsh -c 'create cli transaction; create ltm pool p; list cli transaction; submit cli transaction'"))
}
#[test]
fn collections() {
    let r = restore(
        "modify ltm pool blue members add { app01:9090 }",
        "modify ltm pool blue members delete { app01:9090 }",
    );
    pass(&r);
    pass(&restore(
        "modify ltm pool blue members delete { app01:8080 }",
        "modify ltm pool blue members add { app01:8080 { address 192.0.2.11 } }",
    ));
    assert_eq!(
        tx("modify ltm pool blue members add { app01:8080 }")["status"],
        "FAIL"
    );
    assert_eq!(
        tx("modify ltm pool blue members delete { app01:443 }")["status"],
        "FAIL"
    );
}
#[test]
fn replace_and_monitors() {
    pass(&tx(
        // Paired 17.5.1.6 trials accepted adjacent names. "and" is a
        // separate monitor reference inside a minimum list (01070022).
        "modify ltm pool blue monitor min 1 of { http tcp }",
    ));
    pass(&tx(
        "modify ltm pool blue monitor tcp and http members replace-all-with { app01:8080 { } }",
    ));
    pass(&tx(
        "modify ltm virtual shop profiles add { oneconnect { } }",
    ));
}
#[test]
fn reject_wrappers() {
    for input in [
        "create cli transaction\ncreate ltm pool p",
        "submit cli transaction",
        "create cli transaction;create cli transaction;submit cli transaction",
        "create cli transaction;create ltm pool x;submit cli transaction;delete ltm pool x",
    ] {
        assert_eq!(tx(input)["status"], "FAIL", "{input}")
    }
}
#[test]
fn cancel() {
    let r = tx("create /cli transaction; create ltm pool p; delete /cli transaction");
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["cancelled"], true);
    assert_eq!(r["rollback"]["status"], "PASS");
}
#[test]
fn never_run_shell() {
    for input in [
        "save sys config",
        "run util bash",
        "tmsh modify ltm virtual all disabled",
        "delete ltm pool *",
        "delete ltm pool blue recursive",
        "modify ltm virtual shop pool $(date)",
        "modify ltm virtual shop enabled | tee x",
        "tmsh",
        "create ltm pool name description \"oops",
    ] {
        let r = tx(input);
        assert_eq!(r["status"], "FAIL", "{input}");
        assert_eq!(r["rollback"]["status"], "NOT_RUN");
    }
}
#[test]
fn overwrite_does_not_hide_bad_values() {
    for input in ["create ltm node broken address 500.1.2.3; delete ltm node broken","modify ltm virtual shop destination 192.0.2.1:70000; modify ltm virtual shop destination 192.0.2.1:80","modify net vlan frontend tag 5000;modify net vlan frontend tag 100"]{
 assert_eq!(tx(input)["status"],"FAIL","{input}");}
    assert_eq!(
        tx("modify ltm pool blue unusual yes;delete ltm virtual shop;delete ltm pool blue")
            ["status"],
        "REVIEW"
    );
}
#[test]
fn malformed_after_create() {
    let r = tx("create ltm pool x\nmodify ltm pool x members add {");
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["rollback"]["status"], "PASS");
}
#[test]
fn partition_and_opaque_preserved() {
    let r = restore(
        "create ltm pool /Tenant/folder/p; modify ltm virtual shop pool /Tenant/folder/p",
        "modify ltm virtual shop pool blue; delete ltm pool /Tenant/folder/p",
    );
    pass(&r);
}
#[test]
fn dependency_chain() {
    let r = tx("modify ltm node app01 connection-limit 100");
    assert_eq!(r["forward_status"], "PASS");
    assert_eq!(r["rollback"]["matches_baseline"], true);
    assert_eq!(r["rollback_gate"]["status"], "BLOCKED");
    assert_eq!(r["status"], "FAIL");
    assert_eq!(
        r["affected"],
        json!(["ltm pool /Common/blue", "ltm virtual /Common/shop"])
    );
}
#[test]
fn bounded() {
    assert_eq!(
        tx(&"modify ltm virtual shop disabled\n".repeat(2001))["status"],
        "ERROR"
    );
    assert_eq!(tx(&"A".repeat(2 * 1024 * 1024 + 1))["status"], "ERROR");
}

#[test]
fn member_maintenance() {
    let base = BASE.replace(
        "app01:8080 { address 192.0.2.11 }",
        "app01:8080 { address 192.0.2.11 session user-enabled state user-up }",
    );
    let prefix = "modify ltm pool blue members modify { app01:8080";
    let input = format!("{prefix} {{ session user-disabled state user-down }} }}");
    let undo = format!("{prefix} {{ session user-enabled state user-up }} }}");
    pass(&analyze_with_rollback(
        "transaction",
        &base,
        &input,
        "",
        "",
        0,
        Some(&undo),
    ));
    assert_eq!(
        tx(&input.replace("user-disabled", "typo"))["status"],
        "FAIL"
    );
    assert_eq!(tx(&input.replace("8080", "8081"))["status"], "FAIL");
    assert_eq!(restore(&input, &undo)["manual_rollback"]["status"], "FAIL");
}
#[test]
fn monitor_pair() {
    let r=restore("create ltm monitor http m defaults-from http destination *:8080 interval 5 timeout 16;modify ltm pool blue monitor m",
 "modify ltm pool blue monitor tcp;delete ltm monitor http m");
    pass(&r);
}
#[test]
fn embedded_before_image() {
    let r = restore(
        "delete ltm virtual shop;delete ltm pool blue",
        "create ltm pool blue; create ltm virtual shop destination 198.51.100.10:443 pool blue",
    );
    assert_eq!(r["manual_rollback"]["status"], "FAIL");
    assert_eq!(r["rollback"]["status"], "PASS");
    assert_eq!(r["rollback"]["steps"][0]["action"], "recreate");
}
#[test]
fn intermediate_reference_is_reviewed() {
    let r = tx("modify ltm virtual shop pool typo; modify ltm virtual shop pool blue");
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["findings"][0]["code"], "INTERMEDIATE_POOL");
    assert_eq!(r["changes"], json!([]));
    assert_eq!(r["rollback"]["status"], "PASS");
}

#[test]
fn rejected_vlan_name_blocks_dependent_self_ip() {
    let batch = "create net vlan /Common/vlan\ncreate net self /Common/test address 198.51.100.9/24 vlan /Common/vlan allow-service none";
    let base = "sys global-settings { hostname lab.example.invalid }\n";
    let check = |input| bigip_offline::analyze("transaction", base, input, "", "17.5.1.6", 0);
    let result = check(batch);
    assert_eq!(result["status"], "FAIL");
    assert!(result["findings"].to_string().contains("01070088"));
    assert_eq!(result["steps"][1]["status"], "SKIPPED");
    pass(&check(&batch.replace("/Common/vlan", "/Common/qa_client")));
}
