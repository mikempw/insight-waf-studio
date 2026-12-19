use bigip_offline::{archive, dispatch};
use serde_json::{json, Value};
fn run(q: &Value) -> Value {
    dispatch(q, 1800000000)
}
fn rec() -> Value {
    serde_json::from_str(include_str!("../examples/jobs/recovery.json")).unwrap()
}
fn outage() -> Value {
    serde_json::from_str(include_str!("../examples/jobs/resilience.json")).unwrap()
}
#[test]
fn prefix() {
    let v = run(&rec());
    assert_eq!(v["failed_step"], 3);
    assert_eq!(v["accepted"], 2);
    assert_eq!(v["decision"], "BLOCK");
    assert_eq!(v["recovery"]["matches_baseline"], true);
    assert_eq!(v["recovery"]["residual_objects"], json!([]));
    assert!(v["findings"][0]["remediation"].is_string());
}
#[test]
fn every_stop() {
    let mut q = rec();
    q["change"] = json!((0..50)
        .map(|i| format!(
            "modify ltm pool orders monitor {}\n",
            if i % 2 == 0 { "tcp" } else { "http" }
        ))
        .collect::<String>());
    for i in 1..=50 {
        q["fail_before"] = json!(i);
        let r = run(&q);
        assert_eq!(r["recovery"]["command_count"], i - 1);
        assert_eq!(r["accepted"], i - 1);
        assert_eq!(r["recovery"]["matches_baseline"], true);
        assert_eq!(r["decision"], "BLOCK");
    }
    q.as_object_mut().unwrap().remove("fail_before");
    let r = run(&q);
    assert_eq!(r["status"], "PASS");
    assert_eq!(r["recovery"]["command_count"], 50)
}
#[test]
fn drop_atomic() {
    let mut q = rec();
    q["execution"] = json!("atomic");
    q["fail_before"] = json!(3);
    let r = run(&q);
    assert_eq!(r["staged"], 2);
    assert_eq!(r["accepted"], 0);
    assert_eq!(r["recovery"]["status"], "DISCARDED");
}
#[test]
fn interval_bounds() {
    for n in [
        json!(0),
        json!(4),
        json!(-1),
        json!(4294967297u64),
        json!("2"),
    ] {
        let mut q = rec();
        q["fail_before"] = n;
        assert_eq!(run(&q)["status"], "ERROR");
    }
}
#[test]
fn wrappers() {
    let mut q = rec();
    q["change"] =
        json!("create cli transaction; modify ltm pool orders monitor tcp; submit cli transaction");
    assert_eq!(run(&q)["status"], "ERROR");
    q["execution"] = json!("atomic");
    assert_eq!(run(&q)["status"], "PASS");
}
#[test]
fn sequential_forward_reference() {
    let mut q = rec();
    q["change"] =
        json!("modify ltm virtual orders-web pool future; create ltm pool future { monitor http }");
    assert_eq!(run(&q)["failed_step"], 1);
}
#[test]
fn bad_inverse() {
    let mut q = rec();
    q["base"] = json!("ltm pool /Common/p { }");
    q["change"] = json!("modify ltm pool p monitor tcp");
    let r = run(&q);
    assert_ne!(r["status"], "PASS");
    assert!(r["recovery"]["script"].is_null(), "{r}");
}
#[test]
fn native_hints() {
    for (cmd, id) in [
        ("create ltm pool orders", "01020066"),
        ("delete ltm pool missing", "01020036"),
    ] {
        let mut q = rec();
        q["change"] = json!(cmd);
        let v = run(&q);
        assert_eq!(v["findings"][0]["f5_reference"]["message_id"], id);
        assert!(!v["native_verified"].as_bool().unwrap())
    }
}
#[test]
fn longest() {
    let v = run(&outage());
    assert_eq!(v["status"], "REVIEW");
    assert_eq!(v["eligible_after"], 1);
    assert_eq!(v["members"][0]["route"]["prefix"], 24);
    assert_eq!(v["members"][0]["route"]["via"], "203.0.113.1");
}
#[test]
fn no_route() {
    let mut q = outage();
    q["down"] = json!("");
    assert_eq!(run(&q)["status"], "PASS");
    q["network"] = json!("");
    let v = run(&q);
    assert_eq!(v["status"], "REVIEW");
    assert_eq!(v["members"][0]["route"]["status"], "NO_EXPORTED_ROUTE")
}
#[test]
fn route_tie() {
    let mut q = outage();
    q["network"] = json!(format!(
        "{}\nnet route /Common/tie {{ network 192.0.2.0/24 gw 203.0.113.2 }}",
        q["network"].as_str().unwrap()
    ));
    assert_eq!(run(&q)["members"][0]["route"]["status"], "AMBIGUOUS")
}
#[test]
fn whole_pool() {
    let mut q = outage();
    q["down"] = json!("/Common/orders");
    let v = run(&q);
    assert_eq!(v["eligible_after"], 0);
    assert_eq!(v["status"], "FAIL")
}
#[test]
fn wrong_outage() {
    let mut q = outage();
    q["down"] = json!("/Common/ghost");
    assert_eq!(run(&q)["status"], "ERROR")
}
#[test]
fn domain() {
    let mut q = outage();
    q["network"] = json!("net route /Common/x { network 192.0.2.0%3/24 gw 203.0.113.1%3 }");
    assert_eq!(
        run(&q)["members"][0]["route"]["status"],
        "NO_EXPORTED_ROUTE"
    )
}
#[test]
fn malformed_archives() {
    for n in 0..8 {
        for byte in [0, 1, 32, 255] {
            assert!(archive::import(&vec![byte; 512 * n]).is_err())
        }
    }
}
#[test]
fn sign_without_trust() {
    assert_eq!(
        run(&json!({"operation":"approval","ticket":"CHG1"}))["decision"],
        "BLOCK"
    )
}
#[test]
fn no_signature_bypass() {
    for name in [
        "sign",
        "deploy",
        "approve",
        "new-review-key",
        "benchmark",
        "ucs",
    ] {
        assert_eq!(run(&json!({"operation":name}))["status"], "ERROR")
    }
}
