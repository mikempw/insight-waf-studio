use bigip_offline::{dispatch, run};
use serde_json::{json, Value};
fn cases() -> Value {
    serde_json::from_str(include_str!("../examples/parity.json")).unwrap()
}
fn metrics(v: Value) -> Value {
    dispatch(&json!({"operation":"parity","cases":v}), 0)
}
// Simulated records exercise eligibility and arithmetic. No device is contacted.
fn bind(v: &mut Value) {
    let report = run(
        "merge",
        v["base"].as_str().unwrap(),
        v["change"].as_str().unwrap(),
    );
    v["alignment_confirmed"] = json!(true);
    v["observation"]["source"] = json!("device");
    v["observation"]["fingerprints"] = report["change_report"]["sha256"].clone();
    v["observation"]["target_version"] = v["target"].clone();
}
#[test]
fn separated() {
    let r = metrics(cases());
    assert_eq!(r["fixture"]["decisive"], 2, "{r}");
    assert_eq!(r["fixture"]["matching_rejection_codes"], 1);
    assert_eq!(r["fixture"]["excluded"], 1);
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["device"]["decisive"], 0);
    assert!(r["device"]["agreement_percent"].is_null())
}
#[test]
fn eligibility() {
    let mut v = cases();
    bind(&mut v[0]);
    let r = metrics(v);
    assert_eq!(r["device"]["decisive"], 1);
    assert_eq!(r["device"]["agreement_percent"], 100.0);
    assert_eq!(r["fixture"]["decisive"], 1)
}
#[test]
fn tamper() {
    let mut v = cases();
    bind(&mut v[0]);
    v[0]["change"] = json!("ltm pool /Common/orders { monitor /Common/tcp }");
    let r = metrics(v);
    assert_eq!(r["cases"][0]["exclusion"], "INPUT_MISMATCH")
}
#[test]
fn release() {
    let mut v = cases();
    bind(&mut v[0]);
    v[0]["target"] = json!("17.1");
    assert_eq!(metrics(v)["cases"][0]["exclusion"], "ALIGNMENT_UNCONFIRMED")
}
#[test]
fn mismatch() {
    let mut v = cases();
    v[0]["observation"] = v[1]["observation"].clone();
    v[1]["observation"] = json!({"source":"fixture","status":"NATIVE_PASS"});
    let r = metrics(v);
    assert_eq!(r["fixture"]["false_pass"], 1);
    assert_eq!(r["fixture"]["false_reject"], 1);
    assert_eq!(r["status"], "FAIL")
}
#[test]
fn duplicate() {
    let mut v = cases();
    v[1] = v[0].clone();
    v[1]["id"] = json!("second");
    let r = metrics(v);
    assert_eq!(r["cases"][1]["exclusion"], "DUPLICATE_PAIR");
    assert_eq!(r["fixture"]["decisive"], 1)
}
#[test]
fn review_excluded() {
    let mut v = cases();
    v[0]["change"] = json!("ltm pool /Common/orders { unknown-field foo }");
    let r = metrics(v);
    assert_eq!(r["fixture"]["reviews"], 1);
    assert_eq!(r["fixture"]["decision_coverage_percent"], 50.0)
}
#[test]
fn duplicate_ids() {
    let mut v = cases();
    v[1] = v[0].clone();
    assert_eq!(metrics(v)["status"], "ERROR")
}
#[test]
fn gate_separate() {
    let mut v = cases();
    v[0]["change"] = json!("ltm pool /Common/orders { description hello }");
    let r = metrics(v);
    assert_eq!(r["cases"][0]["classification"], "AGREE_PASS");
    assert_eq!(r["cases"][0]["rollback_gate"], "BLOCKED")
}
