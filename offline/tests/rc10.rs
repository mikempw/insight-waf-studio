use bigip_offline::{verify_requests, verify_with_flow};
use serde_json::{json, Value};
use std::process::Command;
const BASE: &str = include_str!("../examples/regression.conf");
const CHANGE: &str = include_str!("../examples/regression.tmsh");
const BACK: &str = include_str!("../examples/regression-rollback.tmsh");
const CSV: &str = include_str!("../examples/requests.csv");
const JSON: &str = include_str!("../examples/requests.json");
const SIMPLE: &str = "source,destination,port,protocol\n203.0.113.8,198.51.100.30,80,tcp";
fn run(mode: &str, base: &str, change: &str, suite: &str, undo: Option<&str>) -> Value {
    verify_requests(
        mode,
        base,
        change,
        "",
        "",
        0,
        undo,
        false,
        None,
        Some(suite),
    )
}
fn demo(s: &str) -> Value {
    run("transaction", BASE, CHANGE, s, Some(BACK))
}
fn sample(key: &str, v: Value) -> String {
    let rows: Value = serde_json::from_str(JSON).unwrap();
    let mut row = rows[0].clone();
    row[key] = v;
    json!([row]).to_string()
}
fn invalid(s: &str) {
    let r = demo(s);
    assert_eq!(r["status"], "ERROR", "{r}");
    assert_eq!(r["findings"][0]["source"], "suite");
    assert!(r["suite"].is_null());
    assert!(r["steps"].is_null())
}
#[test]
fn fixture_formats_equal() {
    let r = demo(CSV);
    assert_eq!(r, demo(JSON));
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["forward_status"], "PASS");
    assert_eq!(r["suite"]["verification_status"], "PASS");
    assert_eq!(r["suite"]["affected_applications"], 2);
    let totals = &r["suite"]["summary"];
    for (k, n) in [
        ("pass", 3),
        ("fail", 1),
        ("review", 1),
        ("changed", 4),
        ("broken", 1),
        ("unexpected_pools", 1),
        ("rollback_restored", 5),
    ] {
        assert_eq!(totals[k], n)
    }
    for (i, kind) in [
        "BROKEN",
        "EXPECTED",
        "UNEXPECTED_POOL",
        "EXPECTED",
        "UNCHANGED",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(r["suite"]["cases"][i]["result"], *kind)
    }
    assert_eq!(r["rollback"]["matches_baseline"], true)
}
#[test]
fn corrected_demo_passes() {
    let csv = CSV.replace("/checkout/receipt,", "/checkout/receipt,/Common/payments");
    let r = run(
        "transaction",
        BASE,
        CHANGE.lines().next().unwrap(),
        &csv,
        Some(BACK),
    );
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["suite"]["summary"]["pass"], 5);
}
#[test]
fn malformed_csv() {
    for s in [
        "",
        "id,source\n1,2",
        "source,destination,port,protocol\n",
        "source,destination,port,port\n1,2,3,4",
        &format!("{SIMPLE},bad"),
        &format!("{SIMPLE}\n203.0.113.1,1,2"),
        &format!("{SIMPLE}\""),
        &SIMPLE.replace("tcp", "\"tcp\"x"),
        &SIMPLE.replace("tcp", "\"tcp"),
        &SIMPLE.replace("80", "1.1"),
    ] {
        invalid(s)
    }
}
#[test]
fn quoted_csv_bom_and_no_final_newline() {
    let input="\u{feff}application,source,destination,port,protocol,uri\r\n\"Shop, \"\"Blue\"\"\",203.0.113.1,198.51.100.30,80,tcp,\"/news,a?x=secret\"";
    let r = demo(input);
    assert_eq!(r["status"], "PASS", "{r}");
    let c = &r["suite"]["cases"][0];
    assert_eq!(c["id"], "case-1");
    assert_eq!(c["application"], "Shop, \"Blue\"");
    assert_eq!(c["request"]["path"], "/news,a");
    assert!(!r.to_string().contains("secret"));
}
#[test]
fn invalid_json() {
    for s in [
        "[]",
        "{}",
        "[{}]",
        "[1]",
        "[null]",
        "[{\"source\":\"a\",\"source\":\"b\"}]",
        &sample("extra", json!(1)),
        &sample("port", json!("80")),
        &sample("application", json!(false)),
        &sample("id", json!("a".repeat(129))),
        &sample("expected_virtual", json!("name")),
        &sample("expected_outcome", json!("ALLOW")),
    ] {
        invalid(s)
    }
}
#[test]
fn duplicate_case_ids_rejected() {
    invalid(&JSON.replace("\"home\"", "\"health\""));
    invalid(&CSV.replace("browse,Catalog", "health,Catalog"));
}
#[test]
fn bad_row_aborts_before_execution() {
    let r = demo(&CSV.replace("203.0.113.12", "invalid"));
    assert_eq!(r["findings"][0]["line"], 6);
    assert!(r["steps"].is_null());
    assert_eq!(r["status"], "ERROR")
}
#[test]
fn byte_and_row_limits() {
    invalid(&" ".repeat(8 * 1024 * 1024 + 1));
    invalid(&format!(
        "source,destination,port,protocol\n{}",
        "203.0.113.1,198.51.100.30,80,tcp\n".repeat(5001)
    ));
    invalid(&format!("{SIMPLE}\0"));
}
#[test]
fn audit_and_expectations() {
    let r = run("audit", BASE, "", JSON, None);
    assert_eq!(r["suite"]["baseline_only"], true);
    assert_eq!(r["suite"]["cases"][1]["result"], "MISMATCH");
    assert!(r["suite"]["cases"][1]["after"].is_null());
    assert_eq!(r["suite"]["cases"][4]["result"], "BASELINE");
    assert_eq!(r["status"], "FAIL");
}
#[test]
fn virtual_expectation_mismatch() {
    let r = demo(
        &sample("expected_virtual", json!("/Common/other"))
            .replace("198.51.100.20", "198.51.100.30"),
    );
    assert_eq!(r["suite"]["cases"][0]["result"], "MISMATCH")
}
#[test]
fn intended_no_match() {
    let mut rows: Value = serde_json::from_str(JSON).unwrap();
    let mut row = rows[0].take();
    row["expected_outcome"] = json!("NO_MATCH");
    invalid(&json!([row]).to_string());
    row.as_object_mut().unwrap().remove("expected_pool");
    let r = demo(&json!([row]).to_string());
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["suite"]["cases"][0]["result"], "EXPECTED")
}
#[test]
fn missing_pool_approval_requires_review() {
    let r = demo(
        &sample("expected_pool", json!(""))
            .replace("198.51.100.20", "198.51.100.10")
            .replace("status.example.invalid", "shop.example.invalid")
            .replace("/health", "/checkout/cart"),
    );
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["suite"]["cases"][0]["result"], "UNEXPECTED_POOL")
}
#[test]
fn no_path_on_either_side() {
    let r = demo(&SIMPLE.replace("198.51.100.30", "198.51.100.90"));
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["suite"]["cases"][0]["result"], "NO_ROUTE");
}
#[test]
fn non_pool_changes_visible() {
    let r = run(
        "transaction",
        BASE,
        "modify ltm virtual catalog translate-port disabled",
        SIMPLE,
        None,
    );
    let c = &r["suite"]["cases"][0];
    assert_eq!(c["result"], "CHANGED");
    assert!(c["changed_fields"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "translate_port"))
}
#[test]
fn no_partial_forward_results() {
    for change in [
        format!("{CHANGE}delete ltm pool missing"),
        format!("create cli transaction\n{CHANGE}delete cli transaction"),
        "modify ltm virtual store pool missing".to_string(),
    ] {
        let r = run("transaction", BASE, &change, CSV, None);
        assert_eq!(r["suite"]["status"], "NOT_RUN");
        assert_eq!(r["suite"]["cases"], json!([]));
        assert_eq!(r["rollback"]["matches_baseline"], true)
    }
}
#[test]
fn rollback_failure_distinct_from_route_loss() {
    let r = run(
        "transaction",
        BASE,
        CHANGE,
        SIMPLE,
        Some("modify ltm virtual catalog pool payments"),
    );
    assert_eq!(r["status"], "FAIL");
    let c = &r["suite"]["cases"][0];
    assert_eq!(c["result"], "UNCHANGED");
    assert_eq!(c["rollback"], "DIFFERENT");
    assert_eq!(c["status"], "FAIL");
    assert_eq!(r["suite"]["summary"]["rollback_different"], 1)
}
#[test]
fn passing_paths_cannot_hide_failed_rollback() {
    let r = run(
        "transaction",
        BASE,
        CHANGE,
        SIMPLE,
        Some("modify ltm virtual store policies none"),
    );
    assert_eq!(r["suite"]["status"], "PASS");
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["manual_rollback"]["matches_baseline"], false)
}
#[test]
fn irule_cannot_clear_an_assertion() {
    let r=run("transaction",include_str!("../examples/bigip.conf"),include_str!("../examples/switch.tmsh"),"source,destination,port,protocol,expected_pool\n203.0.113.1,198.51.100.10,443,tcp,/Common/green",Some(include_str!("../examples/rollback.tmsh")));
    assert_eq!(r["suite"]["cases"][0]["result"], "INDETERMINATE");
    assert_eq!(r["suite"]["cases"][0]["rollback"], "UNCERTAIN");
    assert_eq!(r["status"], "REVIEW")
}
#[test]
fn strict_preserved() {
    let r = verify_requests(
        "transaction",
        BASE,
        CHANGE,
        "",
        "",
        0,
        Some(BACK),
        true,
        None,
        Some(SIMPLE),
    );
    assert_eq!(r["suite"]["status"], "PASS");
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["generated_rollback"]["status"], "NOT_RUN")
}
#[test]
fn merge_and_compare() {
    let a = run(
        "merge",
        BASE,
        "ltm virtual /Common/catalog { pool /Common/payments }",
        SIMPLE,
        None,
    );
    let b = run(
        "compare",
        BASE,
        &BASE.replacen(
            "pool /Common/web\n    profiles",
            "pool /Common/payments\n    profiles",
            2,
        ),
        SIMPLE,
        None,
    );
    assert_eq!(a["suite"]["cases"], b["suite"]["cases"]);
    assert_eq!(b["suite"]["summary"]["unexpected_pools"], 1)
}
#[test]
fn listener_index_matches_single_request() {
    for (config,q) in [
 ("ltm virtual /Common/v { destination /Common/any:80 reject }",include_str!("../examples/request.json")),
 ("ltm virtual /Common/n { destination /Common/198.51.100.0:any mask 255.255.255.0 reject }",include_str!("../examples/request.json")),
 ("ltm virtual /Common/v { destination /Common/2001:db8::2%5.80 reject }",r#"{"source":"2001:db8::1%5","destination":"2001:db8::2%5","port":80,"protocol":"tcp"}"#),
 ("ltm virtual /Common/v { destination /Common/198.51.100.10:80 vlans-enabled vlans { /Common/out } reject }",include_str!("../examples/request.json")),
 ("ltm virtual /Common/v { destination /Common/198.51.100.10:any reject }",include_str!("../examples/request.json"))
 ]{
 let single=verify_with_flow("audit",config,"","","",0,None,false,Some(q));
 let suite=run("audit",config,"",&format!("[{q}]"),None);
 for k in ["outcome","virtual","pool","warnings"]{assert_eq!(suite["suite"]["cases"][0]["before"][k],single["flow"]["before"][k],"{config}")}
 }
}
#[test]
fn mutually_exclusive_flow_and_suite() {
    let r = verify_requests(
        "audit",
        BASE,
        "",
        "",
        "",
        0,
        None,
        false,
        Some("{}"),
        Some(CSV),
    );
    assert_eq!(r["status"], "ERROR")
}
#[test]
fn cli_exit_and_script_gate() {
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_bigip-offline"))
            .args(args)
            .output()
            .unwrap()
    };
    let output = std::env::temp_dir().join(format!("rc10-{}-blocked.tmsh", std::process::id()));
    assert!(!output.exists());
    let r = invoke(&[
        "transaction",
        "examples/regression.conf",
        "examples/regression.tmsh",
        "--suite",
        "examples/requests.json",
        "--rollback",
        "examples/regression-rollback.tmsh",
        "--write-rollback",
        output.to_str().unwrap(),
    ]);
    assert_eq!(r.status.code(), Some(1));
    assert!(!output.exists());
    for args in [
        &[
            "audit",
            "examples/regression.conf",
            "--suite",
            "examples/requests.csv",
            "--flow",
            "examples/request.json",
        ][..],
        &[
            "inventory",
            "examples/flow.conf",
            "--suite",
            "examples/requests.json",
        ][..],
    ] {
        assert_eq!(invoke(args).status.code(), Some(3))
    }
}
#[test]
fn case_details_include_member_preview_and_rollback_differences() {
    let r = demo(CSV);
    let cart = &r["suite"]["cases"][1];
    assert_eq!(cart["before"]["member_preview"][0]["port"], 8080);
    assert_eq!(cart["after"]["member_preview"][1]["address"], "192.0.2.22");
    assert_eq!(cart["after"]["snat_type"], "automap");
    assert_eq!(cart["rollback_differences"], json!([]));
    let r = run(
        "transaction",
        BASE,
        CHANGE,
        SIMPLE,
        Some("modify ltm virtual catalog pool payments"),
    );
    assert!(r["suite"]["cases"][0]["rollback_differences"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n == "pool"))
}
