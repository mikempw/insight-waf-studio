use bigip_offline::dispatch;
use serde_json::{json, Value};
const B: &str = include_str!("../examples/risk.conf");
const T: &str = "modify ltm pool orders monitor tcp";
fn run(q: Value) -> Value {
    dispatch(&q, 0)
}
fn plan(mode: &str, change: &str) -> Value {
    let r = run(json!({"operation":"package","mode":mode,"base":B,"change":change}));
    assert!(r["package"].is_object(), "{r}");
    r
}
fn check(op: &str, current: &str) -> Value {
    let p = plan("transaction", T);
    run(json!({"operation":op,"base":B,"current":current,"package":p["package"],"pin":p["pin"]}))
}
#[test]
fn clean() {
    let r = check("preflight", B);
    assert_eq!(r["rollback_verified"], true, "{r}");
    assert_eq!(r["drift_count"], 0);
}
#[test]
fn related() {
    let r = check("preflight", &B.replace("192.0.2.10", "192.0.2.15"));
    assert_eq!(r["decision"], "BLOCK");
    assert!(r["conflict_count"].as_u64().unwrap() > 0)
}
#[test]
fn sibling() {
    let r = check("preflight", &B.replace("198.51.100.10", "198.51.100.13"));
    assert_eq!(r["decision"], "BLOCK")
}
#[test]
fn rebase_unrelated() {
    let r = check("preflight", &format!("{B}\nltm pool /Common/spare {{ }}"));
    assert_eq!(r["status"], "REVIEW", "{r}");
    assert_eq!(r["preserves_unrelated_changes"], true)
}
#[test]
fn compare_would_delete() {
    let p = plan("compare", &B.replace("/Common/http", "/Common/tcp"));
    let r = run(
        json!({"operation":"preflight","base":B,"current":format!("{B}\nltm pool /Common/spare {{ }}"),"package":p["package"],"pin":p["pin"]}),
    );
    assert_eq!(r["decision"], "BLOCK")
}
#[test]
fn clean_post() {
    let r = check("postchange", &B.replace("/Common/http", "/Common/tcp"));
    assert_eq!(r["matches_expected"], true);
    assert_eq!(r["rollback_verified"], true, "{r}")
}
#[test]
fn post_wrong() {
    let r = check("postchange", B);
    assert_eq!(r["decision"], "BLOCK");
    assert_eq!(r["rollback_verified"], false)
}
#[test]
fn post_unrelated() {
    let r = check(
        "postchange",
        &format!(
            "{}ltm pool /Common/spare {{ }}",
            B.replace("/Common/http", "/Common/tcp")
        ),
    );
    assert_eq!(r["status"], "REVIEW", "{r}");
    assert_eq!(r["rollback_verified"], true)
}
#[test]
fn release_changed() {
    assert_eq!(
        check("preflight", &B.replace("17.5.1.6", "17.5.1.7"))["decision"],
        "BLOCK"
    )
}
#[test]
fn pin() {
    let mut p = plan("merge", "ltm pool /Common/orders { monitor /Common/tcp }");
    p["package"]["plan"]["rollback"] = json!("");
    assert_eq!(
        run(
            json!({"operation":"preflight","base":B,"current":B,"package":p["package"],"pin":p["pin"]})
        )["decision"],
        "BLOCK"
    )
}
#[test]
fn no_inverse() {
    let r = run(
        json!({"operation":"package","base":B,"mode":"transaction","change":"modify ltm virtual orders-api disabled"}),
    );
    assert!(r.get("package").is_none());
    assert_eq!(r["decision"], "BLOCK")
}
#[test]
fn failed_user_rollback() {
    let r =
        run(json!({"operation":"package","base":B,"mode":"transaction","change":T,"rollback":T}));
    assert_eq!(r["status"], "FAIL")
}
#[test]
fn alternate_release_cannot_silently_validate() {
    let p = run(
        json!({"operation":"package","mode":"transaction","target":"17.5.1.10","base":B,"change":T}),
    );
    let r = run(
        json!({"operation":"preflight","base":B,"current":B,"pin":p["pin"],"package":p["package"]}),
    );
    assert_eq!(r["target_mismatch"], true);
    assert_eq!(r["decision"], "BLOCK");
}
#[test]
fn network_companion_is_bound() {
    let network = "net vlan /Common/edge { tag 101 }";
    let p = run(
        json!({"operation":"package","mode":"transaction","network":network,"base":B,"change":T}),
    );
    let mut q = json!({"operation":"preflight","base":B,"current":B,"network":network,"pin":p["pin"],"package":p["package"]});
    assert_eq!(run(q.clone())["decision"], "BLOCK");
    q["current_network"] = json!(network);
    assert_eq!(run(q.clone())["rollback_verified"], true);
    q["network"] = json!("net vlan /Common/edge { tag 102 }");
    assert_eq!(run(q)["decision"], "BLOCK");
}
#[test]
fn observed_new_consumer_is_protected() {
    let next=format!("{B}\nltm virtual /Common/new {{ destination /Common/198.51.100.45:443 pool /Common/orders }}");
    let r = check("preflight", &next);
    assert_eq!(r["decision"], "BLOCK");
    assert_eq!(r["conflict_count"], 1);
}
