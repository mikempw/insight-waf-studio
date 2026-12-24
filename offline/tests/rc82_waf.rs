use bigip_offline::waf;
use serde_json::{json, Value};

fn compare(old: Value, new: Value) -> Value {
    let encode = |mut body: Value| {
        body["name"] = json!("shop");
        body["enforcementMode"] = json!("blocking");
        json!({"policy":body}).to_string()
    };
    waf::check(&encode(new), Some(&encode(old)))
}

#[test]
fn omitted_enabled_signature_requires_review() {
    let r = compare(json!({"signatures":[{"signatureId":123,"enabled":true}]}),json!({}));
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["signature_changes"]["omitted"], 1);
    assert!(r["findings"].to_string().contains("WAF_SIGNATURE_OMITTED"));
}

#[test]
fn method_and_url_are_part_of_override_identity() {
    let entry = |url: &str, method: &str| json!({"name":url,"method":method,"signatureOverrides":[{"signatureId":7,"enabled":true}]});
    let old = json!({"urls":[entry("/private", "POST")]});
    for new in [entry("/private", "GET"),entry("/different", "POST")] {
        let r = compare(old.clone(), json!({"urls":[new]}));
        assert_eq!(r["status"], "REVIEW");
        assert_eq!(r["signature_changes"]["omitted"], 1);
        assert!(!r["signature_changes"].to_string().contains("private"));
    }
    let same = compare(old.clone(),old);
    assert_eq!(same["signature_changes"]["omitted"], 0);
    assert_eq!(same["status"], "PASS");
}

#[test]
fn scope_changes_are_distinct_from_reordering_and_disabled_overrides() {
    let old = json!({"signatures":[{"signatureId":3,"enabled":true},{"signatureId":8,"performStaging":false}]});
    let reordered = json!({"signatures":[{"signatureId":8,"performStaging":false},{"signatureId":3,"enabled":true}]});
    assert_eq!(compare(old.clone(),reordered)["status"], "PASS");
    let changed = json!({"signatures":[{"signatureId":8},{"signatureId":3,"enabled":false}]});
    let r = compare(old,changed);
    assert_eq!(r["signature_changes"]["omitted"],0);
    assert_eq!(r["signature_changes"]["disabled"],1);
    assert_eq!(r["signature_changes"]["inherited"],1);
    assert_eq!(r["status"],"REVIEW");
}

#[test]
fn url_deny_removed_or_allowed() {
    for new in [json!({}),json!({"urls":[{"name":"/restricted","isAllowed":true}]})] {
        let r = compare(json!({"urls":[{"name":"/restricted","isAllowed":false}]}),new);
        assert_eq!(r["status"],"REVIEW");
        assert_eq!(r["url_denials_removed"],1);
    }
}
