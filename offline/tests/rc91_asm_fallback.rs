use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname demo.example.invalid }\nsys provision ltm { level nominal }\nsys provision asm { level nominal }\n";
const SERVICE: &str = "asm policy /Common/shop { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/inspect { controls { asm } requires { http } rules { checkout { ordinal 0 conditions { 0 { http-uri path starts-with values { /checkout } } } actions { 0 { asm enable policy /Common/shop } } } } strategy /Common/first-match }
ltm virtual /Common/frontend { destination /Common/198.51.100.123:80 ip-protocol tcp profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } } policies { /Common/inspect { } } }
";
fn verify(change: &str, release: &str) -> Value {
    verify_config("merge", BASE, change, "", release, 0, None, true)
}
fn failure(tx: &Value, code: &str) -> bool {
    tx["findings"].as_array().unwrap().iter().any(|f| f["code"] == code && f["level"] == "FAIL")
}
fn fallback(action: &str) -> String {
    let rule = format!(" remaining {{ ordinal 1 actions {{ 0 {{ {action} }} }} }}");
    SERVICE.replace(" } strategy", &(rule + " } strategy"))
}

#[test]
fn require_an_unconditional_asm_action_on_new_attached_first_match_policy() {
    let tx = verify(SERVICE, "17.5.1.6");
    assert!(failure(&tx, "WAF_MISSING_FALLBACK"));
    assert_eq!(tx["status"], "FAIL");
    assert_eq!(tx["rollback_gate"]["verified"], false);
    assert_eq!(tx["native_verified"], false);
    let forward = fallback("forward select pool /Common/origin");
    assert!(failure(&verify(&forward, "17.5.1.6"), "WAF_FALLBACK_ACTION"));
    for action in ["asm enable policy /Common/shop", "asm disable"] {
        let fixed = verify(&fallback(action), "17.5.1.6");
        assert!(!failure(&fixed, "WAF_MISSING_FALLBACK"));
        assert!(!failure(&fixed, "WAF_FALLBACK_ACTION"));
        assert_ne!(fixed["status"], "FAIL");
    }
}

#[test]
fn partial_or_unmeasured_rules_do_not_claim_the_specific_rejection() {
    for (text, version) in [
        (SERVICE.to_string(), "17.5.1.5"),
        (SERVICE.replace("http-uri", "unrecognized"), "17.5.1.6"),
        (SERVICE.replace("ordinal 0", "ordinal unknown"), "17.5.1.6"),
    ] {
        assert!(!failure(&verify(&text, version), "WAF_MISSING_FALLBACK"));
    }
}

#[test]
fn a_detached_or_best_match_policy_still_requires_a_waf_fallback_in_the_modeled_lab() {
    for text in [
        SERVICE.split("ltm virtual").next().unwrap().to_string(),
        SERVICE.replace("first-match", "best-match"),
    ] {
        let tx = verify(&text, "17.5.1.6");
        assert!(failure(&tx, "WAF_MISSING_FALLBACK"));
        assert_eq!(tx["rollback_gate"]["verified"], false);
        assert_eq!(tx["native_verified"], false);
        let partial = format!("{BASE}ltm node /Common/existing {{ address 192.0.2.12 }}\n");
        let held = verify_config("merge", &partial, &text, "", "17.5.1.6", 0, None, true);
        assert!(!failure(&held, "WAF_MISSING_FALLBACK"));
        assert_ne!(held["status"], "PASS");
    }
}
