//! Synthetic controls for the measured classes of LTM policy rejection.
//! These checks do not perform any traffic or deployment operation.
use bigip_offline::verify_config;
use serde_json::Value;
const TARGET: &str = "17.5.1.6";
const LAB:&str="sys global-settings { hostname policy.example.invalid }\nsys provision ltm { level nominal }\nsys provision asm { level nominal }\n";
const HTTP: &str = " /Common/http { }";
const METHOD: &str = "http-method all equals values { DELETE }";
const FWD: &str = "forward select pool /Common/target";

fn declaration(predicate: &str, action: &str) -> String {
    format!("ltm pool /Common/target {{ }}\nltm policy /Common/routing {{ controls {{ forwarding }} requires {{ http }} rules {{ match_verb {{ ordinal 0 conditions {{ 0 {{ {predicate} }} }} actions {{ 0 {{ {action} }} }} }} }} strategy /Common/first-match }}\nltm virtual /Common/shop {{ destination /Common/198.51.100.42:9443 ip-protocol tcp pool /Common/target profiles {{ /Common/tcp {{ }}{HTTP} }} policies {{ /Common/routing {{ }} }} }}\n")
}
fn run(base: &str, change: &str, target: &str) -> Value {
    verify_config("merge", base, change, "", target, 0, None, true)
}
fn hit(tx: &Value, code: &str) -> bool {
    tx["findings"].as_array().unwrap().iter().any(|f| {
        f["code"] == code
            && f["level"] == "FAIL"
            && f["scope"]
                .as_str()
                .is_some_and(|s| s.starts_with("Modeled empty lab inventory only."))
            && f["message"].as_str().is_some_and(|s| !s.trim().is_empty())
    })
}
fn blocked(change: &str, code: &str) {
    for baseline in [LAB.to_string(), LAB.replace("asm", "apm")] {
        let tx = run(&baseline, change, TARGET);
        assert!(hit(&tx, code), "{code}: {}", tx["findings"]);
        assert_eq!(tx["status"], "FAIL");
        assert_eq!(tx["change_report"]["decision"], "BLOCK");
        assert_eq!(tx["rollback_gate"]["verified"], false);
        assert_eq!(tx["native_verified"], false);
    }
}

#[test]
fn method_and_selector_rejections_are_specific() {
    for (condition, code) in [
        ("http-method all equals", "POLICY_VALUES_REQUIRED"),
        ("http-method all equals values { }", "POLICY_VALUES"),
        (
            "http-method response all equals values { DELETE }",
            "POLICY_METHOD_EVENT",
        ),
        (
            "http-method proxy-request all equals values { DELETE }",
            "POLICY_METHOD_PROXY",
        ),
        (
            "http-method path equals values { DELETE }",
            "POLICY_SELECTOR",
        ),
        (
            "http-uri path equals starts-with values { /cart }",
            "POLICY_OPERATOR",
        ),
        (
            "http-host host invalid values { store.example.invalid }",
            "POLICY_OPERATOR",
        ),
    ] {
        blocked(&declaration(condition, FWD), code);
    }
    for term in [
        METHOD,
        "http-method all equals values { QATEST }",
        "http-uri path starts-with values { /cart }",
        "http-host host equals values { store.example.invalid }",
    ] {
        assert_ne!(run(LAB, &declaration(term, FWD), TARGET)["status"], "FAIL");
    }
}

#[test]
fn references_actions_and_order_have_independent_failure_reasons() {
    let text = declaration(METHOD, FWD);
    for (from, to, code) in [
        (FWD, "forward select", "POLICY_FORWARD_TARGET"),
        ("ordinal 0", "ordinal -2", "POLICY_ORDINAL"),
        ("ordinal 0", "ordinal 4294967296", "POLICY_ORDINAL"),
        ("controls { forwarding }", "", "POLICY_FORWARD_CONTROL"),
        (
            "requires { http }",
            "requires { tcp }",
            "POLICY_HTTP_REQUIRED",
        ),
        (
            "strategy /Common/first-match",
            "",
            "POLICY_STRATEGY_REQUIRED",
        ),
        (
            "/Common/first-match",
            "/Common/otherstrategy",
            "POLICY_STRATEGY_REFERENCE",
        ),
        (HTTP, "", "POLICY_HTTP_PROFILE"),
    ] {
        blocked(&text.replace(from, to), code);
    }
    let w = declaration(
        "http-uri path starts-with values { /cart }",
        "asm enable policy /Common/security",
    )
    .replace("controls { forwarding }", "controls { asm }")
    .replace(
        "strategy /Common/first-match",
        "strategy /Common/best-match",
    )
    .replace(" policies { /Common/routing { } }", "");
    let proposal = format!("asm policy /Common/security {{ active }}\n{w}");
    blocked(&proposal, "WAF_MISSING_FALLBACK");
    let with_default = proposal.replace(
        "} strategy",
        "catchall { ordinal 1 actions { 0 { asm enable policy /Common/security } } } } strategy",
    );
    assert!(!hit(
        &run(LAB, &with_default, TARGET),
        "WAF_MISSING_FALLBACK"
    ));
}

#[test]
fn custom_profiles_and_partial_exports_do_not_inherit_empty_lab_evidence() {
    let change = declaration(METHOD, FWD).replace(HTTP, "");
    for base in [
        LAB.replace(".invalid", ".local"),
        format!("{LAB}ltm pool /Common/existing {{ }}\n"),
    ] {
        assert!(!hit(&run(&base, &change, TARGET), "POLICY_HTTP_PROFILE"));
    }
    assert!(!hit(&run(LAB, &change, "17.5.1.5"), "POLICY_HTTP_PROFILE"));
    for other in [
        change.replace("/Common/tcp { }", "/Common/tcp { } /Common/unknown { }"),
        change.replace("/Common/tcp { }", "/Common/tcp { } /Common/httprouter { }"),
        format!("ltm profile http /Common/tcp {{ defaults-from /Common/http }}\n{change}"),
        format!(
            "ltm profile http /Common/derived {{ defaults-from /Common/http }}\n{}",
            change.replace("/Common/tcp { }", "/Common/tcp { } /Common/derived { }")
        ),
    ] {
        assert!(!hit(&run(LAB, &other, TARGET), "POLICY_HTTP_PROFILE"));
    }
}
