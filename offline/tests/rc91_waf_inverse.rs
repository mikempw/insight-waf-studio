//! Synthetic renamed services exercise boundaries outside the paired examples.
use bigip_offline::verify_config;
const BASE: &str = "sys global-settings { hostname billing.example.invalid }\n";
const V: &str = "17.5.1.6";
const CHANGE:&str="ltm node /Common/billing_a { address 192.0.2.44 }
ltm pool /Common/billing_main { members { /Common/billing_a:8080 { address 192.0.2.44 } } monitor /Common/http }
asm policy /Common/guard_sales { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/billing_policy { controls { asm forwarding } requires { http } rules { checkout { ordinal 0 conditions { 0 { http-uri path starts-with values { /checkout } } } actions { 0 { asm enable policy /Common/guard_sales } 1 { forward select pool /Common/billing_main } } } remainder { ordinal 1 actions { 0 { asm enable policy /Common/guard_sales } } } } strategy /Common/first-match }
ltm virtual /Common/billing_virtual { destination /Common/198.51.100.84:80 ip-protocol tcp pool /Common/billing_main profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } } policies { /Common/billing_policy { } } }
";

#[test]
fn require_complete_static_protection_before_modeling_undo() {
    let run = |s: &str, version: &str| verify_config("merge", BASE, s, "", version, 0, None, true);
    let full = run(CHANGE, V);
    assert_eq!(full["status"], "PASS", "{full}");
    assert_eq!(full["rollback_gate"]["verified"], true);
    assert_eq!(full["native_verified"], false);
    let inverse = full["generated_rollback"]["script"].as_str().unwrap();
    let names: Vec<_> = inverse
        .lines()
        .map(|l| l.split_whitespace().last().unwrap())
        .collect();
    assert_eq!(
        &names[..3],
        &[
            "/Common/billing_virtual",
            "/Common/billing_policy",
            "/Common/billing_main"
        ]
    );
    for (candidate, version) in [
        (CHANGE.to_owned(), "17.5.1.5"),
        (
            CHANGE.replace("blocking-mode enabled", "blocking-mode disabled"),
            V,
        ),
        (
            CHANGE.replace(
                "remainder { ordinal 1 actions { 0 { asm enable policy /Common/guard_sales } } }",
                "",
            ),
            V,
        ),
        (CHANGE.replace("ordinal 1", "ordinal 0"), V),
        (
            CHANGE.replace("values { /checkout }", "values { /checkout $uri }"),
            V,
        ),
        (
            CHANGE.replace(
                "ordinal 1 actions { 0 { asm enable policy /Common/guard_sales",
                "ordinal 1 actions { 0 { asm disable",
            ),
            V,
        ),
        (
            CHANGE.replace("policies { /Common/billing_policy { } }", ""),
            V,
        ),
        (CHANGE.replace("/Common/websecurity { }", ""), V),
        (
            CHANGE.replace("/Common/http { }", "/Common/http { context serverside }"),
            V,
        ),
        (
            CHANGE.replace("strategy /Common/first-match", "strategy /Common/all-match"),
            V,
        ),
        (CHANGE.replace("asm forwarding", "asm"), V),
    ] {
        let result = run(&candidate, version);
        assert_ne!(result["status"], "PASS", "{candidate}");
        assert_ne!(result["rollback_gate"]["verified"], true, "{candidate}");
    }
}
