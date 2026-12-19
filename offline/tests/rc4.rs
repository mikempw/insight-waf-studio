use bigip_offline::{certificate, irule, run, waf};
use serde_json::Value;
const CERT: &str = include_str!("../examples/tls/chain.pem");
const CA: &str = include_str!("../examples/tls/root.pem");
const PUB: &str = include_str!("../examples/tls/expected.pub");
const HOST: &str = "shop.example.invalid";
const NOW: u64 = 1_800_000_000;
const BASE: &str = include_str!("../examples/bigip.conf");
const POLICY: &str = include_str!("../examples/waf/baseline.json");
const PROPOSED: &str = include_str!("../examples/waf/proposed.json");
fn expect(r: &Value, status: &str, code: &str) {
    assert_eq!(r["status"], status, "{r}");
    assert_eq!(r["native_verified"], false);
    if !code.is_empty() {
        assert!(
            r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == code),
            "{code} missing in {r}"
        )
    }
}
#[test]
fn cert_ok() {
    let r = certificate::check(HOST, CERT, CA, PUB, NOW);
    expect(&r, "PASS", "");
    assert_eq!(r["public_key_match"], true);
    assert_eq!(r["revocation_checked"], false);
    assert!(!r.to_string().contains("-----BEGIN"));
}
#[test]
fn cert_ip() {
    expect(
        &certificate::check("192.0.2.42", CERT, CA, "", NOW),
        "PASS",
        "",
    )
}
#[test]
fn cert_wrong_host() {
    expect(
        &certificate::check("wrong.example.invalid", CERT, CA, PUB, NOW),
        "FAIL",
        "HOSTNAME",
    )
}
#[test]
fn cert_wrong_key() {
    expect(
        &certificate::check(
            HOST,
            CERT,
            CA,
            "-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----",
            NOW,
        ),
        "FAIL",
        "PUBLIC_KEY",
    )
}
#[test]
fn cert_expired() {
    expect(
        &certificate::check(HOST, CERT, CA, "", 2200000000),
        "FAIL",
        "CERT_EXPIRED",
    )
}
#[test]
fn cert_before_start() {
    expect(
        &certificate::check(HOST, CERT, CA, "", 1700000000),
        "FAIL",
        "NOT_YET_VALID",
    )
}
#[test]
fn cert_near_expiry() {
    expect(
        &certificate::check(HOST, CERT, CA, "", 2114000000),
        "REVIEW",
        "PATH_30_DAYS",
    )
}
#[test]
fn cert_missing_issuer() {
    let end = CERT.find("-----END CERTIFICATE-----").unwrap() + 25;
    expect(
        &certificate::check(HOST, &CERT[..end], CA, "", NOW),
        "FAIL",
        "UNTRUSTED",
    )
}
#[test]
fn cert_private_rejected() {
    let r = certificate::check(
        HOST,
        CERT,
        CA,
        "-----BEGIN PRIVATE KEY-----\nhidden\n-----END PRIVATE KEY-----",
        NOW,
    );
    expect(&r, "ERROR", "INPUT");
    assert!(!r.to_string().contains("hidden"))
}
#[test]
fn cert_bad_input() {
    for x in [
        "",
        "-----BEGIN CERTIFICATE-----\nunclosed",
        "invalid\n",
        "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----",
    ] {
        expect(&certificate::check(HOST, x, CA, "", NOW), "ERROR", "INPUT")
    }
}
#[test]
fn cert_empty_ca() {
    expect(
        &certificate::check(HOST, CERT, "", "", NOW),
        "ERROR",
        "INPUT",
    )
}
#[test]
fn cert_not_own_anchor() {
    expect(
        &certificate::check(HOST, CERT, CERT, "", NOW),
        "ERROR",
        "INPUT",
    )
}
#[test]
fn cert_invalid_name() {
    expect(
        &certificate::check("https://shop.example.invalid", CERT, CA, "", NOW),
        "ERROR",
        "INPUT",
    )
}
#[test]
fn cert_missing_clock() {
    expect(&certificate::check(HOST, CERT, CA, "", 0), "ERROR", "INPUT")
}
#[test]
fn policy_sample() {
    expect(&waf::check(POLICY, None), "PASS", "")
}
#[test]
fn policy_diff() {
    let r = waf::check(PROPOSED, Some(POLICY));
    expect(&r, "REVIEW", "WAF_MODE_CHANGE");
    expect(&r, "REVIEW", "WAF_STAGING");
    assert_eq!(r["disabled_blocks"], 1);
    assert_eq!(r["omitted_blocks"], 1);
    assert_eq!(r["block_changes"][0]["violation"], "VIOL_ATTACK_SIGNATURE");
}
#[test]
fn missing_policy() {
    for x in ["{}", "[]", "{\"policy\":null}", "null", ""] {
        expect(&waf::check(x, None), "ERROR", "INPUT")
    }
}
#[test]
fn duplicate_key() {
    let r = waf::check(r#"{"policy":{"name":"one","name":"two"}}"#, None);
    expect(&r, "ERROR", "INPUT");
    assert!(r.to_string().contains("Duplicate"))
}
#[test]
fn bad_base() {
    let r = waf::check(POLICY, Some("bad"));
    expect(&r, "ERROR", "INPUT");
    assert_eq!(r["findings"][0]["source"], "previous")
}
#[test]
fn mode() {
    expect(
        &waf::check(&POLICY.replace("\"blocking\"", "\"bad\""), None),
        "FAIL",
        "WAF_MODE",
    )
}
#[test]
fn boolean() {
    expect(
        &waf::check(&POLICY.replace("true", "\"true\""), None),
        "FAIL",
        "WAF_BOOLEAN",
    )
}
#[test]
fn duplicate_violation() {
    expect(
        &waf::check(
            &POLICY.replace("VIOL_HTTP_PROTOCOL", "VIOL_ATTACK_SIGNATURE"),
            None,
        ),
        "FAIL",
        "WAF_DUPLICATE_VIOLATION",
    )
}
#[test]
fn override_duplicates() {
    expect(
        &waf::check(
            r#"{"policy":{"name":"s","enforcementMode":"blocking","urls":[{"name":"/","signatureOverrides":[{"signatureId":3},{"signatureId":"3"}]}]}}"#,
            None,
        ),
        "FAIL",
        "WAF_DUPLICATE_SIGNATURE",
    )
}
#[test]
fn signature_as_string() {
    expect(
        &waf::check(
            r#"{"policy":{"name":"s","enforcementMode":"blocking","signatures":[{"signatureId":"100"}]}}"#,
            None,
        ),
        "REVIEW",
        "WAF_STRING_ID",
    )
}
#[test]
fn references_stay_offline() {
    let r = waf::check(
        r#"{"policy":{"name":"s","enforcementMode":"blocking","policyReference":{"link":"https://remote.invalid/private"}}}"#,
        None,
    );
    expect(&r, "REVIEW", "WAF_EXTERNAL");
    assert!(!r.to_string().contains("remote.invalid"))
}
#[test]
fn url_type() {
    expect(
        &waf::check(&POLICY.replace("explicit", "unknown"), None),
        "FAIL",
        "WAF_URL_TYPE",
    )
}
#[test]
fn invalid_urls() {
    expect(
        &waf::check(r#"{"policy":{"urls":{}}}"#, None),
        "FAIL",
        "WAF_ARRAY",
    )
}
#[test]
fn syntax() {
    let r = irule(include_str!("../examples/shop.tcl"), BASE);
    expect(&r, "REVIEW", "UNRESOLVED");
    assert_eq!(r["events"][0], "HTTP_REQUEST");
    assert_eq!(r["findings"][0]["line"], 5);
    assert_eq!(r["references"].as_array().unwrap().len(), 2)
}
#[test]
fn class_ref() {
    let r=irule("when HTTP_REQUEST { if { [class match [HTTP::path] starts_with /Common/map] } { return } }",BASE);
    expect(&r, "REVIEW", "UNRESOLVED");
    assert_eq!(r["references"][0], "ltm data-group internal /Common/map")
}
#[test]
fn known_external_class() {
    let r = irule(
        "when HTTP_REQUEST { if { [class match $p equals /Common/map] } { return } }",
        "ltm data-group external /Common/map { }",
    );
    assert_eq!(r["references"][0], "ltm data-group external /Common/map");
    assert_eq!(r["finding_count"], 1)
}
#[test]
fn brackets() {
    expect(
        &irule("when HTTP_REQUEST { set path [HTTP::path }", BASE),
        "REVIEW",
        "IRULE_BRACKETS",
    )
}
#[test]
fn event_line() {
    let r = irule(
        "# a comment\nwhen CLIENT_ACCEPTED priority 5001 { return }",
        BASE,
    );
    expect(&r, "FAIL", "IRULE_PRIORITY");
    assert_eq!(r["findings"][0]["line"], 2)
}
#[test]
fn rule_body_overflow() {
    expect(
        &irule("}\nltm pool /Common/extra {", BASE),
        "ERROR",
        "INPUT",
    )
}
#[test]
fn rule_profiles() {
    let r = run(
        "merge",
        BASE,
        "ltm rule /Common/request_log { when CLIENTSSL_HANDSHAKE { return } }",
    );
    expect(&r, "REVIEW", "IRULE_CLIENTSSL_PROFILE")
}
#[test]
fn http_profile() {
    let r = run(
        "merge",
        BASE,
        "ltm virtual /Common/shop { profiles { /Common/tcp { } } }",
    );
    expect(&r, "REVIEW", "IRULE_HTTP_PROFILE")
}
#[test]
fn standalone_review() {
    expect(
        &irule("when CLIENT_ACCEPTED { return }", ""),
        "REVIEW",
        "IRULE_STATIC",
    )
}
#[test]
fn no_events() {
    expect(&irule("set a 1", ""), "REVIEW", "IRULE_NO_EVENT")
}
