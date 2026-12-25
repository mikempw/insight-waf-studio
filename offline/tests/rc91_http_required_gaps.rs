//! Synthetic companion cases. Only the isolated lab merge can turn a
//! typed HTTP dependency review into a strict failure.
use bigip_offline::verify_config;
use serde_json::Value;

const LAB: &str = "sys global-settings { hostname inventory.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const VERSION: &str = "17.5.1.6";
const COOKIE: &str = "persist { /Common/cookie { default yes } }";
const ASM: &str = "asm policy /Common/app_filter { active }\nltm policy /Common/inspect { controls { asm } requires { http } rules { otherwise { actions { 0 { asm enable policy /Common/app_filter } } } } strategy /Common/first-match }\n";
const ACCESS: &str = "apm policy access-policy /Common/admission { type access-policy }\napm profile access /Common/gate { access-policy /Common/admission log-settings { /Common/default-log-setting } }\n";

fn service(profile: &str, attachment: &str) -> String {
    format!("ltm pool /Common/origin {{ }}\nltm virtual /Common/cart {{ destination /Common/198.51.100.44:9443 ip-protocol tcp pool /Common/origin profiles {{ /Common/tcp {{ }} {profile} }} {attachment} }}\n")
}
fn run(base: &str, text: &str) -> Value {
    verify_config("merge", base, text, "", VERSION, 0, None, true)
}
fn scoped(tx: &Value, code: &str) -> bool {
    tx["findings"].as_array().unwrap().iter().any(|f| {
        f["code"] == code
            && f["level"] == "FAIL"
            && f["source"] == "candidate"
            && f["scope"]
                .as_str()
                .is_some_and(|s| s.starts_with("Modeled empty lab inventory only."))
    })
}
fn blocked(text: &str, code: &str) {
    for base in [LAB.to_string(), LAB.replace("asm", "apm")] {
        let tx = run(&base, text);
        assert!(scoped(&tx, code), "{code} {}", tx["findings"]);
        assert_eq!(tx["status"], "FAIL");
        assert_eq!(tx["change_report"]["decision"], "BLOCK");
        assert_eq!(tx["rollback_gate"]["verified"], false);
        assert_eq!(tx["native_verified"], false);
    }
}

#[test]
fn stock_and_derived_cookie_require_http_on_plain_tcp() {
    blocked(&service("", COOKIE), "COOKIE_HTTP");
    let child = "ltm persistence cookie /Common/sessions { defaults-from /Common/cookie }\n";
    let proposal = format!(
        "{child}{}",
        service("", &COOKIE.replace("/Common/cookie", "/Common/sessions"))
    );
    blocked(&proposal, "COOKIE_HTTP");
    for outside in [
        LAB.replace(".invalid", ".com"),
        format!("{LAB}ltm pool /Common/existing {{ }}\n"),
    ] {
        let tx = run(&outside, &proposal);
        assert!(!scoped(&tx, "COOKIE_HTTP"));
        assert_eq!(tx["rollback_gate"]["verified"], false);
    }
    let alias = format!(
        "ltm profile http /Common/custom_http {{ defaults-from /Common/http }}\n{}",
        service("/Common/custom_http { }", COOKIE)
    );
    for c in [
        alias,
        service("/Common/http { }", COOKIE),
        service("/Common/unknown { }", COOKIE),
        proposal.replace("/Common/cookie", "/Common/unlisted"),
    ] {
        assert!(!scoped(&run(LAB, &c), "COOKIE_HTTP"));
    }
}

#[test]
fn distinct_waf_and_access_requirements_remain_scoped() {
    let binding = "policies { /Common/inspect { } }";
    blocked(
        &format!(
            "{ASM}{}",
            service(
                "/Common/clientssl { context clientside } /Common/websecurity { }",
                binding
            )
        ),
        "ASM_HTTP_REQUIRED",
    );
    blocked(
        &format!("{ASM}{}", service("/Common/http { }", binding)),
        "ASM_WEBSECURITY",
    );
    blocked(
        &format!(
            "{}{}",
            ASM.replace("controls { asm } ", ""),
            service("/Common/http { } /Common/websecurity { }", binding)
        ),
        "ASM_CONTROL_REQUIRED",
    );
    blocked(
        &format!("{ACCESS}{}", service("/Common/gate { }", "")),
        "ACCESS_HTTP_REQUIRED",
    );
    let repaired = format!(
        "{ACCESS}{ASM}{}",
        service(
            "/Common/http { } /Common/websecurity { } /Common/gate { }",
            binding
        )
    );
    for code in [
        "ACCESS_HTTP_REQUIRED",
        "ASM_HTTP_REQUIRED",
        "ASM_WEBSECURITY",
        "ASM_CONTROL_REQUIRED",
    ] {
        assert!(!scoped(&run(LAB, &repaired), code));
    }
}

#[test]
fn irule_dependency_uses_literal_event_only() {
    let c = format!(
        "ltm rule /Common/choose {{\n    when HTTP_REQUEST {{ pool /Common/origin }}\n}}\n{}",
        service("", "rules { /Common/choose }")
    );
    blocked(&c, "IRULE_HTTP_PROFILE");
    for change in [
        c.replace("HTTP_REQUEST", "CLIENT_ACCEPTED"),
        c.replace("pool /Common/origin }\n}", "pool $target }\n}"),
    ] {
        assert_ne!(change, c);
        assert!(!scoped(&run(LAB, &change), "IRULE_HTTP_PROFILE"));
    }
}

#[test]
fn explicit_resolver_and_protected_transparent_are_separate() {
    let c=format!("ltm profile http /Common/edge {{ defaults-from /Common/http proxy-type explicit explicit-proxy {{ dns-resolver /Common/resolver }} }}\n{}",service("/Common/edge { }",""));
    blocked(&c, "HTTP_OPTIONS_PROXY");
    let linked = format!("net dns-resolver /Common/resolver {{ }}\n{c}");
    assert!(!scoped(&run(LAB, &linked), "HTTP_OPTIONS_PROXY"));
    let proxy =
        "ltm profile http /Common/edge { defaults-from /Common/http proxy-type transparent }\n";
    let tls = "/Common/edge { } /Common/clientssl { context clientside }";
    let plain = format!("{proxy}{}", service(tls, ""));
    assert!(!scoped(&run(LAB, &plain), "HTTP_OPTIONS_PROXY"));
    let protected = format!(
        "{ACCESS}{proxy}{}",
        service(&format!("{tls} /Common/gate {{ }}"), "")
    );
    blocked(&protected, "HTTP_OPTIONS_PROXY");
}
