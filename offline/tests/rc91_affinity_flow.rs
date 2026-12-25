//! Synthetic requests with the two RC.30 listener shapes. No traffic,
//! session table, mask, connection history or measured distribution.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const BASE: &str =
    "#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n";
const ORIGINS: &str = "ltm node /Common/qa_backend_a { address 198.18.78.4 }
ltm node /Common/qa_backend_b { address 198.18.78.5 }
ltm pool /Common/qa_origin { members { /Common/qa_backend_a:8443 { address 198.18.78.4 } /Common/qa_backend_b:8443 { address 198.18.78.5 } } monitor /Common/http }
";
const HTTP: &str = "/Common/tcp { context all } /Common/http { context all }";
const FAST: &str = "/Common/fasthttp { context all }";
const SOURCE: &str = "persist { /Common/source_addr { default yes } }";
const FALLBACK: &str = "fallback-persistence /Common/source_addr";
const COOKIE: &str = "persist { /Common/cookie { default yes } }";

fn listener(profiles: &str, persist: &str, protocol: &str) -> String {
    format!("ltm virtual /Common/qa_vip {{ destination /Common/198.18.77.3:80 source 198.18.77.0/29 ip-protocol {protocol} pool /Common/qa_origin profiles {{ {profiles} }} {persist} source-address-translation {{ type automap }} }}\n")
}

fn review(mode: &str, base: &str, change: &str, src: &str, protocol: &str) -> Value {
    let mut q = json!({"source":src,"destination":"198.18.77.3","port":80,"protocol":protocol});
    if protocol == "tcp" {
        q["hostname"] = json!("shop.example.invalid");
        q["uri"] = json!("/cart?private=value");
    }
    verify_with_flow(
        mode,
        base,
        change,
        "",
        "17.5.1.6",
        0,
        None,
        true,
        Some(&q.to_string()),
    )
}

fn audit(profiles: &str, persist: &str, protocol: &str) -> Value {
    let base = format!("{BASE}{ORIGINS}{}", listener(profiles, persist, protocol));
    let report = review("audit", &base, "", "198.18.77.4", protocol);
    assert_eq!(report["flow"]["status"], "BASELINE", "{report}");
    report["flow"]["before"].clone()
}

fn check(trace: &Value, status: &str, role: Option<&str>) {
    let a = &trace["affinity"];
    assert_eq!(a["status"], status, "{trace}");
    assert_eq!(a["source_role"], json!(role));
    assert_eq!(
        a["configured_profile"],
        match status {
            "FASTHTTP" => json!("/Common/fasthttp"),
            "FASTHTTP_COOKIE" => json!("/Common/cookie"),
            "UNRESOLVED" => Value::Null,
            _ => json!("/Common/source_addr"),
        }
    );
    for key in [
        "native_verified",
        "traffic_verified",
        "persistence_verified",
    ] {
        assert_eq!(a[key], false);
    }
    for value in ["private", "cart", "shop.example", "198.18.", "qa_backend"] {
        assert!(!a.to_string().contains(value));
    }
    assert!(a["reason"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(trace.get("selected_member").is_none());
    assert!(trace.get("persistence_record").is_none());
}

#[test]
fn changing_sources_cannot_resolve_a_member_or_change_the_rollback() {
    for (profiles, persist, status, role) in [
        (HTTP, SOURCE, "SOURCE_PRIMARY", Some("PRIMARY")),
        (FAST, "", "FASTHTTP", None),
    ] {
        let change = format!("{ORIGINS}{}", listener(profiles, persist, "tcp"));
        let mut previous = None;
        for src in ["198.18.77.4", "198.18.77.5", "198.18.77.6"] {
            let r = review("merge", BASE, &change, src, "tcp");
            let f = &r["flow"];
            assert_eq!(f["before"]["outcome"], "NO_MATCH");
            let t = &f["after"];
            check(t, status, role);
            assert_eq!(t["affinity"]["fasthttp"], profiles == FAST);
            assert_eq!(t["pool"], "/Common/qa_origin");
            assert_eq!(t["member_count"], 2);
            assert_eq!(t["members"][0]["address"], "198.18.78.4");
            assert_eq!(t["members"][1]["address"], "198.18.78.5");
            assert_eq!(t["snat"]["type"], "automap");
            if let Some(ref first) = previous {
                assert_eq!(first, t);
            }
            previous = Some(t.clone());
            assert_eq!(f["rollback"]["matches_modeled_path"], true, "{r}");
            assert!(f["rollback"]["trace"].get("affinity").is_none());
        }
    }
}

#[test]
fn describe_roles_only_in_the_supported_transport_context() {
    let pair = format!("{COOKIE} {FALLBACK}");
    check(
        &audit(HTTP, &pair, "tcp"),
        "SOURCE_FALLBACK",
        Some("FALLBACK"),
    );
    check(
        &audit("/Common/tcp { }", SOURCE, "tcp"),
        "SOURCE_PRIMARY",
        Some("PRIMARY"),
    );
    check(
        &audit("/Common/udp { }", SOURCE, "udp"),
        "SOURCE_PRIMARY",
        Some("PRIMARY"),
    );
    check(&audit("/Common/fasthttp { }", "", "tcp"), "FASTHTTP", None);
    for fields in ["", COOKIE] {
        assert!(audit(HTTP, fields, "tcp").get("affinity").is_none());
    }
    for fields in [
        FALLBACK.to_owned(),
        format!("{SOURCE} {FALLBACK}"),
        SOURCE.replace("yes", "no"),
        SOURCE.replace("yes", "yes default yes"),
        format!("{SOURCE} fallback-persistence /Common/cookie"),
        SOURCE.replace("yes }", "yes } /Common/cookie { default yes }"),
    ] {
        check(&audit(HTTP, &fields, "tcp"), "UNRESOLVED", None);
    }
    check(&audit("/Common/tcp { }", &pair, "tcp"), "UNRESOLVED", None);
}

#[test]
fn fasthttp_cookie_scope_is_distinct_from_the_historical_no_persistence_shape() {
    let t = audit(FAST, COOKIE, "tcp");
    check(&t, "FASTHTTP_COOKIE", None);
    assert_eq!(t["affinity"]["fasthttp"], true);
    assert_eq!(t["default_persistence"], "/Common/cookie");
    assert!(t["fallback_persistence"].is_null());
    assert_eq!(t["member_count"], 2);
    assert_ne!(t["affinity"], audit(FAST, "", "tcp")["affinity"]);
    for fields in [
        COOKIE.replace("yes", "no"),
        COOKIE.replace("default yes", ""),
        COOKIE.replace("yes", "yes default yes"),
        COOKIE.replace("yes }", "yes } /Common/source_addr { default no }"),
        format!("{COOKIE} {FALLBACK}"),
    ] {
        check(&audit(FAST, &fields, "tcp"), "UNRESOLVED", None);
    }
    for profile in [
        "/Common/fasthttp { }",
        "/Common/fasthttp { context clientside }",
    ] {
        check(&audit(profile, COOKIE, "tcp"), "UNRESOLVED", None);
    }
}

#[test]
fn ambiguous_fasthttp_is_never_promoted_to_an_affinity_decision() {
    for (profiles, fields, protocol) in [
        (FAST, SOURCE, "tcp"),
        (FAST, FALLBACK, "tcp"),
        (FAST, "", "udp"),
        ("/Common/udp { } /Common/fasthttp { }", "", "udp"),
        ("/Common/tcp { } /Common/fasthttp { }", "", "tcp"),
        ("/Common/fasthttp { } /Common/http { }", "", "tcp"),
        ("/Common/fasthttp { context clientside }", "", "tcp"),
        ("/Common/fasthttp { context serverside }", "", "tcp"),
        (
            "/Common/fasthttp { context clientside } /Common/fasthttp { context serverside }",
            "",
            "tcp",
        ),
        ("/Common/fasthttp { context all context all }", "", "tcp"),
    ] {
        let trace = audit(profiles, fields, protocol);
        check(&trace, "UNRESOLVED", None);
        assert_eq!(trace["affinity"]["fasthttp"], true);
        assert!(!trace["warnings"].as_array().unwrap().is_empty());
    }
}

#[test]
fn out_of_scope_requests_and_failed_changes_do_not_inherit_affinity() {
    let base = format!("{BASE}{ORIGINS}{}", listener(HTTP, SOURCE, "tcp"));
    let miss = review("audit", &base, "", "198.18.76.4", "tcp");
    assert_eq!(miss["flow"]["before"]["outcome"], "NO_MATCH");
    assert!(miss["flow"]["before"].get("affinity").is_none());
    let fail = review(
        "merge",
        &base,
        &listener(FAST, SOURCE, "tcp"),
        "198.18.77.4",
        "tcp",
    );
    assert_eq!(fail["flow"]["status"], "NOT_RUN", "{fail}");
    assert!(fail["flow"]["after"].is_null());
    check(&fail["flow"]["before"], "SOURCE_PRIMARY", Some("PRIMARY"));
}

#[test]
fn same_path_does_not_prove_a_stock_profile_identity() {
    for (profile, fields, declaration) in [
        (
            FAST,
            "",
            "ltm profile tcp /Common/fasthttp { defaults-from /Common/tcp }",
        ),
        (FAST, "", "apm profile access /Common/fasthttp { }"),
        (
            FAST,
            COOKIE,
            "ltm persistence source-addr /Common/cookie { timeout 10 }",
        ),
        (
            HTTP,
            SOURCE,
            "ltm persistence cookie /Common/source_addr { defaults-from /Common/cookie }",
        ),
        (
            HTTP,
            SOURCE,
            "ltm persistence source-addr /Common/source_addr { timeout 20 }",
        ),
    ] {
        let base = format!(
            "{BASE}{ORIGINS}{declaration}\n{}",
            listener(profile, fields, "tcp")
        );
        let report = review("audit", &base, "", "198.18.77.4", "tcp");
        check(&report["flow"]["before"], "UNRESOLVED", None);
        assert_eq!(report["flow"]["review"], true);
    }
}

#[test]
fn changed_context_under_the_same_profile_name_is_not_silent() {
    let base = format!("{BASE}{ORIGINS}{}", listener(FAST, "", "tcp"));
    let change = listener(&FAST.replace("all", "clientside"), "", "tcp");
    let report = review("merge", &base, &change, "198.18.77.4", "tcp");
    let flow = &report["flow"];
    check(&flow["before"], "FASTHTTP", None);
    if flow["after"].is_null() {
        // A configuration rejection supersedes a hypothetical trace.
        assert_eq!(flow["status"], "NOT_RUN");
        assert_eq!(report["forward_status"], "FAIL");
    } else {
        assert_eq!(flow["review"], true);
        assert_eq!(flow["changed_fields"], json!(["affinity"]));
        check(&flow["after"], "UNRESOLVED", None);
    }
}
