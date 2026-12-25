//! Rehearse TMSH persistence and FastHTTP settings using renamed, synthetic
//! objects. Restoring the model does not establish session or packet behavior.
use bigip_offline::verify_config;
use serde_json::Value;
const TARGET: &str = "17.5.1.6";
const BASE: &str = "sys provision ltm { level nominal }\n";
const POOL: &str =
    "create ltm pool /Common/app members add { /Common/192.0.2.8:8443 } monitor /Common/http";
const UNDO: &str = "delete ltm virtual /Common/front\ndelete ltm pool /Common/app\n";
const NORMAL: &str = "/Common/tcp { context all } /Common/http { context all }";
const FAST: &str = "/Common/fasthttp { context all }";
const SOURCE: &str = "persist replace-all-with { /Common/source_addr { default yes } }";
const COOKIE: &str = "persist replace-all-with { /Common/cookie { default yes } }";

fn service(profiles: &str, persist: &str) -> String {
    format!("{POOL}\ncreate ltm virtual /Common/front destination /Common/198.51.100.121:8000 source 192.0.2.0/24 ip-protocol tcp pool /Common/app profiles add {{ {profiles} }} {persist}\n")
}
fn inspect(change: &str, undo: Option<&str>) -> Value {
    verify_config("transaction", BASE, change, "", TARGET, 0, undo, true)
}
fn finding(r: &Value, code: &str) -> bool {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["code"] == code)
}

#[test]
fn edits_must_restore_the_previous_primary_default_and_the_fallback() {
    let base = format!("{BASE}ltm pool /Common/app {{ members {{ /Common/192.0.2.8:8443 {{ }} }} monitor /Common/http }}
ltm virtual /Common/front {{ destination /Common/198.51.100.121:8000 ip-protocol tcp pool /Common/app profiles {{ {NORMAL} }} persist {{ /Common/cookie {{ default yes }} }} fallback-persistence /Common/source_addr }}
");
    let change = format!("modify ltm virtual /Common/front {SOURCE} fallback-persistence none");
    let check = |undo: Option<&str>| {
        verify_config("transaction", &base, &change, "", TARGET, 0, undo, true)
    };
    let generated = check(None);
    assert_eq!(generated["status"], "PASS", "{generated}");
    let script = generated["generated_rollback"]["script"].as_str().unwrap();
    assert!(script.contains(COOKIE) && script.contains("fallback-persistence /Common/source_addr"));
    assert_eq!(
        check(Some(script))["manual_rollback"]["matches_baseline"],
        true
    );
    for wrong in [
        script.replace("default yes", "default no"),
        script.replace(
            "fallback-persistence /Common/source_addr",
            "fallback-persistence none",
        ),
    ] {
        let r = check(Some(&wrong));
        assert_eq!(r["forward_status"], "PASS", "{r}");
        assert_ne!(r["manual_rollback"]["matches_baseline"], true);
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
}
#[test]
fn stock_fasthttp_evidence_does_not_resolve_a_different_profile_at_the_same_path() {
    for kind in ["tcp", "http"] {
        let baseline = format!(
            "{BASE}ltm profile {kind} /Common/fasthttp {{ defaults-from /Common/{kind} }}\n"
        );
        let r = verify_config(
            "transaction",
            &baseline,
            &service(FAST, ""),
            "",
            TARGET,
            0,
            Some(UNDO),
            true,
        );
        assert!(finding(&r, "FASTHTTP_IDENTITY"), "{r}");
        assert_ne!(r["forward_status"], "PASS");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
    let r = verify_config(
        "transaction",
        BASE,
        &service(FAST, ""),
        "",
        "17.5.1.5",
        0,
        Some(UNDO),
        true,
    );
    assert!(finding(&r, "UNRESOLVED"), "{r}");
    assert_ne!(r["rollback_gate"]["verified"], true);
}

#[test]
fn primary_or_fasthttp_alone_rehearses_dependency_order_and_requires_complete_inverse() {
    for proposal in [
        service(NORMAL, SOURCE),
        service(FAST, ""),
        service(FAST, COOKIE),
        service("/Common/fasthttp { }", ""),
        service(
            NORMAL,
            &format!("{COOKIE} fallback-persistence /Common/source_addr"),
        ),
        service("/Common/udp { context all }", SOURCE)
            .replace("ip-protocol tcp", "ip-protocol udp"),
    ] {
        let generated = inspect(&proposal, None);
        assert_eq!(generated["status"], "PASS", "{generated}");
        assert_eq!(generated["native_verified"], false);
        assert_eq!(generated["generated_rollback"]["script"], UNDO);
        for undo in [
            UNDO,
            "delete ltm virtual /Common/front",
            "delete ltm pool /Common/app\ndelete ltm virtual /Common/front",
        ] {
            let r = inspect(&proposal, Some(undo));
            assert_eq!(r["forward_status"], "PASS", "{r}");
            assert_eq!(r["rollback_gate"]["verified"], undo == UNDO, "{r}");
            assert_eq!(r["status"] == "PASS", undo == UNDO, "{r}");
        }
    }
}

#[test]
fn measured_fasthttp_conflicts_are_distinct_from_missing_profiles() {
    let udp = |profiles: &str| service(profiles, "").replace("ip-protocol tcp", "ip-protocol udp");
    for (proposal, code) in [
        (
            service(&FAST.replace("all", "clientside"), ""),
            "FASTHTTP_CONTEXT",
        ),
        (
            service(&FAST.replace("all", "serverside"), ""),
            "FASTHTTP_CONTEXT",
        ),
        (
            service(&format!("{FAST} /Common/http {{ context all }}"), ""),
            "FASTHTTP_CONFLICT",
        ),
        (
            service(&format!("/Common/tcp {{ context all }} {FAST}"), ""),
            "FASTHTTP_CONFLICT",
        ),
        (
            udp(&format!("/Common/udp {{ context all }} {FAST}")),
            "FASTHTTP_CONFLICT",
        ),
        (udp(FAST), "FASTHTTP_PROTOCOL"),
        (
            service(
                FAST,
                &format!("{COOKIE} fallback-persistence /Common/source_addr"),
            ),
            "FASTHTTP_FALLBACK",
        ),
        (
            service(FAST, &SOURCE.replace("yes", "no")),
            "FASTHTTP_SOURCE_PERSISTENCE",
        ),
    ] {
        let r = inspect(&proposal, None);
        assert!(finding(&r, code), "{code} {r}");
        assert_eq!(r["forward_status"], "FAIL", "{r}");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
}

#[test]
fn explicit_fasthttp_cookie_scope_does_not_promote_neighboring_shapes() {
    for proposal in [
        service(FAST, &COOKIE.replace("yes", "no")),
        service(FAST, &COOKIE.replace("default yes", "")),
        service("/Common/fasthttp { }", COOKIE),
        service(FAST, COOKIE).replace("/Common/fasthttp", "/Tenant/fasthttp"),
        service(FAST, COOKIE).replace("ip-protocol tcp", "ip-protocol udp"),
        service(FAST, COOKIE).replace("context all", "context all extra value"),
    ] {
        let r = inspect(&proposal, Some(UNDO));
        assert_ne!(r["forward_status"], "PASS", "{r}");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
}

#[test]
fn merge_and_existing_listener_edits_use_the_effective_fasthttp_context() {
    let valid = format!("ltm pool /Common/app {{ members {{ /Common/192.0.2.8:8443 {{ }} }} monitor /Common/http }}
ltm virtual /Common/front {{ destination /Common/198.51.100.121:8000 ip-protocol tcp pool /Common/app profiles {{ {FAST} }} persist {{ /Common/cookie {{ default yes }} }} }}
");
    let r = verify_config("merge", BASE, &valid, "", TARGET, 0, Some(UNDO), true);
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["manual_rollback"]["matches_baseline"], true);
    assert_eq!(r["native_verified"], false);
    for side in [
        "clientside",
        "serverside",
        "clientside } /Common/fasthttp { context serverside",
    ] {
        let change = valid.replace("context all", &format!("context {side}"));
        let r = verify_config("merge", BASE, &change, "", TARGET, 0, None, true);
        assert_eq!(r["forward_status"], "FAIL", "{r}");
        assert!(finding(&r, "FASTHTTP_CONTEXT"));
    }
    for (mode, change) in [
        ("merge", "ltm virtual /Common/front { profiles { /Common/fasthttp { context clientside } } }"),
        ("transaction", "modify ltm virtual /Common/front profiles replace-all-with { /Common/fasthttp { context serverside } }"),
    ] {
        let r = verify_config(mode, &valid, change, "", TARGET, 0, None, true);
        assert!(finding(&r, "FASTHTTP_CONTEXT"), "{r}");
        assert_eq!(r["forward_status"], "FAIL");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
}

#[test]
fn incompatible_attachment_or_unrecognized_options_never_get_model_clearance() {
    for (proposal, code) in [
        (service(FAST, SOURCE), "FASTHTTP_SOURCE_PERSISTENCE"),
        (
            service(NORMAL, "fallback-persistence /Common/source_addr"),
            "PERSIST_PRIMARY_REQUIRED",
        ),
        (
            service(
                NORMAL,
                &format!("{SOURCE} fallback-persistence /Common/cookie"),
            ),
            "PERSIST_COOKIE_FALLBACK",
        ),
        (
            service(NORMAL, &SOURCE.replace("yes", "auto")),
            "PERSIST_DEFAULT",
        ),
        (
            service(NORMAL, &SOURCE.replace("yes", "yes default no")),
            "PERSIST_OPTIONS",
        ),
        (
            service(NORMAL, &SOURCE.replace("source_addr", "absent")),
            "UNRESOLVED",
        ),
        (
            service(&FAST.replace("all", "invalid"), ""),
            "PROFILE_CONTEXT",
        ),
    ] {
        let r = inspect(&proposal, Some(UNDO));
        assert!(finding(&r, code), "{code} {r}");
        assert_ne!(r["forward_status"], "PASS", "{r}");
        assert_ne!(r["rollback_gate"]["verified"], true, "{r}");
    }
}
