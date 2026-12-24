//! Local listener model tests. No client cookie or appliance state is used.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::Value;

const TARGET: &str = "17.5.1.6";
const BASE: &str = "sys provision ltm { level nominal }\n";
const REQUEST: &str =
    r#"{"source":"192.0.2.8","destination":"198.51.100.41","port":80,"protocol":"tcp"}"#;

fn service(attachment: &str) -> String {
    format!("ltm pool /Common/p {{ members {{ /Common/192.0.2.8:8080 {{ }} }} monitor /Common/http }}
ltm virtual /Common/site {{ destination /Common/198.51.100.41:80 ip-protocol tcp pool /Common/p profiles {{ /Common/tcp {{ }} /Common/http {{ }} }} {attachment} }}
")
}

fn check(change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", BASE, change, "", TARGET, 0, undo, true)
}

fn finding(report: &Value, code: &str) -> bool {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == code)
}

#[test]
fn custom_persistence_types_matter_even_with_distinct_profile_names() {
    let cookie = "ltm persistence cookie /Common/state { defaults-from /Common/cookie }\n";
    let source =
        "ltm persistence source-addr /Common/client { defaults-from /Common/source_addr }\n";
    for (definitions, attachments, code) in [
        (
            cookie,
            "persist { /Common/state { default yes } /Common/cookie { default no } }",
            "PERSIST_DUPLICATE_TYPE",
        ),
        (
            source,
            "persist { /Common/client { default yes } /Common/source_addr { default no } }",
            "PERSIST_DUPLICATE_TYPE",
        ),
        (
            source,
            "persist { /Common/client { default yes } } fallback-persistence /Common/source_addr",
            "PERSIST_FALLBACK_TYPE",
        ),
        (
            source,
            "persist { /Common/source_addr { default yes } } fallback-persistence /Common/client",
            "PERSIST_FALLBACK_TYPE",
        ),
        (
            cookie,
            "persist { /Common/source_addr { default yes } } fallback-persistence /Common/state",
            "PERSIST_COOKIE_FALLBACK",
        ),
    ] {
        for with_http in [true, false] {
            let listener = service(attachments);
            let listener = if with_http {
                listener
            } else {
                listener.replace(" /Common/http { }", "")
            };
            for change in [
                format!("{definitions}{listener}"),
                format!("{listener}{definitions}"),
            ] {
                let r = check(&change, None);
                if !with_http && definitions == cookie && code == "PERSIST_DUPLICATE_TYPE" {
                    assert!(finding(&r, "COOKIE_HTTP"), "{r}");
                } else {
                    assert!(finding(&r, code), "{r}");
                    assert_eq!(r["forward_status"], "FAIL", "{r}");
                }
                assert_ne!(r["rollback_gate"]["verified"], true);
            }
        }
    }
    let listener =
        service("persist { /Common/state { default yes } } fallback-persistence /Common/client");
    assert_eq!(
        check(&format!("{source}{listener}{cookie}"), None)["status"],
        "PASS"
    );
    let alias = source.replace("/Common/client", "/Common/state");
    let attached = service("persist { /Common/state { default yes } }");
    for listener in [attached.clone(), attached.replace(" /Common/http { }", "")] {
        let r = check(&format!("{cookie}{alias}{listener}"), None);
        assert_eq!(r["status"], "REVIEW", "{r}");
        assert!(finding(&r, "PERSIST_AMBIGUOUS_TYPE"));
        assert!(!finding(&r, "COOKIE_HTTP"));
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
}

#[test]
fn fallback_needs_a_compatible_primary_in_the_effective_listener() {
    let cookie = "persist { /Common/cookie { default yes } }";
    let source = "persist { /Common/source_addr { default yes } }";
    for http in [true, false] {
        for (primary, fallback, code) in [
            ("", "source_addr", "PERSIST_PRIMARY_REQUIRED"),
            ("", "cookie", "PERSIST_PRIMARY_REQUIRED"),
            (source, "cookie", "PERSIST_COOKIE_FALLBACK"),
        ] {
            let input = service(&format!(
                "{primary} fallback-persistence /Common/{fallback}"
            ));
            let input = if http {
                input
            } else {
                input.replace(" /Common/http { }", "")
            };
            let r = check(&input, None);
            assert_eq!(r["forward_status"], "FAIL", "{r}");
            assert!(finding(&r, code), "{r}");
            assert_ne!(r["rollback_gate"]["verified"], true);
        }
    }
    let valid = service(&format!(
        "{cookie} fallback-persistence /Common/source_addr"
    ));
    assert_eq!(check(&valid, None)["status"], "PASS");
    for (mode, change) in [
        ("merge", "ltm virtual /Common/site { persist none }"),
        (
            "transaction",
            "modify ltm virtual /Common/site persist none",
        ),
    ] {
        let r = verify_config(mode, &valid, change, "", TARGET, 0, None, true);
        assert!(finding(&r, "PERSIST_PRIMARY_REQUIRED"), "{r}");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
    let prior = service(&format!("{cookie} fallback-persistence none"));
    let added = verify_config(
        "merge",
        &prior,
        "ltm virtual /Common/site { fallback-persistence /Common/source_addr }",
        "",
        TARGET,
        0,
        None,
        true,
    );
    assert_eq!(added["status"], "PASS", "{added}");
    assert_eq!(added["rollback_gate"]["verified"], true);
}

#[test]
fn repeated_identical_cookie_is_a_review_only_for_the_observed_http_shape() {
    let repeated =
        service("persist { /Common/cookie { default yes } /Common/cookie { default yes } }");
    let r = check(&repeated, None);
    assert_eq!(r["status"], "REVIEW", "{r}");
    assert!(finding(&r, "PERSIST_DUPLICATE_COOKIE"));
    assert!(!finding(&r, "PERSIST_DEFAULT"));
    assert_ne!(r["rollback_gate"]["verified"], true);
    for unsupported in [
        repeated.replace(" /Common/http { }", ""),
        repeated.replace("/Common/cookie", "/Common/source_addr"),
        repeated.replacen("default yes", "default no", 1),
        repeated.replacen("/Common/cookie", "/Common/source_addr", 1),
    ] {
        let held = check(&unsupported, None);
        assert_eq!(held["status"], "FAIL", "{held}");
        assert!(!finding(&held, "PERSIST_DUPLICATE_COOKIE"));
    }
    let history = verify_config("merge", BASE, &repeated, "", "17.5.1.5", 0, None, true);
    assert!(finding(&history, "PERSIST_DUPLICATE"));
}

fn chain(kind: &str, stock: &str, attachment: &str) -> String {
    let mut input = String::new();
    let mut parent = stock;
    for profile in ["a_parent", "b_middle", "c_child"] {
        input.push_str(&format!(
            "ltm persistence {kind} /Common/{profile} {{ defaults-from /Common/{parent} }}\n"
        ));
        parent = profile;
    }
    input + &service(attachment)
}

#[test]
fn supplied_inverse_must_detach_primary_fallback_and_derived_profiles_before_removal() {
    for (kind, stock, attachment) in [
        (
            "cookie",
            "cookie",
            "persist { /Common/c_child { default yes } }",
        ),
        (
            "source-addr",
            "source_addr",
            "persist { /Common/cookie { default yes } } fallback-persistence /Common/c_child",
        ),
    ] {
        let input = chain(kind, stock, attachment);
        let r = check(&input, None);
        assert_eq!(r["status"], "PASS", "{r}");
        assert_eq!(r["generated_rollback"]["native_verified"], false);
        let script = r["generated_rollback"]["script"].as_str().unwrap();
        let order = ["c_child", "b_middle", "a_parent"]
            .map(|id| format!("delete ltm persistence {kind} /Common/{id}"));
        assert_eq!(script.lines().skip(2).collect::<Vec<_>>(), order);
        assert_eq!(
            check(&input, Some(script))["rollback_gate"]["verified"],
            true
        );
        for first in order {
            let bad = std::iter::once(first.as_str())
                .chain(script.lines().filter(|s| **s != first))
                .collect::<Vec<_>>()
                .join("\n");
            let blocked = check(&input, Some(&bad));
            assert_eq!(blocked["forward_status"], "PASS");
            assert_eq!(blocked["rollback_gate"]["verified"], false, "{blocked}");
            assert_eq!(blocked["manual_rollback"]["steps"][0]["status"], "FAILED");
            assert!(blocked["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "TRANSACTION"
                    && f["phase"] == "rollback"
                    && f["message"].as_str().unwrap().contains("persistence")));
        }
    }
}

#[test]
fn cannot_generate_a_verified_inverse_for_inheritance_cycles() {
    let input = chain(
        "cookie",
        "c_child",
        "persist { /Common/c_child { default yes } }",
    );
    let r = check(&input, None);
    assert_ne!(r["status"], "PASS", "{r}");
    assert_ne!(r["rollback_gate"]["verified"], true);
}

#[test]
fn stock_persistence_paths_are_never_new_objects_to_remove() {
    for kind in ["cookie", "source-addr"] {
        for name in [
            "cookie",
            "source_addr",
            "ssl",
            "dest_addr",
            "hash",
            "universal",
        ] {
            let key = format!("ltm persistence {kind} /Common/{name}");
            let declaration = format!("{key} {{ }}\n");
            let deletion = format!("delete {key}");
            for r in [
                check(&declaration, None),
                check(&declaration, Some(&deletion)),
                verify_config(
                    "transaction",
                    BASE,
                    &format!("create {key}"),
                    "",
                    TARGET,
                    0,
                    None,
                    true,
                ),
                verify_config(
                    "transaction",
                    &declaration,
                    &deletion,
                    "",
                    TARGET,
                    0,
                    None,
                    true,
                ),
            ] {
                assert_ne!(r["status"], "PASS", "{key} {r}");
                assert_ne!(r["rollback_gate"]["verified"], true);
                assert!(r["generated_rollback"]["script"].is_null(), "{key} {r}");
            }
        }
    }
}

#[test]
fn only_an_unambiguous_explicit_default_can_appear_in_the_trace() {
    for (primary, expected) in [
        ("/Common/cookie { default yes }", Some("/Common/cookie")),
        (
            "/Common/cookie { } /Common/source_addr { default yes }",
            Some("/Common/source_addr"),
        ),
        ("/Common/cookie { }", None),
        ("/Common/cookie { default no }", None),
        ("/Common/cookie { default no default yes }", None),
        ("/Common/cookie { default yes default yes }", None),
        (
            "/Common/cookie { default yes } /Common/source_addr { default yes }",
            None,
        ),
        (
            "/Common/cookie { default yes } /Common/cookie { default no }",
            None,
        ),
        ("/Common/cookie { default yes extra option }", None),
    ] {
        let base = service(&format!("persist {{ {primary} }}"));
        let report = verify_with_flow("audit", &base, "", "", TARGET, 0, None, true, Some(REQUEST));
        let before = &report["flow"]["before"];
        assert!(before["persistence"].is_array(), "{primary} {report}");
        assert_eq!(
            before["default_persistence"].as_str(),
            expected,
            "{primary}"
        );
    }
}
