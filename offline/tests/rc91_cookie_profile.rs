//! Synthetic cookie profile diagnostics never read or emit a client cookie
//! value. Network, TLS, persistence and origin selection are outside the model.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};
const VERSION: &str = "17.5.1.6";
const BASE: &str = "sys provision ltm { level nominal }\n";
const PROFILE: &str = "/Common/session_id";
const ORIGINS:&str="ltm node /Common/blue { address 192.0.2.13 }
ltm node /Common/green { address 192.0.2.14 }
ltm pool /Common/web { members { /Common/blue:8080 { address 192.0.2.13 } /Common/green:8080 { address 192.0.2.14 } } monitor /Common/http }
";
fn service(tls: bool, options: &str) -> String {
    // Nonstandard service ports make transport inference from the port
    // alone observable in both directions.
    let ssl = if tls {
        " /Common/clientssl { context clientside }"
    } else {
        ""
    };
    format!("ltm persistence cookie {PROFILE} {{ defaults-from /Common/cookie {options} }}\n{ORIGINS}ltm virtual /Common/web_service {{ destination /Common/198.51.100.87:9443 ip-protocol tcp pool /Common/web profiles {{ /Common/tcp {{ }} /Common/http {{ }}{ssl} }} persist {{ {PROFILE} {{ default yes }} }} source-address-translation {{ type automap }} }}\n")
}
fn request() -> Value {
    json!({"source":"192.0.2.17","destination":"198.51.100.87","port":9443,"protocol":"tcp","hostname":"store.example.invalid","uri":"/shop"})
}
fn run(mode: &str, base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_with_flow(
        mode,
        base,
        change,
        "",
        VERSION,
        0,
        undo,
        true,
        Some(&request().to_string()),
    )
}
fn audit(text: &str) -> Value {
    run("audit", text, "", None)
}
fn group(t: &Value) -> &Value {
    let c = &t["cookie_persistence"];
    assert!(c["reason"].as_str().is_some_and(|s| !s.is_empty()), "{c}");
    for k in [
        "cookie_verified",
        "native_verified",
        "traffic_verified",
        "persistence_verified",
    ] {
        assert_eq!(c[k], false);
    }
    if c["status"] == "UNRESOLVED" {
        for k in [
            "profile",
            "action",
            "method",
            "mirror",
            "secure",
            "httponly",
            "cookie_name",
            "hash_offset",
            "hash_length",
            "client_ssl",
        ] {
            assert!(c[k].is_null(), "{c}");
        }
    }
    c
}
#[test]
fn methods_describe_configuration_without_selecting_an_origin() {
    for tls in [false, true] {
        for (method, action) in [
            ("insert", "INSERT"),
            ("rewrite", "REWRITE"),
            ("passive", "READ"),
            ("hash", "HASH"),
        ] {
            let text = service(tls, &format!("method {method} cookie-name AppRoute"));
            let r = run("merge", BASE, &text, None);
            assert_eq!(r["status"], "PASS", "{method}: {}", r["findings"]);
            assert_eq!(r["native_verified"], false);
            assert_eq!(r["flow"]["review"], true);
            let t = &r["flow"]["after"];
            assert_eq!(t["member_count"], 2);
            let c = group(t);
            assert_eq!(c["status"], "CONFIGURED");
            assert_eq!(c["method"], method);
            assert_eq!(c["action"], action);
            assert_eq!(c["profile"], PROFILE);
            assert_eq!(c["client_ssl"], tls);
            assert_eq!(c["cookie_name"], "AppRoute");
            for k in ["secure", "httponly", "mirror", "hash_offset", "hash_length"] {
                assert!(c[k].is_null());
            }
            assert_eq!(r["rollback_gate"]["verified"], true);
            assert_eq!(r["flow"]["rollback"]["matches_modeled_path"], true);
            assert!(r["flow"]["rollback"]["trace"]
                .get("cookie_persistence")
                .is_none());
        }
    }
}
#[test]
fn clear_http_and_client_ssl_differ_even_with_the_same_port() {
    for tls in [false, true] {
        let text = service(
            tls,
            "method insert cookie-name ShopRoute secure enabled httponly enabled",
        );
        let r = audit(&text);
        let c = group(&r["flow"]["before"]);
        assert_eq!(c["client_ssl"], tls);
        assert_eq!(c["secure"], true);
        assert_eq!(c["httponly"], true);
        assert!(c["reason"].as_str().unwrap().contains(if tls {
            "secure connection"
        } else {
            "clear HTTP"
        }));
        let clear = audit(&text.replace("enabled", "disabled"));
        let c = group(&clear["flow"]["before"]);
        assert_eq!(c["secure"], false);
        assert_eq!(c["httponly"], false);
        let hash = audit(&service(
            tls,
            "method hash cookie-name CartKey hash-offset 1 hash-length 8 mirror enabled",
        ));
        let c = group(&hash["flow"]["before"]);
        assert_eq!(c["hash_offset"], 1);
        assert_eq!(c["hash_length"], 8);
        assert_eq!(c["mirror"], true);
    }
}
#[test]
fn unsupported_attachments_and_profiles_do_not_describe_cookie_behavior() {
    let valid = service(
        true,
        "method hash cookie-name ShopRoute hash-offset 1 hash-length 8",
    );
    for (from, to) in [
        ("cookie-name ShopRoute", "cookie-name none"),
        ("cookie-name ShopRoute", "cookie-name aa=bb"),
        ("cookie-name ShopRoute", "cookie-name aa/bb"),
        ("cookie-name ShopRoute", "cookie-name aa,bb"),
        ("cookie-name ShopRoute", "cookie-name \"aa bb\""),
        ("hash-length 8", "hash-length 4294967296"),
        ("hash-offset 1", "hash-offset +1"),
        ("hash-offset 1", "hash-offset 01"),
        ("hash-offset 1", "hash-offset 1 hash-offset 1"),
        ("method hash", "method invalid"),
        ("method hash", "method hash mirror bogus"),
        ("method hash", "method hash match-across-pools enabled"),
        ("method hash", "method hash method rewrite"),
        ("default yes", "default no"),
        ("default yes", "default yes default yes"),
        (
            "defaults-from /Common/cookie",
            "defaults-from /Common/missing",
        ),
        (
            "defaults-from /Common/cookie",
            "defaults-from /Common/source_addr",
        ),
        ("defaults-from /Common/cookie", ""),
        (" /Common/http { }", ""),
        (" /Common/http { }", " /Common/http { context serverside }"),
        (" /Common/tcp { }", " /Common/tcp { context clientside }"),
        ("context clientside", "context serverside"),
        (
            " source-address-translation",
            " rules { /Common/dynamic } source-address-translation",
        ),
        (
            " source-address-translation",
            " fallback-persistence /Common/session_id source-address-translation",
        ),
    ] {
        let text = valid.replace(from, to);
        assert_ne!(text, valid);
        let r = audit(&text);
        assert_eq!(group(&r["flow"]["before"])["status"], "UNRESOLVED", "{to}");
        assert_eq!(r["flow"]["review"], true);
    }
    for extra in [
        "ltm persistence cookie /Common/cookie { method hash }",
        "ltm persistence source-addr /Common/session_id { defaults-from /Common/source_addr }",
        "ltm profile tcp /Common/http { defaults-from /Common/tcp }",
        "apm profile access /Common/clientssl { }",
    ] {
        let r = audit(&format!("{valid}{extra}"));
        assert_eq!(group(&r["flow"]["before"])["status"], "UNRESOLVED");
    }
}
#[test]
fn do_not_ingest_cookie_values_or_infer_custom_settings_from_stock() {
    let text = service(false, "method insert cookie-name ShopRoute");
    let mut q = request();
    q["cookie"] = json!("synthetic_marker");
    let r = verify_with_flow(
        "audit",
        &text,
        "",
        "",
        VERSION,
        0,
        None,
        true,
        Some(&q.to_string()),
    );
    assert_eq!(r["status"], "ERROR");
    assert!(!r.to_string().contains("synthetic_marker"));
    let stock = text
        .lines()
        .skip(1)
        .collect::<Vec<_>>()
        .join("\n")
        .replace(PROFILE, "/Common/cookie");
    assert!(audit(&stock)["flow"]["before"]
        .get("cookie_persistence")
        .is_none());
}
#[test]
fn explicit_settings_change_and_restore_under_the_same_name() {
    let base = service(
        true,
        "method hash cookie-name RouteA hash-offset 1 hash-length 8 mirror enabled",
    );
    let change = format!(
        "ltm persistence cookie {PROFILE} {{ cookie-name RouteB hash-offset 3 hash-length 12 }}"
    );
    let tx = format!(
        "modify ltm persistence cookie {PROFILE} cookie-name RouteB hash-offset 3 hash-length 12"
    );
    for (mode, proposal) in [("merge", change), ("transaction", tx)] {
        let r = run(mode, &base, &proposal, None);
        assert_eq!(
            r["status"], "PASS",
            "{mode} {} {}",
            r["findings"], r["generated_rollback"]
        );
        assert_eq!(r["flow"]["changed_fields"], json!(["cookie_persistence"]));
        let trace = &r["flow"];
        assert_eq!(trace["before"]["members"], trace["after"]["members"]);
        assert_eq!(group(&trace["before"]), group(&trace["rollback"]["trace"]));
        assert_eq!(trace["rollback"]["matches_modeled_path"], true);
        let c = group(&trace["after"]);
        assert_eq!(c["cookie_name"], "RouteB");
        assert_eq!(c["hash_offset"], 3);
        assert_eq!(c["hash_length"], 12);
        let script = r["generated_rollback"]["script"].as_str().unwrap();
        for token in ["cookie-name RouteA", "hash-offset 1", "hash-length 8"] {
            assert!(script.contains(token));
        }
        let altered = script.replace("RouteA", "RouteX");
        let wrong = run(mode, &base, &proposal, Some(&altered));
        assert_ne!(wrong["rollback_gate"]["verified"], true);
        let exact = run(mode, &base, &proposal, Some(script));
        assert_eq!(exact["rollback_gate"]["verified"], true);
    }
}
#[test]
fn omitted_or_unsafe_prior_values_do_not_generate_an_inverse() {
    let original = service(
        false,
        "method hash cookie-name RouteA hash-offset 1 hash-length 8",
    );
    let change = format!(
        "ltm persistence cookie {PROFILE} {{ cookie-name RouteB hash-offset 3 hash-length 12 }}"
    );
    for (from, to) in [
        ("cookie-name RouteA", ""),
        ("hash-offset 1", ""),
        ("hash-length 8", ""),
        ("RouteA", "none"),
        ("RouteA", "aa/bb"),
        ("RouteA", "aa,bb"),
        ("hash-offset 1", "hash-offset 01"),
        ("hash-length 8", "hash-length 4294967296"),
    ] {
        let baseline = original.replace(from, to);
        let r = run("merge", &baseline, &change, None);
        assert_ne!(r["rollback_gate"]["verified"], true, "{to}");
        assert!(r["generated_rollback"].get("script").is_none());
    }
    let r = run("merge", BASE, &original, None);
    let script = r["generated_rollback"]["script"].as_str().unwrap();
    let deletion = format!("delete ltm persistence cookie {PROFILE}");
    assert!(script.find("delete ltm virtual").unwrap() < script.find(&deletion).unwrap());
    let early = format!("{deletion}\n{}", script.replace(&deletion, ""));
    let b = run("merge", BASE, &original, Some(&early));
    assert_ne!(b["rollback_gate"]["verified"], true);
}

#[test]
fn a_create_batch_and_an_existing_profile_edit_have_different_rollback_targets() {
    use bigip_offline::verify_config;
    let baseline="ltm persistence cookie /Common/qa_browser { defaults-from /Common/cookie method hash cookie-name ShopRoute hash-offset 1 hash-length 8 }\n";
    let original="create ltm persistence cookie /Common/qa_browser defaults-from /Common/cookie method hash cookie-name ShopRoute hash-offset 1 hash-length 8";
    let edit="modify ltm persistence cookie /Common/qa_browser cookie-name ShopBackup hash-offset 2 hash-length 12";
    let exact="modify ltm persistence cookie /Common/qa_browser cookie-name ShopRoute hash-offset 1 hash-length 8";
    let wrong = exact.replace("hash-offset 1", "hash-offset 3");
    let tx = |base: &str, change: &str, undo: Option<&str>| {
        verify_config("transaction", base, change, "", VERSION, 0, undo, true)
    };
    for tail in [exact, &wrong] {
        let create = tx(BASE, &format!("{original}\n{edit}\n{tail}"), None);
        assert_eq!(
            create["generated_rollback"]["script"],
            "delete ltm persistence cookie /Common/qa_browser\n"
        );
    }
    let r = tx(baseline, edit, None);
    assert_eq!(r["status"], "PASS");
    let auto = r["generated_rollback"]["script"].as_str().unwrap();
    assert!(
        auto.contains("hash-offset 1")
            && auto.contains("hash-length 8")
            && auto.contains("cookie-name ShopRoute")
    );
    assert_eq!(
        tx(baseline, edit, Some(exact))["rollback_gate"]["verified"],
        true
    );
    let no = tx(baseline, edit, Some(&wrong));
    assert_eq!(no["manual_rollback"]["matches_baseline"], false);
    assert_ne!(no["rollback_gate"]["verified"], true);
}

#[test]
fn a_new_attachment_rechecks_an_imported_profile() {
    let service = service(
        false,
        "method hash cookie-name Cart hash-offset 1 hash-length 8",
    );
    let (parent, listener) = service.split_once('\n').unwrap();
    for (old, new) in [
        ("hash-offset 1", "hash-offset -1"),
        ("Cart", "none"),
        ("Cart", "aa/bb"),
        ("Cart", "aa=bb"),
        ("hash-length 8", "hash-length 0008"),
    ] {
        let bad = parent.replace(old, new);
        let r = run("merge", &bad, listener, None);
        assert_ne!(r["status"], "PASS", "{new}");
        assert_ne!(r["rollback_gate"]["verified"], true, "{new}");
        let inherited =
            format!("{bad}\nltm persistence cookie /Common/child {{ defaults-from {PROFILE} }}\n");
        let r = run(
            "merge",
            &inherited,
            &listener.replace(PROFILE, "/Common/child"),
            None,
        );
        assert_ne!(r["status"], "PASS", "{new}");
    }
}

#[test]
fn known_cookie_method_failures_have_specific_target_diagnostics() {
    for (settings, code, id) in [
        (
            "method insert cookie-name AppRoute mirror enabled",
            "COOKIE_MIRROR",
            "01070632",
        ),
        (
            "method passive cookie-name AppRoute mirror enabled",
            "COOKIE_MIRROR",
            "01070632",
        ),
        (
            "method rewrite cookie-name AppRoute mirror enabled",
            "COOKIE_MIRROR",
            "01070632",
        ),
        ("method passive", "COOKIE_NAME_REQUIRED", "01070345"),
        ("method hash", "COOKIE_NAME_REQUIRED", "01070345"),
        (
            "method passive cookie-name none",
            "COOKIE_NAME_REQUIRED",
            "01070345",
        ),
        (
            "method hash cookie-name none",
            "COOKIE_NAME_REQUIRED",
            "01070345",
        ),
    ] {
        for tls in [false, true] {
            let text = service(tls, settings);
            let r = run("merge", BASE, &text, None);
            assert_eq!(r["forward_status"], "FAIL", "{settings}");
            let f = r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["code"] == code)
                .unwrap();
            assert_eq!(f["f5_reference"]["message_id"], id);
            assert!(r["flow"]["after"].is_null());
            assert_ne!(r["rollback_gate"]["verified"], true);
            let other = verify_with_flow("merge", BASE, &text, "", "17.1.0.1", 0, None, true, None);
            assert!(!other["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["f5_reference"]["message_id"] == id));
        }
    }
}
#[test]
fn inherited_cookie_names_require_inspection_of_the_parent() {
    for method in ["passive", "hash"] {
        let child =
            service(true, &format!("method {method}")).replace("/Common/cookie", "/Common/custom");
        let text=format!("ltm persistence cookie /Common/custom {{ defaults-from /Common/cookie method insert cookie-name InheritedName }}\n{child}");
        let r = run("merge", BASE, &text, None);
        assert_eq!(r["status"], "REVIEW");
        assert_eq!(group(&r["flow"]["after"])["status"], "UNRESOLVED");
        assert!(!r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["f5_reference"]["message_id"] == "01070345"));
    }
}
#[test]
fn explicit_hash_slices_use_canonical_values_only() {
    for field in ["hash-offset", "hash-length"] {
        for value in ["65536", "65537", "4294967296", "-1", "invalid"] {
            let text = service(
                true,
                &format!("method hash cookie-name RouteA {field} {value}"),
            );
            let r = run("merge", BASE, &text, None);
            assert_eq!(r["forward_status"], "FAIL", "{value}");
            assert!(r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "COOKIE_HASH_NUMBER"));
            assert_ne!(r["rollback_gate"]["verified"], true);
            assert_eq!(
                group(&audit(&text)["flow"]["before"])["status"],
                "UNRESOLVED"
            );
        }
        for value in [0, 1, 8] {
            let text = service(
                false,
                &format!("method hash cookie-name RouteA {field} {value}"),
            );
            let r = run("merge", BASE, &text, None);
            assert_eq!(r["status"], "PASS", "{value}");
            assert_eq!(group(&r["flow"]["after"])[field.replace("-", "_")], value);
        }
    }
}
#[test]
fn secure_cookie_fallback_stays_conditional_on_both_transports() {
    for tls in [false, true] {
        let text = service(tls, "method insert cookie-name RouteA").replace(
            " source-address-translation",
            " fallback-persistence /Common/source_addr source-address-translation",
        );
        let r = run("merge", BASE, &text, None);
        assert_eq!(r["status"], "PASS", "{}", r["findings"]);
        let t = &r["flow"]["after"];
        assert_eq!(group(t)["status"], "CONFIGURED");
        assert_eq!(t["affinity"]["status"], "SOURCE_FALLBACK");
        assert_eq!(t["affinity"]["persistence_verified"], false);
        assert_eq!(t["member_count"], 2);
        let shadow =
            format!("ltm persistence source-addr /Common/source_addr {{ timeout 90 }}\n{text}");
        assert_eq!(
            group(&audit(&shadow)["flow"]["before"])["status"],
            "UNRESOLVED"
        );
    }
}

#[test]
fn stock_cookie_source_fallback_allows_explicit_client_ssl_only() {
    let custom = service(true, "method insert cookie-name RouteA");
    let stock = custom
        .lines()
        .skip(1)
        .collect::<Vec<_>>()
        .join("\n")
        .replace(PROFILE, "/Common/cookie")
        .replace(
            " source-address-translation",
            " fallback-persistence /Common/source_addr source-address-translation",
        );
    let r = run("merge", BASE, &stock, None);
    let t = &r["flow"]["after"];
    assert_eq!(t["affinity"]["status"], "SOURCE_FALLBACK");
    assert_eq!(t["affinity"]["persistence_verified"], false);
    assert_eq!(t["member_count"], 2);
    assert!(t.get("cookie_persistence").is_none());
    for option in ["context serverside", "context all", ""] {
        let r = audit(&stock.replace("context clientside", option));
        assert_eq!(r["flow"]["before"]["affinity"]["status"], "UNRESOLVED");
    }
}

#[test]
fn measured_hash_boundaries_do_not_normalize_ambiguous_numbers() {
    for value in [255, 256, 1024, 32767, 32768, 65535] {
        let text = service(
            true,
            &format!("method hash cookie-name PathRoute hash-offset {value} hash-length {value}"),
        );
        let r = run("merge", BASE, &text, None);
        assert_eq!(r["status"], "PASS");
        let g = group(&r["flow"]["after"]);
        assert_eq!(g["hash_offset"], value);
        assert_eq!(g["hash_length"], value);
    }
    for field in ["hash-offset 000", "hash-length 0008"] {
        let text = service(true, &format!("method hash cookie-name PathRoute {field}"));
        let r = run("merge", BASE, &text, None);
        assert_eq!(r["status"], "REVIEW");
        assert_eq!(group(&r["flow"]["after"])["status"], "UNRESOLVED");
    }
}
#[test]
fn cookie_name_scope_is_a_display_limit_not_a_device_length_claim() {
    for name in ["route/path", "shop:session"] {
        let text = service(true, &format!("method hash cookie-name {name}"));
        let r = run("merge", BASE, &text, None);
        assert_eq!(r["status"], "FAIL");
        assert!(r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "COOKIE_NAME_INVALID"
                && f["f5_reference"]["message_id"] == "01070703"));
    }
    for n in [63, 64, 127, 128, 255, 256, 257] {
        let name = "r".repeat(n);
        let text = service(true, &format!("method hash cookie-name {name}"));
        let r = run("merge", BASE, &text, None);
        let g = group(&r["flow"]["after"]);
        if n == 63 {
            assert_eq!(r["status"], "PASS");
            assert_eq!(g["cookie_name"], name);
        } else {
            assert_eq!(r["status"], "REVIEW");
            assert_eq!(g["status"], "UNRESOLVED");
            assert!(!g.to_string().contains(&name));
        }
    }
}

#[test]
fn invalid_undo_step_cannot_be_hidden_by_a_later_clean_deletion() {
    let text = service(false, "method insert cookie-name AppRoute");
    let r = run("merge", BASE, &text, None);
    let script = r["generated_rollback"]["script"].as_str().unwrap();
    for step in [
        "method passive cookie-name none",
        "method hash hash-length 65536",
        "cookie-name none",
        "mirror enabled",
        "hash-length 0008",
    ] {
        let script = format!("modify ltm persistence cookie {PROFILE} {step}\n{script}");
        let wrong = run("merge", BASE, &text, Some(&script));
        assert_ne!(wrong["rollback_gate"]["verified"], true, "{step}");
    }
}
