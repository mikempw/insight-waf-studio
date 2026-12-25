//! Synthetic graph and requests only. A literal pool choice cannot prove
//! Tcl compilation, event invocation, connections or native recovery.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::{json, Value};

const BASE: &str = "sys provision ltm { level nominal }\n";
const HEAD:&str="ltm node /Common/origin { address 198.51.100.19 }
ltm node /Common/offer { address 198.51.100.20 }
ltm pool /Common/standard { members { /Common/origin:8181 { address 198.51.100.19 } } monitor /Common/http }
ltm pool /Common/special { members { /Common/offer:9181 { address 198.51.100.20 } } monitor /Common/http }
";
const VIP:&str="ltm virtual /Common/site { destination /Common/192.0.2.45:8443 ip-protocol tcp pool /Common/standard profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } } rules { /Common/pick } }\n";
const UNDO: &str = "delete ltm virtual /Common/site
delete ltm rule /Common/pick
delete ltm pool /Common/special
delete ltm pool /Common/standard
delete ltm node /Common/offer
delete ltm node /Common/origin";
const ALWAYS: &str = "pool /Common/special";
const PATH: &str = "if { [HTTP::path] starts_with \"/products\" } { pool /Common/special }";
const HOST: &str = "if { [HTTP::host] eq \"outlet.example.invalid\" } { pool /Common/special }";
const HOSTNAME: &str = "outlet.example.invalid";
const URI: &str = "/products/parts?coupon=private";
fn text(event: &str, command: &str) -> String {
    format!("{HEAD}ltm rule /Common/pick {{\n    when {event} {{ {command} }}\n}}\n{VIP}")
}
fn inspect(base: &str, change: &str, undo: Option<&str>, host: &str, uri: &str) -> Value {
    let req=json!({"protocol":"tcp","source":"203.0.113.75","destination":"192.0.2.45","port":8443,"hostname":host,"uri":uri}).to_string();
    let result = verify_with_flow(
        "merge",
        base,
        change,
        "",
        "17.5.1.6",
        0,
        undo,
        true,
        Some(&req),
    );
    assert_ne!(result["status"], "PASS", "{}", result["findings"]);
    assert_eq!(result["native_verified"], false);
    assert_eq!(result["rollback_gate"]["verified"], false);
    result
}
fn after(change: &str, host: &str, uri: &str) -> Value {
    let result = inspect(BASE, change, None, host, uri);
    let t = &result["flow"]["after"];
    assert_eq!(result["status"], "REVIEW", "{}", result["findings"]);
    assert_eq!(result["flow"]["review"], true);
    let d = &t["irule"];
    for flag in [
        "executed",
        "compiled",
        "native_verified",
        "traffic_verified",
    ] {
        assert_eq!(d[flag], false, "{t}");
    }
    for value in [HOSTNAME, "/products", "private", "HTTP::path"] {
        assert!(!d.to_string().contains(value));
    }
    t.clone()
}
fn unresolved(change: &str, host: &str, uri: &str) {
    let t = after(change, host, uri);
    assert_eq!(t["irule"]["status"], "UNRESOLVED", "{t}");
    for field in ["candidate_pool", "event", "condition", "matched"] {
        assert!(t["irule"][field].is_null());
    }
    assert!(t["pool"].is_null() && t["members"].as_array().unwrap().is_empty());
    assert!(t.get("priority").is_none());
}

#[test]
fn isolated_literal_services_need_every_removal_and_keep_runtime_unverified() {
    for module in ["asm", "apm"] {
        let base = format!("sys global-settings {{ hostname lab.example.invalid }}\nsys provision {module} {{ level nominal }}\n{BASE}");
        for (event, body) in [
            ("CLIENT_ACCEPTED", ALWAYS),
            ("HTTP_REQUEST", ALWAYS),
            ("HTTP_REQUEST", PATH),
            ("HTTP_REQUEST", HOST),
        ] {
            let change = text(event, body);
            let run = |undo: Option<&str>| {
                verify_config("merge", &base, &change, "", "17.5.1.6", 0, undo, true)
            };
            let tx = run(None);
            assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
            assert_eq!(tx["native_verified"], false);
            assert_eq!(tx["generated_rollback"]["script"], format!("{UNDO}\n"));
            assert_eq!(tx["generated_rollback"]["matches_baseline"], true);
            assert_eq!(tx["generated_rollback"]["native_verified"], false);
            let manual = run(Some(UNDO));
            assert_eq!(manual["status"], "PASS");
            assert_eq!(manual["manual_rollback"]["matches_baseline"], true);
            assert_eq!(manual["rollback_gate"]["verified"], true);
            for i in 0..6 {
                let mut lines: Vec<_> = UNDO.lines().collect();
                lines.remove(i);
                let bad = run(Some(&lines.join("\n")));
                assert_eq!(bad["status"], "FAIL");
                assert_eq!(bad["rollback_gate"]["verified"], false);
                assert_eq!(bad["manual_rollback"]["matches_baseline"], false);
            }
            for i in [0, 1] {
                let mut lines: Vec<_> = UNDO.lines().collect();
                lines.swap(i, i + 1);
                let bad = run(Some(&lines.join("\n")));
                assert_eq!(bad["status"], "FAIL");
                assert_eq!(bad["manual_rollback"]["steps"][i]["status"], "FAILED");
            }
            let query = json!({"protocol":"tcp","source":"203.0.113.75","destination":"192.0.2.45","port":8443,"hostname":HOSTNAME,"uri":URI});
            let traced = verify_with_flow(
                "merge",
                &base,
                &change,
                "",
                "17.5.1.6",
                0,
                Some(UNDO),
                true,
                Some(&query.to_string()),
            );
            assert_eq!(traced["status"], "REVIEW");
            assert_eq!(traced["native_verified"], false);
            assert_eq!(traced["rollback_gate"]["verified"], true);
            assert_eq!(traced["flow"]["review"], true);
            assert_eq!(traced["flow"]["after"]["irule"]["executed"], false);
        }
    }
}

#[test]
fn stale_inventory_detached_references_and_unsupported_tcl_stay_held() {
    let base = format!("sys global-settings {{ hostname lab.example.invalid }}\nsys provision asm {{ level nominal }}\n{BASE}");
    let change = text("HTTP_REQUEST", PATH);
    let held = |base: &str, change: &str, version: &str| {
        let tx = verify_config("merge", base, change, "", version, 0, Some(UNDO), true);
        assert_ne!(tx["status"], "PASS", "{change}");
        assert_eq!(tx["rollback_gate"]["verified"], false);
    };
    held(&base, &change, "17.5.1.5");
    held(&format!("{base}{HEAD}"), &change, "17.5.1.6");
    held(
        &format!("{base}{HEAD}"),
        change.strip_prefix(HEAD).unwrap(),
        "17.5.1.6",
    );
    for variant in [
        change.replace("rules { /Common/pick }", ""),
        change.replace(
            "rules { /Common/pick }",
            "rules { /Common/pick /Common/pick }",
        ),
        change.replace("pool /Common/standard profiles", "profiles"),
        change.replace("/Common/http { }", ""),
        change.replace("address 198.51.100.20 } }", "address 198.51.100.21 } }"),
        text("HTTP_REQUEST", "pool $selected"),
        text("HTTP_REQUEST", "pool /Common/special ; return"),
        text("HTTP_REQUEST", "pool /Common/missing"),
        text("HTTP_RESPONSE", ALWAYS),
    ] {
        held(&base, &variant, "17.5.1.6");
    }
}

#[test]
fn all_four_literal_forms_use_selected_pool_members_not_the_listener_default() {
    for (event, body, condition) in [
        ("CLIENT_ACCEPTED", ALWAYS, "ALWAYS"),
        ("HTTP_REQUEST", ALWAYS, "ALWAYS"),
        ("HTTP_REQUEST", PATH, "PATH_PREFIX"),
        ("HTTP_REQUEST", HOST, "HOST_EQUALS"),
    ] {
        let change = text(event, body);
        let t = after(&change, HOSTNAME, URI);
        let route = &t["irule"];
        assert_eq!(route["status"], "SELECTED");
        assert_eq!(route["event"], event);
        assert_eq!(route["condition"], condition);
        assert_eq!(route["matched"], true);
        assert_eq!(route["client_ssl"], true);
        assert_eq!(route["candidate_pool"], "/Common/special");
        assert_eq!(t["default_pool"], "/Common/standard");
        assert_eq!(t["pool"], route["candidate_pool"]);
        assert_eq!(t["members"][0]["address"], "198.51.100.20");
        assert_eq!(t["members"][0]["port"], 9181);
        assert_eq!(t["priority"]["active_count"], 1);
        assert_eq!(
            after(
                &change.replace("pool /Common/standard profiles", "profiles"),
                HOSTNAME,
                URI
            )["pool"],
            "/Common/special"
        );
        let disabled = change.replace(
            "/Common/offer:9181 { address",
            "/Common/offer:9181 { session user-disabled address",
        );
        let t = after(&disabled, HOSTNAME, URI);
        assert_eq!(t["members"][0]["admin_disabled"], true);
        assert_eq!(t["priority"]["active_count"], 0);
        assert_eq!(t["outcome"], "NO_CANDIDATES");
    }
}
#[test]
fn conditional_misses_require_real_defaults_and_complete_requests() {
    for (body, host, uri) in [
        (PATH, HOSTNAME, "/Products"),
        (PATH, HOSTNAME, "/elsewhere?q=/products"),
        (HOST, "Outlet.example.invalid", URI),
    ] {
        let change = text("HTTP_REQUEST", body);
        let t = after(&change, host, uri);
        assert_eq!(t["irule"]["status"], "FALLTHROUGH");
        assert_eq!(t["irule"]["matched"], false);
        assert_eq!(t["pool"], "/Common/standard");
        assert_eq!(t["members"][0]["port"], 8181);
        unresolved(
            &change.replace("pool /Common/standard profiles", "profiles"),
            host,
            uri,
        );
        unresolved(
            &change.replace("/Common/special }", "/Common/missing }"),
            host,
            uri,
        );
    }
    for uri in [
        "",
        "/products%2Ffoo",
        "/products/../x",
        "//products",
        "/products\\a",
    ] {
        unresolved(&text("HTTP_REQUEST", PATH), HOSTNAME, uri);
    }
    unresolved(&text("HTTP_REQUEST", HOST), "", URI);
}

#[test]
fn no_matching_through_extra_tcl_tokens_or_lost_command_boundaries() {
    let change = text("HTTP_REQUEST", PATH);
    for other in [
        change.replace("when ", "# prefix\n    when "),
        change.replace("    when", "\twhen"),
        change.replace("pool /Common/special } }", "pool\n/Common/special } }"),
        change.replace(
            "pool /Common/special } }",
            "pool /Common/special; return } }",
        ),
        change.replace("pool /Common/special } }", "pool $dynamic } }"),
        change.replace("HTTP_REQUEST {", "HTTP_REQUEST priority 45 {"),
        change.replace("HTTP_REQUEST {", "HTTP_RESPONSE {"),
        change.replace("HTTP::path", "HTTP::uri"),
        change.replace("starts_with", "eq"),
        change.replace("/products", "/../products"),
        change.replace("/products", "/$dynamic"),
        change.replace(
            "rules { /Common/pick }",
            "rules { /Common/pick /Common/pick }",
        ),
        change.replace("rules { /Common/pick }", "rules { /Common/missing }"),
        change.replace("monitor /Common/http", "monitor /Common/absent"),
    ] {
        assert_ne!(other, change);
        unresolved(&other, HOSTNAME, URI);
    }
    let changed = inspect(
        &change,
        &change.replace("    when", "\twhen"),
        None,
        HOSTNAME,
        URI,
    );
    assert_eq!(changed["flow"]["before"]["irule"]["status"], "SELECTED");
    assert_eq!(changed["flow"]["after"]["irule"]["status"], "UNRESOLVED");
    assert!(changed["flow"]["changed_fields"]
        .as_array()
        .unwrap()
        .contains(&json!("irule")));
}

#[test]
fn http_attachment_is_needed_only_by_the_http_event() {
    let plain = |event: &str| text(event, ALWAYS).replace(" /Common/http { }", "");
    let t = after(&plain("CLIENT_ACCEPTED"), "", "");
    assert_eq!(t["irule"]["status"], "SELECTED");
    unresolved(&plain("HTTP_REQUEST"), HOSTNAME, URI);
    let absent = text("HTTP_REQUEST", HOST).replace(" rules { /Common/pick }", "");
    let detached = inspect(BASE, &absent, None, HOSTNAME, URI);
    assert!(detached["flow"]["after"].get("irule").is_none());
    assert_eq!(detached["flow"]["after"]["pool"], "/Common/standard");
}

#[test]
fn remove_listener_then_rule_then_pool_even_when_predicate_misses() {
    for (event, cmd) in [
        ("HTTP_REQUEST", HOST),
        ("HTTP_REQUEST", PATH),
        ("CLIENT_ACCEPTED", ALWAYS),
    ] {
        let change = text(event, cmd);
        let correct = inspect(BASE, &change, Some(UNDO), "other.example.invalid", "/other");
        assert_eq!(
            correct["manual_rollback"]["matches_baseline"], true,
            "{}",
            correct["findings"]
        );
        assert_eq!(correct["manual_rollback"]["status"], "REVIEW");
        assert_eq!(correct["flow"]["rollback"]["matches_modeled_path"], true);
        for i in [1, 2, 3] {
            let mut lines = UNDO.lines().collect::<Vec<_>>();
            let first = lines.remove(i);
            lines.insert(0, first);
            let wrong = inspect(
                BASE,
                &change,
                Some(&lines.join("\n")),
                "other.example.invalid",
                "/other",
            );
            assert_eq!(wrong["manual_rollback"]["matches_baseline"], false);
            assert_eq!(wrong["manual_rollback"]["steps"][0]["status"], "FAILED");
        }
        for i in 0..UNDO.lines().count() {
            let mut lines = UNDO.lines().collect::<Vec<_>>();
            lines.remove(i);
            let wrong = inspect(BASE, &change, Some(&lines.join("\n")), HOSTNAME, URI);
            assert_eq!(wrong["manual_rollback"]["matches_baseline"], false);
        }
    }
}

#[test]
fn static_removal_does_not_clear_detachment_transport_or_missing_default() {
    let base = format!("sys global-settings {{ hostname lab.example.invalid }}\nsys provision asm {{ level nominal }}\n{BASE}");
    let plain = text("HTTP_REQUEST", PATH).replace(" /Common/clientssl { context clientside }", "");
    let tcp = text("CLIENT_ACCEPTED", ALWAYS).replace(
        " /Common/http { } /Common/clientssl { context clientside }",
        "",
    );
    for (change, risk) in [
        (
            plain.replace(" rules { /Common/pick }", ""),
            "IRULE_DETACHED",
        ),
        (
            plain.replace(" pool /Common/standard profiles", " profiles"),
            "IRULE_FALLBACK",
        ),
        (
            tcp.replace("ip-protocol tcp", "ip-protocol udp")
                .replace("/Common/tcp", "/Common/udp"),
            "IRULE_TRANSPORT",
        ),
        (
            tcp.replace("/Common/tcp", "/Common/fastL4"),
            "IRULE_TRANSPORT",
        ),
    ] {
        for script in [None, Some(UNDO)] {
            let tx = verify_config("merge", &base, &change, "", "17.5.1.6", 0, script, true);
            assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
            assert_eq!(tx["rollback_gate"]["verified"], true);
            assert_eq!(tx["change_report"]["decision"], "BLOCK");
            assert_eq!(tx["change_report"]["factors"][0]["code"], risk);
            assert_eq!(tx["native_verified"], false);
        }
        for unsafe_change in [
            change.replace("pool /Common/special }", "pool /Common/absent }"),
            change.replace("pool /Common/special }", "pool $chosen }"),
            change.replace("pool /Common/special }", "pool /Common/special ; return }"),
        ] {
            assert_ne!(change, unsafe_change);
            let tx = verify_config(
                "merge",
                &base,
                &unsafe_change,
                "",
                "17.5.1.6",
                0,
                None,
                true,
            );
            assert_ne!(tx["status"], "PASS");
            assert_ne!(tx["rollback_gate"]["verified"], true);
        }
    }
}

fn held_listener(event: &str, command: &str, duplicate: bool) -> String {
    let plain = text(event, command)
        .replace(" /Common/clientssl { context clientside }", "")
        .replace(":8443 ", ":80 ")
        .replace(":8181 ", ":8080 ")
        .replace(":9181 ", ":8080 ");
    if duplicate {
        plain.replace(
            "rules { /Common/pick }",
            "rules { /Common/pick /Common/pick }",
        )
    } else {
        plain.replace("/Common/tcp", "/Common/fastL4")
    }
}

#[test]
fn duplicate_attachment_and_fastl4_http_removal_preserve_traffic_block() {
    for (event, command) in [
        ("CLIENT_ACCEPTED", ALWAYS),
        ("HTTP_REQUEST", ALWAYS),
        ("HTTP_REQUEST", PATH),
        ("HTTP_REQUEST", HOST),
    ] {
        for (duplicate, code) in [(true, "DUPLICATE_REF"), (false, "FASTL4_CONFLICT")] {
            let change = held_listener(event, command, duplicate);
            for module in ["asm", "apm"] {
                let base = format!("sys global-settings {{ hostname example.invalid }}\nsys provision {module} {{ level nominal }}\n{BASE}");
                let check = |undo: Option<&str>| {
                    verify_config("merge", &base, &change, "", "17.5.1.6", 0, undo, true)
                };
                let generated = check(None);
                assert_eq!(
                    generated["generated_rollback"]["script"],
                    format!("{UNDO}\n"),
                    "{}",
                    generated["findings"]
                );
                let supplied = check(Some(UNDO));
                assert_eq!(supplied["manual_rollback"]["matches_baseline"], true);
                for tx in [&generated, &supplied] {
                    assert_eq!(tx["status"], "PASS");
                    assert_eq!(tx["rollback_gate"]["verified"], true);
                    assert_eq!(tx["native_verified"], false);
                    assert_eq!(tx["change_report"]["decision"], "BLOCK");
                    assert_eq!(tx["change_report"]["factors"][0]["code"], code);
                    assert_eq!(tx["change_report"]["factors"][0]["points"], 80);
                }
                for index in 0..6 {
                    let mut lines: Vec<_> = UNDO.lines().collect();
                    lines.remove(index);
                    let missing = check(Some(&lines.join("\n")));
                    assert_eq!(missing["status"], "FAIL");
                    assert_eq!(missing["rollback_gate"]["verified"], false);
                }
                for (owner, dependency) in [(0, 1), (0, 3), (1, 2), (2, 4), (3, 5)] {
                    let mut lines: Vec<_> = UNDO.lines().collect();
                    lines.swap(owner, dependency);
                    let early = check(Some(&lines.join("\n")));
                    assert_eq!(early["manual_rollback"]["steps"][owner]["status"], "FAILED");
                    assert_eq!(early["rollback_gate"]["verified"], false);
                }
                let request = json!({"protocol":"tcp", "source":"203.0.113.75", "destination":"192.0.2.45", "port":80, "hostname":HOSTNAME, "uri":URI});
                let traced = verify_with_flow(
                    "merge",
                    &base,
                    &change,
                    "",
                    "17.5.1.6",
                    0,
                    None,
                    true,
                    Some(&request.to_string()),
                );
                assert_eq!(traced["flow"]["review"], true);
                assert_eq!(traced["change_report"]["decision"], "BLOCK");
                let trace = &traced["flow"]["after"]["irule"];
                assert_eq!(trace["status"], "UNRESOLVED");
                assert!(trace["candidate_pool"].is_null());
                for flag in [
                    "compiled",
                    "executed",
                    "native_verified",
                    "traffic_verified",
                ] {
                    assert_eq!(trace[flag], false);
                }
            }
        }
    }
}

#[test]
fn exceptional_listener_scope_is_not_transferable_to_other_rules_or_profiles() {
    let base = format!("sys global-settings {{ hostname example.invalid }}\nsys provision asm {{ level nominal }}\n{BASE}");
    let held = |inventory: &str, change: &str, version: &str| {
        let tx = verify_config("merge", inventory, change, "", version, 0, None, true);
        assert_ne!(tx["status"], "PASS", "{change}");
        assert_ne!(tx["rollback_gate"]["verified"], true);
    };
    for duplicate in [false, true] {
        let change = held_listener("HTTP_REQUEST", PATH, duplicate);
        held(&base, &change, "17.5.1.5");
        let (head, tail) = change.split_once("ltm rule ").unwrap();
        held(
            &format!("{base}{head}"),
            &format!("ltm rule {tail}"),
            "17.5.1.6",
        );
        for other in [
            change.replace("pool /Common/special }", "pool $target }"),
            change.replace("pool /Common/special }", "pool /Common/special; return }"),
            change.replace("pool /Common/special }", "pool /Common/standard }"),
            change.replace("pool /Common/standard profiles", "profiles"),
            change.replace("HTTP_REQUEST", "HTTP_RESPONSE"),
            change.replace("starts_with", "contains"),
            change.replace(":8080 ", ":9090 "),
            change.replace(":80 ", ":443 "),
            change.replace("ip-protocol tcp", "ip-protocol udp"),
            change.replace("/Common/http { }", "/Common/http { context clientside }"),
            change.replace(
                "/Common/http { }",
                "/Common/http { } /Common/clientssl { context clientside }",
            ),
            change.replace("rules { ", "rules { /Common/other "),
            change.replace("rules { ", "rules { /Common/pick "),
        ] {
            assert_ne!(other, change);
            held(&base, &other, "17.5.1.6");
        }
    }
}
