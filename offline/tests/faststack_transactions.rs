//! Staging, explicit submit and independent rollback checks on a renamed
//! HTTP service. A modeled inverse never implies that the appliance ran it.
use bigip_offline::verify_config;
use serde_json::Value;

const RELEASE: &str = "17.5.1.6";
const SETUP:&str="create ltm node /Common/east address 192.0.2.99
create ltm pool /Common/origin members add { /Common/east:9443 }
create ltm profile client-ssl /Common/edge defaults-from /Common/clientssl renegotiation disabled\n";
const HTTP: &str = "/Common/http { context all }";
const H2: &str = "/Common/http2 { context clientside }";
const TCP: &str = "/Common/tcp { }";
const UDP: &str = "/Common/udp { }";
const FAST: &str = "/Common/fastL4 { }";
const FRONT: &str = "/Common/edge { context clientside }";
const BACK: &str = "/Common/serverssl { context serverside }";
const UNDO: &str = "delete ltm virtual /Common/shop
delete ltm pool /Common/origin
delete ltm node /Common/east
delete ltm profile client-ssl /Common/edge\n";

fn baseline(module: &str) -> String {
    format!("sys global-settings {{ hostname service.example.invalid }}\nsys provision ltm {{ level nominal }}\nsys provision {module} {{ level nominal }}\n")
}
fn create(profiles: &str) -> String {
    format!("{SETUP}create ltm virtual /Common/shop destination /Common/198.51.100.9:9443 ip-protocol tcp pool /Common/origin profiles add {{ {profiles} }} source-address-translation {{ type automap }}\n")
}
fn replace(profiles: &str) -> String {
    format!("modify ltm virtual /Common/shop profiles replace-all-with {{ {profiles} }}\n")
}
fn normal() -> String {
    format!("{TCP} {HTTP} {H2} {FRONT} {BACK}")
}
fn verify(base: &str, change: &str, undo: Option<&str>) -> Value {
    let r = verify_config("transaction", base, change, "", RELEASE, 0, undo, true);
    assert_eq!(r["native_verified"], false);
    r
}
fn blocked<'a>(r: &'a Value, code: &str) -> &'a Value {
    assert_ne!(r["status"], "PASS");
    assert_eq!(r["rollback_gate"]["verified"], false);
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == code)
        .unwrap_or_else(|| panic!("{code} missing from {}", r["findings"]))
}
fn invalid() -> [(String, &'static str); 6] {
    let p = normal();
    [
        (
            p.replace("/Common/edge", "/Common/gone"),
            "HTTP2_CLIENT_SSL",
        ),
        (
            p.replace(FRONT, "/Common/edge { context serverside }"),
            "SSL_CONTEXT",
        ),
        (p.replace(FRONT, ""), "HTTP2_CLIENT_SSL"),
        (p.replace(HTTP, ""), "HTTP2_HTTP_REQUIRED"),
        (p.replace(TCP, UDP), "TCP_UDP_PROFILE"),
        (p.replace(TCP, &format!("{TCP} {FAST}")), "FASTL4_CONFLICT"),
    ]
}

#[test]
fn qualified_stack_reverses_listener_and_pool_before_dependencies() {
    let plain = create(&normal());
    let explicit = format!("create cli transaction\n{plain}submit cli transaction validate-only\n");
    for provision in ["asm", "apm"] {
        let base = baseline(provision);
        for cmd in [&plain, &explicit] {
            let r = verify(&base, cmd, None);
            assert_eq!(r["status"], "PASS", "{}", r["findings"]);
            assert_eq!(r["generated_rollback"]["script"], UNDO);
            assert_eq!(r["generated_rollback"]["matches_baseline"], true);
            assert_eq!(r["rollback_gate"]["verified"], true);
            let manual = verify(&base, cmd, Some(UNDO));
            assert_eq!(manual["manual_rollback"]["matches_baseline"], true);
            assert_eq!(manual["status"], "PASS");
            let wrong = format!(
                "delete ltm profile client-ssl /Common/edge\n{}",
                UNDO.lines().take(3).collect::<Vec<_>>().join("\n")
            );
            let failed = verify(&base, cmd, Some(&wrong));
            blocked(&failed, "TRANSACTION");
            assert_eq!(failed["manual_rollback"]["matches_baseline"], false);
            let incomplete = verify(
                &base,
                cmd,
                Some(&UNDO.lines().take(3).collect::<Vec<_>>().join("\n")),
            );
            blocked(&incomplete, "ROLLBACK_INCOMPLETE");
            assert_eq!(
                incomplete["manual_rollback"]["residual_objects"][0],
                "ltm profile client-ssl /Common/edge"
            );
        }
    }
}

#[test]
fn invalid_standalone_edit_cannot_be_hidden_by_removing_the_whole_service() {
    let base = baseline("asm");
    let good = create(&normal());
    for (body, code) in invalid() {
        let prefix = create(&body);
        blocked(&verify(&base, &prefix, None), code);
        let supplied = format!("{}{UNDO}", replace(&body));
        let r = verify(&base, &good, Some(&supplied));
        assert_eq!(r["forward_status"], "PASS");
        let f = blocked(&r, code);
        assert_eq!(f["phase"], "rollback");
        assert_eq!(f["line"], 1);
        assert_eq!(f["object"], "ltm virtual /Common/shop");
    }
    // A valid teardown can first detach HTTP/2 while keeping both TLS sides.
    let supplied = format!("{}{UNDO}", replace(&normal().replace(H2, "")));
    let r = verify(&base, &good, Some(&supplied));
    assert_eq!(r["status"], "PASS", "{}", r["findings"]);
    assert_eq!(r["manual_rollback"]["matches_baseline"], true);
}

#[test]
fn different_inventory_or_bad_input_is_not_an_exact_replay() {
    let base = baseline("apm");
    let fwd = create(&normal());
    for shadow in ["clientssl", "http2", "tcp"] {
        let extra =
            format!("{base}ltm profile http /Common/{shadow} {{ defaults-from /Common/http }}\n");
        blocked(&verify(&extra, &fwd, None), "HTTP_PROFILE_IDENTITY");
    }
    let existing = format!("{base}ltm node /Common/east {{ address 192.0.2.99 }}\n");
    let r = verify(&existing, &fwd, None);
    blocked(&r, "TRANSACTION");
    assert_eq!(r["staged_count"], 0);
    blocked(
        &verify(
            &base,
            &fwd.replace(HTTP, "/Common/http { context any }"),
            None,
        ),
        "PROFILE_CONTEXT",
    );
    blocked(
        &verify(
            &base,
            &fwd.replace(HTTP, "/Common/http { context all context all }"),
            None,
        ),
        "PROFILE_OPTIONS",
    );
    blocked(
        &verify(&base, &fwd.replace(TCP, &format!("{TCP} {TCP}")), None),
        "TRANSACTION",
    );
    let unsupported = verify_config("transaction", &base, &fwd, "", "17.5.1.5", 0, None, true);
    blocked(&unsupported, "RENEGOTIATION_SCOPE");
}

#[test]
fn unresolved_customer_only_profile_is_held_before_delete_and_before_restore() {
    let base = format!(
        "{}ltm profile client-ssl /Common/custom {{ defaults-from /Common/not_loaded }}\n",
        baseline("asm")
    );
    let customer="ltm virtual /Common/storefront { destination /Common/198.51.100.17:443 ip-protocol tcp profiles { /Common/tcp { } } }\n";
    let edit = |body: &str| replace(body).replace("/Common/shop", "/Common/storefront");
    let customer_base = format!("{base}{customer}");
    let change = edit(&format!("{TCP} {HTTP}"));
    let undo = edit(TCP);
    let good = verify(&customer_base, &change, Some(&undo));
    assert_eq!(good["status"], "PASS", "{}", good["findings"]);
    for (single, code) in [
        ("/Common/not_loaded { context clientside }", "UNRESOLVED"),
        ("/Common/custom { context clientside }", "SSL_INHERITANCE"),
    ] {
        let supplied = format!("{}{UNDO}", replace(single));
        let a = verify(&base, &create(&normal()), Some(&supplied));
        assert_eq!(blocked(&a, code)["phase"], "rollback");
        let supplied = format!("{}{undo}", edit(single));
        let b = verify(&customer_base, &change, Some(&supplied));
        assert_eq!(blocked(&b, code)["phase"], "rollback");
        assert_eq!(b["manual_rollback"]["matches_baseline"], true);
    }
}

fn tx_id(r: &Value, code: &str, id: &str) {
    let issue = blocked(r, code);
    assert_eq!(issue["level"], "FAIL");
    let reference = &issue["f5_reference"];
    assert_eq!(reference["mode"], "transaction");
    assert_eq!(reference["target"], RELEASE);
    assert_eq!(reference["build"], "0.0.25");
    assert_eq!(reference["message_id"], id);
}

#[test]
fn clear_transports_use_transaction_ids_with_their_own_scope() {
    for (proto,p,code,id) in [
        ("tcp",format!("{TCP} {HTTP} {H2}"),"HTTP2_CLIENT_SSL","01070734"),
        ("tcp",format!("{TCP} {FAST}"),"FASTL4_CONFLICT","01070095"),
        ("tcp",format!("{FAST} /Common/http {{ context serverside }}"),"HTTP_CONTEXT_INCOMPLETE","01070734"),
        ("tcp",format!("/Common/tcp {{ context clientside }} /Common/fastL4 {{ context serverside }} {HTTP}"),"FASTL4_SPLIT_CONTEXT","01070288"),
        ("udp",format!("{FAST} {HTTP}"),"FASTL4_CONFLICT","01070096"),
        ("udp",format!("{FAST} {UDP}"),"FASTL4_CONFLICT","01070095"),
        ("udp",format!("{UDP} {HTTP} {H2}"),"UDP_HTTP_PROFILE","01070096"),
        ("udp",format!("{UDP} /Common/oneconnect {{ context all }}"),"ONECONNECT_UDP","01070096"),
    ]{
        let commands=create(&p).lines().filter(|l|!l.starts_with("create ltm profile")).collect::<Vec<_>>().join("\n")
           .replace("ip-protocol tcp",&format!("ip-protocol {proto}"));
        let explicit=format!("create cli transaction\n{commands}\nsubmit cli transaction validate-only\n");
        for profile in ["asm","apm"] {
            let base=baseline(profile);
            for script in [&commands,&explicit] {
                tx_id(&verify(&base,script,None),code,id);
            }
        }
    }
    let base = baseline("asm");
    let minimal = verify(&base, &create(&format!("{FAST} {HTTP}")), None);
    assert_eq!(minimal["status"], "REVIEW");
    assert!(blocked(&minimal, "FASTL4_CONFLICT")["f5_reference"].is_null());
    let shadow =
        format!("{base}ltm profile http /Common/fastL4 {{ defaults-from /Common/http }}\n");
    let r = verify(&shadow, &create(&format!("{FAST} {TCP}")), None);
    assert!(blocked(&r, "FASTL4_CONFLICT")["f5_reference"].is_null());
    let r = verify(
        &base,
        &create(&format!("{FAST} {TCP} /Common/unknown {{ }}")),
        None,
    );
    assert!(blocked(&r, "FASTL4_CONFLICT")["f5_reference"].is_null());
}

#[test]
fn profile_dependency_coverage_applies_before_each_standalone_replacement() {
    let good = create(&normal());
    for (kind, opts, code) in [
        (
            "tcp",
            "defaults-from /Common/missing",
            "INTERMEDIATE_PROFILE",
        ),
        (
            "http",
            "defaults-from /Common/missing",
            "INTERMEDIATE_PROFILE",
        ),
        (
            "client-ssl",
            "defaults-from /Common/clientssl unknown-field example",
            "INTERMEDIATE_PROFILE",
        ),
        (
            "client-ssl",
            "defaults-from /Common/clientssl sni-require true",
            "SNI_REQUIRE_DEFAULT",
        ),
    ] {
        let base = format!(
            "{}ltm profile {kind} /Common/cust {{ {opts} }}\n",
            baseline("asm")
        );
        let profile = if kind == "client-ssl" {
            "/Common/cust { context clientside }"
        } else {
            "/Common/cust { context all }"
        };
        let supplied = format!("{}{UNDO}", replace(profile));
        let r = verify(&base, &good, Some(&supplied));
        assert_eq!(blocked(&r, code)["phase"], "rollback");
        // An unrelated incomplete profile must not pollute a valid path.
        let plain = format!("{}{UNDO}", replace(TCP));
        assert_eq!(verify(&base, &good, Some(&plain))["status"], "PASS");
    }
}

// Both VEs judged the net submission. Checking a prefix in isolation and
// checking a submitted transaction are two different operations.
#[test]
fn rejected_prefixes_can_be_replaced_inside_one_submission() {
    let good = normal();
    for module in ["apm", "asm"] {
        let base = baseline(module);
        for (body, code) in invalid() {
            let first = create(&body);
            let bad = verify(&base, &first, None);
            if body.contains("/Common/gone") {
                tx_id(&bad, "UNRESOLVED", "01020036");
            } else {
                tx_id(&bad, code, "01070734");
            }
            let repaired = format!("{first}{}", replace(&good));
            let reset = format!("{}{}{}", create(&good), replace(&body), replace(&good));
            let cleanup = format!("{first}{UNDO}");
            for script in [&repaired, &reset, &cleanup] {
                let explicit = format!(
                    "create cli transaction\n{script}submit cli transaction validate-only\n"
                );
                for cmd in [script, &explicit] {
                    let r = verify(&base, cmd, None);
                    assert_eq!(r["status"], "PASS", "{}", r["findings"]);
                    if script == &cleanup {
                        assert_eq!(r["rollback_gate"]["status"], "NO_CHANGE");
                        assert_eq!(r["rollback_gate"]["verified"], false);
                    } else {
                        assert_eq!(r["generated_rollback"]["script"], UNDO);
                        assert_eq!(r["rollback_gate"]["verified"], true);
                    }
                }
            }
        }
    }
}

#[test]
fn dual_tls_distinguishes_the_plain_bridge_from_rejected_http2_and_fastl4() {
    for profile in ["asm", "apm"] {
        let base = baseline(profile);
        let stock = |extra: &str| {
            create(&format!(
                "{TCP} {HTTP} /Common/clientssl {{ context clientside }} {BACK} {extra}"
            ))
            .lines()
            .filter(|l| !l.starts_with("create ltm profile"))
            .collect::<Vec<_>>()
            .join("\n")
        };
        let bridge = verify(&base, &stock(""), None);
        assert_eq!(bridge["status"], "PASS");
        assert_eq!(bridge["rollback_gate"]["verified"], true);
        let untested = verify(&base, &stock("/Common/oneconnect { context all }"), None);
        assert_eq!(untested["status"], "REVIEW");
        assert!(blocked(&untested, "TLS_TRANSPORT_CONTEXT")["f5_reference"].is_null());
        tx_id(
            &verify(&base, &stock(H2), None),
            "HTTP2_TLS_COMPATIBILITY",
            "01070734",
        );
        tx_id(
            &verify(&base, &stock(FAST), None),
            "FASTL4_CONFLICT",
            "01070734",
        );
        let udp = |extra: &str| {
            create(&format!("{UDP} {HTTP} {FRONT} {BACK} {extra}"))
                .replace("ip-protocol tcp", "ip-protocol udp")
        };
        let datagram = verify(&base, &udp(""), None);
        assert_eq!(datagram["status"], "REVIEW");
        blocked(&datagram, "UDP_HTTP_REVIEW");
        tx_id(
            &verify(&base, &udp(H2), None),
            "UDP_HTTP_PROFILE",
            "01070734",
        );
        tx_id(
            &verify(&base, &create(&format!("{FAST} {FRONT} {BACK}")), None),
            "FASTL4_TLS_BRIDGE",
            "01070734",
        );
    }
}

fn bridge_profiles(tcp: &str, http: &str) -> String {
    format!("/Common/tcp{tcp} /Common/http{http} /Common/clientssl {{ context clientside }} {BACK}")
}
fn stock(profiles: &str) -> String {
    create(profiles)
        .lines()
        .filter(|line| !line.starts_with("create ltm profile"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

#[test]
fn http_settings_braces_are_significant_only_in_the_tested_stock_bridge_scope() {
    let forms = [" { context all }", " { }", ""];
    for module in ["asm", "apm"] {
        let base = baseline(module);
        for tcp in forms {
            for http in forms {
                let script = stock(&bridge_profiles(tcp, http));
                let cookie=script.replace(" source-address-translation"," persist replace-all-with { /Common/cookie { default yes } } source-address-translation");
                for command in [script, cookie] {
                    let r = verify(&base, &command, None);
                    if http.is_empty() {
                        tx_id(&r, "TLS_TRANSPORT_CONTEXT", "01070734");
                    } else {
                        assert_eq!(r["status"], "PASS", "{}", r["findings"]);
                        assert_eq!(r["generated_rollback"]["command_count"], 3);
                        assert_eq!(r["generated_rollback"]["matches_baseline"], true);
                    }
                }
            }
        }
    }
    let ambiguous = format!(
        "{}ltm profile http /Common/http {{ defaults-from /Common/http }}\n",
        baseline("asm")
    );
    let r = verify(&ambiguous, &stock(&bridge_profiles("", "")), None);
    assert!(blocked(&r, "TLS_TRANSPORT_CONTEXT")["f5_reference"].is_null());
}

#[test]
fn bare_http_cannot_hide_behind_normalized_equivalence_on_a_standalone_inverse() {
    let base = baseline("asm");
    let forward = stock(&bridge_profiles("", " { }"));
    let bare = replace(&bridge_profiles("", ""));
    let clear = UNDO.lines().take(3).collect::<Vec<_>>().join("\n");
    let undo = format!("{bare}{clear}");
    let r = verify(&base, &forward, Some(&undo));
    let f = blocked(&r, "TLS_TRANSPORT_CONTEXT");
    assert_eq!(f["phase"], "rollback");
    assert_eq!(f["line"], 1);
    let braced = format!(
        "{}{clear}",
        replace(&bridge_profiles("", " { context all }"))
    );
    assert_eq!(verify(&base, &forward, Some(&braced))["status"], "PASS");
}
