//! Strict listener profile and TLS inheritance checks for TMOS 17.5.1.6.
//! A local PASS verifies declarations and a modeled inverse only. These
//! tests make no assumptions about ALPN, TLS handshakes or server reuse.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str =
    "sys global-settings { hostname example.invalid }\nsys provision ltm { level nominal }\n";
const RELEASE: &str = "17.5.1.6";
const HTTP: &str = "/Common/tcp { } /Common/http { context all }";
const H2: &str = "/Common/http2 { context clientside }";
const FRONT: &str = "/Common/front { context clientside }";
const BACK: &str = "/Common/serverssl { context serverside }";

fn listener(items: &str, options: &str) -> String {
    format!("ltm virtual /Common/shop {{ destination /Common/198.51.100.216:9443 ip-protocol tcp profiles {{ {items} }} {options} }}\n")
}
fn profile(name: &str, parent: &str, flags: &str) -> String {
    format!("ltm profile client-ssl /Common/{name} {{ defaults-from /Common/{parent} {flags} }}\n")
}
fn merge(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", RELEASE, 0, undo, true)
}
fn passed(r: &Value) {
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["native_verified"], false);
}
fn held(r: &Value, code: &str) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert!(
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == code),
        "{code} absent from {r}"
    );
}
#[test]
fn existing_paired_gateway_controls_remain_distinct_from_ordinary_http() {
    let vip = listener(&format!("{HTTP} {H2} {FRONT} {BACK}"), "");
    for flags in ["", "renegotiation enabled", "renegotiation disabled"] {
        let ssl = profile("front", "clientssl", flags);
        let r = merge(BASE, &format!("{ssl}{vip}"), None);
        if flags == "renegotiation disabled" {
            passed(&r);
        } else {
            held(&r, "HTTP2_TLS_COMPATIBILITY");
        }
        let ordinary = merge(BASE, &format!("{ssl}{}", vip.replace(H2, "")), None);
        passed(&ordinary);
    }
    let stock = vip.replace("/Common/front ", "/Common/clientssl ");
    held(&merge(BASE, &stock, None), "HTTP2_TLS_COMPATIBILITY");
    let controls = vip.replace(FRONT, "/Common/missing { context clientside }");
    held(&merge(BASE, &controls, None), "UNRESOLVED");
}
#[test]
fn custom_profiles_outside_the_stock_scope_stay_held() {
    for (kind, stock) in [("http2", "http2"), ("one-connect", "oneconnect")] {
        let custom =
            format!("ltm profile {kind} /Common/addon {{ defaults-from /Common/{stock} }}\n");
        let vip = listener(
            &format!("{HTTP} /Common/addon {{ context clientside }}"),
            "",
        );
        let supplied = "delete ltm virtual /Common/shop\ndelete ltm profile http2 /Common/addon\n";
        for undo in [None, Some(supplied)] {
            let r = merge(BASE, &format!("{custom}{vip}"), undo);
            held(&r, "OPAQUE");
        }
        let prior = merge(&format!("{BASE}{custom}"), &vip, None);
        assert_ne!(prior["status"], "PASS");
        assert_eq!(prior["rollback_gate"]["verified"], false);
    }
}
#[test]
fn malformed_profile_options_or_repeated_context_cannot_be_silently_normalized() {
    let ssl = profile("front", "clientssl", "renegotiation disabled");
    for options in [
        "context clientside context serverside",
        "context clientside extra option",
        "context typo",
    ] {
        let vip = listener(&format!("{HTTP} {FRONT} /Common/http2 {{ {options} }}"), "");
        let r = merge(BASE, &format!("{ssl}{vip}"), None);
        assert_ne!(r["status"], "PASS");
        assert_eq!(r["rollback_gate"]["verified"], false);
    }
}

#[test]
fn dedicated_root_settings_propagate_and_cleanup_removes_the_child_first() {
    let vip = listener(&format!("{HTTP} {H2} {FRONT} {BACK}"), "");
    let child = profile("front", "shared", "");
    let parent = profile("shared", "clientssl", "renegotiation disabled");
    let new = format!("{parent}{child}{vip}");
    let r = merge(BASE, &new, None);
    passed(&r);
    let inverse = r["generated_rollback"]["script"].as_str().unwrap();
    assert_eq!(inverse,"delete ltm virtual /Common/shop\ndelete ltm profile client-ssl /Common/front\ndelete ltm profile client-ssl /Common/shared\n");
    let wrong="delete ltm virtual /Common/shop\ndelete ltm profile client-ssl /Common/shared\ndelete ltm profile client-ssl /Common/front\n";
    assert_eq!(
        merge(BASE, &new, Some(wrong))["rollback_gate"]["verified"],
        false
    );
    let old_parent = format!("{BASE}{parent}");
    let leave_parent = merge(&old_parent, &format!("{child}{vip}"), None);
    passed(&leave_parent);
    assert!(!leave_parent["generated_rollback"]["script"]
        .as_str()
        .unwrap()
        .contains("/Common/shared"));
    passed(&merge(&format!("{old_parent}{child}"), &vip, None));
    let absent = merge(BASE, &format!("{child}{vip}"), None);
    held(&absent, "SSL_INHERITANCE");
    for flags in ["renegotiation enabled", ""] {
        let unsafe_parent = profile("shared", "clientssl", flags);
        let proposal = format!("{unsafe_parent}{child}{vip}");
        held(&merge(BASE, &proposal, None), "HTTP2_TLS_COMPATIBILITY");
        let existing = format!("{BASE}{unsafe_parent}{child}");
        held(&merge(&existing, &vip, None), "HTTP2_TLS_COMPATIBILITY");
        let edit = "ltm profile client-ssl /Common/shared { renegotiation enabled }\n";
        held(
            &merge(&format!("{BASE}{new}"), edit, None),
            "HTTP2_TLS_COMPATIBILITY",
        );
    }
}

#[test]
fn measured_http2_and_oneconnect_contexts_are_not_interchangeable() {
    let ssl = profile("front", "clientssl", "renegotiation disabled");
    for suffix in ["", BACK] {
        for h2 in [H2, "/Common/http2 { }", "/Common/http2 { context all }"] {
            let items = format!("{HTTP} {h2} {suffix}");
            let clear = listener(&items, "");
            let r = merge(BASE, &clear, None);
            held(&r, "HTTP2_CLIENT_SSL");
            assert_eq!(r["forward_status"], "FAIL");
            let secure = listener(&format!("{items} {FRONT}"), "");
            passed(&merge(BASE, &format!("{ssl}{secure}"), None));
        }
        let back = listener(
            &format!("{HTTP} {FRONT} {suffix} /Common/http2 {{ context serverside }}"),
            "",
        );
        held(
            &merge(BASE, &format!("{ssl}{back}"), None),
            "HTTP2_SERVER_ONLY",
        );
        for http in [
            "",
            "/Common/http { context clientside }",
            "/Common/http { context serverside }",
        ] {
            let partial = listener(
                &format!("/Common/tcp {{ }} {http} {FRONT} {H2} {suffix}"),
                "",
            );
            held(
                &merge(BASE, &format!("{ssl}{partial}"), None),
                "HTTP2_HTTP_REQUIRED",
            );
        }
        let gateway = listener(
            &format!("{HTTP} {FRONT} {H2} {suffix}"),
            "serverssl-use-sni enabled",
        );
        let r = merge(BASE, &format!("{ssl}{gateway}"), None);
        held(&r, "VERSION_SNI_GATEWAY");
        assert_eq!(r["forward_status"], "REVIEW");
    }
    for ctx in ["clientside", "serverside"] {
        let wrong = listener(
            &format!("{HTTP} {FRONT} {H2} /Common/oneconnect {{ context {ctx} }}"),
            "",
        );
        held(
            &merge(BASE, &format!("{ssl}{wrong}"), None),
            "ONECONNECT_CONTEXT",
        );
    }
    for items in ["/Common/tcp { }", HTTP] {
        let reuse = listener(&format!("{items} /Common/oneconnect {{ }}"), "");
        passed(&merge(BASE, &reuse, None));
    }
    let both = listener(&format!("{HTTP} {H2} {FRONT} /Common/oneconnect {{ }}"), "");
    passed(&merge(BASE, &format!("{ssl}{both}"), None));
}

#[test]
fn rejected_mrf_scalar_cannot_be_hidden_with_a_correct_listener_delete() {
    let ssl = profile("front", "clientssl", "renegotiation disabled");
    for flag in ["enabled", "disabled", "invalid"] {
        let bad = listener(
            &format!("{HTTP} {H2} {FRONT}"),
            &format!("http-mrf-routing {flag}"),
        );
        let r = merge(
            &format!("{BASE}{ssl}"),
            &bad,
            Some("delete ltm virtual /Common/shop\n"),
        );
        held(&r, "HTTP_MRF_ROUTING");
        assert_eq!(r["forward_status"], "FAIL");
        let older = verify_config(
            "merge",
            &format!("{BASE}{ssl}"),
            &bad,
            "",
            "17.5.1.5",
            0,
            None,
            true,
        );
        held(&older, "UNMODELED_FIELD");
    }
}

#[test]
fn a_profile_only_edit_or_partial_merge_still_checks_the_whole_listener() {
    let initial = profile("front", "clientssl", "renegotiation disabled");
    let vip = listener(&format!("{HTTP} {H2} {FRONT}"), "");
    let baseline = format!("{BASE}{initial}{vip}");
    let unsafe_edit = "ltm profile client-ssl /Common/front { renegotiation enabled }\n";
    held(
        &merge(&baseline, unsafe_edit, None),
        "HTTP2_TLS_COMPATIBILITY",
    );
    let tmsh = "modify ltm virtual /Common/shop profiles delete { /Common/http }\n";
    let removed = verify_config("transaction", &baseline, tmsh, "", RELEASE, 0, None, true);
    held(&removed, "HTTP2_HTTP_REQUIRED");
    let clear = listener(&format!("{HTTP} {H2}"), "");
    let prior = format!("{BASE}{clear}");
    let partial = "ltm virtual /Common/shop { source 192.0.2.0/24 }\n";
    held(&merge(&prior, partial, None), "HTTP2_CLIENT_SSL");
}

#[test]
fn http_alias_cleanup_requires_the_listener_and_children_to_be_removed_first() {
    let listener = listener("/Common/tcp { } /Common/zz_child { context all }", "");
    let parent = "ltm profile http /Common/aa_root { defaults-from /Common/http }\n";
    let child = "ltm profile http /Common/zz_child { defaults-from /Common/aa_root }\n";
    let service = format!("{parent}{child}{listener}");
    let r = merge(BASE, &service, None);
    passed(&r);
    let undo = r["generated_rollback"]["script"].as_str().unwrap();
    assert_eq!(undo,"delete ltm virtual /Common/shop\ndelete ltm profile http /Common/zz_child\ndelete ltm profile http /Common/aa_root\n");
    passed(&merge(BASE, &service, Some(undo)));
    let wrong="delete ltm virtual /Common/shop\ndelete ltm profile http /Common/aa_root\ndelete ltm profile http /Common/zz_child\n";
    let bad = merge(BASE, &service, Some(wrong));
    assert_eq!(bad["rollback_gate"]["verified"], false);
    let isolated = merge(BASE, parent, None);
    held(&isolated, "ROLLBACK_REQUIRED");
    let altered = service.replace(
        "defaults-from /Common/aa_root",
        "defaults-from /Common/aa_root proxy-type reverse",
    );
    assert_eq!(
        merge(BASE, &altered, None)["rollback_gate"]["verified"],
        false
    );
}

#[test]
fn oneconnect_scope_and_omitted_tcp_are_evaluated_separately() {
    let front = profile("front", "clientssl", "renegotiation disabled");
    let custom = listener(&format!("/Common/http {{ }} {FRONT} {H2}"), "");
    passed(&merge(BASE, &format!("{front}{custom}"), None));
    let clear = listener(&format!("/Common/http {{ }} {H2}"), "");
    held(&merge(BASE, &clear, None), "HTTP2_CLIENT_SSL");
    for contexts in ["clientside", "serverside"] {
        let one = format!("/Common/oneconnect {{ context {contexts} }}");
        for options in ["", FRONT] {
            let vip = listener(&format!("{HTTP} {one} {options}"), "");
            let r = merge(&format!("{BASE}{front}"), &vip, None);
            held(&r, "ONECONNECT_CONTEXT");
            assert!(r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "ONECONNECT_CONTEXT"
                    && f["f5_reference"]["message_id"] == "01070288"));
        }
    }
}

#[test]
fn fastl4_with_only_http_does_not_claim_evidence_of_rejection() {
    let fast = "/Common/fastL4 { } /Common/http { context all }";
    let simple = merge(BASE, &listener(fast, ""), None);
    held(&simple, "FASTL4_CONFLICT");
    let note = |r: &Value| {
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["code"] == "FASTL4_CONFLICT")
            .unwrap()["f5_reference"]["message_id"]
            .clone()
    };
    assert!(note(&simple).is_null());
    let h2 = merge(BASE, &listener(&format!("{fast} {H2}"), ""), None);
    held(&h2, "FASTL4_CONFLICT");
    assert_eq!(note(&h2), "01070095");
    let front = profile("front", "clientssl", "renegotiation disabled");
    let tls = merge(
        &format!("{BASE}{front}"),
        &listener(&format!("{fast} {FRONT}"), ""),
        None,
    );
    held(&tls, "FASTL4_CONFLICT");
    assert_eq!(note(&tls), "01070734");
}

#[test]
fn a_custom_http_profile_must_not_masquerade_as_a_stock_profile() {
    for name in ["http2", "oneconnect", "httprouter"] {
        let baseline = format!(
            "{BASE}ltm profile http /Common/{name} {{ defaults-from /Common/http }}\n{}",
            profile("front", "clientssl", "renegotiation disabled")
        );
        let vip = listener(
            &format!("{HTTP} {FRONT} /Common/{name} {{ context all }}"),
            "",
        );
        held(&merge(&baseline, &vip, None), "HTTP_PROFILE_IDENTITY");
    }
}

#[test]
fn repeated_and_missing_parents_do_not_generate_derived_tls_deletes() {
    let child = profile("front", "shared", "");
    let vip = listener(&format!("{HTTP} {FRONT} {H2}"), "");
    let duplicate = profile(
        "shared",
        "clientssl",
        "renegotiation enabled renegotiation disabled",
    );
    for bad in [format!("{duplicate}{child}{vip}"), format!("{child}{vip}")] {
        assert_eq!(merge(BASE, &bad, None)["rollback_gate"]["verified"], false);
    }
}

#[test]
fn explicit_http_router_is_distinct_from_the_unsupported_virtual_property() {
    let router = "/Common/httprouter { context all }";
    let parent = profile("front", "clientssl", "renegotiation disabled");
    let alias = "ltm profile http /Common/portal { defaults-from /Common/http }\n";
    let plain = listener(&format!("{HTTP} {router}"), "");
    passed(&merge(BASE, &plain, None));
    for side in ["clientside", "serverside"] {
        let one = format!("/Common/httprouter {{ context {side} }}");
        let bad = listener(&format!("{HTTP} {FRONT} {H2} {one}"), "");
        held(
            &merge(BASE, &format!("{parent}{bad}"), None),
            "HTTP_ROUTER_CONTEXT",
        );
    }
    let router_h2 = listener(&format!("{HTTP} {FRONT} {H2} {router}"), "");
    passed(&merge(BASE, &format!("{parent}{router_h2}"), None));
    let both = router_h2.replace("http2 { context clientside }", "http2 { context all }");
    held(
        &merge(BASE, &format!("{parent}{both}"), None),
        "HTTP_ROUTER_HTTP2",
    );
    let direct = both.replace(router, "");
    passed(&merge(BASE, &format!("{parent}{direct}"), None));
    let custom = direct.replace("/Common/http ", "/Common/portal ");
    passed(&merge(BASE, &format!("{parent}{alias}{custom}"), None));
    let custom_bad = both.replace("/Common/http ", "/Common/portal ");
    held(
        &merge(BASE, &format!("{parent}{alias}{custom_bad}"), None),
        "HTTP_ROUTER_HTTP2",
    );
    for variant in ["", H2] {
        let mixed = listener(
            &format!("{HTTP} {FRONT} {variant} {router} /Common/oneconnect {{ }}"),
            "",
        );
        held(
            &merge(BASE, &format!("{parent}{mixed}"), None),
            "HTTP_ROUTER_ONECONNECT",
        );
    }
    let implicit = plain.replace(router, "/Common/httprouter { }");
    held(&merge(BASE, &implicit, None), "HTTP_ROUTER_SCOPE");
    let older = verify_config("merge", BASE, &plain, "", "17.5.1.5", 0, None, true);
    held(&older, "UNRESOLVED");
}

#[test]
fn both_http2_sides_without_router_retain_the_upstream_sni_warning() {
    let front = profile("front", "clientssl", "renegotiation disabled");
    for extra in ["/Common/http2 { context all }", "/Common/http2 { }"] {
        let change = listener(
            &format!("{HTTP} {FRONT} {BACK} {extra}"),
            "serverssl-use-sni enabled",
        );
        let r = merge(BASE, &format!("{front}{change}"), None);
        held(&r, "VERSION_SNI_GATEWAY");
        assert_eq!(r["forward_status"], "REVIEW");
    }
}

#[test]
fn transport_only_controls_distinguish_a_tls_bridge_from_clear_oneconnect() {
    let front = profile("front", "clientssl", "renegotiation disabled");
    let reuse = "/Common/oneconnect { context all }";
    let udp = |items: &str| {
        listener(&format!("/Common/udp {{ }} {items}"), "")
            .replace("ip-protocol tcp", "ip-protocol udp")
    };
    let fast = |items: &str| listener(&format!("/Common/fastL4 {{ }} {items}"), "");
    let baseline = format!("{BASE}{front}");
    passed(&merge(BASE, &udp(""), None));
    passed(&merge(BASE, &fast(""), None));
    let clear = merge(BASE, &udp(reuse), None);
    held(&clear, "ONECONNECT_UDP");
    assert_eq!(clear["forward_status"], "FAIL");
    for option in ["", reuse] {
        let stack = format!("{FRONT} {BACK} {option}");
        let r = merge(&baseline, &udp(&stack), None);
        held(&r, "UDP_SERVERSSL_REVIEW");
        assert_eq!(r["forward_status"], "REVIEW");
        held(&merge(&baseline, &fast(&stack), None), "FASTL4_TLS_BRIDGE");
    }
    for h2 in [H2, "/Common/http2 { context all }"] {
        for tls in [String::new(), format!("{FRONT} {BACK}")] {
            let stack = format!("{tls} {h2}");
            held(&merge(&baseline, &udp(&stack), None), "HTTP2_UDP");
            let code = if tls.is_empty() {
                "FASTL4_HTTP_STACK"
            } else {
                "FASTL4_TLS_BRIDGE"
            };
            held(&merge(&baseline, &fast(&stack), None), code);
        }
    }
    for side in ["clientside", "serverside"] {
        let side_only = listener(
            &format!("/Common/tcp {{ }} /Common/oneconnect {{ context {side} }}"),
            "",
        );
        let r = merge(BASE, &side_only, None);
        held(&r, "ONECONNECT_CONTEXT");
        assert_eq!(r["forward_status"], "FAIL");
    }
}

#[test]
fn inherited_http_and_tls_recover_child_first_in_either_declaration_order() {
    let parent = "ltm profile http /Common/root { defaults-from /Common/http }\n";
    let child = "ltm profile http /Common/leaf { defaults-from /Common/root }\n";
    let ssl = profile("front", "clientssl", "renegotiation disabled");
    let vip = listener(
        &format!("/Common/tcp {{ }} /Common/leaf {{ context all }} {FRONT} {BACK} {H2}"),
        "",
    );
    let mut previous = None;
    for chain in [format!("{parent}{child}"), format!("{child}{parent}")] {
        let r = merge(BASE, &format!("{chain}{ssl}{vip}"), None);
        passed(&r);
        let script = r["generated_rollback"]["script"].as_str().unwrap();
        assert!(script.find("/Common/leaf").unwrap() < script.find("/Common/root").unwrap());
        if let Some(earlier) = previous {
            assert_eq!(script, earlier)
        }
        previous = Some(script.to_string());
        let clear = vip.replace(FRONT, "").replace(BACK, "");
        let r = merge(BASE, &format!("{chain}{clear}"), None);
        held(&r, "HTTP2_CLIENT_SSL");
        assert_eq!(r["forward_status"], "FAIL");
    }
}
