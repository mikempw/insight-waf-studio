//! Configured source masks tell us nothing about existing persistence
//! records. Keep both members in all eligible configured traces.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};
const VERSION: &str = "17.5.1.6";
const BASE: &str = "sys global-settings { hostname lab.example.invalid }\n";
const SOURCE: &str = "/Common/affinity_a";
const PROFILE: &str = "ltm persistence source-addr /Common/affinity_a { defaults-from /Common/source_addr mask 255.255.255.0 timeout 180 }\n";
const SERVICE: &str = "ltm node /Common/one { address 192.0.2.1 }
ltm node /Common/two { address 192.0.2.2 }
ltm pool /Common/site { members { /Common/one:8080 { address 192.0.2.1 } /Common/two:8080 { address 192.0.2.2 } } monitor /Common/http load-balancing-mode round-robin }
ltm virtual /Common/demo { destination /Common/198.51.100.22:7777 ip-protocol tcp pool /Common/site profiles { /Common/tcp { } /Common/http { } } persist { /Common/affinity_a { default yes } } source-address-translation { type automap } }
";
fn run(base: &str, text: &str, source: &str, undo: Option<&str>) -> Value {
    let q = json!({"source":source,"destination":"198.51.100.22","port":7777,"protocol":"tcp"});
    verify_with_flow(
        if text.is_empty() { "audit" } else { "merge" },
        base,
        text,
        "",
        VERSION,
        0,
        undo,
        true,
        Some(&q.to_string()),
    )
}
fn group(trace: &Value) -> &Value {
    let g = &trace["source_group"];
    assert!(g["reason"].as_str().is_some_and(|s| !s.is_empty()), "{g}");
    for k in [
        "native_verified",
        "traffic_verified",
        "persistence_verified",
    ] {
        assert_eq!(g[k], false);
    }
    if g["status"] == "UNRESOLVED" {
        for k in ["role", "profile", "timeout", "network", "mask", "prefix"] {
            assert!(g[k].is_null(), "{g}");
        }
    }
    g
}
#[test]
fn configured_groups_keep_all_members_without_selecting_a_backend() {
    for service in [SERVICE.to_owned(), SERVICE.replace(" /Common/http { }", "")] {
        for (mask, prefix, network) in [
            ("255.255.255.255", 32, "203.0.113.91"),
            ("255.255.255.254", 31, "203.0.113.90"),
            ("255.255.255.192", 26, "203.0.113.64"),
            ("255.255.255.128", 25, "203.0.113.0"),
            ("255.255.255.0", 24, "203.0.113.0"),
            ("255.255.0.0", 16, "203.0.0.0"),
        ] {
            let proposal = PROFILE.replace("255.255.255.0", mask) + &service;
            let r = run(BASE, &proposal, "203.0.113.91", None);
            assert_eq!(r["status"], "PASS", "{mask}: {}", r["findings"]);
            assert_eq!(r["native_verified"], false);
            assert_eq!(r["flow"]["review"], true);
            let t = &r["flow"]["after"];
            let g = group(t);
            assert_eq!(g["status"], "GROUPED");
            assert_eq!(g["role"], "PRIMARY");
            assert_eq!(g["profile"], SOURCE);
            assert_eq!(g["timeout"], 180);
            assert_eq!(g["mask"], mask);
            assert_eq!(g["prefix"], prefix);
            assert_eq!(g["network"], network);
            assert_eq!(t["member_count"], 2);
            let other = run(BASE, &proposal, "203.0.113.11", None);
            let u = &other["flow"]["after"];
            assert_eq!(t["members"], u["members"]);
            assert_eq!(g["network"] == group(u)["network"], prefix <= 25);
            assert_eq!(r["rollback_gate"]["verified"], true);
            assert!(r["flow"]["rollback"]["trace"].get("source_group").is_none());
        }
    }
}
#[test]
fn partial_profile_edit_and_undo_compare_the_effective_network() {
    let base = format!("{PROFILE}{SERVICE}");
    for field in ["mask 255.255.255.192", "timeout 60"] {
        let delta = format!("ltm persistence source-addr {SOURCE} {{ {field} }}");
        let r = run(&base, &delta, "203.0.113.91", None);
        assert_eq!(r["status"], "PASS");
        let f = &r["flow"];
        assert_eq!(f["changed_fields"], json!(["source_group"]));
        assert_eq!(group(&f["before"]), group(&f["rollback"]["trace"]));
        assert_ne!(group(&f["before"]), group(&f["after"]));
        assert_eq!(f["before"]["members"], f["after"]["members"]);
        assert_eq!(f["rollback"]["matches_modeled_path"], true);
        let wrong = format!("modify ltm persistence source-addr {SOURCE} mask 255.255.0.0");
        let bad = run(&base, &delta, "203.0.113.91", Some(&wrong));
        assert_ne!(bad["rollback_gate"]["verified"], true);
    }
}
#[test]
fn explicit_cookie_fallback_is_only_a_hypothetical_group() {
    let service = SERVICE.replace(
        "/Common/affinity_a { default yes } }",
        "/Common/cookie { default yes } } fallback-persistence /Common/affinity_a",
    );
    for main in ["/Common/cookie", "/Common/derived_cookie"] {
        let mut base = format!("{PROFILE}{}", service.replace("/Common/cookie", main));
        if main != "/Common/cookie" {
            base.push_str(
                "ltm persistence cookie /Common/derived_cookie { defaults-from /Common/cookie }\n",
            );
        }
        let r = run(&base, "", "203.0.113.91", None);
        let t = &r["flow"]["before"];
        assert_eq!(group(t)["role"], "FALLBACK");
        assert_eq!(group(t)["network"], "203.0.113.0");
        assert_eq!(t["member_count"], 2);
        let tcp = base.replace(" /Common/http { }", "");
        assert_eq!(
            group(&run(&tcp, "", "203.0.113.91", None)["flow"]["before"])["status"],
            "UNRESOLVED"
        );
    }
}
#[test]
fn never_infer_groups_from_ambiguous_or_incomplete_declarations() {
    let base = format!("{PROFILE}{SERVICE}");
    for (from, to) in [
        ("255.255.255.0", "255.0.255.0"),
        ("255.255.255.0", "0.0.0.0"),
        ("255.255.255.0", "ffff:ffff::"),
        ("255.255.255.0", "none"),
        ("255.255.255.0", "24"),
        ("255.255.255.0", "/24"),
        ("timeout 180", ""),
        ("timeout 180", "timeout 0"),
        ("timeout 180", "timeout 90 timeout 30"),
        (
            "mask 255.255.255.0",
            "mask 255.255.255.0 mask 255.255.255.255",
        ),
        ("mask 255.255.255.0", ""),
        ("default yes", "default yes default yes"),
        ("default yes", "default no"),
        ("defaults-from /Common/source_addr", ""),
        ("/Common/source_addr", "/Common/custom"),
        ("timeout 180", "timeout 180 match-across-services enabled"),
        (" /Common/tcp { }", " /Common/tcp { context serverside }"),
        (
            " source-address-translation",
            " rules { /Common/unknown } source-address-translation",
        ),
        (
            " source-address-translation",
            " fallback-persistence /Common/affinity_a source-address-translation",
        ),
    ] {
        let text = base.replace(from, to);
        assert_ne!(text, base);
        let r = run(&text, "", "203.0.113.91", None);
        assert_eq!(group(&r["flow"]["before"])["status"], "UNRESOLVED", "{to}");
        assert_eq!(r["flow"]["review"], true);
    }
    for alias in [
        "ltm persistence cookie /Common/affinity_a { defaults-from /Common/cookie }",
        "ltm persistence source-addr /Common/source_addr { timeout 999 }",
        "ltm profile tcp /Common/http { defaults-from /Common/tcp }",
    ] {
        let r = run(&format!("{base}{alias}"), "", "203.0.113.91", None);
        assert_eq!(group(&r["flow"]["before"])["status"], "UNRESOLVED");
    }
}
#[test]
fn stock_profile_keeps_existing_affinity_trace_without_new_mask() {
    let r = run(
        &SERVICE.replace(SOURCE, "/Common/source_addr"),
        "",
        "203.0.113.91",
        None,
    );
    let t = &r["flow"]["before"];
    assert_eq!(t["affinity"]["status"], "SOURCE_PRIMARY");
    assert!(t.get("source_group").is_none());
}

#[test]
fn attaching_an_existing_profile_rechecks_the_profile_and_its_parent() {
    let malformed = PROFILE.replace("255.255.255.0", "not-a-mask");
    let derived =
        "ltm persistence source-addr /Common/child { defaults-from /Common/affinity_a }\n";
    let base = format!("{BASE}{malformed}{derived}");
    for text in [
        SERVICE.to_owned(),
        SERVICE.replace(SOURCE, "/Common/child"),
        SERVICE.replace(
            "/Common/affinity_a { default yes } }",
            "/Common/cookie { default yes } } fallback-persistence /Common/child",
        ),
    ] {
        let r = run(&base, &text, "203.0.113.91", None);
        assert_ne!(r["status"], "PASS", "{text}");
        assert!(r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "PERSIST_MASK"));
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
}

#[test]
fn an_attached_source_profile_cannot_be_deleted_before_the_listener() {
    let text = format!("{PROFILE}{SERVICE}");
    let r = run(BASE, &text, "203.0.113.91", None);
    let script = r["generated_rollback"]["script"].as_str().unwrap();
    let drop = "delete ltm persistence source-addr /Common/affinity_a";
    assert!(script.find("delete ltm virtual").unwrap() < script.find(drop).unwrap());
    let reordered = format!("{drop}\n{}", script.replace(drop, ""));
    let unsafe_undo = run(BASE, &text, "203.0.113.91", Some(&reordered));
    assert_ne!(unsafe_undo["status"], "PASS");
    assert_ne!(unsafe_undo["rollback_gate"]["verified"], true);
}

#[test]
fn all_nonzero_ipv4_prefixes_group_the_request_by_network() {
    use std::net::Ipv4Addr;
    let source = Ipv4Addr::new(203, 0, 113, 91);
    for prefix in 1..=32 {
        let mask = Ipv4Addr::from(u32::MAX << (32 - prefix));
        let profile = PROFILE.replace("255.255.255.0", &mask.to_string());
        let base = format!("{SERVICE}{profile}").replace("affinity_a", "renamed_source");
        let r = run(&base, "", &source.to_string(), None);
        let g = group(&r["flow"]["before"]);
        assert_eq!(g["prefix"], prefix);
        assert_eq!(g["network"], (source & mask).to_string());
        assert_eq!(g["profile"], "/Common/renamed_source");
    }
}

#[test]
fn paired_invalid_masks_and_zero_timeout_are_not_hidden_by_recovery() {
    for (from, to, code, id) in [
        (
            "255.255.255.0",
            "255.0.255.0",
            "PERSIST_MASK_NONCONTIGUOUS",
            "01071329",
        ),
        (
            "255.255.255.0",
            "0.0.0.255",
            "PERSIST_MASK_NONCONTIGUOUS",
            "01071329",
        ),
        ("180", "0", "PERSIST_TIMEOUT_ZERO", "01070695"),
    ] {
        let bad = PROFILE.replace(from, to);
        let full = format!("{bad}{SERVICE}");
        let invalid = run(BASE, &full, "203.0.113.91", None);
        assert_eq!(invalid["forward_status"], "FAIL");
        let finding = invalid["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["code"] == code)
            .unwrap();
        assert_eq!(finding["f5_reference"]["message_id"], id);
        assert!(invalid["flow"]["after"].is_null());
        assert_ne!(invalid["rollback_gate"]["verified"], true);

        // Correcting a malformed imported profile cannot certify an undo
        // which would reinstate that same refused value.
        let repaired = run(&full, PROFILE, "203.0.113.91", None);
        assert_eq!(repaired["forward_status"], "PASS");
        assert_ne!(repaired["rollback_gate"]["verified"], true);
        assert_eq!(repaired["generated_rollback"]["replay_status"], "FAIL");
        let imported = run(&format!("{BASE}{bad}"), SERVICE, "203.0.113.91", None);
        assert_eq!(imported["forward_status"], "FAIL");
        let other = verify_with_flow("merge", BASE, &full, "", "17.1.0.1", 0, None, true, None);
        assert!(!other["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == code));
    }
}

#[test]
fn acceptance_does_not_establish_source_group_semantics() {
    for (from, to, code) in [
        ("255.255.255.0", "0.0.0.0", "PERSIST_MASK_SCOPE"),
        ("255.255.255.0", "none", "PERSIST_MASK_SCOPE"),
        (
            "255.255.255.0",
            "ffff:ffff:ffff:ffff::",
            "PERSIST_MASK_SCOPE",
        ),
        ("180", "indefinite", "PERSIST_TIMEOUT_SCOPE"),
    ] {
        let text = PROFILE.replace(from, to) + SERVICE;
        let r = run(BASE, &text, "203.0.113.91", None);
        assert_eq!(r["status"], "REVIEW");
        assert!(r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == code));
        assert_ne!(r["rollback_gate"]["verified"], true);
        assert_eq!(group(&r["flow"]["after"])["status"], "UNRESOLVED");
    }
    for t in [1, 60, 65535, 65536, 86400, 2147483647, 2147483648, u32::MAX] {
        let text = PROFILE.replace("180", &t.to_string()) + SERVICE;
        let r = run(BASE, &text, "203.0.113.91", None);
        assert_eq!(r["status"], "PASS");
        assert_eq!(group(&r["flow"]["after"])["timeout"], t);
    }
    for unsupported in [
        "-1",
        "4294967296",
        "immediate",
        "disabled",
        "default",
        "bad",
    ] {
        let text = PROFILE.replace("180", unsupported) + SERVICE;
        let r = run(BASE, &text, "203.0.113.91", None);
        assert_eq!(r["status"], "FAIL");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
}
