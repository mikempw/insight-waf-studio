//! A synthetic provisioned comparison is never evidence of readback on
//! the original ASM + LTM or APM + LTM target. See the RC.46 holds.
use bigip_offline::verify_config;
use serde_json::Value;

fn lab(module: &str) -> String {
    format!("sys global-settings {{ hostname shop.lab.invalid }}\nsys provision ltm {{ level nominal }}\nsys provision {module} {{ level nominal }}\n")
}

fn check(base: &str, change: &str, undo: Option<&str>) -> Value {
    let r = verify_config("merge", base, change, "", "17.5.1.6", 0, undo, true);
    assert_eq!(r["native_verified"], false);
    r
}

fn held(r: &Value, reason: &str) {
    assert_ne!(r["status"], "PASS");
    assert_ne!(r["rollback_gate"]["verified"], true);
    assert!(
        r["findings"].as_array().unwrap().iter().any(|f| {
            f["code"] == "DNS_SCOPE" && f["message"].as_str().unwrap().contains(reason)
        }),
        "{}",
        r["findings"]
    );
}

fn compare(base: &str, change: &str, module: &str, label: &str) {
    let alternate = format!("{base}sys provision {module} {{ level nominal }}\n");
    let r = check(&alternate, change, None);
    assert_eq!(r["status"], "PASS", "{change}: {}", r["findings"]);
    assert_eq!(r["generated_rollback"]["matches_baseline"], true);
    let script = r["generated_rollback"]["script"].as_str().unwrap();
    assert_eq!(
        check(&alternate, change, Some(script))["rollback_gate"]["verified"],
        true
    );
    // Reusing a valid removal script from another profile cannot replace
    // the missing provisioning evidence, even for byte-identical changes.
    held(&check(base, change, None), "hidden from readback");
    held(&check(base, change, Some(script)), label);
    let disabled = format!("{base}sys provision {module} {{ level none }}\n");
    held(&check(&disabled, change, Some(script)), label);
    for i in 0..script.lines().count() {
        let missing = script
            .lines()
            .enumerate()
            .filter_map(|(j, s)| (j != i).then_some(s))
            .collect::<Vec<_>>()
            .join("\n");
        if !missing.is_empty() {
            assert_ne!(
                check(&alternate, change, Some(&missing))["rollback_gate"]["verified"],
                true
            );
        }
    }
}

#[test]
fn complete_graph_replay_is_bound_to_the_provisioned_baseline() {
    for module in ["asm", "apm"] {
        let base = lab(module);
        for rr in ["a", "aaaa", "cname", "mx", "srv", "naptr"] {
            let text=format!("gtm pool {rr} /Common/first {{ ttl 30 }}\ngtm pool {rr} /Common/second {{ ttl 300 }}\ngtm wideip {rr} /Common/shop.example.invalid {{ pool-lb-mode global-availability pools {{ /Common/first {{ order 0 ratio 2 }} /Common/second {{ order 1 ratio 1 }} }} }}\n");
            compare(&base, &text, "gtm", "nominal GTM provisioning");
            held(
                &check(
                    &format!("{base}sys provision lc {{ level nominal }}\n"),
                    &text,
                    None,
                ),
                "nominal GTM provisioning",
            );
        }
        let site="gtm datacenter /Common/region { description store }\ngtm link /Common/provider { datacenter /Common/region router-addresses { 192.0.2.88 } }\n";
        for provision in ["gtm", "lc"] {
            compare(&base, site, provision, "GTM or Link Controller");
        }
        for protocol in ["tcp", "http", "https"] {
            let monitor=format!("gtm monitor {protocol} /Common/probe {{ defaults-from /Common/{protocol} interval 10 timeout 31 }}\n");
            compare(&base, &monitor, "gtm", "nominal GTM provisioning");
        }
    }
}

#[test]
fn alternate_ports_remain_unproven_even_with_nominal_gtm() {
    for module in ["asm", "apm"] {
        let base = format!("{}sys provision gtm {{ level nominal }}\n", lab(module));
        for transport in ["tcp", "udp"] {
            let listener=format!("ltm virtual /Common/resolve {{ destination /Common/198.51.100.189:443 ip-protocol {transport} profiles {{ /Common/{transport} {{ }} /Common/dns {{ }} }} }}");
            held(&check(&base, &listener, None), "port 53");
            let standard = check(&base, &listener.replace(":443", ":53"), None);
            assert_eq!(standard["status"], "PASS");
            assert_eq!(standard["rollback_gate"]["verified"], true);
        }
    }
}

fn isolated_listener(transport: &str, profile: &str) -> String {
    format!("ltm virtual /Common/entry {{ destination /Common/198.51.100.123:443 ip-protocol {transport} profiles {{ /Common/{transport} {{ }} /Common/{profile} }} }}\n")
}
const STANDALONE: [(&str, &str, &str); 3] = [
    ("tcp", "dns { }", "DNS_SCOPE"),
    ("udp", "dns { }", "DNS_SCOPE"),
    (
        "udp",
        "clientssl { context clientside }",
        "UDP_CLIENTSSL_REVIEW",
    ),
];

#[test]
fn removing_one_accepted_listener_never_proves_tls_or_dns() {
    let undo = "delete ltm virtual /Common/entry\n";
    for module in ["asm", "apm"] {
        let base = lab(module);
        for (transport, profile, code) in STANDALONE {
            let text = isolated_listener(transport, profile);
            let generated = check(&base, &text, None);
            assert_eq!(generated["generated_rollback"]["script"], undo);
            let supplied = check(&base, &text, Some(undo));
            assert_eq!(supplied["manual_rollback"]["matches_baseline"], true);
            for r in [&generated, &supplied] {
                assert_eq!(r["status"], "PASS");
                assert_eq!(r["rollback_gate"]["verified"], true);
                assert_eq!(r["change_report"]["decision"], "BLOCK");
                assert_eq!(r["change_report"]["factors"][0]["code"], code);
                assert_eq!(r["change_report"]["factors"][0]["points"], 80);
            }
            let failed = check(&base, &text, Some("delete ltm virtual /Common/other\n"));
            assert_eq!(failed["status"], "FAIL");
            assert_eq!(failed["rollback_gate"]["verified"], false);
            assert_eq!(failed["manual_rollback"]["matches_baseline"], false);
            assert_eq!(
                failed["manual_rollback"]["residual_objects"][0],
                "ltm virtual /Common/entry"
            );
            let request = serde_json::json!({"source":"203.0.113.25","destination":"198.51.100.123","protocol":transport,"port":443});
            let traced = bigip_offline::verify_with_flow(
                "merge",
                &base,
                &text,
                "",
                "17.5.1.6",
                0,
                None,
                true,
                Some(&request.to_string()),
            );
            assert_eq!(traced["flow"]["review"], true);
            assert_eq!(traced["change_report"]["decision"], "BLOCK");
            let after = &traced["flow"]["after"];
            assert_eq!(after["virtual"], "/Common/entry");
            assert!(after["pool"].is_null());
            if code == "DNS_SCOPE" {
                assert_eq!(after["dns"]["status"], "UNRESOLVED");
                assert_eq!(after["dns"]["response_verified"], false);
                assert_eq!(after["dns"]["traffic_verified"], false);
            } else {
                assert!(after["dns"].is_null());
                assert_eq!(after["http_stack"]["status"], "UNRESOLVED");
            }
        }
    }
}

#[test]
fn no_standalone_listener_exemption_for_other_scopes() {
    let base = lab("asm");
    for (transport, profile, _) in STANDALONE {
        let text = isolated_listener(transport, profile);
        for other in [
            text.replace(":443 ", ":8443 "),
            text.replace("198.51.100.123:443", "2001:db8::1.443"),
            text.replace("/Common/entry", "/App/entry"),
            text.replace(" ip-protocol ", " disabled ip-protocol "),
            text.replace(" profiles ", " pool /Common/missing profiles "),
            text.replace(
                " profiles ",
                " source-address-translation { type automap } profiles ",
            ),
            format!("{text}{text}"),
            format!("ltm node /Common/other {{ address 192.0.2.87 }}\n{text}"),
        ] {
            assert_ne!(text, other);
            let r = check(&base, &other, None);
            assert_ne!(r["status"], "PASS", "{other}");
            assert_ne!(r["rollback_gate"]["verified"], true);
        }
        for inventory in [
            base.replace("nominal", "none"),
            format!("{base}ltm node /Common/other {{ address 192.0.2.87 }}\n"),
            format!("{base}sys provision gtm {{ level nominal }}\n"),
        ] {
            assert_ne!(check(&inventory, &text, None)["status"], "PASS");
        }
        let r = verify_config("merge", &base, &text, "", "17.5.1.5", 0, None, true);
        assert_ne!(r["status"], "PASS");
    }
}

#[test]
fn only_exact_merge_scope_can_model_standalone_removal() {
    let base = lab("asm");
    for (protocol, profile, _) in STANDALONE {
        let text = isolated_listener(protocol, profile);
        for version in [" 17.5.1.6", "17.5.1.6 ", "17.5.1.06", "017.5.1.6"] {
            let tx = verify_config("merge", &base, &text, "", version, 0, None, true);
            assert_eq!(tx["status"], "ERROR");
            assert_eq!(tx["findings"][0]["source"], "target");
        }
        let full = format!("{base}{text}");
        let tmsh=format!("create ltm virtual /Common/entry destination /Common/198.51.100.123:443 ip-protocol {protocol} profiles add {{ /Common/{protocol} {{ }} /Common/{profile} }}\n");
        for (mode, b, c) in [
            ("transaction", &base, tmsh.as_str()),
            ("compare", &base, full.as_str()),
            ("audit", &full, ""),
        ] {
            let tx = verify_config(mode, b, c, "", "17.5.1.6", 0, None, true);
            assert_eq!(tx["status"], "REVIEW", "{mode}");
            assert_ne!(tx["rollback_gate"]["verified"], true);
        }
        let unknown = verify_config("merge", &base, &text, "", "", 0, None, true);
        assert_eq!(unknown["status"], "REVIEW");
        assert_eq!(unknown["rollback_gate"]["verified"], false);
    }
}
