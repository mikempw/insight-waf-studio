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
