//! Static traffic warnings must never stand in for DNS queries or for
//! permission to remove an existing pool on a target.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname shop.lab.invalid }
sys provision ltm { level nominal }
sys provision asm { level nominal }
";
const GTM: &str = "sys provision gtm { level nominal }\n";
const POOL: &str = "gtm pool a /Common/primary { ttl 30 }\n";
const WIDE: &str =
    "gtm wideip a /Common/shop.example.invalid { pools { /Common/primary { order 0 } } }\n";
const EMPTY: &str = "DNS_EMPTY_ANSWER";
const FALLBACK: &str = "DNS_FALLBACK_ONLY";
const TARGET: &str = "17.5.1.6";

fn inspect(base: &str, input: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, input, "", TARGET, 0, undo, true)
}

fn factors(r: &Value, expected: &[&str]) {
    assert_eq!(r["native_verified"], false);
    let codes: Vec<_> = r["change_report"]["factors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == EMPTY || f["code"] == FALLBACK)
        .map(|f| {
            assert_eq!(f["points"], 30);
            assert!(f["reason"].as_str().unwrap().contains("DNS answers"));
            f["code"].as_str().unwrap()
        })
        .collect();
    assert_eq!(codes, expected, "{}", r["changes"]);
}

#[test]
fn typed_pools_warn_without_promoting_unprovisioned_profiles_or_denouncing_removal() {
    for rr in ["a", "aaaa", "mx", "srv", "naptr", "cname"] {
        let empty = format!("gtm pool {rr} /Common/first {{ ttl 30 }}
gtm pool {rr} /Common/second {{ ttl 300 }}
gtm wideip {rr} /Common/shop.example.invalid {{ pool-lb-mode ratio pools {{ /Common/first {{ order 0 ratio 2 }} /Common/second {{ order 1 ratio 1 }} }} }}
");
        let mut cases = vec![(empty, EMPTY)];
        if matches!(rr, "a" | "aaaa") {
            let ip = if rr == "a" {
                "192.0.2.9"
            } else {
                "2001:db8::2"
            };
            cases.push((format!("gtm pool {rr} /Common/primary {{ ttl 30 load-balancing-mode fallback-ip fallback-ip {ip} }}
gtm wideip {rr} /Common/shop.example.invalid {{ pools {{ /Common/primary {{ }} }} }}
"),FALLBACK));
        }
        for (text, code) in cases {
            for base in [BASE.to_owned(), BASE.replace("asm", "apm")] {
                let original = inspect(&base, &text, None);
                factors(&original, &[code]);
                assert_eq!(original["status"], "REVIEW");
                assert_eq!(original["change_report"]["decision"], "BLOCK");
                assert_eq!(original["rollback_gate"]["verified"], false);
                let inventory = format!("{base}{GTM}");
                let restored = inspect(&inventory, &text, None);
                let undo = restored["generated_rollback"]["script"].as_str().unwrap();
                let manual = inspect(&inventory, &text, Some(undo));
                for result in [&restored, &manual] {
                    factors(result, &[code]);
                    assert_eq!(result["status"], "PASS");
                    assert_eq!(result["rollback_gate"]["verified"], true);
                    assert_eq!(result["change_report"]["decision"], "REVIEW");
                }
            }
        }
    }
}

#[test]
fn only_actual_changes_to_a_referenced_typed_object_count() {
    let graph = format!("{POOL}{WIDE}");
    let full = format!("{BASE}{GTM}{graph}");
    factors(&inspect(&format!("{BASE}{POOL}"), WIDE, None), &[EMPTY]);
    factors(&inspect(&full, &POOL.replace("30", "300"), None), &[EMPTY]);
    for text in [
        POOL,
        WIDE,
        graph.as_str(),
        "gtm pool aaaa /Common/primary { }",
        "gtm pool a /Common/spare { }",
    ] {
        factors(&inspect(&full, text, None), &[]);
    }
    let duplicate = format!("{graph}{}", WIDE.replace("shop.", "api."));
    factors(&inspect(BASE, &duplicate, None), &[EMPTY]);
    let other_release = verify_config("merge", BASE, &graph, "", "17.5.1.5", 0, None, true);
    factors(&other_release, &[]);
}

#[test]
fn fragments_unresolved_references_mixed_coverage_and_real_members_do_not_qualify() {
    let fallback =
        "gtm pool a /Common/primary { load-balancing-mode fallback-ip fallback-ip 192.0.2.9 }\n";
    let two = "gtm wideip a /Common/shop.example.invalid { pool-lb-mode ratio pools { /Common/primary { order 0 ratio 2 } /Common/second { order 1 ratio 1 } } }";
    let members = "gtm datacenter /Common/east { }
gtm server /Common/origin { datacenter /Common/east product generic-host devices { origin { addresses { 192.0.2.25 } } } virtual-servers { endpoint { destination 192.0.2.25:443 } } }
gtm pool a /Common/second { members { /Common/origin:endpoint { member-order 0 } } }
";
    for text in [
        POOL.to_owned(),
        WIDE.to_owned(),
        fallback.to_owned(),
        format!("{POOL}{two}"),
        format!("{members}{POOL}{two}"),
        format!("{members}{fallback}{two}"),
        format!("{members}{}", WIDE.replace("/primary", "/second")),
        format!("{fallback}gtm pool a /Common/second {{ ttl 30 }}\n{two}"),
        format!("{POOL}{}", WIDE.replace("wideip a ", "wideip aaaa ")),
        format!(
            "{POOL}{}",
            WIDE.replace("/Common/primary", "/Tenant/primary")
        ),
        format!("{fallback}{WIDE}").replace("192.0.2.9", "2001:db8::1"),
        format!("{fallback}{WIDE}").replace(" a ", " aaaa "),
        format!("{POOL}{WIDE}").replace("ttl 30", "ttl 30 ttl 300"),
        format!("{POOL}{WIDE}").replace("order 0", "order 0 order 1"),
        format!("{POOL}{WIDE}").replace("ttl 30", "monitor /Common/tcp"),
    ] {
        factors(&inspect(BASE, &text, None), &[]);
    }
}
