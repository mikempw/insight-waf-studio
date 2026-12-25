//! Paired merge controls use an empty modeled inventory. These tests use
//! different names, addresses, ports and neighboring objects from the trials.
use bigip_offline::verify_config;
use serde_json::{json, Value};

const RELEASE: &str = "17.5.1.6";
const HOST: &str = "sys global-settings { hostname sandbox.example.invalid }\n";
const NEIGHBOR:&str="asm policy /Common/front_guard { }\nsecurity dos profile /Common/protection { description custom }\n";

fn base(module: &str) -> String {
    format!(
        "{HOST}sys provision {module} {{ level nominal }}\nsys provision ltm {{ level nominal }}\n"
    )
}

fn merge(base: &str, delta: &str) -> Value {
    verify_config("merge", base, delta, "", RELEASE, 0, None, true)
}

fn findings(r: &Value, code: &str) -> Vec<Value> {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == code)
        .cloned()
        .collect()
}

const POOL: &str =
    "ltm virtual /Common/catalog { pool /Common/origin destination /Common/203.0.113.23:9443 }";
const RULE: &str =
    "ltm virtual /Common/catalog { destination /Common/192.0.2.85:8080 rules { /Common/route } }";
const SSL: &str = "ltm profile client-ssl /Common/front { defaults-from /Common/parent_ssl }";
const WIDE: &str = "gtm wideip a /Common/endpoint.alt.invalid { pools { /Common/sites { } } }";
const AFM:&str="security firewall rule-list /Common/filter { rules { allow_clients { source { address-lists { /Common/clients } } ip-protocol tcp action accept } } }";
const CM: &str = "cm device-group /Common/team { devices { /Common/peer { } } type sync-only }";
const ANALYTICS: &str = "analytics global-settings { offbox-protocol tcp }";
const URL: &str = "sys url-db url-category /Common/classes { }";

const REJECTIONS: [(&str, &str, &str); 8] = [
    (POOL, "UNRESOLVED", ""),
    (RULE, "UNRESOLVED", "01070341"),
    (SSL, "UNRESOLVED", "01020036"),
    (WIDE, "WIDEIP_POOL_REFERENCE", "01070233"),
    (AFM, "AFM_SOURCE_LIST", "01020036"),
    (CM, "DEVICE_GROUP_MEMBER", "01020036"),
    (ANALYTICS, "AVR_OFFBOX_TARGET", "01071af9"),
    (URL, "URL_CATEGORY_DISPLAY_NAME", "01070734"),
];

#[test]
fn paired_failures_survive_reordering_and_opaque_neighbors() {
    for module in ["asm", "apm"] {
        for (bad, code, id) in REJECTIONS {
            for delta in [
                bad.to_owned(),
                format!("{NEIGHBOR}{bad}"),
                format!("{bad}\n{NEIGHBOR}"),
            ] {
                let r = merge(&base(module), &delta);
                assert_eq!(r["status"], "FAIL", "{delta}: {}", r["findings"]);
                assert_eq!(r["forward_status"], "FAIL");
                assert_eq!(r["native_verified"], false);
                assert_ne!(r["rollback_gate"]["verified"], true);
                let f = findings(&r, code);
                assert_eq!(f.len(), 1);
                assert_eq!(f[0]["level"], "FAIL");
                let reference = &f[0]["f5_reference"];
                if id.is_empty() {
                    assert_eq!(reference["observed_ids"], json!(["01020036", "01020056"]));
                    assert!(reference.get("message_id").is_none());
                } else {
                    assert_eq!(reference["message_id"], id);
                }
            }
        }
    }
}

#[test]
fn ordinary_exports_and_unsupported_versions_keep_the_prior_holds() {
    for (bad, code, _) in REJECTIONS {
        for prior in [
            HOST.to_owned(),
            base("ltm_alt"),
            base("asm").replace("level nominal", "level minimum"),
            base("asm").replace(".invalid", ".example.org"),
            base("asm") + "ltm pool /Common/another { }\n",
        ] {
            let r = merge(&prior, bad);
            let f = findings(&r, code);
            assert_eq!(f.len(), 1, "{bad} {}", r["findings"]);
            assert_eq!(f[0]["level"], "REVIEW");
            assert_ne!(r["status"], "PASS");
        }
        let r = verify_config("merge", &base("apm"), bad, "", "17.5.1.5", 0, None, true);
        assert!(findings(&r, code).iter().all(|f| f["level"] != "FAIL"));
        let network = verify_config(
            "merge",
            &base("asm"),
            bad,
            "net vlan /Common/extra { tag 101 }",
            RELEASE,
            0,
            None,
            true,
        );
        assert!(findings(&network, code)
            .iter()
            .all(|f| f["level"] == "REVIEW"));
    }
}

#[test]
fn resolved_references_are_checked_in_the_resulting_state() {
    for (dependent, definition, code) in [
        (POOL, "ltm pool /Common/origin { }", "UNRESOLVED"),
        (
            RULE,
            "ltm rule /Common/route { when HTTP_REQUEST { return } }",
            "UNRESOLVED",
        ),
        (
            SSL,
            "ltm profile client-ssl /Common/parent_ssl { defaults-from /Common/clientssl }",
            "UNRESOLVED",
        ),
        (
            WIDE,
            "gtm pool a /Common/sites { }",
            "WIDEIP_POOL_REFERENCE",
        ),
        (
            AFM,
            "security firewall address-list /Common/clients { addresses { 192.0.2.9 } }",
            "AFM_SOURCE_LIST",
        ),
        (CM, "cm device /Common/peer { }", "DEVICE_GROUP_MEMBER"),
    ] {
        for delta in [
            format!("{definition}\n{dependent}"),
            format!("{dependent}\n{definition}"),
        ] {
            let r = merge(&base("asm"), &delta);
            assert!(findings(&r, code).is_empty(), "{delta}: {}", r["findings"]);
        }
        let r = merge(&(base("asm") + definition), dependent);
        assert!(
            findings(&r, code).is_empty(),
            "{dependent}: {}",
            r["findings"]
        );
    }
    let corrected="analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.51 } offbox-tcp-port 5000 }\nsys url-db url-category /Common/classes { display-name custom }";
    for code in ["AVR_OFFBOX_TARGET", "URL_CATEGORY_DISPLAY_NAME"] {
        assert!(findings(&merge(&base("apm"), corrected), code).is_empty());
    }
}

#[test]
fn different_type_cannot_satisfy_reference_but_uncertain_shapes_remain_held() {
    let wrong = format!("{WIDE}\ngtm pool aaaa /Common/sites {{ }}");
    assert_eq!(
        findings(&merge(&base("apm"), &wrong), "WIDEIP_POOL_REFERENCE")[0]["level"],
        "FAIL"
    );
    for (text, code) in [
        (
            POOL.replace("/Common/origin", "/Tenant/origin"),
            "UNRESOLVED",
        ),
        (
            SSL.replace("parent_ssl", "clientssl-insecure-compatible"),
            "UNRESOLVED",
        ),
        (
            WIDE.replace("sites { }", "sites { order 2 }"),
            "WIDEIP_POOL_REFERENCE",
        ),
        (AFM.replace("tcp", "udp"), "AFM_SOURCE_LIST"),
        (
            CM.replace("sync-only", "sync-failover"),
            "DEVICE_GROUP_MEMBER",
        ),
        (format!("{POOL}\nltm pool origin {{ }}"), "UNRESOLVED"),
    ] {
        let r = merge(&base("asm"), &text);
        assert!(
            findings(&r, code).iter().all(|f| f["level"] != "FAIL"),
            "{text}: {}",
            r["findings"]
        );
    }
}

#[test]
fn unrelated_single_object_rejections_and_alternatives_stay_independent() {
    for (bad, good, code) in [
        (
            "apm aaa ldap /Common/store { address 192.0.2.55 }",
            "apm url-filter /Common/filter { description sample }",
            "LDAP_ADMIN_DN",
        ),
        (
            "ltm lsn-pool /Common/translations { members { 192.0.2.64/28 { } } }",
            "ltm lsn-pool /Common/translations { members { 192.0.2.64/28 } }",
            "LSN_MEMBER_BLOCK",
        ),
        (
            "net vlan /Common/users { tag 4095 }",
            "net vlan /Common/users { tag 256 }",
            "VLAN_TAG",
        ),
    ] {
        let r = merge(&base("apm"), &format!("{NEIGHBOR}{bad}"));
        assert_eq!(r["forward_status"], "FAIL");
        assert_eq!(findings(&r, code)[0]["level"], "FAIL");
        assert!(findings(&merge(&base("apm"), &format!("{NEIGHBOR}{good}")), code).is_empty());
    }
}

#[test]
fn synthetic_private_unicast_keeps_the_dependency_but_special_addresses_do_not_expand_scope() {
    for module in ["apm", "asm"] {
        let inventory = base(module);
        for text in [POOL, RULE] {
            let original = if text == POOL {
                "203.0.113.23"
            } else {
                "192.0.2.85"
            };
            for ip in ["10.1.0.23", "172.16.4.8", "192.168.44.51"] {
                let result = merge(&inventory, &text.replace(original, ip));
                assert_eq!(findings(&result, "UNRESOLVED")[0]["level"], "FAIL");
            }
            for ip in [
                "0.0.0.0",
                "127.1.2.3",
                "169.254.0.1",
                "239.1.2.3",
                "255.255.255.255",
            ] {
                let result = merge(&inventory, &text.replace(original, ip));
                assert!(findings(&result, "UNRESOLVED")
                    .iter()
                    .all(|f| f["level"] != "FAIL"));
            }
        }
        let with_pool = format!(
            "{}\nltm pool /Common/origin {{ }}",
            POOL.replace("203.0.113.23", "10.1.0.23")
        );
        assert!(findings(&merge(&inventory, &with_pool), "UNRESOLVED").is_empty());
    }
}
