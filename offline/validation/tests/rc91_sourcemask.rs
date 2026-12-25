//! Synthetic service variants check conservative advisory scope. No request
//! is sent and no persistence table or appliance state is implied.
use serde_json::Value;
use studio_validation::predict;

const LAB: &str = "sys global-settings { hostname compare.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
fn service(http: bool, options: &str) -> String {
    let profile = if http { " /Common/http { }" } else { "" };
    format!(
        "ltm persistence source-addr /Common/demo_client {{ defaults-from /Common/source_addr {options} }}
ltm node /Common/demo_left {{ address 192.0.2.12 }}
ltm node /Common/demo_right {{ address 192.0.2.14 }}
ltm pool /Common/demo_cluster {{ members {{ /Common/demo_left:8020 {{ address 192.0.2.12 }} /Common/demo_right:8020 {{ address 192.0.2.14 }} }} monitor /Common/http load-balancing-mode round-robin }}
ltm virtual /Common/demo_service {{ destination /Common/203.0.113.35:7080 ip-protocol tcp pool /Common/demo_cluster profiles {{ /Common/tcp {{ }}{profile} }} persist {{ /Common/demo_client {{ default yes }} }} source-address-translation {{ type automap }} }}
"
    )
}

fn checked(change: &str, expected: &str) -> Value {
    let mut last = Value::Null;
    for profile in ["asm", "apm"] {
        let p = predict(&LAB.replace("asm", profile), change).unwrap();
        assert_eq!(p["result"]["prediction"], expected, "{p} {change}");
        for key in ["nativeVerified", "deploymentEnabled", "eligible"] {
            assert_eq!(p[key], false);
        }
        if expected == "ACCEPTANCE_POSSIBLE" {
            assert_eq!(p["strict"], "REVIEW");
        }
        last = p["result"].clone();
    }
    last
}

#[test]
fn custom_profile_requires_an_intact_service() {
    let text = service(true, "mask 255.255.252.0 timeout 120");
    for edited in [
        text.replace(
            "defaults-from /Common/source_addr",
            "defaults-from /Common/absent_source",
        ),
        text.replace(
            "defaults-from /Common/source_addr",
            "defaults-from /Common/cookie",
        ),
        text.replace(
            "persist { /Common/demo_client",
            "persist { /Common/absent_profile",
        ),
        text.replace(
            "default yes } } source-address",
            "default yes } } fallback-persistence /Common/demo_client source-address",
        ),
    ] {
        checked(&edited, "REJECTION_RISK");
    }
}

#[test]
fn profile_variants_cannot_mask_other_reviews() {
    let seed = service(true, "mask 255.255.252.0 timeout 120 mask 255.255.255.0");
    for text in [
        seed.replace("timeout 120", "timeout 120 timeout 300"),
        seed.replace("timeout 120", "timeout 120 unknown-field enabled"),
        seed.replace("default yes", "default no"),
        seed.replace(
            "tcp { }",
            "tcp { } /Common/clientssl { context clientside }",
        ),
        seed.replace("type automap", "type none"),
        seed.replace(":8020 { address 192.0.2.14", ":8021 { address 192.0.2.14"),
        seed.replace("255.255.252.0", "not_a_mask"),
        seed.replace("/Common/demo_client", "/Common/source_addr"),
        seed.replace(
            "ltm virtual ",
            "ltm pool /Common/other_pool { }\nltm virtual ",
        ),
    ] {
        assert_ne!(seed, text);
        if let Some(p) = predict(LAB, &text) {
            assert_ne!(
                p["result"]["prediction"], "ACCEPTANCE_POSSIBLE",
                "{p} {text}"
            );
            assert_ne!(p["result"]["prediction"], "MODELED_PASS", "{p} {text}");
        }
    }
}

fn blocked(change: &str, code: &str) {
    for profile in ["asm", "apm"] {
        let p = predict(&LAB.replace("asm", profile), change).unwrap();
        assert_eq!(p["strict"], "FAIL", "{p}");
        assert_eq!(p["result"]["prediction"], "REJECTION_RISK");
        assert_eq!(p["result"]["code"], "STRICT_FAILURE");
        assert!(
            p["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry == code),
            "{p}"
        );
        for key in ["nativeVerified", "deploymentEnabled", "eligible"] {
            assert_eq!(p[key], false);
        }
    }
}

#[test]
fn masked_client_group_and_expiration_require_separate_checks() {
    for http in [true, false] {
        for (options, code) in [
            ("mask none timeout 75", "PERSIST_MASK_SCOPE"),
            ("mask 0.0.0.0 timeout 75", "PERSIST_MASK_SCOPE"),
            ("mask ffff:ffff:ffff:: timeout 75", "PERSIST_MASK_SCOPE"),
            (
                "mask 255.255.252.0 timeout indefinite",
                "PERSIST_TIMEOUT_SCOPE",
            ),
        ] {
            let result = checked(&service(http, options), "ACCEPTANCE_POSSIBLE");
            assert_eq!(result["code"], code);
            assert!(result["action"]
                .as_str()
                .unwrap()
                .contains("cannot establish session affinity"));
        }
        for options in [
            "mask 0.0.255.255 timeout 75",
            "mask 255.255.252.0 timeout 0",
            "mask 255.255.252.0 timeout 4294967310",
        ] {
            let change = service(http, options);
            assert_eq!(predict(LAB, &change).unwrap()["strict"], "FAIL");
            checked(&change, "REJECTION_RISK");
        }
        for options in [
            "mask 255.255.252.0 timeout 75 timeout 60",
            "mask 255.255.252.0 timeout 75 timeout 75",
            "mask 255.255.252.0 timeout 75 mask 255.255.255.0",
        ] {
            blocked(&service(http, options), "PERSIST_REPEAT");
        }
    }
}

#[test]
fn mask_syntax_and_cookie_fallback_are_scoped_to_bound_profiles() {
    for mask in ["22", "/22", "group", "255.255.258.0"] {
        let text = service(true, &format!("mask {mask} timeout 75"));
        let cookie = text.replace(
            "/Common/demo_client { default yes } }",
            "/Common/cookie { default yes } } fallback-persistence /Common/demo_client",
        );
        for variant in [&text, &cookie] {
            if mask != "group" {
                blocked(variant, "PERSIST_MASK");
                continue;
            }
            let advice = checked(variant, "REJECTION_RISK");
            assert_eq!(advice["code"], "PERSIST_MASK");
            assert_eq!(
                advice["action"].as_str().unwrap().contains("fallback"),
                variant == &cookie
            );
        }
    }
}

#[test]
fn an_unmeasured_combination_keeps_its_review() {
    for options in [
        "mask none timeout indefinite",
        "mask 0.0.0.0 timeout indefinite",
        "mask 255.255.252.0 timeout 0075",
        "mask ffff:0:ffff:: timeout 75",
    ] {
        let text = service(true, options);
        let p = predict(LAB, &text).unwrap();
        assert_eq!(p["strict"], "REVIEW", "{p} {text}");
        assert_eq!(p["result"]["prediction"], "UNKNOWN", "{p} {text}");
    }
}
