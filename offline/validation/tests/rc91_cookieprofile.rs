//! Synthetic service variations. These do not simulate browser cookies.
use serde_json::Value;
use studio_validation::predict;

const LAB: &str = "sys global-settings { hostname compare.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
fn service(tls: bool, settings: &str) -> String {
    let client = if tls {
        " /Common/clientssl { context clientside }"
    } else {
        ""
    };
    let port = if tls { 9443 } else { 9280 };
    format!(
        "ltm persistence cookie /Common/catalog_pin {{ defaults-from /Common/cookie {settings} }}
ltm node /Common/catalog_east {{ address 192.0.2.101 }}
ltm node /Common/catalog_west {{ address 192.0.2.102 }}
ltm pool /Common/catalog_pool {{ members {{ /Common/catalog_east:8010 {{ address 192.0.2.101 }} /Common/catalog_west:8010 {{ address 192.0.2.102 }} }} monitor /Common/http load-balancing-mode round-robin }}
ltm virtual /Common/catalog_front {{ destination /Common/203.0.113.25:{port} ip-protocol tcp pool /Common/catalog_pool profiles {{ /Common/tcp {{ }} /Common/http {{ }}{client} }} persist {{ /Common/catalog_pin {{ default yes }} }} source-address-translation {{ type automap }} }}
"
    )
}

fn check(text: &str, prediction: &str) -> Value {
    let mut last = Value::Null;
    for profile in ["asm", "apm"] {
        let p = predict(&LAB.replace("asm", profile), text).unwrap();
        assert_eq!(p["result"]["prediction"], prediction, "{p} {text}");
        for key in ["nativeVerified", "deploymentEnabled", "eligible"] {
            assert_eq!(p[key], false);
        }
        if prediction == "ACCEPTANCE_POSSIBLE" {
            assert_eq!(p["strict"], "REVIEW");
        }
        last = p["result"].clone();
    }
    last
}

#[test]
fn attachment_and_parent_must_match_the_declared_service() {
    for tls in [false, true] {
        let ordinary = service(tls, "method insert cookie-name CatalogRoute");
        for change in [
            ordinary.replace(
                "defaults-from /Common/cookie",
                "defaults-from /Common/source_addr",
            ),
            ordinary.replace(
                "defaults-from /Common/cookie",
                "defaults-from /Common/absent_parent",
            ),
            ordinary.replace(
                "persist { /Common/catalog_pin",
                "persist { /Common/other_pin",
            ),
            ordinary.replace(" /Common/http { }", ""),
        ] {
            assert_ne!(change, ordinary);
            check(&change, "REJECTION_RISK");
        }
    }
}

#[test]
fn shifted_inventory_or_conflicting_settings_do_not_explain_a_review() {
    let text = service(true, "method insert cookie-name none");
    for change in [
        text.replace("cookie-name none", "cookie-name none mirror enabled"),
        text.replace("cookie-name none", "cookie-name none unmeasured enabled"),
        text.replace("cookie-name none", "cookie-name none cookie-name none"),
        text.replace("default yes", "default no"),
        text.replace("context clientside", "context serverside"),
        text.replace("type automap", "type none"),
        text.replace("catalog_west:8010", "catalog_west:8011"),
        text.replace("/Common/catalog_pin", "/Common/source_addr"),
        text.replace(
            "ltm virtual ",
            "ltm pool /Common/other_pool { }\nltm virtual ",
        ),
    ] {
        assert_ne!(change, text);
        if let Some(p) = predict(LAB, &change) {
            assert_ne!(
                p["result"]["prediction"], "ACCEPTANCE_POSSIBLE",
                "{p} {change}"
            );
            assert_ne!(p["result"]["prediction"], "MODELED_PASS", "{p} {change}");
        }
    }
    let extra = format!("{LAB}ltm pool /Common/off_path {{ }}\n");
    if let Some(p) = predict(&extra, &text) {
        assert_ne!(p["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
    }
}

#[test]
fn advice_is_limited_to_the_named_method_and_listener_stack() {
    for tls in [false, true] {
        for method in ["insert", "rewrite"] {
            let text = service(tls, &format!("method {method} cookie-name none"));
            let outcome = check(&text, "ACCEPTANCE_POSSIBLE");
            assert_eq!(outcome["code"], "COOKIE_NAME");
            assert!(outcome["action"]
                .as_str()
                .unwrap()
                .contains("effective name"));
        }
        for method in ["passive", "hash"] {
            for suffix in ["", " cookie-name none"] {
                let text = service(tls, &format!("method {method}{suffix}"));
                check(&text, "REJECTION_RISK");
            }
        }
        for method in ["insert", "rewrite", "passive"] {
            let text = service(
                tls,
                &format!("method {method} cookie-name Cat_42 mirror enabled"),
            );
            check(&text, "REJECTION_RISK");
        }
        let text = service(tls, "method insert cookie-name Cat_42 method passive");
        let result = check(&text, "REJECTION_RISK");
        assert_eq!(result["code"], "STRICT_FAILURE");
        for profile in ["asm", "apm"] {
            let checked = predict(&LAB.replace("asm", profile), &text).unwrap();
            assert_eq!(checked["strict"], "FAIL");
            assert!(checked["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f == "COOKIE_METHOD_REPEAT"));
        }
        assert!(!result.to_string().contains("Cat_42"));
    }
}

#[test]
fn invalid_hash_settings_cannot_reuse_method_advice() {
    for tls in [false, true] {
        for key in ["hash-length", "hash-offset"] {
            for n in ["-1", "65536", "4294967296"] {
                let text = service(tls, &format!("method hash cookie-name Catalog42 {key} {n}"));
                check(&text, "REJECTION_RISK");
            }
        }
    }
}

#[test]
fn omitted_parent_is_distinct_from_an_explicit_parent_with_a_name() {
    for tls in [false, true] {
        for method in ["hash", "passive"] {
            let inherited = service(tls, &format!("method {method}"));
            let omitted = inherited.replace("defaults-from /Common/cookie ", "");
            check(&omitted, "REJECTION_RISK");
            let paired = format!(
                "ltm persistence cookie /Common/catalog_parent {{ defaults-from /Common/cookie method {method} cookie-name CatalogRoute }}\n{}",
                inherited.replace("defaults-from /Common/cookie", "defaults-from /Common/catalog_parent")
            );
            if let Some(p) = predict(LAB, &paired) {
                assert_ne!(p["result"]["code"], "COOKIE_NAME_REQUIRED", "{p}");
                assert_ne!(p["result"]["prediction"], "REJECTION_RISK", "{p}");
            }
        }
    }
}

#[test]
fn long_cookie_labels_are_never_session_evidence() {
    for length in [64, 100, 127, 255, 257] {
        let label = "K".repeat(length);
        let options = format!("method hash cookie-name {label}");
        let p = check(&service(true, &options), "ACCEPTANCE_POSSIBLE");
        assert_eq!(p["code"], "COOKIE_NAME_SCOPE");
        assert!(!p.to_string().contains(&label));
        check(&service(false, &options), "UNKNOWN");
        check(
            &service(true, &options.replace("method hash", "method insert")),
            "UNKNOWN",
        );
    }
    check(
        &service(
            true,
            &format!("method hash cookie-name {}", "L".repeat(258)),
        ),
        "UNKNOWN",
    );
    for label in ["Catalogue/Route", "Catalogue:Route"] {
        check(
            &service(true, &format!("method hash cookie-name {label}")),
            "REJECTION_RISK",
        );
    }
}

#[test]
fn padded_hash_options_are_compared_without_coercion() {
    let hash = |setting: &str| format!("method hash cookie-name Cat_Key {setting}");
    check(
        &service(true, &hash("hash-offset 000")),
        "ACCEPTANCE_POSSIBLE",
    );
    check(&service(true, &hash("hash-length 0008")), "REJECTION_RISK");
    for settings in [
        "hash-offset 0008",
        "hash-length 000",
        "hash-length 001",
        "hash-offset 000 hash-length 8",
    ] {
        check(&service(true, &hash(settings)), "UNKNOWN");
    }
    check(&service(false, &hash("hash-offset 000")), "UNKNOWN");
}
