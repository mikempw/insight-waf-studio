//! Check class agreement without weakening strict findings or rollback.
use serde_json::json;
use studio_validation::{predict, VERSION};

const LAB: &str = "sys global-settings { hostname lab.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const TLS: &str = "ltm profile client-ssl /Common/edge91_ssl { cert /Common/edge91_absent.crt defaults-from /Common/clientssl }\n";
const ASM: &str = "asm policy /Common/edge91_guard { active policy-type security blocking-mode enabled policy-builder disabled encoding nosuchcharset }\n";

fn check_hold(base: &str, change: &str, code: &str) {
    let result = predict(base, change).unwrap();
    assert_eq!(result["strict"], "REVIEW");
    assert_eq!(result["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
    assert_eq!(result["result"]["code"], code);
    for key in ["eligible", "deploymentEnabled", "nativeVerified"] {
        assert_eq!(result[key], false);
    }
    let action = result["result"]["action"].as_str().unwrap();
    for word in ["hold", "rollback"] {
        assert!(action.contains(word));
    }
    let strict = bigip_offline::verify_config("merge", base, change, "", VERSION, 0, None, true);
    assert_eq!(strict["rollback_gate"]["verified"], false);
    assert_eq!(strict["native_verified"], false);
    assert_eq!(
        result["proposal"],
        strict["change_report"]["sha256"]["proposal"]
    );
    if code == "TLS_CERTIFICATE_REVIEW" {
        assert!(action.contains("certificate") && action.contains("key"));
        assert_eq!(
            result["findings"],
            json!(["UNRESOLVED", "SSL_PAIR", "ROLLBACK_REQUIRED"])
        );
    } else {
        assert!(action.contains("encoding"));
        assert_eq!(
            result["findings"],
            json!(["STRICT_COVERAGE", "ROLLBACK_REQUIRED"])
        );
    }
}

#[test]
fn both_lab_profiles_preserve_findings_on_the_two_accepted_controls() {
    for base in [LAB.to_string(), LAB.replace("asm", "apm")] {
        for (change, code) in [
            (TLS, "TLS_CERTIFICATE_REVIEW"),
            (ASM, "ASM_ENCODING_REVIEW"),
        ] {
            check_hold(&base, change, code);
            check_hold(&base, &change.replace("edge91", "demo_7"), code);
            check_hold(
                &base.replace('\n', "\r\n"),
                &change.replace('\n', "\r\n"),
                code,
            );
        }
    }
}

fn no_exception(base: &str, change: &str) {
    if let Some(result) = predict(base, change) {
        for code in ["TLS_CERTIFICATE_REVIEW", "ASM_ENCODING_REVIEW"] {
            assert_ne!(result["result"]["code"], code);
        }
    }
}

#[test]
fn no_exception_on_different_inventories_conflicts_or_unrelated_changes() {
    for base in [
        LAB.replace("lab.example.invalid", "other.example.invalid"),
        LAB.replace("asm", "afm"),
        LAB.replace("nominal", "none"),
        format!("{LAB}sys provision apm {{ level nominal }}\n"),
        format!("{LAB}ltm pool /Common/live {{ }}\n"),
    ] {
        for change in [TLS, ASM] {
            no_exception(&base, change);
        }
    }
    for change in [TLS, ASM] {
        for altered in [
            change.replace("/Common/", "/Other/"),
            change.replace("edge91", "nested/edge91"),
            change.replace("edge91", "1test"),
            change.replace("edge91", &"x".repeat(41)),
            format!("{change}ltm pool /Common/other {{ }}\n"),
            format!("{change}{change}"),
        ] {
            no_exception(LAB, &altered);
        }
    }
}

#[test]
fn no_extension_to_different_tls_or_policy_fields() {
    for change in [
        TLS.replace("edge91_absent", "unrelated_absent"),
        TLS.replace("edge91_absent.crt", "default.crt"),
        TLS.replace(" cert ", " key "),
        TLS.replace(
            " defaults-from",
            " key /Common/edge91_absent.key defaults-from",
        ),
        TLS.replace("/Common/clientssl", "/Common/absent"),
        TLS.replace("client-ssl", "server-ssl"),
        ASM.replace("nosuchcharset", "anothercharset"),
        ASM.replace("nosuchcharset", "utf-8"),
        ASM.replace("active", "inactive"),
        ASM.replace("enabled", "invalid"),
        ASM.replace("policy-builder disabled", "policy-builder enabled"),
    ] {
        no_exception(LAB, &change);
    }
    let previous = "ltm profile client-ssl /Common/qa_ssl { cert /Common/qa_missing.crt key /Common/qa_missing.key }\n";
    let result = predict(LAB, previous).unwrap();
    assert_eq!(result["result"]["prediction"], "REJECTION_RISK");
}
