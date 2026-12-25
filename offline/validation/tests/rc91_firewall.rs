use studio_validation::predict;
const LAB: &str = "sys global-settings { hostname lab.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const SERVICE: &str = "ltm node /Common/service_node { address 192.0.2.81 }
ltm pool /Common/edge_backends { members { /Common/service_node:8080 { address 192.0.2.81 } } monitor /Common/http }
security firewall policy /Common/edge_acl { rules { clients { action accept ip-protocol tcp source { addresses { 192.0.2.8 } } } otherwise { action drop ip-protocol tcp } } }
ltm virtual /Common/edge_http { destination /Common/198.51.100.98:80 ip-protocol tcp pool /Common/edge_backends fw-enforced-policy /Common/edge_acl profiles { /Common/tcp { } /Common/http { } } }
";

#[test]
fn renamed_services_require_complete_links_and_retain_review() {
    for profile in ["asm", "apm"] {
        for mode in ["fw-staged-policy", "fw-enforced-policy"] {
            let base = LAB.replace("asm", profile);
            let service = SERVICE.replace("fw-enforced-policy", mode);
            // A strict replay on another inventory can support a forward
            // advisory only. It cannot prove recovery on these two profiles.
            for change in [
                service.replace("192.0.2.8 }", "192.0.2.8 } ports { 100-200 }"),
                service.replace("otherwise {", "unexpected {"),
                service.replace("8080", "8090"),
            ] {
                let report = predict(&base, &change).unwrap();
                assert_eq!(report["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
                assert_eq!(report["result"]["code"], "PROVISIONING_CONTEXT");
                assert_eq!(report["strict"], "REVIEW");
                for key in ["nativeVerified", "eligible", "deploymentEnabled"] {
                    assert_eq!(report[key], false);
                }
                let findings = report["findings"].as_array().unwrap();
                assert!(findings.iter().any(|f| f == "AFM_ATTACHMENT_REVIEW"));
                assert!(findings.iter().any(|f| f == "ROLLBACK_REQUIRED"));
            }
            for (change, class) in [
                (service.clone(), "ACCEPTANCE_POSSIBLE"),
                (
                    service.replace("192.0.2.8 }", "192.0.2.8/31 }"),
                    "ACCEPTANCE_POSSIBLE",
                ),
                (
                    service.replace("192.0.2.8 }", "192.0.2.9/31 }"),
                    "REJECTION_RISK",
                ),
                (
                    service.replace("edge_acl profiles", "absent_acl profiles"),
                    "REJECTION_RISK",
                ),
                (
                    service.replace("action accept ", "action accept-decisive "),
                    "REJECTION_RISK",
                ),
                (
                    service.replace("192.0.2.8 }", "192.0.2.8 } ports { 200-100 }"),
                    "UNKNOWN",
                ),
                (
                    service.replace("source {", "source { not-a-selector extra "),
                    "UNKNOWN",
                ),
                (service.replace("otherwise {", "clients {"), "UNKNOWN"),
                (service.replace("8080", "65536"), "REJECTION_RISK"),
            ] {
                let report = predict(&base, &change).unwrap();
                assert_eq!(report["result"]["prediction"], class, "{change}");
                if class == "REJECTION_RISK" {
                    assert_eq!(report["strict"], "FAIL");
                    assert_eq!(report["result"]["code"], "STRICT_FAILURE");
                    let code = if change.contains("192.0.2.9/31") {
                        "AFM_NETWORK"
                    } else if change.contains("65536") {
                        "PORT"
                    } else if change.contains("absent_acl") {
                        "AFM_POLICY_REFERENCE"
                    } else {
                        "AFM_DECISION"
                    };
                    let findings = report["findings"].as_array().unwrap();
                    assert!(findings.iter().any(|f| f == code));
                    assert!(findings.iter().any(|f| f == "ROLLBACK_REQUIRED"));
                } else {
                    assert_eq!(report["strict"], "REVIEW");
                }
                for key in ["nativeVerified", "eligible", "deploymentEnabled"] {
                    assert_eq!(report[key], false);
                }
            }
        }
    }
}
