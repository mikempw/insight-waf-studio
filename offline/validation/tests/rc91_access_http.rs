//! An APM inventory can reverse the stock Web Security attachment.
//! Access behavior and deployment remain unverified on either inventory.
use studio_validation::predict;
const LAB: &str = "sys global-settings { hostname lab.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const SERVICE: &str = "apm policy access-policy /Common/lab_ap { type access-policy }
apm profile access /Common/lab_access { access-policy /Common/lab_ap log-settings { /Common/default-log-setting } }
ltm profile server-ssl /Common/lab_guard_tls { defaults-from /Common/serverssl }
ltm node /Common/lab_a { address 192.0.2.81 }
ltm node /Common/lab_b { address 192.0.2.82 }
ltm pool /Common/lab_pool { members { /Common/lab_a:8443 { address 192.0.2.81 } /Common/lab_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }
ltm virtual /Common/lab_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/lab_pool profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/lab_guard_tls { context serverside } /Common/lab_access { } } source-address-translation { type automap } }
";

#[test]
fn access_service_does_not_require_cookie_persistence() {
    for base in [LAB.to_string(), LAB.replace("asm", "apm")] {
        let explicit = SERVICE
            .replace("/Common/http { }", "/Common/http { context all }")
            .replace("/Common/tcp { }", "/Common/tcp { context all }");
        let advisory = predict(&base, &explicit).unwrap();
        let (code, prediction, strict) = if base.contains("provision apm") {
            ("STRICT_PASS", "MODELED_PASS", "PASS")
        } else {
            ("ACCESS_SERVICE_COMPONENTS", "ACCEPTANCE_POSSIBLE", "REVIEW")
        };
        assert_eq!(advisory["result"]["code"], code);
        assert_eq!(advisory["result"]["prediction"], prediction);
        assert_eq!(advisory["strict"], strict);
        assert_eq!(advisory["deploymentEnabled"], false);
        let bad = explicit.replace("http { context all }", "http { context serverside }");
        assert_eq!(
            predict(&base, &bad).unwrap()["result"]["prediction"],
            "REJECTION_RISK"
        );
        let good = predict(&base, SERVICE).unwrap();
        assert_eq!(good["result"]["code"], code);
        assert_eq!(good["result"]["prediction"], prediction);
        assert_eq!(good["strict"], strict);
        for key in ["nativeVerified", "eligible", "deploymentEnabled"] {
            assert_eq!(good[key], false);
        }
        for changed in [
            SERVICE.replace(" /Common/http { }", ""),
            SERVICE.replace(" /Common/websecurity { }", ""),
            SERVICE.replace(
                "access-policy /Common/lab_ap log-",
                "access-policy /Common/absent log-",
            ),
            SERVICE.replace(" /Common/lab_access { }", " /Common/unbound { }"),
            SERVICE.replace(
                " /Common/lab_access { }",
                " /Common/lab_access { context clientside }",
            ),
            SERVICE.replace(
                "pool /Common/lab_pool profiles",
                "pool /Common/absent profiles",
            ),
        ] {
            let result = predict(&base, &changed).unwrap();
            assert_ne!(result["result"]["code"], "ACCESS_SERVICE_COMPONENTS");
            assert_eq!(result["deploymentEnabled"], false);
        }
    }
}
