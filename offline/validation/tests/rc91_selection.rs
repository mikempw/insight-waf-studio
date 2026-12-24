use studio_validation::predict;
const BASE: &str = "sys global-settings { hostname lab.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const CHANGE: &str = "ltm node /Common/lab_one { address 192.0.2.81 }
ltm pool /Common/lab_pool1 { members { /Common/lab_one:8443 { address 192.0.2.81 } } }
ltm node /Common/lab_two { address 192.0.2.82 }
ltm pool /Common/lab_pool2 { members { /Common/lab_two:8443 { address 192.0.2.82 } } }
ltm virtual /Common/lab_public { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/lab_pool1 profiles { /Common/tcp { } } }
ltm virtual /Common/lab_region { destination /Common/198.51.100.91:443 source 192.0.2.0/25 ip-protocol tcp pool /Common/lab_pool2 profiles { /Common/tcp { } } }
";

#[test]
fn listener_advisory_does_not_authorize_recovery_or_deployment() {
    for provision in ["asm", "apm"] {
        let result = predict(&BASE.replace("asm", provision), CHANGE).unwrap();
        assert_eq!(result["strict"], "REVIEW");
        assert_eq!(result["result"]["code"], "LISTENER_SELECTION");
        assert_eq!(result["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
        for key in ["nativeVerified", "deploymentEnabled", "eligible"] {
            assert_eq!(result[key], false);
        }
    }
}

#[test]
fn outside_the_tested_service_shape_the_advisory_does_not_apply() {
    for change in [
        CHANGE.replace("192.0.2.0/25", "192.0.2.0/26"),
        CHANGE.replace("192.0.2.0/25", "192.0.2.3%0/24"),
        CHANGE.replace("192.0.2.81", "192.0.2.84"),
        CHANGE.replace(
            "pool /Common/lab_pool2 profiles",
            "pool /Common/lab_pool1 profiles",
        ),
        CHANGE.replace("ip-protocol", "disabled ip-protocol"),
        CHANGE.replace("source 192.0.2.0/25 ", ""),
        format!("{CHANGE}ltm pool /Common/unrelated {{ }}\n"),
    ] {
        let result = predict(BASE, &change).unwrap();
        assert_ne!(result["result"]["code"], "LISTENER_SELECTION");
    }
    let base = format!("{BASE}ltm pool /Common/unrelated {{ }}\n");
    let result = predict(&base, CHANGE).unwrap();
    assert_ne!(result["result"]["code"], "LISTENER_SELECTION");
}
