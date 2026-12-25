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
        let base = BASE.replace("asm", provision);
        for service in [
            CHANGE.to_owned(),
            CHANGE.replace("192.0.2.81", "192.0.2.84"),
        ] {
            let model = predict(&base, &service).unwrap();
            assert_eq!(model["strict"], "PASS");
            assert_eq!(model["result"]["prediction"], "MODELED_PASS");
            for key in ["nativeVerified", "deploymentEnabled", "eligible"] {
                assert_eq!(model[key], false);
            }
        }
        // Same source and port with overlapping protocols cannot establish an
        // unambiguous listener, even though the declaration was accepted.
        let overlap=CHANGE.replace("source 192.0.2.0/25 ip-protocol tcp pool /Common/lab_pool2 profiles { /Common/tcp { } }","ip-protocol any pool /Common/lab_pool2");
        let result = predict(&base, &overlap).unwrap();
        assert_eq!(result["strict"], "PASS");
        assert_eq!(result["result"]["code"], "STRICT_PASS");
        assert_eq!(result["result"]["prediction"], "MODELED_PASS");
        let tx = bigip_offline::verify_config("merge", &base, &overlap, "", "17.5.1.6", 0, None, true);
        assert_eq!(tx["rollback_gate"]["verified"], true);
        assert_eq!(tx["change_report"]["decision"], "BLOCK");
        assert_eq!(tx["change_report"]["factors"][0]["code"], "LISTENER_OVERLAP");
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
        assert_ne!(result["strict"], "PASS", "{change}");
    }
    let base = format!("{BASE}ltm pool /Common/unrelated {{ }}\n");
    let result = predict(&base, CHANGE).unwrap();
    assert_ne!(result["result"]["code"], "LISTENER_SELECTION");
}
