//! Synthetic service graphs. A complete route lookup still says nothing
//! about link state, gateway reachability or return traffic.
use serde_json::Value;
use studio_validation::predict;

const BASE:&str="sys global-settings { hostname isolated.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const ROUTE: &str = "net route /Common/static_path { network 192.0.2.0/24 gw 198.51.100.20 }\n";
const SERVICE:&str="net vlan /Common/customer { tag 515 }
net vlan /Common/border { tag 517 }
net self /Common/self_a { address 203.0.113.10/24 vlan /Common/customer allow-service none }
net self /Common/self_b { address 198.51.100.10/24 vlan /Common/border allow-service none }
net route /Common/static_path { network 192.0.2.0/24 gw 198.51.100.20 }
ltm node /Common/primary { address 192.0.2.21 }
ltm node /Common/secondary { address 192.0.2.222 }
ltm pool /Common/backends { members { /Common/primary:9001 { address 192.0.2.21 } /Common/secondary:9001 { address 192.0.2.222 } } monitor /Common/http }
ltm virtual /Common/public_service { destination /Common/203.0.113.5:8443 source 203.0.113.0/24 ip-protocol tcp pool /Common/backends profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } } source-address-translation { type automap } vlans { /Common/customer } vlans-enabled }
";

fn check(base: &str, change: &str, expected: &str) -> Value {
    let r = predict(base, change).unwrap_or_else(|| panic!("{change}"));
    assert_eq!(r["result"]["prediction"], expected, "{r}\n{change}");
    for key in ["eligible", "nativeVerified", "deploymentEnabled"] {
        assert_eq!(r[key], false);
    }
    if expected == "MODELED_PASS" {
        assert_eq!(r["strict"], "PASS");
        assert_eq!(r["result"]["code"], "STRICT_PASS");
        assert_eq!(r["result"]["scope"], "GATEWAY_SERVICE");
        assert!(r["result"]["action"]
            .as_str()
            .unwrap()
            .contains("Traffic and return paths are unverified"));
    } else {
        assert_ne!(r["strict"], "PASS");
    }
    r
}

#[test]
fn modeled_removal_keeps_next_hop_and_access_cautions() {
    let standard = SERVICE.replace(":8443", ":443").replace(":9001", ":8080");
    let custom = SERVICE.replace(":8443", ":9443").replace(":9001", ":9080");
    for (change, hint) in [
        (standard.replace("198.51.100.20", "198.51.100.0"), "network or broadcast"),
        (standard.replace("198.51.100.20", "198.51.100.255"), "network or broadcast"),
        (custom.replace(" allow-service none", ""), "implicit self IP service access"),
    ] {
        let result = check(BASE, &change, "MODELED_PASS");
        assert!(result["result"]["action"].as_str().unwrap().contains(hint));
    }
}

#[test]
fn modeled_pass_keeps_member_path_and_ingress_cautions() {
    for base in [BASE.to_string(), BASE.replace(" asm ", " apm ")] {
        for declaration in [
            SERVICE.to_string(),
            SERVICE.replace(" /Common/clientssl { context clientside }", ""),
        ] {
            for (from,to,hint) in [
                ("198.51.100.20","198.51.100.25","Both member addresses"),
                (ROUTE,"","Neither member"),
                ("192.0.2.0/24","192.0.2.0/25","Only the first member"),
                ("192.0.2.0/24","192.0.2.128/25","Only the second member"),
                ("192.0.2.21","198.51.100.21","first member shares"),
                ("198.51.100.20","203.0.113.22","client network"),
                ("ltm node /Common/primary","net route /Common/narrow { network 192.0.2.128/25 gw 203.0.113.22 }\nltm node /Common/primary","more specific route"),
                ("vlan /Common/border allow-service","vlan /Common/customer allow-service","Both self IPs"),
                ("vlans { /Common/customer","vlans { /Common/border","restricted to the server VLAN"),
                ("vlans-enabled","vlans-disabled","excludes the client VLAN"),
                ("type automap","type none","return path"),
                (" /Common/http { }","","HTTP parsing is absent"),
            ]{
                let proposal=declaration.replace(from,to);
                assert_ne!(proposal,declaration);
                let v=check(&base,&proposal,"MODELED_PASS");
                assert!(v["result"]["action"].as_str().unwrap().contains(hint),"{v}");
            }
        }
    }
}

#[test]
fn unsupported_graphs_do_not_borrow_advice() {
    for (base, change) in [
        (
            format!("{BASE}ltm pool /Common/additional {{ }}\n"),
            SERVICE.to_string(),
        ),
        (
            BASE.to_string(),
            format!("{SERVICE}ltm pool /Common/additional {{ }}\n"),
        ),
        (
            BASE.to_string(),
            SERVICE.replace("192.0.2.222", "192.0.2.55"),
        ),
        (
            BASE.to_string(),
            SERVICE.replace("203.0.113.0/24", "203.0.113.0/25"),
        ),
        (
            BASE.to_string(),
            SERVICE
                .replace("vlans-enabled", "vlans-disabled")
                .replace("type automap", "type none"),
        ),
        (
            BASE.to_string(),
            SERVICE.replace(
                " /Common/http { }",
                " /Common/http { } /Common/oneconnect { }",
            ),
        ),
        (
            BASE.to_string(),
            SERVICE.replace("secondary:9001", "secondary:9002"),
        ),
    ] {
        let v = predict(&base, &change).unwrap();
        assert!(v["result"]["scope"].is_null());
        assert_ne!(v["result"]["prediction"], "ACCEPTANCE_POSSIBLE", "{v}");
        assert!(
            !v["result"]["action"]
                .as_str()
                .unwrap()
                .contains("No VLAN ports are bound"),
            "{v}"
        );
    }
}

#[test]
fn implicit_self_access_retains_the_review_for_each_omission() {
    for (proposal, count) in [
        (SERVICE.replacen(" allow-service none", "", 1), 1),
        (SERVICE.replace("/border allow-service none", "/border"), 1),
        (SERVICE.replace(" allow-service none", ""), 2),
    ] {
        let r = check(BASE, &proposal, "ACCEPTANCE_POSSIBLE");
        assert_eq!(r["strict"], "REVIEW");
        assert_eq!(r["result"]["code"], "GATEWAY_SERVICE");
        assert_eq!(
            r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|c| **c == "SELF_SERVICE_SCOPE")
                .count(),
            count
        );
        assert!(r["result"]["action"]
            .as_str()
            .unwrap()
            .contains("implicit self IP"));
        check(BASE, &proposal.replace("tag 517", "tag 515"), "UNKNOWN");
    }
}

#[test]
fn accepted_unusable_next_hops_cannot_enable_recovery_or_deployment() {
    for gateway in ["198.51.100.0", "198.51.100.255"] {
        let change = SERVICE.replace("198.51.100.20", gateway);
        let result = check(BASE, &change, "ACCEPTANCE_POSSIBLE");
        assert_eq!(result["strict"], "REVIEW");
        assert_eq!(result["result"]["code"], "GATEWAY_SERVICE");
        assert!(result["result"]["action"]
            .as_str()
            .unwrap()
            .contains("distinct unicast host"));
        for code in ["ROLLBACK_REQUIRED", "UNRESOLVED"] {
            assert!(result["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == code));
        }
        for more in [
            change.replace("tag 517", "tag 515"),
            change.replace(
                "pool /Common/backends profiles",
                "pool /Common/absent profiles",
            ),
            change.replace("192.0.2.0/24", "192.0.2.0/25"),
            change.replace(
                "vlan /Common/border allow",
                "vlan /Common/unavailable allow",
            ),
            format!("{change}ltm pool /Common/unrelated {{ }}\n"),
        ] {
            assert_ne!(more, change);
            assert_ne!(
                predict(BASE, &more).unwrap()["result"]["prediction"],
                "ACCEPTANCE_POSSIBLE"
            );
        }
    }
}

#[test]
fn distinguish_route_geometry_and_vlan_failures() {
    check(BASE, SERVICE, "MODELED_PASS");
    // Previously these generated advisory-only GATEWAY_* results. Keep the
    // specific cause and diagnostic when strict validation blocks earlier.
    for (before,after,code,id,count) in [
        ("tag 517","tag 515","SHARED_TAG","01070337",1),
        ("198.51.100.20","198.51.100.10","UNRESOLVED","01070734",1),
        ("198.51.100.20","192.0.2.22","ROUTE_SCOPE","01070330",1),
        ("192.0.2.0/24","192.0.2.155/24","ROUTE_SCOPE","01070287",1),
        ("192.0.2.0/24","203.0.113.0/24","ROUTE_SCOPE","01070353",1),
        ("ltm node /Common/primary","net route /Common/ambiguous { network 192.0.2.0/24 gw 198.51.100.22 }\nltm node /Common/primary","ROUTE_SCOPE","01070734",2),
    ] {
        let change=SERVICE.replace(before,after);
        let result=check(BASE,&change,"REJECTION_RISK");
        assert_eq!(result["strict"],"FAIL");
        assert_eq!(result["result"]["code"],"STRICT_FAILURE");
        let tx=bigip_offline::verify_config("merge",BASE,&change,"","17.5.1.6",0,None,true);
        assert_eq!(tx["rollback_gate"]["verified"],false);
        let findings=tx["findings"].as_array().unwrap();
        assert_eq!(findings.iter().filter(|f| f["level"]=="FAIL" && f["code"]==code
            && f["message"].as_str().unwrap().contains(id)).count(),count);
        assert_ne!(change,SERVICE);
    }
}
