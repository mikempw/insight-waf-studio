//! One listener can be removed in the model. Keep service delivery blocked
//! and never infer a working DNS resolver or TLS session from the inverse.
use serde_json::json;
use studio_validation::{predict, VERSION};

const LAB: &str = "sys global-settings { hostname lab.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const DNS: &str = "ltm virtual /Common/flow91_listener { destination /Common/198.51.100.96:443 ip-protocol udp profiles { /Common/udp { } /Common/dns { } } }\n";
const TLS: &str = "ltm virtual /Common/flow91_listener { destination /Common/198.51.100.96:443 ip-protocol udp profiles { /Common/udp { } /Common/clientssl { context clientside } } }\n";

fn assert_advisory(base: &str, change: &str, code: &str, check: &str) {
    let prediction = predict(base, change).unwrap();
    assert_eq!(prediction["strict"], "PASS", "{prediction}");
    assert_eq!(prediction["result"]["prediction"], "MODELED_PASS");
    assert_eq!(prediction["result"]["code"], "STRICT_PASS");
    assert_eq!(prediction["findings"], json!([]));
    for key in ["nativeVerified", "deploymentEnabled", "eligible"] {
        assert_eq!(prediction[key], false);
    }
    let tx = bigip_offline::verify_config("merge", base, change, "", VERSION, 0, None, true);
    assert_eq!(tx["rollback_gate"]["verified"], true);
    assert_eq!(tx["change_report"]["decision"], "BLOCK");
    let risk = &tx["change_report"]["factors"][0];
    assert_eq!(risk["code"], code);
    assert_eq!(risk["points"], 80);
    assert!(risk["reason"].as_str().unwrap().contains(check));
    assert_eq!(tx["native_verified"], false);
    for key in ["proposal", "baseline"] {
        assert_eq!(prediction[key], tx["change_report"]["sha256"][key]);
    }
}

#[test]
fn modeled_dns_and_udp_client_tls_remain_blocked_on_both_lab_profiles() {
    for base in [LAB.to_owned(), LAB.replace("asm", "apm")] {
        for change in [DNS.to_owned(), DNS.replace("udp", "tcp")] {
            assert_advisory(&base, &change, "DNS_SCOPE", "Verify queries");
        }
        assert_advisory(&base, TLS, "UDP_CLIENTSSL_REVIEW", "handshake");
        let renamed = TLS
            .replace("flow91_listener", "shop-west")
            .replace("198.51.100.96", "203.0.113.20")
            .replace(" profiles ", "\r\n  profiles ");
        assert_advisory(&base, &renamed, "UDP_CLIENTSSL_REVIEW", "handshake");
    }
}

fn no_listener_advisory(base: &str, change: &str) {
    let prediction =
        predict(base, change).unwrap_or_else(|| panic!("missing prediction for {base}{change}"));
    assert!(
        !matches!(
            prediction["result"]["code"].as_str(),
            Some("DNS_SCOPE" | "UDP_CLIENTSSL_REVIEW")
        ),
        "unexpected listener advice for {base}{change}: {prediction}"
    );
    assert_eq!(prediction["eligible"], false);
}

#[test]
fn advice_requires_a_modeled_lab_inventory_and_explicit_profile_scope() {
    for change in [DNS, &DNS.replace("udp", "tcp"), TLS] {
        for base in [
            LAB.replace("lab.example.invalid", "shop.example.org"),
            LAB.replace("asm", "afm"),
            LAB.replace("sys provision ltm { level nominal }\n", ""),
            format!("{LAB}ltm node /Common/backend {{ address 192.0.2.50 }}\n"),
            format!("{LAB}sys provision gtm {{ level nominal }}\n"),
        ] {
            no_listener_advisory(&base, change);
        }
    }
}

#[test]
fn unknown_fields_and_unmeasured_shapes_never_inherit_the_listener_advisory() {
    for change in [DNS, &DNS.replace("udp", "tcp"), TLS] {
        for other in [
            change.replace(" destination ", " unknown-flag enabled destination "),
            change.replace(" profiles ", " profiles-extra enabled profiles "),
            change.replace(" } } }\n", " unknown-field value } } }\n"),
            change.replace(" } }\n", " /Common/http { } } }\n"),
            change.replace("/Common/flow91_listener", "/Tenant/flow91_listener"),
            change.replace("198.51.100.96", "10.0.0.9"),
            change.replace("198.51.100.96", "198.51.100.0"),
            change.replace("198.51.100.96", "198.51.100.255"),
            change.replace(":443", ":53"),
            format!("{change}ltm node /Common/other {{ address 192.0.2.5 }}\n"),
            format!("# extra input\n{change}"),
            format!("{}{change}", " ".repeat(513)),
        ] {
            assert_ne!(other, change);
            no_listener_advisory(LAB, &other);
        }
    }
    for other in [
        TLS.replace("clientside", "serverside"),
        TLS.replace("clientside", "all"),
        TLS.replace("clientssl", "serverssl")
            .replace("clientside", "serverside"),
        TLS.replace("/Common/udp", "/Common/tcp"),
        DNS.replace("ip-protocol udp", "ip-protocol tcp"),
    ] {
        no_listener_advisory(LAB, &other);
    }
}
