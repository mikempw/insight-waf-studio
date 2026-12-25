//! Empty-lab merge predictions are separate from an arbitrary export.
use bigip_offline::verify_config;
use serde_json::Value;

fn lab(module: &str) -> String {
    format!("sys global-settings {{ hostname service.lab.invalid }}\nsys provision ltm {{ level nominal }}\nsys provision {module} {{ level nominal }}\n")
}
fn merge(base: &str, text: &str) -> Value {
    verify_config("merge", base, text, "", "17.5.1.6", 0, None, true)
}
fn failed(v: &Value, code: &str) -> bool {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["level"] == "FAIL" && f["code"] == code)
}
fn check(text: &str, code: &str, repair: &str) {
    for module in ["asm", "apm"] {
        let base = lab(module);
        let before = merge(&base, text);
        assert!(failed(&before, code), "{text}: {}", before["findings"]);
        assert_eq!(before["forward_status"], "FAIL");
        assert_eq!(before["rollback_gate"]["verified"], false);
        assert_eq!(before["native_verified"], false);
        let after = merge(&base, repair);
        assert!(!failed(&after, code), "{repair}: {}", after["findings"]);
        let existing = format!("{base}ltm pool /Common/elsewhere {{ }}\n");
        assert!(!failed(&merge(&existing, text), code));
    }
}

fn service(local: &str, net: &str, gw: &str) -> String {
    format!("net vlan /Common/out {{ tag 114 }}\nnet vlan /Common/back {{ tag 115 }}\nnet self /Common/local {{ address {local} vlan /Common/back allow-service none }}\nnet route /Common/remote {{ network {net} gw {gw} }}\n")
}

#[test]
fn route_rejections_use_normalized_prefix_and_direct_attachment() {
    let v4 = service("10.0.1.1/24", "10.0.2.0/24", "10.0.1.2");
    let v6 = service("2001:db8:2::1/64", "2001:db8:3::/64", "2001:db8:2::2");
    for (base, token, value, code) in [
        (&v4, "10.0.2.0/24", "10.0.2.5/24", "ROUTE_SCOPE"),
        (&v4, "10.0.2.0/24", "10.0.1.0/24", "ROUTE_SCOPE"),
        (&v4, "10.0.1.2", "10.0.2.5", "ROUTE_SCOPE"),
        (&v4, "10.0.1.2", "10.0.4.1", "UNRESOLVED"),
        (&v4, "10.0.1.1/24", "10.0.1.1/33", "SELF_ADDRESS"),
        (&v4, "tag 115", "tag 114", "SHARED_TAG"),
        (&v6, "2001:db8:2::2", "2001:0db8:2:0::1", "UNRESOLVED"),
        (&v6, "2001:db8:2::2", "10.0.1.2", "ROUTE_SCOPE"),
        (&v6, "2001:db8:3::/64", "2001:db8:3::/129", "ROUTE_SCOPE"),
        (&v6, "2001:db8:2::1/64", "2001:db8:2::1/128", "UNRESOLVED"),
    ] {
        check(&base.replace(token, value), code, base);
    }
    check(
        &format!(
            "{v6}net route /Common/alias {{ network 2001:0db8:0003:0000::/64 gw 2001:db8:2::4 }}\n"
        ),
        "ROUTE_SCOPE",
        &v6,
    );
}

#[test]
fn accepted_or_ambiguous_gateway_literals_stay_under_review() {
    for gateway in ["10.0.1.0", "10.0.1.255", "2001:db8:2::"] {
        let text = if gateway.contains(':') {
            service("2001:db8:2::1/64", "2001:db8:3::/64", gateway)
        } else {
            service("10.0.1.1/24", "10.0.2.0/24", gateway)
        };
        let result = merge(&lab("asm"), &text);
        assert_eq!(result["forward_status"], "REVIEW", "{}", result["findings"]);
        assert_ne!(result["rollback_gate"]["verified"], true);
    }
    let mut scoped = service("10.0.1.1/24", "10.0.2.0/24", "10.0.3.2");
    scoped.push_str("net route-domain /Common/branch { id 10 }\n");
    assert!(!failed(&merge(&lab("apm"), &scoped), "UNRESOLVED"));
}

#[test]
fn source_family_and_snat_domains_are_distinct_from_prefix_syntax() {
    let listener="ltm virtual /Common/store { destination /Common/10.0.1.5:443 source 198.18.0.0/24 ip-protocol tcp profiles { /Common/tcp { } } }";
    for bad in ["198.18.0.0/33", "198.18.0.4/255.255.255.0", "2001:db8::/64"] {
        check(
            &listener.replace("198.18.0.0/24", bad),
            "SOURCE_PREFIX",
            listener,
        );
    }
    let translations="ltm snat-translation /Common/one { address 198.18.0.5 }\nltm snat-translation /Common/two { address 198.18.0.6 }";
    check(
        &translations.replace("198.18.0.6", "198.18.0.5"),
        "SNAT_TRANSLATION_DUPLICATE",
        translations,
    );
    check(
        &translations.replace("198.18.0.6", "198.18.0.6%99"),
        "UNKNOWN_RD",
        translations,
    );
}
