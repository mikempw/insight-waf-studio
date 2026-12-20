use bigip_offline::analyze;

const BASE: &str = "sys global-settings { hostname lab.example.invalid }\n";

#[test]
fn ldap_diagnostics_are_scoped_to_observed_shapes_and_release() {
    for (extra, id) in [
        ("", "01071175"),
        ("admin-dn cn=other,dc=invalid", "01071176"),
    ] {
        let text = format!("apm aaa ldap /Common/other {{ address 192.0.2.90 {extra} }}\n");
        let result = analyze("merge", BASE, &text, "", "17.5.1.6", 0);
        assert!(
            result["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["f5_reference"]["message_id"] == id),
            "{result}"
        );
        assert_ne!(result["status"], "PASS");
        for (mode, target) in [("compare", "17.5.1.6"), ("merge", "17.1.0")] {
            let other = analyze(mode, BASE, &text, "", target, 0);
            assert!(!other.to_string().contains(id));
        }
    }
}

#[test]
fn wideip_pool_lookup_uses_the_whole_proposal() {
    let wideip = "gtm wideip a /Common/test.example.invalid { pools { /Common/apps { } } }\n";
    let missing = analyze("merge", BASE, wideip, "", "17.5.1.6", 0);
    assert!(missing.to_string().contains("01070233"));
    let together = format!("{wideip}gtm pool a /Common/apps {{ }}\n");
    let included = analyze("merge", BASE, &together, "", "17.5.1.6", 0);
    assert!(!included.to_string().contains("01070233"));
    assert_ne!(included["status"], "PASS");
}

#[test]
fn category_display_name_is_a_creation_constraint() {
    let empty = "sys url-db url-category /Common/category { }\n";
    let named = "sys url-db url-category /Common/category { display-name demo }\n";
    for (base, candidate, expected) in [
        (BASE, empty, true),
        (BASE, named, false),
        (named, empty, false),
    ] {
        let result = analyze("merge", base, candidate, "", "17.5.1.6", 0);
        assert_eq!(
            result.to_string().contains("URL_CATEGORY_DISPLAY_NAME"),
            expected,
            "{result}"
        );
    }
}
