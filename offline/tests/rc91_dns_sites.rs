//! Modeled service links and structural removal. No query or prober traffic.
use bigip_offline::verify_config;
use serde_json::Value;
const BASE: &str =
    "sys global-settings { hostname lab.example.invalid }\nsys provision gtm { level nominal }\n";
const TEXT:&str="gtm datacenter /Common/east { }
gtm datacenter /Common/west { }
gtm monitor tcp /Common/probe { defaults-from /Common/tcp interval 5 timeout 16 }
gtm server /Common/primary { datacenter /Common/east product generic-host devices { host_a { addresses { 198.51.100.11 } } } virtual-servers { alpha { destination 198.51.100.11:443 monitor /Common/probe } } }
gtm server /Common/secondary { datacenter /Common/west product generic-host devices { host_b { addresses { 198.51.100.12 } } } virtual-servers { bravo { destination 198.51.100.12:443 monitor /Common/probe } } }
gtm pool a /Common/targets { load-balancing-mode global-availability alternate-mode none fallback-mode none ttl 5 members { /Common/primary:alpha { member-order 0 } /Common/secondary:bravo { member-order 1 } } }
gtm wideip a /Common/shop.example.invalid { pools { /Common/targets { order 0 } } }
";
const UNDO: &str = "delete gtm wideip a /Common/shop.example.invalid
delete gtm pool a /Common/targets
delete gtm server /Common/primary
delete gtm server /Common/secondary
delete gtm monitor tcp /Common/probe
delete gtm datacenter /Common/east
delete gtm datacenter /Common/west";
fn review(text: &str, undo: Option<&str>) -> Value {
    let r = verify_config("merge", BASE, text, "", "17.5.1.6", 0, undo, true);
    assert_ne!(r["status"], "PASS", "{r}");
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["rollback_gate"]["verified"], false);
    r
}
fn has(r: &Value, code: &str) -> bool {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == code)
}
fn edge(r: &Value, consumer: &str, prerequisite: &str) -> bool {
    let graph = &r["dependency_map"];
    let id = |k: &str| {
        graph["objects"]
            .as_array()
            .unwrap()
            .iter()
            .position(|x| x == k)
            .unwrap()
    };
    graph["after"]["dependencies"][id(consumer)]
        .as_array()
        .unwrap()
        .contains(&Value::from(id(prerequisite)))
}

#[test]
fn external_services_link_to_their_own_gtm_objects() {
    let r = review(TEXT, None);
    assert!(has(&r, "DNS_SITE_COVERAGE"));
    for (consumer, dependency) in [
        (
            "gtm wideip a /Common/shop.example.invalid",
            "gtm pool a /Common/targets",
        ),
        ("gtm pool a /Common/targets", "gtm server /Common/primary"),
        ("gtm pool a /Common/targets", "gtm server /Common/secondary"),
        ("gtm server /Common/primary", "gtm datacenter /Common/east"),
        (
            "gtm server /Common/secondary",
            "gtm monitor tcp /Common/probe",
        ),
    ] {
        assert!(edge(&r, consumer, dependency));
    }
    assert!(!edge(
        &r,
        "gtm server /Common/primary",
        "gtm datacenter /Common/west"
    ));
    for src in [
        TEXT.to_owned(),
        TEXT.replace(":443", ":8443"),
        TEXT.replace("198.51.100.11", "198.51.100.88"),
        TEXT.replace(
            "addresses { 198.51.100.12 }",
            "addresses { 198.51.100.12 { } }",
        ),
    ] {
        let report = review(&src, Some(UNDO));
        assert_eq!(
            report["manual_rollback"]["matches_baseline"], true,
            "{report}"
        );
        assert_eq!(report["manual_rollback"]["status"], "REVIEW");
        assert!(has(&report, "UNDO_STRUCTURE_ONLY"));
        assert!(!has(&report, "DNS_SITE_DESTINATION"));
    }
}
#[test]
fn unresolved_references_are_checked_against_typed_namespaces() {
    for (from, to, code) in [
        (
            "datacenter /Common/east product",
            "datacenter /Other/east product",
            "DNS_SITE_DATACENTER",
        ),
        (
            "monitor /Common/probe",
            "monitor /Other/probe",
            "DNS_SITE_MONITOR",
        ),
        ("primary:alpha", "missing:alpha", "DNS_SITE_SERVER"),
        ("primary:alpha", "primary:bravo", "DNS_SITE_VIRTUAL"),
        ("secondary:bravo", "primary:alpha", "DNS_SITE_DUPLICATE"),
        ("member-order 1", "member-order 0", "DNS_SITE_MEMBER_ORDER"),
        ("member-order 1", "order 1", "DNS_SITE_MEMBER_ORDER"),
        (
            "member-order 1",
            "member-order 1 member-order 2",
            "DNS_SITE_MEMBER_ORDER",
        ),
        ("monitor /Common/probe", "", "DNS_SITE_HEALTH"),
        (
            "198.51.100.11:443",
            "198.51.100.11:0",
            "DNS_SITE_DESTINATION",
        ),
        (
            "addresses { 198.51.100.11 }",
            "addresses { 198.51.100.999 }",
            "DNS_SITE_DEVICE",
        ),
        (
            "addresses { 198.51.100.11 }",
            "addresses { 198.51.100.11 198.51.100.11 }",
            "DNS_SITE_DEVICE",
        ),
        ("198.51.100.11:443", "2001:db8::1.443", "DNS_SITE_FAMILY"),
    ] {
        let report = review(&TEXT.replace(from, to), None);
        assert!(has(&report, code), "{to} {code}: {}", report["findings"]);
    }
    let ambiguous=format!("gtm monitor http /Common/probe {{ defaults-from /Common/http interval 5 timeout 16 }}\n{TEXT}");
    assert!(has(&review(&ambiguous, None), "DNS_SITE_MONITOR_SCOPE"));
    let wrong = TEXT.replace("gtm monitor tcp", "ltm monitor tcp");
    assert!(has(&review(&wrong, None), "DNS_SITE_MONITOR"));
}
#[test]
fn ordering_is_diagnostic_and_restoration_never_grants_release() {
    for index in [0, 2, 3, 5] {
        let mut declared = TEXT.lines().collect::<Vec<_>>();
        let held = declared.remove(index);
        declared.push(held);
        assert!(has(&review(&declared.join("\n"), None), "DNS_SITE_ORDER"));
    }
    for index in [1, 2, 4, 5] {
        let mut commands = UNDO.lines().collect::<Vec<_>>();
        let first = commands.remove(index);
        commands.insert(0, first);
        let r = review(TEXT, Some(&commands.join("\n")));
        assert!(has(&r, "DNS_SITE_DELETE_ORDER"));
        assert_eq!(r["manual_rollback"]["matches_baseline"], false);
    }
    for index in 0..UNDO.lines().count() {
        let mut commands = UNDO.lines().collect::<Vec<_>>();
        commands.remove(index);
        let r = review(TEXT, Some(&commands.join("\n")));
        assert_eq!(r["manual_rollback"]["matches_baseline"], false);
        assert!(has(&r, "ROLLBACK_INCOMPLETE"));
    }
}
#[test]
fn only_new_bounded_service_shapes_can_be_removed() {
    let prober="gtm server /Common/big { datacenter /Common/east product bigip devices { node { addresses { 198.51.100.20 } } } virtual-server-discovery disabled }\n";
    let r = review(
        &format!("{TEXT}{prober}"),
        Some(&format!("delete gtm server /Common/big\n{UNDO}")),
    );
    assert_eq!(r["manual_rollback"]["matches_baseline"], true);
    for (from, to) in [
        (
            "product generic-host",
            "product generic-host unexpected value",
        ),
        ("product generic-host", "product unknown"),
        (
            "monitor /Common/probe",
            "monitor /Common/probe unexpected value",
        ),
        (
            "addresses { 198.51.100.11 }",
            "addresses { 198.51.100.11 { translation 192.0.2.2 } }",
        ),
        ("addresses { 198.51.100.11 }", "addresses { }"),
    ] {
        let r = review(&TEXT.replacen(from, to, 1), Some(UNDO));
        assert_eq!(r["manual_rollback"]["matches_baseline"], false, "{r}");
        assert!(has(&r, "TRANSACTION"));
    }
    let old = TEXT
        .lines()
        .find(|s| s.starts_with("gtm server /Common/primary "))
        .unwrap();
    let prior = format!("{BASE}{}\n", old.replace(":443", ":8080"));
    let r = verify_config("merge", &prior, TEXT, "", "17.5.1.6", 0, Some(UNDO), true);
    assert_ne!(r["manual_rollback"]["matches_baseline"], true);
    assert!(has(&r, "TRANSACTION"));
    let other = verify_config("merge", BASE, TEXT, "", "17.5.1.5", 0, Some(UNDO), true);
    assert!(!has(&other, "DNS_SITE_COVERAGE"));
    assert_ne!(other["manual_rollback"]["matches_baseline"], true);
    let cmd = verify_config(
        "transaction",
        &format!("{BASE}{TEXT}"),
        "delete gtm server /Common/primary",
        "",
        "17.5.1.6",
        0,
        None,
        true,
    );
    assert_eq!(cmd["status"], "FAIL");
}
