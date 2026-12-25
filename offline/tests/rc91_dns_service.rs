//! Eligibility is specific to the explicit, synthetic baseline. These tests
//! do not contact a prober, send DNS queries or change a device.
use bigip_offline::verify_config;
use serde_json::Value;

const INVENTORY: &str =
    "sys global-settings { hostname example.lab.invalid }\nsys provision ltm { level nominal }\n";
const PROVISION: &str = "sys provision gtm { level nominal }\n";
const PUBLISH:&str="gtm datacenter /Common/north { }
gtm datacenter /Common/south { }
gtm monitor tcp /Common/monitor { defaults-from /Common/tcp interval 5 timeout 16 }
gtm server /Common/server_a { datacenter /Common/north product generic-host devices { one { addresses { 192.0.2.60 } } } virtual-servers { red { destination 192.0.2.60:443 monitor /Common/monitor } } }
gtm server /Common/server_b { datacenter /Common/south product generic-host devices { two { addresses { 192.0.2.61 { } } } } virtual-servers { blue { destination 192.0.2.61:443 monitor /Common/monitor } } }
gtm pool a /Common/web { load-balancing-mode global-availability alternate-mode none fallback-mode none ttl 5 members { /Common/server_b:blue { member-order 1 } /Common/server_a:red { member-order 0 } } }
gtm wideip a /Common/store.example.invalid { pools { /Common/web { order 0 } } }
";
const PROBER:&str="gtm server /Common/tester { datacenter /Common/north product bigip devices { three { addresses { 192.0.2.62 } } } virtual-server-discovery disabled }\n";
const LISTENERS:&str="ltm profile dns /Common/lookups { defaults-from /Common/dns }
ltm virtual /Common/answer_tcp { destination /Common/203.0.113.35:53 ip-protocol tcp profiles { /Common/tcp { } /Common/lookups { } } }
ltm virtual /Common/answer_udp { destination /Common/203.0.113.35:53 ip-protocol udp profiles { /Common/udp { } /Common/lookups { } } }
";

fn validate(base: &str, change: &str, undo: Option<&str>) -> Value {
    let report = verify_config("merge", base, change, "", "17.5.1.6", 0, undo, true);
    assert_eq!(report["native_verified"], false);
    report
}

#[test]
fn independent_inverse_restores_every_object_and_enforces_dependency_order() {
    let change =
        PUBLISH.replace("gtm monitor tcp", &format!("{PROBER}gtm monitor tcp")) + LISTENERS;
    for profile in ["asm", "apm"] {
        let original = format!("{INVENTORY}sys provision {profile} {{ level nominal }}\n");
        let base = format!("{original}{PROVISION}");
        for text in [PUBLISH, change.as_str()] {
            let generated = validate(&base, text, None);
            assert_eq!(generated["status"], "PASS", "{}", generated["findings"]);
            assert_eq!(generated["generated_rollback"]["matches_baseline"], true);
            assert_eq!(generated["generated_rollback"]["native_verified"], false);
            let script = generated["generated_rollback"]["script"].as_str().unwrap();
            let supplied = validate(&base, text, Some(script));
            assert_eq!(supplied["manual_rollback"]["matches_baseline"], true);
            assert_eq!(supplied["rollback_gate"]["verified"], true);
            let steps = script.lines().collect::<Vec<_>>();
            assert_eq!(steps.len(), text.lines().count());
            for i in 0..steps.len() {
                let mut incomplete = steps.clone();
                incomplete.remove(i);
                let missing = validate(&base, text, Some(&incomplete.join("\n")));
                assert_eq!(missing["status"], "FAIL");
                assert_eq!(missing["rollback_gate"]["verified"], false);
            }
            for phrase in [
                "pool a",
                "server",
                "datacenter",
                "monitor tcp",
                "profile dns",
            ] {
                if let Some(index) = steps.iter().position(|s| s.contains(phrase)) {
                    let mut early = steps.clone();
                    early.swap(0, index);
                    let bad = validate(&base, text, Some(&early.join("\n")));
                    assert_eq!(bad["status"], "FAIL", "{phrase}");
                    assert_eq!(bad["manual_rollback"]["steps"][0]["status"], "FAILED");
                    assert_eq!(bad["rollback_gate"]["verified"], false);
                }
            }
            for wrong in [
                original.clone(),
                format!("{original}sys provision gtm {{ level none }}\n"),
                format!("{original}sys provision lc {{ level nominal }}\n"),
            ] {
                for undo in [None, Some(script)] {
                    let held = validate(&wrong, text, undo);
                    assert_eq!(held["status"], "REVIEW");
                    assert_eq!(held["rollback_gate"]["verified"], false);
                    assert!(held["findings"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|f| f["code"] == "DNS_SITE_COVERAGE"));
                }
            }
        }
    }
}

#[test]
fn partial_or_ambiguous_sites_cannot_gain_a_modeled_pass() {
    let base = format!("{INVENTORY}{PROVISION}");
    for bad in [
        PUBLISH.replace("member-order 1", "member-order 0"),
        PUBLISH.replace("member-order 1", "member-order 3"),
        PUBLISH.replace("server_b:blue", "server_a:red"),
        PUBLISH.replace("server_a:red", "server_a:blue"),
        PUBLISH.replace("192.0.2.60:443", "192.0.2.61:443"),
        PUBLISH.replace("192.0.2.60:443", "192.0.2.60:8443"),
        PUBLISH.replace(" monitor /Common/monitor", ""),
        PUBLISH.replace(" monitor /Common/monitor", " monitor /Common/missing"),
        PUBLISH.replace("global-availability", "round-robin"),
        PUBLISH.replace("/Common/south product", "/Common/north product"),
        PUBLISH
            .replace("gtm monitor tcp", &format!("{PROBER}gtm monitor tcp"))
            .replace("192.0.2.62", "192.0.2.61"),
        format!("{PUBLISH}{LISTENERS}").replace("ip-protocol udp", "ip-protocol tcp"),
        format!("{PUBLISH}{LISTENERS}").replacen(":53 ", ":5353 ", 1),
    ] {
        assert_ne!(validate(&base, &bad, None)["status"], "PASS", "{bad}");
    }
    let (first, rest) = PUBLISH.split_once('\n').unwrap();
    assert_ne!(
        validate(&format!("{base}{first}\n"), rest, None)["status"],
        "PASS"
    );
    assert_ne!(
        verify_config("merge", &base, PUBLISH, "", "17.5.1.5", 0, None, true)["status"],
        "PASS"
    );
}

fn supplemental_examples() -> Vec<(String, &'static str)> {
    let sites = PUBLISH.replace(
        "/Common/server_b:blue { member-order 1 } /Common/server_a:red { member-order 0 }",
        "/Common/server_a:red { member-order 0 } /Common/server_b:blue { member-order 1 }",
    );
    let mut examples = Vec::new();
    for prefix in [
        "gtm datacenter /Common/north ",
        "gtm monitor tcp ",
        "gtm server ",
        "gtm pool a ",
    ] {
        let (late, mut rest): (Vec<_>, Vec<_>) = sites.lines().partition(|l| l.starts_with(prefix));
        rest.extend(late);
        examples.push((rest.join("\n") + "\n", "DNS_SITE_ORDER"));
    }
    let (profile, both) = LISTENERS.split_once('\n').unwrap();
    let (tcp, udp) = both.split_once('\n').unwrap();
    examples.push((format!("{sites}{both}{profile}\n"), "DNS_SITE_ORDER"));
    for listeners in [
        tcp.to_owned(),
        udp.to_owned(),
        both.replacen(".35:53", ".36:53", 1),
    ] {
        examples.push((
            format!("{sites}{profile}\n{listeners}\n"),
            "DNS_QUERY_TRANSPORT",
        ));
    }
    let rr = sites.replace("global-availability", "round-robin");
    let monitored = rr.replace("gtm monitor tcp", &format!("{PROBER}gtm monitor tcp"))
        + &both.replace("/Common/lookups", "/Common/dns");
    examples.push((rr, "DNS_SITE_METHOD"));
    examples.push((monitored, "DNS_SITE_METHOD"));
    examples
}

#[test]
fn supplemental_gtm_removals_always_retain_operational_risk() {
    for (text, code) in supplemental_examples() {
        for module in ["asm", "apm"] {
            let original = format!("{INVENTORY}sys provision {module} {{ level nominal }}\n");
            let base = format!("{original}{PROVISION}");
            let generated = validate(&base, &text, None);
            assert_eq!(
                generated["status"], "PASS",
                "{text} {}",
                generated["findings"]
            );
            let undo = generated["generated_rollback"]["script"].as_str().unwrap();
            let supplied = validate(&base, &text, Some(undo));
            for report in [&generated, &supplied] {
                assert_eq!(report["status"], "PASS");
                assert_eq!(report["rollback_gate"]["verified"], true);
                assert_eq!(report["change_report"]["decision"], "BLOCK");
                assert!(report["change_report"]["factors"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["code"] == code && f["points"] == 80));
            }
            assert_eq!(supplied["manual_rollback"]["matches_baseline"], true);
            assert_eq!(generated["generated_rollback"]["matches_baseline"], true);
            assert_eq!(generated["generated_rollback"]["native_verified"], false);
            for undo in [None, Some(undo)] {
                let held = validate(&original, &text, undo);
                assert_eq!(held["status"], "REVIEW");
                assert_eq!(held["rollback_gate"]["verified"], false);
            }
        }
    }
}

#[test]
fn supplemental_undo_needs_exact_names_full_inventory_and_reverse_dependencies() {
    let base = format!("{INVENTORY}{PROVISION}sys provision asm {{ level nominal }}\n");
    for (text, _) in supplemental_examples() {
        let generated = validate(&base, &text, None);
        let undo = generated["generated_rollback"]["script"].as_str().unwrap();
        let lines = undo.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), text.lines().filter(|l| !l.is_empty()).count());
        for i in 0..lines.len() {
            let mut incomplete = lines.clone();
            let line = incomplete.remove(i);
            let omitted = validate(&base, &text, Some(&incomplete.join("\n")));
            assert_eq!(omitted["rollback_gate"]["verified"], false);
            if line.contains("wideip")
                || line.contains("virtual")
                || line.contains("/Common/tester")
            {
                continue;
            }
            incomplete.insert(0, line);
            let wrong = incomplete.join("\n");
            for script in [
                wrong.clone(),
                format!("create cli transaction\n{wrong}\nsubmit cli transaction\n"),
            ] {
                let bad = validate(&base, &text, Some(&script));
                assert_eq!(bad["status"], "FAIL", "{script}");
                assert_eq!(bad["rollback_gate"]["verified"], false);
            }
        }
        let alias = undo.replace("/Common/north", "north");
        assert_eq!(
            validate(&base, &text, Some(&alias))["rollback_gate"]["verified"],
            false
        );
    }
}

#[test]
fn supplemental_scope_is_a_complete_merge_on_one_release() {
    let base = format!("{INVENTORY}{PROVISION}sys provision apm {{ level nominal }}\n");
    for (text, code) in supplemental_examples() {
        for (mode, target) in [
            ("merge", "17.5.1.5"),
            ("merge", "17.5.1.7"),
            ("audit", "17.5.1.6"),
            ("compare", "17.5.1.6"),
        ] {
            let report = verify_config(mode, &base, &text, "", target, 0, None, true);
            assert_ne!(report["status"], "PASS", "{mode} {target} {text}");
            assert_ne!(report["rollback_gate"]["verified"], true);
            assert!(!report["change_report"]["factors"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|f| f["code"] == code));
        }
        for bad in [
            text.replace("monitor /Common/monitor", "monitor /Common/missing"),
            text.replace("member-order 1", "member-order 0"),
            text.replace("server_a:red", "server_a:blue"),
            text.replace("192.0.2.60:443", "192.0.2.60:444"),
            format!("{text}gtm datacenter /Common/extra {{ }}\n"),
            format!("{text}ltm node /Common/untested {{ address 192.0.2.229 }}\n"),
        ] {
            let report = validate(&base, &bad, None);
            assert_ne!(report["status"], "PASS", "{bad}");
            assert_ne!(report["rollback_gate"]["verified"], true);
        }
        let existing = format!("{base}gtm datacenter /Common/north {{ description prior }}\n");
        assert_ne!(validate(&existing, &text, None)["status"], "PASS");
    }
}
