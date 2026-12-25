//! Separate 3-module inventory. Exact removal of a fresh service cannot
//! establish an access decision, WAF enforcement, translation or affinity.
use bigip_offline::verify_config;
use serde_json::Value;
use std::collections::BTreeSet;

const BASE: &str = "sys global-settings { hostname lab.example.invalid }
sys provision apm { level nominal }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const TARGET: &str = "17.5.1.6";
const ACCESS: &str = "ACCESS_PROFILE_REVIEW";
const COOKIE: &str = "/Common/cookie { default yes }";
const PAIR: &str = "192.0.2.25 192.0.2.26";

// persistence 90, with the same two-node service and policy references
// used for the stock SNAT controls.
const SERVICE: &str = "ltm node /Common/stick91_a { address 192.0.2.81 }
ltm node /Common/stick91_b { address 192.0.2.82 }
ltm pool /Common/stick91_pool { members { /Common/stick91_a:8080 { address 192.0.2.81 } /Common/stick91_b:8080 { address 192.0.2.82 } } monitor /Common/http load-balancing-mode round-robin }
asm policy /Common/stick91_guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/stick91_enforce { controls { asm } requires { http } rules { inspect { ordinal 0 actions { 0 { asm enable policy /Common/stick91_guard } } } } strategy /Common/first-match }
apm policy access-policy /Common/stick91_ap { type access-policy }
apm profile access /Common/stick91_access { access-policy /Common/stick91_ap log-settings { /Common/default-log-setting } }
ltm virtual /Common/stick91_service { destination /Common/198.51.100.99:443 ip-protocol tcp pool /Common/stick91_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/websecurity { } /Common/stick91_access { } } persist { /Common/cookie { default yes } } policies { /Common/stick91_enforce { } } source-address-translation { type automap } }
";

fn snat(mode: &str, addresses: &str) -> String {
    SERVICE
        .replace("stick91_", "snat91_")
        .replace(".99:443", ".100:443")
        .replace(
            " policies {",
            " fallback-persistence /Common/source_addr policies {",
        )
        .replace(
            "ltm virtual ",
            &format!(
                "ltm snatpool /Common/snat91_egress {{ members {{ {addresses} }} }}\nltm virtual "
            ),
        )
        .replace("type automap", &format!("{mode}pool /Common/snat91_egress"))
}
fn hazards() -> [(String, &'static str); 8] {
    [
        // snat 98, 99, 100, 102, 104 and 105.
        (snat("", PAIR), "SNAT"),
        (snat("type automap ", PAIR), "SNAT_MODE_REVIEW"),
        (snat("type none ", PAIR), "SNAT_MODE_REVIEW"),
        (
            snat("type snat ", "192.0.2.25 192.0.2.25"),
            "SNAT_DUPLICATE_REVIEW",
        ),
        (snat("type snat ", "2001:db8:2::25"), "SNAT_FAMILY"),
        (
            snat("type snat ", "192.0.2.25 2001:db8:2::25"),
            "SNAT_FAMILY",
        ),
        // persistence 102 and 105.
        (
            SERVICE.replace(COOKIE, "/Common/cookie { } /Common/source_addr { }"),
            "PERSIST_DEFAULT",
        ),
        (
            SERVICE.replace(COOKIE, &format!("{COOKIE} {COOKIE}")),
            "PERSIST_DUPLICATE_COOKIE",
        ),
    ]
}

fn merge(base: &str, text: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, text, "", TARGET, 0, undo, true)
}
fn held(tx: &Value) {
    assert_ne!(tx["status"], "PASS", "{}", tx["changes"]);
    assert_ne!(tx["rollback_gate"]["verified"], true);
    assert_ne!(tx["native_verified"], true);
}
fn blocked(tx: &Value, hazard: Option<&str>) {
    assert_eq!(tx["status"], "PASS", "{hazard:?} {}", tx["findings"]);
    assert_eq!(tx["rollback_gate"]["verified"], true);
    assert_eq!(tx["native_verified"], false);
    let report = &tx["change_report"];
    assert_eq!(report["decision"], "BLOCK");
    let factors = report["factors"].as_array().unwrap();
    let codes = factors
        .iter()
        .filter(|f| f["points"] == 80)
        .map(|f| f["code"].as_str().unwrap())
        .collect::<BTreeSet<_>>();
    let expected = std::iter::once(ACCESS)
        .chain(hazard)
        .collect::<BTreeSet<_>>();
    assert_eq!(codes, expected, "{factors:?}");
    assert_eq!(
        factors.iter().filter(|f| f["points"] == 80).count(),
        expected.len()
    );
    let reason = factors.iter().find(|f| f["code"] == ACCESS).unwrap()["reason"]
        .as_str()
        .unwrap();
    assert!(
        reason.contains("WAF") && reason.contains("session"),
        "{reason}"
    );
}

#[test]
fn deleting_new_objects_retains_both_independent_operational_holds() {
    for (text, hazard) in hazards() {
        let tx = merge(BASE, &text, None);
        blocked(&tx, Some(hazard));
        let g = &tx["generated_rollback"];
        assert_eq!(g["matches_baseline"], true);
        assert_eq!(g["native_verified"], false);
        let script = g["script"].as_str().unwrap();
        let expected = text
            .lines()
            .map(|l| format!("delete {}", l.split_once(" {").unwrap().0))
            .collect::<BTreeSet<_>>();
        assert_eq!(script.lines().count(), expected.len());
        assert_eq!(
            script.lines().map(str::to_owned).collect::<BTreeSet<_>>(),
            expected
        );
        let replay = merge(BASE, &text, Some(script));
        blocked(&replay, Some(hazard));
        assert_eq!(replay["manual_rollback"]["matches_baseline"], true);
        assert_eq!(
            replay["manual_rollback"]["residual_objects"],
            serde_json::json!([])
        );
        for module in ["asm", "apm"] {
            let original =
                BASE.replace(&format!("sys provision {module} {{ level nominal }}\n"), "");
            held(&merge(&original, &text, None));
            held(&merge(&original, &text, Some(script)));
        }
    }
    // The two #90 controls have no ambiguous persistence or translation.
    // Neither has a configured access decision.
    for control in [SERVICE.to_owned(), snat("type snat ", PAIR)] {
        blocked(&merge(BASE, &control, None), None);
    }
}

#[test]
fn removal_cannot_skip_misdirect_or_delete_dependencies_early() {
    for (text, code) in hazards() {
        let tx = merge(BASE, &text, None);
        blocked(&tx, Some(code));
        let script = tx["generated_rollback"]["script"].as_str().unwrap();
        let steps = script.lines().collect::<Vec<_>>();
        for i in 0..steps.len() {
            let mut shorter = steps.clone();
            let removed = shorter.remove(i);
            let omission = merge(BASE, &text, Some(&shorter.join("\n")));
            held(&omission);
            assert_eq!(
                omission["manual_rollback"]["matches_baseline"], false,
                "{removed}"
            );
            held(&merge(
                BASE,
                &text,
                Some(&script.replace(removed, &format!("{removed}_missing"))),
            ));
            let alias = script.replace(removed, &removed.replace("/Common/", ""));
            held(&merge(BASE, &text, Some(&alias)));
        }
        let mut edges = vec![
            ("service", "pool"),
            ("pool", "a"),
            ("service", "access"),
            ("access", "ap"),
            ("service", "enforce"),
            ("enforce", "guard"),
        ];
        let prefix = if code.starts_with("SNAT") {
            edges.push(("service", "egress"));
            "snat91"
        } else {
            "stick91"
        };
        let locate = |suffix: &str| {
            steps
                .iter()
                .position(|s| s.ends_with(&format!("/Common/{prefix}_{suffix}")))
                .unwrap()
        };
        for (dependent, dependency) in edges {
            let (i, j) = (locate(dependent), locate(dependency));
            assert!(i < j, "{dependent} before {dependency}: {script}");
            let mut reordered = steps.clone();
            let early = reordered.remove(j);
            reordered.insert(i, early);
            let early = reordered.join("\n");
            for undo in [
                early.clone(),
                format!("create cli transaction\n{early}\nsubmit cli transaction\n"),
            ] {
                let report = merge(BASE, &text, Some(&undo));
                assert_ne!(
                    report["rollback_gate"]["verified"], true,
                    "{dependency} before {dependent}"
                );
                held(&report);
            }
        }
    }
}

#[test]
fn unsuitable_inventories_and_incomplete_or_conflicting_services_are_held() {
    let translation = snat("type automap ", PAIR);
    let persistence = SERVICE.replace(COOKIE, &format!("{COOKIE} {COOKIE}"));
    for text in [&translation, &persistence] {
        for base in [
            BASE.replace("apm { level nominal", "apm { level none"),
            BASE.replace("asm { level nominal", "asm { level minimum"),
            BASE.replace("lab.example.invalid", "bigip.example.org"),
            format!("{BASE}sys provision afm {{ level nominal }}\n"),
            format!("{BASE}sys provision /Common/apm {{ level none }}\n"),
            format!("{BASE}ltm pool /Common/resident {{ }}\n"),
            format!("{BASE}{}\n", text.lines().next().unwrap()),
        ] {
            held(&merge(&base, text, None));
        }
        for release in ["", "17.5.1.5", "17.5.1.7"] {
            held(&verify_config(
                "merge", BASE, text, "", release, 0, None, true,
            ));
        }
        for invalid in [
            text.replace("active policy-type", "inactive policy-type"),
            text.replace("log-settings { /Common/default-log-setting }", ""),
            text.replace("_access { }", "_missing { }"),
            text.replace("_ap log-settings", "_missing log-settings"),
            text.replace("_guard }", "_missing }"),
            text.replace("/Common/websecurity { } ", ""),
            text.replace("context clientside", "context serverside"),
            text.replace(
                "address 192.0.2.82 } } monitor",
                "address 192.0.2.83 } } monitor",
            ),
        ] {
            assert_ne!(&invalid, text);
            held(&merge(BASE, &invalid, None));
        }
    }
    for invalid in [
        translation.replace(
            "type automap pool /Common/snat91_egress",
            "type snat pool /Common/snat91_missing",
        ),
        translation
            .replace(PAIR, "192.0.2.25 192.0.2.25%0")
            .replace("type automap", "type snat"),
        translation.replace(PAIR, "192.0.2.25 192.0.2.81"),
        translation.replace(COOKIE, &format!("{COOKIE} {COOKIE}")),
        persistence.replace(
            &format!("{COOKIE} {COOKIE}"),
            &format!("{COOKIE} /Common/source_addr {{ default yes }}"),
        ),
        persistence.replace(
            &format!("{COOKIE} {COOKIE}"),
            "/Common/stick91_missing { default yes }",
        ),
    ] {
        held(&merge(BASE, &invalid, None));
    }
}
