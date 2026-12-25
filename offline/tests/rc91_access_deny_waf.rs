//! The three-module inventory is a separate offline rehearsal. Neither
//! recorded two-module inventory can establish a complete service inverse.
use bigip_offline::verify_config;
use serde_json::Value;
use std::collections::BTreeSet;

const BASE: &str = "sys global-settings { hostname lab.example.invalid }
sys provision apm { level nominal }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const TARGET: &str = "17.5.1.6";
const CLASSIC: &str = "apm policy customization-group /Common/path91_ui { source standard type logout }
apm policy agent ending-deny /Common/path91_agent { customization-group /Common/path91_ui }
apm policy policy-item /Common/path91_deny { agents { /Common/path91_agent { type ending-deny } } caption Deny item-type ending }
apm policy policy-item /Common/path91_start { caption Start rules { { caption fallback next-item /Common/path91_deny } } }
apm policy access-policy /Common/path91_policy { default-ending /Common/path91_deny items { /Common/path91_start { } /Common/path91_deny { } } start-item /Common/path91_start }
apm profile access /Common/path91_access { access-policy /Common/path91_policy log-settings { /Common/default-log-setting } }
ltm node /Common/path91_node { address 192.0.2.181 }
ltm pool /Common/path91_pool { members { /Common/path91_node:8443 { address 192.0.2.181 } } monitor /Common/https }
asm policy /Common/path91_guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/path91_front { controls { asm } requires { http } rules { protect { ordinal 0 actions { 0 { asm enable policy /Common/path91_guard } } } } strategy /Common/first-match }
ltm virtual /Common/path91_vip { destination /Common/198.51.100.181:443 ip-protocol tcp pool /Common/path91_pool profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } /Common/path91_access { } } policies { /Common/path91_front } persist { /Common/cookie { default yes } } source-address-translation { type automap } }
";
const CUSTOMIZATIONS: &str = "apm policy customization-group /Common/path91_general_ui { source modern type general-ui }
apm policy customization-group /Common/path91_framework_installation { source modern type framework-installation }
apm policy customization-group /Common/path91_errormap { source modern type errormap }
apm policy customization-group /Common/path91_eps { source modern type eps }
apm policy customization-group /Common/path91_logout { source modern type logout }
apm policy customization-group /Common/path91_ui { source modern type logout }
";
const LOCALIZED: &str = "apm profile access /Common/path91_access { type ltm-apm access-policy /Common/path91_policy accept-languages { en } default-language en customization-group /Common/path91_logout eps-group /Common/path91_eps errormap-group /Common/path91_errormap framework-installation-group /Common/path91_framework_installation general-ui-group /Common/path91_general_ui log-settings { /Common/default-log-setting } }";
const PROFILES: &str = "ltm profile client-ssl /Common/tls91_client_a { defaults-from /Common/clientssl server-name shop.example.invalid sni-default true }
ltm profile client-ssl /Common/tls91_client_b { defaults-from /Common/clientssl server-name api.example.invalid sni-default false }
ltm profile server-ssl /Common/tls91_server_a { defaults-from /Common/serverssl server-name shop.example.invalid sni-default true }
ltm profile server-ssl /Common/tls91_server_b { defaults-from /Common/serverssl server-name api.example.invalid sni-default false }
";
const DERIVED: &str = "ltm profile client-ssl /Common/tls91_client_parent { defaults-from /Common/clientssl sni-default true }
ltm profile client-ssl /Common/tls91_client_a { defaults-from /Common/tls91_client_parent server-name shop.example.invalid }
ltm profile client-ssl /Common/tls91_client_b { defaults-from /Common/tls91_client_parent server-name api.example.invalid sni-default false }
ltm profile server-ssl /Common/tls91_server_parent { defaults-from /Common/serverssl sni-default true }
ltm profile server-ssl /Common/tls91_server_a { defaults-from /Common/tls91_server_parent server-name shop.example.invalid }
ltm profile server-ssl /Common/tls91_server_b { defaults-from /Common/tls91_server_parent server-name api.example.invalid sni-default false }
";
const LISTENER: &str = "ltm virtual /Common/tls91_vip { destination /Common/198.51.100.181:443 ip-protocol tcp pool /Common/tls91_pool policies { /Common/tls91_front } profiles { /Common/websecurity { } /Common/tls91_access { } /Common/tcp { } /Common/http { } /Common/tls91_client_a { context clientside } /Common/tls91_client_b { context clientside } /Common/tls91_server_a { context serverside } /Common/tls91_server_b { context serverside } } source-address-translation { type automap } }
";

fn full_customization() -> String {
    let profile = CLASSIC
        .lines()
        .find(|s| s.starts_with("apm profile "))
        .unwrap();
    format!(
        "{CUSTOMIZATIONS}{}",
        CLASSIC
            .split_once('\n')
            .unwrap()
            .1
            .replace(profile, LOCALIZED)
    )
}

fn tls_bridge(profiles: &str) -> String {
    let prefix = CLASSIC
        .split_once("ltm virtual")
        .unwrap()
        .0
        .replace("path91_", "tls91_");
    format!("{prefix}{profiles}{LISTENER}")
}

fn examples() -> Vec<String> {
    let default = CLASSIC
        .split_once('\n')
        .unwrap()
        .1
        .replace(" customization-group /Common/path91_ui ", " ");
    let localize = |text: &str| {
        text.replace(
            "log-settings",
            "accept-languages { en } default-language en log-settings",
        )
    };
    let full = full_customization();
    let bridge = tls_bridge(PROFILES);
    let probe = |text: &str| {
        text.replace("path91_", "shop91_")
            .replace("shop91_access", "path91_access")
            .replace("192.0.2.181", "192.0.2.193")
            .replace("198.51.100.181:443", "203.0.113.206:9443")
            .replace("shop91_node:8443", "shop91_node:443")
    };
    vec![
        // accessfix 19–23. The default agent has no UI object to restore.
        default.clone(),
        localize(&default),
        CLASSIC.into(),
        localize(CLASSIC),
        full.clone(),
        // tlsfix 16, 25, 26 and 27.
        bridge.clone(),
        bridge.replace(" ip-protocol", " source 192.0.2.0/24 ip-protocol"),
        bridge.replace(
            " source-address-translation",
            " serverssl-use-sni enabled source-address-translation",
        ),
        tls_bridge(DERIVED),
        // Renamed service and nonstandard ports from accessprobe 40, 42 and 45.
        probe(CLASSIC),
        probe(&full),
        probe(
            &CLASSIC
                .replace("198.51.100.181:443", "198.51.100.199:8443")
                .replace("path91_node:8443", "path91_node:9443"),
        ),
    ]
}

fn check(base: &str, text: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, text, "", TARGET, 0, undo, true)
}

fn held(r: &Value) {
    assert_ne!(r["status"], "PASS", "{}", r["changes"]);
    assert_ne!(r["rollback_gate"]["verified"], true);
    assert_ne!(r["native_verified"], true);
}

fn modeled(r: &Value) {
    assert_eq!(r["status"], "PASS", "{}", r["findings"]);
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["native_verified"], false);
    let report = &r["change_report"];
    assert_eq!(report["decision"], "BLOCK");
    let deny = report["factors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == "APM_PAIR")
        .collect::<Vec<_>>();
    assert_eq!(deny.len(), 1, "{}", report["factors"]);
    assert_eq!(deny[0]["points"], 80);
    assert!(deny[0]["reason"].as_str().unwrap().contains("Deny"));
}

#[test]
fn exact_replay_requires_both_security_modules_and_retains_the_deny_block() {
    for text in examples() {
        let tx = check(BASE, &text, None);
        modeled(&tx);
        let generated = &tx["generated_rollback"];
        assert_eq!(generated["matches_baseline"], true);
        assert_eq!(generated["native_verified"], false);
        let script = generated["script"].as_str().unwrap();
        let expected = text
            .lines()
            .map(|line| format!("delete {}", line.split_once(" {").unwrap().0))
            .collect::<BTreeSet<_>>();
        assert_eq!(script.lines().count(), expected.len());
        assert_eq!(
            script.lines().map(str::to_owned).collect::<BTreeSet<_>>(),
            expected
        );
        let replay = check(BASE, &text, Some(script));
        modeled(&replay);
        assert_eq!(replay["manual_rollback"]["matches_baseline"], true);
        assert_eq!(
            replay["manual_rollback"]["residual_objects"],
            serde_json::json!([])
        );
        for module in ["apm", "asm"] {
            let original =
                BASE.replace(&format!("sys provision {module} {{ level nominal }}\n"), "");
            held(&check(&original, &text, None));
            held(&check(&original, &text, Some(script)));
        }
    }
}

#[test]
fn incomplete_wrong_and_early_deletes_cannot_pass() {
    for (prefix, text) in [
        ("path91", &full_customization()),
        ("tls91", &tls_bridge(DERIVED)),
    ] {
        let tx = check(BASE, text, None);
        modeled(&tx);
        let script = tx["generated_rollback"]["script"].as_str().unwrap();
        let steps = script.lines().collect::<Vec<_>>();
        for i in 0..steps.len() {
            let mut omitted = steps.clone();
            omitted.remove(i);
            let r = check(BASE, text, Some(&omitted.join("\n")));
            held(&r);
            assert_eq!(
                r["manual_rollback"]["matches_baseline"], false,
                "{}",
                steps[i]
            );
            let swapped = script.replace(steps[i], &format!("{}_missing", steps[i]));
            held(&check(BASE, text, Some(&swapped)));
        }
        let mut edges = vec![
            ("vip", "access"),
            ("vip", "pool"),
            ("pool", "node"),
            ("vip", "front"),
            ("front", "guard"),
            ("access", "policy"),
            ("policy", "start"),
            ("start", "deny"),
            ("deny", "agent"),
            ("agent", "ui"),
        ];
        if prefix == "path91" {
            edges.extend([("access", "logout"), ("access", "general_ui")]);
        } else {
            edges.extend([
                ("vip", "client_a"),
                ("vip", "server_b"),
                ("client_a", "client_parent"),
                ("client_b", "client_parent"),
                ("server_a", "server_parent"),
                ("server_b", "server_parent"),
            ]);
        }
        let position = |name: &str| {
            steps
                .iter()
                .position(|s| s.ends_with(&format!("/Common/{prefix}_{name}")))
                .unwrap()
        };
        for (user, dependency) in edges {
            let (i, j) = (position(user), position(dependency));
            assert!(
                i < j,
                "{user} must be deleted before {dependency}: {script}"
            );
            let mut commands = steps.clone();
            let wrong = commands.remove(j);
            commands.insert(i, wrong);
            let report = check(BASE, text, Some(&commands.join("\n")));
            assert_ne!(
                report["rollback_gate"]["verified"], true,
                "early {dependency} before {user}"
            );
            held(&report);
        }
        for invalid in [
            script.replace(
                &format!("/Common/{prefix}_guard"),
                &format!("{prefix}_guard"),
            ),
            script.replace(&format!("/Common/{prefix}_deny"), &format!("{prefix}_deny")),
            format!("{script}delete sys provision asm\n"),
        ] {
            held(&check(BASE, text, Some(&invalid)));
        }
    }
}

#[test]
fn unresolved_logout_or_security_bindings_never_gain_a_rehearsal() {
    // access 48 was accepted for configuration validation despite pointing
    // to a missing logout group. Its dependency graph is still incomplete.
    let wrong_ui = CLASSIC.replace("source standard", "source modern").replace(
        "customization-group /Common/path91_ui }",
        "customization-group /Common/path91_absent }",
    );
    let derived = tls_bridge(DERIVED);
    for text in [
        wrong_ui,
        CLASSIC.replace("source standard", "source modern"),
        CLASSIC.replace(
            "next-item /Common/path91_deny",
            "next-item /Common/path91_start",
        ),
        CLASSIC.replace("type ending-deny", "type ending-allow"),
        CLASSIC.replace(
            "access-policy /Common/path91_policy log-settings",
            "access-policy /Common/another log-settings",
        ),
        CLASSIC.replace("/Common/path91_access { }", "/Common/missing_access { }"),
        CLASSIC.replace("{ active policy-type", "{ inactive policy-type"),
        CLASSIC.replace(
            "asm enable policy /Common/path91_guard",
            "asm enable policy /Common/missing",
        ),
        CLASSIC.replace("/Common/websecurity { } ", ""),
        CLASSIC.replace(
            "policies { /Common/path91_front }",
            "policies { /Common/missing }",
        ),
        CLASSIC.replace("blocking-mode enabled", "blocking-mode disabled"),
        CLASSIC.replace("log-settings { /Common/default-log-setting }", ""),
        derived.replace(
            "defaults-from /Common/tls91_client_parent",
            "defaults-from /Common/missing",
        ),
        derived.replace(
            "tls91_server_b { context serverside }",
            "tls91_server_b { context clientside }",
        ),
    ] {
        held(&check(BASE, &text, None));
    }
}

#[test]
fn resident_dependencies_inexact_provisioning_or_another_release_stay_held() {
    for prior in [
        BASE.replace("asm { level nominal", "asm { level none"),
        BASE.replace("apm { level nominal", "apm { level minimum"),
        BASE.replace("sys provision ltm { level nominal }\n", ""),
        BASE.replace("lab.example.invalid", "bigip.example.org"),
        format!("{BASE}sys provision afm {{ level nominal }}\n"),
        format!("{BASE}sys provision /Common/apm {{ level none }}\n"),
        format!("{BASE}{}\n", CLASSIC.lines().next().unwrap()),
        format!("{BASE}ltm pool /Common/resident {{ }}\n"),
    ] {
        held(&check(&prior, CLASSIC, None));
    }
    let stale = CLASSIC
        .lines()
        .find(|line| line.starts_with("asm policy"))
        .unwrap();
    held(&check(&format!("{BASE}{stale}\n"), CLASSIC, None));
    for release in ["", "17.5.1.5", "17.5.1.7"] {
        held(&verify_config(
            "merge", BASE, CLASSIC, "", release, 0, None, true,
        ));
    }
}
