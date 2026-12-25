//! Only the synthetic inventory supplies the additional namespaces. Even
//! exact modeled deletion cannot establish access, filtering or DNS behavior.
use bigip_offline::verify_config;
use serde_json::Value;

const VERSION: &str = "17.5.1.6";
const BASE: &str = "sys global-settings { hostname lab.example.invalid }
sys provision afm { level nominal }
sys provision gtm { level nominal }
sys provision apm { level nominal }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
// stacks #62, a fully connected representative of the shared corpus.
const FULL: &str = "asm policy /Common/st91_guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/st91_enforce { controls { asm } requires { http } rules { qa_default { actions { 0 { asm enable policy /Common/st91_guard } } } } strategy /Common/first-match }
apm policy access-policy /Common/st91_ap { type access-policy }
apm profile access /Common/st91_access { access-policy /Common/st91_ap log-settings { /Common/default-log-setting } }
security firewall policy /Common/st91_edge { rules { qa_allow { action accept ip-protocol tcp } qa_drop { action drop ip-protocol udp } } }
gtm pool a /Common/st91_dnspool { ttl 30 load-balancing-mode fallback-ip fallback-ip 198.51.100.91 }
gtm wideip a /Common/qa.example.invalid { pools { /Common/st91_dnspool { } } }
net vlan /Common/st91_vlan { tag 312 }
ltm profile server-ssl /Common/st91_guard_tls { defaults-from /Common/serverssl }
ltm node /Common/st91_a { address 192.0.2.81 }
ltm node /Common/st91_b { address 192.0.2.82 }
ltm pool /Common/st91_pool { members { /Common/st91_a:8443 { address 192.0.2.81 } /Common/st91_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }
ltm virtual /Common/st91_service { destination /Common/198.51.100.91:443 ip-protocol tcp fw-enforced-policy /Common/st91_edge pool /Common/st91_pool profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/st91_guard_tls { context serverside } /Common/st91_access { } } persist { /Common/cookie { default yes } } policies { /Common/st91_enforce { } } source-address-translation { type automap } vlans { /Common/st91_vlan } vlans-enabled }
";

fn inspect(base: &str, change: &str, script: Option<&str>) -> Value {
    verify_config("merge", base, change, "", VERSION, 0, script, true)
}

fn held(r: Value, label: &str) {
    assert!(
        matches!(r["status"].as_str(), Some("ERROR" | "REVIEW" | "FAIL")),
        "{label}: {}",
        r["change_report"]
    );
    assert_ne!(r["rollback_gate"]["verified"], true, "{label}");
    assert_ne!(r["native_verified"], true);
    assert_ne!(r["change_report"]["decision"], "READY_FOR_REVIEW");
}

fn modeled(tx: &Value) {
    assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
    assert_eq!(tx["native_verified"], false);
    assert_ne!(tx["applied"], true);
    assert_eq!(tx["rollback_gate"]["verified"], true);
    assert_eq!(tx["generated_rollback"]["matches_baseline"], true);
    assert_eq!(tx["generated_rollback"]["native_verified"], false);
    let report = &tx["change_report"];
    assert_eq!(report["decision"], "BLOCK");
    for risk in ["ACCESS_PROFILE_REVIEW", "ACCESS_DEPENDENCIES"] {
        assert!(
            report["factors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == risk && f["points"] == 80),
            "{report}"
        );
    }
}

fn without(text: &str, prefix: &str) -> String {
    let rest: String = text
        .split_inclusive('\n')
        .filter(|s| !s.starts_with(prefix))
        .collect();
    assert_ne!(rest, text, "{prefix}");
    rest
}

#[test]
fn each_additional_namespace_is_bound_to_its_service_and_inventory() {
    let no_asm = without(BASE, "sys provision asm ");
    let integrated = without(&without(FULL, "asm policy "), "ltm policy ")
        .replace(" policies { /Common/st91_enforce { } }", "");
    let plain = integrated.replace(" /Common/websecurity { }", "");
    modeled(&inspect(&no_asm, &plain, None));
    let web_only = integrated.replace(" persist { /Common/cookie { default yes } }", "");
    let tx = inspect(BASE, &web_only, None);
    modeled(&tx);
    assert!(tx["change_report"]["factors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["code"] == "ACCESS_PROFILE_REVIEW"
            && r["reason"]
                .as_str()
                .unwrap()
                .contains("no attached WAF policy")));
    held(
        inspect(
            &no_asm,
            &integrated.replace(" persist { /Common/cookie { default yes } }", ""),
            None,
        ),
        "Web Security profile still needs the ASM namespace",
    );
    let gtm_only = without(FULL, "security firewall policy ")
        .replace(" fw-enforced-policy /Common/st91_edge", "");
    let afm_only = without(FULL, "gtm ");
    for (module, change) in [("afm", gtm_only), ("gtm", afm_only)] {
        let base = without(BASE, &format!("sys provision {module} "));
        modeled(&inspect(&base, &change, None));
        held(inspect(BASE, &change, None), "extra provisioned namespace");
        held(inspect(&base, FULL, None), "missing dependent module");
    }
    for module in ["afm", "gtm", "asm", "apm", "ltm"] {
        let prefix = format!("sys provision {module} ");
        for base in [
            without(BASE, &prefix),
            BASE.replace(
                &format!("{module} {{ level nominal"),
                &format!("{module} {{ level none"),
            ),
            BASE.replace(&prefix, &format!("sys provision /Common/{module} ")),
            BASE.replace(&prefix, &format!("{prefix}{{ level nominal }}\n{prefix}")),
        ] {
            held(inspect(&base, FULL, None), &base);
        }
        let add = format!("{prefix}{{ level nominal }}\n{FULL}");
        held(
            inspect(&without(BASE, &prefix), &add, None),
            "candidate supplied provisioning",
        );
    }
    for lab in [
        format!("{BASE}sys provision avr {{ level nominal }}\n"),
        format!("{BASE}ltm node /Common/existing {{ address 192.0.2.5 }}\n"),
    ] {
        held(inspect(&lab, FULL, None), &lab);
    }
    for release in ["", "17.5.1.5", "17.5.1.06"] {
        held(
            verify_config("merge", BASE, FULL, "", release, 0, None, true),
            release,
        );
    }
}

#[test]
fn full_inverse_requires_each_fresh_object_and_correct_dependency_order() {
    let tx = inspect(BASE, FULL, None);
    modeled(&tx);
    let undo = tx["generated_rollback"]["script"].as_str().unwrap();
    let replay = inspect(BASE, FULL, Some(undo));
    modeled(&replay);
    assert_eq!(replay["manual_rollback"]["matches_baseline"], true);
    let commands: Vec<_> = undo.lines().collect();
    assert_eq!(commands.len(), FULL.lines().count());
    for command in &commands {
        assert!(command.starts_with("delete ") && !command.contains("sys provision"));
        let short = undo.replace(&format!("{command}\n"), "");
        let wrong = undo.replace(command, &format!("{command}_other"));
        for script in [&short, &wrong] {
            held(inspect(BASE, FULL, Some(script)), command);
        }
    }
    for (consumer, dependency) in [
        ("ltm virtual", "security firewall policy"),
        ("ltm virtual", "apm profile access"),
        ("ltm virtual", "ltm profile server-ssl"),
        ("ltm virtual", "ltm policy"),
        ("ltm virtual", "net vlan"),
        ("ltm virtual", "ltm pool"),
        ("apm profile access", "apm policy access-policy"),
        ("gtm wideip a", "gtm pool a"),
        ("ltm policy", "asm policy"),
        ("ltm pool", "ltm node"),
    ] {
        let index = |kind: &str| {
            commands
                .iter()
                .position(|line| line.starts_with(&format!("delete {kind} ")))
                .unwrap()
        };
        let (a, b) = (index(consumer), index(dependency));
        assert!(a < b, "{consumer} before {dependency}: {undo}");
        let mut reversed = commands.clone();
        reversed.swap(a, b);
        held(inspect(BASE, FULL, Some(&reversed.join("\n"))), dependency);
    }
}

#[test]
fn a_second_listener_or_ambiguous_reference_cannot_borrow_the_first_proof() {
    let vip = FULL
        .lines()
        .last()
        .unwrap()
        .replace("/Common/st91_service", "/Common/other")
        .replace("198.51.100.91:443", "198.51.100.92:443");
    for second in [
        vip.clone(),
        vip.replace("/Common/st91_access { }", ""),
        vip.replace("fw-enforced-policy /Common/st91_edge", ""),
        vip.replace("policies { /Common/st91_enforce { } }", ""),
    ] {
        for input in [format!("{FULL}{second}\n"), format!("{second}\n{FULL}")] {
            held(inspect(BASE, &input, None), "two listeners");
        }
    }
    for binding in [
        "/Common/st91_access { }",
        "fw-enforced-policy /Common/st91_edge",
        "/Common/st91_enforce { }",
        "/Common/st91_dnspool { }",
        "asm enable policy /Common/st91_guard",
    ] {
        for altered in [
            binding.replace("/Common/", ""),
            format!("{binding} {binding}"),
        ] {
            held(
                inspect(BASE, &FULL.replace(binding, &altered), None),
                &altered,
            );
        }
    }
}

#[test]
fn missing_ambiguous_and_detached_bindings_do_not_gain_inverse_credit() {
    for declaration in FULL.lines() {
        held(
            inspect(BASE, &without(FULL, declaration), None),
            declaration,
        );
    }
    for (before, after) in [
        (
            "fw-enforced-policy /Common/st91_edge",
            "fw-enforced-policy /Common/absent",
        ),
        (
            "fw-enforced-policy /Common/st91_edge",
            "fw-enforced-policy st91_edge",
        ),
        (
            "fw-enforced-policy /Common/st91_edge",
            "fw-staged-policy /Common/st91_edge",
        ),
        ("fw-enforced-policy /Common/st91_edge", ""),
        (
            "action accept ip-protocol tcp",
            "action drop ip-protocol tcp",
        ),
        (
            "action drop ip-protocol udp",
            "action accept ip-protocol udp",
        ),
        (
            "qa_allow { action accept ip-protocol tcp } qa_drop { action drop ip-protocol udp }",
            "qa_drop { action drop ip-protocol udp } qa_allow { action accept ip-protocol tcp }",
        ),
        ("qa_drop { action drop ip-protocol udp }", ""),
        ("fallback-ip 198.51.100.91", "fallback-ip 198.51.100.92"),
        ("fallback-ip 198.51.100.91", "fallback-ip 192.0.2.81"),
        (
            "pools { /Common/st91_dnspool { }",
            "pools { /Common/other { }",
        ),
        (
            "pools { /Common/st91_dnspool { }",
            "pools { /Common/st91_dnspool { } /Common/st91_dnspool { }",
        ),
        (
            "destination /Common/198.51.100.91:443",
            "destination /Common/198.51.100.92:443",
        ),
        (
            "pool /Common/st91_pool profiles",
            "pool /Common/not_here profiles",
        ),
        ("vlans { /Common/st91_vlan }", "vlans { /Common/other }"),
        (
            "access-policy /Common/st91_ap log-settings",
            "access-policy /Common/missing log-settings",
        ),
        ("/Common/st91_access { }", ""),
        ("policies { /Common/st91_enforce { } }", ""),
        (
            "asm enable policy /Common/st91_guard",
            "asm enable policy /Common/other",
        ),
        ("active policy-type", "inactive policy-type"),
        ("/Common/websecurity { }", ""),
        ("/Common/http { }", ""),
        ("context serverside", "context clientside"),
        ("monitor /Common/https", "monitor /Common/http"),
        (
            "address 192.0.2.82 } } monitor",
            "address 192.0.2.83 } } monitor",
        ),
        (
            "source-address-translation { type automap }",
            "source-address-translation { type none }",
        ),
    ] {
        let changed = FULL.replace(before, after);
        assert_ne!(changed, FULL, "stale variant {before}");
        held(
            inspect(BASE, &changed, None),
            &format!("{before} -> {after}"),
        );
    }
}
