use crate::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname route.test.invalid }
sys provision ltm { level nominal }
sys provision asm { level nominal }
";
const PREFIX: &str = "http-uri path starts-with values { /catalog }";
const EXACT: &str = "http-uri path equals values { /catalog/stock }";
const HOST: &str = "http-host host equals values { api.example.invalid }";

fn service(rules: &str, status: &str) -> String {
    format!("ltm node /Common/origin {{ address 10.0.1.10 }}
ltm pool /Common/main {{ members {{ /Common/origin:9080 {{ address 10.0.1.10 }} }} monitor /Common/http }}
ltm node /Common/shop {{ address 10.0.1.11 }}
ltm pool /Common/catalog {{ members {{ /Common/shop:9080 {{ address 10.0.1.11 }} }} monitor /Common/http }}
ltm policy /Common/policy {{ controls {{ forwarding }} requires {{ http }} rules {{ {rules} }} strategy /Common/first-match {status} }}
ltm virtual /Common/app {{ destination /Common/10.0.2.1:8081 ip-protocol tcp pool /Common/main profiles {{ /Common/tcp {{ }} /Common/http {{ }} }} policies {{ /Common/policy {{ }} }} }}
")
}

fn rule(ordinal: &str, condition: &str, alternate: bool) -> String {
    let (name, pool) = if alternate {
        ("browse", "catalog")
    } else {
        ("rest", "main")
    };
    let tests = if condition.is_empty() {
        String::new()
    } else {
        format!("conditions {{ 0 {{ {condition} }} }}")
    };
    format!(
        "{name} {{ {ordinal} {tests} actions {{ 0 {{ forward select pool /Common/{pool} }} }} }}"
    )
}

fn pair(a: &str, x: &str, b: &str, y: &str) -> String {
    service(&format!("{} {}", rule(a, x, true), rule(b, y, false)), "")
}

fn verify(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", "17.5.1.6", 0, undo, true)
}

fn held(report: &Value) {
    assert_ne!(report["status"], "PASS", "{report}");
    assert_ne!(report["rollback_gate"]["verified"], true);
}

#[test]
fn removal_covers_all_branches_without_allowing_traffic() {
    let explicit = "ordinal 0";
    let next = "ordinal 1";
    let single = rule(explicit, PREFIX, true);
    let competing = |index| {
        single.replace(
            "select pool /Common/catalog }",
            &format!(
                "select pool /Common/catalog }} {index} {{ forward select pool /Common/main }}"
            ),
        )
    };
    let cases = [
        (
            service(
                &single.replace(PREFIX, &HOST.replace("http-host", "http-uri")),
                "",
            ),
            "POLICY_URI_HOST",
        ),
        (service(&competing(1), ""), "POLICY_MULTIPLE_FORWARD"),
        (service(&competing(0), ""), "POLICY_ACTION_INDEX"),
        (
            service(
                &single.replace(PREFIX, &format!("{PREFIX} }} 0 {{ {HOST}")),
                "",
            ),
            "POLICY_CONDITION_INDEX",
        ),
        (service(&single, "status draft"), "POLICY_DRAFT"),
        (
            service(&rule(explicit, HOST, true), "status draft"),
            "POLICY_DRAFT",
        ),
        (
            service(
                &single.replace(PREFIX, &format!("{HOST} }} 1 {{ {PREFIX}")),
                "status draft",
            ),
            "POLICY_DRAFT",
        ),
        (
            service(&single.replace("forward select", "forward"), ""),
            "POLICY_SELECT",
        ),
        (pair(explicit, PREFIX, next, EXACT), "POLICY_SHADOW"),
        (pair(explicit, PREFIX, next, PREFIX), "POLICY_SHADOW"),
        (pair(explicit, "", next, PREFIX), "POLICY_SHADOW"),
        (pair(next, PREFIX, next, EXACT), "POLICY_ORDINAL"),
        (pair("", EXACT, "", PREFIX), "POLICY_ORDINAL"),
        (pair("", EXACT, next, PREFIX), "POLICY_ORDINAL"),
    ];
    for modules in ["asm", "apm"] {
        let base = BASE.replace("asm", modules);
        for (change, code) in &cases {
            let r = verify(&base, change, None);
            assert_eq!(r["status"], "PASS", "{change}: {r}");
            assert_eq!(r["native_verified"], false);
            assert_eq!(r["rollback_gate"]["verified"], true);
            assert_eq!(r["change_report"]["decision"], "BLOCK");
            assert!(r["change_report"]["factors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == *code && f["points"] == 80));
            let script = r["generated_rollback"]["script"].as_str().unwrap();
            let actions = script.lines().collect::<Vec<_>>();
            assert_eq!(actions.len(), 6);
            assert_eq!(
                &actions[..2],
                [
                    "delete ltm virtual /Common/app",
                    "delete ltm policy /Common/policy"
                ]
            );
            let replay = verify(&base, change, Some(script));
            assert_eq!(replay["manual_rollback"]["matches_baseline"], true);
            assert_eq!(replay["rollback_gate"]["verified"], true);
            assert_eq!(replay["change_report"]["decision"], "BLOCK");
            for i in 0..actions.len() {
                let mut wrong = actions.clone();
                let removed = wrong.remove(i);
                held(&verify(&base, change, Some(&wrong.join("\n"))));
                if removed.starts_with("delete ltm pool ") || i == 1 {
                    // The default pool is held only by the listener in a
                    // single-rule service. A second action still references
                    // that pool after detaching the listener.
                    let before_policy = removed.ends_with("/catalog")
                        || removed.ends_with("/main")
                            && change.contains("select pool /Common/main");
                    wrong.insert(usize::from(before_policy), removed);
                    held(&verify(&base, change, Some(&wrong.join("\n"))));
                }
            }
        }
    }
}

#[test]
fn unsupported_ambiguities_never_borrow_the_single_rule_inverse() {
    let single = rule("ordinal 0", PREFIX, true);
    let double = single.replace(
        "select pool /Common/catalog }",
        "select pool /Common/catalog } 0 { forward select pool /Common/main }",
    );
    let repeated = single.replace(PREFIX, &format!("{PREFIX} }} 0 {{ {HOST}"));
    let uri = single.replace(PREFIX, &HOST.replace("http-host", "http-uri"));
    for rules in [
        double.replace("ordinal 0", "ordinal 1"),
        double.replace("pool /Common/main", "pool /Common/absent"),
        double.replace("pool /Common/main", "pool /Common/catalog"),
        double.replace("pool /Common/main", "pool $name"),
        double.replace("} 0 { forward", "} 2 { forward"),
        double.replace("} 0 { forward", "} 0 { reset } 1 { forward"),
        double.replace(PREFIX, &format!("{PREFIX} }} 0 {{ {HOST}")),
        repeated.replace("api.example.invalid", "$host"),
        repeated.replace(HOST, PREFIX),
        repeated.replace("starts-with", "contains"),
        uri.replace("api.example.invalid", "api/*.example.invalid"),
        uri.replace(
            "api.example.invalid",
            "api.example.invalid extra.example.invalid",
        ),
        uri.replace("equals", "starts-with"),
        uri.replace("http-uri host", "http-uri other"),
        format!("{double} {}", rule("ordinal 1", EXACT, false)),
    ] {
        held(&verify(BASE, &service(&rules, ""), None));
    }
    for rules in [double, repeated, uri] {
        let change = service(&rules, "");
        held(&verify(BASE, &service(&rules, "status draft"), None));
        held(&verify(
            BASE,
            &change.replace("10.0.1.11", "10.0.1.10"),
            None,
        ));
        held(&verify(
            BASE,
            &change.replace("catalog { members", "other { members"),
            None,
        ));
        held(&verify(
            &format!("{BASE}{}\n", change.lines().next().unwrap()),
            &change,
            None,
        ));
        held(&verify_config(
            "merge", BASE, &change, "", "17.5.1.5", 0, None, true,
        ));
    }
}

#[test]
fn refuse_unknown_graph_and_ambiguous_references() {
    let standard = pair("", EXACT, "ordinal 1", PREFIX);
    for (before, after) in [
        ("select pool /Common/main", "select pool /Common/missing"),
        ("select pool /Common/catalog", "select pool /Common/missing"),
        ("select pool /Common/catalog", "select pool /Common/main"),
        ("select pool /Common/catalog", "select pool $pool"),
        ("ordinal 1", "ordinal 2"),
        ("rest {", "browse {"),
        ("/Common/shop:9080", "/Common/shop:8443"),
        ("10.0.1.11", "10.0.1.10"),
        ("10.0.2.1", "10.0.1.11"),
        ("http-uri path", "http-uri host"),
        ("/catalog/stock", "/sale"),
        (
            "forward select pool /Common/catalog }",
            "forward select pool /Common/catalog } 1 { forward select pool /Common/main }",
        ),
        (
            "forward select pool /Common/catalog }",
            "forward select pool /Common/catalog } 0 { forward select pool /Common/main }",
        ),
        (
            "profiles {",
            "profiles { /Common/clientssl { context clientside }",
        ),
        ("policies { /Common/policy", "policies { /Common/absent"),
        ("monitor /Common/http", "monitor /Common/unconfirmed"),
    ] {
        let change = standard.replace(before, after);
        assert_ne!(change, standard);
        held(&verify(BASE, &change, None));
    }
    for base in [
        BASE.replace(".invalid", ".com"),
        BASE.replace("asm", "afm"),
        format!("{BASE}ltm node /Common/origin {{ address 10.0.1.10 }}\n"),
    ] {
        held(&verify(&base, &standard, None));
    }
    held(&verify_config(
        "merge", BASE, &standard, "", "17.5.1.5", 0, None, true,
    ));
    let clean = pair("ordinal 0", EXACT, "ordinal 1", PREFIX);
    let r = verify(BASE, &clean, None);
    assert_eq!(r["status"], "PASS");
    assert_ne!(r["change_report"]["decision"], "BLOCK");
}
