//! Renamed controls for the persistence forms observed on both modeled inventories.
use bigip_offline::{verify_config, verify_with_flow};

const BASE: &str = "sys global-settings { hostname customer.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const VER: &str = "17.5.1.6";
const SERVICE:&str="ltm node /Common/blue { address 192.0.2.5 }
ltm node /Common/green { address 192.0.2.6 }
ltm pool /Common/shop { members { /Common/blue:8080 { address 192.0.2.5 } /Common/green:8080 { address 192.0.2.6 } } monitor /Common/http load-balancing-mode round-robin }
ltm virtual /Common/front { destination /Common/198.51.100.2:80 ip-protocol tcp pool /Common/shop profiles { /Common/tcp { } /Common/http { } } persist { /Common/session { default yes } } source-address-translation { type automap } }
";
fn service(profile: &str) -> String {
    format!("ltm persistence {profile}\n{SERVICE}")
}
const SOURCE: &str =
    "source-addr /Common/session { defaults-from /Common/source_addr mask none timeout 180 }";
const COOKIE: &str =
    "cookie /Common/session { defaults-from /Common/cookie method rewrite cookie-name none }";
#[test]
fn inverse_does_not_imply_affinity() {
    for (profile, code, trace) in [
        (SOURCE, "PERSIST_MASK_SCOPE", "source_group"),
        (COOKIE, "COOKIE_NAME", "cookie_persistence"),
    ] {
        let text = service(profile);
        for base in [BASE.to_string(), BASE.replace("asm", "apm")] {
            let q = r#"{"source":"203.0.113.4","destination":"198.51.100.2","protocol":"tcp","port":80,"hostname":"shop.example.invalid","uri":"/"}"#;
            let tx = verify_with_flow("merge", &base, &text, "", VER, 0, None, true, Some(q));
            assert_eq!(tx["status"], "PASS", "{tx}");
            assert_eq!(tx["change_report"]["decision"], "BLOCK");
            assert_eq!(tx["change_report"]["factors"][0]["code"], code);
            assert_eq!(tx["flow"]["after"][trace]["status"], "UNRESOLVED");
            assert_eq!(tx["flow"]["after"][trace]["traffic_verified"], false);
            let undo = tx["generated_rollback"]["script"].as_str().unwrap();
            let check =
                |script| verify_config("merge", &base, &text, "", VER, 0, Some(script), true);
            let restored = check(undo);
            assert_eq!(restored["manual_rollback"]["matches_baseline"], true);
            assert_eq!(restored["change_report"]["decision"], "BLOCK");
            let mut steps: Vec<_> = undo.lines().collect();
            let p = steps
                .iter()
                .position(|s| s.starts_with("delete ltm persistence "))
                .unwrap();
            steps.swap(0, p);
            assert_ne!(check(&steps.join("\n"))["rollback_gate"]["verified"], true);
        }
    }
}
#[test]
fn no_scope_transfer_to_other_graphs_or_unmeasured_values() {
    let text = service(SOURCE);
    let populated = BASE.to_owned() + "ltm node /Common/other { address 192.0.2.50 }\n";
    for (base, ver, change) in [
        (BASE, "17.5.1.5", text.clone()),
        (&populated, VER, text.clone()),
        (BASE, VER, text.replace("none", "ffff:ffff:ffff::")),
        (
            BASE,
            VER,
            text.replace("none", "0.0.0.0").replace("180", "indefinite"),
        ),
        (BASE, VER, text.replace("180", "360")),
        (BASE, VER, text.replace("default yes", "default no")),
        (BASE, VER, text.replace("round-robin", "ratio-member")),
        (BASE, VER, text.replace("8080", "7070")),
        (BASE, VER, service(COOKIE).replace("rewrite", "hash")),
        (BASE, VER, service(COOKIE).replace("rewrite", "passive")),
        (
            BASE,
            VER,
            service(COOKIE).replace(
                "rewrite cookie-name none",
                "hash cookie-name Shop hash-length 0008",
            ),
        ),
    ] {
        let tx = verify_config("merge", base, &change, "", ver, 0, None, true);
        assert_ne!(tx["rollback_gate"]["verified"], true, "{change}");
        assert_ne!(tx["status"], "PASS");
    }
}

const IMPLICIT: &str = "/Common/cookie { } /Common/source_addr { }";
const DUPLICATE: &str = "/Common/cookie { default yes } /Common/cookie { default yes }";
fn attachments(names: &str, tls: bool, waf: bool) -> String {
    let mut text = SERVICE.replace("/Common/session { default yes }", names);
    if tls {
        text = text.replace(".2:80 ", ".2:443 ").replace(
            "/Common/http { }",
            "/Common/http { } /Common/clientssl { context clientside }",
        );
    }
    if waf {
        text=text.replace("ltm virtual", "asm policy /Common/protect { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/inspect { controls { asm } requires { http } rules { apply { ordinal 0 actions { 0 { asm enable policy /Common/protect } } } } strategy /Common/first-match }
ltm virtual").replace("context clientside }", "context clientside } /Common/websecurity { }").replace("source-address-translation", "policies { /Common/inspect { } } source-address-translation");
    }
    text
}
#[test]
fn removing_new_listener_never_decides_stock_profile_selection() {
    for (entries, code) in [
        (IMPLICIT, "PERSIST_DEFAULT"),
        (DUPLICATE, "PERSIST_DUPLICATE_COOKIE"),
    ] {
        for (tls, waf) in [(false, false), (true, false), (true, true)] {
            let text = attachments(entries, tls, waf);
            for module in ["asm", "apm"] {
                let base = BASE.replace("asm", module);
                let q = format!(
                    r#"{{"source":"203.0.113.5","destination":"198.51.100.2","protocol":"tcp","port":{},"hostname":"shop.example.invalid","uri":"/"}}"#,
                    if tls { 443 } else { 80 }
                );
                let tx = verify_config("merge", &base, &text, "", VER, 0, None, true);
                if waf && module != "asm" {
                    assert_eq!(tx["status"], "REVIEW");
                    assert_ne!(tx["rollback_gate"]["verified"], true);
                    continue;
                }
                assert_eq!(tx["status"], "PASS", "{text} {}", tx["findings"]);
                assert_eq!(tx["rollback_gate"]["verified"], true);
                let traced =
                    verify_with_flow("merge", &base, &text, "", VER, 0, None, true, Some(&q));
                assert_eq!(traced["change_report"]["decision"], "BLOCK");
                if entries == IMPLICIT || waf {
                    assert_eq!(traced["status"], "REVIEW");
                    assert_eq!(traced["rollback_gate"]["verified"], false);
                }
                assert_eq!(traced["flow"]["after"]["virtual"], "/Common/front");
                assert_eq!(
                    traced["flow"]["after"]["default_persistence"],
                    serde_json::Value::Null
                );
                let script = tx["generated_rollback"]["script"].as_str().unwrap();
                let check =
                    |undo: &str| verify_config("merge", &base, &text, "", VER, 0, Some(undo), true);
                let full = check(script);
                assert_eq!(full["manual_rollback"]["matches_baseline"], true);
                for result in [&tx, &full] {
                    assert_eq!(result["native_verified"], false);
                    assert_eq!(result["change_report"]["decision"], "BLOCK");
                    assert!(result["change_report"]["factors"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|f| f["code"] == code && f["points"] == 80));
                }
                assert!(!script.contains("ltm persistence"));
                let mut steps: Vec<_> = script.lines().collect();
                assert_eq!(steps.len(), if waf { 6 } else { 4 });
                assert_eq!(steps[0], "delete ltm virtual /Common/front");
                let pool = steps
                    .iter()
                    .position(|s| s.starts_with("delete ltm pool "))
                    .unwrap();
                steps.swap(0, pool);
                assert_eq!(check(&steps.join("\n"))["rollback_gate"]["verified"], false);
                steps.swap(0, pool);
                for i in 0..steps.len() {
                    let mut missing = steps.clone();
                    missing.remove(i);
                    assert_eq!(
                        check(&missing.join("\n"))["rollback_gate"]["verified"],
                        false
                    );
                }
            }
        }
    }
}
#[test]
fn stock_profile_removal_does_not_generalize_to_edits_or_other_attachments() {
    for entries in [IMPLICIT, DUPLICATE] {
        let text = attachments(entries, false, false);
        let populated = BASE.to_owned() + "ltm node /Common/spare { address 192.0.2.56 }\n";
        for (base, ver, change) in [
            (&populated[..], VER, text.clone()),
            (BASE, "17.5.1.5", text.clone()),
            (BASE, VER, text.replace("8080", "8081")),
            (BASE, VER, text.replace("round-robin", "ratio-member")),
            (
                BASE,
                VER,
                text.replace(
                    "source-address-translation",
                    "description foo source-address-translation",
                ),
            ),
            (
                BASE,
                VER,
                text.replace(
                    "source-address-translation",
                    "fallback-persistence /Common/source_addr source-address-translation",
                ),
            ),
            (BASE, VER, text.replace("type automap", "type none")),
            (BASE, VER, text.replace("/Common/cookie", "/Common/missing")),
            (
                BASE,
                VER,
                text.replace(entries, "/Common/source_addr { } /Common/cookie { }"),
            ),
            (
                BASE,
                VER,
                text.replace(
                    entries,
                    "/Common/source_addr { default yes } /Common/cookie { default yes }",
                ),
            ),
            (
                BASE,
                VER,
                attachments(entries, true, true)
                    .replace("blocking-mode enabled", "blocking-mode disabled"),
            ),
        ] {
            let tx = verify_config("merge", base, &change, "", ver, 0, None, true);
            assert_ne!(tx["status"], "PASS", "{change}");
            assert_ne!(tx["rollback_gate"]["verified"], true);
        }
    }
}

#[test]
fn padded_release_cannot_qualify_the_inverse_without_its_traffic_block() {
    for entries in [IMPLICIT, DUPLICATE] {
        let change = attachments(entries, false, false);
        let run = |base: &str, target: &str| {
            verify_config("merge", base, &change, "", target, 0, None, true)
        };
        let canonical = run(&format!("#TMSH-VERSION: {VER}\n{BASE}"), "");
        assert_eq!(canonical["status"], "PASS");
        assert_eq!(canonical["change_report"]["decision"], "BLOCK");
        for target in ["017.5.1.6", "17.05.1.6", "17.5.01.6", "17.5.1.06"] {
            let explicit = run(BASE, target);
            assert_eq!(explicit["status"], "ERROR", "{target}");
            assert_eq!(explicit["findings"][0]["source"], "target");
            let header = run(&format!("#TMSH-VERSION: {target}\n{BASE}"), "");
            assert_ne!(header["status"], "PASS", "{target}");
            assert_ne!(header["rollback_gate"]["verified"], true);
        }
    }
}

const BOTH: &str = "ltm persistence cookie /Common/session { defaults-from /Common/cookie }
ltm persistence source-addr /Common/session { defaults-from /Common/source_addr }
";

#[test]
fn shared_path_keeps_both_dependencies_and_blocks_effective_binding() {
    for base in [BASE.to_owned(), BASE.replace("asm", "apm")] {
        for service in [SERVICE.to_owned(), SERVICE.replace(" /Common/http { }", "")] {
            let change = format!("{BOTH}{service}");
            let check =
                |undo: Option<&str>| verify_config("merge", &base, &change, "", VER, 0, undo, true);
            let tx = check(None);
            let graph = &tx["dependency_map"];
            let objects = graph["objects"].as_array().unwrap();
            let listener = objects
                .iter()
                .position(|k| k == "ltm virtual /Common/front")
                .unwrap();
            let edges = graph["after"]["dependencies"][listener].as_array().unwrap();
            assert_eq!(edges.len(), 3);
            let undo = tx["generated_rollback"]["script"].as_str().unwrap();
            let mut steps: Vec<_> = undo.lines().collect();
            assert_eq!(steps[0], "delete ltm virtual /Common/front");
            let mut typed = vec![];
            for kind in ["cookie", "source-addr"] {
                let key = format!("ltm persistence {kind} /Common/session");
                let index = objects.iter().position(|k| k == &key).unwrap();
                assert!(edges.iter().any(|k| k == index));
                let position = steps
                    .iter()
                    .position(|s| *s == format!("delete {key}"))
                    .unwrap();
                typed.push(position);
                let mut changed = steps.clone();
                let step = changed.remove(position);
                let omitted = check(Some(&changed.join("\n")));
                assert_eq!(omitted["status"], "FAIL");
                assert_eq!(omitted["rollback_gate"]["verified"], false);
                changed.insert(0, step);
                let early = check(Some(&changed.join("\n")));
                assert_eq!(early["manual_rollback"]["steps"][0]["status"], "FAILED");
                assert_eq!(early["rollback_gate"]["verified"], false);
            }
            steps.swap(typed[0], typed[1]);
            let q = r#"{"source":"203.0.113.4","destination":"198.51.100.2","protocol":"tcp","port":80}"#;
            let flow = verify_with_flow("merge", &base, &change, "", VER, 0, None, true, Some(q));
            for component in ["source_group", "cookie_persistence"] {
                assert_eq!(
                    flow["flow"]["after"][component]["status"], "UNRESOLVED",
                    "{component}"
                );
            }
            for result in [
                tx.clone(),
                check(Some(undo)),
                check(Some(&steps.join("\n"))),
                flow,
            ] {
                assert_eq!(result["status"], "PASS");
                assert_eq!(result["rollback_gate"]["verified"], true);
                assert_eq!(result["change_report"]["decision"], "BLOCK");
                let hold = &result["change_report"]["factors"][0];
                assert_eq!(hold["code"], "PERSIST_AMBIGUOUS_TYPE");
                assert_eq!(hold["points"], 80);
                assert_eq!(result["native_verified"], false);
            }
        }
    }
}

#[test]
fn shared_path_never_promotes_other_versions_transactions_or_existing_objects() {
    let text = format!("{BOTH}{SERVICE}");
    let commands = text
        .lines()
        .map(|line| {
            format!(
                "create {}",
                line.strip_suffix(" }").unwrap().replacen(" { ", " ", 1)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let existing = format!("{BASE}{BOTH}");
    let altered = BASE.replace("asm", "afm");
    for (mode, base, version, change) in [
        ("merge", BASE, "17.5.1.5", text.clone()),
        ("merge", BASE, "17.5.1.7", text.clone()),
        ("transaction", BASE, VER, commands),
        ("merge", &existing, VER, SERVICE.to_owned()),
        ("merge", &altered, VER, text.clone()),
        (
            "merge",
            BASE,
            VER,
            text.replace("default yes", "default no"),
        ),
        (
            "merge",
            BASE,
            VER,
            text.replace("source_addr }", "source_addr timeout 60 }"),
        ),
        (
            "merge",
            BASE,
            VER,
            text.replace("cookie }", "cookie method insert }"),
        ),
        ("merge", BASE, VER, text.replace("8080", "8090")),
        (
            "merge",
            BASE,
            VER,
            text.replace("type automap", "type none"),
        ),
        (
            "merge",
            BASE,
            VER,
            text.replace(
                "persist { /Common/session { default yes } }",
                "fallback-persistence /Common/session",
            ),
        ),
    ] {
        let tx = verify_config(mode, base, &change, "", version, 0, None, true);
        assert_ne!(tx["status"], "PASS", "{change}");
        assert_ne!(tx["rollback_gate"]["verified"], true, "{change}");
        assert!(
            tx["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "PERSIST_AMBIGUOUS_TYPE"),
            "{change} {}",
            tx["findings"]
        );
    }
}
