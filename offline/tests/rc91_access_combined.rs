//! Synthetic three-module rehearsal only. No session or enforcement proof.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname branch.example.invalid }
sys provision apm { level nominal }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const VERSION: &str = "17.5.1.6";
const WEB:&str="asm policy /Common/web { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/enforce { controls { asm } requires { http } rules { inspect { ordinal 0 actions { 0 { asm enable policy /Common/web } } } } strategy /Common/first-match }
";
const BIND: &str = "policies { /Common/enforce { } } ";
const CHECK: &str = "/Common/websecurity { } ";
const APM:&str="apm policy access-policy /Common/entry { type access-policy }
apm profile access /Common/login { access-policy /Common/entry log-settings { /Common/default-log-setting } }
";
const POOL:&str="ltm node /Common/east { address 192.0.2.74 }
ltm node /Common/west { address 192.0.2.75 }
ltm pool /Common/sites { members { /Common/east:8080 { address 192.0.2.74 } /Common/west:8080 { address 192.0.2.75 } } monitor /Common/http load-balancing-mode round-robin }
";
const COOKIE: &str = "persist { /Common/cookie { default yes } } ";
fn ordinary() -> String {
    format!("{POOL}{WEB}{APM}ltm virtual /Common/demo {{ destination /Common/198.51.100.89:443 ip-protocol tcp pool /Common/sites profiles {{ /Common/tcp {{ }} /Common/http {{ }} /Common/clientssl {{ context clientside }} {CHECK}/Common/login {{ }} }} {COOKIE}{BIND}source-address-translation {{ type automap }} }}\n")
}
fn bridge() -> String {
    let text=ordinary().replace(CHECK,"").replace(COOKIE,"")
        .replace("ordinal 0 ","").replace("8080","8443").replace("monitor /Common/http ","monitor /Common/https ")
        .replace("/Common/login { }","/Common/back { context serverside } /Common/login { }")
        .replace("profiles { /Common/tcp { } /Common/http { }","profiles { /Common/websecurity { } /Common/tcp { context all } /Common/http { context all }");
    format!("ltm profile server-ssl /Common/back {{ defaults-from /Common/serverssl }}\n{text}")
}
fn inspect(base: &str, text: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, text, "", VERSION, 0, undo, true)
}
fn reject(tx: &Value) {
    assert_ne!(tx["status"], "PASS");
    assert_ne!(tx["rollback_gate"]["verified"], true);
}
fn structural(tx: &Value) {
    assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
    assert_eq!(tx["rollback_gate"]["verified"], true);
    assert_eq!(tx["change_report"]["decision"], "BLOCK");
    let risk = &tx["change_report"]["factors"][0];
    assert_eq!(risk["code"], "ACCESS_PROFILE_REVIEW");
    assert_eq!(risk["points"], 80);
    assert_eq!(tx["native_verified"], false);
}
#[test]
fn two_distinct_policy_chains_must_be_released_in_dependency_order() {
    for change in [ordinary(), bridge()] {
        let result = inspect(BASE, &change, None);
        structural(&result);
        let undo = result["generated_rollback"]["script"].as_str().unwrap();
        let lines: Vec<_> = undo.lines().collect();
        assert_eq!(lines.len(), change.lines().count());
        assert_eq!(lines[0], "delete ltm virtual /Common/demo");
        let wrapped = |s: &str| format!("create cli transaction\n{s}\nsubmit cli transaction");
        for script in [undo, &wrapped(undo)] {
            let supplied = inspect(BASE, &change, Some(script));
            structural(&supplied);
            assert_eq!(supplied["manual_rollback"]["matches_baseline"], true);
        }
        for (first, second) in [
            (
                "delete apm profile access /Common/login",
                "delete apm policy access-policy /Common/entry",
            ),
            (
                "delete ltm policy /Common/enforce",
                "delete asm policy /Common/web",
            ),
        ] {
            let index = |line: &str| lines.iter().position(|s| *s == line).unwrap();
            assert!(index(first) < index(second));
            let mut wrong = lines.clone();
            wrong.swap(index(first), index(second));
            let out = wrong.join("\n");
            for bad in [&out, &wrapped(&out)] {
                reject(&inspect(BASE, &change, Some(bad)));
            }
        }
        for i in 0..lines.len() {
            let mut wrong = lines.clone();
            let command = wrong.remove(i);
            reject(&inspect(BASE, &change, Some(&wrong.join("\n"))));
            reject(&inspect(
                BASE,
                &change,
                Some(&wrapped(
                    &undo.replace(command, &command.replace("/Common/", "")),
                )),
            ));
        }
        let request = r#"{"source":"203.0.113.22","destination":"198.51.100.89","port":443,"protocol":"tcp","uri":"/"}"#;
        let tx = verify_with_flow(
            "merge",
            BASE,
            &change,
            "",
            VERSION,
            0,
            None,
            true,
            Some(request),
        );
        assert_eq!(tx["change_report"]["decision"], "BLOCK");
        let after = &tx["flow"]["after"];
        assert_eq!(after["access"]["authentication_verified"], false);
        assert_eq!(after["waf"]["enforcement_verified"], false);
    }
}
#[test]
fn no_provisioning_or_rollback_credit_transfers_to_another_inventory() {
    for change in [ordinary(), bridge()] {
        let pass = inspect(BASE, &change, None);
        let undo = pass["generated_rollback"]["script"].as_str().unwrap();
        let mut baselines = vec![
            BASE.replace("sys provision apm { level nominal }\n", ""),
            BASE.replace("sys provision asm { level nominal }\n", ""),
            BASE.replace("asm { level nominal", "asm { level minimum"),
            BASE.replace("ltm { level nominal", "ltm { level none"),
            BASE.replace("apm { level nominal", "apm { level none"),
            BASE.replace(".invalid", ".net"),
            format!("{BASE}sys provision afm {{ level nominal }}\n"),
        ];
        baselines.extend(change.lines().map(|line| format!("{BASE}{line}\n")));
        for base in baselines {
            for supplied in [None, Some(undo)] {
                reject(&inspect(&base, &change, supplied));
            }
        }
        for version in ["17.5.1.5", "17.5.1.06", "17.5.1.7"] {
            reject(&verify_config(
                "merge", BASE, &change, "", version, 0, None, true,
            ));
        }
    }
}
#[test]
fn missing_security_links_and_ambiguous_attachments_are_held() {
    let text = ordinary();
    for change in [
        text.replace(WEB, "").replace(BIND, ""),
        text.replace(CHECK, ""),
        text.replace(BIND, ""),
        text.replace(
            "asm enable policy /Common/web",
            "asm enable policy /Common/absent",
        ),
        text.replace("blocking-mode enabled", "blocking-mode disabled"),
        text.replace("active policy-type", "inactive policy-type"),
        text.replace(
            "type access-policy",
            "type access-policy start-item /Common/missing",
        ),
        text.replace("default-log-setting", "wrong"),
        text.replace("/Common/enforce", "/Common/LOGIN"),
        text.replace("/Common/enforce", "/Common/cookie"),
        text.replace(CHECK, &CHECK.repeat(2)),
        text.replace("default yes", "default maybe"),
        text.replace("type automap", "type automap pool /Common/out"),
        bridge()
            .replace(WEB.replace("ordinal 0 ", "").as_str(), "")
            .replace(BIND, ""),
        bridge().replacen("context all", "context clientside", 1),
        bridge().replace(
            "defaults-from /Common/serverssl",
            "defaults-from /Common/other",
        ),
    ] {
        let report = inspect(BASE, &change, None);
        assert_ne!(report["status"], "PASS", "{change}");
        reject(&report);
    }
    let access_only = text.replace(WEB, "").replace(CHECK, "").replace(BIND, "");
    structural(&inspect(BASE, &access_only, None));
}
