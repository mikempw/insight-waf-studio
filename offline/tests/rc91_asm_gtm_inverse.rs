//! Frozen RC.30 ASM services on the historical ASM/GTM/LTM baseline.
//! Exact restoration is local. The policy remains inactive on the listener.
use bigip_offline::verify_config;
use ring::digest::{digest, SHA256};
use serde_json::Value;

const RELEASE: &str = "17.5.1.6";
const BASE: &str = "sys global-settings { hostname lab.example.invalid }
sys provision gtm { level nominal }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const SCRIPT: &str = "delete ltm virtual /Common/qa_service
delete ltm policy /Common/qa_enforce
delete ltm pool /Common/qa_pool
delete asm policy /Common/qa_guard
delete ltm node /Common/qa_a
delete ltm node /Common/qa_b
";
const APP: &str = r#"ltm policy /Common/qa_enforce { controls { asm } requires { http } rules { qa_default { actions { 0 { asm enable policy /Common/qa_guard } } } } strategy /Common/first-match }
ltm node /Common/qa_a { address 192.0.2.81 }
ltm node /Common/qa_b { address 192.0.2.82 }
ltm pool /Common/qa_pool { members { /Common/qa_a:8443 { address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }
ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } policies { /Common/qa_enforce { } } security-log-profiles { "/Common/Log illegal requests" } source-address-translation { type automap } }
"#;

fn hash(text: &str) -> String {
    digest(&SHA256, text.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn service(index: usize) -> String {
    let offset = index - 31;
    let (flags, listener) = (offset / 5, offset % 5);
    assert!(flags < 4 && listener < 4);
    let values = ["enabled", "disabled"];
    let blocking = values[flags / 2];
    let builder = values[flags % 2];
    let mut app = APP.to_owned();
    if listener < 2 {
        app = app
            .replace("91:443", "91:80")
            .replace("/Common/clientssl { context clientside } ", "");
    }
    if listener % 2 == 0 {
        app = app.replace(
            r#"security-log-profiles { "/Common/Log illegal requests" } "#,
            "",
        );
    }
    format!("asm policy /Common/qa_guard {{ inactive policy-type security blocking-mode {blocking} policy-builder {builder} encoding utf-8 }}\n{app}")
}

fn run(base: &str, proposal: &str, script: Option<&str>) -> Value {
    verify_config("merge", base, proposal, "", RELEASE, 0, script, true)
}

fn restored(tx: &Value, proposal: &str) {
    assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
    assert_eq!(tx["native_verified"], false);
    assert_ne!(tx["applied"], true);
    assert_eq!(tx["rollback_gate"]["verified"], true);
    let generated = &tx["generated_rollback"];
    assert_eq!(generated["matches_baseline"], true);
    assert_eq!(generated["native_verified"], false);
    assert_eq!(generated["command_count"], 6);
    assert_eq!(generated["script"], SCRIPT);
    let report = &tx["change_report"];
    assert_eq!(report["sha256"]["baseline"], hash(BASE));
    assert_eq!(report["sha256"]["proposal"], hash(proposal));
    assert_eq!(report["sha256"]["rollback"], hash(SCRIPT));
    assert_eq!(report["decision"], "BLOCK");
    let risks: Vec<_> = report["factors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["points"].as_u64().unwrap() >= 80)
        .collect();
    assert_eq!(risks.len(), 1);
    assert_eq!(risks[0]["code"], "ASM_ASSOCIATION");
    assert_eq!(risks[0]["points"], 80);
    assert!(risks[0]["reason"].as_str().unwrap().contains("inactive"));
}

fn held(tx: &Value, label: &str) {
    assert!(
        matches!(tx["status"].as_str(), Some("FAIL" | "REVIEW" | "ERROR")),
        "{label}"
    );
    assert_ne!(tx["native_verified"], true, "{label}");
    assert_ne!(tx["rollback_gate"]["verified"], true, "{label}");
    if tx["status"] != "ERROR" {
        assert_eq!(tx["change_report"]["decision"], "BLOCK", "{label}");
    }
}

#[test]
fn exact_six_deletes_restore_each_historical_graph_and_never_enable_deployment() {
    // Pin the bytes from modeledBaseline('asm,gtm,ltm') and the original
    // ordered index + proposal hash pairs from test/rc30-asm-services.mjs.
    assert_eq!(
        hash(BASE),
        "9dbb089b44713b9c1d3b06d2127ee5d7a1ccb8b405d4448aaee69bd452ef3179"
    );
    let mut manifest = String::new();
    for index in [
        31, 32, 33, 34, 36, 37, 38, 39, 41, 42, 43, 44, 46, 47, 48, 49,
    ] {
        let proposal = service(index);
        manifest.push_str(&format!("{index} {}\n", hash(&proposal)));
        let generated = run(BASE, &proposal, None);
        restored(&generated, &proposal);
        assert_eq!(generated["rollback_gate"]["source"], "generated");
        let full = run(BASE, &proposal, Some(SCRIPT));
        restored(&full, &proposal);
        assert_eq!(full["rollback_gate"]["source"], "supplied");
        let undo = &full["manual_rollback"];
        assert_eq!(undo["matches_baseline"], true);
        assert!(undo["residual_objects"].as_array().unwrap().is_empty());
        assert_eq!(undo["steps"].as_array().unwrap().len(), 6);
        let lines: Vec<_> = SCRIPT.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let object = line.strip_prefix("delete ").unwrap();
            assert_eq!(undo["steps"][i]["object"], object);
            assert_eq!(undo["steps"][i]["status"], "STAGED");
            let mut omitted = lines.clone();
            omitted.remove(i);
            let wrong = SCRIPT.replace(line, &format!("{line}_missing"));
            for script in [omitted.join("\n"), wrong] {
                let bad = run(BASE, &proposal, Some(&script));
                held(&bad, &script);
                assert_eq!(bad["status"], "FAIL");
                assert_eq!(bad["manual_rollback"]["matches_baseline"], false);
                assert!(bad["manual_rollback"]["residual_objects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|o| o == object));
            }
        }
        // The listener must release both policies and the pool. The policy
        // releases the ASM target, and the pool releases both member nodes.
        for (dependent, prerequisite) in [(0, 1), (0, 2), (1, 3), (2, 4), (2, 5)] {
            let mut early = lines.clone();
            let step = early.remove(prerequisite);
            early.insert(dependent, step);
            let script = early.join("\n");
            let bad = run(BASE, &proposal, Some(&script));
            held(&bad, &script);
            assert_eq!(
                bad["manual_rollback"]["steps"][dependent]["status"],
                "FAILED"
            );
        }
    }
    assert_eq!(
        hash(&manifest),
        "712ceb555a028f8e3d4b5891bdfd738c410bf5a5ab9bc990364a9d6ea1a13281"
    );
}

#[test]
fn different_inventory_or_release_cannot_borrow_the_historical_inverse() {
    let proposal = service(34);
    for prior in [
        BASE.replace("sys provision asm { level nominal }\n", ""),
        BASE.replace("provision asm", "provision apm"),
        BASE.replace("asm { level nominal", "asm { level none"),
        BASE.replace("gtm { level nominal", "gtm { level none"),
        BASE.replace("ltm { level nominal", "ltm { level none"),
        BASE.replace("gtm { level nominal", "gtm { level dedicated"),
        BASE.replace("lab.example.invalid", "other.example.invalid"),
        BASE.replace(
            "hostname lab.example.invalid",
            "hostname lab.example.invalid gui-setup disabled",
        ),
        BASE.replace("gtm { level nominal", "gtm { level nominal cpu-ratio 1"),
        BASE.to_owned() + "sys provision apm { level nominal }\n",
        BASE.to_owned() + "ltm node /Common/resident { address 192.0.2.84 }\n",
        BASE.to_owned() + proposal.lines().next().unwrap() + "\n",
    ] {
        for script in [None, Some(SCRIPT)] {
            held(&run(&prior, &proposal, script), &prior);
        }
    }
    for release in ["", "17.5.1.5", "17.5.1.7", "17.5.1.06", "17.5.1.6 "] {
        held(
            &verify_config("merge", BASE, &proposal, "", release, 0, None, true),
            release,
        );
    }
}

#[test]
fn unmodeled_settings_aliases_and_extra_objects_are_never_structural_passes() {
    let proposal = service(34);
    for changed in [
        proposal.clone() + "ltm node /Common/extra { address 192.0.2.85 }\n",
        proposal.clone() + "gtm datacenter /Common/extra { }\n",
        proposal.replace("qa_guard", "QA_POOL"),
        proposal.replace("/Common/qa_guard", "/Other/qa_guard"),
        proposal.replace("policy /Common/qa_guard }", "policy qa_guard }"),
        proposal.replace("asm enable policy", "asm enable other policy"),
        proposal.replace("qa_enforce { }", "qa_enforce { } /Common/other { }"),
        proposal.replace("policy-builder enabled", "policy-builder invalid"),
        proposal.replace("encoding utf-8", "encoding utf-8 description example"),
        proposal.replace("policy-type security", "policy-type parent"),
        proposal.replace("/Common/Log illegal requests", "/Common/Log all requests"),
        proposal.replace("8443", "9443"),
        proposal.replace("type automap", "type none"),
        proposal.replace("192.0.2.82", "192.0.2.81"),
        proposal.replace("context serverside", "context clientside"),
        proposal.replace(
            "source-address-translation",
            "rules { /Common/qa_rule } source-address-translation",
        ) + "ltm rule /Common/qa_rule {\n    when HTTP_REQUEST { return }\n}\n",
    ] {
        assert_ne!(changed, proposal);
        held(&run(BASE, &changed, None), &changed);
    }
}
