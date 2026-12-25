//! Removal diagnostics do not establish the settings the appliance would
//! persist after warning, or authorize deploying a generated inverse.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::{json, Value};

const BASE: &str = "sys global-settings { hostname lab.example.invalid }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const RELEASE: &str = "17.5.1.6";
const BRIDGE:&str="ltm monitor https /Common/check { defaults-from /Common/https interval 5 timeout 4 }
ltm node /Common/a { address 192.0.2.81 }
ltm node /Common/b { address 192.0.2.82 }
ltm pool /Common/origin { members { /Common/a:8443 { address 192.0.2.81 } /Common/b:8443 { address 192.0.2.82 } } monitor /Common/check load-balancing-mode round-robin }
ltm virtual /Common/edge { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/origin profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }
";
const PRIORITY:&str="ltm node /Common/a { address 192.0.2.51 }
ltm node /Common/b { address 192.0.2.52 }
ltm node /Common/c { address 192.0.2.53 }
ltm pool /Common/origin { members { /Common/a:8080 { address 192.0.2.51 priority-group 10 } /Common/b:8080 { address 192.0.2.52 priority-group 10 } /Common/c:8080 { address 192.0.2.53 priority-group 5 } } min-active-members 1 monitor /Common/check }
ltm virtual /Common/edge { destination /Common/198.51.100.95:80 ip-protocol tcp pool /Common/origin profiles { /Common/tcp { } /Common/http { } } }
";
fn priority(kind: &str, parent: Option<&str>, child: &str) -> String {
    let mut text = String::new();
    let mut root = kind;
    if let Some(settings) = parent {
        text.push_str(&format!(
            "ltm monitor {kind} /Common/source {{ defaults-from /Common/{kind} {settings} }}\n"
        ));
        root = "source";
    }
    text.push_str(&format!(
        "ltm monitor {kind} /Common/check {{ defaults-from /Common/{root} {child} }}\n"
    ));
    if kind == "https" {
        text.push_str(&PRIORITY.replace(":8080", ":8443").replace(
            "profiles { ",
            "profiles { /Common/serverssl { context serverside } ",
        ));
    } else {
        text.push_str(PRIORITY);
    }
    text
}

fn check(base: &str, text: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, text, "", RELEASE, 0, undo, true)
}

fn no_proof(r: &Value) {
    assert!(r.get("monitor_removal").is_none(), "{r}");
}

fn blocked(r: &Value) {
    assert_eq!(r["status"], "REVIEW", "{}", r["findings"]);
    assert_eq!(r["forward_status"], "REVIEW");
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert_eq!(r["rollback_gate"]["status"], "BLOCKED");
    assert_eq!(r["change_report"]["decision"], "BLOCK");
    assert_eq!(
        r["change_report"]["sha256"]["rollback"].is_null(),
        r["rollback_gate"]["source"] == "generated"
    );
    assert_eq!(r["generated_rollback"]["status"], "NOT_RUN");
    assert!(r["generated_rollback"].get("script").is_none());
    assert_eq!(r["coverage"]["gap_count"], 1);
    assert_eq!(r["coverage"]["gaps"][0]["codes"], json!(["MONITOR_TIMING"]));
    assert_eq!(r["findings"][0]["code"], "MONITOR_TIMING");
    let findings = r["findings"].as_array().unwrap();
    if r["rollback_gate"]["source"] == "supplied" {
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[1]["code"], "STRICT_COVERAGE");
        assert_eq!(findings[1]["phase"], "rollback");
    } else {
        assert_eq!(findings.len(), 2);
    }
    assert_eq!(findings.last().unwrap()["code"], "ROLLBACK_REQUIRED");
}

#[test]
fn direct_and_inherited_timing_remains_held_even_after_exact_removal() {
    let mut cases = vec![BRIDGE.to_string(), BRIDGE.replace("timeout 4", "timeout 5")];
    for kind in ["http", "https", "tcp"] {
        for (parent, child) in [
            (None, "interval 5 timeout 5"),
            (None, "interval 10 timeout 5"),
            (Some("interval 5 timeout 16"), "interval 20"),
            (Some("interval 5 timeout 16"), "timeout 3"),
            (Some("interval 6 timeout 19"), "timeout 6"),
        ] {
            cases.push(priority(kind, parent, child))
        }
    }
    for base in [BASE.to_string(), BASE.replace("asm", "apm")] {
        for text in &cases {
            let r = check(&base, text, None);
            blocked(&r);
            let mut expected: Vec<_> = text
                .lines()
                .map(|s| s.split_once(" {").unwrap().0)
                .collect();
            expected.reverse();
            let nodes = expected.len().min(6) - 3;
            expected[2..2 + nodes].sort_unstable();
            assert_eq!(
                r["monitor_removal"],
                json!({"status":"MODELED_REMOVAL_ONLY",
                "ordered_objects":expected,"matches_baseline":true,
                "native_verified":false,"deployment_enabled":false}),
                "{text}"
            );
            let commands = expected
                .iter()
                .map(|o| format!("delete {o}\n"))
                .collect::<String>();
            let replay = check(&base, text, Some(&commands));
            no_proof(&replay);
            blocked(&replay);
            assert_eq!(replay["manual_rollback"]["status"], "REVIEW");
            assert_eq!(replay["manual_rollback"]["matches_baseline"], true);
            assert_eq!(replay["manual_rollback"]["residual_objects"], json!([]));
        }
    }
}

#[test]
fn manual_replay_cannot_omit_retarget_or_delete_providers_early() {
    let text = priority("https", Some("interval 5 timeout 16"), "timeout 3");
    let r = check(BASE, &text, None);
    let lines: Vec<_> = r["monitor_removal"]["ordered_objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|object| format!("delete {}\n", object.as_str().unwrap()))
        .collect();
    let refused = |commands: Vec<String>| {
        let tx = check(BASE, &text, Some(&commands.concat()));
        no_proof(&tx);
        assert_eq!(tx["status"], "FAIL");
        assert_ne!(tx["manual_rollback"]["matches_baseline"], true);
        assert_eq!(tx["rollback_gate"]["verified"], false);
    };
    for i in 0..lines.len() {
        let mut short = lines.clone();
        short.remove(i);
        refused(short);
        let mut wrong = lines.clone();
        wrong[i] = wrong[i].replace("/Common/", "/Common/other_");
        refused(wrong);
    }
    for (owner, dependency) in [(0, 1), (1, 2), (1, 5), (5, 6)] {
        let mut reversed = lines.clone();
        reversed.swap(owner, dependency);
        refused(reversed);
    }
}

#[test]
fn no_transfer_to_other_edits_inventories_or_modes() {
    let parent = priority("http", Some("interval 5 timeout 16"), "timeout 3");
    for text in [
        BRIDGE.replace("interval 5 timeout 4", "interval 5 timeout 16"),
        BRIDGE.replace("timeout 4", "timeout 0"),
        BRIDGE.replace("timeout 4", "timeout 04"),
        BRIDGE.replace("timeout 4", "timeout 4 timeout 4"),
        BRIDGE.replace("timeout 4", "timeout 4 manual-resume enabled"),
        BRIDGE.replace("monitor /Common/check", "monitor /Common/https"),
        BRIDGE.replace("/Common/check", "/Common/https"),
        BRIDGE.replace(
            "pool /Common/origin profiles",
            "pool /Common/missing profiles",
        ),
        BRIDGE.replace("type automap", "type none"),
        format!("{BRIDGE}ltm node /Common/extra {{ address 192.0.2.90 }}\n"),
        format!("#TMSH-VERSION: 17.5.1.5\n{BRIDGE}"),
        parent.replace(
            "defaults-from /Common/source",
            "defaults-from /Common/check",
        ),
        parent.replace("priority-group 5", "priority-group 1"),
        parent.replace("address 192.0.2.53 priority", "address 192.0.2.54 priority"),
    ] {
        no_proof(&check(BASE, &text, None))
    }
    for base in [
        BASE.replace("asm","afm"),
        BASE.replace("nominal","none"),
        format!("{BASE}sys provision gtm {{ level nominal }}\n"),
        format!("{BASE}ltm monitor https /Common/check {{ defaults-from /Common/https interval 5 timeout 16 }}\n"),
        format!("#TMSH-VERSION: 17.5.1.5\n{BASE}"),
    ] {no_proof(&check(&base,BRIDGE,None))}
    for (mode, network, version, strict) in [
        ("merge", "", RELEASE, false),
        ("compare", "", RELEASE, true),
        ("merge", "", "17.5.1.5", true),
        ("merge", "net vlan /Common/extra { tag 12 }", RELEASE, true),
    ] {
        no_proof(&verify_config(
            mode, BASE, BRIDGE, network, version, 0, None, strict,
        ))
    }
    no_proof(&verify_with_flow(
        "merge",
        BASE,
        BRIDGE,
        "",
        RELEASE,
        0,
        None,
        true,
        Some(
            r#"{"source":"192.0.2.22","destination":"198.51.100.91","port":443,"protocol":"tcp"}"#,
        ),
    ));
}

#[test]
fn linked_monitor_cleanup_is_not_a_separate_inverse() {
    for kind in ["tcp", "http"] {
        for (parent, timing) in [
            (None, "interval 5 timeout 5"),
            (None, "interval 5 timeout 16"),
            (Some("interval 6 timeout 19"), "timeout 6"),
            (Some("interval 6 timeout 19"), "interval 8 timeout 25"),
        ] {
            let text = priority(kind, parent, timing);
            let mut creates = vec![];
            let mut deletes = vec![];
            for line in text.lines() {
                let (key, fields) = line.strip_suffix(" }").unwrap().split_once(" { ").unwrap();
                let fields = fields.replace("members {", "members add {")
                    .replace("profiles {", "profiles add {");
                creates.push(format!("create {key} {fields}"));
                deletes.push(format!("delete {key}"));
            }
            deletes.reverse();
            let forward = creates.join("\n");
            let inverse = deletes.join("\n");
            let full = format!("{forward}\n{inverse}");
            let run = |s: &str, v: &str, undo: Option<&str>| {
                verify_config("transaction", BASE, s, "", v, 0, undo, true)
            };
            let conflicts = |tx: &Value| {
                tx["findings"].as_array().unwrap().iter()
                    .filter(|f| f["code"] == "MONITOR_BATCH_RECOVERY")
                    .cloned().collect::<Vec<_>>()
            };
            let tx = run(&full, RELEASE, None);
            let found = conflicts(&tx);
            assert_eq!(found.len(), 1);
            assert_eq!(found[0]["object"], format!("ltm monitor {kind} /Common/check"));
            assert_eq!(found[0]["f5_reference"]["message_id"], "01020036");
            assert_eq!(tx["status"], "FAIL");
            assert_eq!(tx["change_report"]["decision"], "BLOCK");
            assert_ne!(tx["rollback_gate"]["verified"], true);
            let separate = run(&forward, RELEASE, Some(&inverse));
            assert!(conflicts(&separate).is_empty());
            if timing.ends_with("16") || timing.ends_with("25") {
                assert_eq!(separate["rollback_gate"]["verified"], true);
            }
            for altered in [
                full.replace(" monitor /Common/check", " monitor /Common/http"),
                full.replace(" pool /Common/origin profiles", " profiles"),
                format!("{}\n{}", creates[0], deletes.last().unwrap()),
            ] {
                assert!(conflicts(&run(&altered, RELEASE, None)).is_empty());
            }
            assert!(conflicts(&run(&full, "17.5.1.5", None)).is_empty());
        }
    }
}
