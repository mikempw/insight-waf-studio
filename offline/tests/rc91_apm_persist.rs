//! APM access with unresolved stock persistence on a newly created listener.
//! Restoration deletes the listener without assigning an effective default.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname affinity.example.invalid }
sys provision apm { level nominal }
sys provision ltm { level nominal }
";
const SERVICE: &str = "ltm node /Common/east { address 192.0.2.37 }
ltm node /Common/west { address 192.0.2.38 }
ltm pool /Common/servers { members { /Common/east:8080 { address 192.0.2.37 } /Common/west:8080 { address 192.0.2.38 } } monitor /Common/http load-balancing-mode round-robin }
apm policy access-policy /Common/gateway { type access-policy }
apm profile access /Common/session { access-policy /Common/gateway log-settings { /Common/default-log-setting } }
ltm virtual /Common/published { destination /Common/198.51.100.56:443 ip-protocol tcp pool /Common/servers profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/session { } } persist { ENTRIES } source-address-translation { type automap } }
";
const ENTRIES: [(&str, &str); 2] = [
    (
        "/Common/cookie { } /Common/source_addr { }",
        "PERSIST_DEFAULT",
    ),
    (
        "/Common/cookie { default yes } /Common/cookie { default yes }",
        "PERSIST_DUPLICATE_COOKIE",
    ),
];

fn run(base: &str, text: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, text, "", "17.5.1.6", 0, undo, true)
}

#[test]
fn modeled_removal_preserves_independent_traffic_blocks() {
    for (entries, hazard) in ENTRIES {
        let text = SERVICE.replace("ENTRIES", entries);
        let tx = run(BASE, &text, None);
        assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
        let script = tx["generated_rollback"]["script"].as_str().unwrap();
        assert_eq!(script.lines().count(), 6);
        assert!(!script.contains("persistence"));
        assert!(!script.contains("persist "));
        assert!(script.starts_with("delete ltm virtual /Common/published\n"));
        for report in [&tx, &run(BASE, &text, Some(script))] {
            assert_eq!(report["status"], "PASS");
            assert_eq!(report["rollback_gate"]["verified"], true);
            assert_eq!(report["native_verified"], false);
            assert_eq!(report["change_report"]["decision"], "BLOCK");
            let factors = report["change_report"]["factors"].as_array().unwrap();
            let hold = factors.iter().find(|f| f["code"] == hazard).unwrap();
            assert_eq!(hold["points"], 80);
            let reason = hold["reason"].as_str().unwrap();
            assert!(
                reason.contains("access policy is empty") && reason.contains("session behavior")
            );
        }
        let request = r#"{"source":"192.0.2.25","destination":"198.51.100.56","port":443,"protocol":"tcp","hostname":"portal.example.invalid","uri":"/"}"#;
        let tx = bigip_offline::verify_with_flow(
            "merge",
            BASE,
            &text,
            "",
            "17.5.1.6",
            0,
            None,
            true,
            Some(request),
        );
        assert_eq!(tx["status"], "REVIEW");
        let trace = &tx["flow"]["after"];
        assert_eq!(trace["access"]["status"], "EMPTY");
        assert_eq!(trace["access"]["authentication_verified"], false);
        assert_eq!(trace["default_persistence"], Value::Null);
    }
}

#[test]
fn wrong_paths_order_and_missing_objects_block_rollback() {
    for (entries, _) in ENTRIES {
        let text = SERVICE.replace("ENTRIES", entries);
        let tx = run(BASE, &text, None);
        let script = tx["generated_rollback"]["script"].as_str().unwrap();
        let lines = script.lines().collect::<Vec<_>>();
        let blocked = |s: &str| {
            let r = run(BASE, &text, Some(s));
            assert_ne!(r["status"], "PASS", "{s}");
            assert_eq!(r["rollback_gate"]["verified"], false, "{s}");
        };
        for i in 0..lines.len() {
            let mut changed = lines.clone();
            let deleted = changed.remove(i);
            blocked(&changed.join("\n"));
            if i > 0 {
                changed.insert(0, deleted);
                let early = changed.join("\n");
                blocked(&early);
                blocked(&format!(
                    "create cli transaction\n{early}\nsubmit cli transaction\n"
                ));
            }
        }
        blocked(&script.replace("/Common/session", "session"));
        blocked(&script.replace("/Common/gateway", "/Common/session"));
        blocked(&format!(
            "modify ltm virtual /Common/published persist none\n{script}"
        ));
    }
}

#[test]
fn no_promotion_with_other_attachments_or_existing_state() {
    for (entries, _) in ENTRIES {
        let text = SERVICE.replace("ENTRIES", entries);
        for base in [
            BASE.replace(" apm ", " asm "),
            BASE.replace("apm { level nominal", "apm { level none"),
            format!("{BASE}apm policy access-policy /Common/gateway {{ type access-policy }}\n"),
            format!("{BASE}ltm persistence cookie /Common/cookie {{ method insert }}\n"),
        ] {
            let r = run(&base, &text, None);
            assert_ne!(r["status"], "PASS", "{base}");
            assert_ne!(r["rollback_gate"]["verified"], true);
        }
        for change in [
            text.replace(
                "/Common/session { }",
                "/Common/session { context clientside }",
            ),
            text.replace(
                "access-policy /Common/gateway log-settings",
                "access-policy /Common/other log-settings",
            ),
            text.replace("8080", "8081"),
            text.replace("type automap", "type none"),
            text.replace("198.51.100.56:443", "198.51.100.56:8443"),
            text.replace("context clientside", "context serverside"),
            text.replace(entries, &format!("{entries} /Common/cookie {{ }}")),
            text.replace("/Common/session", "/Common/cookie"),
        ] {
            let r = run(BASE, &change, None);
            assert_ne!(r["status"], "PASS", "{change}");
            assert_ne!(r["rollback_gate"]["verified"], true);
        }
    }
}
