//! A stock Web Security attachment has no policy or private object to delete.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname shop.example.invalid }
sys provision apm { level nominal }
sys provision ltm { level nominal }
";
const VERSION: &str = "17.5.1.6";
const POLICY: &str = "apm policy access-policy /Common/entry { type access-policy }\n";
const VLAN: &str = "net vlan /Common/inbound { tag 312 }\n";
const STACK: &str = "/Common/tcp { } /Common/http { }";
fn service(explicit: bool, vlan: bool) -> String {
    let front = if explicit {
        "/Common/tcp { context all } /Common/http { context all }"
    } else {
        STACK
    };
    let (network, ingress) = if vlan {
        (VLAN, " vlans { /Common/inbound } vlans-enabled")
    } else {
        ("", "")
    };
    format!("{POLICY}apm profile access /Common/login {{ access-policy /Common/entry log-settings {{ /Common/default-log-setting }} }}
{network}ltm profile server-ssl /Common/back {{ defaults-from /Common/serverssl }}
ltm node /Common/one {{ address 192.0.2.54 }}
ltm node /Common/two {{ address 192.0.2.55 }}
ltm pool /Common/sites {{ members {{ /Common/one:8443 {{ address 192.0.2.54 }} /Common/two:8443 {{ address 192.0.2.55 }} }} monitor /Common/https load-balancing-mode round-robin }}
ltm virtual /Common/shop {{ destination /Common/198.51.100.98:443 ip-protocol tcp pool /Common/sites profiles {{ /Common/websecurity {{ }} {front} /Common/clientssl {{ context clientside }} /Common/back {{ context serverside }} /Common/login {{ }} }} source-address-translation {{ type automap }}{ingress} }}
")
}
fn inspect(change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", BASE, change, "", VERSION, 0, undo, true)
}
fn blocked(tx: &Value) {
    assert_ne!(tx["status"], "PASS", "{}", tx["changes"]);
    assert_ne!(tx["rollback_gate"]["verified"], true);
}
fn structural(tx: &Value) {
    assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
    assert_eq!(tx["rollback_gate"]["verified"], true);
    assert_eq!(tx["native_verified"], false);
    assert_eq!(tx["change_report"]["decision"], "BLOCK");
    let risk = &tx["change_report"]["factors"][0];
    assert_eq!(risk["code"], "ACCESS_PROFILE_REVIEW");
    assert_eq!(risk["points"], 80);
}

#[test]
fn dependency_order_is_required_for_both_contexts_with_and_without_vlan() {
    for (all, vlan) in [(false, false), (true, false), (false, true), (true, true)] {
        let text = service(all, vlan);
        let tx = inspect(&text, None);
        structural(&tx);
        let script = tx["generated_rollback"]["script"].as_str().unwrap();
        let lines: Vec<_> = script.lines().collect();
        assert_eq!(lines.len(), text.lines().count());
        assert_eq!(lines[0], "delete ltm virtual /Common/shop");
        assert!(!script.contains("websecurity") && !script.contains("asm policy"));
        let wrap = |undo: &str| format!("create cli transaction\n{undo}\nsubmit cli transaction");
        for undo in [script, &wrap(script)] {
            let supplied = inspect(&text, Some(undo));
            structural(&supplied);
            assert_eq!(supplied["manual_rollback"]["matches_baseline"], true);
        }
        for index in 0..lines.len() {
            let mut short = lines.clone();
            short.remove(index);
            blocked(&inspect(&text, Some(&short.join("\n"))));
        }
        let position = |cmd| lines.iter().position(|c| *c == cmd).unwrap();
        let mut edges = vec![
            (0, position("delete apm profile access /Common/login")),
            (0, position("delete ltm profile server-ssl /Common/back")),
            (0, position("delete ltm pool /Common/sites")),
            (
                position("delete apm profile access /Common/login"),
                position("delete apm policy access-policy /Common/entry"),
            ),
            (
                position("delete ltm pool /Common/sites"),
                position("delete ltm node /Common/one"),
            ),
            (
                position("delete ltm pool /Common/sites"),
                position("delete ltm node /Common/two"),
            ),
        ];
        if vlan {
            edges.push((0, position("delete net vlan /Common/inbound")));
        }
        for (before, after) in edges {
            assert!(before < after);
            let mut wrong = lines.clone();
            wrong.swap(before, after);
            let bad = wrong.join("\n");
            for undo in [&bad, &wrap(&bad)] {
                blocked(&inspect(&text, Some(undo)));
            }
        }
    }
}
#[test]
fn traffic_evaluation_preserves_the_full_profile_stack_and_both_holds() {
    let request = r#"{"source":"203.0.113.22","destination":"198.51.100.98","port":443,"protocol":"tcp","uri":"/"}"#;
    for explicit in [false, true] {
        let tx = verify_with_flow(
            "merge",
            BASE,
            &service(explicit, false),
            "",
            VERSION,
            0,
            None,
            true,
            Some(request),
        );
        blocked(&tx);
        assert_eq!(tx["change_report"]["decision"], "BLOCK");
        let after = &tx["flow"]["after"];
        assert_eq!(
            after["profiles"],
            serde_json::json!([
                "/Common/websecurity",
                "/Common/tcp",
                "/Common/http",
                "/Common/clientssl",
                "/Common/back",
                "/Common/login"
            ])
        );
        assert_eq!(after["access"]["status"], "UNRESOLVED");
        assert_eq!(after["access"]["authentication_verified"], false);
        assert_eq!(after["waf"]["status"], "UNRESOLVED");
        assert_eq!(after["waf"]["enforcement_verified"], false);
        assert!(after["waf"]["policy"].is_null());
    }
}
#[test]
fn unsupported_syntax_or_inventory_cannot_inherit_structural_credit() {
    let text = service(false, false);
    for base in [
        BASE.replace("apm", "asm"),
        BASE.replace("apm { level nominal", "apm { level none"),
        format!("{BASE}sys provision asm {{ level nominal }}\n"),
        format!("{BASE}{POLICY}"),
    ] {
        blocked(&verify_config(
            "merge", &base, &text, "", VERSION, 0, None, true,
        ));
    }
    blocked(&verify_config(
        "merge", BASE, &text, "", "17.5.1.5", 0, None, true,
    ));
    for changed in [
        format!("{POLICY}{text}"),
        text.replace("websecurity { }", "websecurity { context all }"),
        text.replace("websecurity { }", "websecurity { } /Common/websecurity { }"),
        text.replace("tcp { }", "tcp { context all }"),
        text.replace("http { }", "http { context clientside }"),
        text.replace("context serverside", "context clientside"),
        text.replace(
            "policy /Common/entry log-settings",
            "policy /Common/missing log-settings",
        ),
        text.replace(
            "source-address-translation",
            "policies { /Common/enforce } source-address-translation",
        ),
        text.replace(
            "source-address-translation",
            "persist { /Common/cookie { default yes } } source-address-translation",
        ),
        text.replace("type automap", "type none"),
        text.replace("monitor /Common/https", "monitor /Common/http"),
        text.replace("address 192.0.2.55", "address 192.0.2.54"),
        service(true, true).replace("tag 312", "tag 313"),
    ] {
        blocked(&inspect(&changed, None));
    }
}
