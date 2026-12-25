//! Synthetic inventories only. Reversible creation does not prove an APM session.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::Value;
const RELEASE: &str = "17.5.1.6";
const BASE: &str = "sys global-settings { hostname branch.invalid }
sys provision apm { level nominal }
sys provision ltm { level nominal }
";
const ACCESS:&str="apm policy access-policy /Common/entrance { type access-policy }
apm profile access /Common/portal { access-policy /Common/entrance log-settings { /Common/default-log-setting } }
";
const BACKEND:&str="ltm node /Common/alpha { address 192.0.2.5 }
ltm node /Common/beta { address 192.0.2.6 }
ltm pool /Common/origin { members { /Common/alpha:8080 { address 192.0.2.5 } /Common/beta:8080 { address 192.0.2.6 } } monitor /Common/http load-balancing-mode round-robin }
";
const VIP:&str="ltm virtual /Common/shop { destination /Common/198.51.100.72:443 ip-protocol tcp pool /Common/origin profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/portal { } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }
";
const SNAT: &str = "ltm snatpool /Common/egress { members { 203.0.113.3 203.0.113.4 } }\n";
const REQUEST: &str = r#"{"source":"192.0.2.101","destination":"198.51.100.72","port":443,"protocol":"tcp","hostname":"branch.invalid","uri":"/"}"#;
fn service() -> String {
    format!("{BACKEND}{ACCESS}{VIP}")
}
fn custom() -> String {
    let text = service().replace("/Common/http { }", "/Common/headers { }");
    format!("ltm profile http /Common/headers {{ defaults-from /Common/http insert-xforwarded-for enabled accept-xff enabled }}\n{text}")
}
fn late_pool() -> String {
    let text=service().replace("source-address-translation { type automap }","fallback-persistence /Common/source_addr source-address-translation { type snat pool /Common/egress }");
    format!("{text}{SNAT}")
}
fn bridge() -> String {
    let backend = BACKEND
        .replace("8080", "8443")
        .replace("/Common/http ", "/Common/https ");
    let listener = VIP
        .replace(
            "/Common/portal { }",
            "/Common/secure { context serverside } /Common/portal { }",
        )
        .replace(
            "type automap } }",
            "type automap } vlans { /Common/inside } vlans-enabled }",
        );
    format!("{ACCESS}net vlan /Common/inside {{ tag 312 }}\nltm profile server-ssl /Common/secure {{ defaults-from /Common/serverssl }}\n{backend}{listener}")
}
fn hook() -> String {
    let listener = VIP
        .replace(
            "/Common/portal { }",
            "/Common/serverssl { context serverside } /Common/portal { }",
        )
        .replace(
            "pool /Common/origin",
            "source 192.0.2.0/24 rules { /Common/empty } pool /Common/origin",
        );
    format!("{ACCESS}ltm node /Common/alpha {{ address 192.0.2.5 }}
ltm pool /Common/origin {{ members {{ /Common/alpha:8443 {{ address 192.0.2.5 }} }} monitor /Common/https }}
ltm rule /Common/empty {{
    when HTTP_REQUEST {{ return }}
}}
{listener}")
}
fn inspect(base: &str, change: &str, script: Option<&str>) -> Value {
    verify_config("merge", base, change, "", RELEASE, 0, script, true)
}
fn blocked(tx: &Value) {
    assert_ne!(tx["status"], "PASS", "{}", tx["changes"]);
    assert_ne!(tx["rollback_gate"]["verified"], true);
}
fn operational_hold(tx: &Value) {
    assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
    assert_eq!(tx["rollback_gate"]["verified"], true);
    assert_eq!(tx["native_verified"], false);
    assert_eq!(tx["change_report"]["decision"], "BLOCK");
    let factor = &tx["change_report"]["factors"][0];
    assert_eq!(factor["code"], "ACCESS_PROFILE_REVIEW");
    assert_eq!(factor["points"], 80);
}

#[test]
fn remove_every_dependency_and_keep_the_empty_policy_block() {
    for change in [service(), custom(), late_pool(), bridge(), hook()] {
        let tx = inspect(BASE, &change, None);
        operational_hold(&tx);
        let undo = tx["generated_rollback"]["script"].as_str().unwrap();
        let steps: Vec<_> = undo.lines().collect();
        assert_eq!(steps[0], "delete ltm virtual /Common/shop");
        let position = |cmd: &str| steps.iter().position(|s| *s == cmd).unwrap();
        assert!(
            position("delete apm profile access /Common/portal")
                < position("delete apm policy access-policy /Common/entrance")
        );
        let full = inspect(BASE, &change, Some(undo));
        operational_hold(&full);
        assert_eq!(full["manual_rollback"]["matches_baseline"], true);
        let wrapped = format!("create cli transaction\n{undo}submit cli transaction");
        let wrapper = inspect(BASE, &change, Some(&wrapped));
        operational_hold(&wrapper);
        assert_eq!(wrapper["manual_rollback"]["matches_baseline"], true);
        let request = if change.contains("vlans-enabled") {
            REQUEST.replace('}', r#","vlan":"/Common/inside"}"#)
        } else {
            REQUEST.to_owned()
        };
        let traced = verify_with_flow(
            "merge",
            BASE,
            &change,
            "",
            RELEASE,
            0,
            None,
            true,
            Some(&request),
        );
        let access = &traced["flow"]["after"]["access"];
        assert!(
            matches!(access["status"].as_str(), Some("EMPTY" | "UNRESOLVED")),
            "{access}"
        );
        assert_eq!(access["authentication_verified"], false);
        assert_eq!(traced["change_report"]["decision"], "BLOCK");
        for (i, line) in steps.iter().enumerate() {
            let mut partial = steps.clone();
            partial.remove(i);
            let missing = inspect(BASE, &change, Some(&partial.join("\n")));
            blocked(&missing);
            assert_eq!(missing["manual_rollback"]["matches_baseline"], false);
            blocked(&inspect(
                BASE,
                &change,
                Some(&undo.replace(line, &line.replace("/Common/", ""))),
            ));
            if i > 0 {
                partial.insert(0, line);
                let early = partial.join("\n");
                for wrong in [
                    early.clone(),
                    format!("create cli transaction\n{early}\nsubmit cli transaction"),
                ] {
                    let result = inspect(BASE, &change, Some(&wrong));
                    blocked(&result);
                    assert_eq!(result["status"], "FAIL");
                }
            }
        }
        blocked(&inspect(
            BASE,
            &change,
            Some(&format!(
                "modify ltm virtual /Common/shop pool none\n{undo}"
            )),
        ));
    }
}

#[test]
fn preserve_unprovisioned_and_stale_graph_holds() {
    for change in [service(), custom(), late_pool(), bridge()] {
        let tx = inspect(BASE, &change, None);
        let inverse = tx["generated_rollback"]["script"].as_str().unwrap();
        for base in [
            BASE.replace("apm", "asm"),
            BASE.replace("apm { level nominal", "apm { level minimum"),
            BASE.replace("ltm { level nominal", "ltm { level none"),
            BASE.replace(".invalid", ".org"),
            format!("{BASE}{ACCESS}"),
        ] {
            for undo in [None, Some(inverse)] {
                blocked(&inspect(&base, &change, undo));
            }
        }
        for line in change.lines() {
            let prior = format!("{BASE}{line}\n");
            blocked(&inspect(&prior, &change, None));
            blocked(&inspect(&prior, &change, Some(inverse)));
        }
        for version in ["17.5.1.5", "17.5.1.7", "17.5.1.06"] {
            blocked(&verify_config(
                "merge", BASE, &change, "", version, 0, None, true,
            ));
        }
    }
}

#[test]
fn reject_incomplete_or_ambiguous_access_and_service_dependencies() {
    for change in [
        service().replace("type access-policy", "caption Placeholder"),
        service().replace(
            "type access-policy",
            "type access-policy start-item /Common/no",
        ),
        service().replace("default-log-setting", "unknown"),
        service().replace(
            "access-policy /Common/entrance log",
            "access-policy /Common/missing log",
        ),
        service().replace("portal", "http"),
        service().replace("portal", "ORIGIN"),
        service().replace("portal { }", "portal { } /Common/portal { }"),
        service().replace("portal { }", "portal { context serverside }"),
        service().replace("context clientside", "context serverside"),
        service().replace(
            "/Common/portal { }",
            "/Common/websecurity { } /Common/portal { }",
        ),
        service().replace("default yes", "default maybe"),
        service().replace("monitor /Common/http", "monitor /Common/tcp"),
        service().replace("round-robin", "ratio-member"),
        service().replace("beta:8080", "alpha:8080"),
        custom().replace("accept-xff enabled", "proxy-type explicit"),
        custom().replace("accept-xff enabled", "proxy-type transparent"),
        late_pool().replace("pool /Common/egress }", "pool /Common/absent }"),
        late_pool().replace("203.0.113.3", "192.0.2.5"),
        late_pool().replace("203.0.113.3", "127.0.0.1"),
        late_pool().replace(SNAT, ""),
        bridge().replace("tag 312", "tag 0"),
        bridge().replace("serverssl }", "http }"),
        hook().replace("{ return }", "{ pool /Common/origin }"),
    ] {
        let result = inspect(BASE, &change, None);
        assert_ne!(result["status"], "PASS", "{change}");
        blocked(&result);
    }
}
