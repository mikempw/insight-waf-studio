//! Creation-only transport rollback never demonstrates actual HTTP or TLS behavior.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname traffic.test.invalid }
sys provision ltm { level nominal }
sys provision asm { level nominal }
";
const UDP: &str = "/Common/udp { }";
const FAST: &str = "/Common/fastL4 { } /Common/http { context all }";
const HTTP: &str = "/Common/http { context all }";
const REUSE: &str = "/Common/oneconnect { context all }";
const ROUTER: &str = "/Common/httprouter { context all }";
const CLIENT: &str = "/Common/edge { context clientside }";
const STOCK: &str = "/Common/clientssl { context clientside }";
const UPSTREAM: &str = "/Common/serverssl { context serverside }";

fn service(layers: &[&str], monitor: bool, cookie: bool) -> String {
    let custom = if layers.contains(&CLIENT) {
        "ltm profile client-ssl /Common/edge { defaults-from /Common/clientssl renegotiation disabled }\n"
    } else {
        ""
    };
    let stack = layers.join(" ");
    let protocol = if layers.contains(&UDP) { "udp" } else { "tcp" };
    let service = if monitor { "8443" } else { "443" };
    let tcp = if monitor { " monitor /Common/tcp" } else { "" };
    let persistence = if cookie {
        " persist { /Common/cookie { default yes } }"
    } else {
        ""
    };
    format!("ltm node /Common/web {{ address 10.20.1.11 }}
ltm pool /Common/origin {{ members {{ /Common/web:{service} {{ }} }}{tcp} }}
{custom}ltm virtual /Common/shop {{ destination /Common/10.20.2.45:443 ip-protocol {protocol} pool /Common/origin profiles {{ {stack} }}{persistence} source-address-translation {{ type automap }} }}
")
}
fn check(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", "17.5.1.6", 0, undo, true)
}
fn unverified(r: &Value) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], false);
}

#[test]
fn modeled_removal_does_not_certify_tls_reuse_or_fastl4() {
    let mut cases = vec![
        (service(&[FAST], false, false), "FASTL4_CONFLICT"),
        (service(&[FAST], true, false), "FASTL4_CONFLICT"),
        (service(&[FAST], false, true), "FASTL4_CONFLICT"),
    ];
    for reuse in [false, true] {
        let mut layers = vec![UDP];
        if reuse {
            layers.push(REUSE);
        }
        layers.push(STOCK);
        cases.push((service(&layers, false, false), "UDP_CLIENTSSL_REVIEW"));
        layers.push(UPSTREAM);
        cases.push((service(&layers, false, false), "UDP_SERVERSSL_REVIEW"));
        let pos = layers.len() - 2;
        layers[pos] = CLIENT;
        cases.push((service(&layers, true, false), "UDP_SERVERSSL_REVIEW"));
    }
    for (client, server) in [(true, false), (false, true), (true, true)] {
        for extra in [
            vec![],
            vec![REUSE],
            vec![HTTP],
            vec![HTTP, REUSE],
            vec![HTTP, ROUTER],
        ] {
            let mut layers = vec![UDP];
            layers.extend(extra);
            if client {
                layers.push(CLIENT);
            }
            if server {
                layers.push(UPSTREAM);
            }
            let code = if layers.contains(&HTTP) {
                "UDP_HTTP_REVIEW"
            } else if server {
                "UDP_SERVERSSL_REVIEW"
            } else {
                "UDP_CLIENTSSL_REVIEW"
            };
            cases.push((service(&layers, false, false), code));
        }
    }
    assert_eq!(cases.len(), 24);
    for module in ["asm", "apm"] {
        let base = BASE.replace("asm", module);
        for (change, code) in &cases {
            let r = check(&base, change, None);
            assert_eq!(r["status"], "PASS", "{change} {:?}", r["findings"]);
            assert_eq!(r["rollback_gate"]["verified"], true);
            assert_eq!(r["native_verified"], false);
            let script = r["generated_rollback"]["script"].as_str().unwrap();
            let lines = script.lines().collect::<Vec<_>>();
            assert_eq!(lines.len(), change.lines().count());
            assert_eq!(lines[0], "delete ltm virtual /Common/shop");
            assert!(lines.iter().all(|s| s.starts_with("delete ltm ")));
            let full = check(&base, change, Some(script));
            assert_eq!(full["manual_rollback"]["matches_baseline"], true);
            assert_eq!(full["rollback_gate"]["verified"], true);
            for tx in [&r, &full] {
                assert_eq!(tx["change_report"]["decision"], "BLOCK");
                assert_eq!(tx["change_report"]["factors"][0]["code"], *code);
                assert_eq!(tx["change_report"]["factors"][0]["points"], 80);
            }
            for idx in 0..lines.len() {
                let mut bad = lines.clone();
                let removed = bad.remove(idx);
                unverified(&check(&base, change, Some(&bad.join("\n"))));
                if idx != 0 {
                    bad.insert(0, removed);
                    unverified(&check(&base, change, Some(&bad.join("\n"))));
                }
            }
        }
    }
}

#[test]
fn hold_partial_inventory_unproven_stacks_unknown_parent_and_wrong_targets() {
    let original = service(&[UDP, CLIENT], false, false);
    for base in [
        BASE.replace(".invalid", ".example"),
        BASE.replace("asm", "afm"),
        BASE.replace("nominal", "none"),
        format!("{BASE}ltm node /Common/web {{ address 10.20.1.11 }}\n"),
        format!("{BASE}ltm pool /Common/other {{ }}\n"),
    ] {
        unverified(&check(&base, &original, None));
    }
    for (from, to) in [
        ("10.20.2.45", "10.20.1.11"),
        ("10.20.1.11", "224.0.0.5"),
        ("type automap", "type none"),
        ("/Common/web:443", "/Common/notfound:443"),
        (
            "pool /Common/origin profiles",
            "pool /Common/missing profiles",
        ),
        ("/Common/edge", "/Common/udp"),
        ("/Common/edge", "/Common/ClientSsl"),
        ("/Common/clientssl", "/Common/nonexistent"),
        ("renegotiation disabled", "renegotiation enabled"),
        ("context clientside", "context serverside"),
        ("context clientside", "context all"),
        (
            "context clientside",
            "context clientside context clientside",
        ),
        ("ip-protocol udp", "ip-protocol tcp"),
        ("profiles {", "profiles { /Common/unknown { }"),
    ] {
        let change = original.replace(from, to);
        assert_ne!(change, original);
        unverified(&check(BASE, &change, None));
    }
    for change in [
   service(&[FAST],true,true),
   service(&[UDP,CLIENT],true,false),
   service(&[UDP,HTTP,STOCK],false,false),
   service(&[UDP,CLIENT,UPSTREAM],false,true),
   service(&[UDP,REUSE,ROUTER,CLIENT],false,false),
   service(&[UDP,HTTP,REUSE,ROUTER,CLIENT],false,false),
   service(&[UDP,HTTP,CLIENT,CLIENT],false,false),
   service(&[UDP,HTTP,"/Common/http2 { context clientside }",CLIENT],false,false),
 ]{unverified(&check(BASE,&change,None));}
}

#[test]
fn isolated_udp_clientssl_removal_requires_one_unambiguous_listener() {
    let change = "ltm virtual /Common/shop { destination /Common/10.20.1.100:443 ip-protocol udp profiles { /Common/udp { } /Common/clientssl { context clientside } } }\n";
    let undo = "delete ltm virtual /Common/shop\n";
    for supplied in [None, Some(undo)] {
        let r = check(BASE, change, supplied);
        assert_eq!(r["status"], "PASS");
        assert_eq!(r["rollback_gate"]["verified"], true);
        assert_eq!(r["generated_rollback"]["script"], undo);
        assert_eq!(r["change_report"]["decision"], "BLOCK");
        assert_eq!(r["change_report"]["factors"][0]["code"], "UDP_CLIENTSSL_REVIEW");
        assert_eq!(r["change_report"]["factors"][0]["points"], 80);
        assert_eq!(r["native_verified"], false);
    }
    unverified(&check(BASE, change, Some("delete ltm virtual /Common/other\n")));
    for other in [
        change.replace(":443 ", ":444 "),
        change.replace("context clientside", "context all"),
        change.replace("context clientside", "context serverside"),
        change.replace("context clientside", "context clientside context clientside"),
        change.replace("/Common/udp { }", "/Common/udp { context all }"),
        change.replace("/Common/shop", "/Common/sub/shop"),
        change.replace("10.20.1.100", "224.1.2.3"),
        format!("{change}{}", change.replace("/shop", "/other").replace(".100:", ".101:")),
    ] {
        unverified(&check(BASE, &other, None));
    }
}
