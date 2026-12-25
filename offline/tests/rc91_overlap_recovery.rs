// Synthetic local graph and request data, independent of the paired receipt inventory.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::{json, Value};

const BASE: &str = "sys global-settings { hostname demo.example.invalid }
sys provision ltm { level nominal }
sys provision asm { level nominal }
";
const VERSION: &str = "17.5.1.6";
const PAIR:&str="ltm node /Common/red { address 192.0.2.150 }
ltm node /Common/black { address 192.0.2.151 }
ltm pool /Common/broad { members { /Common/red:8001 { address 192.0.2.150 } } }
ltm pool /Common/precise { members { /Common/black:8001 { address 192.0.2.151 } } }
ltm virtual /Common/wide { destination /Common/198.51.100.19:4433 source 203.0.113.0/24 ip-protocol tcp pool /Common/broad profiles { /Common/tcp { } } }
ltm virtual /Common/narrow { destination /Common/198.51.100.19:4433 source 203.0.113.0/25 ip-protocol tcp pool /Common/precise profiles { /Common/tcp { } } }
";
fn scoped() -> String {
    let tags = "net vlan /Common/west { tag 250 }\nnet vlan /Common/east { tag 251 }\n";
    let scoped = PAIR.replace(
        "profiles { /Common/tcp { } } }",
        "profiles { /Common/tcp { } } vlans { /Common/east } vlans-enabled }",
    );
    format!("{tags}{scoped}")
}
fn tx(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", VERSION, 0, undo, true)
}
fn held(r: &Value) {
    assert_ne!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], false);
}

#[test]
fn nested_source_inverses_must_release_all_references_and_preserve_impact() {
    for base in [BASE.to_owned(), BASE.replace(" asm ", " apm ")] {
        for proposal in [
            PAIR.to_owned(),
            PAIR.replace(" source 203.0.113.0/24", ""),
            scoped(),
        ] {
            let r = tx(&base, &proposal, None);
            assert_eq!(r["status"], "PASS", "{r}");
            assert_eq!(r["rollback_gate"]["verified"], true);
            assert_eq!(r["generated_rollback"]["matches_baseline"], true);
            assert_eq!(r["native_verified"], false);
            assert_eq!(r["change_report"]["decision"], "REVIEW");
            assert!(r["change_report"]["factors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["code"] == "LISTENER_OVERLAP" && e["points"] == 30));
            let script = r["generated_rollback"]["script"].as_str().unwrap();
            let restored = tx(&base, &proposal, Some(script));
            assert_eq!(restored["manual_rollback"]["matches_baseline"], true);
            assert_eq!(restored["rollback_gate"]["verified"], true);
            let steps = script.lines().collect::<Vec<_>>();
            assert_eq!(steps.len(), proposal.lines().count());
            for i in 0..steps.len() {
                let mut broken = steps.clone();
                let step = broken.remove(i);
                held(&tx(&base, &proposal, Some(&broken.join("\n"))));
                if step.starts_with("delete ltm pool")
                    || step.starts_with("delete ltm node")
                    || step == "delete net vlan /Common/east"
                {
                    broken.insert(0, step);
                    held(&tx(&base, &proposal, Some(&broken.join("\n"))));
                }
            }
        }
    }
}
#[test]
fn overlap_does_not_grant_an_unmeasured_listener_or_modifier() {
    for body in [
        PAIR.replace("203.0.113.0/24", "203.0.113.0/25"),
        PAIR.replace("/25", "/26"),
        PAIR.replace("203.0.113.0/25", "203.0.113.128/25"),
        PAIR.replace("203.0.113.0/25", "203.0.113.0%0/25"),
        PAIR.replace("source 203.0.113.0/24", "source 203.0.113.0/24 disabled"),
        PAIR.replace("203.0.113.0/25", "203.0.113.1/25"),
        PAIR.replace("/Common/precise profiles", "/Common/broad profiles"),
        PAIR.replace("/Common/tcp { }", "/Common/tcp { } /Common/http { }"),
        PAIR.replace(":4433", ":0"),
        PAIR.replace("tcp", "udp"),
        PAIR.replace("/Common/black", "/Common/RED"),
        PAIR.replace("red:8001", "red:8002"),
        PAIR.replace("/Common/precise", "/Tenant/precise"),
        scoped().replacen(
            "/Common/east } vlans-enabled",
            "/Common/west } vlans-disabled",
            1,
        ),
        scoped().replace(" vlans-enabled", ""),
        scoped().replace("tag 251", "tag 250"),
        format!("{PAIR}ltm node /Common/other {{ address 192.0.2.221 }}\n"),
    ] {
        held(&tx(BASE, &body, None));
    }
    let tmsh = PAIR
        .lines()
        .map(|line| {
            format!(
                "create {}",
                line.replacen(" { ", " ", 1).strip_suffix(" }").unwrap()
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let batch = verify_config("transaction", BASE, &tmsh, "", VERSION, 0, None, true);
    held(&batch);
    assert!(
        batch["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "LISTENER_OVERLAP"),
        "{}",
        batch["findings"]
    );
    held(&verify_config(
        "merge", BASE, PAIR, "", "17.5.1.5", 0, None, true,
    ));
    held(&tx(&BASE.replace("nominal", "minimum"), PAIR, None));
    held(&tx(
        &format!("{BASE}ltm node /Common/old {{ address 192.0.2.191 }}\n"),
        PAIR,
        None,
    ));
}

#[test]
fn request_trace_keeps_a_provisional_candidate_and_never_certifies_tmm() {
    let q =
        json!({"source":"203.0.113.5","destination":"198.51.100.19","port":4433,"protocol":"tcp"});
    let result = verify_with_flow(
        "merge",
        BASE,
        PAIR,
        "",
        VERSION,
        0,
        None,
        true,
        Some(&q.to_string()),
    );
    assert_eq!(result["configuration_status"], "PASS");
    assert_eq!(result["status"], "REVIEW");
    assert_eq!(result["flow"]["after"]["matching_listeners"], 2);
    assert_eq!(result["flow"]["after"]["virtual"], "/Common/narrow");
    assert!(result["flow"]["after"]["warnings"][0]
        .as_str()
        .unwrap()
        .contains("TMM"));
    assert_eq!(result["flow"]["review"], true);
    assert_eq!(result["rollback_gate"]["verified"], false);
}

#[test]
fn mask_and_protocol_pairs_keep_their_traffic_blocks() {
    let base_pair = PAIR
        .replace(":4433", ":443")
        .replace(":8001", ":8443")
        .replace(" source 203.0.113.0/24", "")
        .replace(" source 203.0.113.0/25", "");
    let wildcard = base_pair.replacen("198.51.100.19:443", "0.0.0.0:0 mask 0.0.0.0", 1);
    let network = base_pair.replacen(
        "198.51.100.19:443",
        "198.51.100.0:443 mask 255.255.255.0",
        1,
    );
    let protocol = base_pair.replace(
        "ip-protocol tcp pool /Common/precise profiles { /Common/tcp { } }",
        "ip-protocol any pool /Common/precise",
    );
    for base in [BASE.to_owned(), BASE.replace(" asm ", " apm ")] {
        for (change, reason) in [
            (&wildcard, "LISTENER_MASK"),
            (&network, "LISTENER_MASK"),
            (&protocol, "LISTENER_OVERLAP"),
        ] {
            let r = tx(&base, change, None);
            assert_eq!(r["status"], "PASS", "{r}");
            assert_eq!(r["change_report"]["decision"], "BLOCK");
            assert_eq!(r["change_report"]["factors"][0]["code"], reason);
            assert_eq!(r["change_report"]["factors"][0]["points"], 80);
            assert_eq!(r["native_verified"], false);
            let undo = r["generated_rollback"]["script"].as_str().unwrap();
            for line in undo.lines() {
                held(&tx(&base, change, Some(&undo.replace(line, ""))));
            }
            held(&tx(&base, &change.replace("black:8443", "red:8443"), None));
            held(&tx(
                &base,
                &change.replace("black:8443", "black:8444"),
                None,
            ));
            held(&tx(
                &base,
                &change.replace("/Common/broad profiles", "/Common/precise profiles"),
                None,
            ));
        }
        held(&tx(
            &base,
            &network.replace("198.51.100.0:443", "198.51.101.0:443"),
            None,
        ));
        held(&tx(
            &base,
            &network.replace("255.255.255.0", "255.255.0.0"),
            None,
        ));
        held(&tx(
            &base,
            &protocol.replace("ip-protocol any", "ip-protocol tcp"),
            None,
        ));
    }
}
