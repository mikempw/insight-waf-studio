//! AFM inventory rehearsals only. Neither historical VE had AFM provisioned.
use bigip_offline::{verify_config, verify_with_flow};
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname afm.lab.invalid }
sys provision afm { level nominal }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const SERVICE: &str = "ltm node /Common/host { address 192.0.2.81 }
ltm pool /Common/origin { members { /Common/host:8080 { address 192.0.2.81 } } monitor /Common/http }
security firewall policy /Common/filter { rules { clients { action accept ip-protocol tcp source { addresses { 192.0.2.8 } ports { 50000 } } destination { ports { 81-79 } } } otherwise { action drop ip-protocol tcp } } }
ltm virtual /Common/vip { destination /Common/198.51.100.98:80 ip-protocol tcp pool /Common/origin fw-enforced-policy /Common/filter profiles { /Common/tcp { } /Common/http { } } }
";
fn check(base: &str, service: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, service, "", "17.5.1.6", 0, undo, true)
}
fn blocked(tx: &Value) {
    assert_ne!(tx["status"], "PASS", "{tx}");
    assert_ne!(tx["rollback_gate"]["verified"], true);
}
fn structural(tx: &Value) {
    assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
    assert_eq!(tx["rollback_gate"]["verified"], true);
    assert_eq!(tx["native_verified"], false);
    assert_eq!(tx["change_report"]["decision"], "BLOCK");
    assert!(tx["change_report"]["factors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "AFM_ATTACHMENT_REVIEW" && f["points"] == 80));
}
fn linked() -> String {
    let original = SERVICE.lines().nth(2).unwrap();
    let linked = "security firewall rule-list /Common/group { rules { allow { action accept-decisively ip-protocol tcp source { addresses { 192.0.2.8 } } } } }
security firewall policy /Common/filter { rules { gate { rule-list /Common/group } } }";
    SERVICE.replace(original, linked).replace(
        "tcp { } /Common/http { }",
        "tcp { context all } /Common/http { context all }",
    )
}
fn dual() -> String {
    let staged = "security firewall policy /Common/trial { rules { block { action drop ip-protocol tcp } } }\nltm virtual";
    SERVICE
        .replace(" ports { 50000 } } destination { ports { 81-79 } }", " }")
        .replace("ltm virtual", staged)
        .replace(
            "/Common/filter profiles",
            "/Common/filter fw-staged-policy /Common/trial profiles",
        )
}
#[test]
fn exact_recovery_requires_every_object_and_dependency() {
    for text in [SERVICE.to_owned(), linked(), dual()] {
        for base in [BASE.to_owned(), BASE.replace("asm", "apm")] {
            let tx = check(&base, &text, None);
            structural(&tx);
            let undo = tx["generated_rollback"]["script"].as_str().unwrap();
            let replay = check(&base, &text, Some(undo));
            structural(&replay);
            assert_eq!(replay["manual_rollback"]["matches_baseline"], true);
            let shortened = undo.replace("/Common/filter", "filter");
            blocked(&check(&base, &text, Some(&shortened)));
            let unrelated = format!("{undo}delete sys provision afm\n");
            blocked(&check(&base, &text, Some(&unrelated)));
            let steps: Vec<_> = undo.lines().collect();
            assert_eq!(steps.len(), text.lines().count());
            for (i, step) in steps.iter().enumerate() {
                let mut remaining = steps.clone();
                remaining.remove(i);
                blocked(&check(&base, &text, Some(&remaining.join("\n"))));
                if !step.starts_with("delete security firewall ") {
                    continue;
                }
                remaining.insert(0, step);
                let early = remaining.join("\n");
                for bad in [
                    early.clone(),
                    format!("create cli transaction\n{early}\nsubmit cli transaction"),
                ] {
                    let fail = check(&base, &text, Some(&bad));
                    blocked(&fail);
                    assert!(fail["findings"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|f| f["code"] == "AFM_DELETE_ORDER"));
                }
            }
            let prior = base.replace("sys provision afm { level nominal }\n", "");
            for u in [Some(undo), None] {
                blocked(&check(&prior, &text, u));
            }
        }
    }
}
#[test]
fn unproven_graphs_never_obtain_the_rehearsal() {
    for base in [
        BASE.replace("afm { level nominal", "afm { level none"),
        format!("{BASE}ltm node /Common/prior {{ address 192.0.2.1 }}\n"),
        BASE.replace("afm.lab.invalid", "customer.example.org"),
    ] {
        blocked(&check(&base, SERVICE, None));
    }
    for version in ["17.5.1.5", "17.5.1.7", ""] {
        blocked(&verify_config(
            "merge", BASE, SERVICE, "", version, 0, None, true,
        ));
    }
    let unbound = "security firewall policy /Common/unattached { rules { all { action accept ip-protocol tcp } } }\n";
    for text in [
        SERVICE.replace("81-79", "unrecognized"),
        SERVICE.replace("50000", "0"),
        SERVICE.replace("81-79", "81-78"),
        SERVICE.replace("action accept", "action accept-decisive"),
        SERVICE.replace("81-79", "81-79 80"),
        linked().replace("rule-list /Common/group }", "rule-list /Common/missing }"),
        dual().replace(
            "fw-staged-policy /Common/trial",
            "fw-staged-policy /Common/unknown",
        ),
        dual().replace("block { action drop", "block { action reject"),
        format!("{SERVICE}{unbound}"),
    ] {
        blocked(&check(BASE, &text, None));
    }
}
#[test]
fn structural_removal_does_not_interpret_reversed_ports() {
    let request = r#"{"source":"192.0.2.8","source_port":50000,"destination":"198.51.100.98","port":80,"protocol":"tcp"}"#;
    let tx = verify_with_flow(
        "merge",
        BASE,
        SERVICE,
        "",
        "17.5.1.6",
        0,
        None,
        true,
        Some(request),
    );
    structural(&check(BASE, SERVICE, None));
    blocked(&tx);
    assert!(tx["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "FLOW_REVIEW"));
    let trace = &tx["flow"]["after"];
    assert_eq!(tx["flow"]["review"], true);
    assert_eq!(trace["outcome"], "UNRESOLVED_FIREWALL");
    assert_eq!(trace["firewall"]["enforced"]["status"], "UNRESOLVED");
    assert_eq!(trace["firewall"]["traffic_verified"], false);
    assert!(trace["pool"].is_null());
}
