use bigip_offline::verify_config;
use serde_json::Value;

const RELEASE: &str = "17.5.1.6";
const BASE: &str = "sys global-settings { hostname lab.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const SERVICE: &str = "net vlan /Common/edge { tag 312 }
ltm profile server-ssl /Common/backend_tls { defaults-from /Common/serverssl }
ltm profile client-ssl /Common/public_tls { defaults-from /Common/clientssl }
ltm node /Common/a { address 192.0.2.81 }
ltm node /Common/b { address 192.0.2.82 }
ltm pool /Common/backend { members { /Common/a:8443 { address 192.0.2.81 } /Common/b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }
ltm virtual /Common/site { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/backend profiles { /Common/tcp { } /Common/http { } /Common/public_tls { context clientside } /Common/backend_tls { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } vlans { /Common/edge } vlans-enabled }
";

fn check(change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", BASE, change, "", RELEASE, 0, undo, true)
}

fn generated(change: &str) -> String {
    let report = check(change, None);
    assert_eq!(report["status"], "PASS", "{}", report["findings"]);
    assert_eq!(report["rollback_gate"]["verified"], true);
    assert_eq!(report["generated_rollback"]["matches_baseline"], true);
    assert_eq!(report["generated_rollback"]["native_verified"], false);
    report["generated_rollback"]["script"]
        .as_str()
        .unwrap()
        .into()
}

fn held(report: &Value, object: &str) {
    assert_eq!(report["forward_status"], "PASS");
    assert_eq!(report["status"], "FAIL", "{object}");
    assert_eq!(report["rollback_gate"]["verified"], false);
    assert_eq!(report["rollback_gate"]["source"], "supplied");
    assert_eq!(report["manual_rollback"]["matches_baseline"], false);
    assert_eq!(report["change_report"]["decision"], "BLOCK");
    assert!(report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "TRANSACTION"
            && f["phase"] == "rollback"
            && f["object"] == object
            && f["message"].as_str().unwrap().contains("before deleting")));
}

fn reorder(script: &str, first: &str) -> String {
    assert!(script.lines().any(|line| line == first));
    std::iter::once(first)
        .chain(script.lines().filter(|&line| line != first))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn independent_rollback_must_release_every_attached_resource() {
    let script = generated(SERVICE);
    let replay = check(SERVICE, Some(&script));
    assert_eq!(replay["manual_rollback"]["status"], "PASS");
    assert_eq!(replay["manual_rollback"]["matches_baseline"], true);
    assert_eq!(replay["rollback_gate"]["verified"], true);
    for object in [
        "ltm node /Common/a",
        "ltm node /Common/b",
        "ltm profile server-ssl /Common/backend_tls",
        "ltm profile client-ssl /Common/public_tls",
        "net vlan /Common/edge",
    ] {
        let bad = reorder(&script, &format!("delete {object}"));
        let report = check(SERVICE, Some(&bad));
        held(&report, object);
        let steps = report["manual_rollback"]["steps"].as_array().unwrap();
        assert_eq!(steps[0]["status"], "FAILED");
        assert!(steps[1..].iter().all(|s| s["status"] == "SKIPPED"));
    }
}

#[test]
fn submitted_transaction_checks_final_state_and_incomplete_undo_stays_blocked() {
    let script = generated(SERVICE);
    let bad = reorder(&script, "delete ltm node /Common/b");
    let atomic = format!("create /cli transaction\n{bad}\nsubmit /cli transaction\n");
    let r = check(SERVICE, Some(&atomic));
    assert_eq!(r["manual_rollback"]["matches_baseline"], true);
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["native_verified"], false);
    for invalid in [
        atomic.replace("delete ltm pool /Common/backend\n", ""),
        atomic.replace(
            "submit /cli transaction",
            "submit /cli transaction validate-only",
        ),
        atomic.replace("submit /cli transaction", "delete /cli transaction"),
        atomic.replace("submit /cli transaction", ""),
    ] {
        let r = check(SERVICE, Some(&invalid));
        assert_eq!(r["rollback_gate"]["verified"], false);
        assert_eq!(r["change_report"]["decision"], "BLOCK");
    }
}

#[test]
fn deleting_a_vlan_still_used_by_a_self_ip_stops_before_later_commands() {
    let change = "create net vlan /Common/edge interfaces add { 1.1 { untagged } }\ncreate net self /Common/local address 198.51.100.9/24 vlan /Common/edge allow-service none";
    let reverse = "delete net vlan edge; delete net self local";
    let report = verify_config(
        "transaction",
        BASE,
        change,
        "",
        RELEASE,
        0,
        Some(reverse),
        true,
    );
    held(&report, "net vlan /Common/edge");
}

#[test]
fn unrelated_objects_can_be_removed_early() {
    let change = format!("{SERVICE}ltm node /Common/aa {{ address 192.0.2.83 }}\nnet vlan /Common/edge2 {{ tag 313 }}\n");
    let undo = generated(&change);
    for first in [
        "delete ltm node /Common/aa",
        "delete net vlan /Common/edge2",
    ] {
        let report = check(&change, Some(&reorder(&undo, first)));
        assert_eq!(report["rollback_gate"]["verified"], true, "{first}");
    }
}

const CREATE: &str = "create net vlan /Common/backend_net
create ltm virtual /Common/frontend destination /Common/198.51.100.91:443 ip-protocol tcp vlans add { /Common/backend_net } vlans-enabled";
const VLAN: &str = "delete net vlan /Common/backend_net";
const VIP: &str = "delete ltm virtual /Common/frontend";

fn order_code(r: &Value) -> Option<&Value> {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == "VLAN_DELETE_ORDER")
}

#[test]
fn new_vlan_before_new_virtual_is_rejected_even_in_a_combined_transaction() {
    for wrapped in [true, false] {
        let batch = |first: &str, second: &str| {
            let commands = format!("{CREATE}\n{first}\n{second}");
            if wrapped {
                format!(
                    "create /cli transaction\n{commands}\nsubmit /cli transaction validate-only"
                )
            } else {
                commands
            }
        };
        let run = |text: &str| verify_config("transaction", BASE, text, "", RELEASE, 0, None, true);
        let bad = run(&batch(VLAN, VIP));
        let finding = order_code(&bad).expect("missing VLAN order diagnostic");
        assert_eq!(finding["source"], "candidate");
        assert_eq!(finding["level"], "FAIL");
        assert_eq!(finding["object"], "net vlan /Common/backend_net");
        assert_eq!(finding["line"], if wrapped { 4 } else { 3 });
        assert_eq!(finding["f5_reference"]["message_id"], "01070623");
        assert!(finding["message"].as_str().unwrap().contains("01070623:3"));
        assert!(finding["remediation"]
            .as_str()
            .unwrap()
            .contains("virtual server before"));
        assert_eq!(bad["forward_status"], "FAIL");
        assert_eq!(bad["native_verified"], false);
        let good = run(&batch(VIP, VLAN));
        assert!(order_code(&good).is_none());
        assert_eq!(good["status"], "PASS", "{}", good["findings"]);
    }
}

#[test]
fn atomic_inverse_requires_correct_vlan_order_even_when_the_object_set_is_restored() {
    let script = generated(SERVICE);
    let atomic = |undo: &str| format!("create cli transaction\n{undo}\nsubmit cli transaction");
    let early = reorder(&script, "delete net vlan /Common/edge");
    let bad = check(SERVICE, Some(&atomic(&early)));
    let finding = order_code(&bad).expect("missing VLAN order diagnostic");
    assert_eq!(finding["source"], "rollback");
    assert_eq!(finding["phase"], "rollback");
    assert_eq!(finding["line"], 2);
    assert_eq!(bad["forward_status"], "PASS");
    assert_eq!(bad["manual_rollback"]["status"], "FAIL");
    assert_eq!(bad["rollback_gate"]["verified"], false);
    assert_eq!(bad["change_report"]["decision"], "BLOCK");
    for undo in [
        script.clone(),
        reorder(&script, "delete ltm profile server-ssl /Common/backend_tls"),
    ] {
        let good = check(SERVICE, Some(&atomic(&undo)));
        assert!(order_code(&good).is_none());
        assert_eq!(good["rollback_gate"]["verified"], true);
    }
}

#[test]
fn order_evidence_does_not_extend_to_other_versions_prior_objects_or_detached_listeners() {
    let batch = format!("{CREATE}\n{VLAN}\n{VIP}");
    let prior = "net vlan /Common/backend_net { }\n";
    let create_vip = CREATE.lines().nth(1).unwrap();
    let old_vip =
        "ltm virtual /Common/frontend { destination /Common/198.51.100.91:443 ip-protocol tcp }\n";
    let attach =
        "modify ltm virtual /Common/frontend vlans add { /Common/backend_net } vlans-enabled";
    for (base, commands, release) in [
        (BASE, batch.clone(), "17.5.1.5"),
        (prior, format!("{create_vip}\n{VLAN}\n{VIP}"), RELEASE),
        (
            old_vip,
            format!("create net vlan /Common/backend_net\n{attach}\n{VLAN}\n{VIP}"),
            RELEASE,
        ),
        (
            BASE,
            format!("{CREATE}\nmodify ltm virtual /Common/frontend vlans none\n{VLAN}\n{VIP}"),
            RELEASE,
        ),
        (
            BASE,
            format!("create cli transaction\n{batch}\ndelete cli transaction"),
            RELEASE,
        ),
    ] {
        let r = verify_config("transaction", base, &commands, "", release, 0, None, true);
        assert!(order_code(&r).is_none(), "{commands}");
    }
}
