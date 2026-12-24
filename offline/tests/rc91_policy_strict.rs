use bigip_offline::verify_config;
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

const BASE: &str = "sys global-settings { hostname qa.example.invalid }\n";
const VERSION: &str = "17.5.1.6";
const PATH: &str = "http-uri path starts-with values { /billing }";
const HOST: &str = "http-host host equals values { pay.example.invalid }";
const SERVICE:&str="ltm node /Common/main_node { address 192.0.2.40 }
ltm node /Common/invoice_node { address 192.0.2.41 }
ltm pool /Common/main { members { /Common/main_node:8080 { address 192.0.2.40 } } monitor /Common/http }
ltm pool /Common/invoices { members { /Common/invoice_node:8080 { address 192.0.2.41 } } monitor /Common/http }
ltm policy /Common/dispatch { controls { forwarding } requires { http } rules { bills { ordinal 0 conditions { 0 { http-uri path starts-with values { /billing } } } actions { 0 { forward select pool /Common/invoices } } } } strategy /Common/first-match }
ltm virtual /Common/portal { destination /Common/198.51.100.49:80 ip-protocol tcp pool /Common/main profiles { /Common/tcp { } /Common/http { } } policies { /Common/dispatch { } } }
";

fn merge(change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", BASE, change, "", VERSION, 0, undo, true)
}
fn verified(r: &Value) -> &str {
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["strict"], true);
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["generated_rollback"]["matches_baseline"], true);
    assert_eq!(r["generated_rollback"]["native_verified"], false);
    assert_eq!(r["rollback_gate"]["verified"], true);
    r["generated_rollback"]["script"].as_str().unwrap()
}
fn held(change: &str) {
    let r = merge(change, None);
    assert_ne!(r["status"], "PASS", "{change} {r}");
    assert_ne!(r["rollback_gate"]["verified"], true, "{change} {r}");
}

#[test]
fn cli_checks_renamed_literal_policy_and_replays_a_complete_inverse() {
    let job = json!({"operation":"verify","mode":"merge","strict":true,"base":BASE,"change":SERVICE,"target":VERSION});
    let mut child = Command::new(env!("CARGO_BIN_EXE_bigip-offline"))
        .args(["review", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(job.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let r: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{r}");
    let script = verified(&r);
    assert_eq!(script,"delete ltm virtual /Common/portal\ndelete ltm policy /Common/dispatch\ndelete ltm pool /Common/invoices\ndelete ltm pool /Common/main\ndelete ltm node /Common/invoice_node\ndelete ltm node /Common/main_node\n");
    let manual = merge(SERVICE, Some(script));
    assert_eq!(manual["manual_rollback"]["matches_baseline"], true);
    assert_eq!(manual["rollback_gate"]["verified"], true);
}

#[test]
fn literal_host_and_path_do_not_need_the_original_fixture_or_live_access() {
    for c in [
        SERVICE.replace(PATH, HOST),
        SERVICE.replace(PATH, &format!("{HOST} }} 1 {{ {PATH}")),
        SERVICE.replace("ordinal 0 ", ""),
        SERVICE.replace(PATH, "http-uri all equals values { /billing/history }"),
        SERVICE.replace(
            PATH,
            "http-uri path starts-with values { /billing /payments }",
        ),
    ] {
        verified(&merge(&c, None));
    }
}

fn two_rules() -> String {
    SERVICE.replace(" } strategy /Common/first-match"," detail { ordinal 1 conditions { 0 { http-uri path starts-with values { /billing } } } actions { 0 { forward select pool /Common/main } } } } strategy /Common/first-match")
        .replacen(PATH,"http-uri path equals values { /billing/history }",1)
}
#[test]
fn neither_action_target_can_be_removed_first_even_after_listener_deletion() {
    let change = two_rules();
    let r = merge(&change, None);
    let script = verified(&r);
    let commands = script.lines().collect::<Vec<_>>();
    assert_eq!(commands.len(), 6);
    for order in [
        [0, 1, 2, 3, 4, 5],
        [1, 0, 2, 3, 4, 5],
        [0, 2, 1, 3, 4, 5],
        [0, 3, 1, 2, 4, 5],
    ] {
        let undo = order.map(|i| commands[i]).join("\n");
        let manual = merge(&change, Some(&undo));
        assert_eq!(
            manual["rollback_gate"]["verified"],
            order == [0, 1, 2, 3, 4, 5],
            "{undo} {manual}"
        );
    }
    let incomplete = commands[..5].join("\n");
    assert_eq!(
        merge(&change, Some(&incomplete))["rollback_gate"]["verified"],
        false
    );
}

#[test]
fn unsupported_and_dynamic_conditions_cannot_gain_coverage() {
    for predicate in [
        "http-uri path starts-with values { /billing $suffix }",
        "http-uri path starts-with values { /billing/[dynamic] }",
        "http-uri path starts-with values { /billing/../other }",
        "http-uri path starts-with values { /billing%2Fother }",
        "http-uri path starts-with values { /billing /pay /more }",
        "http-uri path starts-with values { }",
        "http-host host equals values { *.example.invalid }",
        "http-host host equals values { pay..example.invalid }",
        "http-uri path equals contains values { /billing }",
        "http-uri path equals values { /billing } request request",
        "http-uri path equals values { /billing } response",
        "http-uri path host equals values { /billing }",
        "http-cookie name equals values { /billing }",
    ] {
        held(&SERVICE.replace(PATH, predicate))
    }
}

#[test]
fn order_flags_ids_and_pool_targets_are_structural_requirements() {
    for (key, other) in [
        (
            "strategy /Common/first-match",
            "strategy /Common/best-match",
        ),
        ("controls { forwarding }", "controls { asm }"),
        ("requires { http }", "requires { tcp }"),
        ("ordinal 0", "ordinal +0"),
        ("ordinal 0", "ordinal 0 ordinal 1"),
        ("0 { http-uri", "1 { http-uri"),
        ("0 { forward", "1 { forward"),
        ("bills {", "all {"),
        ("forward select", "forward select select"),
        ("forward select", "forward redirect"),
        ("pool /Common/invoices }", "pool /Common/unresolved }"),
        ("pool /Common/invoices }", "pool /Common/$dynamic }"),
    ] {
        held(&SERVICE.replace(key, other))
    }
    for replacement in ["ordinal 0", "ordinal -1", "ordinal 4294967296", ""] {
        held(&two_rules().replace("ordinal 1", replacement));
    }
    held(&two_rules().replace("detail {", "bills {"));
}
#[test]
fn unsupported_http_contexts_and_attachments_stay_under_review() {
    for profile in [
        "",
        "/Common/http { context clientside }",
        "/Common/http { context serverside }",
        "/Common/http { context all context all }",
        "/Common/http { } /Common/http { }",
        "/Common/http { } /Common/clientssl { context clientside }",
    ] {
        held(&SERVICE.replace("/Common/http { }", profile));
    }
    held(&SERVICE.replace("/Common/dispatch { }", "/Common/dispatch { option x }"));
    held(&SERVICE.replace("ip-protocol tcp", "ip-protocol udp"));
}

#[test]
fn rollback_never_infers_an_existing_policy_or_a_different_release() {
    let changed = SERVICE.replace("/billing", "/payments");
    assert_ne!(
        verify_config("merge", SERVICE, &changed, "", VERSION, 0, None, true)["status"],
        "PASS"
    );
    assert_ne!(
        verify_config("merge", BASE, SERVICE, "", "17.5.1.5", 0, None, true)["status"],
        "PASS"
    );
}
