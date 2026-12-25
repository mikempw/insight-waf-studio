//! The dual setup and cleanup are the RC.29 isolated HTTP example. Nothing
//! here issues a command or claims to measure service availability.
use bigip_offline::{dispatch, verify_with_flow};
use serde_json::{json, Value};

const BASE:&str="sys global-settings { hostname lab.example.invalid }\nsys provision apm { level nominal }\nsys provision ltm { level nominal }\n";
const DUAL:&str="create net vlan /Common/qa_client tag 3290 interfaces add { 1.1 { untagged } }
create net vlan /Common/qa_server tag 3291 interfaces add { 1.2 { untagged } }
create net self /Common/qa_front address 198.18.77.1/29 vlan /Common/qa_client allow-service none
create net self /Common/qa_back address 198.18.78.1/29 vlan /Common/qa_server allow-service none
create ltm node /Common/qa_backend_a address 198.18.78.4
create ltm node /Common/qa_backend_b address 198.18.78.5
create ltm pool /Common/qa_origin members add { /Common/qa_backend_a:8443 /Common/qa_backend_b:8443 } monitor /Common/http
create ltm virtual /Common/qa_vip destination /Common/198.18.77.3:80 source 198.18.77.0/29 ip-protocol tcp pool /Common/qa_origin profiles add { /Common/tcp { context all } /Common/http { context all } } source-address-translation { type automap } vlans add { /Common/qa_client } vlans-enabled";
const UNDO: &str = "delete ltm virtual /Common/qa_vip
delete ltm pool /Common/qa_origin
delete ltm node /Common/qa_backend_a
delete ltm node /Common/qa_backend_b
delete net self /Common/qa_back
delete net self /Common/qa_front
delete net vlan /Common/qa_client
delete net vlan /Common/qa_server";
const A: &str = "/Common/qa_backend_a:8443";
const B: &str = "/Common/qa_backend_b:8443";
const POOL: &str = "/Common/qa_origin";
fn request(down: Option<Value>) -> String {
    let mut q = json!({"source":"198.18.77.2","destination":"198.18.77.3","port":80,"protocol":"tcp","hostname":"service.example.invalid","uri":"/","vlan":"/Common/qa_client"});
    if let Some(d) = down {
        q["down"] = d;
    }
    q.to_string()
}
fn inspect(text: &str, undo: Option<&str>, strict: bool, down: Option<Value>) -> Value {
    verify_with_flow(
        "transaction",
        BASE,
        text,
        "",
        "17.5.1.6",
        0,
        undo,
        strict,
        Some(&request(down)),
    )
}
fn assert_same_verification(original: &Value, scenario: &Value) {
    for key in [
        "status",
        "forward_status",
        "strict",
        "findings",
        "rollback_gate",
        "manual_rollback",
        "generated_rollback",
        "applied",
        "native_verified",
        "changes",
        "coverage",
    ] {
        assert_eq!(original[key], scenario[key], "{key}");
    }
}
#[test]
fn modeled_outages_on_both_supplied_and_generated_rollback_are_isolated() {
    for strict in [false, true] {
        for undo in [Some(UNDO), None] {
            let original = inspect(DUAL, undo, strict, None);
            assert_eq!(original["status"], "PASS");
            let before = &original["flow"];
            assert!(before["request"].get("down").is_none());
            assert!(before["after"].get("resilience").is_none());
            for (down, remaining) in [
                (json!([]), json!([A, B])),
                (json!([A]), json!([B])),
                (json!([B]), json!([A])),
                (json!([A, B]), json!([])),
                (json!([POOL]), json!([])),
            ] {
                let r = inspect(DUAL, undo, strict, Some(down.clone()));
                assert_same_verification(&original, &r);
                let f = &r["flow"];
                assert_eq!(f["request"]["down"], down);
                assert_eq!(f["status"], "CHANGED");
                assert_eq!(f["before"]["resilience"]["status"], "NO_POOL");
                assert_eq!(
                    f["rollback"]["trace"]["resilience"],
                    f["before"]["resilience"]
                );
                assert_eq!(f["rollback"]["matches_modeled_path"], true);
                assert_eq!(f["after"]["members"], before["after"]["members"]);
                let a = &f["after"]["resilience"];
                let count = remaining.as_array().unwrap().len();
                assert_eq!(
                    a["status"],
                    if count == 0 {
                        "NO_CANDIDATES"
                    } else {
                        "MODELED"
                    }
                );
                assert_eq!(a["pool"], POOL);
                assert_eq!(a["eligible_before"], 2);
                assert_eq!(a["eligible_after"], count);
                assert_eq!(a["priority_before"], f["after"]["priority"]);
                assert_eq!(a["priority_after"]["active_members"], remaining);
                assert_eq!(a["traffic_verified"], false);
                assert_eq!(a["native_verified"], false);
                for row in a["members"].as_array().unwrap() {
                    let enabled = remaining.as_array().unwrap().contains(&row["member"]);
                    assert_eq!(row["eligible_before"], true);
                    assert_eq!(row["eligible_after"], enabled);
                    assert_eq!(row["failed"], !enabled);
                    assert_eq!(row["priority_active_after"], enabled);
                    assert_eq!(row["port"], 8443);
                    assert_eq!(
                        row["route"],
                        json!({"status":"MATCH","domain":0,"prefix":29,"route":"/Common/qa_back","via":"/Common/qa_server"})
                    );
                }
            }
        }
    }
}
#[test]
fn membership_and_admin_state_are_not_health() {
    for (member, other) in [(A, B), (B, A)] {
        for changed in [
            DUAL.replace(&format!("{member} "), ""),
            DUAL.replace(member, &format!("{member} {{ session user-disabled }}")),
        ] {
            let r = inspect(&changed, Some(UNDO), true, Some(json!([])));
            let s = &r["flow"]["after"]["resilience"];
            assert_eq!(s["status"], "MODELED");
            assert_eq!(s["eligible_before"], 1);
            assert_eq!(s["priority_after"]["active_members"], json!([other]));
            assert!(s["members"]
                .as_array()
                .unwrap()
                .iter()
                .all(|m| m["failed"] == false));
            let outage = inspect(&changed, Some(UNDO), true, Some(json!([other])));
            let after = &outage["flow"]["after"]["resilience"];
            assert_eq!(after["status"], "NO_CANDIDATES");
            assert_eq!(after["eligible_after"], 0);
            assert_same_verification(&r, &outage);
        }
    }
}
#[test]
fn only_matching_listener_and_resolved_configuration_produce_a_modeled_path() {
    for (change, status) in [
        (
            DUAL.replace(
                "vlans add { /Common/qa_client",
                "vlans add { /Common/qa_server",
            ),
            "NO_POOL",
        ),
        (DUAL.replace("vlans-enabled", "vlans-disabled"), "NO_POOL"),
        (
            DUAL.replace("monitor /Common/http", "monitor /Common/missing"),
            "UNRESOLVED",
        ),
        (
            DUAL.replace(
                "vlan /Common/qa_server allow-service",
                "vlan /Common/missing allow-service",
            ),
            "UNRESOLVED",
        ),
        (
            DUAL.replace("198.18.78.1/29", "198.18.79.1/29"),
            "UNRESOLVED",
        ),
    ] {
        let plain = inspect(&change, Some(UNDO), true, None);
        let r = inspect(&change, Some(UNDO), true, Some(json!([A])));
        assert_same_verification(&plain, &r);
        assert_eq!(
            r["flow"]["after"]["resilience"]["status"], status,
            "{change}"
        );
    }
    let invalid = DUAL.replace("ip-protocol tcp", "ip-protocol udp");
    let bad = inspect(&invalid, Some(UNDO), true, Some(json!([])));
    assert_eq!(bad["status"], "FAIL");
    assert!(bad["flow"]["after"].is_null());
    assert_eq!(bad["flow"]["status"], "NOT_RUN");
    let omitted = UNDO.rsplit_once('\n').unwrap().0;
    let partial = inspect(DUAL, Some(omitted), true, Some(json!([B])));
    // The path can look the same while a VLAN remains. Never promote this to recovery.
    assert_eq!(partial["flow"]["rollback"]["matches_modeled_path"], true);
    assert_eq!(partial["manual_rollback"]["matches_baseline"], false);
    assert_eq!(partial["rollback_gate"]["verified"], false);
}
#[test]
fn bad_or_ambiguous_outage_names_cannot_claim_a_result() {
    for down in [
        json!(null),
        json!("x"),
        json!({}),
        json!([A, A]),
        json!([false]),
        json!(["short:80"]),
        json!(["/Common/../a"]),
        json!((0..129)
            .map(|n| format!("/Common/a{n}:80"))
            .collect::<Vec<_>>()),
    ] {
        let r = inspect(DUAL, Some(UNDO), true, Some(down));
        assert_eq!(r["status"], "ERROR");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
    for down in [json!(["/Common/other:8080"]), json!([POOL, A])] {
        let r = inspect(DUAL, Some(UNDO), true, Some(down));
        let s = &r["flow"]["after"]["resilience"];
        assert_eq!(s["status"], "UNRESOLVED");
        assert!(s["eligible_after"].is_null());
        assert_eq!(s["members"], json!([]));
    }
    let invalid = dispatch(
        &json!({"operation":"resilience","base":BASE,"flow":request(Some(json!([A]))),"down":A}),
        0,
    );
    assert_eq!(invalid["status"], "ERROR");
}
#[test]
fn populated_service_recomputes_the_outage_from_each_distinct_state() {
    let base=format!("{BASE}net vlan /Common/qa_server {{ tag 3291 }}
net self /Common/qa_back {{ address 198.18.78.1/29 vlan /Common/qa_server allow-service none }}
ltm node /Common/qa_backend_a {{ address 198.18.78.4 }}
ltm node /Common/qa_backend_b {{ address 198.18.78.5 }}
ltm pool {POOL} {{ members {{ {A} {{ priority-group 10 }} {B} {{ priority-group 5 }} }} min-active-members 1 monitor /Common/http }}
ltm virtual /Common/qa_vip {{ destination /Common/198.18.77.3:80 ip-protocol tcp pool {POOL} profiles {{ /Common/tcp {{ }} /Common/http {{ }} }} }}");
    let change = format!("modify ltm pool {POOL} members modify {{ {B} {{ priority-group 15 }} }}");
    let undo = change.replace("15", "5");
    let report = verify_with_flow(
        "transaction",
        &base,
        &change,
        "",
        "17.5.1.6",
        0,
        Some(&undo),
        true,
        Some(&request(Some(json!([A])))),
    );
    assert_eq!(report["status"], "PASS");
    let f = &report["flow"];
    assert!(f["changed_fields"]
        .as_array()
        .unwrap()
        .contains(&json!("resilience")));
    for (trace, active) in [
        (&f["before"], A),
        (&f["after"], B),
        (&f["rollback"]["trace"], A),
    ] {
        let outage = &trace["resilience"];
        assert_eq!(outage["status"], "MODELED");
        assert_eq!(outage["priority_before"]["active_members"], json!([active]));
        assert_eq!(outage["priority_after"]["active_members"], json!([B]));
    }
    assert_eq!(f["rollback"]["matches_modeled_path"], true);
}

#[test]
fn priority_activation_is_recomputed_on_the_actual_candidate() {
    let staged = DUAL
        .replace(A, &format!("{A} {{ priority-group 10 }}"))
        .replace(B, &format!("{B} {{ priority-group 5 }}"))
        .replace(
            "monitor /Common/http",
            "min-active-members 1 monitor /Common/http",
        );
    let r = inspect(&staged, Some(UNDO), true, Some(json!([A])));
    let s = &r["flow"]["after"]["resilience"];
    assert_eq!(s["status"], "MODELED");
    assert_eq!(s["eligible_before"], 2);
    assert_eq!(s["eligible_after"], 1);
    assert_eq!(s["priority_before"]["active_members"], json!([A]));
    assert_eq!(s["priority_after"]["active_members"], json!([B]));
    assert_eq!(s["priority_after"]["threshold_met"], true);
}
