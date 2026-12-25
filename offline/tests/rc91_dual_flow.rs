//! The two RC.32 priority listener shapes, evaluated separately. All
//! requests, outage assumptions and baseline contents here are synthetic.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const BASE: &str =
    "#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n";
const PRIORITY6: &str = "create net vlan /Common/qa_client tag 3290 interfaces add { 1.1 { untagged } }
create net vlan /Common/qa_server tag 3291 interfaces add { 1.2 { untagged } }
create net self /Common/qa_front address 2001:db8:77::1/64 vlan /Common/qa_client allow-service none
create net self /Common/qa_back address 2001:db8:78::1/64 vlan /Common/qa_server allow-service none
create ltm node /Common/qa_backend_a address 2001:db8:78::4
create ltm node /Common/qa_backend_b address 2001:db8:78::5
create ltm pool /Common/qa_origin min-active-members 1 members add { /Common/qa_backend_a:8443 { priority-group 10 } /Common/qa_backend_b:8443 { priority-group 5 } } monitor /Common/http
create ltm virtual /Common/qa_vip destination /Common/2001:db8:77::3.80 source 2001:db8:77::/64 ip-protocol tcp pool /Common/qa_origin profiles add { /Common/tcp { context all } /Common/http { context all } } source-address-translation { type automap } vlans add { /Common/qa_client } vlans-enabled";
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

fn backend4() -> String {
    PRIORITY6
        .replace("2001:db8:78::1/64", "198.18.78.1/29")
        .replace("2001:db8:78::4", "198.18.78.4")
        .replace("2001:db8:78::5", "198.18.78.5")
}
fn priority4() -> String {
    backend4()
        .replace("2001:db8:77::1/64", "198.18.77.1/29")
        .replace("2001:db8:77::3.80", "198.18.77.3:80")
        .replace("2001:db8:77::/64", "198.18.77.0/29")
}
fn request(v6: bool, down: Value) -> Value {
    let (source, destination) = if v6 {
        ("2001:db8:77::4", "2001:db8:77::3")
    } else {
        ("198.18.77.4", "198.18.77.3")
    };
    json!({"source":source,"destination":destination,"port":80,"protocol":"tcp","vlan":"/Common/qa_client","down":down})
}
fn run(change: &str, request: Value, undo: Option<&str>) -> Value {
    verify_with_flow(
        "transaction",
        BASE,
        change,
        "",
        "17.5.1.6",
        0,
        undo,
        true,
        Some(&request.to_string()),
    )
}

#[test]
fn exact_listener_and_connected_route_determine_two_hypothetical_sets_only() {
    for (v6, change, prefix) in [(true, PRIORITY6.to_owned(), 64), (false, priority4(), 29)] {
        for undo in [None, Some(UNDO)] {
            for (down, groups, members) in [
                (json!([]), json!([10]), json!([A])),
                (json!([A]), json!([5]), json!([B])),
                (json!([B]), json!([10]), json!([A])),
                (json!([A, B]), json!([]), json!([])),
            ] {
                let report = run(&change, request(v6, down.clone()), undo);
                assert_eq!(report["status"], "PASS", "{report}");
                assert_eq!(report["rollback_gate"]["verified"], true);
                assert_eq!(report["native_verified"], false);
                let f = &report["flow"];
                assert_eq!(f["before"]["resilience"]["status"], "NO_POOL");
                assert_eq!(f["before"], f["rollback"]["trace"]);
                assert_eq!(f["rollback"]["matches_modeled_path"], true);
                let t = &f["after"];
                assert_eq!(t["match"]["destination_prefix"], if v6 { 128 } else { 32 });
                assert_eq!(t["match"]["source_prefix"], prefix);
                assert_eq!(t["pool"], "/Common/qa_origin");
                assert!(t.get("selected_member").is_none());
                let s = &t["resilience"];
                assert_eq!(
                    s["status"],
                    if members == json!([]) {
                        "NO_CANDIDATES"
                    } else {
                        "MODELED"
                    }
                );
                assert_eq!(s["traffic_verified"], false);
                assert_eq!(s["eligible_before"], 2);
                assert_eq!(s["eligible_after"], 2 - down.as_array().unwrap().len());
                assert_eq!(s["priority_before"], t["priority"]);
                assert_eq!(s["priority_before"]["active_groups"], json!([10]));
                assert_eq!(s["priority_before"]["active_members"], json!([A]));
                assert_eq!(s["priority_after"]["active_groups"], groups);
                assert_eq!(s["priority_after"]["active_members"], members);
                for m in s["members"].as_array().unwrap() {
                    assert_eq!(
                        m["route"],
                        json!({"status":"MATCH","domain":0,"prefix":prefix,"route":"/Common/qa_back","via":"/Common/qa_server"})
                    );
                    assert_eq!(m["priority_active_before"], m["member"] == A);
                    assert_eq!(
                        m["priority_active_after"],
                        members.as_array().unwrap().contains(&m["member"])
                    );
                }
                if down == json!([]) {
                    assert!(s.get("recovery").is_none());
                } else {
                    let recovery = &s["recovery"];
                    assert_eq!(recovery["status"], "UNKNOWN");
                    assert_eq!(recovery["traffic_verified"], false);
                    assert_eq!(recovery["native_verified"], false);
                    for key in ["active_members", "convergence_seconds"] {
                        assert_eq!(recovery.get(key), Some(&Value::Null));
                    }
                    assert_eq!(f["review"], true);
                }
            }
        }
    }
}

#[test]
fn matching_backend_routes_alone_cannot_establish_a_translated_or_cross_domain_path() {
    let scoped = PRIORITY6
        .replace("2001:db8:78::1/64", "2001:db8:78::1%2/64")
        .replace("2001:db8:78::4", "2001:db8:78::4%2")
        .replace("2001:db8:78::5", "2001:db8:78::5%2");
    for change in [backend4(), scoped] {
        let r = run(&change, request(true, json!([A])), Some(UNDO));
        let s = &r["flow"]["after"]["resilience"];
        assert_eq!(s["status"], "UNRESOLVED", "{r}");
        assert_eq!(s["members"][0]["route"]["status"], "MATCH");
        assert_eq!(s["members"][1]["route"]["status"], "MATCH");
        assert!(s["reason"].as_str().unwrap().contains("route domain"));
        assert!(s.get("recovery").is_none());
        assert_eq!(r["flow"]["review"], true);
    }
}

#[test]
fn the_down_member_must_have_a_route_before_the_outage() {
    for suffix in ["4", "5"] {
        let change = PRIORITY6.replace(
            &format!("2001:db8:78::{suffix}"),
            &format!("2001:db8:90::{suffix}"),
        );
        let r = run(&change, request(true, json!([A])), Some(UNDO));
        let s = &r["flow"]["after"]["resilience"];
        assert_eq!(s["status"], "UNRESOLVED");
        assert!(s.get("recovery").is_none());
    }
}

#[test]
fn a_different_listener_or_invalid_request_cannot_reuse_the_priority_scenario() {
    for (key, value) in [
        ("source", "2001:db8:78::4"),
        ("vlan", "/Common/qa_server"),
        ("destination", "2001:db8:77::2"),
    ] {
        let mut q = request(true, json!([A]));
        q[key] = json!(value);
        let r = run(PRIORITY6, q, Some(UNDO));
        assert_eq!(r["flow"]["after"]["resilience"]["status"], "NO_POOL");
    }
    for source in ["198.18.77.4", "2001:db8:77::4%2"] {
        let mut q = request(true, json!([A]));
        q["source"] = json!(source);
        let r = run(PRIORITY6, q, Some(UNDO));
        assert_eq!(r["status"], "ERROR");
        assert!(r["flow"]["after"].is_null());
    }
    let mut q = request(true, json!([A]));
    q["source"] = json!("2001:db8:77::4%2");
    q["destination"] = json!("2001:db8:77::3%2");
    let r = run(PRIORITY6, q, Some(UNDO));
    assert_eq!(r["flow"]["after"]["resilience"]["status"], "NO_POOL");
}

#[test]
fn path_restoration_cannot_certify_a_partial_inverse() {
    let r = run(
        PRIORITY6,
        request(true, json!([A])),
        Some(UNDO.rsplit_once('\n').unwrap().0),
    );
    assert_eq!(r["flow"]["rollback"]["matches_modeled_path"], true);
    assert_eq!(r["manual_rollback"]["matches_baseline"], false);
    assert_eq!(r["rollback_gate"]["verified"], false);
}
