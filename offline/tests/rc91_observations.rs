//! Only synthetic inputs here. Appliance capture identity stays separate.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const BASE:&str="sys provision ltm { level nominal }
ltm node /Common/alpha { address 192.0.2.42 }
ltm node /Common/beta { address 192.0.2.43 }
ltm pool /Common/catalog { min-active-members 1 members { /Common/alpha:9080 { priority-group 10 } /Common/beta:9080 { priority-group 5 } } monitor /Common/http }
ltm virtual /Common/site { destination /Common/198.51.100.19:80 ip-protocol tcp pool /Common/catalog profiles { /Common/tcp { } /Common/http { } } }
";
const CHANGE: &str =
    "modify ltm pool /Common/catalog members modify { /Common/beta:9080 { priority-group 15 } }";
const UNDO: &str =
    "modify ltm pool /Common/catalog members modify { /Common/beta:9080 { priority-group 5 } }";
const A: &str = "/Common/alpha:9080";
const B: &str = "/Common/beta:9080";
fn request() -> Value {
    json!({"source":"198.51.100.71","destination":"198.51.100.19","port":80,"protocol":"tcp","uri":"/catalog"})
}
fn raw(base: &str, change: &str, undo: Option<&str>, data: &str) -> Value {
    verify_with_flow(
        "transaction",
        base,
        change,
        "",
        "17.5.1.6",
        0,
        undo,
        true,
        Some(data),
    )
}
fn run(base: &str, change: &str, undo: Option<&str>, samples: Value) -> Value {
    let mut q = request();
    q["observations"] = samples;
    raw(base, change, undo, &q.to_string())
}
fn sample(member: &str, status: u16) -> Value {
    json!({"member":member,"status":status})
}
fn rounds(text: &[&str]) -> Value {
    json!(text
        .iter()
        .map(|s| s
            .chars()
            .map(|ch| match ch {
                'A' => sample(A, 200),
                'B' => sample(B, 204),
                'X' => sample(B, 503),
                '?' => json!({"member":null,"status":null}),
                _ => panic!(),
            })
            .collect::<Vec<_>>())
        .collect::<Vec<_>>())
}
#[test]
fn mixed_startup_and_http_failures_are_independent_of_origin_convergence() {
    let observations = json!({"before":rounds(&["AXBA","AAAA","AAAA"]),"after":rounds(&["XXXX","XXXX"]),"rollback":rounds(&["AAAA","AAAA"])});
    let r = run(BASE, CHANGE, Some(UNDO), observations);
    let o = &r["flow"]["observations"];
    for (phase, target) in [("before", A), ("after", B), ("rollback", A)] {
        let p = &o[phase];
        assert_eq!(p["status"], "STABLE", "{o}");
        assert_eq!(p["stable"], true);
        assert_eq!(p["expected_members"], json!([target]));
        assert_eq!(p["all_matched"], phase != "before");
        assert_eq!(p["all_2xx"], phase == "rollback");
        assert_eq!(p["final_2xx"], phase != "after");
    }
    assert_eq!(
        o["before"]["rounds"][0],
        json!({"samples":4,"matched":2,"unexpected":2,"unknown":0,"success":3,"http_statuses":{"200":2,"204":1,"503":1}})
    );
    assert_eq!(o["after"]["rounds"][0]["http_statuses"], json!({"503":4}));
    for flag in [
        "native_verified",
        "traffic_verified",
        "committed_recovery",
        "deployment_enabled",
    ] {
        assert_eq!(o[flag], false)
    }
    assert_eq!(r["flow"]["review"], true);
    let plain = raw(BASE, CHANGE, Some(UNDO), &request().to_string());
    assert!(plain["flow"].get("observations").is_none());
    assert_eq!(plain["status"], "PASS");
    assert_eq!(r["flow"]["request"], plain["flow"]["request"]);
    for (key, value) in plain.as_object().unwrap() {
        if key != "flow" {
            assert_eq!(&r[key], value, "{key}")
        }
    }
}
#[test]
fn only_the_last_two_full_known_rounds_can_be_stable() {
    for (sequence, expected, ok) in [
        (vec!["BB"], "INCOMPLETE", false),
        (vec!["BBBB", "BB", "BB"], "INCOMPLETE", false),
        (vec!["BB", "B?"], "INCOMPLETE", false),
        (vec!["B?", "BB", "BB"], "STABLE", true),
        (vec!["BB", "BB", "AB"], "MISMATCH", true),
        (vec!["BB", "AB", "BB"], "UNSTABLE", true),
        (vec!["BB", "BX"], "STABLE", false),
    ] {
        let r = run(BASE, CHANGE, Some(UNDO), json!({"after":rounds(&sequence)}));
        let o = &r["flow"]["observations"];
        assert!(o.get("before").is_none() && o.get("rollback").is_none());
        assert_eq!(o["after"]["status"], expected, "{sequence:?}");
        assert_eq!(o["after"]["stable"], expected == "STABLE");
        assert_eq!(o["after"]["final_2xx"], ok);
        if expected == "INCOMPLETE" {
            assert_eq!(o["after"]["all_matched"], false);
            assert_eq!(o["after"]["all_2xx"], false);
        }
        if sequence[0] == "B?" {
            assert_eq!(o["after"]["rounds"][0]["unknown"], 1)
        }
    }
    let outside = sample("/Common/outside:9080", 200);
    let r = run(
        BASE,
        CHANGE,
        Some(UNDO),
        json!({"after":[[outside],[outside]]}),
    );
    let p = &r["flow"]["observations"]["after"];
    assert_eq!(p["status"], "MISMATCH");
    assert!(!p.to_string().contains("outside"));
}

#[test]
fn unavailable_or_incompatible_phases_never_fall_back_to_another_snapshot() {
    let samples = json!({"before":rounds(&["AA","AA"]),"after":rounds(&["BB","BB"]),"rollback":rounds(&["AA","AA"])});
    let bad = run(
        BASE,
        &CHANGE.replace(":9080", ":9090"),
        Some(UNDO),
        samples.clone(),
    );
    assert_eq!(bad["status"], "FAIL");
    let o = &bad["flow"]["observations"];
    assert_eq!(o["before"]["status"], "STABLE");
    assert_eq!(o["after"]["status"], "UNRESOLVED");
    assert_eq!(o["rollback"]["status"], "UNRESOLVED");
    // A generated inverse has an actual offline replay trace. An attempted
    // but invalid supplied inverse must never fall back to that trace.
    let generated = run(BASE, CHANGE, None, samples.clone());
    assert_eq!(generated["flow"]["rollback"]["matches_modeled_path"], true);
    assert_eq!(
        generated["flow"]["observations"]["rollback"]["status"],
        "STABLE"
    );
    let no_undo = run(
        BASE,
        CHANGE,
        Some(&UNDO.replace(":9080", ":9090")),
        samples.clone(),
    );
    assert_eq!(
        no_undo["flow"]["observations"]["rollback"]["status"],
        "UNRESOLVED"
    );
    let wrong = run(
        BASE,
        CHANGE,
        Some(&UNDO.replace("group 5", "group 20")),
        samples.clone(),
    );
    assert_eq!(wrong["rollback_gate"]["verified"], false);
    assert_eq!(
        wrong["flow"]["observations"]["rollback"]["expected_members"],
        json!([B])
    );
    assert_eq!(
        wrong["flow"]["observations"]["rollback"]["status"],
        "MISMATCH"
    );
    for base in [
        BASE.replace("min-active-members 1", "min-active-members 2"),
        BASE.replace("min-active-members 1", "min-active-members 0"),
        BASE.replace("/Common/http { }", "/Common/http { context clientside }"),
        BASE.replace(
            "/Common/http { }",
            "/Common/http { } /Common/clientssl { context clientside }",
        ),
        BASE.replace("profiles {", "translate-address disabled profiles {"),
        BASE.replace(
            "profiles {",
            "persist { /Common/source_addr { default yes } } profiles {",
        ),
    ] {
        let r = run(&base, CHANGE, Some(UNDO), samples.clone());
        let o = &r["flow"]["observations"]["before"];
        assert_eq!(o["status"], "UNRESOLVED", "{base}");
        assert_eq!(o["stable"], false);
        assert_eq!(o["expected_members"], json!([]));
        assert_eq!(o["rounds"][0]["http_statuses"], json!({"200":2}));
    }
    let mut q = request();
    q["observations"] = samples;
    q["down"] = json!([B]);
    let r = raw(BASE, CHANGE, Some(UNDO), &q.to_string());
    assert_eq!(r["flow"]["observations"]["after"]["status"], "UNRESOLVED");
}

#[test]
fn observations_have_closed_shapes_integer_statuses_and_bounded_rounds() {
    for sample in [
        json!({}),
        json!({"status":200}),
        json!({"member":A}),
        json!({"member":A,"status":null}),
        json!({"member":null,"status":200}),
        json!({"member":null,"status":null,"body":"private"}),
        json!({"member":A,"status":"200"}),
        json!({"member":A,"status":200.5}),
        sample(A, 99),
        sample(A, 600),
        sample("raw", 200),
        sample("/Common/../invalid:90", 200),
        sample("/Common/alpha:http", 200),
        sample("/Common/alpha:0", 200),
        sample("/Common/alpha:80\n", 200),
    ] {
        let r = run(BASE, CHANGE, None, json!({"after":[[sample]]}));
        assert_eq!(r["status"], "ERROR", "{sample}");
        assert!(!r.to_string().contains("private"));
    }
    for invalid in [
        json!(null),
        json!({}),
        json!({"change":rounds(&["B"])}),
        json!({"after":[]}),
        json!({"after":[[]]}),
        json!({"after":rounds(&["B";17])}),
        json!({"after":[vec![sample(B,200);33]]}),
    ] {
        assert_eq!(run(BASE, CHANGE, None, invalid)["status"], "ERROR");
    }
    let mut q = request();
    q["observations"] = json!({"before":rounds(&["AB","AA"])});
    let duplicate = q
        .to_string()
        .replace("\"status\":200", "\"status\":200,\"status\":204");
    assert_eq!(raw(BASE, CHANGE, None, &duplicate)["status"], "ERROR");
}
