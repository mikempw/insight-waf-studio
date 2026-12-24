//! Offline models of a new address list, one TCP rule and a listener.
//! Creating and removing objects together is not committed recovery evidence.
use bigip_offline::{dispatch, verify_config, verify_with_flow};
use serde_json::{json, Value};

const TARGET: &str = "17.5.1.6";
const BASE: &str = "sys provision ltm { level nominal }\nsys provision afm { level nominal }\n";
const CREATE: &str = "create security firewall address-list /Common/clients addresses add { 192.0.2.17 }
create security firewall rule-list /Common/rules rules add { permit { place-after last action accept ip-protocol tcp source { address-lists add { /Common/clients } } } }
create security firewall policy /Common/filter rules add { guard { place-after last rule-list /Common/rules } }
create ltm node /Common/backend address 192.0.2.81
create ltm pool /Common/main members add { /Common/backend:8080 } monitor /Common/http
create ltm virtual /Common/edge destination /Common/198.51.100.98:80 ip-protocol tcp pool /Common/main profiles add { /Common/tcp { context all } /Common/http { context all } } fw-enforced-policy /Common/filter
";
const DELETE: &str = "delete ltm virtual /Common/edge
delete ltm pool /Common/main
delete ltm node /Common/backend
delete security firewall policy /Common/filter
delete security firewall rule-list /Common/rules
delete security firewall address-list /Common/clients
";

fn check(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("transaction", base, change, "", TARGET, 0, undo, true)
}

fn has(r: &Value, code: &str) -> bool {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == code)
}

#[test]
fn typed_creates_have_ordered_inverses_for_each_prefix() {
    for n in 1..=6 {
        let change = CREATE.lines().take(n).collect::<Vec<_>>().join("\n");
        let undo = DELETE.lines().skip(6 - n).collect::<Vec<_>>().join("\n") + "\n";
        let r = check(BASE, &change, None);
        assert_eq!(r["status"], "PASS", "{n} {r}");
        assert_eq!(r["generated_rollback"]["script"], undo);
        assert_eq!(r["generated_rollback"]["native_verified"], false);
        assert_eq!(r["rollback_gate"]["verified"], true);
        let supplied = check(BASE, &change, Some(&undo));
        assert_eq!(
            supplied["manual_rollback"]["matches_baseline"], true,
            "{supplied}"
        );
        assert_eq!(supplied["rollback_gate"]["source"], "supplied");
        assert_eq!(supplied["rollback_gate"]["verified"], true);
    }
}

#[test]
fn net_zero_is_distinct_from_replaying_an_inverse() {
    for stage in ["enforced", "staged"] {
        for action in ["accept", "drop", "accept-decisively"] {
            let change = CREATE.replace("enforced", stage).replace("accept", action);
            let transient = check(BASE, &format!("{change}{DELETE}"), None);
            assert_eq!(transient["status"], "PASS", "{transient}");
            assert_eq!(transient["rollback_gate"]["status"], "NO_CHANGE");
            assert_eq!(transient["rollback_gate"]["verified"], false);
            let manual = check(BASE, &change, Some(DELETE));
            assert_eq!(manual["status"], "PASS", "{manual}");
            assert_eq!(manual["rollback_gate"]["verified"], true);
            assert_eq!(manual["native_verified"], false);
        }
    }
    let partial = DELETE.lines().take(5).collect::<Vec<_>>().join("\n");
    let residual = check(BASE, CREATE, Some(&partial));
    assert_eq!(residual["status"], "FAIL");
    assert_eq!(
        residual["manual_rollback"]["residual_objects"],
        json!(["security firewall address-list /Common/clients"])
    );
    assert_eq!(residual["rollback_gate"]["verified"], false);
}

#[test]
fn do_not_delete_while_referenced_even_inside_explicit_undo() {
    for (i, j) in [(0, 3), (3, 4), (4, 5)] {
        let mut lines = DELETE.lines().collect::<Vec<_>>();
        lines.swap(i, j);
        let wrong = lines.join("\n");
        for undo in [
            wrong.clone(),
            format!("create cli transaction\n{wrong}\nsubmit cli transaction\n"),
        ] {
            let r = check(BASE, CREATE, Some(&undo));
            assert!(has(&r, "AFM_DELETE_ORDER"), "{r}");
            assert_eq!(r["rollback_gate"]["verified"], false);
        }
    }
}

#[test]
fn missing_or_incomplete_dependencies_hold_the_plan() {
    for (from, to, code) in [
        (
            "add { /Common/clients }",
            "add { /Common/absent }",
            "AFM_ADDRESS_REFERENCE",
        ),
        (
            "rule-list /Common/rules }",
            "rule-list /Common/absent }",
            "AFM_RULE_REFERENCE",
        ),
        (
            "fw-enforced-policy /Common/filter",
            "fw-enforced-policy /Common/absent",
            "AFM_POLICY_REFERENCE",
        ),
        (
            "fw-enforced-policy /Common/filter",
            "fw-staged-policy /Common/absent",
            "AFM_POLICY_REFERENCE",
        ),
        (
            "fw-enforced-policy",
            "fw-staged-policy /Common/filter fw-enforced-policy",
            "AFM_ATTACHMENT_REVIEW",
        ),
    ] {
        let r = check(BASE, &CREATE.replace(from, to), None);
        assert!(has(&r, code), "{code} {r}");
        assert_ne!(r["status"], "PASS");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
}

#[test]
fn require_nominal_afm_and_target_release() {
    for base in [
        "sys provision ltm { level nominal }\n",
        "sys provision afm { level none }\n",
        "sys provision afm { level minimum }\n",
    ] {
        for r in [
            check(base, CREATE, None),
            check(base, CREATE, Some(DELETE)),
            check(base, &format!("{CREATE}{DELETE}"), None),
        ] {
            assert!(has(&r, "AFM_PROVISIONING"), "{r}");
            assert_eq!(r["status"], "REVIEW");
            assert_ne!(r["rollback_gate"]["verified"], true);
        }
    }
    let history = verify_config("transaction", BASE, CREATE, "", "17.5.1.5", 0, None, true);
    assert_ne!(history["status"], "PASS");
    assert_ne!(history["rollback_gate"]["verified"], true);
}

#[test]
fn refuse_ambiguous_forms_prior_objects_and_merge_promotion() {
    for (from, to) in [
        ("192.0.2.17", "192.0.2.17 192.0.2.18"),
        ("192.0.2.17", "192.0.2.17/32"),
        ("192.0.2.17", "::1"),
        ("addresses add", "addresses"),
        ("place-after last", "place-after first"),
        ("action accept", "action accept action drop"),
        ("action accept", "action accept-decisive"),
        ("action accept", "action accept log yes"),
        ("ip-protocol tcp source", "ip-protocol udp source"),
        ("address-lists add", "address-lists"),
        ("address-lists add", "address-lists replace-all-with"),
        (
            "rule-list /Common/rules }",
            "rule-list /Common/rules extra }",
        ),
        ("place-after last", ""),
        ("/Common/clients", "clients"),
        ("/Common/clients", "/Other/clients"),
        ("permit {", "permit { } permit {"),
    ] {
        let r = check(BASE, &CREATE.replace(from, to), None);
        assert_ne!(r["status"], "PASS", "{from} -> {to}");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
    let raw = "security firewall address-list /Common/clients { addresses { 192.0.2.17 } }\n";
    let prior = format!("{BASE}{raw}");
    let tail = CREATE.split_once('\n').unwrap().1;
    for change in [
        CREATE,
        tail,
        "delete security firewall address-list /Common/clients",
        "modify security firewall address-list /Common/clients addresses add { 192.0.2.19 }",
    ] {
        assert_ne!(check(&prior, change, None)["status"], "PASS", "{change}");
    }
    assert_ne!(
        verify_config("merge", BASE, raw, "", TARGET, 0, None, true)["status"],
        "PASS"
    );
}

#[test]
fn sequential_prefix_restores_and_atomic_failure_discards() {
    for at in 1..=6 {
        let mut q = json!({"operation":"recovery","execution":"sequential","target":TARGET,"base":BASE,"change":CREATE,"strict":true,"fail_before":at});
        let r = dispatch(&q, 1800000000);
        assert_eq!(r["accepted"], at - 1, "{at} {r}");
        assert_eq!(r["decision"], "BLOCK");
        assert_eq!(r["recovery"]["matches_baseline"], true, "{r}");
        q["execution"] = json!("atomic");
        let a = dispatch(&q, 1800000000);
        assert_eq!(a["accepted"], 0, "{at} {a}");
        assert_eq!(a["recovery"]["status"], "DISCARDED");
    }
}

#[test]
fn normalized_command_retains_an_address_filter_on_both_paths() {
    for stage in ["enforced", "staged"] {
        let change = CREATE.replace("enforced", stage).replace("accept", "drop");
        for (source, status) in [("192.0.2.17", "MATCH"), ("192.0.2.18", "NO_MATCH")] {
            let req =
                json!({"source":source,"destination":"198.51.100.98","port":80,"protocol":"tcp"})
                    .to_string();
            let r = verify_with_flow(
                "transaction",
                BASE,
                &change,
                "",
                TARGET,
                0,
                Some(DELETE),
                true,
                Some(&req),
            );
            let trace = &r["flow"]["after"];
            assert_eq!(trace["firewall"][stage]["status"], status, "{r}");
            assert_eq!(trace["firewall"]["traffic_verified"], false);
            assert_eq!(
                trace["outcome"] == "AFM_DROP",
                stage == "enforced" && status == "MATCH"
            );
            assert_eq!(r["flow"]["review"], true);
        }
    }
}

const LITERAL: &str = "create security firewall rule-list /Common/rules rules add { permit { place-after last action accept ip-protocol tcp source { addresses add { 192.0.2.17 } } } }\n";

#[test]
fn typed_literal_and_direct_controls_keep_attachment_and_recovery_scope() {
    let direct = LITERAL.replace("rule-list /Common/rules", "policy /Common/filter");
    let bare = LITERAL.replace(" source { addresses add { 192.0.2.17 } }", "");
    let linked = format!("{LITERAL}{}\n", CREATE.lines().nth(2).unwrap());
    for cmd in [bare.as_str(), LITERAL, direct.as_str(), linked.as_str()] {
        let r = check(BASE, cmd, None);
        assert_eq!(r["status"], "PASS", "{r}");
        assert_eq!(
            r["generated_rollback"]["command_count"],
            cmd.lines().count()
        );
        assert_eq!(r["rollback_gate"]["verified"], true);
        let held = check("sys provision ltm { level nominal }\n", cmd, None);
        assert!(has(&held, "AFM_PROVISIONING"), "{held}");
        assert_ne!(held["rollback_gate"]["verified"], true);
    }
    let missing = check(
        BASE,
        &linked.replace("rule-list /Common/rules }", "rule-list /Common/absent }"),
        None,
    );
    assert!(has(&missing, "AFM_RULE_REFERENCE"));
    for stage in ["enforced", "staged"] {
        let service = CREATE
            .lines()
            .skip(3)
            .collect::<Vec<_>>()
            .join("\n")
            .replace("enforced", stage);
        let absent = check(BASE, &service, None);
        assert!(has(&absent, "AFM_POLICY_REFERENCE"));
        assert_ne!(absent["rollback_gate"]["verified"], true);
        for acl in [&direct, &linked] {
            let commands = format!("{acl}{service}");
            let undo = DELETE
                .lines()
                .take(3 + acl.lines().count())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            let r = check(BASE, &commands, Some(&undo));
            assert_eq!(r["generated_rollback"]["script"], undo, "{r}");
            assert_eq!(r["manual_rollback"]["matches_baseline"], true);
            assert_eq!(r["rollback_gate"]["verified"], true);
            for (source, status) in [("192.0.2.17", "MATCH"), ("192.0.2.18", "NO_MATCH")] {
                let request = json!({"source":source,"destination":"198.51.100.98","port":80,"protocol":"tcp"}).to_string();
                let trace = verify_with_flow(
                    "transaction",
                    BASE,
                    &commands,
                    "",
                    TARGET,
                    0,
                    None,
                    true,
                    Some(&request),
                );
                assert_eq!(
                    trace["flow"]["after"]["firewall"][stage]["status"], status,
                    "{trace}"
                );
            }
        }
    }
}

#[test]
fn malformed_or_unsupported_literal_cannot_become_a_wildcard() {
    for (from, to) in [
        ("addresses add", "addresses"),
        ("addresses add", "address-lists add"),
        ("addresses add", "addresses replace-all-with"),
        ("192.0.2.17", ""),
        ("192.0.2.17", "192.0.2.17 192.0.2.18"),
        ("192.0.2.17", "192.0.2.17/24"),
        ("192.0.2.17", "0.0.0.0"),
        ("192.0.2.17", "224.0.0.1"),
        ("192.0.2.17", "/Common/clients"),
        ("source", "destination"),
        ("action accept", "action reject"),
        ("ip-protocol tcp", "ip-protocol udp"),
    ] {
        let r = check(BASE, &LITERAL.replace(from, to), None);
        assert!(has(&r, "AFM_COMMAND_SCOPE"), "{from} {to} {r}");
        assert_ne!(r["status"], "PASS");
        assert_ne!(r["rollback_gate"]["verified"], true);
    }
}

fn invalid_inventory(r: &Value, source: &str) {
    assert_eq!(r["status"], "ERROR", "{r}");
    assert_eq!(r["findings"][0]["source"], source, "{r}");
    assert_ne!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["native_verified"], false);
}

#[test]
fn require_exact_release_across_all_afm_transaction_inputs() {
    for release in ["", "17.5.1.06", "017.5.1.6", "17.5.1.5"] {
        invalid_inventory(
            &verify_config("transaction", BASE, CREATE, "", release, 0, None, true),
            "target",
        );
    }
    let header = "#TMSH-VERSION: 17.5.1.6\n";
    let prior = format!("{header}{BASE}");
    assert_eq!(
        verify_config("transaction", &prior, CREATE, "", "", 0, None, true)["status"],
        "PASS"
    );
    for conflict in ["#TMSH-VERSION: 17.5.1.5\n", "# tmsh-version: unknown\n"] {
        invalid_inventory(
            &check(&format!("{prior}{conflict}"), CREATE, None),
            "baseline",
        );
        invalid_inventory(
            &check(BASE, &format!("{conflict}{CREATE}"), None),
            "candidate",
        );
        invalid_inventory(
            &check(BASE, CREATE, Some(&format!("{conflict}{DELETE}"))),
            "rollback",
        );
        let network = format!("{conflict}net vlan /Common/clients {{ tag 101 }}\n");
        invalid_inventory(
            &verify_config("transaction", BASE, CREATE, &network, TARGET, 0, None, true),
            "network",
        );
    }
}

#[test]
fn require_an_unambiguous_prior_inventory_for_generated_deletion() {
    for entry in [
        "sys provision AFM { level none }",
        "sys provision /Common/afm { level none }",
        "sys provision \"afm\" { level none }",
        "sys provision afm extra { level nominal }",
        "security firewall address-list clients { addresses { 192.0.2.77 } }",
        "security firewall rule-list \"/Common/rules\" { }",
        "security firewall policy /common/filter { }",
        "security firewall policy { }",
        "security firewall policy /Common/existing { rules { first { rule-list rules } } }",
        "security firewall rule-list /Common/existing { rules { first { source { address-lists { clients } } } } }",
        "net route-domain /Common/0 { id 0 fw-enforced-policy /Common/filter }",
        "security firewall global-rules { fw-staged-policy /Common/filter }",
        "ltm virtual /Common/other { fw-enforced-policy \"/Common/filter\" }",
    ] {
        let prior=format!("{BASE}{entry}\n");
        invalid_inventory(&check(&prior,CREATE,None),"baseline");
        invalid_inventory(&verify_config("transaction",BASE,CREATE,entry,TARGET,0,None,true),"network");
        let q=json!({"operation":"recovery","execution":"sequential","target":TARGET,"base":prior,"change":CREATE,"strict":true});
        invalid_inventory(&dispatch(&q,1800000000),"baseline");
    }
    let other=format!("{BASE}security firewall rule-list /Other/rules {{ rules {{ clients {{ action accept ip-protocol tcp }} }} }}\n");
    assert_eq!(check(&other, CREATE, Some(DELETE))["status"], "PASS");
    for level in [
        "level none level nominal",
        "level nominal level none",
        "level \"nominal\"",
        "level nominal unknown",
        "",
    ] {
        let prior = format!("sys provision afm {{ {level} }}\n");
        let report = check(&prior, CREATE, Some(DELETE));
        assert!(has(&report, "AFM_PROVISIONING"), "{report}");
        assert_ne!(report["rollback_gate"]["verified"], true);
    }
}

#[test]
fn do_not_collapse_replacements_into_single_new_objects() {
    let address = CREATE.lines().next().unwrap();
    let delete = DELETE.lines().last().unwrap();
    let batch = format!("{address}; {delete}; {}", CREATE.replace(".17 }", ".18 }"));
    for script in [
        batch.clone(),
        format!("tmsh -c '{batch}'"),
        batch.replace("create security", "tmsh create /security"),
    ] {
        invalid_inventory(&check(BASE, &script, Some(DELETE)), "candidate");
        for execution in ["atomic", "sequential"] {
            let q = json!({"operation":"recovery","execution":execution,"target":TARGET,"base":BASE,"change":script,"strict":true});
            invalid_inventory(&dispatch(&q, 1800000000), "candidate");
        }
    }
}
