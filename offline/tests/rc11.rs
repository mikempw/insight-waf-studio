use bigip_offline::{run, verify_config};
use serde_json::{json, Value};

const BASE: &str = include_str!("../examples/map.conf");
const TX: &str = include_str!("../examples/map.tmsh");
const BACK: &str = include_str!("../examples/map-rollback.tmsh");
const NODE: &str = "ltm node /Common/core01";
const ACC: &str = "ltm virtual /Common/accounts";
fn index(m: &Value, k: &str) -> usize {
    m["objects"]
        .as_array()
        .unwrap()
        .iter()
        .position(|v| v == k)
        .unwrap()
}
fn change<'a>(m: &'a Value, k: &str) -> &'a Value {
    let i = index(m, k);
    m["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == i)
        .unwrap()
}
fn tx(s: &str) -> Value {
    run("transaction", BASE, s)["dependency_map"].take()
}

#[test]
fn baseline_inventory_and_audit_agree() {
    let m = run("inventory", BASE, "")["dependency_map"].take();
    assert_eq!(m, run("audit", BASE, "")["dependency_map"]);
    assert_eq!(m["status"], "BASELINE");
    assert!(m["after"].is_null());
    assert_eq!(m["before"]["virtual_count"], 4);
    assert_eq!(m["before"]["application_count"], 3);
    assert_eq!(m["before"]["shared_count"], 3);
    assert_eq!(m["before"]["cross_application_count"], 1);
    assert_eq!(m["before"]["link_count"], 9);
}
#[test]
fn proposed_counts_are_distinct_across_edits() {
    let m = tx(TX);
    assert_eq!(m["status"], "COMPARED");
    assert_eq!(m["direct"], 1);
    assert_eq!(m["indirect"], 2);
    assert_eq!(m["application_count"], 2);
    assert_eq!(m["virtual_count"], 3);
    assert_eq!(m["after"]["shared_count"], 3);
    assert_eq!(m["after"]["cross_application_count"], 0);
    let c = change(&m, NODE);
    assert_eq!(c["before"]["virtuals"].as_array().unwrap().len(), 3);
    assert_eq!(c["after"]["virtuals"].as_array().unwrap().len(), 2);
    assert_eq!(c["after"]["applications"].as_array().unwrap().len(), 1);
    assert_eq!(change(&m, ACC)["virtual_count"], 1);
}
#[test]
fn every_example_path_follows_real_edges() {
    let m = tx(TX);
    for c in m["changes"].as_array().unwrap() {
        for s in ["before", "after"] {
            let path = c[s]["example_path"].as_array().unwrap();
            assert_eq!(path.first(), Some(&c["id"]));
            assert!(c[s]["virtuals"]
                .as_array()
                .unwrap()
                .contains(path.last().unwrap()));
            for pair in path.windows(2) {
                assert!(m[s]["dependencies"][pair[1].as_u64().unwrap() as usize]
                    .as_array()
                    .unwrap()
                    .contains(&pair[0]));
            }
        }
    }
}
#[test]
fn rollback_does_not_replace_proposed_graph() {
    let r = verify_config("transaction", BASE, TX, "", "", 0, Some(BACK), false);
    assert_eq!(r["status"], "PASS");
    assert_eq!(r["manual_rollback"]["matches_baseline"], true);
    assert_eq!(r["dependency_map"], tx(TX));
    assert_eq!(r["rollback"]["matches_baseline"], true);
}
#[test]
fn grouping_is_independent_of_strict_coverage() {
    let r = verify_config("transaction", BASE, TX, "", "", 0, Some(BACK), true);
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["dependency_map"], tx(TX));
}
#[test]
fn invalid_or_absent_service_does_not_group() {
    for name in ["none", "shop", "/Bad/../shop", "/Common/"] {
        let s = BASE.replace("/Common/shop.app/shop", name);
        assert_eq!(
            run("inventory", &s, "")["dependency_map"]["before"]["application_count"],
            4,
            "{name}"
        );
    }
}
#[test]
fn distinct_partitions_have_distinct_applications() {
    let base="ltm virtual /Blue/v { destination /Blue/192.0.2.3:80 }\nltm virtual /Green/v { destination /Green/192.0.2.4:80 }";
    let m = run("inventory", base, "")["dependency_map"].take();
    assert_eq!(
        m["applications"],
        json!(["ltm virtual /Blue/v", "ltm virtual /Green/v"])
    );
}
#[test]
fn service_reassignment_preserves_old_and_new_owner() {
    let next = BASE.replacen("/Common/shop.app/shop", "/Common/new.app/new", 1);
    let m = run("compare", BASE, &next)["dependency_map"].take();
    assert_eq!(m["virtual_count"], 1);
    assert_eq!(m["application_count"], 2);
    assert_eq!(m["after"]["application_count"], 4);
}
#[test]
fn pool_change_does_not_leak_to_siblings() {
    let m = tx("modify ltm pool storefront description updated");
    assert_eq!(m["virtual_count"], 2);
    assert_eq!(m["application_count"], 1);
    assert_eq!(m["direct"], 0);
    assert!(!m["affected_virtuals"]
        .as_array()
        .unwrap()
        .contains(&json!(index(&m, ACC))));
}
#[test]
fn removed_objects_are_retained_only_before() {
    let next = "ltm node /Common/core02 { address 192.0.2.11 }";
    let m = run("compare", BASE, next)["dependency_map"].take();
    let c = change(&m, NODE);
    assert_eq!(c["action"], "delete");
    assert_eq!(c["virtual_count"], 3);
    assert_eq!(c["after"]["virtuals"], json!([]));
    assert!(m["after"]["dependencies"][index(&m, NODE)].is_null());
    assert_eq!(m["before"]["dependencies"][index(&m, NODE)], json!([]));
}
#[test]
fn new_pool_reaches_existing_virtual_only_after() {
    let s="ltm pool /Common/other { monitor /Common/http }\nltm virtual /Common/accounts { pool /Common/other }";
    let m = run("merge", BASE, s)["dependency_map"].take();
    let k = "ltm pool /Common/other";
    let c = change(&m, k);
    assert_eq!(c["action"], "create");
    assert!(m["before"]["dependencies"][index(&m, k)].is_null());
    assert_eq!(c["before"]["virtuals"], json!([]));
    assert_eq!(c["after"]["virtuals"], json!([index(&m, ACC)]));
}
#[test]
fn unreferenced_edit_has_zero_consumers() {
    let m = tx("modify ltm node accounts01 connection-limit 100");
    assert_eq!(m["changes"].as_array().unwrap().len(), 1);
    assert_eq!(m["application_count"], 0);
    assert_eq!(m["virtual_count"], 0);
}
#[test]
fn reverted_transaction_has_no_net_impact() {
    let m = tx(&format!("{TX}\n{BACK}"));
    assert_eq!(m["changes"], json!([]));
    assert_eq!(m["before"], m["after"]);
    assert_eq!(m["virtual_count"], 0);
}
#[test]
fn no_op_complete_file_has_no_roots() {
    let m = run("compare", BASE, BASE)["dependency_map"].take();
    assert_eq!(m["changes"], json!([]));
    assert_eq!(m["before"], m["after"]);
}
#[test]
fn incomplete_batches_have_no_patch_map() {
    for s in [
        format!("create cli transaction\n{TX}delete cli transaction"),
        format!("{TX}modify ltm pool missing description test"),
        format!("create cli transaction\n{TX}"),
    ] {
        let m = tx(&s);
        assert_eq!(m["status"], "NOT_RUN", "{s}");
        assert!(m.get("after").is_none());
    }
}
#[test]
fn external_targets_never_fabricate_local_objects() {
    let m = tx("modify ltm virtual accounts pool nonexistent");
    assert_eq!(m["after"]["dependencies"][index(&m, ACC)], json!([]));
    assert!(m["after"]["external_links"].as_u64().unwrap() > 0);
    assert!(!m["objects"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().unwrap().ends_with("/nonexistent")));
}
#[test]
fn network_file_supplies_local_dependencies() {
    let base="ltm virtual /Common/edge { destination /Common/192.0.2.5:80 vlans { /Common/outside } vlans-enabled }";
    let net = "net vlan /Common/outside { tag 101 }";
    let m = verify_config("inventory", base, "", net, "", 0, None, false)["dependency_map"].take();
    assert_eq!(
        m["before"]["dependencies"][index(&m, "ltm virtual /Common/edge")],
        json!([index(&m, "net vlan /Common/outside")])
    );
}
#[test]
fn diamond_is_counted_once() {
    let base="ltm monitor http /Common/top { defaults-from /Common/http }\nltm monitor http /Common/a { defaults-from /Common/top }\nltm monitor http /Common/b { defaults-from /Common/top }\nltm pool /Common/p { monitor /Common/a and /Common/b }\nltm virtual /Common/v { destination /Common/192.0.2.3:80 pool /Common/p }";
    let m = run(
        "merge",
        base,
        "ltm monitor http /Common/top { interval 10 }",
    )["dependency_map"]
        .take();
    assert_eq!(m["before"]["link_count"], 5);
    assert_eq!(m["before"]["shared_count"], 0);
    assert_eq!(m["application_count"], 1);
    assert_eq!(
        m["changes"][0]["before"]["virtuals"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}
#[test]
fn cyclic_references_terminate_and_remain_diagnostic() {
    let base="ltm monitor http /Common/a { defaults-from /Common/b }\nltm monitor http /Common/b { defaults-from /Common/a }\nltm pool /Common/p { monitor /Common/a }\nltm virtual /Common/v { destination /Common/192.0.2.3:80 pool /Common/p }";
    let r = run("merge", base, "ltm monitor http /Common/b { interval 10 }");
    assert_eq!(r["status"], "FAIL");
    let m = &r["dependency_map"];
    assert_eq!(m["before"]["link_count"], 4);
    assert_eq!(m["virtual_count"], 1);
    assert_eq!(
        m["changes"][0]["before"]["example_path"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
}
#[test]
fn map_contains_names_but_excludes_body_text() {
    let m = tx("modify ltm pool storefront description never_print_me");
    let text = m.to_string();
    assert!(text.contains("storefront"));
    assert!(!text.contains("never_print_me"));
    assert!(!text.contains("192.0.2.10"));
}

#[test]
fn fan_out_limit_suppresses_partial_counts() {
    use std::fmt::Write;
    let mut base = String::new();
    let mut delta = String::new();
    let mut members = String::new();
    for i in 0..500 {
        writeln!(
            base,
            "ltm node /Common/n{i} {{ address 10.0.{}.{} }}",
            i / 250,
            i % 250 + 1
        )
        .unwrap();
        writeln!(delta, "ltm node /Common/n{i} {{ connection-limit 100 }}").unwrap();
        write!(members, " /Common/n{i}:8080 {{ }}").unwrap();
    }
    writeln!(
        base,
        "ltm pool /Common/shared {{ members {{ {members} }} }}"
    )
    .unwrap();
    for i in 0..501 {
        writeln!(
            base,
            "ltm virtual /Common/v{i} {{ destination /Common/10.1.{}.{}:80 pool /Common/shared }}",
            i / 250,
            i % 250 + 1
        )
        .unwrap();
    }
    let m = run("merge", &base, &delta)["dependency_map"].take();
    assert_eq!(m["status"], "LIMIT");
    assert!(m["reason"].as_str().unwrap().contains("250,000"));
    assert!(m.get("affected_virtuals").is_none());
}
