use bigip_offline::{irule, run, verify_config};
use serde_json::Value;
use std::process::Command;

const BASE: &str = include_str!("../examples/bigip.conf");
const BATCH: &str = include_str!("../examples/switch.tmsh");
const TRAFFIC: &str = include_str!("../examples/traffic.tmsh");
const BACK: &str = include_str!("../examples/rollback.tmsh");
fn strict(mode: &str, base: &str, change: &str) -> Value {
    verify_config(mode, base, change, "", "", 0, None, true)
}
fn tx(change: &str) -> Value {
    run("transaction", BASE, change)
}
fn has(r: &Value, code: &str) {
    assert!(
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == code),
        "missing {code} in {r}"
    );
}
#[test]
fn inventory_counts_objects_once() {
    let r = run("inventory", BASE, "");
    assert_eq!(r["coverage"]["in_scope"], r["baseline_objects"]);
    assert_eq!(r["coverage"]["gap_count"], 2);
    assert_eq!(r["coverage"]["indexed_only"], 1);
    assert_eq!(r["coverage"]["by_kind"]["ltm rule"], 1);
}
#[test]
fn strict_uses_pre_and_post_dependencies() {
    let a = tx(BATCH);
    let b = strict("transaction", BASE, BATCH);
    assert_eq!(a["status"], "PASS");
    assert_eq!(a["coverage"], b["coverage"]);
    assert_eq!(b["status"], "REVIEW");
    has(&b, "STRICT_COVERAGE");
    assert_eq!(b["coverage"]["in_scope"], 7);
    assert_eq!(b["coverage"]["clear"], 6);
    assert_eq!(b["coverage"]["percent"], 85.7);
    assert_eq!(
        b["coverage"]["gaps"][0]["object"],
        "ltm rule /Common/request_log"
    );
    assert_eq!(b["generated_rollback"]["status"], "NOT_RUN");
    assert_eq!(b["rollback"]["matches_baseline"], true)
}
#[test]
fn strict_cli_blocks_file_output() {
    let path = std::env::temp_dir().join(format!("rc8-{}-discard.tmsh", std::process::id()));
    assert!(!path.exists());
    let result = Command::new(env!("CARGO_BIN_EXE_bigip-offline"))
        .args([
            "transaction",
            "examples/bigip.conf",
            "examples/switch.tmsh",
            "--strict",
            "--write-rollback",
        ])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let r: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(r["rollback_written"], false);
    assert!(!path.exists());
}
#[test]
fn manual_rollback_has_its_own_coverage() {
    let r = verify_config("transaction", BASE, BATCH, "", "", 0, Some(BACK), true);
    assert_eq!(r["manual_rollback"]["status"], "REVIEW");
    assert_eq!(r["manual_rollback"]["matches_baseline"], true);
    assert_eq!(r["manual_rollback"]["coverage"]["in_scope"], 7);
    let r = verify_config(
        "transaction",
        BASE,
        BATCH,
        "",
        "",
        0,
        Some("modify ltm virtual shop pool blue"),
        true,
    );
    assert_eq!(r["status"], "FAIL");
    has(&r, "ROLLBACK_INCOMPLETE");
}
#[test]
fn strict_avoids_unrelated_gaps() {
    let r = strict("transaction", BASE, "modify net vlan frontend tag 102");
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["coverage"]["in_scope"], 1);
    assert_eq!(r["coverage"]["percent"], 100.0);
    assert_eq!(strict("audit", BASE, "")["status"], "REVIEW");
}
#[test]
fn strict_catches_unknown_field_in_dependency_without_value() {
    let b="ltm pool /Common/p {\n mystery-option dont-print-me\n}\nltm virtual /Common/v { destination /Common/192.0.2.1:80 pool /Common/p }";
    let c = "ltm virtual /Common/v { disabled }";
    let normal = run("merge", b, c);
    assert_eq!(normal["forward_status"], "PASS");
    assert_eq!(normal["status"], "FAIL");
    let r = strict("merge", b, c);
    assert_eq!(r["status"], "REVIEW", "{r}");
    assert_eq!(
        r["coverage"]["gaps"][0]["fields_on_line"][0],
        "mystery-option"
    );
    assert!(!r.to_string().contains("dont-print-me"));
}
#[test]
fn compare_marks_removed_opaque_and_handles_noop() {
    let plain = "ltm node /Common/x { address 192.0.2.2 }";
    let b = format!("{plain}\nsys global-settings {{ hostname h }}");
    let r = strict("compare", &b, plain);
    assert_eq!(r["coverage"]["gaps"][0]["removed"], true);
    assert_eq!(
        strict("compare", &b, &b)["coverage"]["percent"],
        Value::Null
    )
}
#[test]
fn counts_are_independent_of_output_limit() {
    let b: String = (0..512)
        .map(|n| format!("ltm pool /Common/p{n} {{ unknown value }}\n"))
        .collect();
    let r = run("inventory", &b, "");
    assert_eq!(r["coverage"]["gap_count"], 512);
    assert_eq!(r["coverage"]["clear"], 0);
    assert_eq!(r["coverage"]["gaps"].as_array().unwrap().len(), 500);
    assert_eq!(r["coverage"]["truncated"], true);
}
#[test]
fn traffic_example() {
    let r = tx(TRAFFIC);
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["staged_count"], 3);
    assert_eq!(r["rollback"]["matches_baseline"], true);
    assert_eq!(r["coverage"]["clear"], 6);
}
#[test]
fn snat_origin_and_selection() {
    assert_eq!(
        tx("create ltm snat a automap origins add { 2001:db8::/64 192.0.2.0/28 }")["status"],
        "PASS"
    );
    has(
        &tx("create ltm snat a automap origins add { 2001:db8::/129 }"),
        "SNAT_ORIGIN",
    );
    has(
        &tx("create ltm snat a automap origins add { 192.0.2.1 } snatpool b"),
        "SNAT_SELECTION",
    );
    has(&tx("create ltm snat a automap"), "SNAT_ORIGINS");
}
#[test]
fn snat_members_replay() {
    let base = "ltm snatpool /Common/egress { members { 192.0.2.1 192.0.2.2 } }";
    let r=strict("transaction",base,"modify ltm snatpool egress members add { 192.0.2.3 }\nmodify ltm snatpool egress members delete { 192.0.2.1 }");
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["generated_rollback"]["status"], "PASS", "{r}");
    assert!(r["generated_rollback"]["script"]
        .as_str()
        .unwrap()
        .contains("replace-all-with"));
}
#[test]
fn snat_duplicate_and_bad_addresses() {
    has(
        &run(
            "audit",
            "ltm snatpool /Common/a { members { 192.0.2.1 192.0.2.1%0 } }",
            "",
        ),
        "SNAT_DUPLICATE",
    );
    has(
        &tx("create ltm snatpool a members add { 192.0.2.500 }"),
        "SNAT_ADDRESS",
    );
    has(
        &tx("create ltm snat-translation a address 192.0.2.3 tcp-idle-timeout bad"),
        "SNAT_TIMEOUT",
    );
}
#[test]
fn strict_preserves_errors_and_failures() {
    let r=strict("transaction",BASE,"create ltm snatpool a members add { 192.0.2.3 }\nmodify ltm virtual shop source-address-translation { type snat }");
    assert_eq!(r["status"], "FAIL");
    has(&r, "SNAT_POOL");
    assert_eq!(r["rollback"]["matches_baseline"], true);
    assert_eq!(
        strict("merge", BASE, "ltm pool /Common/p {")["status"],
        "ERROR"
    )
}
#[test]
fn persistence_attachments() {
    has(&tx("modify ltm virtual shop persist replace-all-with { cookie { default yes } source_addr { default yes } }"),"PERSIST_DEFAULT");
    has(
        &tx("modify ltm virtual shop fallback-persistence unknown"),
        "UNRESOLVED",
    );
    has(&tx("modify ltm virtual shop persist replace-all-with { source_addr { default yes } } fallback-persistence source_addr"),"PERSIST_FALLBACK");
}
#[test]
fn persistence_profiles() {
    assert_eq!(
        tx("create ltm persistence cookie test defaults-from cookie method insert secure enabled")
            ["status"],
        "PASS"
    );
    has(
        &tx("create ltm persistence source-addr test timeout -2"),
        "PERSIST_TIMEOUT",
    );
    has(
        &tx("create ltm persistence cookie test hash-offset bad"),
        "COOKIE_HASH_NUMBER",
    );
    has(&tx("create ltm virtual other destination 192.0.2.101:80 persist replace-all-with { cookie { default yes } }"),"COOKIE_HTTP");
}
#[test]
fn linked_profile_removal() {
    let b="ltm persistence source-addr /Common/p { timeout 300 }\nltm virtual /Common/v { destination /Common/192.0.2.1:80 persist { /Common/p { default yes } } }";
    let r = run("transaction", b, "delete ltm persistence source-addr p");
    has(&r, "REMOVED_DEPENDENCY");
    assert_eq!(r["coverage"]["in_scope"], 2)
}
#[test]
fn forwarding_and_drafts() {
    let r = tx("modify ltm virtual shop ip-forward translate-port enabled");
    has(&r, "FORWARD_TRANSLATION");
    has(&r, "FORWARD_POOL");
    let r = run(
        "merge",
        BASE,
        "ltm virtual /Common/shop { policies { /Common/Drafts/test { } } }",
    );
    has(&r, "POLICY_DRAFT");
    assert_eq!(r["status"], "FAIL");
}
#[test]
fn policy_entries() {
    let r=run("merge",BASE,"ltm policy /Common/p { rules { x { ordinal 0 actions { 0 { forward select pool /Common/blue } 0 { forward select pool } } } y { ordinal 0 conditions { 0 { http-uri values {} } } } } }");
    for code in [
        "POLICY_ORDINAL",
        "POLICY_ENTRY",
        "POLICY_EMPTY",
        "POLICY_VALUES",
        "POLICY_TARGET",
    ] {
        has(&r, code)
    }
}
#[test]
fn policy_forward_references() {
    let r=run("merge",BASE,"ltm policy /Common/p { rules { x { actions { 0 { forward select pool /Common/blue fallback-pool /Common/missing snatpool /Common/egress } } } } }");
    has(&r, "LTM_POLICY_SCOPE");
    has(&r, "UNRESOLVED");
    assert!(r["findings"]
        .to_string()
        .contains("ltm snatpool /Common/egress"));
    assert!(r["findings"]
        .to_string()
        .contains("ltm pool /Common/missing"));
    let r=tx("create ltm policy p rules replace-all-with { rule1 { actions { 0 { forward select nexthop 192.0.2.7 } } } }");
    has(&r, "POLICY_NEXTHOP");
}
#[test]
fn irule_static_literals() {
    let r=irule("when CLIENT_ACCEPTED {\n pool /Common/blue;pool /Common/red\n pool {/Common/braced}\n if {[active_members -list /Common/fresh]} { snatpool /Common/out }\n SSL::profile /Common/serverssl\n set x [LB::status pool /Common/legacy]\n}",BASE);
    for name in [
        "ltm pool /Common/blue",
        "ltm pool /Common/red",
        "ltm pool /Common/braced",
        "ltm pool /Common/fresh",
        "ltm snatpool /Common/out",
        "ltm profile server-ssl /Common/serverssl",
        "ltm pool /Common/legacy",
    ] {
        assert!(
            r["references"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == name),
            "{name} in {r}"
        );
    }
    assert_eq!(r["compiled"], false);
    has(&r, "IRULE_STATIC");
}
#[test]
fn irule_class_commands() {
    let r=irule("when HTTP_REQUEST { if { [class exists /Common/ips] } { set p [class lookup [IP::client_addr] /Common/map] }\n pool $p }","ltm data-group external /Common/ips { }");
    assert!(r["references"].to_string().contains("external /Common/ips"));
    assert!(r["references"].to_string().contains("internal /Common/map"));
    has(&r, "IRULE_DYNAMIC");
}

#[test]
fn explicit_persistence_undo_replays() {
    let r = tx(TRAFFIC);
    assert_eq!(r["generated_rollback"]["status"], "PASS", "{r}");
    let back = r["generated_rollback"]["script"].as_str().unwrap();
    assert!(back.contains("persist none"));
    let report = verify_config("transaction", BASE, TRAFFIC, "", "", 0, Some(back), false);
    assert_eq!(report["manual_rollback"]["matches_baseline"], true);
    let no_default = BASE.replace("persist none", "");
    let r = run("transaction", &no_default, TRAFFIC);
    assert_eq!(r["generated_rollback"]["status"], "UNAVAILABLE");
}
#[test]
fn named_translation_and_route_domain() {
    let b="ltm snat-translation /Common/out { address 192.0.2.10 } ltm snatpool /Common/p { members { 192.0.2.10 } }";
    has(
        &run("transaction", b, "delete ltm snat-translation out"),
        "SNAT_TRANSLATION_CHANGED",
    );
    has(
        &tx("create ltm snat a automap origins add { 192.0.2.1%9/32 }"),
        "UNKNOWN_RD",
    );
}
#[test]
fn nested_class_key() {
    let r = irule(
        "when HTTP_REQUEST { set name [class lookup [string tolower [HTTP::host]] /Common/map] }",
        "",
    );
    assert!(
        r["references"].to_string().contains("internal /Common/map"),
        "{r}"
    )
}
#[test]
fn overwritten_missing_targets_remain_visible() {
    for change in [
 "modify ltm virtual shop persist replace-all-with { missing { default yes } }\nmodify ltm virtual shop persist none",
 "modify ltm virtual shop source-address-translation { type snat pool missing }\nmodify ltm virtual shop source-address-translation { type automap }",
 "modify ltm virtual shop fallback-persistence missing\nmodify ltm virtual shop fallback-persistence none"]{
 let r=tx(change);has(&r,"INTERMEDIATE_REFERENCE");assert_eq!(r["status"],"REVIEW");assert_eq!(r["rollback"]["matches_baseline"],true)
 }
    let r=tx("modify ltm virtual shop persist replace-all-with { source_addr { default yes } }\nmodify ltm virtual shop persist none");
    assert_eq!(r["status"], "PASS", "{r}")
}
