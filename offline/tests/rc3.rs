use bigip_offline::{analyze, run};
use serde_json::Value;
const BASE: &str = include_str!("../examples/bigip.conf");
const NET: &str = include_str!("../examples/bigip_base.conf");
fn review(c: &str) -> Value {
    analyze("merge", BASE, c, NET, "", 1_798_000_000)
}
fn contains(r: &Value, code: &str) -> bool {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["code"] == code)
}
fn expect(r: &Value, code: &str) {
    assert!(contains(r, code), "{code} missing from {r}");
    assert_eq!(r["native_verified"], false)
}
fn pass(r: &Value) {
    // These checks exercise the forward validators. An unsupported inverse must block release.
    if r["rollback_gate"]["status"] == "BLOCKED" {
        assert_eq!(r["forward_status"], "PASS", "{r}");
        assert_eq!(r["generated_rollback"]["status"], "UNAVAILABLE", "{r}");
        assert_eq!(r["status"], "FAIL");
        assert!(r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "ROLLBACK_REQUIRED"));
    } else {
        assert_eq!(r["status"], "PASS", "{r}");
    }
}
#[test]
fn added_files() {
    let r = review(include_str!("../examples/extended.conf"));
    pass(&r);
    assert_eq!(r["network_objects"], 2);
    assert_eq!(r["affected"][0], "ltm virtual /Common/shop")
}
#[test]
fn errors() {
    let r = review(include_str!("../examples/extended-errors.conf"));
    for c in [
        "CHAIN_PAIR",
        "DUPLICATE_RD",
        "VLAN_TAG",
        "IRULE_PRIORITY",
        "MONITOR_REVERSE",
        "ASM_PARENT",
        "UNRESOLVED",
    ] {
        expect(&r, c)
    }
}
#[test]
fn net_companion_kept() {
    let r = analyze("compare", BASE, BASE, NET, "", 0);
    pass(&r);
    assert_eq!(r["result_objects"], 9);
    assert_eq!(r["changes"].as_array().unwrap().len(), 0)
}
#[test]
fn net_dup() {
    assert_eq!(
        analyze("merge", BASE, "net vlan /Common/x { tag 30 }", BASE, "", 0)["status"],
        "ERROR"
    )
}
#[test]
fn net_duplicate_in_candidate() {
    assert_eq!(analyze("compare", BASE, NET, NET, "", 0)["status"], "ERROR")
}
#[test]
fn rdomain_known() {
    pass(&review(
        "ltm virtual /Common/v { destination /Common/2001:db8::1%3.443 }",
    ))
}
#[test]
fn rd_required() {
    expect(
        &review("net route-domain /Common/new { strict enabled }"),
        "RD_ID",
    )
}
#[test]
fn rd_id() {
    expect(
        &review("net route-domain /Common/apps { id 4 }"),
        "RD_IMMUTABLE",
    )
}
#[test]
fn rd_cycle() {
    expect(&review("net route-domain /Common/apps { parent /Common/new } net route-domain /Common/new { id 4 parent /Common/apps }"),"DEPENDENCY_CYCLE")
}
#[test]
fn vlan_reference() {
    expect(
        &review("net route-domain /Common/b { id 5 vlans { /Common/no_vlan } }"),
        "UNRESOLVED",
    )
}
#[test]
fn vlan_wire() {
    let r = review("net vlan /Common/virtualwire { tag 4096 }");
    expect(&r, "VIRTUAL_WIRE");
    assert_eq!(r["status"], "REVIEW")
}
#[test]
fn vlan_ranges() {
    for n in [0, 4095, 4097] {
        expect(
            &review(&format!("net vlan /Common/x {{ tag {n} }}")),
            "VLAN_TAG",
        )
    }
    for n in [1, 4094] {
        pass(&review(&format!("net vlan /Common/x {{ tag {n} }}")))
    }
}
#[test]
fn iface() {
    expect(
        &review("net vlan /Common/test { interfaces { 1.1 { tagged untagged } } }"),
        "TAG_MODE",
    )
}
#[test]
fn self_ip() {
    pass(&review(
        "net self /Common/internal { address 192.0.2.1%3/24 vlan /Common/backend }",
    ));
    expect(
        &review("net self /Common/internal { address 192.0.2.1%3/50 vlan /Common/backend }"),
        "SELF_ADDRESS",
    )
}
#[test]
fn asm_no_virtual() {
    pass(&review(
        "asm policy /Common/no_vs { inactive policy-type security blocking-mode enabled }",
    ))
}
#[test]
fn asm_both() {
    expect(
        &review("asm policy /Common/a { active inactive }"),
        "ASM_STATE",
    )
}
#[test]
fn asm_parent() {
    pass(&review("asm policy /Common/p { inactive policy-type parent } asm policy /Common/k { inactive policy-type security parent-policy /Common/p }"))
}
#[test]
fn asm_create_only() {
    expect(
        &run(
            "merge",
            "asm policy /Common/a { inactive policy-type security }",
            "asm policy /Common/a { policy-type parent }",
        ),
        "ASM_CREATE_ONLY",
    )
}
#[test]
fn asm_reset() {
    let r = run(
        "merge",
        "asm policy /Common/a { inactive encoding utf-8 blocking-mode enabled }",
        "asm policy /Common/a { active encoding auto-detect blocking-mode disabled }",
    );
    expect(&r, "ASM_RESET");
    expect(&r, "ASM_BLOCKING");
    assert!(!contains(&r, "ASM_STATE"))
}
const BIND:&str="asm policy /Common/w { active } ltm policy /Common/binding { controls { asm } rules { all { actions { 0 { asm enable policy /Common/w } } } } } ltm virtual /Common/v { destination 192.0.2.3:443 policies { /Common/binding { } } }";
#[test]
fn asm_dependents() {
    let r = run("merge", BIND, "asm policy /Common/w { inactive }");
    expect(&r, "ASM_ASSOCIATION");
    assert_eq!(r["affected"].as_array().unwrap().len(), 2)
}
#[test]
fn asm_missing() {
    expect(
        &run(
            "compare",
            BIND,
            &BIND.replace("asm policy /Common/w { active }", ""),
        ),
        "REMOVED_DEPENDENCY",
    )
}
#[test]
fn mon_expr() {
    expect(
        &review("ltm pool /Common/blue { monitor min 3 { /Common/http /Common/tcp } }"),
        "MONITOR_QUORUM",
    );
    pass(&review(
        "ltm pool /Common/blue { monitor /Common/http and /Common/tcp }",
    ))
}
#[test]
fn mon_refs() {
    expect(
        &review("ltm monitor https /Common/test { ssl-profile /Common/clientssl }"),
        "UNRESOLVED",
    )
}
#[test]
fn mon_time() {
    expect(
        &review("ltm monitor http /Common/a { interval 5 timeout 2 }"),
        "MONITOR_TIMING",
    )
}
#[test]
fn mon_cycle() {
    expect(&review("ltm monitor http /Common/a { defaults-from /Common/b } ltm monitor http /Common/b { defaults-from /Common/a }"),"DEPENDENCY_CYCLE")
}
#[test]
fn mon_missing_recv() {
    expect(
        &review("ltm monitor http /Common/h { recv none recv-disable \"down\" }"),
        "MONITOR_RECV",
    )
}
#[test]
fn mon_deprecated() {
    expect(
        &review("ltm monitor https /Common/a { cipherlist DEFAULT }"),
        "VERSION_MONITOR",
    )
}
#[test]
fn irule_computed() {
    expect(
        &review("ltm rule /Common/x { when HTTP_REQUEST { pool $dynamic } }"),
        "IRULE_DYNAMIC",
    )
}
#[test]
fn irule_priority() {
    for n in [0, 1001] {
        expect(
            &review(&format!(
                "ltm rule /Common/x {{ when HTTP_REQUEST priority {n} {{ return }} }}"
            )),
            "IRULE_PRIORITY",
        )
    }
}
#[test]
fn irule_literal() {
    let r = review("ltm rule /Common/x { when HTTP_REQUEST { pool /Common/blue } }");
    expect(&r, "IRULE_STATIC");
    assert!(!contains(&r, "UNRESOLVED"))
}
#[test]
fn irule_deletion() {
    let a = "ltm rule /Common/r { when HTTP_REQUEST { pool /Common/p } }";
    expect(
        &run("compare", &format!("{a} ltm pool /Common/p {{ }}"), a),
        "REMOVED_DEPENDENCY",
    )
}
#[test]
fn empty_key() {
    expect(&review("ltm profile client-ssl /Common/t { cert-key-chain { x { cert /Common/a.crt key none } } }"),"CHAIN_PAIR")
}
#[test]
fn ssl_context() {
    expect(&review("ltm virtual /Common/new { destination /Common/192.0.2.11:80 profiles { /Common/clientssl { context serverside } } }"),"SSL_CONTEXT")
}
const CERTS:&str="sys file ssl-cert /Common/a.crt { expiration-date 1798000000 } sys file ssl-key /Common/a.key { }";
const PROFILE:&str="ltm profile client-ssl /Common/c { defaults-from /Common/clientssl cert-key-chain { x { cert /Common/a.crt key /Common/a.key passphrase never_log_value } } }";
#[test]
fn expiry() {
    let r = analyze("merge", CERTS, PROFILE, "", "", 1798000001);
    expect(&r, "CERT_EXPIRED");
    assert!(!r.to_string().contains("never_log_value"));
    expect(
        &analyze("merge", CERTS, PROFILE, "", "", 1797999000),
        "CERT_EXPIRING",
    );
    pass(&analyze("merge", CERTS, PROFILE, "", "", 1700000000))
}
#[test]
fn cert_chain_impact() {
    let b=format!("{CERTS} {PROFILE} ltm virtual /Common/v {{ destination 192.0.2.1:443 profiles {{ /Common/c {{ context clientside }} }} }}");
    let r = run(
        "merge",
        &b,
        "sys file ssl-cert /Common/a.crt { expiration-date 1000 }",
    );
    expect(&r, "CERT_EXPIRED");
    assert_eq!(r["affected"].as_array().unwrap().len(), 2)
}
#[test]
fn wrong_type() {
    expect(
        &review("ltm profile client-ssl /Common/x { defaults-from /Common/serverssl }"),
        "UNRESOLVED",
    )
}
#[test]
fn target() {
    let c = include_str!("../examples/version.conf");
    let r = analyze("merge", BASE, c, "", "17.5.0", 0);
    expect(&r, "VERSION_GROUP");
    assert_eq!(r["target_source"], "override");
    pass(&review(c));
    expect(&run("merge", CERTS, c), "VERSION_UNKNOWN")
}
#[test]
fn invalid_version() {
    assert_eq!(
        analyze("audit", BASE, "", "", "17.bad", 0)["status"],
        "ERROR"
    )
}
#[test]
fn version_unchanged() {
    let c = include_str!("../examples/version.conf");
    expect(&analyze("compare", c, c, "", "17.1.0", 0), "VERSION_GROUP")
}
#[test]
fn existing_profile_attachment() {
    let b = format!("{CERTS} {PROFILE}");
    let r=analyze("merge",&b,"ltm virtual /Common/new { destination /Common/192.0.2.23:443 profiles { /Common/c { context clientside } } }","","",1_799_000_000);
    expect(&r, "CERT_EXPIRED");
}
#[test]
fn explicit_dependency_path() {
    let r = review("ltm node /Common/app01 { connection-limit 200 }");
    assert_eq!(
        r["affected_via"]["ltm virtual /Common/shop"],
        "ltm pool /Common/blue"
    );
    assert_eq!(
        r["affected_via"]["ltm pool /Common/blue"],
        "ltm node /Common/app01"
    );
}
#[test]
fn version_byte_order_mark() {
    let b = format!("\u{feff}{BASE}");
    let r = run("merge", &b, include_str!("../examples/version.conf"));
    pass(&r);
    assert_eq!(r["target_version"], "17.5.1.6");
}
