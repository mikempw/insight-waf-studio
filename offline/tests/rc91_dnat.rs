//! Static destination projection and exact inverse checks. No live sessions.
use bigip_offline::verify_with_flow;
use serde_json::{json, Value};

const BOTH: &str = "translate-address enabled translate-port enabled";
const OFF: &str = "translate-address disabled translate-port disabled";
const MODIFY: &str = "modify ltm virtual /Common/shop ";
fn export(port: u16, flags: &str) -> String {
    let tls = if port == 443 {
        " /Common/clientssl { context clientside }"
    } else {
        ""
    };
    format!("sys provision ltm {{ level nominal }}
ltm node /Common/catalog_a {{ address 192.0.2.45 }}
ltm node /Common/catalog_b {{ address 192.0.2.46 }}
ltm pool /Common/origin {{ members {{ /Common/catalog_a:9080 {{ priority-group 3 }} /Common/catalog_b:9080 {{ priority-group 1 }} }} monitor /Common/http min-active-members 1 }}
ltm virtual /Common/shop {{ destination /Common/198.51.100.8:{port} ip-protocol tcp pool /Common/origin profiles {{ /Common/tcp {{ context all }} /Common/http {{ context all }}{tls} }} source-address-translation {{ type automap }} {flags} }}
")
}
fn run(base: &str, commands: &str, inverse: Option<&str>) -> Value {
    let port = if base.contains(".8:443 ") { 443 } else { 80 };
    let req =
        json!({"source":"192.0.2.220","destination":"198.51.100.8","port":port,"protocol":"tcp"});
    verify_with_flow(
        "transaction",
        base,
        commands,
        "",
        "17.5.1.6",
        0,
        inverse,
        true,
        Some(&req.to_string()),
    )
}
#[test]
fn toggles_show_configured_and_effective_destinations_for_each_candidate() {
    for port in [80, 443] {
        for (old, edit, undo, a, p) in [
            (
                BOTH,
                "translate-address disabled",
                "translate-address enabled",
                false,
                true,
            ),
            (
                BOTH,
                "translate-port disabled",
                "translate-port enabled",
                true,
                false,
            ),
            (BOTH, OFF, BOTH, false, false),
            (OFF, BOTH, OFF, true, true),
        ] {
            let base = export(port, old);
            let command = format!("{MODIFY}{edit}");
            let undo = format!("{MODIFY}{undo}\n");
            for supplied in [None, Some(undo.as_str())] {
                let r = run(&base, &command, supplied);
                assert_eq!(r["status"], "PASS", "{}", r["findings"]);
                assert_eq!(r["generated_rollback"]["script"], undo);
                assert_eq!(r["rollback_gate"]["verified"], true);
                assert_eq!(r["native_verified"], false);
                let f = &r["flow"];
                assert_eq!(f["status"], "CHANGED");
                assert_eq!(f["review"], true);
                assert_eq!(f["pool_changed"], false);
                assert_eq!(f["rollback"]["matches_modeled_path"], true);
                assert_eq!(f["before"]["dnat"], f["rollback"]["trace"]["dnat"]);
                assert!(f["changed_fields"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("dnat")));
                let t = &f["after"];
                let d = &t["dnat"];
                assert_eq!(d["status"], "CONFIGURED");
                assert_eq!(d["traffic_verified"], false);
                assert_eq!(d["native_verified"], false);
                assert_eq!(d["members"].as_array().unwrap().len(), 2);
                for (i, name, member_address) in [(0, "a", "192.0.2.45"), (1, "b", "192.0.2.46")] {
                    let m = &d["members"][i];
                    assert_eq!(m["member"], format!("/Common/catalog_{name}:9080"));
                    assert_eq!(m["configured_address"], member_address);
                    assert_eq!(m["configured_port"], 9080);
                    assert_eq!(
                        m["address"],
                        if a { member_address } else { "198.51.100.8" }
                    );
                    assert_eq!(m["port"], if p { 9080 } else { port });
                    assert_eq!(t["members"][i]["address"], m["address"]);
                    assert_eq!(t["members"][i]["port"], m["port"]);
                }
                for (field, on) in [("address", a), ("port", p)] {
                    let k = format!("translate-{field}");
                    assert_eq!(t[format!("translate_{field}")], on);
                    if edit.contains(&k) {
                        assert_eq!(
                            r["changes"][0]["routing"][&k]["after"],
                            if on { "enabled" } else { "disabled" }
                        );
                        assert_eq!(
                            r["changes"][0]["routing"][&k]["before"],
                            if on { "disabled" } else { "enabled" }
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn changing_one_prior_flag_cannot_restore_a_two_flag_edit() {
    let base = export(443, BOTH);
    let edit = format!("{MODIFY}translate-port disabled\n{MODIFY}translate-address disabled");
    let good = run(&base, &edit, None);
    assert_eq!(
        good["generated_rollback"]["script"],
        format!("{MODIFY}{BOTH}\n")
    );
    for incomplete in ["translate-address enabled", "translate-port enabled", OFF] {
        let r = run(&base, &edit, Some(&format!("{MODIFY}{incomplete}")));
        assert_eq!(r["status"], "FAIL");
        assert_eq!(r["manual_rollback"]["matches_baseline"], false);
        assert_eq!(r["rollback_gate"]["verified"], false);
        assert_eq!(r["flow"]["rollback"]["matches_modeled_path"], false);
    }
}

#[test]
fn implicit_does_not_equal_an_explicit_enabled_baseline() {
    for prior in ["", "translate-address enabled", "translate-port enabled"] {
        let base = export(80, prior);
        let reverse = format!("{MODIFY}{BOTH}");
        for undo in [None, Some(reverse.as_str())] {
            let r = run(&base, &format!("{MODIFY}{OFF}"), undo);
            assert_eq!(r["forward_status"], "PASS");
            assert_eq!(r["status"], "FAIL");
            assert_eq!(r["rollback_gate"]["verified"], false);
            if undo.is_none() {
                assert!(r["generated_rollback"]["reason"]
                    .as_str()
                    .unwrap()
                    .contains("explicit original values"));
            }
            if undo.is_some() {
                assert_eq!(r["manual_rollback"]["matches_baseline"], false);
                assert_eq!(r["flow"]["rollback"]["matches_modeled_path"], false);
            }
            let before = &r["flow"]["before"];
            if prior.is_empty() {
                assert!(before.get("dnat").is_none())
            } else {
                let key = if prior.contains("address") {
                    "port_mode"
                } else {
                    "address_mode"
                };
                assert_eq!(before["dnat"][key], "IMPLICIT");
            }
        }
    }
}

#[test]
fn uncertain_or_malformed_settings_never_supply_an_endpoint_or_an_inverse() {
    for flag in ["address", "port"] {
        let key = format!("translate-{flag}");
        let base = export(80, &format!("{key} bad_token"));
        let edit = format!("{MODIFY}{key} enabled");
        let r = run(&base, &edit, None);
        let t = &r["flow"]["before"];
        assert_eq!(t["dnat"]["status"], "UNRESOLVED");
        assert_eq!(t["dnat"]["members"], json!([]));
        assert!(t[format!("translate_{flag}")].is_null());
        assert!(t["members"][0][flag].is_null());
        assert_eq!(r["rollback_gate"]["verified"], false);
        assert!(!r["generated_rollback"].to_string().contains("bad_token"));
        assert!(!r["changes"].to_string().contains("bad_token"));
        let no_flow = bigip_offline::verify_config(
            "transaction",
            &base,
            &edit,
            "",
            "17.5.1.6",
            0,
            None,
            true,
        );
        assert_ne!(no_flow["status"], "PASS");
        assert!(!no_flow["generated_rollback"]
            .to_string()
            .contains("bad_token"));
    }
    let base = export(80, BOTH).replace("192.0.2.46", "2001:db8::4");
    let r = run(&base, &format!("{MODIFY}{OFF}"), None);
    let d = &r["flow"]["after"]["dnat"];
    assert_eq!(d["status"], "UNRESOLVED");
    assert_eq!(d["members"], json!([]));
}

#[test]
fn invalid_toggle_cannot_be_hidden_by_later_repair_in_either_direction() {
    for port in [80, 443] {
        let base = export(port, BOTH);
        for flag in ["address", "port"] {
            let toggle = format!("{MODIFY}translate-{flag}");
            let good = format!("{toggle} disabled");
            for (bad, code) in [
                (format!("{toggle} broken"), "VIRTUAL_OPTION_SYNTAX"),
                (
                    format!("{toggle} broken\n{toggle} enabled"),
                    "VIRTUAL_OPTION_SYNTAX",
                ),
                (
                    format!("{toggle} disabled translate-{flag} enabled"),
                    "TRANSACTION",
                ),
            ] {
                for r in [run(&base, &bad, None), run(&base, &good, Some(&bad))] {
                    assert_eq!(r["status"], "FAIL", "{bad} {}", r["findings"]);
                    assert_eq!(r["rollback_gate"]["verified"], false);
                    assert!(
                        r["findings"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|f| f["code"] == code && f["line"] == 1),
                        "{}",
                        r["findings"]
                    );
                }
            }
        }
    }
}
