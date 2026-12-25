use bigip_offline::verify_config;

const BASE: &str = "sys global-settings { hostname lab.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
const NODE: &str = "ltm node /Common/nodeA { address 192.0.2.57 }\n";

fn check(base: &str, change: &str, code: &str, blocked: bool) {
    let r = verify_config("merge", base, change, "", "17.5.1.6", 0, None, true);
    assert_eq!(
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == code && f["level"] == "FAIL" && f["scope"].is_string()),
        blocked,
        "{change} {}",
        r["findings"]
    );
    if blocked {
        assert_eq!(r["status"], "FAIL");
        assert_eq!(r["rollback_gate"]["verified"], false);
        assert_eq!(r["change_report"]["decision"], "BLOCK");
    }
}

#[test]
fn weighted_pools_require_the_limit_at_the_correct_level() {
    for (mode, code) in [
        ("node", "WEIGHTED_NODE_LIMIT"),
        ("member", "WEIGHTED_MEMBER_LIMIT"),
    ] {
        let pool=format!("{NODE}ltm pool /Common/web {{ load-balancing-mode weighted-least-connections-{mode} members {{ /Common/nodeA:443 {{ address 192.0.2.57 }} }} }}\n");
        check(BASE, &pool, code, true);
        check(
            &BASE.replace("lab.invalid", "customer.example"),
            &pool,
            code,
            false,
        );
        let node = pool.replacen("192.0.2.57", "192.0.2.57 connection-limit 44", 1);
        check(BASE, &node, code, mode == "member");
        let member = pool.replace(":443 {", ":443 { connection-limit 44");
        check(BASE, &member, code, mode == "node");
    }
}

#[test]
fn missing_snat_settings_monitor_and_afm_formats_are_lab_only() {
    for (change, code) in [
        ("ltm snatpool /Common/outbound { }", "SNAT_EMPTY"),
        (
            "ltm snatpool /Common/outbound { members { 192.0.2.77%45 } }",
            "UNKNOWN_RD",
        ),
        (
            "ltm node /Common/health { address 192.0.2.14 monitor /Common/http }",
            "NODE_MEMBER_MONITOR",
        ),
        (
            "security firewall port-list /Common/ports { ports { 8443 } }",
            "AFM_PORT_LIST_FORMAT",
        ),
        (
            "security firewall address-list /Common/clients { addresses { 192.0.2.4/31 { } } }",
            "AFM_LIST_FORMAT",
        ),
    ] {
        check(BASE, change, code, true);
        check(&format!("{BASE}{NODE}"), change, code, false);
    }
    check(
        BASE,
        "security firewall port-list /Common/ports { ports { 8443 8080 } }",
        "AFM_PORT_LIST_FORMAT",
        false,
    );
    check(
        BASE,
        "ltm snatpool /Common/outbound { members { 192.0.2.77 } }",
        "SNAT_EMPTY",
        false,
    );
}
