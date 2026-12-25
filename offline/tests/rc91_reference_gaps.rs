//! Synthetic names exercise the boundaries of paired empty-inventory findings.
use bigip_offline::verify_config;
use serde_json::Value;

const TARGET: &str = "17.5.1.6";
fn inventory(module: &str) -> String {
    format!("sys global-settings {{ hostname inventory.example.invalid }}\nsys provision {module} {{ level nominal }}\nsys provision ltm {{ level nominal }}\n")
}
fn check(base: &str, change: &str, target: &str) -> Value {
    verify_config("merge", base, change, "", target, 0, None, true)
}
fn promoted(tx: &Value, code: &str) -> bool {
    tx["findings"].as_array().unwrap().iter().any(|f| {
        f["code"] == code
            && f["level"] == "FAIL"
            && f["scope"]
                .as_str()
                .is_some_and(|s| s.starts_with("Modeled empty lab inventory only."))
    })
}
fn rejected(code: &str, change: &str) {
    for module in ["asm", "apm"] {
        let base = inventory(module);
        let tx = check(&base, change, TARGET);
        assert!(promoted(&tx, code), "{code} {:?}", tx["findings"]);
        assert_eq!(tx["status"], "FAIL");
        assert_eq!(tx["native_verified"], false);
        assert_eq!(tx["rollback_gate"]["verified"], false);
        assert!(!promoted(&check(&base, change, "17.5.1.5"), code));
        let export = base + "ltm node /Common/Other { address 192.0.2.22 }\n";
        assert!(!promoted(&check(&export, change, TARGET), code));
    }
}
const AFM:&str="ltm virtual /Common/Listener { destination /Common/198.51.100.2:80 ip-protocol tcp profiles { /Common/tcp { } /Common/http { } } fw-enforced-policy /Common/Filter }\n";
const WAF:&str="ltm virtual /Common/Site { destination /Common/198.51.100.97:80 ip-protocol tcp profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } } policies { /Common/Front { } } }\n";

#[test]
fn access_and_log_have_independent_targets() {
    rejected("ACCESS_POLICY_REFERENCE","apm profile access /Common/Access { access-policy /Common/Missing log-settings { /Common/default-log-setting } }\n");
    rejected("ACCESS_LOG_REFERENCE","apm policy access-policy /Common/Policy { type access-policy }\napm profile access /Common/Access { access-policy /Common/Policy log-settings { /Common/Missing } }\n");
}
#[test]
fn firewall_first_listener_only() {
    rejected("AFM_POLICY_REFERENCE", AFM);
    rejected(
        "AFM_POLICY_REFERENCE",
        &AFM.replace("fw-enforced-policy", "fw-staged-policy"),
    );
    rejected("AFM_RULE_LIST_REFERENCE","security firewall policy /Common/Filter { rules { apply_list { rule-list /Common/Absent } } }\n");
    let first="ltm virtual /Common/First { destination /Common/198.51.100.3:80 ip-protocol tcp profiles { /Common/tcp { } } }\n";
    let later = check(&inventory("asm"), &format!("{first}{AFM}"), TARGET);
    assert!(later["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "AFM_POLICY_REFERENCE" && f["level"] == "REVIEW"));
    for target in ["/Common/Filter", "Filter", "\"/Common/Filter\""] {
        let change=format!("{AFM}security firewall policy {target} {{ rules {{ permit {{ action accept ip-protocol tcp }} }} }}\n");
        assert!(!promoted(
            &check(&inventory("apm"), &change, TARGET),
            "AFM_POLICY_REFERENCE"
        ));
    }
}
#[test]
fn distinguish_waf_policy_from_listener_binding() {
    rejected("ASM_BINDING_REFERENCE", WAF);
    let policy="ltm policy /Common/Front { controls { asm } requires { http } rules { active { actions { 0 { asm enable policy /Common/Missing } } } } strategy /Common/first-match }\n";
    rejected("ASM_ACTION_REFERENCE", &format!("{policy}{WAF}"));
}
#[test]
fn dns_profile_and_typed_pool_references() {
    rejected(
        "DNS_PARENT",
        "ltm profile dns /Common/Lookup { defaults-from /Common/Absent }\n",
    );
    rejected(
        "WIDEIP_POOL_REFERENCE",
        "gtm wideip a /Common/service.example.invalid { pools { /Common/NoPool { order 0 } } }\n",
    );
    rejected("WIDEIP_POOL_REFERENCE","gtm wideip aaaa /Common/service.example.invalid { pool-lb-mode round-robin pools { /Common/A { order 0 ratio 2 } /Common/B { order 1 ratio 1 } } }\n");
}
#[test]
fn named_log_link_and_port_list_references() {
    rejected(
        "LINK_DATACENTER_REFERENCE",
        "gtm link /Common/Back { datacenter /Common/East router-addresses { 192.0.2.33 } }\n",
    );
    rejected(
        "ASM_LOG_REFERENCE",
        &WAF.replace(
            "policies {",
            "security-log-profiles { \"/Common/Absent\" } policies {",
        ),
    );
    rejected("AFM_PORT_LIST_REFERENCE","security firewall policy /Common/Filter { rules { clients { action accept ip-protocol tcp source { addresses { 192.0.2.8 } ports { 50000 } } destination { port-lists { /Common/Absent } } } otherwise { action drop ip-protocol tcp } } }\n");
}
#[test]
fn sites_resolve_service_inside_the_named_server() {
    let server="gtm server /Common/Host { datacenter /Common/East product generic-host devices { Device { addresses { 198.51.100.111 } } } virtual-servers { App { destination 198.51.100.111:443 monitor /Common/probe_tcp } } }\n";
    let pool="gtm pool a /Common/Pool { load-balancing-mode global-availability alternate-mode none fallback-mode none ttl 5 members { /Common/Host:Absent { member-order 0 } /Common/Host:App { member-order 1 } } }\n";
    rejected("DNS_SITE_DATACENTER", server);
    rejected("DNS_SITE_MONITOR", server);
    rejected("DNS_SITE_SERVER", pool);
    rejected("DNS_SITE_VIRTUAL", &format!("{server}{pool}"));
}
