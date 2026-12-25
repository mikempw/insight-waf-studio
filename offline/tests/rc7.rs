use bigip_offline::{analyze, run};
use serde_json::Value;
const BASE: &str = include_str!("../examples/bigip.conf");
const SNI: &str = include_str!("../examples/sni.tmsh");
const GATEWAY: &str = include_str!("../examples/gateway.tmsh");
fn tx(text: &str) -> Value {
    run("transaction", BASE, text)
}
fn version(input: &str, target: &str) -> Value {
    analyze("transaction", BASE, input, "", target, 0)
}
fn issue<'a>(r: &'a Value, code: &str) -> &'a Value {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == code)
        .unwrap_or_else(|| panic!("missing {code} in {r}"))
}
fn pass(r: Value) {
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
fn pair(a: &str, b: &str) -> Value {
    let base=format!("net vlan /Common/a {{ tag 11 }} net vlan /Common/b {{ tag 12 }} ltm virtual /Common/v {{ destination /Common/192.0.2.1:443 ip-protocol tcp {a} }}");
    run(
        "transaction",
        &base,
        &format!("create ltm virtual other destination 192.0.2.1:https ip-protocol tcp {b}"),
    )
}
#[test]
fn collision() {
    let r = tx(include_str!("../examples/collision.tmsh"));
    assert_eq!(r["status"], "FAIL");
    assert_eq!(
        issue(&r, "LISTENER_CONFLICT")["f5_reference"]["message_id"],
        "01070333"
    );
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["rollback"]["matches_baseline"], true)
}
#[test]
fn vlan_scope() {
    let a = "vlans-enabled vlans { /Common/a }";
    pass(pair(a, "vlans-enabled vlans { /Common/b }"));
    pass(pair(a, "vlans-disabled vlans { /Common/a }"));
    assert_eq!(pair(a, a)["status"], "FAIL");
    assert_eq!(
        pair(a, "vlans-disabled vlans { /Common/b }")["status"],
        "FAIL"
    );
    assert_eq!(
        pair(
            "vlans-disabled vlans { /Common/a }",
            "vlans-disabled vlans { /Common/b }"
        )["status"],
        "REVIEW"
    )
}
#[test]
fn cidr() {
    pass(pair("source 10.0.0.0/24", "source 10.0.1.0/24"));
    let r = pair("source 10.0.0.0/16", "source 10.0.1.0/24");
    assert_eq!(issue(&r, "LISTENER_OVERLAP")["level"], "REVIEW");
    assert_eq!(
        pair("source 10.0.0.0/16", "source 10.0.0.0/16")["status"],
        "FAIL"
    );
    issue(&pair("", "source 192.0.2.1/33"), "SOURCE_PREFIX");
}
#[test]
fn protocol() {
    pass(tx(
        "create ltm virtual other destination 198.51.100.10:443 ip-protocol udp",
    ));
    pass(tx(
        "create ltm virtual other destination 198.51.100.10:8443 ip-protocol tcp",
    ));
    issue(
        &tx("create ltm virtual other destination 198.51.100.10:443 ip-protocol any"),
        "LISTENER_OVERLAP",
    );
}
#[test]
fn ipv6() {
    let src = "ltm virtual /Common/a { destination /Common/2001:db8::1.443 ip-protocol tcp }";
    let r = run(
        "transaction",
        src,
        "create ltm virtual b destination 2001:0db8:0:0::1.443 ip-protocol tcp source ::/0",
    );
    issue(&r, "LISTENER_CONFLICT");
}
#[test]
fn route_domain() {
    pass(tx("create net route-domain test id 7;create ltm virtual other destination 198.51.100.10%7:443 ip-protocol tcp"));
    issue(
        &tx("create ltm virtual other destination 198.51.100.10%0:443 ip-protocol tcp"),
        "LISTENER_CONFLICT",
    );
}
#[test]
fn internal_ignored() {
    let base =
        "ltm virtual /Common/i { internal destination /Common/192.0.2.1:80 ip-protocol tcp }";
    pass(run(
        "transaction",
        base,
        "create ltm virtual ext destination 192.0.2.1:80 ip-protocol tcp",
    ));
}
#[test]
fn source_precedence_masks() {
    issue(&pair("", "mask 255.255.255.0"), "LISTENER_MASK");
}
#[test]
fn three_way() {
    let r=tx("create ltm virtual a destination 198.51.100.10:443 ip-protocol tcp source 10.0.0.0/24;create ltm virtual b destination 198.51.100.10:443 ip-protocol tcp");
    issue(&r, "LISTENER_CONFLICT");
    issue(&r, "LISTENER_OVERLAP");
}
#[test]
fn inherited_defaults() {
    let r = tx(SNI);
    issue(&r, "SNI_MULTIPLE_DEFAULTS");
    assert_eq!(r["status"], "FAIL");
    assert_eq!(
        r["ssl_profiles"][0]["origins"]["sni_default"],
        "/Common/shop-base"
    );
    pass(tx(&format!(
        "{SNI}\nmodify ltm profile client-ssl shop-two sni-default false"
    )));
}
#[test]
fn no_default() {
    let r = tx(&SNI.replace("sni-default true", "sni-default false"));
    assert_eq!(
        issue(&r, "SNI_MISSING_DEFAULT")["f5_reference"]["message_id"],
        "0107149c"
    );
    // Paired 17.5.1.6 hostnames checks reject inherited sni-require on
    // non-default profiles. Requiring a name does not waive that constraint.
    let inherited = tx(&SNI.replace(
        "sni-default true",
        "sni-default false sni-require true",
    ));
    assert_eq!(inherited["status"], "FAIL");
    assert_eq!(
        issue(&inherited, "SNI_REQUIRE_DEFAULT")["f5_reference"]["message_id"],
        "0107150a"
    );
}
#[test]
fn sides_separate() {
    pass(tx("create ltm profile client-ssl c defaults-from clientssl sni-default true;create ltm profile server-ssl s defaults-from serverssl sni-default true;modify ltm virtual shop profiles add { c { context clientside } s { context serverside } }"))
}
#[test]
fn proxy_pair() {
    let c="create ltm profile client-ssl c defaults-from clientssl proxy-ssl enabled;modify ltm virtual shop profiles add { c { } }";
    issue(&tx(c), "SSL_PROXY_PAIR");
    pass(tx(&format!("{c};create ltm profile server-ssl s defaults-from serverssl proxy-ssl enabled;modify ltm virtual shop profiles add {{ s {{ }} }}")));
}
#[test]
fn attached_parent_change() {
    let config="ltm profile client-ssl /Common/base { defaults-from /Common/clientssl sni-default true }
ltm profile client-ssl /Common/a { defaults-from /Common/base }
ltm profile client-ssl /Common/b { defaults-from /Common/clientssl sni-default false }
ltm virtual /Common/v { destination /Common/192.0.2.1:443 profiles { /Common/a { } /Common/b { } } }";
    let r = run(
        "transaction",
        config,
        "modify ltm profile client-ssl base sni-default false",
    );
    issue(&r, "SNI_MISSING_DEFAULT");
    assert_eq!(r["virtual_impact"]["indirect"], 1);
}
#[test]
fn check_inherited_certificate() {
    let config =
        "sys file ssl-cert /Common/a.crt { expiration-date 1 } sys file ssl-key /Common/k { }
ltm profile client-ssl /Common/parent { cert /Common/a.crt key /Common/k }
ltm profile client-ssl /Common/child { defaults-from /Common/parent }";
    let r = run(
        "transaction",
        config,
        "create ltm virtual v destination 192.0.2.1:443 profiles add { child { } }",
    );
    issue(&r, "CERT_EXPIRED");
}
#[test]
fn duplicate_name() {
    let case = SNI
        .replace("two.example.invalid", "ONE.example.invalid")
        .replace("server-name ONE", "sni-default false server-name ONE");
    issue(&tx(&case), "SNI_DUPLICATE_NAME");
}
#[test]
fn gateway_exact_versions() {
    for v in ["17.1.3.5", "17.5.1.6", "21.0.0.3"] {
        let r = version(GATEWAY, v);
        assert_eq!(
            issue(&r, "VERSION_SNI_GATEWAY")["f5_reference"]["bug_id"],
            "2199469"
        );
        assert_eq!(r["status"], "REVIEW")
    }
    for v in ["17.1.3.6", "17.5.1.10", "21.1.0"] {
        pass(version(GATEWAY, v))
    }
    // 17.5.1.6 requires separate review of the custom HTTP gateway
    // without Client SSL, even when upstream SNI is disabled.
    let clear = tx(&GATEWAY.replace(
        "serverssl-use-sni enabled",
        "serverssl-use-sni disabled",
    ));
    issue(&clear, "HTTP2_CLIENT_SSL");
    assert_ne!(clear["status"], "PASS");
}
#[test]
fn http_settings() {
    pass(tx(
        "modify ltm profile http shop-http insert-xforwarded-for enabled redirect-rewrite matching",
    ));
    assert_eq!(
        tx("modify ltm profile http shop-http redirect-rewrite bogus")["status"],
        "FAIL"
    );
}
#[test]
fn tcp_settings() {
    pass(tx("create ltm profile tcp custom defaults-from tcp idle-timeout 120 nagle auto rexmt-thresh 3;modify ltm virtual shop profiles replace-all-with { custom { } shop-http { } }"));
    issue(
        &tx("create ltm profile tcp x idle-timeout invalid"),
        "TCP_TIMEOUT",
    );
    issue(
        &tx("create ltm profile tcp x rexmt-thresh 256"),
        "TCP_REXMT",
    );
}
#[test]
fn versioned_deprecations() {
    let cmd = "create ltm profile tcp custom defaults-from tcp hardware-syn-cookie enabled";
    pass(version(cmd, "12.1"));
    issue(&version(cmd, "13.0"), "VERSION_TCP_COOKIE");
    let cert =
        "create ltm profile client-ssl c defaults-from clientssl proxy-ca-cert /Common/default.crt";
    pass(version(cert, "13.1"));
    issue(&version(cert, "14.0"), "VERSION_PROXY_CA");
}
#[test]
fn profile_rollback() {
    let r = run(
        "transaction",
        "ltm profile tcp /Common/t { defaults-from /Common/tcp idle-timeout 30 }",
        "modify ltm profile tcp t idle-timeout 45",
    );
    assert_eq!(
        r["generated_rollback"]["script"],
        "modify ltm profile tcp /Common/t idle-timeout 30\n"
    );
}
#[test]
fn transport_contexts() {
    let new = "create ltm profile tcp second defaults-from tcp;";
    issue(
        &tx(&format!(
            "{new}modify ltm virtual shop profiles add {{ second {{ }} }}"
        )),
        "TCP_PROFILE_OVERLAP",
    );
    pass(tx(&format!("{new}modify ltm virtual shop profiles replace-all-with {{ tcp {{ context clientside }} second {{ context serverside }} shop-http {{ }} }}")))
}
#[test]
fn ssl_inheritance_cycle_and_unresolved() {
    let bad=tx("create ltm profile client-ssl c defaults-from d;create ltm profile client-ssl d defaults-from c;modify ltm virtual shop profiles add { c { } }");
    issue(&bad, "DEPENDENCY_CYCLE");
    issue(&bad, "SSL_INHERITANCE");
    let missing=tx("create ltm profile client-ssl c defaults-from unknown;modify ltm virtual shop profiles add { c { } }");
    issue(&missing, "SSL_INHERITANCE");
    assert_eq!(missing["ssl_profiles"][0]["resolved"], false);
}
