//! Synthetic replays of the RC.41 topology. The two DNS-profile listeners
//! represent query transports only. No original listener VLAN, live probes,
//! actual DNS replies or current configuration identity are inferred.
use bigip_offline::{verify_requests, verify_with_flow};
use serde_json::{json, Value};

const VERSION: &str = "17.5.1.6";
const BASE: &str = "sys provision gtm { level nominal }\nsys provision ltm { level nominal }\n";
const EAST: &str = "/Common/qa_east_host:east_service";
const WEST: &str = "/Common/qa_west_host:west_service";
const TOPOLOGY: &str = "gtm datacenter /Common/qa_east { }
gtm datacenter /Common/qa_west { }
gtm server /Common/qa_prober { datacenter /Common/qa_east product bigip devices { qa_prober_device { addresses { 198.18.78.1 } } } virtual-server-discovery disabled }
gtm monitor tcp /Common/qa_tcp { defaults-from /Common/tcp interval 5 timeout 16 }
gtm server /Common/qa_east_host { datacenter /Common/qa_east product generic-host devices { qa_east_device { addresses { 198.18.78.4 } } } virtual-servers { east_service { destination 198.18.78.4:8443 monitor /Common/qa_tcp } } }
gtm server /Common/qa_west_host { datacenter /Common/qa_west product generic-host devices { qa_west_device { addresses { 198.18.78.5 } } } virtual-servers { west_service { destination 198.18.78.5:8443 monitor /Common/qa_tcp } } }
gtm pool a /Common/qa_dnspool { load-balancing-mode global-availability alternate-mode none fallback-mode none ttl 5 members { /Common/qa_east_host:east_service { member-order 0 } /Common/qa_west_host:west_service { member-order 1 } } }
gtm wideip a /Common/qa.example.invalid { pools { /Common/qa_dnspool { order 0 } } }
ltm virtual /Common/qa_dns_udp { destination /Common/198.18.77.6:53 ip-protocol udp profiles { /Common/udp { } /Common/dns { } } }
ltm virtual /Common/qa_dns_tcp { destination /Common/198.18.77.6:53 ip-protocol tcp profiles { /Common/tcp { } /Common/dns { } } }
";
const UNDO: &str = "delete ltm virtual /Common/qa_dns_tcp
delete ltm virtual /Common/qa_dns_udp
delete gtm wideip a /Common/qa.example.invalid
delete gtm pool a /Common/qa_dnspool
delete gtm server /Common/qa_west_host
delete gtm server /Common/qa_east_host
delete gtm monitor tcp /Common/qa_tcp
delete gtm server /Common/qa_prober
delete gtm datacenter /Common/qa_west
delete gtm datacenter /Common/qa_east";

fn request(proto: &str, east: &str, west: &str) -> Value {
    json!({"source":"198.18.77.10","destination":"198.18.77.6","port":53,"protocol":proto,
        "dns_query":{"name":"QA.Example.Invalid.","health":{(EAST):east,(WEST):west}}})
}
fn audit(text: &str, q: &Value) -> Value {
    verify_with_flow(
        "audit",
        text,
        "",
        "",
        VERSION,
        0,
        None,
        true,
        Some(&q.to_string()),
    )
}
fn site(report: &Value, phase: &str) -> Value {
    assert_eq!(report["flow"]["review"], true, "{}", report["status"]);
    let d = &report["flow"][phase]["dns_site"];
    assert!(d["reason"].as_str().is_some_and(|s| !s.is_empty()), "{d}");
    for flag in [
        "native_verified",
        "traffic_verified",
        "response_verified",
        "health_verified",
    ] {
        assert_eq!(d[flag], false);
    }
    if d["status"] != "CANDIDATE" {
        for k in ["member", "address", "port"] {
            assert!(d[k].is_null());
        }
    }
    d.clone()
}
fn candidate(text: &str, q: &Value) -> Value {
    let r = verify_with_flow(
        "merge",
        BASE,
        text,
        "",
        VERSION,
        0,
        None,
        true,
        Some(&q.to_string()),
    );
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert_eq!(
        r["flow"]["request"]["dns_query"]["name"],
        "qa.example.invalid"
    );
    assert_eq!(
        r["flow"]["request"]["dns_query"]["health"],
        q["dns_query"]["health"]
    );
    assert_eq!(site(&r, "before")["status"], "UNRESOLVED");
    assert!(r["flow"]["changed_fields"]
        .as_array()
        .unwrap()
        .contains(&json!("dns_site")));
    site(&r, "after")
}
fn omit(line: &str) -> String {
    TOPOLOGY
        .lines()
        .filter(|s| !s.starts_with(line))
        .collect::<Vec<_>>()
        .join("\n")
}
#[test]
fn rc41_before_outage_and_return_use_member_order_on_each_transport() {
    let west_first = TOPOLOGY
        .replace("member-order 0", "member-order X")
        .replace("member-order 1", "member-order 0")
        .replace("member-order X", "member-order 1");
    let reversed = TOPOLOGY.replace(
        &format!("{EAST} {{ member-order 0 }} {WEST} {{ member-order 1 }}"),
        &format!("{WEST} {{ member-order 1 }} {EAST} {{ member-order 0 }}"),
    );
    assert_ne!(TOPOLOGY, reversed);
    for protocol in ["udp", "tcp"] {
        for (state, expected, ip) in [
            ("available", EAST, "198.18.78.4"),
            ("offline", WEST, "198.18.78.5"),
            ("available", EAST, "198.18.78.4"),
        ] {
            let req = request(protocol, state, "available");
            for config in [TOPOLOGY, &reversed] {
                let d = candidate(config, &req);
                assert_eq!(d["status"], "CANDIDATE", "{d}");
                assert_eq!(d["member"], expected);
                assert_eq!(d["address"], ip);
                assert_eq!(d["port"], 8443);
            }
            assert_eq!(candidate(&west_first, &req)["member"], WEST);
        }
        assert_eq!(
            candidate(TOPOLOGY, &request(protocol, "offline", "offline"))["status"],
            "NO_AVAILABLE"
        );
    }
}
#[test]
fn renamed_members_and_matching_service_ports_need_no_special_names() {
    for port in [1, 443, 9443, 65535] {
        let text = TOPOLOGY
            .replace("qa_", "site91_other_")
            .replace(":8443", &format!(":{port}"));
        let q = request("tcp", "offline", "available")
            .to_string()
            .replace("qa_", "site91_other_");
        let d = candidate(&text, &serde_json::from_str(&q).unwrap());
        assert_eq!(d["member"], WEST.replace("qa_", "site91_other_"));
        assert_eq!(d["port"], port);
    }
}
#[test]
fn both_exact_site_states_are_required_even_if_preferred_is_available() {
    for health in [
        json!({}),
        json!({(EAST):"available"}),
        json!({(WEST):"available"}),
        json!({(EAST):"available",(WEST):"unknown"}),
        json!({(EAST):"unknown",(WEST):"available"}),
        json!({(EAST):"available","/Common/qa_west_host:West_service":"available"}),
    ] {
        let mut q = request("udp", "available", "available");
        q["dns_query"]["health"] = health;
        assert_eq!(site(&audit(TOPOLOGY, &q), "before")["status"], "UNRESOLVED");
    }
}
#[test]
fn no_selection_with_ambiguous_order_probe_neighbor_or_endpoint() {
    let q = request("udp", "available", "offline");
    for text in [
        omit("gtm server /Common/qa_prober"),
        omit("gtm server /Common/qa_west_host"),
        omit("gtm datacenter /Common/qa_west"),
        omit("gtm monitor tcp"),
        TOPOLOGY.replace("member-order 1","member-order 0"),
        TOPOLOGY.replace("member-order 1","member-order 2"),
        TOPOLOGY.replace("member-order 1","order 1"),
        TOPOLOGY.replace("member-order 1","member-order -1"),
        TOPOLOGY.replace("198.18.78.1","198.18.78.4"),
        TOPOLOGY.replace("198.18.78.5","198.18.78.4"),
        TOPOLOGY.replace("qa_west product","qa_east product"),
        TOPOLOGY.replace("198.18.78.5:8443","198.18.78.5:443"),
        TOPOLOGY.replace(":8443",":0"),
        TOPOLOGY.replace(WEST,EAST),
        TOPOLOGY.replace("global-availability","round-robin"),
        TOPOLOGY.replace("qa.example.invalid","other.example.invalid"),
        TOPOLOGY.replace("virtual-server-discovery disabled","virtual-server-discovery enabled"),
        TOPOLOGY.replace("198.18.78.5:8443 monitor /Common/qa_tcp","198.18.78.5:8443 monitor /Common/missing"),
        format!("sys provision gtm {{ level none }}\n{TOPOLOGY}"),
        format!("{TOPOLOGY}gtm wideip a /Common/qa2.example.invalid {{ pools {{ /Common/qa_dnspool {{ order 0 }} }} }}"),
    ]{
        assert_ne!(text,TOPOLOGY);
        let report=audit(&text,&q);
        assert_eq!(site(&report,"before")["status"],"UNRESOLVED","{text}");
    }
}
#[test]
fn query_transport_and_listener_must_match_independently() {
    let udp = omit("ltm virtual /Common/qa_dns_tcp");
    let q = request("udp", "available", "available");
    assert_eq!(site(&audit(&udp, &q), "before")["status"], "CANDIDATE");
    let tcp = request("tcp", "available", "available");
    assert_eq!(site(&audit(&udp, &tcp), "before")["status"], "UNRESOLVED");
    for text in [
        udp.replace("/Common/dns", "/Common/missing"),
        udp.replace(":53", ":5353"),
        udp.replace("/Common/udp", "/Common/tcp"),
    ] {
        assert_eq!(site(&audit(&text, &q), "before")["status"], "UNRESOLVED");
    }
}
#[test]
fn a_hypothetical_answer_cannot_change_the_modeled_inverse_or_prove_traffic() {
    let q = request("udp", "available", "offline");
    let mut plain = q.clone();
    plain.as_object_mut().unwrap().remove("dns_query");
    let run = |req: &Value| {
        verify_with_flow(
            "merge",
            BASE,
            TOPOLOGY,
            "",
            VERSION,
            0,
            Some(UNDO),
            true,
            Some(&req.to_string()),
        )
    };
    let with = run(&q);
    let without = run(&plain);
    for key in [
        "status",
        "forward_status",
        "findings",
        "rollback_gate",
        "manual_rollback",
    ] {
        assert_eq!(with[key], without[key], "{key}");
    }
    assert_eq!(with["status"], "REVIEW");
    assert_eq!(with["native_verified"], false);
    assert_eq!(with["rollback_gate"]["verified"], true);
    assert_eq!(with["manual_rollback"]["matches_baseline"], true);
    assert_eq!(site(&with, "after")["member"], EAST);
    let back = &with["flow"]["rollback"];
    assert_eq!(back["trace"]["dns_site"]["status"], "UNRESOLVED");
    assert_eq!(back["matches_modeled_path"], false);
    assert!(without["flow"]["request"].get("dns_query").is_none());
    assert!(without["flow"]["after"].get("dns_site").is_none());
}
#[test]
fn reject_invalid_query_fields_and_never_mix_with_http_or_suite() {
    let valid = request("tcp", "available", "offline");
    for (k, v) in [
        ("port", json!(80)),
        ("protocol", json!("sctp")),
        ("uri", json!("/dns-query")),
        ("hostname", json!("example.invalid")),
        ("method", json!("GET")),
        ("sni", json!("example.invalid")),
        ("down", json!(["/Common/qa_backend:8443"])),
        ("dns_query", json!(null)),
        ("dns_query", json!({"name":"qa.example.invalid"})),
        ("dns_query", json!({"name":"*.example.invalid","health":{}})),
        (
            "dns_query",
            json!({"name":"qa.example.invalid","health":{(EAST):"AVAILABLE"}}),
        ),
        (
            "dns_query",
            json!({"name":"qa.example.invalid","health":{(EAST):"available",(WEST):"offline","/Common/other:service":"offline"}}),
        ),
        (
            "dns_query",
            json!({"name":"qa.example.invalid","health":{"qa:service":"offline"}}),
        ),
        (
            "dns_query",
            json!({"name":"qa.example.invalid","health":{},"trust":true}),
        ),
    ] {
        let mut q = valid.clone();
        q[k] = v;
        assert_eq!(audit(TOPOLOGY, &q)["status"], "ERROR", "{k} in {q}");
    }
    let duplicate = valid.to_string().replace(WEST, EAST);
    let r = verify_with_flow(
        "audit",
        TOPOLOGY,
        "",
        "",
        VERSION,
        0,
        None,
        true,
        Some(&duplicate),
    );
    assert_eq!(r["status"], "ERROR");
    let suite = json!([valid]).to_string();
    let r = verify_requests(
        "audit",
        TOPOLOGY,
        "",
        "",
        VERSION,
        0,
        None,
        true,
        None,
        Some(&suite),
    );
    assert_eq!(r["status"], "ERROR");
}
