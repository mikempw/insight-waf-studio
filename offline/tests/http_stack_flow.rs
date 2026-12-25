//! Static synthetic profile comparisons. These tests use no live traffic.
use bigip_offline::{verify_requests, verify_with_flow};
use serde_json::{json, Value};

const TLS:&str="ltm profile client-ssl /Common/edge { defaults-from /Common/clientssl renegotiation disabled }\n";
const H2: &str = "/Common/http2 { context clientside }";
const PROFILE: &str = "/Common/edge { context clientside }";
const REQUEST: &str = r#"{"source":"192.0.2.8","destination":"198.51.100.81","port":443,"protocol":"tcp","uri":"/shop?private=test","hostname":"shop.example.invalid"}"#;

fn service() -> String {
    format!("{TLS}ltm node /Common/backend {{ address 192.0.2.81 }}
ltm pool /Common/service {{ members {{ /Common/backend:8443 {{ }} }} monitor /Common/tcp }}
ltm virtual /Common/endpoint {{ destination /Common/198.51.100.81:443 ip-protocol tcp pool /Common/service profiles {{ /Common/tcp {{ }} /Common/http {{ context all }} {H2} {PROFILE} /Common/serverssl {{ context serverside }} }} }}\n")
}
fn inspect(base: &str, request: &str) -> Value {
    let tx = verify_with_flow(
        "audit",
        base,
        "",
        "",
        "17.5.1.6",
        0,
        None,
        true,
        Some(request),
    );
    let f = &tx["flow"];
    assert_eq!(f["status"], "BASELINE", "{tx}");
    let trace = &f["before"];
    assert_eq!(trace["outcome"], "POOL");
    assert_eq!(trace["pool"], "/Common/service");
    assert_eq!(trace["members"].as_array().unwrap().len(), 1);
    assert!(!trace.to_string().contains("private=test"));
    if let Some(card) = trace.get("http_stack") {
        assert_eq!(f["review"], true);
        for field in ["native_verified", "traffic_verified", "tls_verified"] {
            assert_eq!(card[field], false);
        }
        for field in [
            "alpn",
            "negotiated_protocol",
            "reused_connection",
            "handshake",
            "certificate",
            "selected_member",
        ] {
            assert!(card.get(field).is_none());
        }
        assert!(!card["reason"].as_str().unwrap().is_empty());
        if card["status"] == "UNRESOLVED" {
            assert!(trace["warnings"]
                .as_array()
                .unwrap()
                .contains(&card["reason"]));
        }
    }
    trace.clone()
}
fn stack(text: &str) -> Value {
    inspect(text, REQUEST)["http_stack"].clone()
}

#[test]
fn configured_gateway_distinguishes_upstream_tls_and_downstream_http2() {
    let text = service();
    let t = inspect(&text, REQUEST);
    assert!(t.get("sni").is_none());
    let card = &t["http_stack"];
    assert_eq!(card["status"], "CONFIGURED");
    assert_eq!(card["client_renegotiation"], "disabled");
    assert!(card["http_mrf_routing"].is_null());
    assert_eq!(
        card["client"],
        json!({"transport":"/Common/tcp","http":"/Common/http",
        "http2":"/Common/http2","ssl":"/Common/edge","oneconnect":null,"router":null})
    );
    assert_eq!(
        card["server"],
        json!({"transport":"/Common/tcp","http":"/Common/http",
        "http2":null,"ssl":"/Common/serverssl","oneconnect":null,"router":null})
    );
    let named = inspect(
        &text,
        &REQUEST.replace("\"uri\"", "\"sni\":\"api.example.invalid\",\"uri\""),
    );
    assert_eq!(named["http_stack"], *card);
    assert_eq!(named["sni"]["status"], "CONFIGURED");
    assert!(named["sni"]["client_name_match"].is_null());
    assert_eq!(named["sni"]["tls_verified"], false);
    let plain = inspect(&text.replace(H2, ""), REQUEST);
    assert!(plain.get("http_stack").is_none());
}

#[test]
fn settings_are_per_side_and_explicit_values_never_become_runtime_results() {
    for side in ["clientside", "serverside", "all"] {
        let mut text = service().replace(
            H2,
            &format!("/Common/http2 {{ context {side} }} /Common/oneconnect {{ context {side} }}"),
        );
        for mrf in ["enabled", "disabled"] {
            text = text.replace(
                " pool /Common/service profiles",
                " http-mrf-routing SETTING pool /Common/service profiles",
            );
            let result = stack(&text.replace("SETTING", mrf));
            assert!(result["http_mrf_routing"].is_null());
            assert_eq!(result["status"], "UNRESOLVED");
            for key in ["client", "server"] {
                let covers = side == "all" || side.starts_with(key);
                for field in ["http2", "oneconnect"] {
                    assert_eq!(result[key][field].is_string(), covers);
                }
            }
            text = text.replace(" http-mrf-routing SETTING", "");
        }
    }
    let solo = stack(&service().replace(H2, "/Common/oneconnect { }"));
    assert!(solo["client"]["http2"].is_null());
    assert_eq!(solo["server"]["oneconnect"], "/Common/oneconnect");
    let gateway = stack(&service().replace(
        "/Common/http { context all }",
        "/Common/http { context serverside }",
    ));
    assert!(gateway["client"]["http"].is_null());
    assert_eq!(gateway["server"]["http"], "/Common/http");
}

#[test]
fn explicit_context_is_distinct_from_an_unqualified_http2_profile() {
    let text = service();
    let implicit = stack(&text.replace(H2, "/Common/http2 { }"));
    assert_eq!(implicit["status"], "UNRESOLVED");
    assert!(implicit["client"]["http2"].is_null() && implicit["server"]["http2"].is_null());
    assert_eq!(implicit["client"]["transport"], "/Common/tcp");
    let both = stack(&text.replace(H2, "/Common/http2 { context all }"));
    assert_eq!(both["client"]["http2"], "/Common/http2");
    assert_eq!(both["server"]["http2"], "/Common/http2");
}

#[test]
fn the_router_attachment_and_a_named_http_profile_have_separate_scopes() {
    let custom = format!(
        "ltm profile http /Common/custom_http {{ defaults-from /Common/http }}\n{}",
        service().replace(
            "/Common/http { context all }",
            "/Common/custom_http { context all }"
        )
    );
    let named = stack(&custom);
    assert_eq!(named["client"]["http"], "/Common/custom_http");
    assert!(named["http_mrf_routing"].is_null());
    let child = custom.replace(
        "defaults-from /Common/http }",
        "defaults-from /Common/http_parent }",
    );
    let parent = "ltm profile http /Common/http_parent { defaults-from /Common/http }\n";
    for text in [format!("{parent}{child}"), format!("{child}{parent}")] {
        let inherited = stack(&text);
        assert_eq!(inherited["client"]["http"], "/Common/custom_http");
        assert_eq!(inherited["server"]["http"], "/Common/custom_http");
        assert_eq!(inherited["status"], "CONFIGURED");
    }
    let cycle = format!(
        "{}{}",
        child,
        parent.replace(
            "defaults-from /Common/http }",
            "defaults-from /Common/custom_http }"
        )
    );
    assert_eq!(stack(&cycle)["status"], "UNRESOLVED");
    let template = custom.replace(
        " profiles { ",
        " profiles { /Common/httprouter { CONTEXT } ",
    );
    for (context, front, back) in [
        ("context all", true, true),
        ("context clientside", true, false),
        ("context serverside", false, true),
        ("", false, false),
    ] {
        let result = stack(&template.replace("CONTEXT", context));
        for (side, expected) in [("client", front), ("server", back)] {
            assert_eq!(result[side]["router"].is_string(), expected);
            assert_eq!(result[side]["http"], "/Common/custom_http");
        }
        if front && back {
            assert_eq!(result["http_mrf_routing"], true);
        } else {
            assert_eq!(result["status"], "UNRESOLVED");
            assert!(result["http_mrf_routing"].is_null());
        }
    }
    for wrong in [
        custom.replace("defaults-from /Common/http }","defaults-from /Common/missing }"),
        custom.replace("defaults-from /Common/http }","defaults-from /Common/http proxy-type reverse }"),
        format!("{custom}ltm profile client-ssl /Common/custom_http {{ defaults-from /Common/clientssl }}\n")
    ]{
        let held=stack(&wrong);
        assert_eq!(held["status"],"UNRESOLVED");
        assert!(held["client"]["http"].is_null());
    }
}

#[test]
fn parent_and_override_settings_are_traced_without_imputing_a_stock_value() {
    let text = service().replace(
        TLS,
        &format!(
            "{}ltm profile client-ssl /Common/edge {{ defaults-from /Common/root }}\n",
            TLS.replace("/Common/edge", "/Common/root")
        ),
    );
    let card = stack(&text);
    assert_eq!(card["client_renegotiation"], "disabled");
    assert_eq!(card["status"], "CONFIGURED");
    let override_text = text.replace(
        "defaults-from /Common/root }",
        "defaults-from /Common/root renegotiation enabled }",
    );
    let conflicting = stack(&override_text);
    assert_eq!(conflicting["client_renegotiation"], "enabled");
    assert_eq!(conflicting["status"], "UNRESOLVED");
    let stock = stack(&service().replace(PROFILE, "/Common/clientssl { context clientside }"));
    assert!(stock["client_renegotiation"].is_null());
    assert_eq!(stock["status"], "UNRESOLVED");
    let named = inspect(
        &override_text,
        &REQUEST.replace("\"uri\"", "\"sni\":\"edge.example.invalid\",\"uri\""),
    );
    assert_eq!(named["sni"]["status"], "UNRESOLVED");
}

#[test]
fn ambiguous_or_missing_profile_identity_withholds_the_entire_mapping() {
    let input = service();
    for broken in [
        input.replace(H2, &format!("{H2} {H2}")),
        input.replace(H2, "/Common/http2 { context all context serverside }"),
        input.replace(H2, "/Common/http2 { context bad }"),
        input.replace(PROFILE, "/Common/edge { context serverside }"),
        input.replace(PROFILE, "/Common/missing { context clientside }"),
        input.replace(
            "defaults-from /Common/clientssl",
            "defaults-from /Common/edge",
        ),
        input.replace(
            "defaults-from /Common/clientssl",
            "defaults-from /Common/not_found",
        ),
        input.replace(
            "renegotiation disabled",
            "renegotiation disabled renegotiation disabled",
        ),
        input.replace("renegotiation disabled", "passphrase secret_literal"),
        input.replace(
            " pool /Common/service profiles",
            " http-mrf-routing unexpected pool /Common/service profiles",
        ),
        format!(
            "{input}ltm profile server-ssl /Common/edge {{ defaults-from /Common/serverssl }}\n"
        ),
        format!("{input}ltm profile http /Common/http2 {{ defaults-from /Common/http }}\n"),
    ] {
        let held = stack(&broken);
        assert_eq!(held["status"], "UNRESOLVED", "{broken}");
        assert!(held["client_renegotiation"].is_null());
        assert!(held["client"]["ssl"].is_null() && held["server"]["transport"].is_null());
        assert!(!held.to_string().contains("secret_literal"));
    }
}

#[test]
fn suite_holds_even_when_a_pool_assertion_matches_the_configured_path() {
    let mut request: Value = serde_json::from_str(REQUEST).unwrap();
    request["expected_pool"] = json!("/Common/service");
    let suite = json!([request]).to_string();
    let tx = verify_requests(
        "audit",
        &service(),
        "",
        "",
        "17.5.1.6",
        0,
        None,
        true,
        None,
        Some(&suite),
    );
    let row = &tx["suite"]["cases"][0];
    assert_eq!(row["status"], "REVIEW", "{tx}");
    assert_eq!(row["before"]["http_stack"]["client_http2"], "/Common/http2");
    assert_eq!(row["before"]["http_stack"]["native_verified"], false);
}

#[test]
fn datagram_and_fastl4_names_cannot_establish_delivery_or_a_server_handshake() {
    for (proto, transport) in [("udp", "udp"), ("udp", "fastL4"), ("tcp", "fastL4")] {
        let text = service()
            .replace(H2, "")
            .replace("/Common/http { context all }", "")
            .replace(
                "ip-protocol tcp",
                &format!("ip-protocol {proto} serverssl-use-sni enabled"),
            )
            .replace(
                "profiles { /Common/tcp ",
                &format!("profiles {{ /Common/{transport} "),
            );
        let q =
            json!({"source":"192.0.2.8","destination":"198.51.100.81","port":443,"protocol":proto});
        for option in [
            "",
            "/Common/oneconnect { context all }",
            "/Common/http { context all }",
        ] {
            let base = text.replace(PROFILE, &format!("{option} {PROFILE}"));
            let t = inspect(&base, &q.to_string());
            let card = &t["http_stack"];
            let reason = card["reason"].as_str().unwrap();
            assert_eq!(card["status"], "UNRESOLVED");
            assert_eq!(card["server"]["ssl"], "/Common/serverssl");
            assert_eq!(card["client"]["ssl"], "/Common/edge");
            assert_eq!(card["server"]["transport"], format!("/Common/{transport}"));
            assert_eq!(reason.contains("UDP"), proto == "udp");
            assert_eq!(reason.contains("FastL4"), transport == "fastL4");
            assert!(reason.contains("TMM delivery is unconfirmed"));
            assert!(reason.contains("server SNI"));
            assert_eq!(t["sni"]["serverssl_use_sni"], true);
            assert_eq!(t["sni"]["status"], "UNRESOLVED");
            assert!(t["sni"]["client_name_match"].is_null());
            let mut check = q.clone();
            check["expected_pool"] = json!("/Common/service");
            let suite = json!([check]).to_string();
            let tx = verify_requests(
                "audit",
                &base,
                "",
                "",
                "17.5.1.6",
                0,
                None,
                true,
                None,
                Some(&suite),
            );
            let row = &tx["suite"]["cases"][0];
            assert_eq!(row["status"], "REVIEW", "{tx}");
            assert_eq!(
                row["before"]["http_stack"]["server_transport"],
                format!("/Common/{transport}")
            );
        }
    }
}

#[test]
fn a_plain_fastl4_or_udp_pool_does_not_imply_application_processing() {
    for (proto, transport) in [("udp", "udp"), ("udp", "fastL4"), ("tcp", "fastL4")] {
        let base = service().split_once("ip-protocol").unwrap().0.to_owned()
           + &format!("ip-protocol {proto} pool /Common/service profiles {{ /Common/{transport} {{ }} }} }}\n");
        let q =
            json!({"source":"192.0.2.8","destination":"198.51.100.81","port":443,"protocol":proto});
        let t = inspect(&base, &q.to_string());
        assert!(t.get("http_stack").is_none() && t.get("sni").is_none());
    }
}

#[test]
fn competing_transports_are_unresolved_even_without_a_tls_attachment() {
    for proto in ["tcp", "udp"] {
        let q =
            json!({"source":"192.0.2.8","destination":"198.51.100.81","port":443,"protocol":proto});
        let service = service();
        let prefix = service.split_once("ip-protocol").unwrap().0;
        for split in [true, false] {
            let (a, b) = if split {
                ("context clientside ", "context serverside ")
            } else {
                ("", "")
            };
            let text=format!("{prefix}ip-protocol {proto} pool /Common/service profiles {{ /Common/{proto} {{ {a}}} /Common/fastL4 {{ {b}}} }} }}\n");
            let card = &inspect(&text, &q.to_string())["http_stack"];
            assert_eq!(card["status"], "UNRESOLVED");
            assert!(card["reason"]
                .as_str()
                .unwrap()
                .contains("More than one transport"));
            if split {
                assert_eq!(card["client"]["transport"], format!("/Common/{proto}"));
                assert_eq!(card["server"]["transport"], "/Common/fastL4");
            } else {
                assert!(card["client"]["transport"].is_null());
                assert!(card["server"]["transport"].is_null());
            }
        }
    }
}
