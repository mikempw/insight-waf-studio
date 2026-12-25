//! Paired listener dependencies on TMOS 17.5.1.6. Status refers to local
//! declaration checks and inverse replay only, never packet delivery.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE:&str="sys global-settings { hostname service.example.invalid }\nsys provision ltm { level nominal }\n";
const TARGET: &str = "17.5.1.6";
const TCP: &str = "/Common/tcp { }";
const UDP: &str = "/Common/udp { }";
const FAST: &str = "/Common/fastL4 { }";
const HTTP: &str = "/Common/http { context all }";
const H2: &str = "/Common/http2 { context clientside }";
const STOCK: &str = "/Common/clientssl { context clientside }";
const FRONT: &str = "/Common/tls_frontend { context clientside }";
const BACK: &str = "/Common/serverssl { context serverside }";
const REUSE: &str = "/Common/oneconnect { context all }";

fn listener(proto: &str, profiles: &str) -> String {
    format!("ltm virtual /Common/payments {{ destination /Common/198.51.100.119:4443 ip-protocol {proto} profiles {{ {profiles} }} }}\n")
}
fn client(flags: &str) -> String {
    format!("ltm profile client-ssl /Common/tls_frontend {{ defaults-from /Common/clientssl {flags} }}\n")
}
fn review(base: &str, change: &str, rollback: Option<&str>) -> Value {
    verify_config("merge", base, change, "", TARGET, 0, rollback, true)
}
fn check(proposal: &str) -> Value {
    review(BASE, proposal, None)
}
fn diagnostic<'a>(r: &'a Value, code: &str) -> &'a Value {
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["rollback_gate"]["verified"], false, "{r}");
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == code)
        .unwrap_or_else(|| panic!("{code} missing in {r}"))
}
fn reject(r: &Value, code: &str, id: &str) {
    assert_eq!(r["forward_status"], "FAIL", "{r}");
    let finding = diagnostic(r, code);
    assert_eq!(finding["level"], "FAIL");
    assert_eq!(finding["f5_reference"]["message_id"], id, "{finding}");
}
fn reviewed(r: &Value, code: &str) {
    assert_eq!(r["status"], "REVIEW", "{r}");
    assert_eq!(diagnostic(r, code)["level"], "REVIEW");
}
fn passed(r: &Value) {
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["native_verified"], false);
}
#[test]
fn scoped_h2_failures_include_stock_inherited_and_enabled_renegotiation() {
    for upstream in ["", BACK] {
        let stock = listener("tcp", &format!("{STOCK} {H2} {HTTP} {TCP} {upstream}"));
        reject(&check(&stock), "HTTP2_TLS_COMPATIBILITY", "01070734");
        let dedicated = stock.replace(STOCK, FRONT);
        for bad in ["", "renegotiation enabled"] {
            let profile = client(bad);
            reject(
                &check(&format!("{profile}{dedicated}")),
                "HTTP2_TLS_COMPATIBILITY",
                "01070734",
            );
            reject(
                &review(
                    &format!("{BASE}{profile}"),
                    &dedicated,
                    Some("delete ltm virtual /Common/payments\n"),
                ),
                "HTTP2_TLS_COMPATIBILITY",
                "01070734",
            );
        }
        passed(&check(&format!(
            "{}{dedicated}",
            client("renegotiation disabled")
        )));
    }
}
#[test]
fn a_profile_change_revalidates_affected_existing_listeners() {
    let baseline = format!(
        "{BASE}{}{}",
        client("renegotiation disabled"),
        listener("tcp", &format!("{FRONT} {TCP} {HTTP} {H2}"))
    );
    let edit = "ltm profile client-ssl /Common/tls_frontend { renegotiation enabled }\n";
    reject(
        &review(&baseline, edit, None),
        "HTTP2_TLS_COMPATIBILITY",
        "01070734",
    );
    let cmd = "modify ltm profile client-ssl /Common/tls_frontend renegotiation enabled\n";
    let staged = verify_config("transaction", &baseline, cmd, "", TARGET, 0, None, true);
    assert_eq!(staged["forward_status"], "FAIL");
    diagnostic(&staged, "HTTP2_TLS_COMPATIBILITY");
}
#[test]
fn fastl4_is_not_a_tcp_profile_and_does_not_support_the_measured_h2_stacks() {
    for side in ["", BACK] {
        let clear = listener("tcp", &format!("{FAST} {HTTP} {H2} {side}"));
        reject(
            &check(&clear),
            "FASTL4_CONFLICT",
            if side.is_empty() {
                "01070095"
            } else {
                "01070734"
            },
        );
        let term = listener("tcp", &format!("{FAST} {HTTP} {H2} {side} {FRONT}"));
        reject(
            &check(&format!("{}{term}", client("renegotiation disabled"))),
            "FASTL4_CONFLICT",
            "01070734",
        );
    }
    let tcp = listener("tcp", &format!("{TCP} {FAST}"));
    reject(&check(&tcp), "FASTL4_CONFLICT", "01070095");
    let competing = listener("tcp", &format!("{TCP} {HTTP} {FAST} {STOCK} {BACK}"));
    reject(&check(&competing), "FASTL4_CONFLICT", "01070734");
    let front = listener("tcp", &format!("{HTTP} {FRONT} {FAST}"));
    reject(
        &check(&format!("{}{front}", client("renegotiation disabled"))),
        "FASTL4_CONFLICT",
        "01070734",
    );
    let minimal = check(&listener("tcp", &format!("{FAST} {HTTP}")));
    reviewed(&minimal, "FASTL4_CONFLICT");
    assert!(diagnostic(&minimal, "FASTL4_CONFLICT")["f5_reference"].is_null());
}
#[test]
fn unsupported_versions_and_ambiguous_bindings_are_not_calibrated_rejections() {
    let shadow =
        format!("{BASE}ltm profile http /Common/clientssl {{ defaults-from /Common/http }}\n");
    let child = client("renegotiation disabled");
    let service = listener("tcp", &format!("{FRONT} {TCP} {HTTP} {H2}"));
    reviewed(
        &review(&shadow, &format!("{child}{service}"), None),
        "HTTP_PROFILE_IDENTITY",
    );
    let grandchild =
        "ltm profile client-ssl /Common/second { defaults-from /Common/tls_frontend }\n";
    let indirect = service.replace("/Common/tls_frontend", "/Common/second");
    diagnostic(
        &review(&shadow, &format!("{child}{grandchild}{indirect}"), None),
        "HTTP_PROFILE_IDENTITY",
    );
    let gateway = listener("tcp", &format!("{TCP} {HTTP} {H2} {STOCK}"));
    let prior = verify_config("merge", BASE, &gateway, "", "17.5.1.5", 0, None, true);
    assert!(!prior["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "HTTP2_TLS_COMPATIBILITY"));
    for name in ["http2", "tcp", "fastL4", "oneconnect", "clientssl", "udp"] {
        let baseline =
            format!("{BASE}ltm profile http /Common/{name} {{ defaults-from /Common/http }}\n");
        let content = match name {
            "fastL4" => listener("tcp", &format!("{FAST} {HTTP}")),
            "udp" => listener("udp", UDP),
            "oneconnect" => listener("tcp", &format!("{TCP} {HTTP} {REUSE}")),
            _ => gateway.clone(),
        };
        let r = review(&baseline, &content, None);
        diagnostic(&r, "HTTP_PROFILE_IDENTITY");
        assert!(!r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "HTTP2_TLS_COMPATIBILITY" && f["level"] == "FAIL"));
    }
}

#[test]
fn fastl4_conflicts_with_second_transports_in_either_order() {
    for (proto, full) in [("tcp", TCP), ("udp", UDP)] {
        for pair in [format!("{full} {FAST}"), format!("{FAST} {full}")] {
            reject(
                &check(&listener(proto, &pair)),
                "FASTL4_CONFLICT",
                "01070095",
            );
            reject(
                &check(&listener(proto, &format!("{pair} {BACK}"))),
                "FASTL4_CONFLICT",
                "01070734",
            );
        }
        passed(&check(&listener(proto, FAST)));
    }
    let side = listener(
        "tcp",
        &format!(
            "/Common/fastL4 {{ context serverside }} /Common/tcp {{ context clientside }} {HTTP}"
        ),
    );
    reject(&check(&side), "FASTL4_SPLIT_CONTEXT", "01070288");
    let vip = listener("udp", UDP);
    let change = format!("ltm virtual /Common/payments {{ profiles {{ {UDP} {FAST} }} }}\n");
    reject(
        &review(&format!("{BASE}{vip}"), &change, None),
        "FASTL4_CONFLICT",
        "01070095",
    );
}

#[test]
fn fastl4_tls_is_blocked_with_or_without_http() {
    for profiles in [STOCK, FRONT, BACK] {
        let baseline = if profiles == FRONT {
            client("renegotiation disabled")
        } else {
            String::new()
        };
        for http in ["", HTTP] {
            let vip = listener("tcp", &format!("{FAST} {profiles} {http}"));
            reject(
                &check(&format!("{baseline}{vip}")),
                "FASTL4_CONFLICT",
                "01070734",
            );
        }
    }
    reject(
        &check(&listener("udp", &format!("{FAST} {HTTP}"))),
        "FASTL4_CONFLICT",
        "01070096",
    );
    reject(
        &check(&listener("udp", &format!("{FAST} {HTTP} {REUSE}"))),
        "FASTL4_CONFLICT",
        "01070095",
    );
    reject(
        &check(&listener(
            "tcp",
            &format!("{FAST} {HTTP} /Common/httprouter {{ context all }}"),
        )),
        "FASTL4_CONFLICT",
        "01070095",
    );
}

#[test]
fn configured_tls_can_change_udp_parser_acceptance_but_never_proves_traffic() {
    for extras in ["", REUSE, "/Common/httprouter { context all }"] {
        let clear = listener("udp", &format!("{UDP} {HTTP} {extras}"));
        reject(&check(&clear), "UDP_HTTP_PROFILE", "01070096");
        for ssl in [FRONT, BACK] {
            let profile = if ssl == FRONT {
                client("renegotiation disabled")
            } else {
                String::new()
            };
            let v = listener("udp", &format!("{UDP} {HTTP} {extras} {ssl}"));
            reviewed(&check(&format!("{profile}{v}")), "UDP_HTTP_REVIEW");
        }
    }
    let h2 = listener("udp", &format!("{UDP} {HTTP} {H2} {BACK}"));
    reject(&check(&h2), "UDP_HTTP_PROFILE", "01070734");
    let plain = listener("udp", &format!("{UDP} {FRONT}"));
    for opts in ["renegotiation disabled", "renegotiation enabled"] {
        reviewed(
            &check(&format!("{}{plain}", client(opts))),
            "UDP_CLIENTSSL_REVIEW",
        );
    }
    reviewed(
        &check(&listener("udp", &format!("{UDP} {STOCK} {REUSE}"))),
        "UDP_CLIENTSSL_REVIEW",
    );
    reviewed(
        &check(&listener("udp", &format!("{UDP} {BACK}"))),
        "UDP_SERVERSSL_REVIEW",
    );
}
