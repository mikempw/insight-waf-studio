//! Renamed lab declarations test the grammar independently from the exact
//! evidence index. No advisory can authorize the original service or undo.
use studio_validation::{predict, VERSION};

const BASE:&str="sys global-settings { hostname sni.invalid }\nsys provision ltm { level nominal }\nsys provision asm { level nominal }\n";
const DUPLICATE:&str="ltm node /Common/store_a { address 192.0.2.71 }
ltm pool /Common/store_pool { members { /Common/store_a:8443 { } } monitor /Common/tcp }
ltm profile server-ssl /Common/store_first { defaults-from /Common/serverssl server-name one.example.invalid sni-default true }
ltm profile server-ssl /Common/store_second { defaults-from /Common/serverssl server-name ONE.example.invalid sni-default false }
ltm virtual /Common/store_vip { destination /Common/198.51.100.171:443 ip-protocol tcp pool /Common/store_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/store_first { context serverside } /Common/store_second { context serverside } } source-address-translation { type automap } }
";
const TLS:&str="ltm node /Common/store_node { address 192.0.2.71 }
ltm pool /Common/store_pool { members { /Common/store_node:8443 { address 192.0.2.71 } } monitor /Common/https }
asm policy /Common/store_guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/store_front { controls { asm } requires { http } rules { protect { ordinal 0 actions { 0 { asm enable policy /Common/store_guard } } } } strategy /Common/first-match }
ltm profile client-ssl /Common/store_public_a { defaults-from /Common/clientssl server-name one.example.invalid sni-default true }
ltm profile client-ssl /Common/store_public_b { defaults-from /Common/clientssl server-name two.example.invalid sni-default false }
ltm profile server-ssl /Common/store_origin_a { defaults-from /Common/serverssl server-name one.example.invalid sni-default true }
ltm profile server-ssl /Common/store_origin_b { defaults-from /Common/serverssl server-name two.example.invalid sni-default false }
ltm virtual /Common/store_vip { destination /Common/198.51.100.171:443 ip-protocol tcp pool /Common/store_pool policies { /Common/store_front } profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/store_public_a { context clientside } /Common/store_public_b { context clientside } /Common/store_origin_a { context serverside } /Common/store_origin_b { context serverside } } source-address-translation { type automap } }
";
const ACCESS:&str="apm policy customization-group /Common/store_ui { source standard type logout }
apm policy agent ending-deny /Common/store_agent { customization-group /Common/store_ui }
apm policy policy-item /Common/store_deny { agents { /Common/store_agent { type ending-deny } } caption Deny item-type ending }
apm policy policy-item /Common/store_start { caption Start rules { { caption fallback next-item /Common/store_deny } } }
apm policy access-policy /Common/store_policy { default-ending /Common/store_deny items { /Common/store_start { } /Common/store_deny { } } start-item /Common/store_start }
apm profile access /Common/store_access { access-policy /Common/store_policy log-settings { /Common/default-log-setting } }
";

fn check(change: &str, prediction: &str, expected_code: &str) {
    for base in [BASE.to_owned(), BASE.replace("asm", "apm")] {
        let tx = bigip_offline::verify_config("merge", &base, change, "", VERSION, 0, None, true);
        let forecast = predict(&base, change).unwrap();
        assert_eq!(forecast["result"]["prediction"], prediction, "{forecast}");
        if prediction == "MODELED_PASS" {
            assert_eq!(forecast["result"]["code"], "STRICT_PASS");
            assert_eq!(tx["change_report"]["decision"], "BLOCK");
            let risk = &tx["change_report"]["factors"][0];
            assert_eq!(risk["code"], expected_code);
            assert_eq!(risk["points"], 80);
        } else {
            assert_eq!(forecast["result"]["code"], expected_code);
        }
        assert_eq!(forecast["strict"], tx["forward_status"]);
        assert_eq!(
            forecast["proposal"],
            tx["change_report"]["sha256"]["proposal"]
        );
        assert_eq!(
            forecast["baseline"],
            tx["change_report"]["sha256"]["baseline"]
        );
        for key in ["nativeVerified", "eligible", "deploymentEnabled"] {
            assert_eq!(forecast[key], false);
        }
        assert_eq!(tx["rollback_gate"]["verified"], prediction == "MODELED_PASS");
        if prediction == "ACCEPTANCE_POSSIBLE" {
            assert_eq!(forecast["strict"], "REVIEW");
        }
    }
}

fn no_acceptance(base: &str, change: &str) {
    if let Some(advisory) = predict(base, change) {
        assert!(
            !matches!(
                advisory["result"]["prediction"].as_str(),
                Some("MODELED_PASS" | "ACCEPTANCE_POSSIBLE")
            ),
            "{advisory}"
        );
    }
}

#[test]
fn fastl4_http_exception_does_not_cover_other_profiles_or_traffic() {
    let front = DUPLICATE.lines().take(2).collect::<Vec<_>>().join("\n");
    let text=format!("{front}\nltm virtual /Common/shop_front {{ destination /Common/198.51.100.171:443 ip-protocol tcp pool /Common/store_pool profiles {{ /Common/fastL4 {{ }} /Common/http {{ context all }} }} source-address-translation {{ type automap }} }}\n");
    check(&text, "ACCEPTANCE_POSSIBLE", "FASTL4_HTTP");
    for extra in [
        "/Common/clientssl { context clientside }",
        "/Common/http2 { context clientside }",
        "/Common/tcp { }",
    ] {
        no_acceptance(
            BASE,
            &text.replace(" profiles { ", &format!(" profiles {{ {extra} ")),
        );
    }
    no_acceptance(
        BASE,
        &text.replace("store_pool profiles", "missing_pool profiles"),
    );
    no_acceptance(&BASE.replace("sni.invalid", "customer.example"), &text);
}

#[test]
fn accepted_transport_shapes_require_a_separate_tcp_model_on_the_same_objects() {
    let base = "ltm node /Common/shop_node { address 192.0.2.71 }
ltm pool /Common/shop_pool { members { /Common/shop_node:443 { } } }
";
    let vip="ltm virtual /Common/shop_vip { destination /Common/198.51.100.171:443 ip-protocol udp pool /Common/shop_pool profiles { /Common/udp { }";
    let suffix = " } source-address-translation { type automap } }";
    let clear = format!("{base}{vip} /Common/http {{ context all }}{suffix}\n");
    no_acceptance(BASE, &clear);
    let fast = clear
        .replace("ip-protocol udp", "ip-protocol tcp")
        .replace("/Common/udp { }", "/Common/fastL4 { }");
    check(&fast, "ACCEPTANCE_POSSIBLE", "FASTL4_HTTP");
    let cookie = fast.replace(
        " source-address-translation ",
        " persist { /Common/cookie { default yes } } source-address-translation ",
    );
    check(&cookie, "ACCEPTANCE_POSSIBLE", "FASTL4_HTTP");
    no_acceptance(BASE, &cookie.replace("default yes", "default no"));
    no_acceptance(BASE, &fast.replace("ip-protocol tcp", "ip-protocol udp"));
    let up = " /Common/serverssl { context serverside }";
    for server in ["", up] {
        for extra in ["", " /Common/oneconnect { context all }"] {
            let stock = format!(
                "{base}{vip}{extra} /Common/clientssl {{ context clientside }}{server}{suffix}\n"
            );
            let code = if server.is_empty() {
                "UDP_CLIENTSSL_REVIEW"
            } else {
                "UDP_SERVERSSL_REVIEW"
            };
            check(&stock, "ACCEPTANCE_POSSIBLE", code);
            no_acceptance(
                BASE,
                &stock.replace(
                    "/Common/udp { }",
                    "/Common/udp { } /Common/http { context all }",
                ),
            );
            no_acceptance(
                BASE,
                &stock.replace("/Common/udp { }", "/Common/fastL4 { } /Common/udp { }"),
            );
        }
    }
    let client="ltm profile client-ssl /Common/shop_client { defaults-from /Common/clientssl renegotiation disabled }\n";
    let downstream = " /Common/shop_client { context clientside }";
    for (tls, side, server) in [
        ("", "", up),
        (client, downstream, ""),
        (client, downstream, up),
    ] {
        for option in [
            "",
            " /Common/http { context all }",
            " /Common/oneconnect { context all }",
            " /Common/http { context all } /Common/oneconnect { context all }",
            " /Common/http { context all } /Common/httprouter { context all }",
        ] {
            let text = format!("{base}{tls}{vip}{option}{side}{server}{suffix}\n");
            for modules in ["asm", "apm"] {
                let result = predict(&BASE.replace("asm", modules), &text).unwrap();
                assert_eq!(result["strict"], "REVIEW", "{text}\n{result}");
                assert_eq!(
                    result["result"]["prediction"], "ACCEPTANCE_POSSIBLE",
                    "{text}\n{result}"
                );
                for key in ["nativeVerified", "eligible", "deploymentEnabled"] {
                    assert_eq!(result[key], false);
                }
            }
            for changed in [
                text.replace("/Common/udp { }", "/Common/fastL4 { }"),
                text.replace(
                    "/Common/udp { }",
                    "/Common/udp { } /Common/http2 { context clientside }",
                ),
                text.replace(
                    "pool /Common/shop_pool profiles",
                    "pool /Common/wrong_pool profiles",
                ),
                text.replace("type automap", "type automap unsupported-option true"),
            ] {
                no_acceptance(BASE, &changed);
            }
            no_acceptance(&BASE.replace("sni.invalid", "customer.example"), &text);
        }
    }
}

#[test]
fn upstream_sni_advice_requires_exact_gateway_and_a_separate_strict_replay() {
    for server in [true, false] {
        let tls="ltm profile client-ssl /Common/public_gateway { defaults-from /Common/clientssl renegotiation disabled }\n";
        let downstream = " /Common/public_gateway { context clientside }";
        let upstream = if server {
            " /Common/serverssl { context serverside }"
        } else {
            ""
        };
        let front = DUPLICATE.lines().take(2).collect::<Vec<_>>().join("\n");
        let text=format!("{front}\n{tls}ltm virtual /Common/shop_front {{ destination /Common/198.51.100.171:443 ip-protocol tcp pool /Common/store_pool profiles {{ /Common/tcp {{ }} /Common/http {{ context all }} /Common/http2 {{ context clientside }}{downstream}{upstream} }} serverssl-use-sni enabled source-address-translation {{ type automap }} }}\n");
        check(&text, "MODELED_PASS", "VERSION_SNI_GATEWAY");
        if server {
            for context in ["all", "implicit"] {
                let scope = if context == "all" {
                    "/Common/http2 { context all }"
                } else {
                    "/Common/http2 { }"
                };
                check(
                    &text.replace("/Common/http2 { context clientside }", scope),
                    "MODELED_PASS",
                    "VERSION_SNI_GATEWAY",
                );
            }
            for option in ["", " /Common/oneconnect { context all }"] {
                let udp=text.replace("ip-protocol tcp","ip-protocol udp")
                    .replace("/Common/tcp { } /Common/http { context all } /Common/http2 { context clientside }",&format!("/Common/udp {{ }}{option}"))
                    .replace(" serverssl-use-sni enabled","");
                check(&udp, "ACCEPTANCE_POSSIBLE", "UDP_SERVERSSL_REVIEW");
                no_acceptance(
                    BASE,
                    &udp.replace(" /Common/public_gateway { context clientside }", ""),
                );
                no_acceptance(
                    BASE,
                    &udp.replace(
                        "/Common/udp { }",
                        "/Common/udp { } /Common/http2 { context all }",
                    ),
                );
            }
        }
        let router = text.replace(
            " profiles { ",
            " profiles { /Common/httprouter { context all } ",
        );
        check(&router, "MODELED_PASS", "VERSION_SNI_GATEWAY");
        no_acceptance(
            BASE,
            &router.replace("/Common/tcp { }", "/Common/tcp { } /Common/oneconnect { }"),
        );
        no_acceptance(
            BASE,
            &router.replace(
                "/Common/http2 { context clientside }",
                "/Common/http2 { context all }",
            ),
        );
        for unknown in [
            text.replace("store_pool profiles", "missing_pool profiles"),
            text.replace(
                "serverssl-use-sni enabled",
                "serverssl-use-sni enabled serverssl-use-sni enabled",
            ),
            text.replace("context all", "context all illegal unknown"),
        ] {
            no_acceptance(BASE, &unknown);
        }
        no_acceptance(&BASE.replace("sni.invalid", "customer.example"), &text);

        no_acceptance(
            BASE,
            &text.replace("renegotiation disabled", "renegotiation enabled"),
        );
    }
}

#[test]
fn a_detached_required_profile_is_checked_without_inventing_a_binding() {
    let server=DUPLICATE.lines().filter(|s| !s.starts_with("ltm profile server-ssl /Common/store_second ")).collect::<Vec<_>>().join("\n")
        .replace("sni-default true }", "sni-default true sni-require true }")
        .replace(" /Common/store_first { context serverside } /Common/store_second { context serverside }","");
    let client = server
        .replace("server-ssl", "client-ssl")
        .replace("/Common/serverssl", "/Common/clientssl")
        .replace(" /Common/clientssl { context clientside }", "");
    for example in [&server, &client] {
        check(example, "MODELED_PASS", "SNI_DETACHED");
        no_acceptance(
            BASE,
            &example.replace("store_pool profiles", "other_pool profiles"),
        );
        no_acceptance(
            BASE,
            &example.replace("sni-default true", "sni-default false"),
        );
        no_acceptance(BASE, example.lines().nth(2).unwrap());
        no_acceptance(&BASE.replace("sni.invalid", "customer.example"), example);
    }
    check(
        &server.replace("server-name one.example.invalid ", ""),
        "MODELED_PASS",
        "SNI_DETACHED",
    );
    check(
        &client.replace("server-name one.example.invalid ", ""),
        "MODELED_PASS",
        "SNI_DETACHED",
    );
}

#[test]
fn duplicate_server_names_need_an_independent_service_replay() {
    check(DUPLICATE, "MODELED_PASS", "SNI_DUPLICATE_NAME");
    let wildcard = DUPLICATE
        .replace("one.example.invalid", "*.example.invalid")
        .replace("ONE.example.invalid", "*.example.invalid");
    check(&wildcard, "MODELED_PASS", "SNI_DUPLICATE_NAME");
    no_acceptance(BASE, &wildcard.replace("*.example", "app*.example"));
    no_acceptance(BASE, &wildcard.replace("*.example", "*.*.example"));
    let shared=DUPLICATE.replace("ltm profile server-ssl /Common/store_first { defaults-from /Common/serverssl server-name one.example.invalid",
    "ltm profile server-ssl /Common/store_parent { defaults-from /Common/serverssl server-name one.example.invalid }\nltm profile server-ssl /Common/store_first { defaults-from /Common/store_parent")
        .replace("defaults-from /Common/serverssl server-name ONE.example.invalid","defaults-from /Common/store_parent");
    check(&shared, "MODELED_PASS", "SNI_DUPLICATE_NAME");
    no_acceptance(
        BASE,
        &DUPLICATE
            .replace("server-ssl", "client-ssl")
            .replace("serverssl", "clientssl")
            .replace("serverside", "clientside"),
    );
    no_acceptance(
        BASE,
        &DUPLICATE.replace("ONE.example.invalid", "one.example.invalid."),
    );
    no_acceptance(
        BASE,
        &DUPLICATE.replace("sni-default false", "sni-default false sni-require true"),
    );
    no_acceptance(
        BASE,
        &DUPLICATE.replace("context serverside", "context all"),
    );
    no_acceptance(&BASE.replace("sni.invalid", "customer.example"), DUPLICATE);
    no_acceptance(BASE, DUPLICATE.lines().nth(2).unwrap());
}

#[test]
fn the_waf_graph_and_access_deny_graph_are_checked_independently_from_tls() {
    for (base,strict,prediction,code) in [
        (BASE.to_owned(), "PASS", "MODELED_PASS", "STRICT_PASS"),
        (BASE.replace("asm", "apm"), "REVIEW", "ACCEPTANCE_POSSIBLE", "SNI_WAF_SERVICE"),
    ] {
        let tx = bigip_offline::verify_config("merge", &base, TLS, "", VERSION, 0, None, true);
        let forecast = predict(&base, TLS).unwrap();
        assert_eq!(forecast["result"]["prediction"], prediction);
        assert_eq!(forecast["result"]["code"], code);
        assert_eq!(forecast["strict"], strict);
        assert_eq!(forecast["strict"], tx["forward_status"]);
        assert_eq!(tx["rollback_gate"]["verified"], strict == "PASS");
        for key in ["proposal", "baseline"] {
            assert_eq!(forecast[key], tx["change_report"]["sha256"][key]);
        }
        for key in ["nativeVerified", "eligible", "deploymentEnabled"] {
            assert_eq!(forecast[key], false);
        }
    }
    let protected = format!(
        "{ACCESS}{}",
        TLS.replace(
            "/Common/tcp { }",
            "/Common/store_access { } /Common/tcp { }"
        )
    );
    check(&protected, "ACCEPTANCE_POSSIBLE", "ACCESS_SERVICE");
    let modern = protected.replace("source standard", "source modern");
    check(&modern, "REJECTION_RISK", "STRICT_FAILURE");
    for base in [BASE.to_owned(), BASE.replace("asm", "apm")] {
        let forecast = predict(&base, &modern).unwrap();
        assert_eq!(forecast["strict"], "FAIL");
        assert!(forecast["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "ACCESS_CUSTOMIZATION"));
    }
    for invalid in [
        protected.replace("context clientside", "context serverside"),
        protected.replace("two.example.invalid", "one.example.invalid"),
        protected.replace("source standard", "source unknown"),
        protected.replace(
            "next-item /Common/store_deny",
            "next-item /Common/store_start",
        ),
        protected.replace(
            "policy /Common/store_guard }",
            "policy /Common/missing_guard }",
        ),
        protected.replace("blocking-mode enabled", "blocking-mode disabled"),
        protected.replace("type ending-deny", "type ending-allow"),
        protected.replace("sni-default false", "sni-default false sni-require true"),
    ] {
        no_acceptance(BASE, &invalid);
    }
    no_acceptance(&BASE.replace("sni.invalid", "customer.example"), &protected);
}
