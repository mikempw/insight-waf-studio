//! Synthetic static comparisons. No certificate, handshake or backend probe.
use bigip_offline::{verify_requests, verify_with_flow};
use serde_json::{json, Value};

const VIP:&str="ltm virtual /Common/entry { destination /Common/198.51.100.18:443 ip-protocol tcp pool /Common/app profiles { /Common/http { } /Common/tcp { } /Common/client_one { context clientside } /Common/client_two { context clientside } /Common/server_one { context serverside } /Common/server_two { context serverside } } serverssl-use-sni enabled }\n";
const BASE:&str="ltm node /Common/backend { address 192.0.2.18 }
ltm pool /Common/app { members { /Common/backend:8443 { } } }
ltm profile client-ssl /Common/client_one { defaults-from /Common/clientssl server-name shop.example.invalid sni-default true }
ltm profile client-ssl /Common/client_two { defaults-from /Common/clientssl server-name api.example.invalid sni-default false }
ltm profile server-ssl /Common/server_one { defaults-from /Common/serverssl server-name api.example.invalid sni-default false }
ltm profile server-ssl /Common/server_two { defaults-from /Common/serverssl server-name shop.example.invalid sni-default true }
";
fn service() -> String {
    format!("{BASE}{VIP}")
}

fn request(sni: &str) -> Value {
    json!({"source":"192.0.2.8","destination":"198.51.100.18","port":443,"protocol":"tcp",
        "hostname":"shop.example.invalid","uri":"/orders?private=token","sni":sni})
}
fn inspect(base: &str, q: &Value) -> Value {
    verify_with_flow(
        "audit",
        base,
        "",
        "",
        "17.5.1.6",
        0,
        None,
        true,
        Some(&q.to_string()),
    )
}
fn trace(base: &str, sni: &str) -> Value {
    let tx = inspect(base, &request(sni));
    let f = &tx["flow"];
    assert_eq!(f["status"], "BASELINE", "{tx}");
    assert_eq!(f["review"], true);
    if sni.is_empty() {
        assert!(f["request"].get("sni").is_none())
    } else {
        assert_eq!(f["request"]["sni"], sni.to_ascii_lowercase());
    }
    let t = &f["before"];
    assert_eq!(t["outcome"], "POOL");
    assert_eq!(t["pool"], "/Common/app");
    assert!(!t.to_string().contains("private=token"));
    let card = &t["sni"];
    assert!(!card["reason"].as_str().unwrap().is_empty());
    for key in ["tls_verified", "traffic_verified", "native_verified"] {
        assert_eq!(card[key], false);
    }
    for key in [
        "certificate",
        "selected_profile",
        "server_name_match",
        "upstream_name",
        "handshake",
    ] {
        assert!(card.get(key).is_none());
    }
    card.clone()
}

#[test]
fn explicit_tls_name_is_independent_of_the_http_host_and_of_server_profiles() {
    let text = service();
    let a = trace(&text, "API.Example.INVALID");
    assert_eq!(a["status"], "CONFIGURED");
    assert_eq!(a["serverssl_use_sni"], true);
    assert_eq!(a["client_name_match"], "/Common/client_two");
    assert_eq!(a["client_default"], "/Common/client_one");
    assert_eq!(a["server_default"], "/Common/server_two");
    assert_eq!(
        a["server"][0],
        json!({"profile":"/Common/server_one",
        "server_name":"api.example.invalid","sni_default":false,"sni_require":null})
    );
    for s in ["", "other.example.invalid"] {
        let b = trace(&text, s);
        assert!(b["client_name_match"].is_null());
        assert_eq!(a["client_default"], b["client_default"]);
    }
    let off = trace(
        &text.replace("use-sni enabled", "use-sni disabled"),
        "api.example.invalid",
    );
    assert_eq!(off["serverssl_use_sni"], false);
    assert_eq!(off["client_name_match"], a["client_name_match"]);
}

#[test]
fn stock_defaults_are_unknown_and_no_client_hello_is_synthesized() {
    let stock=format!("{BASE}ltm virtual /Common/entry {{ destination /Common/198.51.100.18:443 ip-protocol tcp pool /Common/app profiles {{ /Common/tcp {{ }} /Common/clientssl {{ context clientside }} }} }}\n");
    assert!(inspect(&stock, &request(""))["flow"]["before"]
        .get("sni")
        .is_none());
    let card = trace(&stock, "shop.example.invalid");
    assert_eq!(
        card["client"],
        json!([{"profile":"/Common/clientssl","server_name":null,"sni_default":null,"sni_require":null}])
    );
    assert!(card["client_name_match"].is_null());
    assert!(card["client_default"].is_null());
    assert!(card["serverssl_use_sni"].is_null());
    let absent = trace(
        &stock.replace("/Common/clientssl { context clientside }", ""),
        "example.invalid",
    );
    assert_eq!(absent["status"], "UNRESOLVED");
}

#[test]
fn child_inherits_a_name_and_can_override_an_explicit_default() {
    let text=format!("ltm profile client-ssl /Common/parent {{ defaults-from /Common/clientssl server-name api.example.invalid sni-default true }}\n{}",
        service().replace("defaults-from /Common/clientssl server-name api.example.invalid","defaults-from /Common/parent"));
    let card = trace(&text, "api.example.invalid");
    assert_eq!(card["client_name_match"], "/Common/client_two");
    assert_eq!(card["client"][1]["sni_default"], false);
    assert_eq!(card["client_default"], "/Common/client_one");
    let cleared = trace(
        &text.replace(
            "defaults-from /Common/parent ",
            "defaults-from /Common/parent server-name none ",
        ),
        "api.example.invalid",
    );
    assert!(cleared["client"][1]["server_name"].is_null());
    assert!(cleared["client_name_match"].is_null());
    let unnamed_parent = text
        .replace(
            "server-name api.example.invalid sni-default true",
            "sni-default true sni-require true",
        )
        .replace(
            "defaults-from /Common/parent ",
            "defaults-from /Common/parent server-name api.example.invalid sni-require false ",
        );
    assert_eq!(
        trace(&unnamed_parent, "api.example.invalid")["status"],
        "CONFIGURED"
    );
    let (parent, children) = unnamed_parent.split_once('\n').unwrap();
    let late = trace(&format!("{children}{parent}\n"), "api.example.invalid");
    assert_eq!(late["status"], "UNRESOLVED");
    assert!(late["client_name_match"].is_null());
    assert_eq!(late["client"][1]["sni_require"], false);
}

#[test]
fn duplicate_or_pattern_names_retain_declarations_without_claiming_a_match() {
    for name in [
        "SHOP.example.invalid",
        "shop.example.invalid.",
        "*.example.invalid",
    ] {
        let text = service().replacen("api.example.invalid", name, 1);
        let card = trace(&text, "shop.example.invalid");
        assert_eq!(card["status"], "UNRESOLVED");
        assert_eq!(card["client"][1]["server_name"], name);
        for key in ["client_name_match", "client_default", "server_default"] {
            assert!(card[key].is_null());
        }
    }
}

#[test]
fn unsafe_malformed_and_ambiguous_attachments_do_not_leak_raw_settings() {
    let base = service();
    for text in [
        base.replacen("context clientside","context serverside",1),
        base.replacen("context clientside","context clientside context clientside",1),
        base.replacen("defaults-from /Common/clientssl","defaults-from /Common/client_one",1),
        base.replacen("defaults-from /Common/clientssl","defaults-from /Common/missing",1),
        base.replacen("sni-default true","sni-default true sni-default true",1),
        base.replacen("shop.example.invalid","token_not_for_output",1),
        base.replacen("sni-default true","sni-default true passphrase token_not_for_output",1),
        base.replace("/Common/client_two","/Common/fasthttp"),
        format!("{base}ltm profile server-ssl /Common/client_two {{ defaults-from /Common/serverssl }}\n"),
        format!("{base}ltm profile http /Common/client_two {{ defaults-from /Common/http }}\n"),
        format!("{base}apm profile access /Common/client_two {{ }}\n"),
    ]{
        let card=trace(&text,"shop.example.invalid");
        assert_eq!(card["status"],"UNRESOLVED","{text}");
        assert_eq!(card["client"],json!([]));
        assert_eq!(card["server"],json!([]));
        assert!(card["client_name_match"].is_null());
        assert!(!card.to_string().contains("token_not_for_output"));
    }
}

#[test]
fn explicit_sni_input_is_bounded_and_rejected_before_a_trace_on_bad_values() {
    for value in [
        "*.example.invalid",
        "a..example",
        "dot.invalid.",
        "192.0.2.1",
        "https://shop.example",
        "a:443",
        "-a.test",
        "a-.test",
        "user@example.invalid",
        "café.invalid",
        &"a".repeat(64),
        &"a.".repeat(128),
    ] {
        assert_eq!(
            inspect(&service(), &request(value))["status"],
            "ERROR",
            "{value}"
        );
    }
    for protocol in ["udp", "sctp"] {
        let q = json!({"source":"192.0.2.8","destination":"198.51.100.18","port":443,"protocol":protocol,"sni":"shop.example.invalid"});
        assert_eq!(inspect(&service(), &q)["status"], "ERROR");
    }
}

#[test]
fn suites_do_not_convert_a_name_match_to_tls_verification() {
    let csv="source,destination,port,protocol,hostname,sni\n192.0.2.8,198.51.100.18,443,tcp,shop.example.invalid,API.example.invalid\n";
    let json = json!([request("API.example.invalid")]).to_string();
    for suite in [csv, json.as_str()] {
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
            Some(suite),
        );
        let row = &tx["suite"]["cases"][0];
        assert_eq!(row["request"]["sni"], "api.example.invalid", "{tx}");
        assert_eq!(
            row["before"]["sni"]["client_name_match"],
            "/Common/client_two"
        );
        assert_eq!(row["before"]["sni"]["tls_verified"], false);
        assert_eq!(row["status"], "REVIEW");
    }
}

#[test]
fn reusing_an_attached_profile_name_does_not_hide_a_changed_host_or_wrong_undo() {
    let modify = "modify ltm profile client-ssl /Common/client_two server-name ";
    for (undo, restored) in [
        ("api.example.invalid", true),
        ("wrong.example.invalid", false),
    ] {
        let tx = verify_with_flow(
            "transaction",
            &service(),
            &format!("{modify}other.example.invalid"),
            "",
            "17.5.1.6",
            0,
            Some(&format!("{modify}{undo}")),
            true,
            Some(&request("api.example.invalid").to_string()),
        );
        let f = &tx["flow"];
        assert_eq!(f["status"], "CHANGED", "{tx}");
        assert_eq!(f["changed_fields"], json!(["sni"]));
        assert_eq!(
            f["before"]["sni"]["client_name_match"],
            "/Common/client_two"
        );
        assert!(f["after"]["sni"]["client_name_match"].is_null());
        assert_eq!(f["rollback"]["matches_modeled_path"], restored);
        assert_eq!(tx["rollback_gate"]["verified"], restored);
    }
}
