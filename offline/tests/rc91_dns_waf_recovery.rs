//! RC.91 combined-standard and its failed dependency controls. Both VE
//! inventories lack GTM. Adding it here exercises only the local object model.
use bigip_offline::verify_config;
use serde_json::Value;
use std::collections::BTreeSet;

const BASE: &str = "sys global-settings { hostname lab.example.invalid }
sys provision gtm { level nominal }
sys provision asm { level nominal }
sys provision ltm { level nominal }
";
const SERVICE: &str = "ltm node /Common/waf91_main_node { address 192.0.2.71 }
ltm pool /Common/waf91_main { members { /Common/waf91_main_node:8080 { address 192.0.2.71 } } monitor /Common/http }
ltm node /Common/waf91_shop_node { address 192.0.2.72 }
ltm pool /Common/waf91_shop { members { /Common/waf91_shop_node:8080 { address 192.0.2.72 } } monitor /Common/http }
asm policy /Common/waf91_guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }
ltm policy /Common/waf91_front { controls { asm forwarding } requires { http } rules { protect { ordinal 0 conditions { 0 { http-uri path starts-with values { /shop } } } actions { 0 { asm enable policy /Common/waf91_guard } 1 { forward select pool /Common/waf91_shop } } } other { ordinal 1 actions { 0 { asm enable policy /Common/waf91_guard } } } } strategy /Common/first-match }
ltm virtual /Common/waf91_vip { destination /Common/198.51.100.97:443 ip-protocol tcp pool /Common/waf91_main profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } /Common/clientssl { context clientside } } policies { /Common/waf91_front { } } }
gtm datacenter /Common/site91_east { }
gtm datacenter /Common/site91_west { }
gtm monitor tcp /Common/site91_tcp { defaults-from /Common/tcp interval 5 timeout 16 }
gtm server /Common/site91_east_host { datacenter /Common/site91_east product generic-host devices { site91_east_device { addresses { 198.51.100.97 } } } virtual-servers { site91_east_service { destination 198.51.100.97:443 monitor /Common/site91_tcp } } }
gtm server /Common/site91_west_host { datacenter /Common/site91_west product generic-host devices { site91_west_device { addresses { 198.51.100.112 } } } virtual-servers { site91_west_service { destination 198.51.100.112:443 monitor /Common/site91_tcp } } }
gtm pool a /Common/site91_pool { load-balancing-mode global-availability alternate-mode none fallback-mode none ttl 5 members { /Common/site91_east_host:site91_east_service { member-order 0 } /Common/site91_west_host:site91_west_service { member-order 1 } } }
gtm wideip a /Common/shop.example.invalid { pools { /Common/site91_pool { order 0 } } }
ltm profile dns /Common/site91_query { defaults-from /Common/dns }
ltm virtual /Common/site91_listener_udp { destination /Common/203.0.113.53:53 ip-protocol udp profiles { /Common/udp { } /Common/site91_query { } } }
ltm virtual /Common/site91_listener_tcp { destination /Common/203.0.113.53:53 ip-protocol tcp profiles { /Common/tcp { } /Common/site91_query { } } }
";

fn verify(base: &str, change: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, change, "", "17.5.1.6", 0, undo, true)
}

fn hold(r: &Value) {
    assert_ne!(r["status"], "PASS", "{}", r["findings"]);
    assert_ne!(r["rollback_gate"]["verified"], true);
    assert_ne!(r["native_verified"], true);
}

fn restored(r: &Value) {
    assert_eq!(r["status"], "PASS", "{}", r["findings"]);
    assert_eq!(r["native_verified"], false);
    assert_eq!(r["rollback_gate"]["verified"], true);
    let report = &r["change_report"];
    assert_eq!(report["decision"], "BLOCK");
    assert!(
        report["factors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "DNS_WAF_SITE" && f["points"] == 80),
        "{report}"
    );
}

#[test]
fn both_action_guards_have_a_complete_dependency_ordered_inverse_only() {
    let tx = verify(BASE, SERVICE, None);
    restored(&tx);
    let generated = &tx["generated_rollback"];
    assert_eq!(generated["matches_baseline"], true);
    assert_eq!(generated["native_verified"], false);
    let undo = generated["script"].as_str().unwrap();
    let replay = verify(BASE, SERVICE, Some(undo));
    restored(&replay);
    assert_eq!(replay["manual_rollback"]["matches_baseline"], true);
    assert_eq!(
        replay["manual_rollback"]["residual_objects"],
        serde_json::json!([])
    );
    let steps = undo.lines().collect::<Vec<_>>();
    let expected = SERVICE
        .lines()
        .map(|line| format!("delete {}", line.split_once(" {").unwrap().0))
        .collect::<BTreeSet<_>>();
    assert_eq!(expected.len(), 17);
    assert_eq!(steps.len(), expected.len());
    assert!(steps.iter().all(|line| expected.contains(*line)));
    let index = |name: &str| {
        steps
            .iter()
            .position(|line| line.ends_with(&format!("/Common/{name}")))
            .unwrap()
    };
    for (dependent, dependency) in [
        ("waf91_vip", "waf91_front"),
        ("waf91_vip", "waf91_main"),
        ("waf91_front", "waf91_guard"),
        ("waf91_front", "waf91_shop"),
        ("waf91_main", "waf91_main_node"),
        ("waf91_shop", "waf91_shop_node"),
        ("shop.example.invalid", "site91_pool"),
        ("site91_pool", "site91_east_host"),
        ("site91_pool", "site91_west_host"),
        ("site91_east_host", "site91_east"),
        ("site91_west_host", "site91_west"),
        ("site91_east_host", "site91_tcp"),
        ("site91_west_host", "site91_tcp"),
        ("site91_listener_tcp", "site91_query"),
        ("site91_listener_udp", "site91_query"),
    ] {
        let first = index(dependent);
        let later = index(dependency);
        assert!(
            first < later,
            "{dependent} must be removed before {dependency}"
        );
        let mut reversed = steps.clone();
        // Fail only the dependency under examination, after earlier steps
        // have run. The final list of deletion targets is unchanged.
        let premature = reversed.remove(later);
        reversed.insert(first, premature);
        let r = verify(BASE, SERVICE, Some(&reversed.join("\n")));
        assert_eq!(
            r["status"], "FAIL",
            "{dependent} before {dependency}: {}",
            r["findings"]
        );
        hold(&r);
    }
    for i in 0..steps.len() {
        let mut missing = steps.clone();
        missing.remove(i);
        let r = verify(BASE, SERVICE, Some(&missing.join("\n")));
        assert_eq!(
            r["manual_rollback"]["matches_baseline"], false,
            "{}",
            steps[i]
        );
        hold(&r);
    }
    for wrong in [
        undo.replace("/Common/waf91_guard", "waf91_guard"),
        undo.replace("/Common/site91_query", "/Common/other_query"),
        format!("{undo}delete sys provision gtm\n"),
    ] {
        hold(&verify(BASE, SERVICE, Some(&wrong)));
    }
}

#[test]
fn neither_recorded_baseline_inherits_the_supplemental_inverse() {
    let tx = verify(BASE, SERVICE, None);
    restored(&tx);
    let undo = tx["generated_rollback"]["script"].as_str().unwrap();
    let absent = BASE.replace("sys provision gtm { level nominal }\n", "");
    for original in [
        absent.clone(),
        absent.replace("asm", "apm"),
        BASE.replace("asm", "apm"),
        BASE.replace("gtm { level nominal", "gtm { level none"),
        BASE.replace("asm { level nominal", "asm { level none"),
        BASE.replace("ltm { level nominal", "ltm { level none"),
        format!("{BASE}gtm datacenter /Common/site91_west {{ }}\n"),
    ] {
        for supplied in [None, Some(undo)] {
            hold(&verify(&original, SERVICE, supplied));
        }
    }
    let proposal = format!("sys provision gtm {{ level nominal }}\n{SERVICE}");
    hold(&verify(&absent, &proposal, None));
    for version in ["", "17.5.1.5", "17.5.1.7"] {
        hold(&verify_config(
            "merge", BASE, SERVICE, "", version, 0, None, true,
        ));
    }
}

#[test]
fn broken_application_or_site_dependencies_do_not_receive_a_rollback_pass() {
    let guarded = "asm enable policy /Common/waf91_guard";
    for (before, after) in [
        (guarded, "asm enable policy /Common/absent"),
        (
            "other { ordinal 1 actions { 0 { asm enable policy /Common/waf91_guard } } }",
            "",
        ),
        (
            "other { ordinal 1 actions { 0 { asm enable policy /Common/waf91_guard } } }",
            "other { ordinal 1 actions { 0 { asm enable policy /Common/missing } } }",
        ),
        (
            "forward select pool /Common/waf91_shop",
            "forward select pool /Common/absent",
        ),
        (
            "policies { /Common/waf91_front",
            "policies { /Common/missing",
        ),
        ("{ active policy-type", "{ inactive policy-type"),
        ("blocking-mode enabled", "blocking-mode disabled"),
        ("/Common/websecurity { }", ""),
        ("/Common/clientssl { context clientside }", ""),
        ("context clientside", "context serverside"),
        (
            "datacenter /Common/site91_east product",
            "datacenter /Common/missing product",
        ),
        ("monitor /Common/site91_tcp", "monitor /Common/unknown"),
        ("east_host:site91_east_service", "east_host:unknown"),
        (
            "members { /Common/site91_east_host",
            "members { /Common/absent",
        ),
        ("pools { /Common/site91_pool", "pools { /Common/absent"),
        ("/Common/site91_query { }", "/Common/missing { }"),
        (
            "ip-protocol tcp profiles { /Common/tcp { } /Common/site91_query",
            "ip-protocol udp profiles { /Common/tcp { } /Common/site91_query",
        ),
    ] {
        let text = SERVICE.replacen(before, after, 1);
        assert_ne!(text, SERVICE);
        let r = verify(BASE, &text, None);
        assert_ne!(r["status"], "PASS", "changed {before}");
        hold(&r);
    }
    for kind in ["listener_tcp", "listener_udp"] {
        let text = SERVICE
            .lines()
            .filter(|s| !s.contains(kind))
            .collect::<Vec<_>>()
            .join("\n");
        hold(&verify(BASE, &text, None));
    }
}

#[test]
fn trace_guarded_route_and_fallback_without_granting_traffic_proof() {
    use bigip_offline::verify_requests;
    use serde_json::json;
    let request = |path: &str| {
        json!({"source":"192.0.2.40","destination":"198.51.100.97",
        "port":443,"protocol":"tcp","hostname":"shop.example.invalid","uri":path})
    };
    let suite = json!([request("/shop/item"), request("/home")]).to_string();
    let batch = verify_requests(
        "merge",
        BASE,
        SERVICE,
        "",
        "17.5.1.6",
        0,
        None,
        true,
        None,
        Some(&suite),
    );
    for (i, (uri, pool)) in [
        ("/shop/item", "/Common/waf91_shop"),
        ("/home", "/Common/waf91_main"),
    ]
    .iter()
    .enumerate()
    {
        let run = |q: Value| {
            verify_requests(
                "merge",
                BASE,
                SERVICE,
                "",
                "17.5.1.6",
                0,
                None,
                true,
                Some(&q.to_string()),
                None,
            )
        };
        let r = run(request(uri));
        let path = &r["flow"]["after"];
        assert_eq!(path["outcome"], "POOL", "{}", path);
        assert_eq!(path["publication"]["status"], "MATCHED_ENDPOINT");
        assert_eq!(path["pool"], *pool);
        assert_eq!(path["pool"], path["waf"]["candidate_pool"]);
        assert_eq!(path["waf"]["enforcement_verified"], false);
        assert_eq!(path["publication"]["traffic_verified"], false);
        assert_eq!(r["flow"]["review"], true);
        assert_eq!(r["change_report"]["decision"], "BLOCK");
        assert_eq!(batch["suite"]["cases"][i]["after"]["pool"], *pool);
        assert_eq!(batch["change_report"]["decision"], "BLOCK");
        for field in ["hostname", "sni"] {
            let mut q = request(uri);
            q[field] = json!("unlisted.example.invalid");
            let other = run(q);
            assert_eq!(other["flow"]["after"]["outcome"], "UNRESOLVED_POLICY");
            assert!(other["flow"]["after"]["pool"].is_null());
        }
    }
}
