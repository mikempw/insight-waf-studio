//! Offline checks derived from the 17.5.1.6 lab shapes. No device access.
use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str =
    "sys global-settings { hostname lab.example.invalid }\nsys provision gtm { level nominal }\n";
const POOL: &str = "gtm pool a /Common/primary { }\n";
const SITE: &str = "gtm wideip a /Common/web.example.invalid { pools { /Common/primary { } } }\n";
const PROFILE: &str = "ltm profile dns /Common/lab_dns { defaults-from /Common/dns }\n";
const LISTENER: &str = "ltm virtual /Common/listener { destination /Common/192.0.2.3:53 ip-protocol udp profiles { /Common/udp { } /Common/lab_dns { } } }\n";
const DC: &str = "gtm datacenter /Common/east { description east }\n";
const LINK: &str =
    "gtm link /Common/router { datacenter /Common/east router-addresses { 192.0.2.36 } }\n";

fn verify(text: &str, rollback: Option<&str>) -> Value {
    verify_config("merge", BASE, text, "", "17.5.1.6", 0, rollback, true)
}

fn passed(text: &str) -> String {
    let r = verify(text, None);
    assert_eq!(r["status"], "PASS", "{text} {r}");
    assert_eq!(r["rollback_gate"]["verified"], true);
    assert_eq!(r["generated_rollback"]["matches_baseline"], true);
    assert_eq!(r["native_verified"], false);
    r["generated_rollback"]["script"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn six_types_and_three_methods_with_ordered_recovery() {
    for rr in ["a", "aaaa", "mx", "cname", "naptr", "srv"] {
        for mode in ["global-availability", "ratio", "round-robin"] {
            let input=format!("gtm pool {rr} /Common/primary {{ ttl 30 }}\ngtm pool {rr} /Common/backup {{ ttl 300 }}\ngtm wideip {rr} /Common/web.example.invalid {{ pool-lb-mode {mode} pools {{ /Common/primary {{ order 0 ratio 2 }} /Common/backup {{ order 1 ratio 1 }} }} }}\n");
            let undo = passed(&input);
            assert!(undo.starts_with(&format!(
                "delete gtm wideip {rr} /Common/web.example.invalid\n"
            )));
            assert_eq!(undo.lines().count(), 3);
            for invalid in [
                input.replace("order 1", "order 0"),
                input.replace("ratio 2", "ratio 0"),
                input.replace("ttl 300", "ttl 300 unsupported 1"),
                input.replace("backup { order", "primary { order"),
                input.replace("backup { order", "absent { order"),
            ] {
                assert_ne!(verify(&invalid, None)["status"], "PASS", "{invalid}");
            }
        }
    }
}

#[test]
fn profiles_links_and_monitors() {
    for proto in ["tcp", "http", "https"] {
        for (i, t) in [(5, 16), (10, 31)] {
            passed(&format!("gtm monitor {proto} /Common/probe {{ defaults-from /Common/{proto} interval {i} timeout {t} }}"));
        }
    }
    let script = passed(&format!("{DC}{LINK}"));
    assert_eq!(
        script,
        "delete gtm link /Common/router\ndelete gtm datacenter /Common/east\n"
    );
    for input in [
        LISTENER.to_owned(),
        LISTENER
            .replace("udp", "tcp")
            .replace("192.0.2.3:53", "2001:db8::3.53"),
    ] {
        let script = passed(&format!("{PROFILE}{input}"));
        assert_eq!(
            script,
            "delete ltm virtual /Common/listener\ndelete ltm profile dns /Common/lab_dns\n"
        );
        passed(&input.replace("lab_dns", "dns"));
    }
}

#[test]
fn explicit_provisioning_and_release_are_required() {
    let input = format!("{POOL}{SITE}");
    let script = passed(&input);
    for (base, target) in [
        ("sys provision gtm { level none }", "17.5.1.6"),
        (
            "sys global-settings { hostname lab.example.invalid }",
            "17.5.1.6",
        ),
        (BASE, "17.5.1.5"),
    ] {
        let r = verify_config("merge", base, &input, "", target, 0, Some(&script), true);
        assert_ne!(r["manual_rollback"]["status"], "PASS", "{r}");
        assert_ne!(r["status"], "PASS", "{r}");
        assert_ne!(r["rollback_gate"]["verified"], true, "{r}");
    }
}

#[test]
fn restoration_alone_cannot_justify_wrong_order() {
    for input in [
        format!("{POOL}{SITE}"),
        format!("{DC}{LINK}"),
        format!("{PROFILE}{LISTENER}"),
    ] {
        let script = passed(&input);
        let reversed = script.lines().rev().collect::<Vec<_>>().join("\n");
        let r = verify(&input, Some(&reversed));
        assert_ne!(r["rollback_gate"]["verified"], true, "{r}");
        assert_ne!(r["manual_rollback"]["status"], "PASS", "{r}");
        assert_ne!(r["status"], "PASS", "{r}");
    }
}

#[test]
fn reject_out_of_scope_shapes_and_unresolved_prerequisites() {
    for invalid in [
        POOL.to_owned(),
        SITE.to_owned(),
        format!("{SITE}{POOL}"),
        format!("{}{SITE}", POOL.replace("pool a", "pool aaaa")),
        format!("{PROFILE}{}", LISTENER.replace(":53", ":54")),
        format!(
            "{PROFILE}{}",
            LISTENER.replace("/Common/udp", "/Common/tcp")
        ),
        format!("{DC}{}", LINK.replace("192.0.2.36", "0.0.0.0")),
        LINK.to_owned(),
        format!("{POOL}{}", SITE.replace("web.", "bad..")),
        "gtm pool a /Common/primary { ttl 30 ttl 300 }".into(),
        "gtm pool aaaa /Common/primary { load-balancing-mode fallback-ip fallback-ip 192.0.2.5 }"
            .into(),
        "gtm monitor tcp /Common/tcp { defaults-from /Common/tcp interval 5 timeout 16 }".into(),
    ] {
        assert_ne!(verify(&invalid, None)["status"], "PASS", "{invalid}");
    }
}

#[test]
fn monitor_and_profile_names_must_be_unambiguous() {
    for input in [
        format!("{PROFILE}ltm profile tcp /Common/lab_dns {{ defaults-from /Common/tcp }}"),
        "gtm monitor tcp /Common/probe { defaults-from /Common/tcp interval 5 timeout 16 }\ngtm monitor http /Common/probe { defaults-from /Common/http interval 5 timeout 16 }".into(),
    ] {
        let r = verify(&input,None);
        assert_ne!(r["status"], "PASS");
        assert!(r["findings"].as_array().unwrap().iter().any(|f|f["code"]=="DNS_NAME"),"{r}");
    }
}

#[test]
fn link_controller_is_limited_to_link_and_datacenter() {
    let base = "sys provision gtm { level none }\nsys provision lc { level nominal }";
    let check = |input: &str| verify_config("merge", base, input, "", "17.5.1.6", 0, None, true);
    let r = check(&format!("{DC}{LINK}"));
    assert_eq!(r["status"], "PASS", "{r}");
    assert_eq!(r["generated_rollback"]["matches_baseline"], true);
    assert_ne!(check(&format!("{POOL}{SITE}"))["status"], "PASS");
}
