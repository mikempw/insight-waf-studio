//! Independent synthetic controls for the six linked SNAT service shapes.
//! These tests exercise the offline parser and rollback, not VE acceptance.
use bigip_offline::verify_config;
use serde_json::Value;

const TARGET: &str = "17.5.1.6";
const SERVICES: [&str; 6] = ["http", "tcp", "https", "waf", "access", "combined"];

struct Service<'a> {
    prefix: &'a str,
    vip: &'a str,
    backend: [&'a str; 2],
    translations: [&'a str; 2],
    listener_port: u16,
    member_port: u16,
}

impl Service<'_> {
    fn declaration(&self, group: &str, mode: &str, members: Option<&str>, late: bool) -> String {
        let path = format!("/Common/{}_", self.prefix);
        let [first, second] = self.backend;
        let port = self.member_port;
        let mut input=format!("ltm node {path}left {{ address {first} }}
ltm node {path}right {{ address {second} }}
ltm pool {path}app {{ members {{ {path}left:{port} {{ address {first} }} {path}right:{port} {{ address {second} }} }} monitor /Common/http load-balancing-mode round-robin }}
");
        let mut profiles = String::from("/Common/tcp { }");
        if group != "tcp" {
            profiles.push_str(" /Common/http { }");
        }
        if !matches!(group, "tcp" | "http") {
            profiles.push_str(" /Common/clientssl { context clientside }");
        }
        let mut binding = String::new();
        if matches!(group, "waf" | "combined") {
            input.push_str(&format!("asm policy {path}guard {{ active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }}
ltm policy {path}inspect {{ controls {{ asm }} requires {{ http }} rules {{ inspect {{ ordinal 0 actions {{ 0 {{ asm enable policy {path}guard }} }} }} }} strategy /Common/first-match }}
"));
            profiles.push_str(" /Common/websecurity { }");
            binding = format!(" policies {{ {path}inspect {{ }} }}");
        }
        if matches!(group, "access" | "combined") {
            input.push_str(&format!("apm policy access-policy {path}auth {{ type access-policy }}
apm profile access {path}access {{ access-policy {path}auth log-settings {{ /Common/default-log-setting }} }}
"));
            profiles.push_str(&format!(" {path}access {{ }}"));
        }
        let profile = if group == "tcp" {
            "persist { /Common/source_addr { default yes } }"
        } else {
            "persist { /Common/cookie { default yes } } fallback-persistence /Common/source_addr"
        };
        let translation = if mode.is_empty() {
            String::new()
        } else {
            format!(
                " source-address-translation {{ {} }}",
                mode.replace("@", &path)
            )
        };
        let listener=format!("ltm virtual {path}site {{ destination /Common/{}:{} ip-protocol tcp pool {path}app profiles {{ {profiles} }} {profile}{binding}{translation} }}\n",self.vip,self.listener_port);
        let pool = match members {
            None => String::new(),
            Some("") => format!("ltm snatpool {path}egress {{ }}\n"),
            Some(m) => format!("ltm snatpool {path}egress {{ members {{ {m} }} }}\n"),
        };
        if late {
            input + &listener + &pool
        } else {
            input + &pool + &listener
        }
    }
}

fn check(base: &str, input: &str, undo: Option<&str>) -> Value {
    verify_config("merge", base, input, "", TARGET, 0, undo, true)
}

#[test]
fn isolated_translation_removal_keeps_the_service_blocked() {
    let spec = Service {
        prefix: "CustomerZ",
        vip: "203.0.113.199",
        backend: ["192.0.2.52", "192.0.2.67"],
        translations: ["198.51.100.31", "198.51.100.44"],
        listener_port: 8443,
        member_port: 9000,
    };
    let [a, b] = spec.translations;
    let base = "sys global-settings { hostname trial.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
    let explicit = "type snat pool @egress";
    let pair = format!("{a} {b}");
    for (mode, members, code) in [
        ("pool @egress", pair.clone(), "SNAT"),
        (
            "type automap pool @egress",
            pair.clone(),
            "SNAT_MODE_REVIEW",
        ),
        ("type none pool @egress", pair.clone(), "SNAT_MODE_REVIEW"),
        (explicit, format!("{a} {a}"), "SNAT_DUPLICATE_REVIEW"),
        (explicit, "2001:db8:5::3".to_owned(), "SNAT_FAMILY"),
    ] {
        for group in ["tcp", "http", "https", "waf"] {
            let proposal = spec.declaration(group, mode, Some(&members), false);
            let tx = check(base, &proposal, None);
            assert_eq!(tx["status"], "PASS", "{group} {code} {}", tx["findings"]);
            let script = tx["generated_rollback"]["script"].as_str().unwrap();
            let manual = check(base, &proposal, Some(script));
            for result in [&tx, &manual] {
                assert_eq!(result["rollback_gate"]["verified"], true);
                assert_eq!(result["native_verified"], false);
                assert_eq!(result["change_report"]["decision"], "BLOCK");
                assert!(result["change_report"]["factors"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["code"] == code));
            }
            let mut steps = script.lines().collect::<Vec<_>>();
            let i = steps
                .iter()
                .position(|s| s.starts_with("delete ltm snatpool "))
                .unwrap();
            steps.swap(0, i);
            let early = check(base, &proposal, Some(&steps.join("\n")));
            assert_eq!(early["status"], "FAIL");
            assert_eq!(early["rollback_gate"]["verified"], false);
            if group == "waf" {
                let other = check(
                    &base.replace("provision asm", "provision apm"),
                    &proposal,
                    None,
                );
                assert_ne!(other["status"], "PASS");
            }
        }
    }
    let input = spec.declaration("http", "type none pool @egress", Some(&pair), false);
    let preexisting = format!("{base}ltm node /Common/CustomerZ_left {{ address 192.0.2.48 }}\n");
    assert_ne!(check(&preexisting, &input, None)["status"], "PASS");
    for changed in [
        input.replace("type none pool", "type none type automap pool"),
        input.replace("type none pool", "type none unknown ref pool"),
        input.replace(
            "none pool /Common/CustomerZ_egress",
            "none pool /Common/unresolved",
        ),
        input.replace("198.51.100.44", "192.0.2.52"),
        input.replace("198.51.100.44", "198.51.100.31"),
        input.replace("round-robin", "ratio-member"),
    ] {
        assert_ne!(input, changed);
        assert_ne!(check(base, &changed, None)["status"], "PASS", "{changed}");
    }
    for (mode, target) in [("merge", "17.5.1.5"), ("compare", TARGET)] {
        let tx = verify_config(mode, base, &input, "", target, 0, None, true);
        assert_ne!(tx["status"], "PASS");
    }
}

#[test]
fn a_named_translation_cannot_borrow_a_literal_pool_or_existing_member_inverse() {
    let spec = Service {
        prefix: "Independent",
        vip: "198.51.100.16",
        backend: ["192.0.2.5", "192.0.2.6"],
        translations: ["203.0.113.31", "203.0.113.32"],
        listener_port: 9999,
        member_port: 7000,
    };
    let base = "sys global-settings { hostname example.invalid }\nsys provision apm { level nominal }\nsys provision ltm { level nominal }\n";
    let name = "/Common/Independent_address";
    for (address, repeated, hazard) in [
        ("203.0.113.31 disabled", false, "SNAT_DISABLED"),
        ("203.0.113.31", true, "SNAT_DUPLICATE_REVIEW"),
        ("2001:db8:92::7", false, "SNAT_FAMILY"),
    ] {
        let translation = format!("ltm snat-translation {name} {{ address {address} }}\n");
        let members = if repeated {
            format!("{name} {name}")
        } else {
            name.to_owned()
        };
        let service = spec.declaration("https", "type snat pool @egress", Some(&members), false);
        let change = translation.clone() + &service;
        let tx = check(base, &change, None);
        assert_eq!(tx["status"], "PASS");
        assert_eq!(tx["change_report"]["decision"], "BLOCK");
        assert!(tx["change_report"]["factors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == hazard));
        let script = tx["generated_rollback"]["script"].as_str().unwrap();
        let undo = check(base, &change, Some(script));
        assert_eq!(undo["rollback_gate"]["verified"], true);
        let prior = base.to_owned() + &translation;
        for proposal in [&change, &service] {
            let existing = check(&prior, proposal, None);
            assert_ne!(existing["status"], "PASS");
            assert_ne!(
                check(&prior, proposal, Some(script))["rollback_gate"]["verified"],
                true
            );
        }
    }
}

#[test]
fn invalid_port_and_address_edits_cannot_keep_a_prior_pass() {
    let spec = Service {
        prefix: "client-Path_41",
        vip: "203.0.113.121",
        backend: ["198.51.100.71", "198.51.100.72"],
        translations: ["192.0.2.61", "192.0.2.62"],
        listener_port: 32019,
        member_port: 51052,
    };
    let base = "sys provision ltm { level nominal }\nsys provision apm { level nominal }\n";
    for group in SERVICES {
        let input = spec.declaration(
            group,
            "type snat pool @egress",
            Some(spec.translations[0]),
            false,
        );
        let prior = check(base, &input, None);
        let undo = prior["generated_rollback"]["script"].as_str();
        for (from, to, code) in [
            (":32019 ", ":65536 ", "PORT"),
            (":51052 ", ":65536 ", "PORT"),
            (spec.vip, "203.0.113.999", "DEST_IP"),
            (spec.backend[0], "198.51.100.73", "ADDRESS_CONFLICT"),
            (spec.translations[0], "192.0.2.999", "SNAT_ADDRESS"),
        ] {
            let changed = input.replacen(from, to, 1);
            let r = check(base, &changed, undo);
            assert_eq!(r["forward_status"], "FAIL", "{group} {code} {r}");
            assert!(r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == code));
            assert_ne!(r["rollback_gate"]["verified"], true);
        }
    }
}

#[test]
fn renamed_services_keep_typed_diagnostics_and_dependency_order() {
    for spec in [
        Service {
            prefix: "OrderApi-17",
            vip: "203.0.113.227",
            backend: ["198.51.100.229", "198.51.100.4"],
            translations: ["192.0.2.118", "192.0.2.35"],
            listener_port: 19127,
            member_port: 45732,
        },
        Service {
            prefix: "tenant_core8",
            vip: "192.0.2.11",
            backend: ["203.0.113.11", "203.0.113.12"],
            translations: ["198.51.100.98", "198.51.100.99"],
            listener_port: 65535,
            member_port: 1,
        },
    ] {
        let [first, second] = spec.translations;
        let pair = format!("{first} {second}");
        let duplicate = format!("{first} {first}");
        let alias = format!("{first} {first}%0");
        let rd = format!("{first}%777");
        let mixed = format!("{first} 2001:db8:31::1");
        let snat = "type snat pool @egress";
        for module in ["asm", "apm"] {
            let base=format!("sys provision {module} {{ level nominal }}\nsys provision ltm {{ level nominal }}\n");
            for group in SERVICES {
                for (mode, members, late, expected, code) in [
                    (snat, Some(pair.as_str()), false, "PASS", ""),
                    ("type automap", None, false, "PASS", ""),
                    ("type none", None, false, "PASS", ""),
                    ("", None, false, "PASS", ""),
                    (snat, Some(first), false, "PASS", ""),
                    (snat, Some(&pair), true, "PASS", ""),
                    (
                        "type snat pool @missing",
                        Some(&pair),
                        false,
                        "REVIEW",
                        "UNRESOLVED",
                    ),
                    ("type snat", None, false, "FAIL", "SNAT_POOL"),
                    ("pool @egress", Some(&pair), false, "REVIEW", "SNAT"),
                    (
                        "type automap pool @egress",
                        Some(&pair),
                        false,
                        "REVIEW",
                        "SNAT_MODE_REVIEW",
                    ),
                    (
                        "type none pool @egress",
                        Some(&pair),
                        false,
                        "REVIEW",
                        "SNAT_MODE_REVIEW",
                    ),
                    (snat, Some(""), false, "REVIEW", "SNAT_EMPTY"),
                    (
                        snat,
                        Some(&duplicate),
                        false,
                        "REVIEW",
                        "SNAT_DUPLICATE_REVIEW",
                    ),
                    (snat, Some(&alias), false, "FAIL", "SNAT_DUPLICATE"),
                    (snat, Some("2001:db8:31::1"), false, "REVIEW", "SNAT_FAMILY"),
                    (snat, Some(&mixed), false, "PASS", ""),
                    (snat, Some(&rd), false, "REVIEW", "UNKNOWN_RD"),
                    (snat, Some("192.0.2.999"), false, "FAIL", "SNAT_ADDRESS"),
                ] {
                    let input = spec.declaration(group, mode, members, late);
                    let report = check(&base, &input, None);
                    let held = matches!(group, "access" | "combined");
                    let expected = if held && expected == "PASS" {
                        "REVIEW"
                    } else {
                        expected
                    };
                    assert_eq!(
                        report["status"], expected,
                        "{group} {input} {}",
                        report["findings"]
                    );
                    assert_eq!(report["native_verified"], false);
                    assert_eq!(report["rollback_gate"]["verified"], expected == "PASS");
                    let findings = report["findings"].as_array().unwrap();
                    if !code.is_empty() {
                        assert!(
                            findings.iter().any(|f| f["code"] == code),
                            "{group} {input} {code} {findings:?}"
                        );
                    }
                    if held {
                        assert!(findings
                            .iter()
                            .any(|f| f["code"] == "ACCESS_PROFILE_REVIEW"));
                    }
                    if expected == "PASS" && mode == snat {
                        let script = report["generated_rollback"]["script"].as_str().unwrap();
                        let remove = format!("delete ltm snatpool /Common/{}_egress", spec.prefix);
                        let release = format!("delete ltm virtual /Common/{}_site", spec.prefix);
                        assert!(script.find(&release).unwrap() < script.find(&remove).unwrap());
                        assert_eq!(
                            check(&base, &input, Some(script))["rollback_gate"]["verified"],
                            true
                        );
                        let wrong = std::iter::once(remove.as_str())
                            .chain(script.lines().filter(|s| **s != remove))
                            .collect::<Vec<_>>()
                            .join("\n");
                        assert_eq!(
                            check(&base, &input, Some(&wrong))["rollback_gate"]["verified"],
                            false
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn access_translation_risks_are_not_erased_by_an_exact_inverse() {
    let base = "sys global-settings { hostname test.invalid }\nsys provision apm { level nominal }\nsys provision ltm { level nominal }\n";
    let service = Service {
        prefix: "Site37",
        vip: "203.0.113.44",
        backend: ["192.0.2.52", "192.0.2.67"],
        translations: ["198.51.100.31", "198.51.100.44"],
        listener_port: 8443,
        member_port: 9000,
    };
    let [a, b] = service.translations;
    for (mode, members, code) in [
        ("pool @egress", format!("{a} {b}"), "SNAT"),
        (
            "type none pool @egress",
            format!("{a} {b}"),
            "SNAT_MODE_REVIEW",
        ),
        (
            "type automap pool @egress",
            format!("{b} {a}"),
            "SNAT_MODE_REVIEW",
        ),
        (
            "type snat pool @egress",
            format!("{a} {a}"),
            "SNAT_DUPLICATE_REVIEW",
        ),
        (
            "type snat pool @egress",
            "2001:db8::2".to_owned(),
            "SNAT_FAMILY",
        ),
        (
            "type snat pool @egress",
            format!("{b} 2001:db8::2"),
            "SNAT_FAMILY",
        ),
    ] {
        let change = service.declaration("access", mode, Some(&members), false);
        let tx = check(base, &change, None);
        assert_eq!(tx["status"], "PASS", "{}", tx["findings"]);
        let script = tx["generated_rollback"]["script"].as_str().unwrap();
        let steps = script.lines().collect::<Vec<_>>();
        assert_eq!(steps.len(), 7);
        assert!(steps[0].starts_with("delete ltm virtual "));
        let replay = check(base, &change, Some(script));
        assert_eq!(replay["manual_rollback"]["matches_baseline"], true);
        for result in [&tx, &replay] {
            assert_eq!(result["rollback_gate"]["verified"], true);
            assert_eq!(result["native_verified"], false);
            assert_eq!(result["change_report"]["decision"], "BLOCK");
            let factors = result["change_report"]["factors"].as_array().unwrap();
            let hard = factors
                .iter()
                .filter(|f| f["points"].as_u64().unwrap() >= 80)
                .collect::<Vec<_>>();
            assert_eq!(hard.len(), 1);
            assert_eq!(hard[0]["code"], code);
        }
        for (n, step) in steps.iter().enumerate() {
            let mut other = steps.clone();
            other.remove(n);
            let remainder = other.join("\n");
            let mut bad = vec![
                remainder.clone(),
                script.replacen(step, &step.replace("/Common/", ""), 1),
            ];
            if n > 0 {
                let early = format!("{step}\n{remainder}");
                bad.push(format!(
                    "create cli transaction\n{early}\nsubmit cli transaction"
                ));
                bad.push(early);
            }
            for batch in bad {
                let r = check(base, &change, Some(&batch));
                assert_ne!(r["status"], "PASS", "{batch}");
                assert_eq!(r["rollback_gate"]["verified"], false);
            }
        }
        for stale in change.lines() {
            let preexisting = format!("{base}{stale}\n");
            let tx = check(&preexisting, &change, Some(script));
            assert_ne!(tx["status"], "PASS", "{stale}");
            assert_ne!(tx["rollback_gate"]["verified"], true);
        }
        for input in [
            change.replace("type access-policy", "type access-policy unknown enabled"),
            change.replace("Site37_access { }", "Site37_access { context serverside }"),
            change.replace("Site37_access", "http"),
            change.replace("Site37_egress", "Site37_app"),
            change.replace("log-settings { /Common/default-log-setting }", ""),
            change
                .replace("192.0.2.52", a)
                .replace(&members, "198.51.100.31 198.51.100.31"),
        ] {
            assert_ne!(check(base, &input, None)["status"], "PASS", "{input}");
        }
        for inv in [base.replace("apm", "asm"), base.replace("nominal", "none")] {
            assert_ne!(
                check(&inv, &change, Some(script))["rollback_gate"]["verified"],
                true
            );
        }
    }
}
