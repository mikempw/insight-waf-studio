//! Renamed synthetic controls for the paired lab only. No device or session evidence.
use bigip_offline::verify_config;
use serde_json::Value;
const TARGET: &str = "17.5.1.6";
fn base(module: &str) -> String {
    format!("sys global-settings {{ hostname inventory.example.invalid }}\nsys provision {module} {{ level nominal }}\nsys provision ltm {{ level nominal }}\n")
}
fn verify(inventory: &str, text: &str, target: &str) -> Value {
    verify_config("merge", inventory, text, "", target, 0, None, true)
}
fn scoped(tx: &Value, code: &str) -> bool {
    tx["findings"].as_array().unwrap().iter().any(|f| {
        f["code"] == code
            && f["level"] == "FAIL"
            && f["scope"]
                .as_str()
                .is_some_and(|s| s.starts_with("Modeled empty lab inventory only."))
    })
}
fn rejected(change: &str, code: &str) {
    for module in ["asm", "apm"] {
        let inventory = base(module);
        let tx = verify(&inventory, change, TARGET);
        assert!(scoped(&tx, code), "{code} {}", tx["findings"]);
        assert_eq!(tx["native_verified"], false);
        assert_eq!(tx["status"], "FAIL");
        assert_eq!(tx["rollback_gate"]["verified"], false);
        assert_eq!(tx["change_report"]["decision"], "BLOCK");
        assert!(!scoped(&verify(&inventory, change, "17.5.1.5"), code));
        let export = inventory + "ltm node /Common/Existing { address 192.0.2.212 }\n";
        assert!(!scoped(&verify(&export, change, TARGET), code));
    }
}
fn held(change: &str) {
    for module in ["asm", "apm"] {
        let tx = verify(&base(module), change, TARGET);
        assert_eq!(tx["status"], "REVIEW", "{}", tx["findings"]);
        assert_eq!(tx["native_verified"], false);
        assert_eq!(tx["rollback_gate"]["verified"], false);
    }
}

const GRAPH:&str="apm policy customization-group /Common/Portal { source standard type logout }
apm policy agent ending-deny /Common/DenyAction { customization-group /Common/Portal }
apm policy policy-item /Common/Exit { agents { /Common/DenyAction { type ending-deny } } caption Deny item-type ending }
apm policy policy-item /Common/Entry { caption Start rules { { caption fallback next-item /Common/Exit } } }
apm policy access-policy /Common/Flow { default-ending /Common/Exit items { /Common/Entry { } /Common/Exit { } } start-item /Common/Entry }
apm profile access /Common/PortalProfile { access-policy /Common/Flow log-settings { /Common/default-log-setting } }
";

#[test]
fn walk_single_start_and_deny_policy() {
    held(GRAPH);
    for (old, new, code) in [
        (
            "agents { /Common/DenyAction",
            "agents { /Common/Absent",
            "ACCESS_AGENT",
        ),
        (
            "start-item /Common/Entry",
            "start-item /Common/Absent",
            "ACCESS_START",
        ),
        (
            "default-ending /Common/Exit",
            "default-ending /Common/Absent",
            "ACCESS_END",
        ),
        (
            "next-item /Common/Exit",
            "next-item /Common/Absent",
            "ACCESS_FALLBACK",
        ),
        (
            " /Common/Exit { } } start-item",
            " } start-item",
            "ACCESS_ITEMS",
        ),
        ("source standard", "source modern", "ACCESS_CUSTOMIZATION"),
    ] {
        rejected(&GRAPH.replace(old, new), code);
    }
    let missing = GRAPH
        .lines()
        .filter(|l| !l.contains("policy-item /Common/Exit "))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    rejected(&missing, "ACCESS_ITEM");
}

#[test]
fn unresolved_logout_and_larger_graphs_do_not_inherit_modern_rejection() {
    let modern = GRAPH.replace("source standard", "source modern");
    held(&modern.replace(
        "customization-group /Common/Portal }",
        "customization-group /Common/Undeclared }",
    ));
    held(&modern.replace(
        "log-settings",
        "customization-group /Common/Portal log-settings",
    ));
    held(&(modern+"apm policy customization-group /Common/Branding { source modern type general-ui }\n"));
}

#[test]
fn standalone_webtop_and_unbound_caption() {
    rejected(
        "apm resource webtop /Common/Apps { type full }\n",
        "WEBTOP_PROPERTY",
    );
    rejected("apm resource webtop /Common/Apps { }\n", "WEBTOP_TYPE");
    rejected(
        "apm policy access-policy /Common/Flow { caption Demo }\n",
        "ACCESS_PROFILE_BINDING",
    );
}

fn rule(filter: &str) -> String {
    format!("security firewall policy /Common/Protect {{ rules {{ client {{ {filter} }} otherwise {{ action drop ip-protocol tcp }} }} }}\n")
}
#[test]
fn firewall_literals_and_decisions() {
    let first = "action accept ip-protocol tcp source { addresses { 192.0.2.40 } }";
    for (old, new, code) in [
        ("accept", "accept-decisive", "AFM_DECISION"),
        ("accept", "accept decisively", "AFM_DECISION"),
        ("accept", "invalid", "AFM_ACTION"),
        ("tcp", "invalid", "AFM_PROTOCOL"),
        ("192.0.2.40", "192.0.2.400", "AFM_ADDRESS"),
        ("192.0.2.40", "192.0.2.40/33", "AFM_ADDRESS"),
        ("192.0.2.40", "192.0.2.40/24", "AFM_NETWORK"),
    ] {
        rejected(&rule(&first.replace(old, new)), code);
    }
    for addr in [
        "192.0.2.40/32",
        "192.0.2.40/31",
        "192.0.2.0/24",
        "2001:db8::11",
    ] {
        held(&rule(
            &first
                .replace("192.0.2.40", addr)
                .replace("accept", "accept-decisively"),
        ));
    }
}

#[test]
fn numeric_port_checks_do_not_treat_service_names_or_reversed_ranges_as_refusals() {
    let filter="action accept ip-protocol udp source { addresses { 192.0.2.40 } ports { 40000 } } destination { ports { 53 } }";
    for value in ["-1", "0", "65536", "0-50000", "53-65536"] {
        for field in ["40000", "53"] {
            rejected(&rule(&filter.replace(field, value)), "AFM_PORT_NUMBER");
        }
    }
    rejected(&rule(&filter.replace("53", "any")), "AFM_PORT_WILDCARD");
    for value in ["1", "65535", "1-65535", "http", "101-99"] {
        held(&rule(&filter.replace("53", value)));
    }
}
