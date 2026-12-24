use serde_json::Value;
use studio_validation::{predict, VERSION};

const BASE: &str="sys global-settings { hostname test.invalid }\nsys provision ltm { level nominal }\nsys provision asm { level nominal }\n";

fn run(change: &str) -> Option<Value> {
    let tx = bigip_offline::verify_config("merge", BASE, change, "", VERSION, 0, None, true);
    let report = predict(BASE, change)?;
    let result = &report["result"];
    if result["prediction"] != "ACCEPTANCE_POSSIBLE" {
        return None;
    }
    assert_eq!(report["strict"], "REVIEW");
    for k in ["eligible", "deploymentEnabled", "nativeVerified"] {
        assert_eq!(report[k], false);
    }
    assert_eq!(
        report["proposal"],
        tx["change_report"]["sha256"]["proposal"]
    );
    assert_eq!(tx["status"], "REVIEW");
    assert_eq!(tx["rollback_gate"]["verified"], false);
    assert_eq!(result["prediction"], "ACCEPTANCE_POSSIBLE");
    assert_eq!(result.as_object().unwrap().len(), 3);
    Some(result.clone())
}

#[test]
fn synthetic_profile_is_limited_to_known_structures() {
    let change = "gtm datacenter /Common/Hillside { description example }\n";
    assert_eq!(run(change).unwrap()["code"], "PROVISIONING_CONTEXT");
    assert!(run("gtm datacenter /Common/Hillside { unexpected yes }\n").is_none());
    assert!(run(
        "security firewall policy /Common/filter { description trusted unexpected enabled }\n"
    )
    .is_none());
    assert!(
        run("ltm profile web-security /Common/guard { defaults-from /Common/websecurity }\n")
            .is_none()
    );
    assert!(run("apm custom-family /Common/placeholder { description example }\n").is_none());
    let populated = format!("{BASE}ltm node /Common/existing {{ address 192.0.2.106 }}\n");
    let report = predict(&populated, change).unwrap();
    assert_eq!(report["result"]["prediction"], "UNKNOWN");
}

#[test]
fn unfamiliar_context_does_not_inherit_a_synthetic_example() {
    let change = "pem policy /Common/mobile { description example }\n";
    assert_eq!(run(change).unwrap()["code"], "PROVISIONING_CONTEXT");
    let oversized = format!("{change}{}", " ".repeat(16384));
    assert!(run(&oversized).is_none());
    let custom = format!("{BASE}pem policy /Common/mobile {{ description existing }}\n");
    let report = predict(&custom, change).unwrap();
    assert_ne!(report["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
    assert!(run(&format!(
        "{change}ltm mystery /Common/hidden {{ enabled }}\n"
    ))
    .is_none());
}

#[test]
fn operational_limits_are_separate_from_rollback() {
    let monitor =
        "ltm monitor https /Common/probe { defaults-from /Common/https interval 0 timeout 16 }\n";
    assert_eq!(run(monitor).unwrap()["code"], "MONITOR_TIMING");
    assert!(run(&monitor.replace("interval 0", "interval -1")).is_none());
    let pool="ltm node /Common/r1 { address 192.0.2.10 }\nltm node /Common/r2 { address 192.0.2.11 }\nltm pool /Common/backend { min-active-members 7 members { /Common/r1:443 { address 192.0.2.10 } /Common/r2:443 { address 192.0.2.11 } } }\n";
    assert_eq!(run(pool).unwrap()["code"], "POOL_PRIORITY_CAPACITY");
    assert!(run(&pool.replace("members 7", "members 4294967296")).is_none());
    assert!(run(&pool.replace("members 7", "members 7 min-active-members 7")).is_none());
    assert!(run(&monitor.replace("interval 0", "interval 0 interval 0")).is_none());
}

#[test]
fn credential_and_first_use_advice_do_not_expose_configuration() {
    let template="apm aaa ldap /Common/direct { address 198.51.100.26 admin-dn cn=sample,dc=example,dc=invalid admin-encrypted-password @BINDING@ use-pool disabled }\n";
    let advice = run(template).unwrap();
    assert_eq!(advice["code"], "LDAP_TEMPLATE");
    assert!(!advice.to_string().contains("cn=sample"));
    for change in [
        template.replace("@BINDING@", "unbound"),
        template.replace("disabled", "enabled"),
        template.replace("dc=invalid", "dc="),
        template.replace("198.51.100.26", "127.0.0.1"),
    ] {
        assert!(run(&change).is_none());
    }
    assert_eq!(
        run("sys provision sslo { level nominal }\n").unwrap()["code"],
        "SSLO_FIRST_USE"
    );
    assert!(run("sys provision sslo { level nominal extra yes }\n").is_none());
    assert_eq!(
        run("sys ntp { servers { clock.example.invalid } }\n").unwrap()["code"],
        "SETTING_BASELINE"
    );
    assert!(run("sys ntp { servers { unreliable } }\n").is_none());
}
