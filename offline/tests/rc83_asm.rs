use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys global-settings { hostname lab.example.invalid }";
const POLICY: &str = "asm policy /Common/shield { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }";
const BIND: &str = "ltm policy /Common/enforce { controls { asm } requires { http } rules { secure { actions { 0 { asm enable policy /Common/shield } } } } strategy /Common/first-match }";
const VIP: &str = "ltm virtual /Common/web { destination /Common/198.51.100.91:80 ip-protocol tcp profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } } policies { /Common/enforce { } } }";
fn merge(text: &str) -> Value {
    verify_config("merge", BASE, text, "", "17.5.1.6", 0, None, true)
}

#[test]
fn restores_new_declarations_in_reverse_reference_order() {
    for policy in [POLICY, "asm policy /Common/shield { active }", "asm policy /Common/shield { active blocking-mode enabled policy-builder disabled encoding utf-8 }"] {
        let r = merge(&format!("{policy}\n{BIND}\n{VIP}"));
        assert_eq!(r["status"],"PASS","{} {} {}", r["findings"], r["coverage"], r["generated_rollback"]);
        assert_eq!(r["generated_rollback"]["script"], "delete ltm virtual /Common/web\ndelete ltm policy /Common/enforce\ndelete asm policy /Common/shield\n");
        assert_eq!(r["generated_rollback"]["matches_baseline"],true);
        assert_eq!(r["rollback_gate"]["verified"],true);
        assert_eq!(r["native_verified"],false);
    }
}

#[test]
fn covers_rc30_declarations_without_claiming_content_verification() {
    for state in ["active", "inactive"] {
        for mode in ["enabled", "disabled"] {
            for builder in ["enabled", "disabled"] {
                let r = merge(&format!("asm policy /Common/shield {{ {state} policy-type security blocking-mode {mode} policy-builder {builder} encoding utf-8 }}"));
                assert_eq!(
                    r["status"], "PASS",
                    "{} {} {}",
                    r["findings"], r["coverage"], r["generated_rollback"]
                );
                assert_eq!(r["generated_rollback"]["matches_baseline"], true);
            }
        }
    }
}

#[test]
fn uncertain_bindings_do_not_pass_strict_verification() {
    let app = format!("{POLICY}\n{BIND}\n{VIP}");
    for (from, to) in [
        ("active", "inactive"),
        ("active", "active false"),
        ("security ", "parent "),
        ("utf-8", "bogus"),
        ("active", "active active"),
        ("active", "active policy-template /Common/unknown"),
        ("asm enable", "asm disable"),
        ("asm enable", "asm enable extra"),
        ("{ asm }", "{ asm forwarding }"),
        ("first-match", "best-match"),
        ("secure {", "all {"),
        ("actions {", "conditions { } actions {"),
        ("0 { asm", "1 { asm"),
        (
            "enable policy /Common/shield",
            "enable policy /Common/missing",
        ),
        ("policies { /Common/enforce", "policies { /Common/missing"),
        ("/Common/websecurity { }", ""),
        ("/Common/http { }", ""),
        ("/Common/shield", "/Common/sub/shield"),
    ] {
        let r = merge(&app.replace(from, to));
        assert_ne!(r["status"], "PASS", "{from} => {to}");
    }
    let other = verify_config("merge", BASE, &app, "", "17.5.1.5", 0, None, true);
    assert_ne!(other["status"], "PASS");
    let edit = verify_config(
        "merge",
        POLICY,
        &POLICY.replace("enabled", "disabled"),
        "",
        "17.5.1.6",
        0,
        None,
        true,
    );
    assert_ne!(edit["status"], "PASS");
    assert_ne!(edit["generated_rollback"]["matches_baseline"], true);
}

#[test]
fn scoped_builtin_log_reference() {
    let text = format!("{POLICY}\n{BIND}\n{VIP}").replace(
        "ip-protocol",
        r#"security-log-profiles { "/Common/Log illegal requests" } ip-protocol"#,
    );
    let r = merge(&text);
    assert_eq!(r["status"], "PASS", "{}", r["findings"]);
    assert_eq!(r["generated_rollback"]["matches_baseline"], true);
    for extra in [
        "security log profile \"/Common/Log illegal requests\" { }",
        "",
    ] {
        let bad = if extra.is_empty() {
            text.replace("illegal", "invalid")
        } else {
            format!("{extra}\n{text}")
        };
        assert_ne!(merge(&bad)["status"], "PASS");
    }
}

#[test]
fn supplied_rollback_must_release_dependents_first() {
    let app = format!("{POLICY}\n{BIND}\n{VIP}");
    let commands = [
        "delete ltm virtual /Common/web",
        "delete ltm policy /Common/enforce",
        "delete asm policy /Common/shield",
    ];
    for order in [[1, 0, 2], [0, 2, 1], [2, 1, 0], [0, 1, 2]] {
        let script = order.map(|i| commands[i]).join("\n");
        let r = verify_config("merge", BASE, &app, "", "17.5.1.6", 0, Some(&script), true);
        assert_eq!(
            r["rollback_gate"]["verified"],
            order == [0, 1, 2],
            "{} {}",
            r["rollback_gate"],
            r["findings"]
        );
    }
}

#[test]
fn presence_only_cannot_establish_activation() {
    for flag in ["", "inactive"] {
        let p = format!("asm policy /Common/shield {{ {flag} }}");
        let r = merge(&p);
        assert_eq!(r["status"], "PASS");
        assert_eq!(r["generated_rollback"]["matches_baseline"], true);
        assert_ne!(merge(&format!("{p}\n{BIND}\n{VIP}"))["status"], "PASS");
    }
}
