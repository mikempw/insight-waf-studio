use bigip_offline::verify_config;
use serde_json::Value;

const BASE: &str = "sys provision apm { level nominal }\nsys provision ltm { level nominal }\n";
const CHANGE: &str = "apm policy customization-group /Common/ui { source standard type logout }
apm policy agent ending-deny /Common/refuse { customization-group /Common/ui }
apm policy policy-item /Common/end { agents { /Common/refuse { type ending-deny } } caption Deny item-type ending }
apm policy policy-item /Common/first { caption Start rules { { caption fallback next-item /Common/end } } }
apm policy access-policy /Common/p { default-ending /Common/end items { /Common/first { } /Common/end { } } start-item /Common/first }
apm profile access /Common/profile { access-policy /Common/p log-settings { /Common/default-log-setting } }
";
const UNDO: &str = "delete apm profile access /Common/profile
delete apm policy access-policy /Common/p
delete apm policy policy-item /Common/first
delete apm policy policy-item /Common/end
delete apm policy agent ending-deny /Common/refuse
delete apm policy customization-group /Common/ui";

fn run(base: &str, change: &str, target: &str, undo: &str) -> Value {
    let r = verify_config("merge", base, change, "", target, 0, Some(undo), true);
    assert_ne!(r["status"], "PASS");
    assert_eq!(r["rollback_gate"]["verified"], false);
    assert_eq!(r["native_verified"], false);
    assert!(r["generated_rollback"]["script"].is_null());
    r
}

#[test]
fn static_deny_graph_removal_is_structural_only() {
    for base in [BASE, "sys global-settings { hostname lab.example.invalid }"] {
        let r = run(base, CHANGE, "17.5.1.6", UNDO);
        assert_eq!(r["status"], "REVIEW", "{}", r["findings"]);
        assert_eq!(r["manual_rollback"]["matches_baseline"], true);
        assert_eq!(r["manual_rollback"]["status"], "REVIEW");
        for line in UNDO.lines().skip(2) {
            assert!(r["findings"].as_array().unwrap().iter().any(|f| {
                f["code"] == "UNDO_STRUCTURE_ONLY"
                    && f["object"] == &line[7..]
                    && f["phase"] == "rollback"
            }));
        }
    }
}

#[test]
fn default_agent_and_additional_profile_ui_remain_unverified() {
    let default = CHANGE
        .split_once('\n')
        .unwrap()
        .1
        .replace("customization-group /Common/ui ", "");
    let no_ui = UNDO.rsplit_once('\n').unwrap().0;
    let r = run(BASE, &default, "17.5.1.6", no_ui);
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["manual_rollback"]["matches_baseline"], true);
    let profile = CHANGE.replace("log-settings", "eps-group /Common/eps log-settings");
    let extra = "apm policy customization-group /Common/eps { source modern type eps }";
    let text = format!("{extra}\n{profile}");
    let drop = "delete apm policy customization-group /Common/eps";
    let r = run(BASE, &text, "17.5.1.6", &format!("{UNDO}\n{drop}"));
    assert_eq!(r["status"], "REVIEW");
    assert_eq!(r["manual_rollback"]["matches_baseline"], true);
    let r = run(BASE, &text, "17.5.1.6", &format!("{drop}\n{UNDO}"));
    assert_eq!(r["status"], "FAIL");
    assert_eq!(r["manual_rollback"]["steps"][0]["status"], "FAILED");
}

#[test]
fn premature_and_omitted_steps_cannot_claim_restoration() {
    let rows: Vec<_> = UNDO.lines().collect();
    for i in 0..rows.len() {
        let mut missing = rows.clone();
        missing.remove(i);
        let r = run(BASE, CHANGE, "17.5.1.6", &missing.join("\n"));
        assert_eq!(r["status"], "FAIL");
        assert_eq!(r["manual_rollback"]["matches_baseline"], false);
        if i > 0 {
            let mut early = rows.clone();
            early.swap(i - 1, i);
            let r = run(BASE, CHANGE, "17.5.1.6", &early.join("\n"));
            assert_eq!(r["status"], "FAIL", "{}", rows[i]);
            assert_eq!(r["manual_rollback"]["steps"][i - 1]["status"], "FAILED");
        }
    }
}

#[test]
fn no_forward_command_or_cleanup_of_prior_objects_or_unmodeled_steps() {
    for line in UNDO.lines().skip(2) {
        let tx = verify_config("transaction", CHANGE, line, "", "17.5.1.6", 0, None, true);
        assert_eq!(tx["status"], "FAIL");
        let short = UNDO.replace(line, &line.replace("/Common/", ""));
        assert_eq!(run(BASE, CHANGE, "17.5.1.6", &short)["status"], "FAIL");
    }
    for invalid in [
        CHANGE.replace("source standard", "source classic"),
        CHANGE.replace("type logout", "type logout type logout"),
        CHANGE.replace("caption Start", "caption First"),
        CHANGE.replace("next-item /Common/end", "next-item /Common/first"),
        CHANGE.replace("next-item /Common/end", "next-item /Common/absent"),
        CHANGE.replace("agents { /Common/refuse", "agents { /Common/absent"),
        CHANGE.replace("type ending-deny", "type ending-allow"),
        CHANGE.replace("type ending-deny", "type ending-deny extra unknown"),
    ] {
        assert_eq!(run(BASE, &invalid, "17.5.1.6", UNDO)["status"], "FAIL");
    }
    let prior = format!("{BASE}{}\n", CHANGE.lines().next().unwrap());
    let r = run(&prior, CHANGE, "17.5.1.6", UNDO);
    assert_eq!(r["status"], "FAIL");
    assert_ne!(r["manual_rollback"]["matches_baseline"], true);
    assert_eq!(run(BASE, CHANGE, "17.5.1.5", UNDO)["status"], "FAIL");
    let standalone = CHANGE.lines().next().unwrap();
    let one = UNDO.lines().last().unwrap();
    assert_eq!(run(BASE, standalone, "17.5.1.6", one)["status"], "FAIL");
}
