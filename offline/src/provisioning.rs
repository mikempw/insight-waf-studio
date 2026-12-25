//! A successful verify-merge does not imply a usable TMSH namespace.
//! On the standalone VE, inactive modules can accept declarations without
//! making the objects available for inspection or recovery.
use crate::{checks::Results, parser::Db};
use std::collections::BTreeSet;

fn required(kind: &str) -> Option<&'static str> {
    match kind {
        "ltm profile analytics" => Some("avr"),
        "ltm lsn-pool" => Some("cgnat"),
        "security anti-fraud profile" => Some("fps"),
        "security firewall policy" | "security firewall rule-list" | crate::firewall::PORTS => Some("afm"),
        "apm policy access-policy"
        | "apm url-filter"
        | "apm profile access"
        | "apm resource webtop"
        | "apm aaa ldap" => Some("apm"),
        "pem policy" => Some("pem"),
        "asm policy" => Some("asm"),
        s if s.starts_with("gtm pool ") || s.starts_with("gtm wideip ") => Some("gtm"),
        _ => None,
    }
}

pub(crate) fn check(state: &Db, changed: &BTreeSet<String>, audit: bool, out: &mut Results) {
    let mut disabled = BTreeSet::new();
    for obj in state.values().filter(|o| o.kind == "sys provision") {
        if obj.fields.get("<body>").is_some_and(|body| {
            body.args
                .windows(2)
                .any(|pair| pair[0].word == "level" && pair[1].word == "none")
        }) {
            disabled.insert(obj.name.as_str());
        }
    }
    if disabled.is_empty() {
        return;
    }
    for (key, obj) in state {
        if matches!(obj.kind.as_str(), "gtm datacenter" | "gtm link")
            && disabled.contains("gtm")
            && disabled.contains("lc")
            && (audit
                || changed.contains(key)
                || changed.contains("sys provision gtm")
                || changed.contains("sys provision lc"))
        {
            out.issue(key, obj.source, obj.line, "MODULE_DISABLED",
                "Both GTM and Link Controller are disabled. Verify the appropriate module and read back the object on the target before relying on recovery.", false);
        }
        let Some(module) = required(&obj.kind) else {
            continue;
        };
        if disabled.contains(module)
            && (audit
                || changed.contains(key)
                || changed.contains(&format!("sys provision {module}")))
        {
            let message = format!("The baseline or proposal disables {module}. Verify-merge may accept this declaration even when the object cannot be read back. Select a target with {module} provisioned and repeat validation and recovery checks.");
            out.issue(
                key,
                obj.source,
                obj.line,
                "MODULE_DISABLED",
                &message,
                false,
            );
        }
    }
}

#[test]
fn inactive_namespace_is_a_hold_not_a_native_rejection() {
    let change = "ltm profile analytics /Common/qa_avr { defaults-from /Common/analytics }";
    for (level, held) in [("none", true), ("nominal", false)] {
        let base = format!("sys provision avr {{ level {level} }}");
        let report = crate::run("merge", &base, change);
        assert_eq!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "MODULE_DISABLED"),
            held
        );
        assert_ne!(report["status"], "PASS");
        assert_ne!(report["rollback_gate"]["verified"], true);
    }
}

#[test]
fn namespace_holds_match_provisioned_controls() {
    for (base, edit, held) in [
        (
            "sys provision apm { level none }\nsys provision swg { level nominal }",
            "apm url-filter /Common/qa_filter { description qa }",
            true,
        ),
        (
            "sys provision gtm { level none }\nsys provision lc { level nominal }",
            "gtm datacenter /Common/qa_dc { description qa }",
            false,
        ),
        (
            "sys provision gtm { level none }\nsys provision lc { level none }",
            "gtm datacenter /Common/qa_dc { description qa }",
            true,
        ),
    ] {
        let r = crate::run("merge", base, edit);
        assert_eq!(
            r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "MODULE_DISABLED"),
            held
        );
    }
}
