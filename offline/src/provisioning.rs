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

// Module inventory is independent of syntax and native acceptance. An
// ambiguous entry cannot establish that the target can recover an object.
fn unavailable<'a>(state: &'a Db) -> BTreeSet<&'a str> {
    let mut result = BTreeSet::new();
    for (key, obj) in state.range("sys provision ".to_owned()..)
        .take_while(|(key, _)| key.starts_with("sys provision "))
    {
        let Some(raw) = key["sys provision ".len()..].split_whitespace().next() else {
            continue;
        };
        let name = raw.trim_matches('"').rsplit('/').next().unwrap_or("");
        let explicit = obj.kind == "sys provision" && obj.name == name
            && obj.fields.get("<body>").is_some_and(|body| {
                let mut levels = body.args.iter().enumerate().filter(|(_, t)| t.word.trim_matches('"') == "level");
                let Some((i, k)) = levels.next() else { return false };
                levels.next().is_none() && k.word == "level"
                    && body.args.get(i+1).is_some_and(|v| matches!(v.word, "nominal" | "minimum" | "dedicated"))
            });
        if !explicit {
            result.insert(name);
        }
    }
    result
}

fn needs_asm(obj: &crate::parser::Obj) -> bool {
    obj.kind == "ltm virtual" && obj.fields.get("profiles")
        .and_then(crate::parser::Field::list)
        .is_some_and(|list| crate::checks::pairs(list).any(|(name, _)|
            matches!(name.word.trim_matches('"'), "/Common/websecurity" | "websecurity")))
}

fn dependencies(obj: &crate::parser::Obj) -> impl Iterator<Item = &'static str> {
    [
        required(&obj.kind),
        obj.kind.starts_with("ltm ").then_some("ltm"),
        needs_asm(obj).then_some("asm"),
    ].into_iter().flatten()
}

fn hold(out: &mut Results, key: &str, src: &str, line: usize, module: &str) {
    let message = format!("The {module} provisioning entry is disabled or ambiguous. A successful merge cannot prove object visibility or recovery. Confirm {module} availability and read back the affected objects on the target before relying on rollback.");
    out.issue(key, src, line, "MODULE_DISABLED", &message, false);
}

// A delete or a profile edit can hide a dependency in the final graph.
// Inspect every previous object, including transient steps in a supplied undo.
pub(crate) fn history<'a, 'b: 'a>(
    state: &Db, prior: impl Iterator<Item = (&'a str, &'a crate::parser::Obj<'b>, usize)>,
    source: &str, out: &mut Results,
) {
    let disabled = unavailable(state);
    if disabled.is_empty() { return; }
    let mut seen = BTreeSet::new();
    for (key, obj, line) in prior {
        for module in dependencies(obj) {
            if disabled.contains(module)
                && !state.get(key).is_some_and(|after| dependencies(after).any(|m| m == module))
                && seen.insert((key, module))
            {
                hold(out, key, source, line, module);
            }
        }
    }
}

pub(crate) fn check(state: &Db, changed: &BTreeSet<String>, audit: bool, out: &mut Results) {
    let disabled = unavailable(state);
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
        for module in dependencies(obj) {
            if disabled.contains(module)
                && (audit || changed.contains(key) || changed.contains(&format!("sys provision {module}")))
            {
                hold(out, key, obj.source, obj.line, module);
            }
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
