//! Checks for the single unconditional ASM action observed on 17.5.1.6.
//! Never suppress the general policy review or infer that a policy was published.
use crate::checks::{absolute, Results};
use crate::parser::{Db, Field, Obj, Tok};
use std::collections::BTreeSet;

fn list<'s, 'a>(obj: &'s Obj<'a>, key: &str) -> &'s [Tok<'a>] {
    obj.fields
        .get(key)
        .and_then(Field::list)
        .unwrap_or_default()
}

pub(crate) fn target<'a>(policy: &Obj<'a>) -> Option<&'a str> {
    if policy.repeated
        || policy.fields.len() != 4
        || policy.fields.get("strategy")?.val()? != "/Common/first-match"
    {
        return None;
    }
    let [control] = list(policy, "controls") else {
        return None;
    };
    let [requirement] = list(policy, "requires") else {
        return None;
    };
    let [rule, body] = list(policy, "rules") else {
        return None;
    };
    let [actions, entries] = body.group.as_deref()? else {
        return None;
    };
    let [index, entry] = entries.group.as_deref()? else {
        return None;
    };
    let [asm, enable, key, name] = entry.group.as_deref()? else {
        return None;
    };
    (control.word == "asm"
        && requirement.word == "http"
        && !rule.word.is_empty()
        && rule.word != "all"
        && actions.word == "actions"
        && index.word == "0"
        && asm.word == "asm"
        && enable.word == "enable"
        && key.word == "policy"
        && absolute(name.word))
    .then_some(name.word)
}

// A custom profile could supply HTTP or web security through inheritance.
// Only classify missing profiles when the whole attachment list is understood.
pub(crate) fn stock_profiles(o: &Obj) -> Option<(bool, bool)> {
    let mut tcp = false;
    let mut http = false;
    let mut web = false;
    let mut items = list(o, "profiles");
    while let [name, options, rest @ ..] = items {
        let context = match options.group.as_deref()? {
            [] => "all",
            [key, val] if key.word == "context" => val.word,
            _ => return None,
        };
        match (name.word, context) {
            ("/Common/tcp", "all") if !tcp => tcp = true,
            ("/Common/http", "all") if !http => http = true,
            ("/Common/websecurity", "all") if !web => web = true,
            ("/Common/clientssl", "clientside") | ("/Common/serverssl", "serverside") => {}
            _ => return None,
        }
        items = rest;
    }
    (tcp && items.is_empty()).then_some((http, web))
}

pub(crate) fn check(
    out: &mut Results,
    state: &Db,
    changed: &BTreeSet<String>,
    removed: &BTreeSet<String>,
    all: bool,
    release: Option<[u32; 4]>,
) {
    if release != Some([17, 5, 1, 6]) {
        return;
    }
    for (key, o) in state {
        if o.kind != "ltm virtual"
            || o.repeated
            || o.fields.get("ip-protocol").and_then(Field::val) != Some("tcp")
        {
            continue;
        }
        let [name, options] = list(o, "policies") else {
            continue;
        };
        if !absolute(name.word) || !matches!(options.group.as_deref(), Some([])) {
            continue;
        }
        let binding = format!("ltm policy {}", name.word);
        let active = all || changed.contains(key) || changed.contains(&binding);
        let Some(policy) = state.get(&binding) else {
            if (active || removed.contains(&binding))
                && stock_profiles(o).is_some_and(|(_, web)| web)
            {
                let msg = "Include the published LTM policy referenced by this websecurity listener. Check its partition and policy name (observed missing reference 01020036).";
                out.issue(
                    key,
                    o.source,
                    name.line,
                    "ASM_BINDING_REFERENCE",
                    msg,
                    removed.contains(&binding),
                );
            }
            continue;
        };
        let Some(waf) = target(policy) else { continue };
        let referenced = format!("asm policy {waf}");
        if !active && !changed.contains(&referenced) && !removed.contains(&referenced) {
            continue;
        }
        if !state.contains_key(&referenced) {
            let msg = "The attached LTM action references an ASM policy absent from this input. Include the policy or correct the action reference (observed 01020036).";
            out.issue(
                key,
                o.source,
                name.line,
                "ASM_ACTION_REFERENCE",
                msg,
                removed.contains(&referenced),
            );
            continue;
        }
        match stock_profiles(o) {
            Some((true, false)) => {
                let msg = "Attach /Common/websecurity to the listener before enabling the ASM policy (010716d9).";
                out.issue(key, o.source, name.line, "ASM_BINDING_PROFILE", msg, true);
            }
            Some((false, true)) => {
                let cookie = matches!(list(o, "persist"), [p, b]
                    if p.word == "/Common/cookie" &&
                    matches!(b.group.as_deref(), Some([k, v]) if k.word == "default" && v.word == "yes"));
                let msg = if cookie {
                    "Cookie persistence and ASM require HTTP. Restore /Common/http on this listener (01070309)."
                } else {
                    "The ASM policy requires HTTP processing. Restore /Common/http alongside websecurity."
                };
                out.issue(key, o.source, name.line, "ASM_BINDING_HTTP", msg, true);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{checks, parser::parse};

    const PLAN:&str="asm policy /Common/guard { active }\nltm policy /Common/bind { controls { asm } requires { http } rules { route { actions { 0 { asm enable policy /Common/guard } } } } strategy /Common/first-match }\nltm virtual /Common/web { destination /Common/192.0.2.1:443 ip-protocol tcp profiles { /Common/tcp { } /Common/http { } /Common/websecurity { } } policies { /Common/bind { } } persist { /Common/cookie { default yes } } }\n";
    fn verify(text: &str) -> Results {
        let db = parse(text, "candidate").unwrap();
        checks::check(
            &db,
            &db.keys().cloned().collect(),
            &BTreeSet::new(),
            false,
            Some([17, 5, 1, 6]),
        )
    }
    fn contains(r: &Results, code: &str) -> bool {
        r.issues.iter().any(|f| f["code"] == code)
    }

    #[test]
    fn stock_listener_rejects_missing_profiles_only_on_observed_build() {
        assert!(!verify(PLAN).fail);
        for (profile, code) in [
            ("http", "ASM_BINDING_HTTP"),
            ("websecurity", "ASM_BINDING_PROFILE"),
        ] {
            let bad = PLAN.replace(&format!("/Common/{profile} {{ }} "), "");
            let r = verify(&bad);
            assert!(r.fail && contains(&r, code), "{:?}", r.issues);
            let db = parse(&bad, "candidate").unwrap();
            let older = checks::check(
                &db,
                &BTreeSet::new(),
                &BTreeSet::new(),
                true,
                Some([17, 5, 1, 5]),
            );
            assert!(!contains(&older, code));
            let unrelated = checks::check(
                &db,
                &BTreeSet::new(),
                &BTreeSet::new(),
                false,
                Some([17, 5, 1, 6]),
            );
            assert!(!contains(&unrelated, code));
        }
    }
    #[test]
    fn missing_input_is_distinct_from_deleting_a_live_dependency() {
        for (key, code) in [
            ("asm policy /Common/guard", "ASM_ACTION_REFERENCE"),
            ("ltm policy /Common/bind", "ASM_BINDING_REFERENCE"),
        ] {
            let mut db = parse(PLAN, "candidate").unwrap();
            db.remove(key).unwrap();
            let partial = checks::check(
                &db,
                &BTreeSet::new(),
                &BTreeSet::new(),
                true,
                Some([17, 5, 1, 6]),
            );
            assert!(!partial.fail && contains(&partial, code));
            let removed = checks::check(
                &db,
                &BTreeSet::new(),
                &BTreeSet::from([key.to_string()]),
                false,
                Some([17, 5, 1, 6]),
            );
            assert!(removed.fail && contains(&removed, code));
        }
    }
    #[test]
    fn opaque_actions_and_inherited_profiles_do_not_get_native_predictions() {
        let missing = PLAN.replace("/Common/websecurity { } ", "");
        for body in [
            PLAN.replace("/Common/websecurity", "/Common/custom"),
            missing.replace("asm enable policy /Common/guard", "asm disable"),
            missing.replace("route { actions", "route { conditions { } actions"),
            missing.replace("first-match", "best-match"),
            missing.replace("controls { asm }", "controls { asm forwarding }"),
        ] {
            assert!(!contains(&verify(&body), "ASM_BINDING_PROFILE"));
        }
    }
}
