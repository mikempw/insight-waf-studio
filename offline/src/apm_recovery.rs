//! Bounded 17.5.1.6 declaration checks from the access controls and RC38
//! verify-merge cases. No claim about authentication, sessions or publication.
use crate::{
    checks::{self, Results},
    Db, Field, Obj, Set, Tok,
};

const POLICY: &str = "apm policy access-policy";
const PROFILE: &str = "apm profile access";
const WEBTOP: &str = "apm resource webtop";
const LOG: &str = "/Common/default-log-setting";
type Release = Option<[u32; 4]>;

pub(crate) fn modeled_kind(kind: &str) -> bool {
    matches!(kind, POLICY | PROFILE | WEBTOP)
}

fn body<'a>(o: &'a Obj) -> &'a [Tok<'a>] {
    o.fields.get("<body>").map_or(&[], |b| b.args.as_slice())
}

fn nominal(o: &Obj) -> bool {
    o.source == "baseline"
        && matches!(body(o), [key,level] if key.word=="level" && level.word=="nominal")
}

fn available(state: &Db) -> bool {
    state.get("sys provision apm").is_some_and(nominal)
        && state.get("sys provision ltm").is_none_or(nominal)
        && [
            "sys provision /Common/apm",
            "sys provision \"apm\"",
            "sys provision \"/Common/apm\"",
            "sys provision /Common/ltm",
            "sys provision \"ltm\"",
            "sys provision \"/Common/ltm\"",
        ]
        .iter()
        .all(|key| !state.contains_key(*key))
}

fn policy(o: &Obj, release: Release) -> bool {
    if o.kind != POLICY || !crate::asm_recovery::declaration(o, release) {
        return false;
    }
    let [key, value] = body(o) else { return false };
    let value = value.word;
    match key.word {
        "type" => value == "access-policy",
        "caption" => {
            value.len() <= 63
                && value
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphabetic)
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        }
        _ => false,
    }
}

fn reference<'a>(o: &'a Obj, release: Release) -> Option<&'a str> {
    if o.kind != PROFILE
        || !crate::asm_recovery::declaration(o, release)
        || checks::stock("ltm profile", &o.name)
        || matches!(
            o.name.as_str(),
            "/Common/dns" | "/Common/fasthttp" | "/Common/access" | LOG
        )
    {
        return None;
    }
    let [key, target, logs, items] = body(o) else {
        return None;
    };
    let [log] = items.group.as_deref()? else {
        return None;
    };
    (key.word == "access-policy"
        && logs.word == "log-settings"
        && log.word == LOG
        && checks::absolute(target.word)
        && target.word != o.name)
        .then_some(target.word)
}

fn alias(token: &str, name: &str) -> bool {
    let token = token.trim_matches('"');
    token == name || name.strip_prefix("/Common/") == Some(token)
}

fn mentions(tokens: &[Tok], name: &str) -> bool {
    tokens.iter().any(|t| match &t.group {
        Some(nested) => mentions(nested, name),
        None => alias(t.word, name),
    })
}

fn uses(o: &Obj, name: &str) -> bool {
    o.fields.values().any(|f| mentions(&f.args, name))
}

fn unique_candidate(state: &Db, kind: &str) -> bool {
    let prefix = format!("{kind} ");
    state
        .range(prefix.clone()..)
        .take_while(|(k, _)| k.starts_with(&prefix))
        .filter(|(_, o)| o.source == "candidate")
        .take(2)
        .count()
        == 1
}

fn pair(policy_obj: &Obj, profile: &Obj, state: &Db, release: Release) -> bool {
    if !policy(policy_obj, release)
        || reference(profile, release) != Some(policy_obj.name.as_str())
        || policy_obj.line >= profile.line
        || !unique_candidate(state, POLICY)
        || !unique_candidate(state, PROFILE)
    {
        return false;
    }
    let mut attached = false;
    for other in state.values() {
        if std::ptr::eq(other, policy_obj) || std::ptr::eq(other, profile) {
            continue;
        }
        if alias(&other.name, &profile.name)
            || alias(&other.name, &policy_obj.name)
            || (other.kind == "apm log-setting" && alias(&other.name, LOG))
            || uses(other, &policy_obj.name)
        {
            return false;
        }
        if !uses(other, &profile.name) {
            continue;
        }
        // Only one new listener may attach this profile. The listener
        // validator checks the complete profile list and service shape.
        if attached
            || other.kind != "ltm virtual"
            || other.source != "candidate"
            || profile.line >= other.line
            || body(policy_obj)[0].word != "type"
            || !other
                .fields
                .get("profiles")
                .and_then(Field::list)
                .is_some_and(|items| {
                    checks::pairs(items)
                        .any(|(n, settings)| n.word == profile.name && settings == Some(&[]))
                })
        {
            return false;
        }
        attached = true;
    }
    true
}

pub(crate) fn supported(o: &Obj, state: &Db, release: Release) -> bool {
    if !modeled_kind(&o.kind) || !crate::asm_recovery::declaration(o, release) || !available(state)
    {
        return false;
    }
    match o.kind.as_str() {
        WEBTOP => {
            matches!(body(o), [key,value] if key.word=="webtop-type" && value.word=="full")
                && unique_candidate(state, WEBTOP)
                && state.values().all(|other| {
                    std::ptr::eq(o, other)
                        || (!alias(&other.name, &o.name) && !uses(other, &o.name))
                })
        }
        POLICY => {
            unique_candidate(state, POLICY)
                && state.values().any(|profile| {
                    profile.kind == PROFILE
                        && profile.source == "candidate"
                        && pair(o, profile, state, release)
                })
        }
        PROFILE => reference(o, release)
            .and_then(|p| state.get(&format!("{POLICY} {p}")))
            .is_some_and(|p| pair(p, o, state, release)),
        _ => false,
    }
}

pub(crate) fn still_referenced(kind: &str, name: &str, state: &Db) -> bool {
    modeled_kind(kind)
        && state
            .values()
            .any(|o| (o.kind != kind || o.name != name) && uses(o, name))
}

pub(crate) fn deletable<'a, 'b: 'a>(
    o: &Obj,
    release: Release,
    state: &Db,
    mut prior: impl Iterator<Item = &'a Obj<'b>>,
) -> bool {
    if !modeled_kind(&o.kind) || still_referenced(&o.kind, &o.name, state) {
        return false;
    }
    if o.kind == POLICY {
        // The earlier profile deletion was itself checked against the full pair.
        return policy(o, release)
            && available(state)
            && prior.any(|old| reference(old, release) == Some(o.name.as_str()));
    }
    supported(o, state, release)
}

pub(crate) fn check(
    out: &mut Results,
    state: &Db,
    changed: &Set<String>,
    removed: &Set<String>,
    all: bool,
    release: Release,
) {
    if release != Some([17, 5, 1, 6]) {
        return;
    }
    for (key, o) in state {
        if !modeled_kind(&o.kind) {
            continue;
        }
        if (all || changed.contains(key)) && o.source == "candidate" {
            if !available(state) {
                out.issue(
                    key,o.source,o.line,"APM_BASELINE",
                    "Include the target's existing nominal APM provisioning in the baseline and confirm LTM is available. A proposed provision change cannot establish availability.",
                    false,
                );
            } else if !supported(o, state, release) && o.kind != WEBTOP {
                out.issue(
                    key,o.source,o.line,"APM_PAIR",
                    "Create one new access policy before its new profile, use distinct /Common names and the default log setting, and check for existing users or overlapping names.",
                    false,
                );
            }
        }
        if o.kind != PROFILE {
            continue;
        }
        let (fields, repeated) = crate::parser::fields(body(o), o.source);
        if repeated {
            continue;
        }
        if let Some(name) = fields
            .get("access-policy")
            .and_then(Field::val)
            .filter(|n| checks::absolute(n))
        {
            let target = format!("{POLICY} {name}");
            if removed.contains(&target) && !state.contains_key(&target) {
                out.issue(
                    key,o.source,o.line,"REMOVED_DEPENDENCY",
                    "An access profile still references this policy. Remove the attachment before removing the policy.",
                    true,
                );
            }
            out.edges.entry(target).or_default().insert(key.clone());
        }
    }
}
