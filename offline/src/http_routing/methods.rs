//! Creation-only inventory checks for literal request method routing.
//! The paired methods, methodguard and methodmore merges establish neither
//! the method sent by a client nor that an ASM decision was enforced.
use super::{
    identifier,
    service::{destination, rule},
    simple_host, simple_prefix, Obj, Tok,
};

fn literal_method(tokens: &[Tok], compound: bool) -> bool {
    let [m, flags @ .., v, values] = tokens else {
        return false;
    };
    if m.word != "http-method" || v.word != "values" || flags.len() > 3 {
        return false;
    }
    let Some(values) = values.group.as_deref() else {
        return false;
    };
    if !(1..=3).contains(&values.len()) {
        return false;
    }
    let words = flags.iter().map(|t| t.word).collect::<Vec<_>>();
    match words.as_slice() {
        ["all", "equals"] if !compound || values.len() == 1 => (),
        _ if compound => return false,
        ["all"] | ["equals"] | ["request", "all", "equals"] if values.len() == 1 => (),
        ["all", "not", "equals"] if values.len() == 2 => (),
        ["all", "case-sensitive" | "case-insensitive", "equals"] if values.len() == 1 => {
            return values[0].word.eq_ignore_ascii_case("POST");
        }
        _ => return false,
    }
    // Keep unqualified lower-case comparisons and unknown extension verbs
    // outside the model, even when a declaration was accepted.
    values.iter().enumerate().all(|(i, t)| {
        matches!(
            t.word,
            "GET" | "HEAD" | "PUT" | "POST" | "DELETE" | "PATCH" | "OPTIONS" | "QATEST" | "REPORT"
        ) && !values[..i].iter().any(|old| old.word == t.word)
    })
}

fn predicates(entries: &[Tok]) -> bool {
    let [zero, method, tail @ ..] = entries else {
        return false;
    };
    if zero.word != "0"
        || !method
            .group
            .as_deref()
            .is_some_and(|terms| literal_method(terms, !tail.is_empty()))
    {
        return false;
    }
    match tail {
        [] => true,
        [one, test] if one.word == "1" => test
            .group
            .as_deref()
            .is_some_and(|t| simple_host(t) || simple_prefix(t)),
        [one, host, two, path] if one.word == "1" && two.word == "2" => {
            host.group.as_deref().is_some_and(simple_host)
                && path.group.as_deref().is_some_and(simple_prefix)
        }
        _ => false,
    }
}

pub(super) fn route<'a>(policy: &Obj<'a>, guard: Option<&str>, default: &str) -> Option<&'a str> {
    if policy.fields.get("strategy")?.val()? != "/Common/first-match" {
        return None;
    }
    match policy.fields.get("controls")?.list()? {
        [f] if f.word == "forwarding" && guard.is_none() => (),
        [a, f] if a.word == "asm" && f.word == "forwarding" && guard.is_some() => (),
        _ => return None,
    }
    let first = rule(policy)?;
    if !predicates(first.tests) {
        return None;
    }
    let tail = first.tail;
    if !tail.is_empty() || guard.is_some() {
        let [second, other] = tail else { return None };
        let [o, i, a, rest] = other.group.as_deref()? else {
            return None;
        };
        if !identifier(second.word)
            || second.word == first.name
            || [o.word, i.word, a.word] != ["ordinal", "1", "actions"]
            || destination(rest.group.as_deref()?, guard)? != default
        {
            return None;
        }
    }
    destination(first.actions, guard)
}
