//! Creation-only rollback coverage for literal HTTP forwarding policies.
//! Never use a route selected for one request to prune other pool dependencies.
use crate::{asm_recovery, fields, flow, Db, Field, Obj, Tok};

mod methods;
mod recovery;
mod service;
pub(crate) use service::{guarded_route, method_service};

/// A reversible set of newly created objects can still be unsafe to route.
/// Return a reason only for the same complete graph as the inverse checker.
pub(crate) fn route_hazard(state: &Db, release: Option<[u32; 4]>) -> Option<&'static str> {
    if state.len() != 9 {
        return None;
    }
    let policy = state.values().find(|o| o.kind == "ltm policy")?;
    service::held_route(policy, state, release)
}

fn identifier(name: &str) -> bool {
    name.len() <= 63
        && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        && !matches!(name, "all" | "none" | "default")
}

fn target(actions: &[Tok], state: &Db) -> bool {
    let [id, body] = actions else { return false };
    if id.word != "0" {
        return false;
    }
    let Some(parts) = body.group.as_deref() else {
        return false;
    };
    let pool = match parts {
        [f, s, k, p] if (f.word, s.word, k.word) == ("forward", "select", "pool") => p.word,
        [f, r, s, k, p]
            if (f.word, r.word, s.word, k.word) == ("forward", "request", "select", "pool") =>
        {
            p.word
        }
        _ => return false,
    };
    pool.strip_prefix("/Common/").is_some_and(identifier)
        && state.contains_key(&format!("ltm pool {pool}"))
}

fn hostname(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn path(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= 512
        && !s.contains("//")
        && !s.split('/').any(|segment| matches!(segment, "." | ".."))
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
}

fn predicate(tokens: &[Tok]) -> Option<&'static str> {
    // Require an explicit selector and bounded simple literals in addition
    // to the trace grammar. No embedded Tcl, escaped text or substitutions.
    if !flow::literal_condition(tokens) {
        return None;
    }
    let [field, part, ..] = tokens else {
        return None;
    };
    let kind = match (field.word, part.word) {
        ("http-host", "host") => "host",
        ("http-uri", "path") => "path",
        ("http-uri", "all") => "uri",
        _ => return None,
    };
    let values = tokens.iter().find_map(|t| t.group.as_deref())?;
    if !(1..=2).contains(&values.len()) || values.len() == 2 && values[0].word == values[1].word {
        return None;
    }
    let valid = if kind == "host" { hostname } else { path };
    values.iter().all(|v| valid(v.word)).then_some(kind)
}

pub(crate) fn simple_prefix(tokens: &[Tok]) -> bool {
    matches!(tokens, [_, _, op, key, values] if op.word=="starts-with" && key.word=="values"
        && matches!(values.group.as_deref(),Some([_])))
        && predicate(tokens) == Some("path")
}

pub(crate) fn simple_host(tokens: &[Tok]) -> bool {
    matches!(tokens, [_, _, op, key, values] if op.word=="equals" && key.word=="values"
        && matches!(values.group.as_deref(),Some([_])))
        && predicate(tokens) == Some("host")
}

fn conditions(list: &[Tok], single: bool) -> bool {
    match list {
        [zero, first] if zero.word == "0" => first.group.as_deref().and_then(predicate).is_some(),
        [zero, first, one, second] if single && zero.word == "0" && one.word == "1" => {
            first.group.as_deref().and_then(predicate) == Some("host")
                && second.group.as_deref().and_then(predicate) == Some("path")
        }
        _ => false,
    }
}

pub(crate) fn supported(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    if method_service(o, state, release)
        || service::single_route(o, state, release)
        || service::held_route(o, state, release).is_some()
    {
        return true;
    }
    if o.kind != "ltm policy"
        || !asm_recovery::declaration(o, release)
        || o.fields.get("strategy").and_then(Field::val) != Some("/Common/first-match")
        || o.fields.len() != 4
            && !(o.fields.len() == 5
                && o.fields.get("status").and_then(Field::val) == Some("published"))
    {
        return false;
    }
    for (key, expected) in [("controls", "forwarding"), ("requires", "http")] {
        if !matches!(o.fields.get(key).and_then(Field::list), Some([t]) if t.word == expected) {
            return false;
        }
    }
    let Some(rules) = o.fields.get("rules").and_then(Field::list) else {
        return false;
    };
    if !matches!(rules.len(), 2 | 4) {
        return false;
    }
    let single = rules.len() == 2;
    if !single && rules[0].word == rules[2].word {
        return false;
    }
    let mut order = Vec::new();
    let mut conditional = false;
    for rule in rules.chunks_exact(2) {
        let Some(body) = rule[1].group.as_deref() else {
            return false;
        };
        if !identifier(rule[0].word) {
            return false;
        }
        let (settings, repeated) = fields(body, o.source);
        if repeated
            || settings
                .keys()
                .any(|key| !matches!(*key, "ordinal" | "conditions" | "actions"))
        {
            return false;
        }
        let ordinal = match settings.get("ordinal") {
            // Older unconditional single-action policies have their own
            // model, including TLS listeners. Do not alter that scope.
            None if single && settings.contains_key("conditions") => 0,
            Some(f) => match f.val() {
                Some("0") => 0,
                Some("1") if !single => 1,
                Some("20") if !single => 20,
                _ => return false,
            },
            _ => return false,
        };
        order.push(ordinal);
        if let Some(c) = settings.get("conditions") {
            if !c.list().is_some_and(|list| conditions(list, single)) {
                return false;
            }
            conditional = true;
        }
        if !settings
            .get("actions")
            .and_then(Field::list)
            .is_some_and(|list| target(list, state))
        {
            return false;
        }
    }
    // Keep the adjacent and gapped orderings from the paired merge receipts.
    // Omitted or tied ordinals cannot establish a two-rule first match.
    order.sort_unstable();
    single || conditional && matches!(order.as_slice(), [0, 1] | [1, 20])
}
