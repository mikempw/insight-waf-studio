//! Creation-only removal for ambiguous first-match behavior observed in
//! paired merges. Identify every target without choosing a winning rule or
//! inferring publication, implicit ordinals or an implicit select action.
use super::{
    hostname, identifier, path,
    service::{self, destination},
    simple_host, simple_prefix, Obj, Tok,
};

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Route<'a> {
    pub code: &'static str,
    pub pool: &'a str,
    pub fallback: Option<&'a str>,
}

#[derive(PartialEq)]
enum Test<'a> {
    Any,
    Host,
    HostPrefix,
    Prefix(&'a str),
    Exact(&'a str),
}

fn predicate<'a>(tests: &[Tok<'a>]) -> Option<Test<'a>> {
    let [id, first, rest @ ..] = tests else {
        return None;
    };
    if id.word != "0" {
        return None;
    }
    let t = first.group.as_deref()?;
    if simple_host(t) {
        return match rest {
            [] => Some(Test::Host),
            [id, second] if id.word == "1" && simple_prefix(second.group.as_deref()?) => {
                Some(Test::HostPrefix)
            }
            _ => None,
        };
    }
    let [http, part, op, key, values] = t else {
        return None;
    };
    let [value] = values.group.as_deref()? else {
        return None;
    };
    if !rest.is_empty()
        || [http.word, part.word, key.word] != ["http-uri", "path", "values"]
        || !path(value.word)
    {
        return None;
    }
    match op.word {
        "starts-with" => Some(Test::Prefix(value.word)),
        "equals" => Some(Test::Exact(value.word)),
        _ => None,
    }
}

struct Rule<'a> {
    ordinal: Option<&'a str>,
    condition: Test<'a>,
    pool: &'a str,
    select: bool,
}

fn rule<'a>(tokens: &[Tok<'a>]) -> Option<Rule<'a>> {
    let (ordinal, rest) = match tokens {
        [o, n, rest @ ..] if o.word == "ordinal" => (Some(n.word), rest),
        _ => (None, tokens),
    };
    let (condition, rest) = match rest {
        [c, tests, rest @ ..] if c.word == "conditions" => {
            (predicate(tests.group.as_deref()?)?, rest)
        }
        _ => (Test::Any, rest),
    };
    let [actions, body] = rest else { return None };
    if actions.word != "actions" {
        return None;
    }
    let entries = body.group.as_deref()?;
    let (pool, select) = if let Some(target) = destination(entries, None) {
        (target, true)
    } else {
        let [id, action] = entries else { return None };
        let [forward, key, target] = action.group.as_deref()? else {
            return None;
        };
        if [id.word, forward.word, key.word] != ["0", "forward", "pool"] {
            return None;
        }
        (target.word, false)
    };
    Some(Rule {
        ordinal,
        condition,
        pool,
        select,
    })
}

// The paired merges accepted these single-rule declarations. A complete
// inverse can remove the entire new policy before either pool without
// deciding which duplicate entry survives or which action takes precedence.
fn ambiguous<'a>(policy: &Obj<'a>) -> Option<Route<'a>> {
    let service::Rule {
        tests,
        actions,
        tail: [],
        ..
    } = service::rule(policy)?
    else {
        return None;
    };
    let [zero, condition, rest @ ..] = tests else {
        return None;
    };
    if zero.word != "0" {
        return None;
    }
    let test = condition.group.as_deref()?;
    if let Some(pool) = destination(actions, None) {
        let code = match rest {
            [] => {
                let [http, part, op, key, values] = test else {
                    return None;
                };
                let [value] = values.group.as_deref()? else {
                    return None;
                };
                if [http.word, part.word, op.word, key.word]
                    != ["http-uri", "host", "equals", "values"]
                    || !hostname(value.word)
                    || !value.word.contains('.')
                {
                    return None;
                }
                "POLICY_URI_HOST"
            }
            [id, second]
                if id.word == "0"
                    && simple_prefix(test)
                    && simple_host(second.group.as_deref()?) =>
            {
                "POLICY_CONDITION_INDEX"
            }
            _ => return None,
        };
        return Some(Route {
            code,
            pool,
            fallback: None,
        });
    }
    let [_, _, second, action] = actions else {
        return None;
    };
    let [f, s, k, target] = action.group.as_deref()? else {
        return None;
    };
    if !rest.is_empty()
        || !simple_prefix(test)
        || [f.word, s.word, k.word] != ["forward", "select", "pool"]
    {
        return None;
    }
    // Scope::Held checks both pools and requires the second action to
    // reference the listener default, distinct from the first pool.
    Some(Route {
        code: match second.word {
            "0" => "POLICY_ACTION_INDEX",
            "1" => "POLICY_MULTIPLE_FORWARD",
            _ => return None,
        },
        pool: destination(&actions[..2], None)?,
        fallback: Some(target.word),
    })
}

pub(super) fn route<'a>(policy: &Obj<'a>) -> Option<Route<'a>> {
    if policy.kind != "ltm policy"
        || policy.fields.get("strategy")?.val()? != "/Common/first-match"
        || !matches!(policy.fields.get("controls")?.list()?, [f] if f.word == "forwarding")
        || !matches!(policy.fields.get("requires")?.list()?, [h] if h.word == "http")
    {
        return None;
    }
    let [name, body, tail @ ..] = policy.fields.get("rules")?.list()? else {
        return None;
    };
    if !identifier(name.word) {
        return None;
    }
    let Some(first) = rule(body.group.as_deref()?) else {
        return ambiguous(policy);
    };
    let pool = first.pool;
    if tail.is_empty() {
        if first.ordinal != Some("0") {
            return None;
        }
        let code = match (policy.fields.len(), first.select, first.condition) {
            (5, true, Test::Host | Test::HostPrefix | Test::Prefix(_))
                if policy.fields.get("status")?.val()? == "draft" =>
            {
                "POLICY_DRAFT"
            }
            (4, false, Test::Prefix(_)) => "POLICY_SELECT",
            _ => return None,
        };
        return Some(Route {
            code,
            pool,
            fallback: None,
        });
    }

    let [other, body] = tail else { return None };
    if policy.fields.len() != 4
        || !identifier(other.word)
        || name.word.eq_ignore_ascii_case(other.word)
    {
        return None;
    }
    let second = rule(body.group.as_deref()?)?;
    if !first.select || !second.select {
        return None;
    }
    let code = match (
        first.ordinal,
        second.ordinal,
        first.condition,
        second.condition,
    ) {
        (Some("0"), Some("1"), Test::Any, Test::Prefix(_)) => "POLICY_SHADOW",
        (Some("0"), Some("1"), Test::Prefix(a), Test::Prefix(b)) if a == b => "POLICY_SHADOW",
        (Some("0"), Some("1"), Test::Prefix(a), Test::Exact(b)) if b.starts_with(a) => {
            "POLICY_SHADOW"
        }
        (Some("1"), Some("1"), Test::Prefix(a), Test::Exact(b)) if b.starts_with(a) => {
            "POLICY_ORDINAL"
        }
        (None, None | Some("1"), Test::Exact(b), Test::Prefix(a)) if b.starts_with(a) => {
            "POLICY_ORDINAL"
        }
        _ => return None,
    };
    Some(Route {
        code,
        pool,
        fallback: Some(second.pool),
    })
}

#[cfg(test)]
mod tests;
