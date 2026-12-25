// ASM declarations and the single unconditional action observed in
// the RC30/RC34 merge cases. Policy content, publication and enforcement are
// outside this model. Never infer the prior content of an existing policy.
use crate::{Db, Field, Obj, Tok};
pub(crate) mod attachment;
mod held;
pub(crate) use held::{held_binding, historical_merge, risk};
pub(crate) use held::guard_risk;

fn name(s: &str) -> bool {
    s.len() <= 63
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        && !matches!(s, "all" | "none" | "default")
}

pub(crate) fn declaration(o: &Obj, release: Option<[u32; 4]>) -> bool {
    release == Some([17, 5, 1, 6])
        && o.source == "candidate"
        && !o.repeated
        && o.name.strip_prefix("/Common/").is_some_and(name)
}

pub(crate) fn policy(o: &Obj, release: Option<[u32; 4]>) -> bool {
    if o.kind != "asm policy" || !declaration(o, release) {
        return false;
    }
    // An empty declaration is modeled as new object presence only. A
    // reference to it still needs an explicit active state below.
    if o.fields.is_empty() {
        return true;
    }
    let active = o.fields.contains_key("active");
    if active == o.fields.contains_key("inactive") {
        return false;
    }
    let val = |key: &str| o.fields.get(key).and_then(Field::val);
    let security = val("policy-type") == Some("security");
    let blocking = matches!(val("blocking-mode"), Some("enabled" | "disabled"));
    let utf8 = val("encoding") == Some("utf-8");
    match o.fields.len() {
        1 => true,
        3 => active && security && blocking,
        4 => active && blocking && utf8 && val("policy-builder") == Some("disabled"),
        5 => {
            security
                && blocking
                && utf8
                && matches!(val("policy-builder"), Some("enabled" | "disabled"))
        }
        _ => false,
    }
}

pub(crate) fn coverage(key: &str, base: &Db, state: &Db, release: Option<[u32; 4]>) -> bool {
    match (base.get(key), state.get(key)) {
        (None, Some(o)) | (Some(o), None) => policy(o, release),
        _ => false,
    }
}

fn body<'a>(tokens: &'a [Tok<'a>], key: &str) -> Option<&'a [Tok<'a>]> {
    let [k, v] = tokens else { return None };
    if k.group.is_some() || k.word != key {
        return None;
    }
    v.group.as_deref()
}

pub(crate) fn single_action<'a>(
    o: &'a Obj<'_>,
    control: &str,
    release: Option<[u32; 4]>,
) -> Option<&'a [Tok<'a>]> {
    if o.kind != "ltm policy"
        || !declaration(o, release)
        || o.fields.len() != 4
        || o.fields.get("strategy")?.val()? != "/Common/first-match"
    {
        return None;
    }
    for (key, expected) in [("controls", control), ("requires", "http")] {
        let [v] = o.fields.get(key)?.list()? else {
            return None;
        };
        if v.group.is_some() || v.word != expected {
            return None;
        }
    }
    let rules = o.fields.get("rules")?.list()?;
    let rule = rules.first()?.word;
    if !name(rule) {
        return None;
    }
    let action = body(body(body(rules, rule)?, "actions")?, "0")?;
    action.iter().all(|t| t.group.is_none()).then_some(action)
}

pub(crate) fn binding(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    if routed_binding(o, state, release) {
        return true;
    }
    let Some([asm, enable, key, target]) = single_action(o, "asm", release) else {
        return false;
    };
    [asm.word, enable.word, key.word] == ["asm", "enable", "policy"]
        && state
            .get(&format!("asm policy {}", target.word))
            .is_some_and(|p| policy(p, release) && p.fields.contains_key("active"))
}

// Check only the stock profile reference observed in the log-enabled cases.
// Neither availability on an arbitrary target nor log delivery is inferred.
pub(crate) fn builtin_log(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    if !declaration(o, release)
        || o.kind != "ltm virtual"
        || state.contains_key(r#"security log profile "/Common/Log illegal requests""#)
        || state.contains_key("security log profile /Common/Log illegal requests")
    {
        return false;
    }
    let list = |key: &str| o.fields.get(key).and_then(Field::list).unwrap_or_default();
    let [log] = list("security-log-profiles") else {
        return false;
    };
    let [attached, options] = list("policies") else {
        return false;
    };
    log.word == r#""/Common/Log illegal requests""#
        && options.group.as_deref() == Some(&[])
        && ["/Common/websecurity", "/Common/http"].iter().all(|stock| {
            crate::checks::pairs(list("profiles"))
                .any(|(t, params)| t.word == *stock && params == Some(&[]))
        })
        && state
            .get(&format!("ltm policy {}", attached.word))
            .is_some_and(|p| binding(p, state, release) || held_binding(p, state, release))
}

// User-supplied inverses must release the same dependencies as generated
// scripts. Limit each scan to the kinds and fields used by these bindings.
pub(crate) fn still_referenced(
    kind: &str,
    name: &str,
    state: &Db,
    release: Option<[u32; 4]>,
) -> bool {
    fn mentions(items: &[Tok], name: &str) -> bool {
        items.iter().any(|t| match &t.group {
            Some(children) => mentions(children, name),
            None => t.word.trim_matches('"') == name,
        })
    }
    // Even a policy outside creation-only recovery may have concrete pool
    // dependencies. Inspect action blocks, never host/path condition values.
    // A final empty graph cannot prove a pool-first inverse was executable.
    fn forwards_to(o: &Obj, name: &str) -> bool {
        let Some(rules) = o.fields.get("rules").and_then(Field::list) else {
            return false;
        };
        crate::checks::pairs(rules).any(|(_, rule)| {
            rule.unwrap_or_default().windows(2).any(|pair| {
                pair[0].word == "actions"
                    && pair[1].group.as_deref().is_some_and(|actions| {
                        crate::checks::pairs(actions).any(|(_, action)| {
                            let terms = action.unwrap_or_default();
                            terms.iter().any(|t| t.word == "forward")
                                && terms.windows(2).any(|target| {
                                    let pool = target[1].word.trim_matches('"');
                                    target[0].word == "pool"
                                        && (pool == name
                                            || !pool.contains('/')
                                                && name.strip_prefix("/Common/") == Some(pool))
                                })
                        })
                    })
            })
        })
    }
    state.values().any(|o| {
        let field = match (kind, o.kind.as_str()) {
            ("asm policy", "ltm policy") => "rules",
            ("asm policy", "asm policy") => "parent-policy",
            ("ltm policy", "ltm virtual") => "policies",
            ("ltm rule", "ltm virtual") => "rules",
            ("ltm profile http", "ltm virtual") => "profiles",
            ("ltm profile http", "ltm profile http") => "defaults-from",
            ("ltm pool", "ltm virtual") => "pool",
            // Retain all literal references, including choices on a branch
            // that a particular request would not take.
            ("ltm pool", "ltm rule") if release == Some([17, 5, 1, 6]) => {
                return o.fields.get("<body>").is_some_and(|body|
                    crate::flow::references_pool(&body.args, name));
            }
            ("ltm pool", "ltm policy")
                if crate::transaction::forwarding_policy(o, state, release)
                    || routed_binding(o, state, release) =>
            {
                "rules"
            }
            ("ltm pool", "ltm policy") if release == Some([17, 5, 1, 6]) => {
                return forwards_to(o, name);
            }
            _ => return false,
        };
        o.fields.get(field).is_some_and(|f| mentions(&f.args, name))
    })
}

// Creation-only coverage for enable rules with a terminal fallback. A
// conditional rule on its own cannot establish protection for other paths.
pub(crate) fn routed_binding(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    routed_shape(o, state, release, false)
        || crate::http_routing::guarded_route(o, state, release)
        || literal_route(o, state, release) && crate::dns::waf_site(state, release)
}

// Literal host equality is used in the draft warning and in complete
// DNS publications. This shape alone cannot qualify a policy for rollback.
pub(crate) fn literal_route(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    routed_shape(o, state, release, true)
}

fn routed_shape(o: &Obj, state: &Db, release: Option<[u32; 4]>, draft: bool) -> bool {
    if !declaration(o, release)
        || o.kind != "ltm policy"
        || o.fields.len() != 4
        || o.fields.get("strategy").and_then(Field::val) != Some("/Common/first-match")
    {
        return false;
    }
    let list = |key: &str| o.fields.get(key).and_then(Field::list).unwrap_or_default();
    let forwarding = match list("controls") {
        [a] if a.word == "asm" => false,
        [a, b] if a.word == "asm" && b.word == "forwarding" => true,
        _ => return false,
    };
    if !matches!(list("requires"),[v] if v.word=="http") {
        return false;
    }
    let rules = list("rules");
    if !matches!(rules.len(), 2 | 4)
        || (rules.len() == 2 && forwarding)
        || (rules.len() == 4 && rules[0].word == rules[2].word)
    {
        return false;
    }
    let mut target = None;
    for (j, pair) in rules.chunks_exact(2).enumerate() {
        if !name(pair[0].word) {
            return false;
        }
        let Some(body) = pair[1].group.as_deref() else {
            return false;
        };
        let (parts, dup) = crate::fields(body, o.source);
        let conditional = rules.len() == 4 && j == 0;
        if dup
            || parts.len() != if conditional { 3 } else { 2 }
            || parts.get("ordinal").and_then(Field::val) != Some(if j == 0 { "0" } else { "1" })
        {
            return false;
        }
        if conditional {
            let Some([index, cond]) = parts.get("conditions").and_then(Field::list) else {
                return false;
            };
            let Some(tokens) = cond.group.as_deref() else {
                return false;
            };
            let host = draft && forwarding && crate::http_routing::simple_host(tokens);
            if index.word != "0" || !(crate::http_routing::simple_prefix(tokens) || host) {
                return false;
            }
        }
        let Some([index, action, tail @ ..]) = parts.get("actions").and_then(Field::list) else {
            return false;
        };
        let Some([a, e, k, n]) = action.group.as_deref() else {
            return false;
        };
        if index.word != "0"
            || [a.word, e.word, k.word] != ["asm", "enable", "policy"]
            || target.is_some_and(|old| old != n.word)
        {
            return false;
        }
        target = Some(n.word);
        if conditional && forwarding {
            let [key, action] = tail else { return false };
            let Some([f, s, k, p]) = action.group.as_deref() else {
                return false;
            };
            if key.word != "1"
                || [f.word, s.word, k.word] != ["forward", "select", "pool"]
                || !p.word.strip_prefix("/Common/").is_some_and(name)
                || !state.contains_key(&format!("ltm pool {}", p.word))
            {
                return false;
            }
        } else if !tail.is_empty() {
            return false;
        }
    }
    target
        .and_then(|n| state.get(&format!("asm policy {n}")))
        .is_some_and(|p| {
            policy(p, release)
                && p.fields.len() == 5
                && p.fields.contains_key("active")
                && p.fields.get("blocking-mode").and_then(Field::val) == Some("enabled")
                && p.fields.get("policy-builder").and_then(Field::val) == Some("disabled")
        })
}
