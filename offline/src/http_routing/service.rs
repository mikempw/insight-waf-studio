//! Whole-service rollback scope for the paired HTTP route and method merges.
//! Every branch and both member addresses must be accounted for. This is
//! inventory recovery only, independent of TMM policy evaluation.
use super::{
    asm_recovery, identifier, methods, recovery, simple_host, simple_prefix, Db, Obj, Tok,
};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, PartialEq)]
enum Scope<'a> {
    Method,
    Single,
    Guarded,
    Held(recovery::Route<'a>),
}

fn address(s: &str) -> Option<Ipv4Addr> {
    let ip = s.parse::<Ipv4Addr>().ok()?;
    ((1..=223).contains(&ip.octets()[0]) && !ip.is_loopback() && !ip.is_link_local()).then_some(ip)
}

fn endpoint(s: &str) -> Option<(&str, u16)> {
    let (name, port) = s.split_once(':')?;
    let parsed = port.parse::<u16>().ok()?;
    (parsed > 0 && parsed.to_string() == port).then_some((name, parsed))
}

fn backend(pool: &str, db: &Db) -> Option<(Ipv4Addr, u16)> {
    let p = db.get(&format!("ltm pool {pool}"))?;
    if p.fields.len() != 2 || p.fields.get("monitor")?.val()? != "/Common/http" {
        return None;
    }
    let [member, opts] = p.fields.get("members")?.list()? else {
        return None;
    };
    let (node, port) = endpoint(member.word)?;
    let [key, ip] = opts.group.as_deref()? else {
        return None;
    };
    let n = db.get(&format!("ltm node {node}"))?;
    if n.fields.len() != 1 || key.word != "address" || n.fields.get("address")?.val()? != ip.word {
        return None;
    }
    Some((address(ip.word)?, port))
}

pub(super) fn destination<'a>(entries: &[Tok<'a>], guard: Option<&str>) -> Option<&'a str> {
    let entries = if let Some(name) = guard {
        let [id, body, rest @ ..] = entries else {
            return None;
        };
        let [a, e, k, p] = body.group.as_deref()? else {
            return None;
        };
        if [id.word, a.word, e.word, k.word, p.word] != ["0", "asm", "enable", "policy", name] {
            return None;
        }
        rest
    } else {
        entries
    };
    let [id, action] = entries else { return None };
    let [f, s, k, pool] = action.group.as_deref()? else {
        return None;
    };
    (id.word == if guard.is_some() { "1" } else { "0" }
        && [f.word, s.word, k.word] == ["forward", "select", "pool"])
    .then_some(pool.word)
}

fn modeled(state: &Db, policy: &Obj, release: Option<[u32; 4]>, scope: Scope<'_>) -> Option<()> {
    // Two new single-node pools, one attached policy, one TCP
    // listener and optionally one uniform blocking guard. No imported pools,
    // hidden defaults, unrelated edits or implicit attachment discovery.
    if !matches!(state.len(), 9 | 10)
        || !crate::dns::modeled_lab(state)
        || policy.kind != "ltm policy"
        || !asm_recovery::declaration(policy, release)
    {
        return None;
    }
    let mut listener = None;
    let mut guard = None;
    let mut names = crate::Set::new();
    for o in state.values().filter(|o| o.source != "baseline") {
        if !asm_recovery::declaration(o, release)
            || !crate::isolated_recovery::partition(o.name.strip_prefix("/Common/")?)
            || !names.insert(o.name.to_ascii_lowercase())
        {
            return None;
        }
        match o.kind.as_str() {
            "asm policy"
                if guard.is_none()
                    && asm_recovery::policy(o, release)
                    && o.fields.len() == 5
                    && o.fields.contains_key("active")
                    && o.fields.get("blocking-mode")?.val()? == "enabled"
                    && o.fields.get("policy-builder")?.val()? == "disabled" =>
            {
                guard = Some(o.name.as_str())
            }
            "ltm virtual" if listener.is_none() => listener = Some(o),
            "ltm policy" if o.name == policy.name => (),
            "ltm node" | "ltm pool" => (),
            _ => return None,
        }
    }
    if names.len() != 6 + usize::from(guard.is_some()) {
        return None;
    }
    let v = listener?;
    if v.fields.len() != 5
        || v.fields.get("ip-protocol")?.val()? != "tcp"
        || !matches!(v.fields.get("policies")?.list()?,[t,opts] if t.word==policy.name&&opts.group.as_deref()==Some(&[]))
        || crate::bindings::stock_profiles(v)? != (true, guard.is_some())
    {
        return None;
    }
    let mut tls = false;
    for (t, opts) in crate::checks::pairs(v.fields.get("profiles")?.list()?) {
        match (t.word, opts) {
            ("/Common/tcp" | "/Common/http" | "/Common/websecurity", Some([])) => (),
            ("/Common/clientssl", Some(_)) if scope == Scope::Method && !tls => tls = true,
            _ => return None,
        }
    }
    let (vip, _) = endpoint(v.fields.get("destination")?.val()?)?;
    let host = address(vip.strip_prefix("/Common/")?)?;
    let main = v.fields.get("pool")?.val()?;
    let other = match scope {
        Scope::Method => methods::route(policy, guard, main)?,
        Scope::Single if guard.is_none() => single(policy)?,
        Scope::Single => return None,
        Scope::Guarded => guarded(policy, guard?, main)?,
        Scope::Held(route) => {
            if guard.is_some()
                || v.line <= policy.line
                || route.fallback.is_some_and(|name| name != main)
                || main.eq_ignore_ascii_case(route.pool)
                || !matches!(v.fields.get("profiles")?.list()?, [t, a, h, b]
                    if t.word == "/Common/tcp" && h.word == "/Common/http"
                    && a.group.as_deref() == Some(&[]) && b.group.as_deref() == Some(&[]))
            {
                return None;
            }
            for name in [main, route.pool] {
                let p = state.get(&format!("ltm pool {name}"))?;
                let member = p.fields.get("members")?.list()?.first()?;
                let (node, _) = endpoint(member.word)?;
                if p.line >= policy.line || state.get(&format!("ltm node {node}"))?.line >= p.line {
                    return None;
                }
            }
            route.pool
        }
    };
    let (a, pa) = backend(main, state)?;
    let (b, pb) = backend(other, state)?;
    (a != b && host != a && host != b && pa == pb).then_some(())
}

pub(super) fn held_route(
    policy: &Obj,
    state: &Db,
    release: Option<[u32; 4]>,
) -> Option<&'static str> {
    let route = recovery::route(policy)?;
    modeled(state, policy, release, Scope::Held(route))?;
    Some(route.code)
}

pub(crate) fn method_service(policy: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    modeled(state, policy, release, Scope::Method).is_some()
}

pub(super) fn single_route(policy: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    modeled(state, policy, release, Scope::Single).is_some()
}

pub(crate) fn guarded_route(policy: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    modeled(state, policy, release, Scope::Guarded).is_some()
}

pub(super) struct Rule<'a, 'b> {
    pub name: &'a str,
    pub tests: &'b [Tok<'a>],
    pub actions: &'b [Tok<'a>],
    pub tail: &'b [Tok<'a>],
}
pub(super) fn rule<'a, 'b>(policy: &'b Obj<'a>) -> Option<Rule<'a, 'b>> {
    if policy.fields.len() != 4
        || !matches!(policy.fields.get("requires")?.list()?,[h] if h.word=="http")
    {
        return None;
    }
    let [name, body, tail @ ..] = policy.fields.get("rules")?.list()? else {
        return None;
    };
    let [o, n, c, tests, k, actions] = body.group.as_deref()? else {
        return None;
    };
    if !identifier(name.word)
        || [o.word, n.word, c.word, k.word] != ["ordinal", "0", "conditions", "actions"]
    {
        return None;
    }
    Some(Rule {
        name: name.word,
        tests: tests.group.as_deref()?,
        actions: actions.group.as_deref()?,
        tail,
    })
}

// One rule and exactly one selected pool. Neither best-match nor all-match
// can introduce priority competition in this shape. Multi-rule plans stay held.
fn single<'a>(policy: &Obj<'a>) -> Option<&'a str> {
    if !matches!(
        policy.fields.get("strategy")?.val()?,
        "/Common/best-match" | "/Common/all-match"
    ) || !matches!(policy.fields.get("controls")?.list()?,[f] if f.word=="forwarding")
    {
        return None;
    }
    let Rule {
        tests,
        actions,
        tail: [],
        ..
    } = rule(policy)?
    else {
        return None;
    };
    match tests {
        [zero, test] if zero.word == "0" => {
            let body = test.group.as_deref()?;
            if !simple_host(body) && !simple_prefix(body) {
                return None;
            }
        }
        [zero, h, one, p]
            if zero.word == "0"
                && one.word == "1"
                && simple_host(h.group.as_deref()?)
                && simple_prefix(p.group.as_deref()?) =>
        {
            ()
        }
        _ => return None,
    }
    destination(actions, None)
}

// The exact same active, blocking guard must lead both branches. A fallback
// without a forwarding action keeps the listener's explicit default pool.
fn guarded<'a>(policy: &Obj<'a>, guard: &str, main: &str) -> Option<&'a str> {
    if policy.fields.get("strategy")?.val()? != "/Common/first-match"
        || !matches!(policy.fields.get("controls")?.list()?,[a,f] if a.word=="asm"&& f.word=="forwarding")
    {
        return None;
    }
    let Rule {
        name: first,
        tests: [id, test],
        actions,
        tail: [second, otherwise],
    } = rule(policy)?
    else {
        return None;
    };
    let [o, n, k, body] = otherwise.group.as_deref()? else {
        return None;
    };
    if !identifier(second.word)
        || first.eq_ignore_ascii_case(second.word)
        || [id.word, o.word, k.word] != ["0", "ordinal", "actions"]
    {
        return None;
    }
    let cond = test.group.as_deref()?;
    let fallback = body.group.as_deref()?;
    match fallback {
        [idx, action] => {
            let [a, e, k, p] = action.group.as_deref()? else {
                return None;
            };
            if [idx.word, a.word, e.word, k.word, p.word] != ["0", "asm", "enable", "policy", guard]
                || !(n.word == "1" && simple_host(cond) || n.word == "10" && simple_prefix(cond))
            {
                return None;
            }
        }
        _ if n.word == "1"
            && simple_prefix(cond)
            && destination(fallback, Some(guard))? == main =>
        {
            ()
        }
        _ => return None,
    }
    destination(actions, Some(guard))
}
