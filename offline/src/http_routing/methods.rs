//! Creation-only inventory checks for literal request method routing.
//! The paired methods, methodguard and methodmore merges establish neither
//! the method sent by a client nor that an ASM decision was enforced.
use super::{asm_recovery, identifier, simple_host, simple_prefix, Db, Obj, Tok};
use std::net::Ipv4Addr;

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

fn destination<'a>(entries: &[Tok<'a>], guard: Option<&str>) -> Option<&'a str> {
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

fn route<'a>(policy: &Obj<'a>, guard: Option<&str>, default: &str) -> Option<&'a str> {
    if policy.fields.len() != 4
        || policy.fields.get("strategy")?.val()? != "/Common/first-match"
        || !matches!(policy.fields.get("requires")?.list()?,[h] if h.word=="http")
    {
        return None;
    }
    match policy.fields.get("controls")?.list()? {
        [f] if f.word == "forwarding" && guard.is_none() => (),
        [a, f] if a.word == "asm" && f.word == "forwarding" && guard.is_some() => (),
        _ => return None,
    }
    let [first, body, tail @ ..] = policy.fields.get("rules")?.list()? else {
        return None;
    };
    if !identifier(first.word) {
        return None;
    }
    let [ord, zero, c, tests, k, actions] = body.group.as_deref()? else {
        return None;
    };
    if [ord.word, zero.word, c.word, k.word] != ["ordinal", "0", "conditions", "actions"]
        || !predicates(tests.group.as_deref()?)
    {
        return None;
    }
    if !tail.is_empty() || guard.is_some() {
        let [second, other] = tail else { return None };
        let [o, i, a, rest] = other.group.as_deref()? else {
            return None;
        };
        if !identifier(second.word)
            || second.word == first.word
            || [o.word, i.word, a.word] != ["ordinal", "1", "actions"]
            || destination(rest.group.as_deref()?, guard)? != default
        {
            return None;
        }
    }
    destination(actions.group.as_deref()?, guard)
}

fn modeled(state: &Db, policy: &Obj, release: Option<[u32; 4]>) -> Option<()> {
    // Two new single-node pools, one attached first-match policy, one TCP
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
            ("/Common/clientssl", Some(_)) if !tls => tls = true,
            _ => return None,
        }
    }
    let (vip, _) = endpoint(v.fields.get("destination")?.val()?)?;
    let host = address(vip.strip_prefix("/Common/")?)?;
    let main = v.fields.get("pool")?.val()?;
    let other = route(policy, guard, main)?;
    let (a, pa) = backend(main, state)?;
    let (b, pb) = backend(other, state)?;
    (a != b && host != a && host != b && pa == pb).then_some(())
}

pub(crate) fn method_service(policy: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    modeled(state, policy, release).is_some()
}
