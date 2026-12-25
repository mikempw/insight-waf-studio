//! Creation-only, literal AFM selectors, detached or on one new LTM service.
//! These checks establish references and reversibility in a synthetic
//! inventory. They do not predict packet disposition or target provisioning.
use super::{bounded::identifier, port_range, POLICY, RULES};
use crate::{
    checks,
    parser::{Db, Field, Obj, Tok},
};
use std::net::IpAddr;
pub(super) mod supplemental;

const RELEASE: Option<[u32; 4]> = Some([17, 5, 1, 6]);

fn inventory(state: &Db) -> bool {
    if !(5..=11).contains(&state.len()) || !super::provisioned(state) {
        return false;
    }
    // Apply the shared lab gate to the three stock stanzas, explicitly
    // requiring the fourth stanza, nominal AFM, in the original baseline.
    let mut stock = Db::new();
    let mut kinds = std::collections::BTreeSet::new();
    for (key, obj) in state {
        if obj.repeated {
            return false;
        }
        match obj.source {
            "baseline" if key == "sys provision afm" => (),
            "baseline"
                if matches!(
                    key.as_str(),
                    "sys global-settings"
                        | "sys provision asm"
                        | "sys provision apm"
                        | "sys provision ltm"
                ) =>
            {
                if !obj
                    .fields
                    .get("<body>")
                    .is_some_and(|f| f.args.len() == 2 && f.args.iter().all(|v| v.group.is_none()))
                {
                    return false;
                }
                stock.insert(key.clone(), obj.clone());
            }
            "candidate"
                if matches!(
                    obj.kind.as_str(),
                    POLICY
                        | RULES
                        | "ltm virtual"
                        | "ltm pool"
                        | "ltm node"
                        | "ltm policy"
                        | "asm policy"
                ) && obj.name.strip_prefix("/Common/").is_some_and(identifier)
                    && kinds.insert(obj.kind.as_str()) =>
            {
                ()
            }
            _ => return false,
        }
    }
    crate::dns::modeled_lab(&stock)
}

fn endpoint(text: &str) -> Option<(&str, u16)> {
    let (host, port) = checks::endpoint(text).ok()?;
    (port > 0 && text.get(host.len() + 1..)? == port.to_string()).then_some((host, port))
}

fn ip(s: &str) -> Option<IpAddr> {
    let ip = s.parse::<IpAddr>().ok()?;
    let good = match ip {
        IpAddr::V4(v) => !v.is_link_local() && v.octets()[0] > 0 && v.octets()[0] < 224,
        IpAddr::V6(v) => !v.is_unicast_link_local() && v.to_ipv4().is_none(),
    };
    (good && !ip.is_multicast() && !ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

// One literal host, an aligned /31, or a pair of distinct host literals.
fn addresses(values: &[Tok]) -> Option<bool> {
    match values {
        [a] if a.group.is_none() => {
            if let Some(host) = a.word.strip_suffix("/31") {
                let IpAddr::V4(v) = ip(host)? else {
                    return None;
                };
                return (u32::from(v) & 1 == 0).then_some(false);
            }
            Some(ip(a.word)?.is_ipv6())
        }
        [a, b] if a.group.is_none() && b.group.is_none() => {
            let (a, b) = (ip(a.word)?, ip(b.word)?);
            (a != b && a.is_ipv6() == b.is_ipv6()).then_some(a.is_ipv6())
        }
        _ => None,
    }
}

fn ports(t: &Tok) -> Option<()> {
    match t.group.as_deref()? {
        [a] if a.group.is_none() => port_range(a.word).map(|_| ()),
        [a, b] if a.group.is_none() && b.group.is_none() => {
            let (a, b) = (port_range(a.word)?, port_range(b.word)?);
            (a.1 < b.0 || b.1 < a.0).then_some(())
        }
        _ => None,
    }
}

fn list<'s, 'a>(o: &'s Obj<'a>) -> Option<&'s [Tok<'a>]> {
    if o.source != "candidate" || o.afm_created || o.fields.len() != 1 {
        return None;
    }
    let [k, v] = o.fields.get("<body>")?.args.as_slice() else {
        return None;
    };
    if k.word != "rules" {
        return None;
    }
    v.group.as_deref()
}

fn reference<'a>(o: &Obj<'a>) -> Option<&'a str> {
    if o.kind != POLICY {
        return None;
    }
    let [name, r] = list(o)? else {
        return None;
    };
    let [key, v] = r.group.as_deref()? else {
        return None;
    };
    (identifier(name.word)
        && key.word == "rule-list"
        && v.word.strip_prefix("/Common/").is_some_and(identifier))
    .then_some(v.word)
}

fn literal<'a>(o: &Obj<'a>) -> Option<(&'a str, bool)> {
    let [label, rule, rest @ ..] = list(o)? else {
        return None;
    };
    let [action, verb, proto, transport, src, selector, tail @ ..] = rule.group.as_deref()? else {
        return None;
    };
    if !identifier(label.word)
        || [action.word, proto.word, src.word] != ["action", "ip-protocol", "source"]
        || !matches!(verb.word, "accept" | "drop" | "reject")
        || !matches!(transport.word, "tcp" | "udp")
    {
        return None;
    }
    let [k, v, extra @ ..] = selector.group.as_deref()? else {
        return None;
    };
    if k.word != "addresses" {
        return None;
    }
    let v6 = addresses(v.group.as_deref()?)?;
    match extra {
        [] => (),
        [k, p] if k.word == "ports" => ports(p)?,
        _ => return None,
    }
    match tail {
        [] => (),
        [k, s] if k.word == "status" && matches!(s.word, "enabled" | "disabled") => (),
        [k, d] if k.word == "destination" => match d.group.as_deref()? {
            [p, values] if p.word == "ports" => ports(values)?,
            [a, hosts, p, values]
                if a.word == "addresses"
                    && addresses(hosts.group.as_deref()?)? == v6
                    && p.word == "ports" =>
            {
                ports(values)?
            }
            _ => return None,
        },
        _ => return None,
    }
    // The unconditional rule can only be last. No implicit protocol,
    // shadowed rule, extra predicate or unsupported action is discarded.
    match rest {
        [] => (),
        [other, block] if identifier(other.word) && other.word != label.word => {
            let [k, a, p, t] = block.group.as_deref()? else {
                return None;
            };
            if [k.word, p.word, t.word] != ["action", "ip-protocol", transport.word]
                || a.word
                    != if verb.word == "accept" {
                        "drop"
                    } else {
                        "accept"
                    }
            {
                return None;
            }
        }
        _ => return None,
    }
    Some((transport.word, v6))
}

fn attachment<'a>(o: &Obj<'a>) -> Option<&'a str> {
    match (
        o.fields.get("fw-enforced-policy"),
        o.fields.get("fw-staged-policy"),
    ) {
        (Some(f), None) | (None, Some(f)) => f.val(),
        _ => None,
    }
}

fn profiles(v: &Obj, db: &Db, tcp: bool) -> Option<()> {
    let mut profiles = v.fields.get("profiles")?.list()?;
    let required: &[&str] = if tcp {
        &["/Common/tcp", "/Common/http"]
    } else {
        &["/Common/udp"]
    };
    for name in required {
        let [n, b, rest @ ..] = profiles else {
            return None;
        };
        if n.word != *name || !b.group.as_deref()?.is_empty() {
            return None;
        }
        profiles = rest;
    }
    if let [ssl, ctx, rest @ ..] = profiles {
        if tcp && ssl.word == "/Common/clientssl" {
            let [k, side] = ctx.group.as_deref()? else {
                return None;
            };
            if [k.word, side.word] != ["context", "clientside"] {
                return None;
            }
            profiles = rest;
        }
    }
    let waf = v.fields.get("policies");
    let dual = v.fields.contains_key("fw-enforced-policy") && v.fields.contains_key("fw-staged-policy");
    if v.fields.len() != 5 + usize::from(waf.is_some()) + usize::from(dual) {
        return None;
    }
    if let Some(f) = waf {
        let [web, opts] = profiles else {
            return None;
        };
        let [name, b] = f.list()? else {
            return None;
        };
        let policy = db.get(&format!("ltm policy {}", name.word))?;
        let [_, rule] = policy.fields.get("rules")?.list()? else {
            return None;
        };
        let [ordinal, zero, actions, entries] = rule.group.as_deref()? else {
            return None;
        };
        let [index, entry] = entries.group.as_deref()? else {
            return None;
        };
        let [asm, enable, key, target] = entry.group.as_deref()? else {
            return None;
        };
        let guard = db.get(&format!("asm policy {}", target.word))?;
        if [ordinal.word, zero.word, actions.word, index.word] != ["ordinal", "0", "actions", "0"]
            || [asm.word, enable.word, key.word] != ["asm", "enable", "policy"]
            || guard.fields.len() != 5
            || guard.fields.get("blocking-mode")?.val()? != "enabled"
            || guard.fields.get("policy-builder")?.val()? != "disabled"
        {
            return None;
        }
        (tcp && web.word == "/Common/websecurity"
            && opts.group.as_deref()?.is_empty()
            && b.group.as_deref()?.is_empty()
            && db.contains_key("sys provision asm")
            && crate::asm_recovery::binding(policy, db, RELEASE))
        .then_some(())
    } else {
        (profiles.is_empty()
            && !db
                .values()
                .any(|o| matches!(o.kind.as_str(), "asm policy" | "ltm policy")))
        .then_some(())
    }
}

fn service(obj: &Obj, state: &Db) -> Option<()> {
    if !matches!(obj.kind.as_str(), POLICY | RULES) || !inventory(state) {
        return None;
    }
    let v = state.values().find(|x| x.kind == "ltm virtual")?;
    let policy = state.get(&format!("{POLICY} {}", attachment(v)?))?;
    if policy.line >= v.line {
        return None;
    }
    let rules = if let Some(dep) = reference(policy) {
        let r = state.get(&format!("{RULES} {dep}"))?;
        if r.line >= policy.line {
            return None;
        }
        r
    } else {
        if state.values().any(|x| x.kind == RULES) {
            return None;
        }
        policy
    };
    let (proto, v6) = literal(rules)?;
    let val = |k| v.fields.get(k).and_then(Field::val);
    let (host, _) = endpoint(val("destination")?)?;
    let vip = ip(host.strip_prefix("/Common/")?)?;
    if val("ip-protocol") != Some(proto) || vip.is_ipv6() != v6 {
        return None;
    }
    profiles(v, state, proto == "tcp")?;
    let pool = state.get(&format!("ltm pool {}", val("pool")?))?;
    let [m, b] = pool.fields.get("members")?.list()? else {
        return None;
    };
    let [k, a] = b.group.as_deref()? else {
        return None;
    };
    let (name, _) = endpoint(m.word)?;
    let n = state.get(&format!("ltm node {name}"))?;
    let backend = ip(a.word)?;
    (k.word == "address"
        && backend != vip
        && backend.is_ipv6() == v6
        && n.fields.len() == 1
        && n.fields.get("address")?.val()? == a.word
        && pool.fields.len() == 2
        && pool.fields.get("monitor")?.val()?
            == if proto == "tcp" {
                "/Common/http"
            } else {
                "/Common/udp"
            })
    .then_some(())
}

// An unattached list or policy may only contain the one measured literal
// rule. The linked form uses that list as the policy's sole rule. In
// particular, an unresolved link must not be treated as two separate objects.
fn detached_graph(state: &Db) -> Option<()> {
    let mut names = std::collections::BTreeSet::new();
    let mut unique = |name: &str| {
        let name = name.to_ascii_lowercase();
        identifier(&name) && name != "any" && names.insert(name)
    };
    let (mut policy, mut rules) = (None, None);
    for o in state.values().filter(|o| o.source == "candidate") {
        if !unique(o.name.strip_prefix("/Common/")?)
            || o.fields.get("<body>")?.source != "candidate"
        {
            return None;
        }
        let [name, _] = list(o)? else {
            return None;
        };
        if !unique(name.word) {
            return None;
        }
        match o.kind.as_str() {
            POLICY if policy.is_none() => policy = Some(o),
            RULES if rules.is_none() => rules = Some(o),
            _ => return None,
        }
    }
    let selected = match (rules, policy) {
        (Some(r), Some(p)) if r.line < p.line && reference(p)? == r.name => r,
        (Some(o), None) | (None, Some(o)) => o,
        _ => return None,
    };
    let [_, rule] = list(selected)? else {
        return None;
    };
    let [action, verb, protocol, tcp, source, filter] = rule.group.as_deref()? else {
        return None;
    };
    let [key, addresses] = filter.group.as_deref()? else {
        return None;
    };
    let [host] = addresses.group.as_deref()? else {
        return None;
    };
    ([
        action.word,
        verb.word,
        protocol.word,
        tcp.word,
        source.word,
        key.word,
    ] == [
        "action",
        "accept",
        "ip-protocol",
        "tcp",
        "source",
        "addresses",
    ] && ip(host.word)?.is_ipv4())
    .then_some(())
}

pub(crate) fn detached(state: &Db, release: Option<[u32; 4]>) -> bool {
    release == RELEASE
        && matches!(state.len(), 5 | 6)
        && inventory(state)
        && detached_graph(state).is_some()
}

pub(super) fn supported(o: &Obj, state: &Db) -> bool {
    service(o, state).is_some()
}

// The normal reference checks run before this. Also demand an earlier
// consumer deletion, since the complete service is no longer in the map.
pub(crate) fn removable<'a, 'b: 'a>(
    o: &Obj,
    state: &Db,
    release: Option<[u32; 4]>,
    mut prior: impl Iterator<Item = &'a Obj<'b>>,
) -> bool {
    if super::supported(o, state, release) {
        return true;
    }
    if release != RELEASE || !matches!(o.kind.as_str(), POLICY | RULES) || !inventory(state) {
        return false;
    }
    if o.kind == RULES {
        literal(o).is_some() && prior.any(|p| reference(p) == Some(o.name.as_str()))
    } else {
        (literal(o).is_some()
            || reference(o).is_some_and(|name| {
                state
                    .get(&format!("{RULES} {name}"))
                    .and_then(literal)
                    .is_some()
            }))
            && prior.any(|v| {
                v.kind == "ltm virtual"
                    && v.source == "candidate"
                    && attachment(v) == Some(o.name.as_str())
            })
    }
}
