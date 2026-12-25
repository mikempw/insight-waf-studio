//! Supplemental AFM rehearsals are configuration-only. They cannot establish
//! the active policy, rule normalization, packet behavior or prior sessions.
use super::*;
use crate::{asm_recovery, isolated_recovery, parser::command_tokens, Set};

const ATTACH: &str = "Confirm the enforced and staged firewall policies on a provisioned target. The modeled deletion does not establish rule order, packet disposition or WAF enforcement.";
const PORT: &str = "Check the effective firewall ports. Replace service names, descending ranges, duplicate and overlapping ports with distinct numeric intervals. Verify traffic separately.";
const RULE: &str = "Review the protocol, action and order of the firewall rules. A broad rule may shadow the client exception. Verify actual enforcement on a provisioned target.";
const ORDER: &str = "Declare the rule list before the firewall policy and the policy before its listener. The inverse removes the merged objects only. Verify traffic separately.";

fn exact(tokens: &[Tok], declaration: &str) -> bool {
    command_tokens(declaration, 1).is_ok_and(|t| t.as_slice() == tokens)
}

fn val<'a>(o: &Obj<'a>, field: &str) -> Option<&'a str> {
    o.fields.get(field)?.val()
}

// Require the whole inventory, including the additional ASM provisioning
// needed by the protected service on the APM inventory. Never let a proposal
// supply its own provisioning, and do not accept a second unlinked policy.
fn inventory_ok(state: &Db, waf: bool, dual: bool) -> Option<()> {
    let mut names = Set::new();
    let mut kinds = Set::new();
    let mut policies = 0;
    for (key, o) in state {
        if o.repeated {
            return None;
        }
        if o.source == "baseline" {
            let attrs = o.fields.get("<body>")?.args.as_slice();
            match key.as_str() {
                "sys provision ltm" | "sys provision afm" | "sys provision apm"
                | "sys provision asm"
                    if exact(attrs, "level nominal") =>
                {
                    ()
                }
                "sys global-settings"
                    if matches!(attrs,[k,n] if k.word=="hostname" && n.word.len()<=253
                    && n.word.ends_with(".invalid") && n.word.split('.').all(|s|identifier(s)&& !s.contains('_') && !s.ends_with('-'))) =>
                {
                    ()
                }
                _ => return None,
            }
            continue;
        }
        let short = o.name.strip_prefix("/Common/")?.to_ascii_lowercase();
        if !asm_recovery::declaration(o, RELEASE)
            || o.afm_created
            || !isolated_recovery::partition(&short)
            || checks::stock("ltm profile", &format!("/Common/{short}"))
            || !names.insert(short)
            || o.fields.values().any(|f| f.source != "candidate")
        {
            return None;
        }
        if o.kind == POLICY {
            policies += 1;
            continue;
        }
        if !matches!(
            o.kind.as_str(),
            RULES | "ltm virtual" | "ltm pool" | "ltm node" | "ltm policy" | "asm policy"
        ) || !kinds.insert(o.kind.as_str())
        {
            return None;
        }
    }
    let asm = state.contains_key("sys provision asm");
    let apm = state.contains_key("sys provision apm");
    (state.contains_key("sys global-settings")
        && state.contains_key("sys provision afm")
        && state.contains_key("sys provision ltm")
        && (asm || apm)
        && (!waf || asm)
        && (waf || !asm || !apm)
        && kinds.contains("ltm policy") == waf
        && kinds.contains("asm policy") == waf
        && policies == if dual { 2 } else { 1 })
    .then_some(())
}

struct Listener {
    family6: bool,
    port: u16,
    protocol: &'static str,
    acl: bool,
}

fn listener(v: &Obj, state: &Db, waf: bool, dual: bool) -> Option<Listener> {
    let (address, port) = endpoint(val(v, "destination")?)?;
    let vip = ip(address.strip_prefix("/Common/")?)?;
    let family6 = vip.is_ipv6();
    let protocol = match (val(v, "ip-protocol")?, port) {
        ("tcp", 80) => "tcp",
        ("tcp", 443) if waf && !family6 => "tcp",
        ("udp", 53) if !waf && !family6 => "udp",
        _ => return None,
    };
    let pool = state.get(&format!("ltm pool {}", val(v, "pool")?))?;
    let [name, settings] = pool.fields.get("members")?.list()? else {
        return None;
    };
    let [k, addr] = settings.group.as_deref()? else {
        return None;
    };
    let node = state.get(&format!("ltm node {}", name.word.strip_suffix(":8080")?))?;
    let backend = ip(addr.word)?;
    if pool.line >= v.line
        || node.line >= pool.line
        || backend == vip
        || backend.is_ipv6() != family6
        || k.word != "address"
        || node.fields.len() != 1
        || val(node, "address")? != addr.word
        || pool.fields.len() != 2
        || val(pool, "monitor")?
            != if protocol == "tcp" {
                "/Common/http"
            } else {
                "/Common/udp"
            }
    {
        return None;
    }
    let stack = v.fields.get("profiles")?.list()?;
    let acl = exact(
        stack,
        "/Common/tcp { context all } /Common/http { context all }",
    );
    if acl {
        if port != 80 || dual || waf || family6 || v.fields.len() != 5 {
            return None;
        }
    } else {
        profiles(v, state, protocol == "tcp")?;
        if stack.iter().any(|p| p.word == "/Common/clientssl") != (port == 443) {
            return None;
        }
    }
    if waf {
        let binding = state.values().find(|o| o.kind == "ltm policy")?;
        let guard = state.values().find(|o| o.kind == "asm policy")?;
        if guard.line >= binding.line
            || binding.line >= v.line
            || !guard.fields.contains_key("active")
        {
            return None;
        }
    }
    Some(Listener {
        family6,
        port,
        protocol,
        acl,
    })
}

// Only these pairs of selectors were accepted for the literal service
// endpoints. Leave their effective interpretation to a traffic check.
fn uncertain_ports(src: &[Tok], dst: &[Tok], l: &Listener, shadowed: bool) -> Option<()> {
    let number = |n: &str| {
        n.parse::<u16>()
            .ok()
            .filter(|x| *x > 0 && x.to_string() == n)
    };
    let [s] = src else { return None };
    let p = l.port;
    let label = match p {
        80 => "http",
        443 => "https",
        53 => "domain",
        _ => return None,
    };
    let adjacent = |r: &str| {
        let (a, b) = r.split_once('-')?;
        Some((number(a)?, number(b)?))
    };
    let good = match dst {
        [a] if shadowed => number(s.word).is_some() && number(a.word) == Some(p),
        [a] if number(s.word).is_some() => {
            a.word == label || adjacent(a.word) == Some((p + 1, p - 1))
        }
        [a] if number(a.word) == Some(p) => {
            adjacent(s.word).is_some_and(|(lo, hi)| lo.checked_sub(hi) == Some(2))
        }
        [a, b] if number(s.word).is_some() && number(b.word) == Some(p) => {
            number(a.word) == Some(p) || adjacent(a.word) == Some((p - 1, p + 1))
        }
        _ => false,
    };
    good.then_some(())
}

fn rules(
    o: &Obj,
    l: &Listener,
    linked: bool,
    late: bool,
    dual: bool,
    extra_waf: bool,
) -> Option<&'static str> {
    let [first, a, rest @ ..] = list(o)? else {
        return None;
    };
    if !identifier(first.word) {
        return None;
    }
    let fallback = format!("action drop ip-protocol {}", l.protocol);
    let a = a.group.as_deref()?;
    let (tokens, shadowed) = match rest {
        [] if l.acl => (a, false),
        [name, b]
            if !l.acl && identifier(name.word) && !name.word.eq_ignore_ascii_case(first.word) =>
        {
            let b = b.group.as_deref()?;
            if exact(b, &fallback) {
                (a, false)
            } else if exact(a, &fallback) {
                (b, true)
            } else {
                return None;
            }
        }
        _ => return None,
    };
    let [action, verb, args @ ..] = tokens else {
        return None;
    };
    if action.word != "action" {
        return None;
    }
    let (protocol, src, tail) = match args {
        [key, t, k, s, tail @ ..] if key.word == "ip-protocol" && k.word == "source" => {
            (Some(t.word), s, tail)
        }
        [k, s] if k.word == "source" => (None, s, &[][..]),
        _ => return None,
    };
    let [addresses, hosts, ports @ ..] = src.group.as_deref()? else {
        return None;
    };
    let [host] = hosts.group.as_deref()? else {
        return None;
    };
    if addresses.word != "addresses" || ip(host.word)?.is_ipv6() != l.family6 {
        return None;
    }
    if l.acl {
        return (protocol == Some("tcp")
            && ports.is_empty()
            && tail.is_empty()
            && !late
            && (verb.word == "accept"
                || linked && matches!(verb.word, "drop" | "accept-decisively")))
        .then_some(ATTACH);
    }
    if late || dual {
        return (!shadowed
            && !l.family6
            && l.port == 80
            && verb.word == "accept"
            && protocol == Some("tcp")
            && ports.is_empty()
            && tail.is_empty())
        .then_some(if late { ORDER } else { ATTACH });
    }
    if linked {
        return None;
    }
    if let ([src_key, s], [dst_key, d]) = (ports, tail) {
        let [key, values] = d.group.as_deref()? else {
            return None;
        };
        if verb.word != "accept"
            || protocol != Some(l.protocol)
            || [src_key.word, dst_key.word, key.word] != ["ports", "destination", "ports"]
        {
            return None;
        }
        uncertain_ports(s.group.as_deref()?, values.group.as_deref()?, l, shadowed)?;
        return Some(if shadowed { RULE } else { PORT });
    }
    if l.family6 || l.port != 80 || !ports.is_empty() || !tail.is_empty() {
        return None;
    }
    match (verb.word, protocol, shadowed) {
        ("accept", Some("udp" | "any") | None, false)
        | ("accept-decisively", Some("tcp"), false)
        | ("accept", Some("tcp"), true) => Some(RULE),
        ("accept", Some("tcp"), false) if extra_waf => Some(ATTACH),
        _ => None,
    }
}

pub(crate) fn service_merge(base: &Db, state: &Db, release: Option<[u32; 4]>) -> bool {
    (matches!(base.len(), 4 | 5) || base.len()==6 && base.contains_key("sys provision gtm"))
        && service_risk(state, release).is_some()
        && base
            .keys()
            .all(|k| state.get(k).is_some_and(|o| o.source == "baseline"))
}

pub(crate) fn service_risk(
    state: &Db,
    release: Option<[u32; 4]>,
) -> Option<(&'static str, &'static str)> {
    if matches!(state.len(), 21 | 22) && state.contains_key("sys provision gtm") {
        return crate::dns::firewall_site(state, release)
            .map(|(_, warning)| ("AFM_ATTACHMENT_REVIEW", warning));
    }
    if release != RELEASE || !(8..=12).contains(&state.len()) {
        return None;
    }
    let v = state.values().find(|o| o.kind == "ltm virtual")?;
    let enforced = val(v, "fw-enforced-policy");
    let staged = val(v, "fw-staged-policy");
    let dual = enforced.is_some() && staged.is_some();
    let name = enforced.or(staged)?;
    let policy = state.get(&format!("{POLICY} {name}"))?;
    if super::supported(policy, state) {
        return None;
    }
    let waf = v.fields.contains_key("policies");
    inventory_ok(state, waf, dual && staged != enforced)?;
    let l = listener(v, state, waf, dual)?;
    if dual {
        let trial = state.get(&format!("{POLICY} {}", staged?))?;
        if trial.line >= v.line || policy.line >= v.line {
            return None;
        }
        if trial.name != policy.name {
            let [label, opt] = list(trial)? else {
                return None;
            };
            if !identifier(label.word)
                || !exact(opt.group.as_deref()?, "action drop ip-protocol tcp")
            {
                return None;
            }
        }
    }
    let (selected, linked, late) = match reference(policy) {
        Some(dep) if !dual && policy.line < v.line => {
            let rule = state.get(&format!("{RULES} {dep}"))?;
            if rule.line >= v.line {
                return None;
            }
            (rule, true, rule.line > policy.line)
        }
        None if !state.values().any(|o| o.kind == RULES) => (policy, false, policy.line > v.line),
        _ => return None,
    };
    let extra_waf = waf && state.contains_key("sys provision apm");
    let reason =
        if extra_waf && !late && !dual && !l.acl && literal(selected) == Some(("tcp", false)) {
            ATTACH
        } else {
            rules(selected, &l, linked, late, dual, extra_waf)?
        };
    Some(("AFM_ATTACHMENT_REVIEW", reason))
}
