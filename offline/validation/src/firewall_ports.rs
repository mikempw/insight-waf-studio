//! Predictions for an isolated listener with explicit AFM source and
//! destination port selectors. The two lab profiles do not provision AFM.
use crate::{
    paired,
    routing::{group, risk},
    sites::{address as ipv4, common, port as number, simple},
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, net::IpAddr};
type Tokens<'a> = &'a [&'a str];

fn address(s: &str) -> Option<IpAddr> {
    if !s.contains(':') {
        return ipv4(s).filter(|ip| !ip.is_link_local()).map(IpAddr::V4);
    }
    let addr = s.parse::<std::net::Ipv6Addr>().ok()?;
    (!s.contains('.') && addr.segments()[0] & 0xe000 == 0x2000).then_some(IpAddr::V6(addr))
}

struct Service<'a> {
    protocol: &'a str,
    staged: bool,
    tls: bool,
    port: u16,
    first_drop: bool,
    linked: bool,
    late: bool,
    source: Tokens<'a>,
    destination: Tokens<'a>,
    list: Option<(&'a str, Tokens<'a>)>,
}

fn service<'a>(rows: &'a [Vec<&'a str>]) -> Option<Service<'a>> {
    let [node, pool, inner @ .., vip] = rows else {
        return None;
    };
    let ["ltm", "node", n, "{", "address", ip, "}"] = node.as_slice() else {
        return None;
    };
    let ["ltm", "pool", p, "{", "members", "{", member, "{", "address", member_ip, "}", "}", "monitor", monitor, "}"] =
        pool.as_slice()
    else {
        return None;
    };
    let ["ltm", "virtual", v, "{", "destination", endpoint, "ip-protocol", proto, "pool", pool_ref, field, policy_ref, settings @ .., "}"] =
        vip.as_slice()
    else {
        return None;
    };
    let (node_ref, member_port) = member.rsplit_once(':')?;
    number(member_port)?;
    let staged = match *field {
        "fw-enforced-policy" => false,
        "fw-staged-policy" => true,
        _ => return None,
    };
    let backend = address(ip)?;
    let (target, port) = endpoint
        .strip_prefix("/Common/")?
        .rsplit_once(if backend.is_ipv6() { '.' } else { ':' })?;
    let target = address(target)?;
    let port = number(port)?;
    if !matches!(
        (*proto, *monitor),
        ("udp", "/Common/udp") | ("tcp", "/Common/http")
    ) || *p != *pool_ref
        || *n != node_ref
        || *ip != *member_ip
        || target == backend
        || target.is_ipv6() != backend.is_ipv6()
    {
        return None;
    }
    let mut names = BTreeSet::new();
    for name in [*n, *p, *v] {
        if !common(name) || !names.insert(name) {
            return None;
        }
    }
    let (middle, tls) = if let [middle @ .., a, b] = inner {
        match (a.as_slice(), b.as_slice()) {
            (
                ["asm", "policy", guard, "{", "active", "policy-type", "security", "blocking-mode", "enabled", "policy-builder", "disabled", "encoding", "utf-8", "}"],
                ["ltm", "policy", protect, "{", "controls", "{", "asm", "}", "requires", "{", "http", "}", "rules", "{", label, "{", "ordinal", "0", "actions", "{", "0", "{", "asm", "enable", "policy", guard_ref, "}", "}", "}", "}", "strategy", "/Common/first-match", "}"],
            ) => {
                if !simple(label)
                    || guard != guard_ref
                    || !common(guard)
                    || !common(protect)
                    || !names.insert(*guard)
                    || !names.insert(*protect)
                {
                    return None;
                }
                (middle, Some(*protect))
            }
            _ => (inner, None),
        }
    } else {
        (inner, None)
    };
    match (*proto, tls, settings) {
        ("udp", None, ["profiles", "{", "/Common/udp", "{", "}", "}"]) if backend.is_ipv4() => (),
        (
            "tcp",
            None,
            ["profiles", "{", "/Common/tcp", "{", "}", "/Common/http", "{", "}", "}"],
        ) => (),
        (
            "tcp",
            Some(protect),
            ["policies", "{", bound, "{", "}", "}", "profiles", "{", "/Common/tcp", "{", "}", "/Common/http", "{", "}", "/Common/clientssl", "{", "context", "clientside", "}", "/Common/websecurity", "{", "}", "}"],
        ) if backend.is_ipv4() && protect == *bound => (),
        _ => return None,
    }
    let (mut list, mut link, mut policy, mut late) = (None, None, None, false);
    for row in middle {
        let ["security", "firewall", kind, name, "{", body @ .., "}"] = row.as_slice() else {
            return None;
        };
        if !common(name) || !names.insert(*name) {
            return None;
        }
        match (*kind, body) {
            ("port-list", ["ports", "{", ports @ .., "}"])
                if list.is_none() && (link.is_none() || policy.is_some()) =>
            {
                late = policy.is_some();
                list = Some((*name, ports));
            }
            ("rule-list", ["rules", "{", rules @ .., "}"])
                if link.is_none() && policy.is_none() =>
            {
                link = Some((*name, rules))
            }
            ("policy", ["rules", "{", rules @ .., "}"])
                if policy.is_none() && name == policy_ref =>
            {
                policy = Some(rules)
            }
            _ => return None,
        }
    }
    let mut rules = match (link, policy?) {
        (Some((name, rules)), [label, "{", "rule-list", reference, "}"])
            if simple(label) && name == *reference =>
        {
            rules
        }
        (None, rules) => rules,
        _ => return None,
    };
    let first = *rules.first()?;
    let one = group(&mut rules, first)?;
    let second = *rules.first()?;
    let two = group(&mut rules, second)?;
    if first == second || !simple(first) || !simple(second) || !rules.is_empty() {
        return None;
    }
    let fallback = ["action", "drop", "ip-protocol", *proto];
    let first_drop = one == fallback;
    let rule = if first_drop {
        two
    } else if two == fallback {
        one
    } else {
        return None;
    };
    let ["action", "accept", "ip-protocol", protocol, mut_rest @ ..] = rule else {
        return None;
    };
    let mut rest = mut_rest;
    let ["addresses", "{", client, "}", source @ ..] = group(&mut rest, "source")? else {
        return None;
    };
    let destination = group(&mut rest, "destination")?;
    if !rest.is_empty() || protocol != proto || address(client)?.is_ipv6() != backend.is_ipv6() {
        return None;
    }
    Some(Service {
        protocol: proto,
        staged,
        tls: tls.is_some(),
        port,
        first_drop,
        linked: link.is_some(),
        late,
        source,
        destination,
        list,
    })
}

enum Selector<'a> {
    Inline(Tokens<'a>),
    List(&'a str, bool),
}
fn selector<'a>(items: Tokens<'a>) -> Option<Selector<'a>> {
    match items {
        ["ports", "{", values @ .., "}"] if !values.is_empty() => Some(Selector::Inline(values)),
        ["port-lists", "{", name, "}"] if common(name) => Some(Selector::List(name, false)),
        ["port-lists", "{", name, "{", "}", "}"] if common(name) => {
            Some(Selector::List(name, true))
        }
        _ => None,
    }
}

enum Syntax {
    Valid { miss: bool },
    Reversed,
    Overflow,
    Zero,
    Service,
    Wildcard,
    Negative,
    FromZero,
    Beyond,
    Equal,
    Duplicate,
    Overlap,
}

fn inline(values: Tokens<'_>, svc: &Service<'_>, destination: bool) -> Option<Syntax> {
    let port = svc.port;
    match values {
        [] if !destination => Some(Syntax::Valid { miss: false }),
        ["-1"] if !destination => Some(Syntax::Negative),
        ["any"] if destination => Some(Syntax::Wildcard),
        ["65536"] if !destination => Some(Syntax::Overflow),
        ["0"] if destination => Some(Syntax::Zero),
        [s] if destination
            && matches!(
                (*s, svc.protocol, svc.tls),
                ("domain", "udp", false) | ("http", "tcp", false) | ("https", "tcp", true)
            ) =>
        {
            Some(Syntax::Service)
        }
        [x] if x.contains('-') => {
            let (a, b) = x.split_once('-')?;
            if !destination && a == "0" && number(b).is_some() {
                return Some(Syntax::FromZero);
            }
            if destination && number(a).is_some() && b == "65536" {
                return Some(Syntax::Beyond);
            }
            let (a, b) = (number(a)?, number(b)?);
            if a > b {
                return Some(Syntax::Reversed);
            }
            if a == b {
                return destination.then_some(Syntax::Equal);
            }
            Some(Syntax::Valid {
                miss: destination && !(a..=b).contains(&port),
            })
        }
        [s] => {
            let p = number(s)?;
            Some(Syntax::Valid {
                miss: destination && port != p,
            })
        }
        [x, s] if destination && x.contains('-') => {
            let (a, b) = x.split_once('-')?;
            let (a, b, s) = (number(a)?, number(b)?, number(s)?);
            (a < s && s < b).then_some(Syntax::Overlap)
        }
        [a, b] => {
            let (a, b) = (number(a)?, number(b)?);
            if a == b {
                return destination.then_some(Syntax::Duplicate);
            }
            (a < b).then_some(Syntax::Valid {
                miss: destination && port != a && port != b,
            })
        }
        _ => None,
    }
}

fn decision(svc: Service<'_>) -> Option<Value> {
    let source = if svc.source.is_empty() {
        Selector::Inline(&[])
    } else {
        selector(svc.source)?
    };
    let destination = selector(svc.destination)?;
    match (source, destination, svc.list) {
        (Selector::Inline(src), Selector::Inline(dst), None) => {
            let a = inline(src, &svc, false)?;
            let b = inline(dst, &svc, true)?;
            literal(&svc, a, b)
        }
        (Selector::Inline([value]), Selector::List(name, block), list)
            if number(value).is_some() =>
        {
            named(&svc, name, block, list, false)
        }
        (Selector::List(name, false), Selector::Inline([port]), list)
            if number(port) == Some(svc.port) =>
        {
            named(&svc, name, false, list, true)
        }
        _ => None,
    }
}

fn possible(svc: &Service<'_>, advice: &str) -> Option<Value> {
    let mode = if svc.staged {
        "A staged policy does not enforce these rules."
    } else {
        "Check the effective policy order."
    };
    let action =
        format!("{advice} {mode} Verify AFM provisioning, actual traffic and rollback separately.");
    Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"AFM_PORT_SERVICE","action":action}))
}

fn literal(svc: &Service<'_>, a: Syntax, b: Syntax) -> Option<Value> {
    use Syntax::*;
    let advice = match (a, b) {
        (Valid { .. }, Valid { .. }) if svc.first_drop =>
            "A preceding drop shadows the client exception. Review the order before enforcing.",
        (Valid { .. }, Valid { miss: true }) =>
            "The destination selector excludes the listener port. Check which clients reach the fallback drop.",
        (Valid { .. }, Valid { .. }) if svc.source.is_empty() =>
            "This rule leaves the client source port unrestricted. Confirm the intended client scope.",
        (Valid { .. }, Valid { .. }) =>
            "Check the client source port, the listener port and the fallback drop.",
        (Valid { .. }, Service) =>
            "Check the service name against the port mapping on the target. A successful merge does not establish a match.",
        (Valid { .. }, Reversed) | (Reversed, Valid { .. }) =>
            "The range runs backwards. Use ascending endpoints and check both boundaries before relying on a match.",
        (Valid { .. }, Equal | Duplicate | Overlap) =>
            "Simplify repeated or overlapping port entries and check both boundaries against the intended service.",
        (Valid { .. }, Wildcard) => return risk(
            "AFM_PORT_WILDCARD",
            "Replace the any token with the intended numeric service port. Verify that the rule retains the required scope.",
        ),
        (Overflow | FromZero | Negative, Valid { .. }) | (Valid { .. }, Zero | Beyond) => return risk(
            "AFM_PORT_NUMBER",
            "Use a port from 1 through 65535. Confirm both client and listener port selectors.",
        ),
        _ => return None,
    };
    possible(svc, advice)
}

fn named(
    svc: &Service<'_>,
    name: &str,
    block: bool,
    list: Option<(&str, Tokens<'_>)>,
    source: bool,
) -> Option<Value> {
    if svc.first_drop || svc.late && !svc.linked || source && svc.linked {
        return None;
    }
    let Some((declared, values)) = list else {
        if block || source || svc.linked {
            return None;
        }
        return risk("AFM_PORT_LIST_MISSING","The port list is absent. Check its partition and include the exact object before referencing it. The tested profiles returned 01020036 for a missing destination list.");
    };
    match values {
        [port] if number(port).is_some() => (),
        [port, "{", "}"] if !source && !svc.linked && number(port).is_some() => (),
        [range] if !source && !svc.linked && !block => {
            let (a, b) = range.split_once('-')?;
            if number(a)? >= number(b)? {
                return None;
            }
        }
        _ => return None,
    }
    if name != declared {
        return risk("AFM_PORT_LIST_BINDING","The declaration and reference name different port lists. Resolve the declaration syntax and reference together, then verify on a target with AFM provisioned.");
    }
    risk("AFM_PORT_LIST_DECLARATION","The tested declaration forms failed syntax checks on two profiles without AFM provisioned. Confirm the format on an AFM target. Equivalent inline ports do not track later list updates.")
}

pub fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 4096
        || !change.contains("security firewall policy ")
        || !change.contains(" destination { ")
        || !paired::lab(base)
        || !codes.contains(&"AFM_ATTACHMENT_REVIEW")
        || !codes.contains(&"OPAQUE")
        || !codes.iter().all(|code| {
            matches!(
                *code,
                "OPAQUE"
                    | "AFM_ATTACHMENT_REVIEW"
                    | "AFM_PORT_LIST_REFERENCE"
                    | "AFM_PORT_LIST_FORMAT"
                    | "ROLLBACK_REQUIRED"
            )
        })
    {
        return None;
    }
    let rows: Vec<Vec<_>> = change
        .lines()
        .map(|l| l.split_ascii_whitespace().collect())
        .collect();
    let changes = tx["changes"].as_array()?;
    if !(4..=8).contains(&rows.len())
        || changes.len() != rows.len()
        || changes.iter().any(|c| c["action"] != "create")
    {
        return None;
    }
    let svc = service(&rows)?;
    decision(svc)
}
