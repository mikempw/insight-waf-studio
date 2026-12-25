//! Creation-only DNS shapes from the RC.29, RC.30 and RC.33 lab matrices.
//! The inverse is deletion of the exact declaration, never inferred defaults.
use super::supported;
use crate::parser::{fields, Db, Field, Obj};
use std::net::IpAddr;

pub(crate) fn simple(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes()
            .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'-' | b'_'))
}

pub(crate) fn name(s: &str) -> bool {
    s.strip_prefix("/Common/").is_some_and(simple)
}

fn domain(s: &str) -> bool {
    s.strip_prefix("/Common/").is_some_and(|d| {
        d.contains('.')
            && d.len() <= 253
            && d.split('.').all(|label| {
                simple(label)
                    && !label.ends_with('-')
                    && !label.contains('_')
                    && !label.bytes().any(|x| x.is_ascii_uppercase())
            })
    })
}

pub(crate) fn address(s: &str, v4: bool) -> bool {
    s.parse::<IpAddr>().is_ok_and(|ip| {
        ip.is_ipv4() == v4
            && ip.to_string() == s
            && !ip.is_multicast()
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && match ip {
                IpAddr::V4(a) => !a.is_broadcast() && !a.is_link_local() && a.octets()[0] != 0,
                IpAddr::V6(a) => a.to_ipv4().is_none() && a.segments()[0] & 0xffc0 != 0xfe80,
            }
    })
}

pub(crate) fn alternate_udp(o: &Obj, profile: &Obj) -> bool {
    o.fields.get("ip-protocol").and_then(Field::val) == Some("udp")
        && listener_port(o, &profile.name, ":5353")
}

fn listener(o: &Obj, dns: &str) -> bool {
    listener_port(o, dns, ":53")
}

fn listener_port(o: &Obj, dns: &str, suffix: &str) -> bool {
    if o.kind != "ltm virtual" || o.repeated || !name(&o.name) || o.fields.len() != 3 {
        return false;
    }
    let protocol = match o.fields.get("ip-protocol").and_then(Field::val) {
        Some("tcp") => "/Common/tcp",
        Some("udp") => "/Common/udp",
        _ => return false,
    };
    let Some(dst) = o
        .fields
        .get("destination")
        .and_then(Field::val)
        .and_then(|v| v.strip_prefix("/Common/"))
    else {
        return false;
    };
    if !(dst.strip_suffix(suffix).is_some_and(|s| address(s, true))
        || suffix == ":53" && dst.strip_suffix(".53").is_some_and(|s| address(s, false)))
    {
        return false;
    }
    matches!(o.fields.get("profiles").and_then(Field::list), Some([p,a,d,b]) if p.word==protocol && d.word==dns && a.group.as_deref()==Some(&[]) && b.group.as_deref()==Some(&[]))
}

pub(crate) fn listener_supported(o: &Obj, release: Option<[u32; 4]>) -> bool {
    release == Some([17, 5, 1, 6]) && listener(o, "/Common/dns")
}

pub(crate) fn custom_listener(o: &Obj, profile: &Obj) -> bool {
    listener(o, &profile.name)
}

pub(crate) fn recovery_rank(o: &Obj, release: Option<[u32; 4]>) -> Option<u8> {
    if !supported(&o.kind, release) || o.repeated || o.fields.len() != 1 {
        return None;
    }
    let body = &o.fields.get("<body>")?.args;
    // A Wide IP can reference a pool many times in an invalid proposal.
    // Bound work before cloning the referenced body via fields(). The widest
    // supported shape is a two-pool Wide IP with order and ratio per pool.
    if body.len() > 6
        || body.iter().filter_map(|t| t.group.as_ref()).any(|group| {
            group.len() > 4
                || group
                    .iter()
                    .filter_map(|t| t.group.as_ref())
                    .any(|settings| {
                        settings.len() > 4 || settings.iter().any(|x| x.group.is_some())
                    })
        })
    {
        return None;
    }
    let (attrs, repeated) = fields(body, o.source);
    if repeated {
        return None;
    }
    let value = |k: &str| attrs.get(k).and_then(Field::val);
    if o.kind.starts_with("gtm wideip ") {
        if !domain(&o.name) {
            return None;
        }
        let pools = attrs.get("pools")?.list()?;
        let valid = match pools {
            [p, s] if attrs.len() == 1 && name(p.word) => {
                matches!(s.group.as_deref(), Some([]))
                    || matches!(s.group.as_deref(),Some([k,v]) if k.word=="order" && v.word=="0")
            }
            [p, s, q, t]
                if attrs.len() == 2
                    && name(p.word)
                    && name(q.word)
                    && p.word != q.word
                    && matches!(
                        value("pool-lb-mode"),
                        Some("ratio" | "round-robin" | "global-availability")
                    ) =>
            {
                [(s, "0", "2"), (t, "1", "1")]
                    .iter()
                    .all(|(block, order, ratio)| {
                        let Some(list) = block.group.as_deref() else {
                            return false;
                        };
                        let (f, repeat) = fields(list, o.source);
                        !repeat
                            && f.len() == 2
                            && f.get("order").and_then(Field::val) == Some(*order)
                            && f.get("ratio").and_then(Field::val) == Some(*ratio)
                    })
            }
            _ => false,
        };
        return valid.then_some(2);
    }
    if !name(&o.name) {
        return None;
    }
    if let Some(rr) = o.kind.strip_prefix("gtm pool ") {
        return match (
            attrs.len(),
            value("ttl"),
            value("load-balancing-mode"),
            value("fallback-ip"),
        ) {
            (0, None, None, None) | (1, Some("30" | "300"), None, None) => Some(1),
            (1, None, Some("round-robin"), None) if rr == "a" => Some(1),
            (2, None, Some("fallback-ip"), Some(ip))
            | (3, Some("30"), Some("fallback-ip"), Some(ip))
                if matches!(rr, "a" | "aaaa") && address(ip, rr == "a") =>
            {
                Some(1)
            }
            _ => None,
        };
    }
    if let Some(proto) = o.kind.strip_prefix("gtm monitor ") {
        return (attrs.len() == 3
            && !matches!(
                o.name.as_str(),
                "/Common/tcp" | "/Common/http" | "/Common/https"
            )
            && value("defaults-from")?.strip_prefix("/Common/") == Some(proto)
            && matches!(
                (value("interval"), value("timeout")),
                (Some("5"), Some("16")) | (Some("10"), Some("31"))
            ))
        .then_some(0);
    }
    match o.kind.as_str() {
        "gtm datacenter" if attrs.len() == 1 && simple(value("description")?) => Some(0),
        "gtm link"
            if attrs.len() == 2
                && name(value("datacenter")?)
                && matches!(attrs.get("router-addresses")?.list()?,[ip] if address(ip.word,true)) =>
        {
            Some(1)
        }
        "ltm profile dns"
            if attrs.len() == 1
                && value("defaults-from") == Some("/Common/dns")
                && o.name != "/Common/dns"
                && !crate::checks::stock("ltm profile", &o.name) =>
        {
            Some(1)
        }
        _ => None,
    }
}

pub(crate) fn references(consumer: &Obj, target: &Obj) -> bool {
    if target.kind == "ltm profile dns" {
        return consumer.kind == "ltm virtual"
            && consumer
                .fields
                .get("profiles")
                .and_then(Field::list)
                .is_some_and(|items| items.iter().any(|t| t.word == target.name));
    }
    let Some(body) = consumer.fields.get("<body>") else {
        return false;
    };
    if let Some(rr) = target.kind.strip_prefix("gtm pool ") {
        consumer.kind.strip_prefix("gtm wideip ") == Some(rr)
            && body
                .args
                .iter()
                .filter_map(|t| t.group.as_ref())
                .flatten()
                .any(|t| t.word == target.name)
    } else {
        target.kind == "gtm datacenter"
            && consumer.kind == "gtm link"
            && body.args.iter().any(|t| t.word == target.name)
    }
}

// Check intermediate state too. Final equality alone cannot catch inverses
// that delete a prerequisite and only later remove its consumers.
pub(crate) fn deletable<'a, 'b: 'a>(
    o: &Obj,
    release: Option<[u32; 4]>,
    state: &Db,
    mut prior: impl Iterator<Item = &'a Obj<'b>>,
) -> bool {
    if recovery_rank(o, release).is_none()
        || !super::available(state, &o.kind)
        || state.values().any(|x| references(x, o))
    {
        return false;
    }
    if o.kind.starts_with("gtm pool ") && o.fields["<body>"].args.is_empty() {
        return prior.any(|x| references(x, o) && recovery_rank(x, release).is_some());
    }
    true
}
