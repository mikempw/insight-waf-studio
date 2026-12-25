//! Narrow rollback scope for the accepted source-prefix pairs on both
//! 17.5.1.6 lab profiles. Never choose a traffic winner in this module.
use super::{val, Db, Obj, Set};
use std::net::Ipv4Addr;

fn host(raw: &str) -> Option<Ipv4Addr> {
    let ip = raw.parse::<Ipv4Addr>().ok()?;
    ((1..=223).contains(&ip.octets()[0])
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !matches!(ip.octets()[3], 0 | 255))
    .then_some(ip)
}

fn number(raw: &str) -> Option<u16> {
    let n = raw.parse::<u16>().ok()?;
    (n != 0 && n.to_string() == raw).then_some(n)
}

fn endpoint(raw: &str) -> Option<(&str, u16)> {
    let (name, port) = raw.split_once(':')?;
    Some((name, number(port)?))
}

fn backend(state: &Db, v: &Obj) -> Option<(Ipv4Addr, u16)> {
    let pool = state.get(&format!("ltm pool {}", val(v, "pool")?))?;
    let [member, body] = pool.fields.get("members")?.list()? else {
        return None;
    };
    let [k, ip] = body.group.as_deref()? else {
        return None;
    };
    let (node, port) = endpoint(member.word)?;
    let n = state.get(&format!("ltm node {node}"))?;
    if pool.fields.len() != 1
        || n.fields.len() != 1
        || k.word != "address"
        || val(n, "address")? != ip.word
    {
        return None;
    }
    Some((host(ip.word)?, port))
}

#[derive(PartialEq)]
enum Filter<'a> {
    All,
    Include(&'a str),
    Exclude(&'a str),
    Both,
    Implicit(&'a str),
}

fn listener<'a>(state: &Db, v: &Obj<'a>, implicit: bool) -> Option<(Option<u32>, u8, Filter<'a>)> {
    let [tcp, opts] = v.fields.get("profiles")?.list()? else {
        return None;
    };
    if val(v, "ip-protocol")? != "tcp"
        || tcp.word != "/Common/tcp"
        || opts.group.as_deref() != Some(&[])
    {
        return None;
    }
    let (network, width) = if v.fields.contains_key("source") {
        let (addr, mask) = val(v, "source")?.split_once('/')?;
        let ip = addr.parse::<Ipv4Addr>().ok()?;
        if !(1..=223).contains(&ip.octets()[0]) || ip.is_loopback() || ip.is_link_local() {
            return None;
        }
        let width = match mask {
            "24" => 24,
            "25" => 25,
            _ => return None,
        };
        if u32::from(ip) & (u32::MAX >> width) != 0 {
            return None;
        }
        (Some(u32::from(ip)), width)
    } else {
        (None, 0)
    };
    let filter = if let Some(list) = v.fields.get("vlans") {
        let list = list.list()?;
        if !(1..=2).contains(&list.len())
            || list
                .iter()
                .any(|t| t.group.is_some() || !state.contains_key(&format!("net vlan {}", t.word)))
        {
            return None;
        }
        match (
            v.fields.contains_key("vlans-enabled"),
            v.fields.contains_key("vlans-disabled"),
            list,
        ) {
            (true, false, [one]) => Filter::Include(one.word),
            (true, false, [one, two]) if one.word != two.word => Filter::Both,
            (false, true, [one]) => Filter::Exclude(one.word),
            (false, false, [one]) if implicit => Filter::Implicit(one.word),
            _ => return None,
        }
    } else {
        Filter::All
    };
    // Destination, pool, protocol, profiles, optional source and VLAN pair.
    let vlan_fields = match filter {
        Filter::All => 0,
        Filter::Implicit(_) => 1,
        _ => 2,
    };
    (v.fields.len() == 4 + usize::from(network.is_some()) + vlan_fields)
        .then_some((network, width, filter))
}

fn graph<'s, 'a>(state: &'s Db<'a>) -> Option<(&'s Obj<'a>, &'s Obj<'a>, usize)> {
    if !matches!(state.len(), 9 | 11) || !crate::dns::modeled_lab(state) {
        return None;
    }
    let mut tags = Set::new();
    let mut names = Set::new();
    let mut vips = vec![];
    for o in state.values().filter(|o| o.source == "candidate") {
        let bare = o.name.strip_prefix("/Common/")?;
        if !crate::isolated_recovery::partition(bare) || !names.insert(bare.to_ascii_lowercase()) {
            return None;
        }
        match o.kind.as_str() {
            "ltm virtual" => vips.push(o),
            "ltm pool" | "ltm node" => (),
            "net vlan" if !bare.eq_ignore_ascii_case("vlan") => {
                let tag = number(val(o, "tag")?)?;
                if o.fields.len() != 1 || tag > 4094 || !tags.insert(tag) {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if state.len() != 9 + tags.len() {
        return None;
    }
    let [a, b] = vips.as_slice() else { return None };
    Some((*a, *b, tags.len()))
}

fn supported(state: &Db) -> Option<()> {
    let (a, b, tags) = graph(state)?;
    let dest = val(a, "destination")?;
    if dest != val(b, "destination")? {
        return None;
    }
    let vip = host(endpoint(dest)?.0.strip_prefix("/Common/")?)?;
    let (ip_a, port_a) = backend(state, a)?;
    let (ip_b, port_b) = backend(state, b)?;
    if ip_a == ip_b || ip_a == vip || ip_b == vip || port_a != port_b {
        return None;
    }
    let (wide, narrow) = match (listener(state, a, false)?, listener(state, b, false)?) {
        (x, y) if x.1 < y.1 => (x, y),
        (x, y) => (y, x),
    };
    // The wider listener has an explicit /24 with an aligned nested
    // /25, or an omitted source with an unrestricted VLAN pair.
    if narrow.1 != 25 || !(wide.1 == 24 && wide.0 == narrow.0 || wide.1 == 0 && tags == 0) {
        return None;
    }
    use Filter::*;
    match (tags, wide.2, narrow.2) {
        (0, All, All) => Some(()),
        (2, All, Include(_) | Exclude(_)) => Some(()),
        (2, Include(a), Include(b)) if a == b => Some(()),
        (2, Include(a), Exclude(b)) if a != b => Some(()),
        (2, Include(_) | Both, Both) | (2, Both | Exclude(_), Exclude(_)) => Some(()),
        _ => None,
    }
}

pub(crate) fn reversible_pair(state: &Db) -> bool {
    supported(state).is_some()
}

// These pairs have a complete modeled removal order. Never infer which
// listener wins from file order, the rollback, or an omitted VLAN mode.
pub(super) fn hazard(state: &Db) -> Option<&'static str> {
    let (a, b, tags) = graph(state)?;
    if a.line == b.line {
        return None;
    }
    let (a, b) = if a.line < b.line { (a, b) } else { (b, a) };
    let (ip_a, port_a) = backend(state, a)?;
    let (ip_b, port_b) = backend(state, b)?;
    let (host_b, port) = endpoint(val(b, "destination")?)?;
    let vip = host(host_b.strip_prefix("/Common/")?)?;
    if port != 443
        || port_a != 8443
        || port_b != port_a
        || ip_a == ip_b
        || [ip_a, ip_b].contains(&vip)
    {
        return None;
    }
    use Filter::*;
    if let Some(mask) = val(a, "mask") {
        if tags != 0 {
            return None;
        }
        let mut plain = a.clone();
        plain.fields.remove("mask");
        if listener(state, &plain, false)? != (None, 0, All) {
            return None;
        }
        let (dest, service) = val(a, "destination")?
            .strip_prefix("/Common/")?
            .split_once(':')?;
        let b_filter = listener(state, b, false)?;
        let valid = match mask {
            "0.0.0.0" => {
                dest == "0.0.0.0" && matches!(service, "443" | "0") && b_filter == (None, 0, All)
            }
            "255.255.255.0" => {
                let network = dest.parse::<Ipv4Addr>().ok()?;
                u32::from(network) == (u32::from(vip) & 0xffffff00)
                    && service == "443"
                    && matches!(b_filter, (None, 0, All) | (Some(_), 25, All))
            }
            _ => false,
        };
        return valid.then_some("LISTENER_MASK");
    }
    if val(a, "destination")? != val(b, "destination")? {
        return None;
    }
    let left = listener(state, a, true)?;
    if tags == 0 {
        if left != (None, 0, All) {
            return None;
        }
        return (b.fields.len() == 2
            || b.fields.len() == 3 && val(b, "ip-protocol") == Some("any"))
        .then_some("LISTENER_OVERLAP");
    }
    let right = listener(state, b, false)?;
    let measured = match (left, right) {
        ((None, 0, Exclude(x)), (None, 0, Exclude(y))) => x != y,
        ((Some(l), 24, Implicit(x)), (Some(r), 25, Include(y))) => l == r && x != y,
        ((Some(l), 24, Implicit(x)), (Some(r), 25, Exclude(y))) => l == r && x == y,
        _ => false,
    };
    measured.then_some("LISTENER_OVERLAP")
}
