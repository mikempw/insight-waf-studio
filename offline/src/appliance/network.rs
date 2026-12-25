//! Refine network findings only in the empty paired lab. A route outside
//! the small static inventory may depend on omitted network companions.
use super::dependencies::common;
use super::*;
use crate::{
    extended::routes::{address, cidr},
    listeners::width,
};
use std::net::{IpAddr, Ipv4Addr};
type Failure = (&'static str, &'static str);

fn val<'a>(o: &Obj<'a>, key: &str) -> Option<&'a str> {
    o.fields.get(key)?.val()
}

fn excessive(cidr: &str) -> bool {
    let Some((ip, length)) = cidr.split_once('/') else {
        return false;
    };
    ip.parse::<IpAddr>().is_ok_and(|v| {
        length
            .parse::<u16>()
            .is_ok_and(|n| n.to_string() == length && n > width(v) as u16)
    })
}

fn source(o: &Obj) -> Option<Failure> {
    let raw = val(o, "source")?;
    if excessive(raw) {
        return Some((
            "SOURCE_PREFIX",
            "Use a source prefix no longer than 32 bits for IPv4 or 128 bits for IPv6.",
        ));
    }
    let (host, length) = raw.split_once('/')?;
    let src = host.parse::<IpAddr>().ok()?;
    let (dst, _) = checks::endpoint(val(o, "destination")?).ok()?;
    let dst = dst.strip_prefix("/Common/")?.parse::<IpAddr>().ok()?;
    if width(src) != width(dst) && length.parse::<u8>().is_ok_and(|n| n <= width(src)) {
        return Some((
            "SOURCE_PREFIX",
            "Use a source prefix in the same IP family as the listener destination (0107028c).",
        ));
    }
    if let (IpAddr::V4(ip), IpAddr::V4(_)) = (src, dst) {
        let mask = u32::from(length.parse::<Ipv4Addr>().ok()?);
        if mask.leading_ones() == mask.count_ones() && u32::from(ip) & !mask != 0 {
            return Some(("SOURCE_PREFIX","The source has host bits outside its dotted mask. Use the network address (0107166e)."));
        }
    }
    None
}

fn tag(o: &Obj) -> Option<u16> {
    let raw = val(o, "tag")?;
    raw.parse::<u16>()
        .ok()
        .filter(|n| (1..=4094).contains(n) && n.to_string() == raw)
}

// Do not infer a default route domain from an incomplete, scoped or
// ambiguous inventory. Bound scans when the candidate itself is large.
fn simple(state: &Db) -> bool {
    state
        .values()
        .filter(|o| o.kind.starts_with("net "))
        .all(|v| {
            !v.repeated
                && common(&v.name)
                && match v.kind.as_str() {
                    "net vlan" => v.fields.len() == 1 && tag(v).is_some(),
                    "net self" => {
                        v.fields.len() == 3
                            && val(v, "allow-service") == Some("none")
                            && val(v, "vlan")
                                .is_some_and(|n| state.contains_key(&format!("net vlan {n}")))
                            && val(v, "address")
                                .and_then(cidr)
                                .is_some_and(|subnet| subnet.length > 126 || subnet.host(subnet.ip))
                    }
                    "net route" => {
                        v.fields.len() == 2 && val(v, "network").is_some() && val(v, "gw").is_some()
                    }
                    _ => false,
                }
        })
}

fn route(o: &Obj, state: &Db, code: &str, message: &str) -> Option<Failure> {
    let raw = val(o, "network")?;
    let gw = address(val(o, "gw")?)?;
    if code == "ROUTE_SCOPE" && excessive(raw) {
        return Some((
            "ROUTE_SCOPE",
            "Use a route prefix no longer than 32 bits for IPv4 or 128 bits for IPv6.",
        ));
    }
    let net = cidr(raw)?;
    if code == "ROUTE_SCOPE" {
        if width(net.ip) != width(gw) {
            return Some((
                "ROUTE_SCOPE",
                "Use a gateway in the same address family as the route network (01070750).",
            ));
        }
        if !net.aligned() {
            return Some((
                "ROUTE_SCOPE",
                "Clear host bits from the route destination or change the prefix (01070287).",
            ));
        }
    } else if !message.starts_with("Load or create one directly connected self IP") {
        return None;
    }

    let mut connected = false;
    for other in state.values() {
        match other.kind.as_str() {
            "net self" => {
                let local = cidr(val(other, "address")?)?;
                if code == "ROUTE_SCOPE" && local.length == net.length && net.contains(local.ip) {
                    return Some(("ROUTE_SCOPE","This destination is already a directly connected subnet. Remove the redundant static route (01070353)."));
                }
                if code == "UNRESOLVED" && local.ip == gw {
                    return Some((
                        "UNRESOLVED",
                        "Use a distinct gateway address rather than a self IP (01070734).",
                    ));
                }
                // Network and broadcast literals passed configuration checks
                // on the VEs. Keep them held for a separate usability check.
                connected |= local.contains(gw);
            }
            "net route" if other.name != o.name => {
                let dest = cidr(val(other, "network")?)?;
                if code == "ROUTE_SCOPE" && dest == net {
                    return Some(("ROUTE_SCOPE","Two static routes have the same destination prefix. Keep one route (01070734)."));
                }
                // Another route may affect the path to the gateway.
                if dest.contains(gw) {
                    return None;
                }
            }
            _ => {}
        }
    }
    if !connected && (code == "UNRESOLVED" || net.contains(gw)) {
        Some((if code=="UNRESOLVED"{"UNRESOLVED"}else{"ROUTE_SCOPE"},"No self IP subnet reaches this gateway. Configure a distinct next hop on a connected VLAN (01070330)."))
    } else {
        None
    }
}

pub(super) fn failure(o: &Obj, state: &Db, code: &str, message: &str) -> Option<Failure> {
    if !common(&o.name) || state.len() > 256 {
        return None;
    }
    match (o.kind.as_str(), code) {
        ("ltm virtual", "SOURCE_PREFIX") => source(o),
        ("net self", "SELF_ADDRESS") if excessive(val(o, "address")?) => Some((
            "SELF_ADDRESS",
            "Use a self IP prefix no longer than 32 bits for IPv4 or 128 bits for IPv6.",
        )),
        ("net vlan", "SHARED_TAG") if simple(state) => {
            let id = tag(o)?;
            state.values().any(|v|v.kind=="net vlan"&&v.name!=o.name&&tag(v)==Some(id))
                .then_some(("SHARED_TAG","These VLANs share a tag. Assign distinct VLAN tags in this inventory (01070337)."))
        }
        ("net route", "UNRESOLVED" | "ROUTE_SCOPE") if simple(state) => {
            route(o, state, code, message)
        }
        ("ltm snat-translation", "UNKNOWN_RD" | "SNAT_TRANSLATION_DUPLICATE")
            if o.fields.len() == 1 && !state.values().any(|v| v.kind == "net route-domain") =>
        {
            let raw = val(o, "address")?;
            if code == "UNKNOWN_RD" {
                let (ip, domain) = raw.split_once('%')?;
                ip.parse::<Ipv4Addr>().ok()?;
                domain.parse::<u16>().ok().filter(|id|*id>0&&id.to_string()==domain)
                    .map(|_|("UNKNOWN_RD","The SNAT translation uses an undeclared route domain. Declare the domain or correct the address (01070973)."))
            } else {
                let ip = raw.parse::<Ipv4Addr>().ok()?;
                state.values().any(|v|v.kind==o.kind && v.name!=o.name && !v.repeated && common(&v.name) && v.fields.len()==1 && val(v,"address").and_then(|a|a.parse::<Ipv4Addr>().ok())==Some(ip))
                    .then_some(("SNAT_TRANSLATION_DUPLICATE","Two named SNAT translations have the same address. Use a single translation or distinct addresses (0107176c)."))
            }
        }
        _ => None,
    }
}
