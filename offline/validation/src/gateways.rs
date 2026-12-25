//! Static hints for an isolated IPv4 or IPv6 listener with two unbound VLANs and
//! two members. A matching prefix does not prove a working next hop.
use crate::{
    paired,
    routing::{group, risk},
    sites::{address, common, port},
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

type Row<'a> = &'a [&'a str];

// Restrict IPv6 to global unicast. Native IPv4 numeric values occupy the
// bottom 32 bits, disjoint from the permitted IPv6 range (2000::/3).
const LAN4: u128 = u128::MAX << 8;

fn ip(s: &str) -> Option<u128> {
    if s.contains(':') {
        if s.contains('.') {
            return None;
        }
        let value = u128::from(s.parse::<std::net::Ipv6Addr>().ok()?);
        return (value >> 125 == 1).then_some(value);
    }
    address(s).map(u32::from).map(u128::from)
}

fn v6(ip: u128) -> bool {
    ip > u32::MAX as u128
}

fn host(ip: u128, mask: u128) -> bool {
    ip & !mask != 0 && (v6(ip) || ip & !mask != !mask)
}

fn prefix(text: &str) -> Option<u16> {
    let n = text.parse::<u16>().ok()?;
    (n.to_string() == text).then_some(n)
}
fn subnet(s: &str) -> Option<(u128, u128)> {
    let (addr, bits) = s.split_once('/')?;
    let ip = ip(addr)?;
    // Accept a common IPv6 LAN mask with exactly two half-prefixes.
    let mask = match (v6(ip), prefix(bits)?) {
        (false, 24) => LAN4,
        (true, n @ 64..=120) => u128::MAX << (128 - n),
        _ => return None,
    };
    Some((ip, mask))
}

fn vlan<'a>(line: Row<'a>) -> Option<(&'a str, u16)> {
    let ["net", "vlan", v, "{", "tag", t, "}"] = line else {
        return None;
    };
    let tag = port(t)?;
    (tag <= 4094 && !v.eq_ignore_ascii_case("/Common/vlan")).then_some((*v, tag))
}

struct Link<'a> {
    ip: u128,
    mask: u128,
    vlan: &'a str,
    explicit: bool,
}
fn link<'a>(line: Row<'a>) -> Option<Link<'a>> {
    let ["net", "self", _, "{", "address", addr, "vlan", vlan, allow @ .., "}"] = line else {
        return None;
    };
    let (ip, mask) = subnet(addr)?;
    let explicit = match allow {
        ["allow-service", "none"] => true,
        [] => false,
        _ => return None,
    };
    host(ip, mask).then_some(Link {
        ip,
        mask,
        vlan,
        explicit,
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Width {
    Whole,
    Half,
    Host,
    TooLong,
}
struct Route {
    net: u128,
    width: Width,
    gw: u128,
}
fn route(line: Row, front: &Link) -> Option<Route> {
    let ["net", "route", _, "{", "network", network, "gw", next, "}"] = line else {
        return None;
    };
    let (addr, bits) = network.split_once('/')?;
    let net = ip(addr)?;
    let width = match (v6(net), prefix(bits)?) {
        (false, 24) => Width::Whole,
        (false, 25) => Width::Half,
        (true, 128) => Width::Host,
        (true, n) if n > 128 => Width::TooLong,
        (true, n) if v6(front.ip) && u32::from(n) == front.mask.count_ones() => Width::Whole,
        (true, n) if v6(front.ip) && u32::from(n) == front.mask.count_ones() + 1 => Width::Half,
        _ => return None,
    };
    Some(Route {
        net,
        width,
        gw: ip(next)?,
    })
}
fn node<'a>(line: Row<'a>, member: &str, addr: &str) -> Option<(u128, u16)> {
    let ["ltm", "node", name, "{", "address", value, "}"] = line else {
        return None;
    };
    let (n, p) = member.split_once(':')?;
    let ip = ip(addr)?;
    (*name == n && *value == addr && (v6(ip) || host(ip, LAN4))).then_some((ip, port(p)?))
}

struct Listener<'a> {
    http: bool,
    automap: bool,
    vlan: &'a str,
    enabled: bool,
}

fn listener<'a>(line: Row<'a>, pool: &str, front: &Link) -> Option<Listener<'a>> {
    let ["ltm", "virtual", _, "{", "destination", dest, "source", source, "ip-protocol", "tcp", "pool", reference, options @ .., "}"] =
        line
    else {
        return None;
    };
    let network = front.mask;
    let (vip, p) = dest
        .strip_prefix("/Common/")?
        .rsplit_once(if v6(front.ip) { '.' } else { ':' })?;
    port(p)?;
    let vip = ip(vip)?;
    if pool != *reference
        || subnet(source)? != (front.ip & network, network)
        || vip == front.ip
        || vip & network != front.ip & network
        || !host(vip, network)
    {
        return None;
    }
    let mut rest = options;
    let ["/Common/tcp", "{", "}", more @ ..] = group(&mut rest, "profiles")? else {
        return None;
    };
    let (http, ssl) = match more {
        ["/Common/http", "{", "}", ssl @ ..] => (true, ssl),
        ssl => (false, ssl),
    };
    if !matches!(
        ssl,
        [] | ["/Common/clientssl", "{", "context", "clientside", "}"]
    ) {
        return None;
    }
    let (automap, filter) = match rest {
        ["source-address-translation", "{", "type", mode, "}", tail @ ..]
            if matches!(*mode, "automap" | "none") =>
        {
            (*mode == "automap", tail)
        }
        other => (false, other),
    };
    let ["vlans", "{", vlan, "}", state] = filter else {
        return None;
    };
    let enabled = match *state {
        "vlans-enabled" => true,
        "vlans-disabled" => false,
        _ => return None,
    };
    Some(Listener {
        http,
        automap,
        vlan,
        enabled,
    })
}

#[derive(PartialEq, Eq, Debug)]
enum Path {
    Routed,
    Connected,
    Mixed,
    Neither,
    Lower,
    Upper,
    Split,
    Specific,
    SpecificFront,
    Front,
    Tie,
    SelfHop,
    Recursive,
    Network,
    SubnetId,
    FamilyMismatch,
    InvalidLength,
    HostFirst,
    HostOverride,
    HostFront,
    Broadcast,
    HostBits,
    DirectRoute,
    SharedLink,
    SameTag,
    ServerIngress,
    Excluded,
    NoHttp,
    NoSnat,
    Omitted(usize),
}

// Check destinations and next hops against the actual link addresses. Only
// extend the evidence to the demonstrated topologies and prefix lengths.
fn paths(front: &Link, back: &Link, routes: &[Route], a: u128, b: u128) -> Option<Path> {
    use Path::*;
    use Width::*;
    let network = front.mask;
    let upper_bit = 1u128 << (network.trailing_zeros() - 1);
    let half = network | upper_bit;
    let outside = front.ip & network;
    let inside = back.ip & network;
    let destination = b & network;
    if back.mask != network
        || v6(front.ip) != v6(back.ip)
        || outside == inside
        || destination == outside
        || v6(a) != v6(front.ip)
        || v6(b) != v6(front.ip)
        || a == b
        || !host(a, half)
        || !host(b, half)
    {
        return None;
    }
    if destination == inside {
        return (a & network == inside && ![a, b].contains(&back.ip) && routes.is_empty())
            .then_some(Connected);
    }
    let via =
        |g: u128, link: &Link| g & network == link.ip & network && g != link.ip && host(g, network);
    if a & network == inside && a != back.ip {
        return matches!(routes,[r] if r.net==destination && r.width==Whole && r.gw!=a && via(r.gw,back)).then_some(Mixed);
    }
    let upper = destination | upper_bit;
    if a & half != destination || b & half != upper {
        return None;
    }
    match routes {
        [] => Some(Neither),
        [r] if r.net == destination && r.width == Whole => Some(match r.gw {
            g if via(g, back) => Routed,
            g if via(g, front) => Front,
            g if g == back.ip => SelfHop,
            g if g == inside && v6(front.ip) => SubnetId,
            g if g == inside => Network,
            g if !v6(front.ip) && g == inside + 255 => Broadcast,
            g if v6(front.ip) && !v6(g) => FamilyMismatch,
            g if g & network == destination && host(g, network) => Recursive,
            _ => return None,
        }),
        [r] if via(r.gw, back) => Some(match (r.net, r.width) {
            (n, Half) if n == destination => Lower,
            (n, Half) if n == upper => Upper,
            (n, Whole) if n & network == destination && n != destination => HostBits,
            (n, Whole) if n == outside => DirectRoute,
            (n, Whole) if v6(front.ip) && !v6(n) && n & LAN4 == n => FamilyMismatch,
            (n, Host) if n == a => HostFirst,
            (n, TooLong) if n == destination => InvalidLength,
            _ => return None,
        }),
        [r, s] if r.net == destination && via(r.gw, back) && r.gw != s.gw => {
            Some(match (r.width, s.net, s.width) {
                (Whole, n, Whole) if n == destination && via(s.gw, back) => Tie,
                (Half, n, Half) if n == upper && via(s.gw, back) => Split,
                (Whole, n, Half) if n == upper && via(s.gw, back) => Specific,
                (Whole, n, Half) if n == upper && via(s.gw, front) => SpecificFront,
                (Whole, n, Host) if n == b && via(s.gw, back) => HostOverride,
                (Whole, n, Host) if n == b && via(s.gw, front) => HostFront,
                _ => return None,
            })
        }
        _ => None,
    }
}

fn inspect(change: &str) -> Option<Path> {
    if !change.lines().all(|s| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" {}_./:-".contains(&b))
    }) {
        return None;
    }
    let rows = change
        .lines()
        .map(|s| s.split_ascii_whitespace().collect::<Vec<_>>())
        .collect::<Vec<_>>();
    let mut names = BTreeSet::new();
    for row in &rows {
        let name = *row.get(2)?;
        if !common(name) || !names.insert(name) {
            return None;
        }
    }
    let [client, server, self_a, self_b, net @ .., n1, n2, pool, vip] = rows.as_slice() else {
        return None;
    };
    let (outside, tag1) = vlan(client)?;
    let (inside, tag2) = vlan(server)?;
    let front = link(self_a)?;
    let back = link(self_b)?;
    if front.vlan != outside || ![outside, inside].contains(&back.vlan) {
        return None;
    }
    let routes = net
        .iter()
        .map(|r| route(r, &front))
        .collect::<Option<Vec<_>>>()?;
    let ["ltm", "pool", name, "{", "members", "{", one, "{", "address", ip_a, "}", two, "{", "address", ip_b, "}", "}", "monitor", "/Common/http", "}"] =
        pool.as_slice()
    else {
        return None;
    };
    let (a, p1) = node(n1, one, ip_a)?;
    let (b, p2) = node(n2, two, ip_b)?;
    let v = listener(vip, name, &front)?;
    if p1 != p2 || ![outside, inside].contains(&v.vlan) {
        return None;
    }
    let path = paths(&front, &back, &routes, a, b)?;
    use Path::*;
    let mut variant = path;
    let omitted = usize::from(!front.explicit) + usize::from(!back.explicit);
    if omitted != 0 && v6(front.ip) {
        return None;
    }
    for (changed, flag) in [
        (back.vlan != inside, SharedLink),
        (tag1 == tag2, SameTag),
        (v.vlan != outside, ServerIngress),
        (!v.enabled, Excluded),
        (!v.http, NoHttp),
        (!v.automap, NoSnat),
        (omitted != 0, Omitted(omitted)),
    ] {
        if changed {
            if variant != Routed {
                return None;
            }
            variant = flag;
        }
    }
    Some(variant)
}

fn pass(path: Path) -> Option<Value> {
    use Path::*;
    let hint=match path{
        HostFirst=>"The host route covers only the first member. Check the route to the second.",
        HostOverride=>"A host route overrides the wider prefix for the second member. Check both next hops.",
        HostFront=>"The second member has a host route through the client network. Check the intended egress VLAN.",
        Routed=>"Both member addresses match the server-side route. Check the gateway and member health.",
        Connected=>"Both members share the server self IP subnet. Confirm Layer 2 reachability.",
        Mixed=>"Only the first member shares the server self IP subnet. Check the gateway for the second.",
        Neither=>"Neither member has a matching route in this inventory. Supply the missing routes before relying on the pool.",
        Lower=>"Only the first member has a matching route. Add or confirm a route to the second.",
        Upper=>"Only the second member has a matching route. Add or confirm a route to the first.",
        Split=>"The two member addresses match different gateways. Check both next hops.",
        Specific=>"A more specific route covers the second member. Check the alternate gateway.",
        SpecificFront=>"The more specific route for the second member points to the client network. Check the intended egress VLAN.",
        Front=>"The configured next hop is on the client network. Check both directions before using this route.",
        SharedLink=>"Both self IPs use the client VLAN. Verify network separation and the intended egress VLAN.",
        ServerIngress=>"The listener is restricted to the server VLAN. Requests on the client VLAN will not match its filter.",
        Excluded=>"The listener excludes the client VLAN. Verify which interfaces should receive requests.",
        NoHttp=>"HTTP parsing is absent. Verify the intended transport and pool monitor independently.",
        NoSnat=>"Source translation is absent or disabled. Confirm a return path through BIG-IP for both members.",
        Network|Broadcast=>"The gateway is the subnet network or broadcast address. Replace it with a distinct unicast host before relying on this route.",
        SubnetId=>"The IPv6 gateway has all interface bits clear. Confirm the intended next hop and neighbor discovery on the server VLAN before relying on this route.",
        Omitted(_)=>"Review implicit self IP service access. Set allow-service none if no inbound services are required.",
        _=>return None,
    };
    Some(
        json!({"prediction":"MODELED_PASS","code":"STRICT_PASS","scope":"GATEWAY_SERVICE",
        "action":format!("{hint} No VLAN ports are bound in this proposal. Traffic and return paths are unverified.")}),
    )
}

pub(super) fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 2500 || !change.starts_with("net vlan ") || !paired::lab(base) {
        return None;
    }
    let edits = tx["changes"].as_array()?;
    if !(8..=10).contains(&edits.len())
        || edits.len() != change.lines().count()
        || edits.iter().any(|c| c["action"] != "create")
    {
        return None;
    }
    let path = inspect(change)?;
    if tx["status"] == "PASS" && codes.is_empty() && tx["rollback_gate"]["verified"] == true {
        return pass(path);
    }
    if tx["status"] != "REVIEW"
        || tx["rollback_gate"]["verified"] != false
        || !codes.contains(&"ROLLBACK_REQUIRED")
    {
        return None;
    }

    use Path::*;
    let only = |code: &str, count: usize| {
        codes.len() == count + 1 && codes.iter().filter(|v| **v == code).count() == count
    };
    let note=match path {
        Omitted(count) if only("SELF_SERVICE_SCOPE",count)=>{
            "Review implicit self IP service access. Set allow-service none if no inbound services are required."
        }
        InvalidLength if only("ROUTE_SCOPE",1)=>return risk("GATEWAY_PREFIX","The IPv6 route prefix exceeds 128. Use a valid prefix for the intended network."),
        FamilyMismatch if only("ROUTE_SCOPE",1)=>return risk("GATEWAY_FAMILY","Use the same address family for the route destination and its next hop."),
        SubnetId if only("UNRESOLVED",1)=>{
            "The IPv6 gateway has all interface bits clear. Confirm the intended next hop and neighbor discovery on the server VLAN before relying on this route."
        }
        Network|Broadcast if only("UNRESOLVED",1)=>{
            "The gateway is the subnet network or broadcast address. Replace it with a distinct unicast host before relying on this route."
        }
        SelfHop if only("UNRESOLVED",1)=>return risk("GATEWAY_SELF","The next hop equals the server self IP. Use another reachable host in that subnet."),
        Tie if only("ROUTE_SCOPE",2)=>return risk("GATEWAY_DUPLICATE","Remove the second route to the same network or give it a different prefix."),
        Recursive if only("ROUTE_SCOPE",1)=>return risk("GATEWAY_RECURSIVE","The gateway lies in its own destination network. Choose a next hop on a directly connected subnet."),
        HostBits if only("ROUTE_SCOPE",1)=>return risk("GATEWAY_PREFIX","Clear the host bits in the route destination while preserving the intended network prefix."),
        DirectRoute if only("ROUTE_SCOPE",1)=>return risk("GATEWAY_CONNECTED","The destination duplicates the directly connected client network. Remove the route or correct its destination."),
        SameTag if only("SHARED_TAG",1)=>return risk("GATEWAY_TAG","Assign a distinct tag to each of the two unbound VLANs."),
        _=>return None,
    };
    Some(
        json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"GATEWAY_SERVICE",
        "action":format!("{note} Traffic, return paths and rollback remain unverified.")}),
    )
}
