// One IPv4 gateway on an unambiguous directly connected /Common subnet.
// No inference about learned routes, next-hop availability or HA ownership.
use super::*;
use std::net::Ipv4Addr;

pub(crate) fn ipv4(text: &str) -> Option<u32> {
    let ip = text.parse::<Ipv4Addr>().ok()?;
    let first = ip.octets()[0];
    (first > 0 && first < 224 && first != 127).then(|| u32::from(ip))
}
pub(crate) fn cidr(text: &str) -> Option<(u32, u32)> {
    let (host, length) = text.split_once('/')?;
    let prefix = length.parse::<u8>().ok()?;
    if !(1..=30).contains(&prefix) || length != prefix.to_string() {
        return None;
    }
    Some((ipv4(host)?, u32::MAX << (32 - prefix)))
}
pub(crate) fn host(ip: u32, mask: u32) -> bool {
    ip & !mask != 0 && ip & !mask != !mask
}
fn route(o: &Obj) -> Option<(u32, u32, u32)> {
    if o.repeated || o.fields.len() != 2 || !o.name.starts_with("/Common/") {
        return None;
    }
    let (net, mask) = cidr(val(o, "network")?)?;
    let gw = ipv4(val(o, "gw")?)?;
    (net == net & mask && gw & mask != net).then_some((net, mask, gw))
}
pub(crate) fn fields_supported(o: &Obj) -> bool {
    route(o).is_some()
}

// A planned inverse must not remove the configured path to a gateway while
// the dependent route is still present. In an ambiguous subnet require
// route-first ordering, without inferring which self IP TMOS would use.
pub(crate) fn gateway_depends_on(state: &Db, local: &Obj) -> bool {
    let Some((ip, mask)) = val(local, "address").and_then(cidr) else {
        return false;
    };
    state
        .range("net route ".to_owned()..)
        .take_while(|(k, _)| k.starts_with("net route "))
        .any(|(_, other)| {
            val(other, "gw")
                .and_then(ipv4)
                .is_some_and(|gateway| gateway & mask == ip & mask)
        })
}

const SHAPE:&str = "Use a new /Common route with a canonical IPv4 network (/1 through /30) and a unicast gateway outside that destination.";
const MISSING:&str = "Load or create one directly connected self IP and VLAN for the gateway. Verify the gateway is a distinct usable host.";
const CONFLICT: &str =
    "An existing route or directly connected subnet already uses this destination.";
fn resolve<'b>(o: &Obj, state: &'b Db) -> Result<&'b str, &'static str> {
    let (net, mask, gw) = route(o).ok_or(SHAPE)?;
    let mut found = None;
    for (key, other) in state {
        if other.kind == "net route"
            && other.name != o.name
            && val(other, "network") == val(o, "network")
        {
            return Err(CONFLICT);
        }
        if other.kind != "net self" {
            continue;
        }
        let Some((ip, m)) = val(other, "address").and_then(cidr) else {
            continue;
        };
        if m == mask && ip & m == net {
            return Err(CONFLICT);
        }
        if ip & m != gw & m {
            continue;
        }
        let vlan = val(other, "vlan").ok_or(MISSING)?;
        if other.repeated
            || found.is_some()
            || ip == gw
            || !host(ip, m)
            || !host(gw, m)
            || !other.name.starts_with("/Common/")
            || !vlan.starts_with("/Common/")
            || !state.contains_key(&format!("net vlan {vlan}"))
        {
            return Err(MISSING);
        }
        found = Some(key.as_str());
    }
    found.ok_or(MISSING)
}
pub(crate) fn validate_create(o: &Obj, state: &Db) -> Result<(), &'static str> {
    resolve(o, state).map(|_| ())
}
pub(super) fn check(
    out: &mut Results,
    state: &Db,
    changed: &Set<String>,
    removed: &Set<String>,
    audit: bool,
    release: Option<Version>,
) {
    let affected = changed
        .iter()
        .chain(removed)
        .any(|k| k.starts_with("net self ") || k.starts_with("net vlan "));
    let mut budget = 800_000usize;
    for (k, o) in state {
        if o.kind != "net route" || !(audit || affected || changed.contains(k)) {
            continue;
        }
        let (code, msg) = if release != Some([17, 5, 1, 6]) {
            (
                "ROUTE_VERSION",
                "Static route checks require TMOS 17.5.1.6.",
            )
        } else if state.len() > budget {
            (
                "ROUTE_LIMIT",
                "Route dependency checks exceed the offline scan limit.",
            )
        } else {
            budget -= state.len();
            match resolve(o, state) {
                Ok(owner) => {
                    out.edges
                        .entry(owner.to_owned())
                        .or_default()
                        .insert(k.clone());
                    continue;
                }
                Err(MISSING) => ("UNRESOLVED", MISSING),
                Err(msg) => ("ROUTE_SCOPE", msg),
            }
        };
        out.issue(k, o.source, o.line, code, msg, false);
    }
}
