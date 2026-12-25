// A single gateway on a directly connected /Common subnet.
// No inference about learned routes, next-hop availability or HA ownership.
use super::*;
use crate::listeners::{bits, width};
use std::net::IpAddr;

// Use numeric addresses for identity, overlap and longest-prefix decisions.
// Do not infer route domains, local scopes or IPv4-mapped IPv6 addresses.
pub(crate) fn supported(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => matches!(v.octets()[0], 1..=126 | 128..=223),
        IpAddr::V6(v) => v.segments()[0] >> 13 == 1,
    }
}
pub(crate) fn address(text: &str) -> Option<IpAddr> {
    text.parse().ok().filter(|&ip| supported(ip))
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Prefix {
    pub(crate) ip: IpAddr,
    pub(crate) length: u8,
}
impl Prefix {
    fn host_mask(self) -> u128 {
        (1u128 << (width(self.ip) - self.length)) - 1
    }
    pub(crate) fn aligned(self) -> bool {
        bits(self.ip) & self.host_mask() == 0
    }
    pub(crate) fn contains(self, ip: IpAddr) -> bool {
        self.ip.is_ipv4() == ip.is_ipv4() && (bits(self.ip) ^ bits(ip)) & !self.host_mask() == 0
    }
    pub(crate) fn host(self, ip: IpAddr) -> bool {
        if !self.contains(ip) {
            return false;
        }
        // IPv6 has no IPv4-style broadcast address. Keep an all-zero
        // interface identifier and point-to-point links under review.
        let mask = self.host_mask();
        let tail = bits(ip) & mask;
        tail != 0
            && if ip.is_ipv4() {
                tail != mask
            } else {
                self.length <= 126
            }
    }
}

pub(crate) fn cidr(text: &str) -> Option<Prefix> {
    let (addr, n) = text.split_once('/')?;
    let ip = address(addr)?;
    let length = n.parse::<u8>().ok()?;
    let range = if ip.is_ipv4() { 1..=30 } else { 3..=128 };
    (range.contains(&length) && length.to_string() == n).then_some(Prefix { ip, length })
}

fn route(o: &Obj) -> Option<(Prefix, IpAddr)> {
    if o.repeated || o.fields.len() != 2 || !o.name.starts_with("/Common/") {
        return None;
    }
    let net = cidr(val(o, "network")?)?;
    let gw = address(val(o, "gw")?)?;
    (net.aligned() && net.ip.is_ipv4() == gw.is_ipv4() && !net.contains(gw)).then_some((net, gw))
}
pub(crate) fn fields_supported(o: &Obj) -> bool {
    route(o).is_some()
}

// A planned inverse must not remove the configured path to a gateway while
// the dependent route is still present. In an ambiguous subnet require
// route-first ordering, without inferring which self IP TMOS would use.
pub(crate) fn gateway_depends_on(state: &Db, local: &Obj) -> bool {
    let Some(subnet) = val(local, "address").and_then(cidr) else {
        return false;
    };
    state
        .range("net route ".to_owned()..)
        .take_while(|(k, _)| k.starts_with("net route "))
        .any(|(_, other)| {
            val(other, "gw")
                .and_then(address)
                .is_some_and(|gateway| subnet.contains(gateway))
        })
}

const SHAPE:&str = "Use a new /Common route with an aligned IPv4 (/1 through /30) or global IPv6 network and a gateway in the same address family outside that destination.";
const MISSING:&str = "Load or create one directly connected self IP and VLAN for the gateway. Verify the gateway is a distinct usable host.";
const SCOPE6:&str="Check the IPv6 routing inventory. Automatic comparison requires global unicast self IPs on simple subnets in the default route domain.";
const CONFLICT: &str =
    "An existing route or directly connected subnet already uses this destination.";
fn resolve<'b>(o: &Obj, state: &'b Db) -> Result<&'b str, &'static str> {
    let (net, gw) = route(o).ok_or(SHAPE)?;
    let mut found = None;
    for (key, other) in state {
        // A scoped self or alias elsewhere in the inventory may shadow a
        // route or a connected subnet. Never infer its effective domain.
        if net.ip.is_ipv6() {
            match other.kind.as_str() {
                "net route-domain" | "net vlan-group" => return Err(SCOPE6),
                "net route"
                    if other.name != o.name
                        && val(other, "network")
                            .is_some_and(|n| n.contains(':') && cidr(n).is_none()) =>
                {
                    return Err(SCOPE6)
                }
                "net self"
                    if val(other, "address").is_none_or(|n| {
                        n.contains(':') && !cidr(n).is_some_and(|s| s.length > 126 || s.host(s.ip))
                    }) =>
                {
                    return Err(SCOPE6)
                }
                _ => {}
            }
        }
        if other.kind == "net route"
            && other.name != o.name
            && val(other, "network").and_then(cidr) == Some(net)
        {
            return Err(CONFLICT);
        }
        if other.kind != "net self" {
            continue;
        }
        let Some(local) = val(other, "address").and_then(cidr) else {
            continue;
        };
        if local.length == net.length && net.contains(local.ip) {
            return Err(CONFLICT);
        }
        if !local.contains(gw) {
            continue;
        }
        let vlan = val(other, "vlan").ok_or(MISSING)?;
        if other.repeated
            || found.is_some()
            || local.ip == gw
            || !local.host(local.ip)
            || !local.host(gw)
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
            let resolved = resolve(o, state).or_else(|reason| {
                if reason == MISSING && out.modeled_merge {
                    // Keep the removal dependency. This owner is evidence
                    // only of a subnet, never a usable forwarding path.
                    crate::gateway_recovery::subnet_owner(state).ok_or(reason)
                } else {
                    Err(reason)
                }
            });
            match resolved {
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
