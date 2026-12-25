// Compare literal listeners only. A source prefix can nest inside another
// without conflicting. Only the bounded two-listener merge has modeled undo.
mod paired;
mod family;
pub(crate) use family::cross_family;

pub(crate) fn hazard(state: &Db, release: Option<[u32; 4]>) -> Option<(&'static str, &'static str)> {
    if release != Some([17, 5, 1, 6]) {return None;}
    if cross_family(state,release) {
        return Some(("POOL_ADDRESS_FAMILY", "The priority pool includes a different address family from the listener. Verify translation, return routing and backend health for every priority under failover."));
    }
    let code = paired::hazard(state)?;
    let reason = if code == "LISTENER_MASK" {
        "A network or wildcard listener covers the specific address. Verify the intended selection on matching and adjacent destinations and ports before deployment."
    } else {
        "The listeners have overlapping protocol or VLAN scopes. Make the intended scope explicit and test each ingress VLAN and transport before deployment."
    };
    Some((code,reason))
}
pub(crate) use paired::reversible_pair;
use crate::{
    checks::{absolute, endpoint, Results},
    parser::*,
    Map, Set,
};
use std::net::IpAddr;
fn val<'a>(o: &Obj<'a>, field: &str) -> Option<&'a str> {
    o.fields.get(field)?.val()
}
pub(crate) fn ip(s: &str) -> Option<(IpAddr, u16)> {
    let (host, rd) = s.split_once('%').unwrap_or((s, "0"));
    Some((
        match host {
            "any" => "0.0.0.0".parse().ok()?,
            "any6" => "::".parse().ok()?,
            _ => host.parse().ok()?,
        },
        rd.parse().ok()?,
    ))
}
pub(crate) fn width(a: IpAddr) -> u8 {
    if a.is_ipv4() {
        32
    } else {
        128
    }
}
pub(crate) fn bits(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(v) => u32::from(v) as u128,
        IpAddr::V6(v) => u128::from(v),
    }
}
pub(crate) fn network(v: u128, shift: u8) -> u128 {
    v.checked_shr(shift.into()).unwrap_or(0)
}
pub(crate) fn source(o: &Obj, d: IpAddr, rd: u16) -> Option<(u128, u8)> {
    if !o.fields.contains_key("source") {
        return Some((0, 0));
    }
    let s = val(o, "source")?;
    let (addr, prefix) = s.split_once('/').map_or((s, None), |(a, n)| (a, Some(n)));
    let (a, r) = ip(addr)?;
    if width(a) != width(d) || (addr.contains('%') && rd != r) {
        return None;
    }
    let n = match prefix {
        Some(p) => p.parse::<u8>().ok()?,
        None if matches!(addr, "any" | "any6") => 0,
        None => width(a),
    };
    if n > width(a) {
        return None;
    }
    Some((bits(a), n))
}
struct Binding<'a> {
    key: &'a str,
    o: &'a Obj<'a>,
    protocol: &'a str,
    source: Option<(u128, u8)>,
    include: bool,
    vlans: Set<&'a str>,
    valid_vlans: bool,
    network_mask: Option<u32>,
    certain: bool,
    active: bool,
}
impl Binding<'_> {
    fn intersects(&self, other: &Self, measured: bool) -> Option<bool> {
        let (a, b) = (&self.vlans, &other.vlans);
        match (self.include, other.include) {
            (true, true) => Some(!a.is_disjoint(b)),
            (true, false) => Some(!a.is_subset(b)),
            (false, true) => Some(!b.is_subset(a)),
            (false, false) if a.is_empty() && b.is_empty() => Some(true),
            // The paired VEs rejected identical exclusions and an unrestricted
            // listener sharing a binding with an exclusion. Distinct exclusions
            // can coexist, so do not infer a conflict from their complements.
            (false, false) if measured && (a == b || a.is_empty() || b.is_empty()) => Some(true),
            _ => None,
        }
    }
}
pub fn check(r: &mut Results, state: &Db, changed: &Set<String>, all: bool, release: Option<[u32; 4]>, merge: bool) {
    if !all && !changed.iter().any(|k| k.starts_with("ltm virtual ")) {
        return;
    }
    let mut index: Map<(IpAddr, u16, u16), Vec<Binding>> = Map::new();
    let measured = release == Some([17, 5, 1, 6]);
    let nested_pair = measured && merge && reversible_pair(state);
    let risk = (measured && merge).then(|| paired::hazard(state)).flatten();
    let mut budget = 250_000usize;
    for (key, o) in state {
        if o.kind != "ltm virtual" || o.fields.contains_key("internal") {
            continue;
        }
        let active = all || changed.contains(key);
        let Some(dest) = val(o, "destination") else {
            continue;
        };
        let Ok((host, port)) = endpoint(dest) else {
            continue;
        };
        let Some((addr, rd)) = ip(host.rsplit('/').next().unwrap()) else {
            continue;
        };
        let src = source(o, addr, rd);
        let inc = o.fields.contains_key("vlans-enabled");
        let exc = o.fields.contains_key("vlans-disabled");
        let list = o
            .fields
            .get("vlans")
            .and_then(Field::list)
            .unwrap_or_default();
        let vlans: Set<_> = list.iter().map(|t| t.word).collect();
        let valid_vlans = !(inc && exc)
            && (!inc || !vlans.is_empty())
            && vlans.iter().all(|v| absolute(v))
            && (!o.fields.contains_key("vlans")
                || !list.is_empty()
                || val(o, "vlans") == Some("none"));
        let mask = val(o, "mask").and_then(|v| v.parse::<IpAddr>().ok());
        let full_mask = !o.fields.contains_key("mask") || mask.is_some_and(|m| {
            width(m) == width(addr) && bits(m).count_ones() == width(addr) as u32
        });
        // Only compare identical, contiguous IPv4 networks. A host and a
        // subnet can share an address but have different precedence.
        let network_mask = match (addr, mask) {
            (IpAddr::V4(_), Some(IpAddr::V4(m))) if measured && !full_mask => {
                let m = u32::from(m);
                (m.leading_ones() == m.count_ones()).then_some(m)
            }
            _ => None,
        };
        // A noncanonical IPv6 destination can be diagnosed without
        // extrapolating the IPv4 listener precedence model to IPv6 subnets.
        let host_bits = match (addr, mask) {
            (IpAddr::V6(ip), Some(IpAddr::V6(mask))) if measured => {
                let mask = u128::from(mask);
                mask.leading_ones() == mask.count_ones() && (u128::from(ip) & !mask) != 0
            }
            _ => network_mask.is_some_and(|mask| (bits(addr) as u32 & !mask) != 0),
        };
        let mut note = |field: &str, code: &str, msg: &str, bad: bool| {
            if active {
                let f = o.fields.get(field);
                r.issue(
                    key,
                    f.map_or(o.source, |f| f.source),
                    f.map_or(o.line, |f| f.line),
                    code,
                    msg,
                    bad,
                )
            }
        };
        if measured && host.contains("%+") {
            note("destination", "DESTINATION_SYNTAX",
                "Use an unsigned decimal route-domain ID after % in the listener destination.", false);
        }
        if src.is_none() {
            let wrong_family = measured && val(o, "source").and_then(|s| s.split_once('/'))
                .and_then(|(host, prefix)| Some((host.parse::<IpAddr>().ok()?, prefix.parse::<u8>().ok()?)))
                .is_some_and(|(ip, n)| width(ip) != width(addr) && n <= width(ip));
            note(
                "source",
                "SOURCE_PREFIX",
                if wrong_family {
                    "The source network and virtual destination use different IP families (0107028c). Use a source network in the listener's address family."
                } else {
                    "Check the source IP family, route domain and prefix length."
                },
                false,
            )
        }
        if host_bits {
            note(
                "destination",
                "DESTINATION_HOST_BITS",
                "The destination has host bits set outside its network mask.",
                true,
            )
        } else if !full_mask && risk != Some("LISTENER_MASK") {
            note(
                "mask",
                "LISTENER_MASK",
                "Network masks require a separate destination precedence check.",
                false,
            )
        }
        if !valid_vlans {
            note(
                "vlans",
                "LISTENER_VLAN",
                "Check the listener VLAN list and enable or disable flag.",
                inc && exc,
            )
        }
        let proto = val(o, "ip-protocol").unwrap_or("any");
        let current = Binding {
            key,
            o,
            protocol: proto,
            source: src,
            include: inc,
            valid_vlans,
            vlans,
            active,
            network_mask,
            certain: ((full_mask && !addr.is_unspecified())
                || (network_mask.is_some() && !host_bits))
                && valid_vlans
                && absolute(host)
                && !o.repeated
                && ![
                    "traffic-matching-criteria",
                    "destination-address-list",
                    "source-address-list",
                    "destination-port-list",
                ]
                .iter()
                .any(|k| o.fields.contains_key(k)),
        };
        let group = index.entry((addr, rd, port)).or_default();
        for prior in group.iter() {
            if budget == 0 {
                r.issue(
                    key,
                    o.source,
                    o.line,
                    "LISTENER_LIMIT",
                    "Listener comparison limit reached. Review remaining shared endpoints.",
                    false,
                );
                return;
            }
            budget -= 1;
            if !(active || prior.active) {
                continue;
            }
            if proto != prior.protocol && proto != "any" && prior.protocol != "any" {
                continue;
            }
            let overlap = current.intersects(prior, measured);
            if overlap == Some(false) && valid_vlans && prior.valid_vlans {
                continue;
            }
            let exact_src = match (src, prior.source) {
                (Some((a, x)), Some((b, y))) => {
                    let shift = width(addr) - x.min(y);
                    if network(a, shift) != network(b, shift) {
                        continue;
                    }
                    x == y
                }
                _ => false,
            };
            let partition = |s: &str| s.split('/').nth(1).map(String::from);
            let certain_rd = partition(&o.name) == partition(&prior.o.name)
                || (host.contains('%')
                    && val(prior.o, "destination").is_some_and(|d| d.contains('%')));
            let definite = current.certain
                && prior.certain
                && current.network_mask == prior.network_mask
                && certain_rd
                && exact_src
                && overlap == Some(true)
                && proto == prior.protocol;
            let (owner, other) = if active {
                (&current, prior)
            } else {
                (prior, &current)
            };
            let f = [
                "destination",
                "source",
                "vlans",
                "vlans-enabled",
                "vlans-disabled",
                "ip-protocol",
                "mask",
            ]
            .iter()
            .filter_map(|k| owner.o.fields.get(k))
            .find(|f| matches!(f.source, "candidate" | "rollback"))
            .unwrap_or(&owner.o.fields["destination"]);
            if definite {
                r.issue(owner.key,f.source,f.line,"LISTENER_CONFLICT",&format!("Listener conflicts with {}. Destination, route domain, service, protocol and source match on a shared VLAN scope.",other.key),true);
            } else if !nested_pair && risk != Some("LISTENER_OVERLAP") {
                r.issue(owner.key,f.source,f.line,"LISTENER_OVERLAP",&format!("Listener may overlap {}. Check source precedence, partition defaults and VLAN scope.",other.key),false);
            }
        }
        group.push(current);
    }
}
