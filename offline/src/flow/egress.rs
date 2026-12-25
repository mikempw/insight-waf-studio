//! Configured member paths only. No ARP, packets, dynamic routes,
//! floating address ownership or source-translation choice is inferred.
use super::*;
use crate::extended::routes::{address, cidr, supported, Prefix};
use std::net::IpAddr;

const LIMIT: usize = 512;
const UNSUPPORTED:&str="Check the export for unsupported routes, self IPs, route domains or unresolved member addresses. Only simple IPv4 or global IPv6 paths in the listener address family are compared.";
const HOP:&str="Use a distinct gateway on a directly connected subnet. Check its mask and that the next hop is a usable host.";
const AMBIGUOUS:&str="Resolve duplicate or overlapping paths, self IPs or VLAN tags before relying on this association.";

struct Path<'a> {
    object: &'a str,
    net: Prefix,
    via: Via<'a>,
}
enum Via<'a> {
    SelfIp(&'a str),
    Gateway(IpAddr),
}
#[derive(Default)]
struct Inventory<'a> {
    paths: Vec<Path<'a>>,
    vlans: Set<&'a str>,
    ambiguous: Set<&'a str>,
}

fn inspect<'a>(db: &'a Db) -> Option<Inventory<'a>> {
    let mut net = Inventory::default();
    let mut tags = Map::new();
    for (i, (_, o)) in db
        .range("net ".to_owned()..)
        .take_while(|(key, _)| key.starts_with("net "))
        .enumerate()
    {
        if i >= LIMIT {
            return None;
        }
        if o.repeated || !checks::absolute(&o.name) || !o.name.starts_with("/Common/") {
            return None;
        }
        let (prefix, via) = match o.kind.as_str() {
            "net vlan" => {
                if o.fields
                    .keys()
                    .any(|k| !matches!(*k, "tag" | "interfaces" | "mtu"))
                {
                    return None;
                }
                if let Some(tag) = o.fields.get("tag") {
                    let id = tag
                        .val()?
                        .parse::<u16>()
                        .ok()
                        .filter(|v| (1..=4094).contains(v))?;
                    if let Some(other) = tags.insert(id, o.name.as_str()) {
                        net.ambiguous.insert(other);
                        net.ambiguous.insert(&o.name);
                    }
                }
                net.vlans.insert(&o.name);
                continue;
            }
            "net route" => {
                let network = cidr(val(o, "network")?)?;
                let gw = address(val(o, "gw")?)?;
                if o.fields.len() != 2 || !network.aligned() || network.ip.is_ipv4() != gw.is_ipv4()
                {
                    return None;
                }
                (network, Via::Gateway(gw))
            }
            "net self" => {
                if o.fields
                    .keys()
                    .any(|k| !matches!(*k, "address" | "vlan" | "allow-service"))
                    || o.fields
                        .get("allow-service")
                        .is_some_and(|f| f.val() != Some("none"))
                {
                    return None;
                }
                let local = cidr(val(o, "address")?)?;
                let vlan = val(o, "vlan")?;
                if !local.host(local.ip) || !checks::absolute(vlan) || !vlan.starts_with("/Common/")
                {
                    return None;
                }
                (local, Via::SelfIp(vlan))
            }
            "net route-domain" | "net vlan-group" => return None,
            _ => continue,
        };
        // A dual-stack inventory is valid. Prefix::contains checks family
        // before matching both member destinations and gateway next hops.
        net.paths.push(Path {
            object: &o.name,
            net: prefix,
            via,
        });
    }
    Some(net)
}

// A request can hit a listener without reaching its backend. Evaluate
// affected default pools even when the caller supplies no test request.
// Keep disabled translation separate from absent exported route coverage.
pub(crate) fn destination_risks<'a>(
    db: &'a Db,
    affected: impl Iterator<Item = (&'a Obj<'a>, Option<&'a str>)>,
) -> (bool, bool) {
    let mut mismatch = false;
    let mut missing = false;
    let mut inventory = None;
    let mut checked = Set::new();
    for (v, selected) in affected {
        if v.kind != "ltm virtual"
            || v.repeated
            || v.fields.contains_key("ip-forward")
            || (selected.is_none()
                && (!list(v, "rules").is_empty() || !list(v, "policies").is_empty()))
        {
            continue;
        }
        let Some((listener, port)) = val(v, "destination").and_then(|s| checks::endpoint(s).ok())
        else {
            continue;
        };
        let Some(name) = selected.or_else(|| val(v, "pool")) else {
            continue;
        };
        let Some(pool) = db.get(&format!("ltm pool {name}")) else {
            continue;
        };
        if pool.repeated {
            continue;
        }
        let retain = val(v, "translate-port") == Some("disabled") && port != 0;
        let dest = listener.rsplit('/').next().and_then(address);
        let check_route = dest.is_some()
            && val(v, "translate-address") != Some("disabled")
            && (!list(v, "vlans").is_empty()
                || db
                    .range("net route ".to_owned()..)
                    .next()
                    .is_some_and(|(k, _)| k.starts_with("net route ")));
        if !(retain || check_route) {
            continue;
        }
        if !checked.insert((
            name,
            retain.then_some(port),
            dest.filter(|_| check_route).map(|ip| ip.is_ipv4()),
        )) {
            continue;
        }
        let net = if check_route {
            inventory.get_or_insert_with(|| inspect(db)).as_ref()
        } else {
            None
        };
        for (member, body) in checks::pairs(list(pool, "members")) {
            let Ok((host, service)) = checks::endpoint(member.word) else {
                continue;
            };
            mismatch |= retain && service != 0 && service != port;
            let Some(net) = net else { continue };
            if missing || net.paths.is_empty() {
                continue;
            }
            let (opts, dup) = fields(body.unwrap_or_default(), pool.source);
            if dup {
                continue;
            }
            let addr = opts
                .get("address")
                .and_then(Field::val)
                .or_else(|| {
                    db.get(&format!("ltm node {host}"))
                        .and_then(|n| val(n, "address"))
                })
                .or_else(|| host.rsplit('/').next())
                .and_then(address);
            if let Some(ip) = addr {
                missing = dest.is_some_and(|d| d.is_ipv4() == ip.is_ipv4())
                    && !net.paths.iter().any(|p| p.net.contains(ip));
            }
        }
        if mismatch && missing {
            break;
        }
    }
    (mismatch, missing)
}

fn assess(
    net: &Inventory,
    dest: IpAddr,
    q: &Request,
    row: &mut Value,
) -> (&'static str, &'static str) {
    let Some(best) = net
        .paths
        .iter()
        .filter(|p| p.net.contains(dest))
        .max_by_key(|p| p.net.length)
    else {
        return ("NO_EXPORTED_ROUTE","No exported route or self-IP subnet covers this member. Check the complete route table, including any learned routes.");
    };
    row["prefix"] = json!(best.net.length);
    if net
        .paths
        .iter()
        .filter(|p| p.net.contains(dest) && p.net.length == best.net.length)
        .count()
        != 1
    {
        return ("AMBIGUOUS", AMBIGUOUS);
    }
    let (connected, hop) = match best.via {
        Via::SelfIp(_) => (best, dest),
        Via::Gateway(gw) => {
            row["route"] = json!(best.object);
            row["gateway"] = json!(gw);
            if best.net.contains(gw) {
                return ("MISSING_NEXT_HOP", HOP);
            }
            let mut candidates = net
                .paths
                .iter()
                .filter(|p| matches!(p.via, Via::SelfIp(_)) && p.net.contains(gw));
            let Some(local) = candidates.next() else {
                return ("MISSING_NEXT_HOP", HOP);
            };
            if candidates.next().is_some() {
                return ("AMBIGUOUS", AMBIGUOUS);
            }
            (local, gw)
        }
    };
    let Via::SelfIp(vlan) = connected.via else {
        unreachable!()
    };
    row["self_ip"] = json!(connected.object);
    row["vlan"] = json!(vlan);
    if !net.vlans.contains(vlan) || !q.vlan.is_empty() && !net.vlans.contains(q.vlan.as_str()) {
        return (
            "VLAN_MISSING",
            "Include the VLANs referenced by the self IP and request in the same export.",
        );
    }
    if net.ambiguous.contains(vlan) || net.ambiguous.contains(q.vlan.as_str()) {
        return ("AMBIGUOUS", AMBIGUOUS);
    }
    let routed = matches!(best.via, Via::Gateway(_));
    if !connected.net.host(hop) || hop == connected.net.ip {
        return if routed {
            ("MISSING_NEXT_HOP", HOP)
        } else {
            ("UNSUPPORTED","The member address is a subnet boundary or a configured self IP. Check the backend address and subnet.")
        };
    }
    if q.vlan == vlan {
        return ("INGRESS_VLAN","The member path returns through the client VLAN. Confirm that a single-arm layout and its return path are intended.");
    }
    if routed {
        ("GATEWAY","The longest matching exported route names a gateway on this configured self-IP subnet.")
    } else {
        (
            "CONNECTED",
            "This configured self-IP subnet contains the member address.",
        )
    }
}

fn resolved_pool(db: &Db, snat: &Value, family: IpAddr) -> bool {
    if let Some(addresses) = snat["configured_addresses"].as_array() {
        return !addresses.is_empty()
            && addresses.iter().all(|a| {
                a.as_str()
                    .and_then(address)
                    .is_some_and(|ip| ip.is_ipv4() == family.is_ipv4())
            });
    }
    // The shared translation trace omits configured_addresses for a
    // literal-only pool. Never treat a disabled named translation as raw.
    let Some(pool) = snat["pool"]
        .as_str()
        .and_then(|p| db.get(&format!("ltm snatpool {p}")))
    else {
        return false;
    };
    let members = list(pool, "members");
    let mut ips = Set::new();
    !pool.repeated
        && pool.fields.len() == 1
        && !members.is_empty()
        && members.len() <= 64
        && members.iter().all(|m| {
            address(m.word).is_some_and(|ip| ip.is_ipv4() == family.is_ipv4() && ips.insert(ip))
                && !db.contains_key(&format!("ltm snat-translation {}", m.word))
                && !db.contains_key(&format!("ltm snat-translation /Common/{}", m.word))
        })
}

fn snat(db: &Db, r: &Value, family: IpAddr) -> (&'static str, &'static str) {
    match r["snat"]["type"].as_str(){
        Some("automap")=>("AUTOMAP","Automap is configured. Confirm address selection and ownership on the egress VLAN. Static routes do not prove reachability."),
        Some("none") if !db.range("ltm snat ".to_owned()..).next().is_some_and(|(k,_)|k.starts_with("ltm snat "))=>("NONE","No listener source translation is configured. Confirm backend return routing for the original client through BIG-IP."),
        Some("snat") if resolved_pool(db,&r["snat"],family)=>("POOL","Check ownership and return routing for all SNAT pool addresses. No translation address was selected or tested."),
        _=>("UNRESOLVED","Resolve the listener and standalone source translation settings and verify the return path."),
    }
}

pub(super) fn attach(db: &Db, v: &Obj, q: &Request, r: &mut Value) {
    let present = |prefix: &str| {
        db.range(prefix.to_owned()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(prefix))
    };
    if !present("net route ") && (list(v, "vlans").is_empty() || !present("net self ")) {
        return;
    }
    let Some(members) = r["members"].as_array() else {
        return;
    };
    if members.is_empty()
        || members.len() > 128
        || r["member_count"].as_u64() != Some(members.len() as u64)
    {
        return;
    }
    let (mode, reason) = snat(db, r, q.dst);
    let supported = q.rd == 0
        && (q.dst.is_ipv4() || supported(q.dst) && supported(q.src))
        && !v.repeated
        && r["translate_address"] == true
        && r["dnat"]["status"] != "UNRESOLVED"
        && matches!(
            r["priority"]["status"].as_str(),
            Some("DISABLED" | "MODELED")
        );
    let net = if supported { inspect(db) } else { None };
    let mut good = matches!(mode, "AUTOMAP" | "POOL") && r["health"]["status"] != "UNRESOLVED";
    let mut rows = Vec::new();
    for m in members {
        let mut row = json!({"member":m["member"],"address":m["address"],"route":null,"gateway":null,"prefix":null,"self_ip":null,"vlan":null});
        let (status, why) = match (
            net.as_ref(),
            m["address"]
                .as_str()
                .and_then(address)
                .filter(|ip| ip.is_ipv4() == q.dst.is_ipv4()),
        ) {
            (Some(inventory), Some(ip)) => assess(inventory, ip, q, &mut row),
            _ => ("UNSUPPORTED", UNSUPPORTED),
        };
        good &= matches!(status, "GATEWAY" | "CONNECTED");
        row["status"] = json!(status);
        row["reason"] = json!(why);
        rows.push(row);
    }
    r["egress"] = json!({"status":if good{"CONFIGURED"}else{"REVIEW"},"snat":mode,"members":rows,"reason":reason,"traffic_verified":false,"reachability_verified":false,"native_verified":false});
}
