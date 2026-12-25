//! Configured member paths only. No ARP, packets, dynamic routes,
//! floating address ownership or source-translation choice is inferred.
use super::*;
use crate::extended::routes::{cidr, host, ipv4};
use std::net::Ipv4Addr;

const LIMIT: usize = 512;
const UNSUPPORTED:&str="Check the export for unsupported routes, self IPs, route domains or unresolved member addresses. Only simple IPv4 paths are compared.";
const HOP:&str="Use a distinct gateway on a directly connected subnet. Check its mask and that the next hop is a usable host.";
const AMBIGUOUS:&str="Resolve duplicate or overlapping paths, self IPs or VLAN tags before relying on this association.";

struct Path<'a> {
    object: &'a str,
    ip: u32,
    mask: u32,
    via: Via<'a>,
}
enum Via<'a> {
    SelfIp(&'a str),
    Gateway(u32),
}
impl Path<'_> {
    fn matches(&self, ip: u32) -> bool {
        self.ip & self.mask == ip & self.mask
    }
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
        let (ip, mask, via) = match o.kind.as_str() {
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
                let (network, m) = cidr(val(o, "network")?)?;
                if o.fields.len() != 2 || network & m != network {
                    return None;
                }
                (network, m, Via::Gateway(ipv4(val(o, "gw")?)?))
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
                let (local, m) = cidr(val(o, "address")?)?;
                let vlan = val(o, "vlan")?;
                if !host(local, m) || !checks::absolute(vlan) || !vlan.starts_with("/Common/") {
                    return None;
                }
                (local, m, Via::SelfIp(vlan))
            }
            "net route-domain" | "net vlan-group" => return None,
            _ => continue,
        };
        net.paths.push(Path {
            object: &o.name,
            ip,
            mask,
            via,
        });
    }
    Some(net)
}

fn assess(
    net: &Inventory,
    dest: u32,
    q: &Request,
    row: &mut Value,
) -> (&'static str, &'static str) {
    let Some(best) = net
        .paths
        .iter()
        .filter(|p| p.matches(dest))
        .max_by_key(|p| p.mask)
    else {
        return ("NO_EXPORTED_ROUTE","No exported IPv4 route or self-IP subnet covers this member. Check the complete route table, including any learned routes.");
    };
    row["prefix"] = json!(best.mask.count_ones());
    if net
        .paths
        .iter()
        .filter(|p| p.matches(dest) && p.mask == best.mask)
        .count()
        != 1
    {
        return ("AMBIGUOUS", AMBIGUOUS);
    }
    let (connected, hop) = match best.via {
        Via::SelfIp(_) => (best, dest),
        Via::Gateway(gw) => {
            row["route"] = json!(best.object);
            row["gateway"] = json!(Ipv4Addr::from(gw));
            if best.matches(gw) {
                return ("MISSING_NEXT_HOP", HOP);
            }
            let mut candidates = net
                .paths
                .iter()
                .filter(|p| matches!(p.via, Via::SelfIp(_)) && p.matches(gw));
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
    if !host(hop, connected.mask) || hop == connected.ip {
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

fn resolved_pool(db: &Db, snat: &Value) -> bool {
    if let Some(addresses) = snat["configured_addresses"].as_array() {
        return !addresses.is_empty()
            && addresses
                .iter()
                .all(|a| a.as_str().and_then(ipv4).is_some());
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
            ipv4(m.word).is_some_and(|ip| ips.insert(ip))
                && !db.contains_key(&format!("ltm snat-translation {}", m.word))
                && !db.contains_key(&format!("ltm snat-translation /Common/{}", m.word))
        })
}

fn snat(db: &Db, r: &Value) -> (&'static str, &'static str) {
    match r["snat"]["type"].as_str(){
        Some("automap")=>("AUTOMAP","Automap is configured. Confirm address selection and ownership on the egress VLAN. Static routes do not prove reachability."),
        Some("none") if !db.range("ltm snat ".to_owned()..).next().is_some_and(|(k,_)|k.starts_with("ltm snat "))=>("NONE","No listener source translation is configured. Confirm backend return routing for the original client through BIG-IP."),
        Some("snat") if resolved_pool(db,&r["snat"])=>("POOL","Check ownership and return routing for all SNAT pool addresses. No translation address was selected or tested."),
        _=>("UNRESOLVED","Resolve the listener and standalone source translation settings and verify the return path."),
    }
}

pub(super) fn attach(db: &Db, v: &Obj, q: &Request, r: &mut Value) {
    let present = |prefix: &str| {
        db.range(prefix.to_owned()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(prefix))
    };
    if !q.dst.is_ipv4()
        || !present("net route ") && (list(v, "vlans").is_empty() || !present("net self "))
    {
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
    let (mode, reason) = snat(db, r);
    let supported = q.rd == 0
        && !v.repeated
        && r["translate_address"] == true
        && matches!(
            r["priority"]["status"].as_str(),
            Some("DISABLED" | "MODELED")
        );
    let net = if supported { inspect(db) } else { None };
    let mut good = matches!(mode, "AUTOMAP" | "POOL") && r["health"]["status"] != "UNRESOLVED";
    let mut rows = Vec::new();
    for m in members {
        let mut row = json!({"member":m["member"],"address":m["address"],"route":null,"gateway":null,"prefix":null,"self_ip":null,"vlan":null});
        let (status, why) = match (net.as_ref(), m["address"].as_str().and_then(ipv4)) {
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
