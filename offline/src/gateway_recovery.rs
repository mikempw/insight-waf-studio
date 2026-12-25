//! Creation-only routed services. A connected subnet proves which self IP
//! must remain until the static route is removed. It cannot establish a valid
//! next hop or say which services an implicit self IP will accept.
use crate::{
    asm_recovery, dns,
    extended::routes::{self, address, cidr, Prefix},
    isolated_recovery, Db, Obj, Set, Tok,
};
const RELEASE: Option<[u32; 4]> = Some([17, 5, 1, 6]);
type Hazard = (&'static str, &'static str);
const ACCESS:Hazard=(
 "SELF_SERVICE_SCOPE",
 "Self IP service access is implicit. Confirm the intended management services. Set allow-service none where inbound self-IP access is unnecessary.",
);
const GATEWAY4:Hazard=(
 "UNRESOLVED",
 "The server-side gateway is a network or broadcast address. Choose a distinct usable next hop and verify backend and return paths.",
);
const GATEWAY6:Hazard=(
 "UNRESOLVED",
 "The IPv6 gateway has all interface bits clear. Confirm the intended next hop and neighbor discovery before relying on the server-side route.",
);

fn val<'a>(o: &Obj<'a>, key: &str) -> Option<&'a str> {
    o.fields.get(key)?.val()
}
fn list<'a, 'b>(o: &'b Obj<'a>, key: &str) -> Option<&'b [Tok<'a>]> {
    o.fields.get(key)?.list()
}

fn origins(pool: &Obj, db: &Db, network: Prefix, expected_port: &str) -> Option<()> {
    let entries = list(pool, "members")?;
    if pool.fields.len() != 2 || val(pool, "monitor")? != "/Common/http" || entries.len() != 4 {
        return None;
    }
    let mut endpoints = Set::new();
    for pair in entries.chunks_exact(2) {
        let (name, port) = pair[0].word.split_once(':')?;
        let node = db.get(&format!("ltm node {name}"))?;
        let [key, ip] = pair[1].group.as_deref()? else {
            return None;
        };
        let addr = address(ip.word)?;
        if node.fields.len() != 1
            || port != expected_port
            || key.word != "address"
            || val(node, "address")? != ip.word
            || !network.host(addr)
            || !endpoints.insert(addr)
        {
            return None;
        }
    }
    Some(())
}

fn listener(v: &Obj, db: &Db, front: Prefix, network: Prefix, custom: bool) -> Option<()> {
    let source = cidr(val(v, "source")?)?;
    let (host, port) = val(v, "destination")?
        .strip_prefix("/Common/")?
        .rsplit_once(if front.ip.is_ipv4() { ':' } else { '.' })?;
    let vip = address(host)?;
    let tls = match (custom, port) {
        (false, "80") | (true, "8181") => false,
        (false, "443") | (true, "9443") => true,
        _ => return None,
    };
    let stock = if tls {
        "/Common/tcp { } /Common/http { } /Common/clientssl { context clientside }"
    } else {
        "/Common/tcp { } /Common/http { }"
    };
    if v.fields.len() != 8
        || !v.fields.get("vlans-enabled")?.args.is_empty()
        || !source.aligned()
        || source.length != front.length
        || !source.contains(front.ip)
        || vip == front.ip
        || !front.host(vip)
        || val(v, "ip-protocol")? != "tcp"
        || list(v, "profiles")? != crate::parser::command_tokens(stock, 1).ok()?
        || !matches!(list(v,"source-address-translation")?,[k,m] if k.word=="type"&&m.word=="automap")
    {
        return None;
    }
    let pool = db.get(&format!("ltm pool {}", val(v, "pool")?))?;
    origins(pool, db, network, if custom { "9080" } else { "8080" })
}

fn identify<'a>(db: &'a Db) -> Option<(Hazard, &'a str)> {
    if db.len() != 12 || !dns::modeled_lab(db) {
        return None;
    }
    let mut names = Set::new();
    let mut tags = Set::new();
    let mut selfs = Vec::new();
    let mut route = None;
    let mut vip = None;
    for (key, o) in db.iter().filter(|(_, o)| o.source != "baseline") {
        if !asm_recovery::declaration(o, RELEASE)
            || !isolated_recovery::partition(o.name.strip_prefix("/Common/")?)
            || !names.insert(o.name.to_ascii_lowercase())
        {
            return None;
        }
        match o.kind.as_str() {
            "net vlan" if o.fields.len() == 1 => {
                let raw = val(o, "tag")?;
                let n = raw.parse::<u16>().ok()?;
                if !(1..=4094).contains(&n) || n.to_string() != raw || !tags.insert(n) {
                    return None;
                }
            }
            "net self" => selfs.push((key, o)),
            "net route" if routes::fields_supported(o) => route = Some(o),
            "ltm virtual" => vip = Some(o),
            "ltm pool" | "ltm node" => (),
            _ => return None,
        }
    }
    let v = vip?;
    let [outside] = list(v, "vlans")? else {
        return None;
    };
    let (mut front, mut back) = (None, None);
    let mut omitted = false;
    for (key, o) in selfs {
        let subnet = cidr(val(o, "address")?)?;
        let vlan = val(o, "vlan")?;
        if !subnet.host(subnet.ip) || !db.contains_key(&format!("net vlan {vlan}")) {
            return None;
        }
        match o.fields.len() {
            2 => omitted = true,
            3 if val(o, "allow-service")? == "none" => (),
            _ => return None,
        }
        if vlan == outside.word {
            front = Some(subnet)
        } else {
            back = Some((subnet, key))
        }
    }
    let (front, (back, owner)) = (front?, back?);
    let route = route?;
    let net = cidr(val(route, "network")?)?;
    let gateway = address(val(route, "gw")?)?;
    // Equal lengths and disjoint subnets rule out alternate owners, local
    // aliases and multiple routes. Never infer a route from a partial export.
    if tags.len() != 2
        || front.ip.is_ipv4() != back.ip.is_ipv4()
        || front.length != back.length
        || net.length != back.length
        || front.contains(back.ip)
        || net.contains(front.ip)
        || net.contains(back.ip)
        || !back.contains(gateway)
        || gateway == back.ip
    {
        return None;
    }
    let (hazard, custom) = match (back.ip.is_ipv4(), back.length, omitted, back.host(gateway)) {
        (true, 24, true, true) => (ACCESS, true),
        (true, 24, false, false) => (GATEWAY4, false),
        (false, 64 | 72, false, false) => (GATEWAY6, back.length == 72),
        _ => return None,
    };
    listener(v, db, front, net, custom)?;
    Some((hazard, owner.as_str()))
}
pub(crate) fn risk(db: &Db) -> Option<Hazard> {
    identify(db).map(|(risk, _)| risk)
}
pub(crate) fn implicit(db: &Db) -> bool {
    risk(db) == Some(ACCESS)
}
pub(crate) fn subnet_owner<'a>(db: &'a Db) -> Option<&'a str> {
    let ((code, _), owner) = identify(db)?;
    (code == "UNRESOLVED").then_some(owner)
}
