//! Creation-only, configuration-level inverse for two monitored IPv4 sites.
//! No inference about prober availability, DNS answers or committed recovery.
use super::{
    nominal,
    recovery::{address, custom_listener, listener_supported, recovery_rank, simple},
};
use crate::{
    flow::publication::{ordered_members, service},
    Db, Obj, Set, Tok,
};

const TMOS: Option<[u32; 4]> = Some([17, 5, 1, 6]);

fn body<'b, 'a>(o: &'b Obj<'a>) -> Option<&'b [Tok<'a>]> {
    if o.fields.len() != 1 || o.repeated {
        return None;
    }
    Some(&o.fields.get("<body>")?.args)
}

fn safe_ip(host: &str) -> bool {
    address(host, true)
        && host
            .split('.')
            .next()
            .is_some_and(|n| n.parse::<u8>().is_ok_and(|v| v < 224))
}

// Only the syntactic device and address are modeled. This does not imply
// that the named BIG-IP has iQuery connectivity or will perform probes.
fn device<'a>(block: &Tok<'a>) -> Option<(&'a str, &'a str)> {
    let [name, settings] = block.group.as_deref()? else {
        return None;
    };
    let [addresses, list] = settings.group.as_deref()? else {
        return None;
    };
    let ip = match list.group.as_deref()? {
        [x] => x.word,
        [x, b] if b.group.as_deref() == Some(&[]) => x.word,
        _ => return None,
    };
    (simple(name.word) && addresses.word == "addresses" && safe_ip(ip)).then_some((name.word, ip))
}

fn service_graph(db: &Db) -> Option<()> {
    if !(10..=20).contains(&db.len())
        || !nominal(db, "sys provision gtm")
        || !nominal(db, "sys provision ltm")
    {
        return None;
    }
    let mut dcs = Set::new();
    let mut hosts = Set::new();
    let mut devices = Set::new();
    let mut names = Set::new();
    let mut servers = Set::new();
    let mut ips = Set::new();
    let mut monitor = None;
    let mut prober = false;
    let mut pool = None;
    let mut wide = None;
    let mut profile = None;
    let mut listeners = Vec::new();
    let mut app = None;
    let (mut nodes, mut origins, mut policies, mut guards) = (0, 0, 0, 0);
    for (key, o) in db {
        if o.repeated {
            return None;
        }
        if o.source == "baseline" {
            match key.as_str() {
                "sys provision asm" | "sys provision apm" | "sys provision ltm"
                | "sys provision gtm"
                    if nominal(db, key) =>
                {
                    ()
                }
                "sys global-settings" if matches!(body(o)?,[k,v] if k.word=="hostname" && v.word.ends_with(".invalid")) => {
                    ()
                }
                _ => return None,
            }
            continue;
        }
        if o.source != "candidate" || !names.insert(o.name.to_ascii_lowercase()) {
            return None;
        }
        if o.kind != "gtm wideip a" && !crate::asm_recovery::declaration(o, TMOS) {
            return None;
        }
        match o.kind.as_str() {
            "gtm datacenter" if body(o)?.is_empty() => {
                dcs.insert(o.name.as_str());
            }
            "gtm server" => {
                let [dc, region, product, kind, dev, block, mode, tail] = body(o)? else {
                    return None;
                };
                let site = db.get(&format!("gtm datacenter {}", region.word))?;
                if (dc.word, product.word, dev.word) != ("datacenter", "product", "devices")
                    || site.line >= o.line
                {
                    return None;
                }
                let (label, ip) = device(block)?;
                if !devices.insert(label.to_ascii_lowercase()) || !ips.insert(ip) {
                    return None;
                }
                match (kind.word, mode.word) {
                    ("bigip", "virtual-server-discovery") if tail.word == "disabled" && !prober => {
                        prober = true
                    }
                    ("generic-host", "virtual-servers") if hosts.insert(region.word) => {
                        servers.insert(o.name.as_str());
                    }
                    _ => return None,
                }
            }
            "gtm monitor tcp" if monitor.is_none() => {
                recovery_rank(o, TMOS)?;
                monitor = Some(o);
            }
            "gtm pool a" if pool.is_none() => pool = Some(o),
            "gtm wideip a" if wide.is_none() => {
                recovery_rank(o, TMOS)?;
                wide = Some(o);
            }
            "ltm profile dns" if profile.is_none() => {
                recovery_rank(o, TMOS)?;
                profile = Some(o);
            }
            "ltm virtual" if o.fields.contains_key("pool") && app.is_none() => app = Some(o),
            "ltm virtual" => listeners.push(o),
            "ltm node" => nodes += 1,
            "ltm pool" => origins += 1,
            "asm policy" => guards += 1,
            "ltm policy" => policies += 1,
            _ => return None,
        }
    }
    let waf = guards != 0;
    if hosts.len() != 2
        || dcs != hosts
        || servers.len() != 2
        || nodes != usize::from(app.is_some())
        || nodes != origins
        || guards != policies
        || guards > 1
        || waf && (!nominal(db, "sys provision asm") || app.is_none())
    {
        return None;
    }
    let (monitor, pool, wide) = (monitor?, pool?, wide?);
    let [pools, list] = body(wide)? else {
        return None;
    };
    let [target, settings] = list.group.as_deref()? else {
        return None;
    };
    if pool.line >= wide.line
        || pools.word != "pools"
        || target.word != pool.name
        || !matches!(settings.group.as_deref(),Some([k,v]) if k.word=="order" && v.word=="0")
        || !matches!(body(pool)?.get(7)?.word, "5" | "15" | "300")
    {
        return None;
    }
    let members = ordered_members(pool)?;
    if members.len() != 4 {
        return None;
    }
    let mut orders = Set::new();
    let mut endpoints = Set::new();
    let mut port = None;
    for pair in members.chunks_exact(2) {
        let [k, v] = pair[1].group.as_deref()? else {
            return None;
        };
        let member = pair[0].word;
        let (name, _) = member.split_once(':')?;
        let server = db.get(&format!("gtm server {name}"))?;
        if !servers.remove(name)
            || monitor.line >= server.line
            || server.line >= pool.line
            || k.word != "member-order"
            || !matches!(v.word, "0" | "1")
            || !orders.insert(v.word)
        {
            return None;
        }
        let (_, endpoint) = service(db, member)?;
        let (_, number) = endpoint.rsplit_once(':')?;
        if port.replace(number).is_some_and(|prior| prior != number) {
            return None;
        }
        endpoints.insert(endpoint);
    }
    if let Some(v) = app {
        let dst = v
            .fields
            .get("destination")?
            .val()?
            .strip_prefix("/Common/")?;
        if !endpoints.contains(dst)
            || v.fields.get("ip-protocol")?.val()? != "tcp"
            || v.fields.len() != if waf { 5 } else { 4 }
            || v.fields.contains_key("policies") != waf
            || !v
                .fields
                .get("profiles")?
                .list()?
                .iter()
                .any(|t| t.word == "/Common/clientssl")
        {
            return None;
        }
    }
    // A publication without local listeners can be checked as configuration
    // only. If present, require both TCP and UDP on the same DNS endpoint.
    if listeners.is_empty() {
        return profile.is_none().then_some(());
    }
    let [a, b] = listeners.as_slice() else {
        return None;
    };
    if a.fields.get("destination")?.val()? != b.fields.get("destination")?.val()?
        || a.fields.get("ip-protocol")?.val()? == b.fields.get("ip-protocol")?.val()?
    {
        return None;
    }
    for listener in listeners {
        match profile {
            Some(p) if p.line < listener.line && custom_listener(listener, p) => (),
            None if listener_supported(listener, TMOS) => (),
            _ => return None,
        }
    }
    Some(())
}

pub(crate) fn site_rank(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> Option<u8> {
    if release != TMOS || o.source != "candidate" {
        return None;
    }
    let rank = match o.kind.as_str() {
        "gtm datacenter" | "gtm monitor tcp" => 0,
        "gtm server" => 1,
        "gtm pool a" => 2,
        "gtm wideip a" => 3,
        _ => return None,
    };
    service_graph(state)?;
    Some(rank)
}
