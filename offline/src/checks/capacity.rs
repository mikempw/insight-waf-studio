//! Paired merge acceptance of these *new* services permits an inverse made
//! entirely of deletions. It does not make a threshold reachable or define
//! rate-limit grouping for a width larger than an IPv4 address.
use super::{fields, val, Db, Obj, Set, Tok};
use crate::{
    dns::{modeled_lab, recovery::address},
    isolated_recovery::partition,
};
use std::net::IpAddr;

fn context(body: &Tok, side: &str) -> bool {
    matches!(body.group.as_deref(),Some([k,v]) if k.word=="context"&&v.word==side)
}

fn automap(v: &Obj) -> bool {
    matches!(v.fields.get("source-address-translation").and_then(|f| f.list()),Some([k,m]) if k.word=="type"&&m.word=="automap")
}

fn tls(v: &Obj) -> Option<()> {
    let [tcp, t, http, h, client, c, server, s] = v.fields.get("profiles")?.list()? else {
        return None;
    };
    let [cookie, opts] = v.fields.get("persist")?.list()? else {
        return None;
    };
    let [k, yes] = opts.group.as_deref()? else {
        return None;
    };
    ([tcp.word, http.word, client.word, server.word]
        == [
            "/Common/tcp",
            "/Common/http",
            "/Common/clientssl",
            "/Common/serverssl",
        ]
        && t.group.as_deref()?.is_empty()
        && h.group.as_deref()?.is_empty()
        && context(c, "clientside")
        && context(s, "serverside")
        && automap(v)
        && [cookie.word, k.word, yes.word] == ["/Common/cookie", "default", "yes"])
    .then_some(())
}

fn http(v: &Obj, client: &str, v4: bool) -> Option<()> {
    let [tcp, t, http, h] = v.fields.get("profiles")?.list()? else {
        return None;
    };
    if [tcp.word, http.word] != ["/Common/tcp", "/Common/http"] {
        return None;
    }
    if v.fields.len() == 4 && v4 && client.ends_with(":80") {
        return (t.group.as_deref()?.is_empty() && h.group.as_deref()?.is_empty()).then_some(());
    }
    if v.fields.len() != 6 || !context(t, "all") || !context(h, "all") || !automap(v) {
        return None;
    }
    let (src, mask) = val(v, "source")?.split_once('/')?;
    if !address(src, v4) {
        return None;
    }
    match (src.parse::<IpAddr>().ok()?, mask) {
        (IpAddr::V4(ip), "29") if u32::from(ip) & 7 == 0 => Some(()),
        (IpAddr::V6(ip), "64") if u128::from(ip) & u64::MAX as u128 == 0 => Some(()),
        _ => None,
    }
}

// The values at the boundaries were accepted as declarations, including
// u32::MAX. Do not interpolate to unsampled widths or other mask modes.
fn mask(v: &Obj) -> bool {
    let width = match (val(v, "rate-limit-src-mask"), val(v, "rate-limit-dst-mask")) {
        (Some(n), None) | (None, Some(n)) => n,
        _ => return false,
    };
    v.fields.len() == 9
        && val(v, "rate-limit") == Some("100")
        && val(v, "rate-limit-mode") == Some("object-source-destination")
        && matches!(
            width,
            "33" | "64" | "128" | "129" | "255" | "256" | "65535" | "65536" | "4294967295"
        )
}

fn high(n: &str) -> bool {
    matches!(
        n,
        "255" | "256" | "65535" | "65536" | "2147483647" | "2147483648" | "4294967295"
    )
}

pub(crate) fn capacity_hold(state: &Db) -> Option<&'static str> {
    if !matches!(state.len(), 7 | 8) || !modeled_lab(state) {
        return None;
    }
    let (mut pool, mut listener) = (None, None);
    let mut names = Set::new();
    for obj in state.values().filter(|o| o.source == "candidate") {
        let name = obj.name.strip_prefix("/Common/")?;
        if !partition(name)
            || !names.insert(name.to_ascii_lowercase())
            || obj.fields.values().any(|f| f.source != "candidate")
        {
            return None;
        }
        match obj.kind.as_str() {
            "ltm virtual" if listener.is_none() => listener = Some(obj),
            "ltm pool" if pool.is_none() => pool = Some(obj),
            "ltm node" if obj.fields.len() == 1 => (),
            _ => return None,
        }
    }
    let (v, p) = (listener?, pool?);
    if val(v, "ip-protocol")? != "tcp" || val(v, "pool")? != p.name {
        return None;
    }
    let dest = val(v, "destination")?.strip_prefix("/Common/")?;
    let (vip, v4, secure) = if let Some(ip) = dest.strip_suffix(":443") {
        (ip, true, true)
    } else if let Some(ip) = dest.strip_suffix(":80") {
        (ip, true, false)
    } else {
        (dest.strip_suffix(".80")?, false, false)
    };
    if !address(vip, v4) {
        return None;
    }
    let mut addresses = Set::from([vip]);
    let items = p.fields.get("members")?.list()?;
    let count = state.len() - 5;
    if items.len() != 2 * count {
        return None;
    }
    let mut groups = Vec::new();
    for item in items.chunks_exact(2) {
        let (node, port) = item[0].word.rsplit_once(':')?;
        if port != if count == 2 { "8443" } else { "8080" } {
            return None;
        }
        let n = state.get(&format!("ltm node {node}"))?;
        let ip = val(n, "address")?;
        if !address(ip, v4) || !addresses.insert(ip) {
            return None;
        }
        let (options, repeated) = fields(item[1].group.as_deref()?, "candidate");
        let priority = match options.get("priority-group") {
            Some(f) => Some(f.val()?),
            None => None,
        };
        if repeated
            || options.len() != 1 + usize::from(priority.is_some())
            || options.get("address")?.val()? != ip
        {
            return None;
        }
        groups.push(priority)
    }
    let min = val(p, "min-active-members");
    if secure {
        tls(v)?;
        if count != 2
            || val(p, "monitor")? != "/Common/https"
            || val(p, "load-balancing-mode")? != "round-robin"
        {
            return None;
        }
        if p.fields.len() == 3 && min.is_none() && groups == [None, None] && mask(v) {
            return Some("RATE_MASK_SCOPE");
        }
        if p.fields.len() != 4 || v.fields.len() != 6 {
            return None;
        }
        match groups.as_slice() {
            [None, None] if min? == "3" => (),
            [Some("10"), Some("5")] if min? == "3" || high(min?) => (),
            _ => return None,
        }
    } else {
        http(v, dest, v4)?;
        if p.fields.len() != 3 || val(p, "monitor")? != "/Common/http" {
            return None;
        }
        match groups.as_slice() {
            [Some("10"), Some("5")] if v.fields.len() == 6 && min? == "3" => (),
            [Some("10"), Some("10"), Some("5")]
                if v.fields.len() == 4 && (min? == "4" || high(min?)) =>
            {
                ()
            }
            _ => return None,
        }
    }
    Some("POOL_PRIORITY_CAPACITY")
}
