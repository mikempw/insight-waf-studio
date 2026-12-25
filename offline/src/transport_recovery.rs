//! Rollback for the complete single-backend FastL4 and UDP declarations.
//! The paired loader accepted these profile lists. Their removal is
//! independent of datagram security, connection reuse and HTTP behavior.
use crate::{asm_recovery, checks, dns, isolated_recovery::partition, Db, Obj, Tok};

fn value<'a>(o: &Obj<'a>, field: &str) -> Option<&'a str> {
    o.fields.get(field)?.val()
}

fn cookie(v: &Obj) -> Option<bool> {
    let Some(field) = v.fields.get("persist") else {
        return Some(false);
    };
    let [name, entry] = field.list()? else {
        return None;
    };
    let [key, val] = entry.group.as_deref()? else {
        return None;
    };
    ([name.word, key.word, val.word] == ["/Common/cookie", "default", "yes"]).then_some(true)
}

fn stack<'a>(profiles: &[Tok<'a>]) -> Option<Vec<(&'a str, &'a str)>> {
    if !(4..=10).contains(&profiles.len()) || profiles.len() % 2 != 0 {
        return None;
    }
    profiles
        .chunks_exact(2)
        .map(|row| {
            let context = match row[1].group.as_deref()? {
                [] => "",
                [k, v] if k.word == "context" && v.group.is_none() => v.word,
                _ => return None,
            };
            Some((row[0].word, context))
        })
        .collect()
}

// Match each side and all optional layers. No default-side inference,
// client-SSL shadowing, extra profiles, or HTTP/2 over datagrams.
fn datagram(
    layers: &[(&str, &str)],
    custom: Option<&Obj>,
    monitored: bool,
) -> Option<&'static str> {
    let (server, layers) = match layers {
        [rest @ .., ("/Common/serverssl", "serverside")] => (true, rest),
        _ => (false, layers),
    };
    let (client, layers) = match layers {
        [rest @ .., (name, "clientside")]
            if *name == custom.map_or("/Common/clientssl", |p| p.name.as_str()) =>
        {
            (true, rest)
        }
        _ if custom.is_none() => (false, layers),
        _ => return None,
    };
    if !server && !client || monitored && !(server && custom.is_some()) {
        return None;
    }
    match layers {
        [] | [("/Common/oneconnect", "all")] if server => Some("UDP_SERVERSSL_REVIEW"),
        [] | [("/Common/oneconnect", "all")] => Some("UDP_CLIENTSSL_REVIEW"),
        [("/Common/http", "all")]
        | [("/Common/http", "all"), ("/Common/oneconnect" | "/Common/httprouter", "all")]
            if !monitored && (!client || custom.is_some()) =>
        {
            Some("UDP_HTTP_REVIEW")
        }
        _ => None,
    }
}

fn service(v: &Obj, node: &Obj, pool: &Obj, custom: Option<&Obj>) -> Option<&'static str> {
    let vip = value(v, "destination")?
        .strip_prefix("/Common/")?
        .strip_suffix(":443")?;
    let address = value(node, "address")?;
    if node.fields.len() != 1
        || !dns::recovery::address(vip, true)
        || !dns::recovery::address(address, true)
        || address == vip
        || node.line >= pool.line
        || pool.line >= v.line
        || value(v, "pool")? != pool.name
    {
        return None;
    }
    let monitored = match pool.fields.len() {
        1 => false,
        2 if value(pool, "monitor")? == "/Common/tcp" => true,
        _ => return None,
    };
    let [entry, body] = pool.fields.get("members")?.list()? else {
        return None;
    };
    let port = if monitored { ":8443" } else { ":443" };
    if entry.word.strip_suffix(port)? != node.name || !body.group.as_deref()?.is_empty() {
        return None;
    }
    let [k, mode] = v.fields.get("source-address-translation")?.list()? else {
        return None;
    };
    let persistent = cookie(v)?;
    if [k.word, mode.word] != ["type", "automap"] || v.fields.len() != 5 + usize::from(persistent) {
        return None;
    }
    if let Some(p) = custom {
        let lower = p.name.to_ascii_lowercase();
        if p.line <= pool.line
            || p.line >= v.line
            || p.fields.len() != 2
            || value(p, "defaults-from")? != "/Common/clientssl"
            || value(p, "renegotiation")? != "disabled"
            || checks::stock("ltm profile", &p.name)
            || matches!(lower.as_str(), "/common/httprouter" | "/common/fastl4")
            || checks::stock(
                "ltm profile",
                &format!("/Common/{}", lower.strip_prefix("/common/")?),
            )
        {
            return None;
        }
    }
    let profiles = stack(v.fields.get("profiles")?.list()?)?;
    match (value(v, "ip-protocol")?, profiles.as_slice()) {
        ("tcp", [("/Common/fastL4", ""), ("/Common/http", "all")])
            if custom.is_none() && !(monitored && persistent) =>
        {
            Some("FASTL4_CONFLICT")
        }
        ("udp", [("/Common/udp", ""), rest @ ..]) if !persistent => {
            datagram(rest, custom, monitored)
        }
        _ => None,
    }
}

pub(crate) fn risk(state: &Db, release: Option<[u32; 4]>) -> Option<&'static str> {
    if release != Some([17, 5, 1, 6]) || !matches!(state.len(), 6 | 7) || !dns::modeled_lab(state) {
        return None;
    }
    let (mut vip, mut node, mut pool, mut custom) = (None, None, None, None);
    let mut names = crate::Set::new();
    for o in state.values().filter(|o| o.source == "candidate") {
        if !asm_recovery::declaration(o, release)
            || !partition(o.name.strip_prefix("/Common/")?)
            || o.fields.values().any(|f| f.source != "candidate")
            || !names.insert(o.name.to_ascii_lowercase())
        {
            return None;
        }
        match o.kind.as_str() {
            "ltm virtual" if vip.is_none() => vip = Some(o),
            "ltm pool" if pool.is_none() => pool = Some(o),
            "ltm node" if node.is_none() => node = Some(o),
            "ltm profile client-ssl" if custom.is_none() => custom = Some(o),
            _ => return None,
        }
    }
    service(vip?, node?, pool?, custom)
}
