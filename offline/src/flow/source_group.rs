//! IPv4 source grouping is arithmetic over one explicit persistence profile.
//! No lookup, insertion, expiry or member selection takes place here.
use super::*;
use std::net::Ipv4Addr;

const KIND: &str = "ltm persistence source-addr";
const ROLE: &str = "Use one explicit default source profile, or a cookie default with a source fallback on HTTP. Remove ambiguous or duplicate settings.";
const PROFILES: &str =
    "Use an unambiguous TCP or TCP and HTTP listener without policy or iRule overrides.";
const SOURCE_SETTINGS: &str = "Use a distinct source-address profile derived directly from the built-in source_addr, with an explicit nonzero contiguous IPv4 mask and a positive timeout in seconds.";

struct Group<'a> {
    role: &'static str,
    profile: &'a str,
    mask: Ipv4Addr,
    network: Ipv4Addr,
    timeout: u32,
}

fn unique(db: &Db, name: &str, kind: &str) -> bool {
    checks::absolute(name)
        && !checks::reserved_persistence(name)
        && !db
            .range("ltm persistence ".to_owned()..)
            .take_while(|(k, _)| k.starts_with("ltm persistence "))
            .enumerate()
            .any(|(i, (_, o))| i >= 1024 || (o.name == name && o.kind != kind))
}

fn cookie(db: &Db, name: &str) -> bool {
    const COOKIE_KIND: &str = "ltm persistence cookie";
    !overridden(db, "ltm persistence ", &[COOKIE])
        && (name == COOKIE
            || (unique(db, name, COOKIE_KIND)
                && db.get(&format!("{COOKIE_KIND} {name}")).is_some_and(|p| {
                    !p.repeated && p.fields.len() == 1 && val(p, "defaults-from") == Some(COOKIE)
                })))
}

fn resolve<'a>(db: &Db, v: &Obj<'a>, q: &Request, r: &Value) -> Result<Group<'a>, &'static str> {
    let IpAddr::V4(src) = q.src else {
        return Err(SOURCE_SETTINGS);
    };
    if q.rd != 0
        || src.is_multicast()
        || src.is_broadcast()
        || src.is_loopback()
        || src.octets()[0] == 0
    {
        return Err("Use a specific IPv4 source in the default route domain.");
    }
    let http = stock_profiles(v, &[TCP, HTTP]);
    if val(v, "ip-protocol") != Some("tcp")
        || r["matching_listeners"] != 1
        || r["unresolved_count"] != 0
        || !http && !stock_profiles(v, &[TCP])
        || overridden(db, "ltm profile ", &[TCP, HTTP])
        || [TCP, HTTP]
            .iter()
            .any(|n| db.contains_key(&format!("apm profile access {n}")))
        || [
            "rules",
            "policies",
            "fw-enforced-policy",
            "fw-staged-policy",
        ]
        .iter()
        .any(|k| v.fields.contains_key(*k))
    {
        return Err(PROFILES);
    }
    if v.repeated || checks::pairs(list(v, "persist")).count() != 1 {
        return Err(ROLE);
    }
    let main = default_persistence(v).ok_or(ROLE)?;
    let (role, name) = match v.fields.get("fallback-persistence") {
        None => ("PRIMARY", main),
        Some(f) => match f.val() {
            Some("none") => ("PRIMARY", main),
            Some(name) if http && cookie(db, main) => ("FALLBACK", name),
            _ => return Err(ROLE),
        },
    };
    let p = db.get(&format!("{KIND} {name}")).ok_or(ROLE)?;
    if !unique(db, name, KIND)
        || overridden(db, "ltm persistence ", &[SOURCE])
        || p.repeated
        || p.fields.len() != 3
        || val(p, "defaults-from") != Some(SOURCE)
    {
        return Err(SOURCE_SETTINGS);
    }
    let mask = val(p, "mask")
        .and_then(checks::source_mask)
        .ok_or(SOURCE_SETTINGS)?;
    let timeout = val(p, "timeout")
        .and_then(checks::source_timeout)
        .ok_or(SOURCE_SETTINGS)?;
    Ok(Group {
        role,
        profile: name,
        mask,
        network: src & mask,
        timeout,
    })
}

pub(super) fn attach(db: &Db, v: &Obj, q: &Request, r: &mut Value) {
    let attached = checks::pairs(list(v, "persist"))
        .take(64)
        .map(|(t, _)| t.word)
        .chain(val(v, "fallback-persistence"))
        .any(|name| {
            !checks::stock("ltm persistence", name) && db.contains_key(&format!("{KIND} {name}"))
        });
    if !attached {
        return;
    }
    let (group, reason) = match resolve(db, v, q, r) {
        Ok(g) if g.role == "FALLBACK" => (
            Some(g),
            "Configured fallback group only. Cookie availability and fallback use are unknown. A shared group does not establish a persistence record or backend.",
        ),
        Ok(g) => (
            Some(g),
            "Sources in this IPv4 network share a configured mask. Existing records, timeout behavior and the selected backend are unknown.",
        ),
        Err(reason) => (None, reason),
    };
    let group = group.as_ref();
    r["source_group"] = json!({
        "status": if group.is_some() {"GROUPED"} else {"UNRESOLVED"},
        "role":group.map(|g|g.role),
        "profile":group.map(|g|g.profile),
        "mask":group.map(|g|g.mask),
        "prefix":group.map(|g|u32::from(g.mask).leading_ones()),
        "network":group.map(|g|g.network),
        "timeout":group.map(|g|g.timeout),
        "reason":reason,
        "native_verified":false,
        "traffic_verified":false,
        "persistence_verified":false
    });
}
