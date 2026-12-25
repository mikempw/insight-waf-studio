//! A new profile attached to a new two-member service can be removed
//! without inferring a cookie value, persistence record or source group.
//! This scope is shared by file verification and the independent traffic hold.
use crate::{
    asm_recovery, checks,
    dns::{modeled_lab, recovery::address},
    Db, Obj, Set,
};

type Hold = (&'static str, &'static str);
fn val<'a>(o: &Obj<'a>, k: &str) -> Option<&'a str> {
    o.fields.get(k)?.val()
}

fn setting(p: &Obj, http: bool, tls: bool) -> Option<Hold> {
    if checks::reserved_persistence(&p.name) {
        return None;
    }
    match (p.kind.as_str(), val(p, "defaults-from")?) {
        ("ltm persistence source-addr", "/Common/source_addr") if p.fields.len()==3 && !tls =>
            match (val(p, "mask")?, val(p, "timeout")?) {
                ("0.0.0.0" | "none" | "ffff:ffff:ffff:ffff::" | "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "180") =>
                    Some(("PERSIST_MASK_SCOPE", "Confirm the effective source mask. The IPv4 service has no modeled client grouping for this setting. Test distinct client networks or use an explicit nonzero IPv4 prefix.")),
                ("255.255.255.0" | "255.255.255.248", "indefinite") =>
                    Some(("PERSIST_TIMEOUT_SCOPE", "Check persistence record lifetime and capacity. Use a finite timeout or verify record expiry and cleanup on the target.")),
                _ => None,
            },
        ("ltm persistence cookie", "/Common/cookie") if http =>
            match (val(p, "method")?, val(p, "cookie-name")?, p.fields.len()) {
                ("insert" | "rewrite", "none", 3) =>
                    Some(("COOKIE_NAME", "Confirm the effective cookie name and verify browser and origin behavior before relying on affinity.")),
                ("hash", name, 3) if tls && matches!(name.len(),64|127|128|255|256|257)
                    && name.bytes().all(|c|c.is_ascii_alphabetic()) =>
                    Some(("COOKIE_NAME_SCOPE", "Confirm this long cookie name with the application and verify it reaches the service intact. Use a shorter agreed name where possible.")),
                ("hash", name, 4) if tls && checks::cookie_name(name) && val(p,"hash-offset")==Some("000") =>
                    Some(("COOKIE_HASH_SCOPE", "Specify a single zero for the offset. Check the effective hash settings before relying on cookie persistence.")),
                _ => None,
            },
        _ => None,
    }
}

pub(crate) fn risk(state: &Db, release: Option<[u32; 4]>) -> Option<Hold> {
    if state.len() != 8 || !modeled_lab(state) {
        return None;
    }
    let (mut pool, mut profile, mut listener) = (None, None, None);
    let mut names = Set::new();
    for o in state.values().filter(|o| o.source == "candidate") {
        if !asm_recovery::declaration(o, release)
            || !names.insert(&o.name)
            || o.fields.values().any(|f| f.source != "candidate")
        {
            return None;
        }
        match o.kind.as_str() {
            "ltm node" if o.fields.len() == 1 => (),
            "ltm pool" if pool.is_none() => pool = Some(o),
            "ltm virtual" if listener.is_none() => listener = Some(o),
            "ltm persistence cookie" | "ltm persistence source-addr" if profile.is_none() => {
                profile = Some(o)
            }
            _ => return None,
        }
    }
    let (pool, p, v) = (pool?, profile?, listener?);
    if pool.fields.len() != 3
        || val(pool, "load-balancing-mode")? != "round-robin"
        || val(pool, "monitor")? != "/Common/http"
        || v.fields.len() != 6
        || val(v, "pool")? != pool.name
        || val(v, "ip-protocol")? != "tcp"
        || pool.line >= v.line
        || p.line >= v.line
    {
        return None;
    }
    let [name, opts] = v.fields.get("persist")?.list()? else {
        return None;
    };
    let [default, yes] = opts.group.as_deref()? else {
        return None;
    };
    let [mode, auto] = v.fields.get("source-address-translation")?.list()? else {
        return None;
    };
    if name.word != p.name
        || [default.word, yes.word, mode.word, auto.word] != ["default", "yes", "type", "automap"]
    {
        return None;
    }
    let (ip, port) = val(v, "destination")?
        .strip_prefix("/Common/")?
        .rsplit_once(':')?;
    let tls = port == "443";
    if !address(ip, true) || !matches!(port, "80" | "443") {
        return None;
    }
    let [tcp, empty, rest @ ..] = v.fields.get("profiles")?.list()? else {
        return None;
    };
    if tcp.word != "/Common/tcp" || !empty.group.as_deref()?.is_empty() {
        return None;
    }
    let http = match rest {
        [] if !tls => false,
        [h, body, tail @ ..] if h.word == "/Common/http" && body.group.as_deref()?.is_empty() => {
            match tail {
                [] if !tls => (),
                [ssl, context]
                    if tls
                        && ssl.word == "/Common/clientssl"
                        && matches!(context.group.as_deref(),Some([k,v]) if k.word=="context" && v.word=="clientside") =>
                {
                    ()
                }
                _ => return None,
            }
            true
        }
        _ => return None,
    };
    let [a, x, b, y] = pool.fields.get("members")?.list()? else {
        return None;
    };
    let mut hosts = Set::from([ip]);
    let mut service = None;
    for (member, body) in [(a, x), (b, y)] {
        let (node, port) = member.word.rsplit_once(':')?;
        let n = state.get(&format!("ltm node {node}"))?;
        let [k, addr] = body.group.as_deref()? else {
            return None;
        };
        if !matches!(port, "8080" | "8081")
            || service.replace(port).is_some_and(|s| s != port)
            || n.line >= pool.line
            || k.word != "address"
            || val(n, "address")? != addr.word
            || !address(addr.word, true)
            || !hosts.insert(addr.word)
        {
            return None;
        }
    }
    setting(p, http, tls)
}
