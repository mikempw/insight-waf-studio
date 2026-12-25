//! Static browser-cookie settings only. Never accept cookie values or infer
//! persistence from a source address, HTTP path or selected pool.
use super::*;

const KIND: &str = "ltm persistence cookie";
const CLIENT: &str = "/Common/clientssl";
const LISTENER: &str = "Use a single TCP listener with HTTP on both sides and optional clientside SSL. Check traffic policies, iRules and profile contexts.";
const PROFILE: &str = "Select one explicit default cookie profile derived directly from /Common/cookie. Check repeated properties, name collisions and fallback settings.";
const SETTINGS: &str = "Check cookie method, name, flags and hash settings. The model does not infer inherited values or use client cookies.";
type Check<T> = Result<T, &'static str>;

struct Cookie<'a> {
    profile: &'a str,
    method: &'a str,
    action: &'static str,
    client_ssl: bool,
    secure: Option<bool>,
    httponly: Option<bool>,
    mirror: Option<bool>,
    name: Option<&'a str>,
    offset: Option<u32>,
    length: Option<u32>,
    reason: String,
}

pub(super) fn client_ssl(db: &Db, v: &Obj, r: &Value) -> Check<bool> {
    let profiles = list(v, "profiles");
    if val(v, "ip-protocol") != Some("tcp")
        || r["matching_listeners"] != 1
        || r["unresolved_count"] != 0
        || !matches!(profiles.len(), 4 | 6)
        || [
            "rules",
            "policies",
            "fw-enforced-policy",
            "fw-staged-policy",
            "http-mrf-routing",
        ]
        .iter()
        .any(|k| v.fields.contains_key(*k))
    {
        return Err(LISTENER);
    }
    let mut seen = Set::new();
    for (p, options) in checks::pairs(profiles) {
        let explicit =
            |side: &str| matches!(options,Some([k,x]) if k.word=="context" && x.word==side);
        let supported = match p.word {
            TCP | HTTP => options == Some(&[]) || explicit("all"),
            CLIENT => explicit("clientside"),
            _ => false,
        };
        if !supported
            || !seen.insert(p.word)
            || db.contains_key(&format!("apm profile access {}", p.word))
        {
            return Err(LISTENER);
        }
    }
    if !seen.contains(TCP)
        || !seen.contains(HTTP)
        || overridden(
            db,
            "ltm profile ",
            &seen.iter().copied().collect::<Vec<_>>(),
        )
    {
        return Err(LISTENER);
    }
    Ok(seen.contains(CLIENT))
}

fn flag(p: &Obj, field: &str) -> Check<Option<bool>> {
    match p.fields.get(field) {
        None => Ok(None),
        Some(f) => match f.val() {
            Some("enabled") => Ok(Some(true)),
            Some("disabled") => Ok(Some(false)),
            _ => Err(SETTINGS),
        },
    }
}

fn hash_setting(p: &Obj, field: &str) -> Check<Option<u32>> {
    p.fields
        .get(field)
        .map(|f| f.val().and_then(checks::cookie_hash_number).ok_or(SETTINGS))
        .transpose()
}

fn resolve<'a>(db: &Db<'a>, v: &Obj<'a>, r: &Value) -> Check<Cookie<'a>> {
    let client_ssl = client_ssl(db, v, r)?;
    if v.repeated || list(v, "persist").len() != 2 {
        return Err(PROFILE);
    }
    let profile = default_persistence(v).ok_or(PROFILE)?;
    let fallback = match v.fields.get("fallback-persistence") {
        None => false,
        Some(f) => match f.val() {
            Some("none") => false,
            Some(SOURCE) if !overridden(db, "ltm persistence ", &[SOURCE]) => true,
            _ => return Err(PROFILE),
        },
    };
    let p = db.get(&format!("{KIND} {profile}")).ok_or(PROFILE)?;
    if !unique(db, profile, KIND)
        || overridden(db, "ltm persistence ", &[COOKIE])
        || p.repeated
        || val(p, "defaults-from") != Some(COOKIE)
        || p.fields.keys().any(|key| {
            !matches!(
                *key,
                "defaults-from"
                    | "method"
                    | "cookie-name"
                    | "mirror"
                    | "secure"
                    | "httponly"
                    | "hash-offset"
                    | "hash-length"
            )
        })
    {
        return Err(PROFILE);
    }
    let method = val(p, "method").ok_or(SETTINGS)?;
    let secure = flag(p, "secure")?;
    let httponly = flag(p, "httponly")?;
    let mirror = flag(p, "mirror")?;
    let offset = hash_setting(p, "hash-offset")?;
    let length = hash_setting(p, "hash-length")?;
    let name = p
        .fields
        .get("cookie-name")
        .map(|f| f.val().filter(|n| checks::cookie_name(n)).ok_or(SETTINGS))
        .transpose()?;
    if method != "hash" && (offset.is_some() || length.is_some() || mirror == Some(true)) {
        return Err(SETTINGS);
    }
    let (action, usage) = match method {
        "insert" => (
            "INSERT",
            "The profile is configured to insert a response cookie. Client storage and return are unknown.",
        ),
        "rewrite" if name.is_some() => (
            "REWRITE",
            "Rewriting requires a suitable cookie in the server response. Its presence is unknown.",
        ),
        "passive" if name.is_some() => (
            "READ",
            "Passive persistence relies on a suitable cookie supplied by the application and returned by the client.",
        ),
        "hash" if name.is_some() => (
            "HASH",
            "Hash persistence needs a matching cookie on the request. No input value or hash calculation is modeled.",
        ),
        _ => return Err(SETTINGS),
    };
    let mut reason = usage.to_owned();
    if secure == Some(true) {
        if client_ssl {
            reason.push_str(" Client SSL is configured. A Secure cookie normally requires a secure connection to return. No TLS negotiation was observed.");
        } else {
            reason.push_str(" A Secure cookie normally will not return over clear HTTP. No client SSL profile is attached.");
        }
    }
    if fallback {
        reason.push_str(" Source address fallback is configured. Its use is unknown.");
    }
    Ok(Cookie {
        profile,
        method,
        action,
        client_ssl,
        secure,
        httponly,
        mirror,
        name,
        offset,
        length,
        reason,
    })
}

pub(super) fn attach(db: &Db, v: &Obj, r: &mut Value) {
    let attached = checks::pairs(list(v, "persist"))
        .take(64)
        .map(|(p, _)| p.word)
        .chain(val(v, "fallback-persistence"))
        .any(|name| {
            !checks::stock("ltm persistence", name) && db.contains_key(&format!("{KIND} {name}"))
        });
    if !attached {
        return;
    }
    let result = resolve(db, v, r);
    let (profile, reason) = match &result {
        Ok(c) => (Some(c), c.reason.as_str()),
        Err(msg) => (None, *msg),
    };
    r["cookie_persistence"] = json!({
        "status":if profile.is_some() {"CONFIGURED"} else {"UNRESOLVED"},
        "profile":profile.map(|p|p.profile),
        "method":profile.map(|p|p.method),
        "action":profile.map(|p|p.action),
        "client_ssl":profile.map(|p|p.client_ssl),
        "secure":profile.and_then(|p|p.secure),
        "httponly":profile.and_then(|p|p.httponly),
        "mirror":profile.and_then(|p|p.mirror),
        "cookie_name":profile.and_then(|p|p.name),
        "hash_offset":profile.and_then(|p|p.offset),
        "hash_length":profile.and_then(|p|p.length),
        "reason":reason,
        "native_verified":false,
        "persistence_verified":false,
        "cookie_verified":false,
        "traffic_verified":false
    });
}
