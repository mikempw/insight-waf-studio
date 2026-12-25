//! Describe stock and explicit custom persistence settings on a listener.
//! No persistence records are looked up or candidate members filtered.
use super::*;
#[path = "source_group.rs"]
mod source_group;
#[path = "cookie_persistence.rs"]
mod cookie_persistence;

const SOURCE: &str = "/Common/source_addr";
const COOKIE: &str = "/Common/cookie";
const FAST: &str = "/Common/fasthttp";
const TCP: &str = "/Common/tcp";
const UDP: &str = "/Common/udp";
const HTTP: &str = "/Common/http";

fn stock_profiles(v: &Obj, expected: &[&str]) -> bool {
    let mut seen = Set::new();
    for (name, opts) in checks::pairs(list(v, "profiles")) {
        if !expected.contains(&name.word) || !seen.insert(name.word) {
            return false;
        }
        match opts.unwrap_or_default() {
            [] => {}
            [k, x] if k.word == "context" && x.word == "all" => {}
            _ => return false,
        }
    }
    seen.len() == expected.len()
}

// The attachment does not identify the profile type. Check a bounded
// namespace for same-path declarations, including other profile types.
fn overridden(db: &Db, prefix: &str, names: &[&str]) -> bool {
    db.range(prefix.to_owned()..)
        .take_while(|(k, _)| k.starts_with(prefix))
        .enumerate()
        .any(|(i, (_, o))| i >= 1024 || names.contains(&o.name.as_str()))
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

fn configured(db: &Db, v: &Obj, fast: bool, trace: &Value) -> Result<(&'static str, &'static str), &'static str> {
    if v.repeated || list(v, "profiles").len() > 64 || list(v, "persist").len() > 64 {
        return Err("Check repeated settings and the complete attachment list.");
    }
    let tcp = val(v, "ip-protocol") == Some("tcp");
    let fallback = val(v, "fallback-persistence").filter(|s| *s != "none");
    if v.fields.contains_key("fallback-persistence") && val(v, "fallback-persistence").is_none() {
        return Err("Check the fallback persistence profile reference.");
    }
    if fast {
        if !tcp
            || !stock_profiles(v, &[FAST])
            || overridden(db, "ltm profile ", &[FAST])
            || db.contains_key("apm profile access /Common/fasthttp")
        {
            return Err("Check the FastHTTP transport, profile contexts and other attachments. The trace covers one stock FastHTTP profile on TCP.");
        }
        if fallback.is_some() {
            return Err(
                "Check the fallback attachment. The FastHTTP trace covers no fallback persistence.",
            );
        }
        if v.fields.contains_key("persist") && val(v, "persist") != Some("none") {
            // The cookie combination was tested with explicit context all.
            // The separate implicit-context example had no persistence.
            let explicit_context = matches!(
                checks::pairs(list(v, "profiles")).next(),
                Some((_, Some([_, _])))
            );
            if explicit_context
                && !v.fields.contains_key("fallback-persistence")
                && checks::pairs(list(v, "persist")).count() == 1
                && default_persistence(v) == Some(COOKIE)
                && !overridden(db, "ltm persistence ", &[COOKIE])
            {
                return Ok(("FASTHTTP_COOKIE", "FastHTTP on TCP has an explicit default cookie persistence profile. Cookie availability, persistence records and the selected backend are unknown."));
            }
            return Err("Check FastHTTP and persistence together. The trace covers one default cookie profile with explicit context all on FastHTTP and no fallback.");
        }
        return Ok(("FASTHTTP", "FastHTTP is the only attached profile on TCP. No listener persistence is configured. Response counts and the next backend are unknown."));
    }
    if checks::pairs(list(v, "persist")).count() != 1 {
        return Err("Check the source address profile definition and choose one explicit default before interpreting its role.");
    }
    let default = default_persistence(v);
    let names = if default == Some(COOKIE) {
        &[SOURCE, COOKIE][..]
    } else {
        &[SOURCE][..]
    };
    if overridden(db, "ltm persistence ", names) {
        return Err("Confirm the configured persistence profile type and local overrides before interpreting the stock profile name.");
    }
    let http = tcp && stock_profiles(v, &[TCP, HTTP]);
    let transport = http
        || (tcp && stock_profiles(v, &[TCP]))
        || (val(v, "ip-protocol") == Some("udp") && stock_profiles(v, &[UDP]));
    match (default, fallback) {
        (Some(SOURCE), None) if transport => Ok(("SOURCE_PRIMARY",
            "Source address persistence is the explicit default. Clients sharing an address may share affinity. The effective mask, existing records and selected backend are unknown.")),
        (Some(name), Some(SOURCE))
            if (name == COOKIE && (http || cookie_persistence::client_ssl(db, v, trace) == Ok(true)))
                || (trace["cookie_persistence"]["status"] == "CONFIGURED"
                    && trace["cookie_persistence"]["profile"] == name) => Ok(("SOURCE_FALLBACK",
            "Cookie persistence is the explicit default. Source address persistence is configured as fallback. Cookie availability, fallback use and the selected backend are unknown.")),
        _ => Err("Check transport, profile contexts, explicit default and fallback. The trace covers stock TCP, HTTP or UDP with a single primary, and cookie with source address fallback over HTTP."),
    }
}

pub(super) fn attach(db: &Db, v: &Obj, q: &Request, r: &mut Value) {
    source_group::attach(db, v, q, r);
    cookie_persistence::attach(db, v, r);
    let fast = checks::pairs(list(v, "profiles")).any(|(n, _)| n.word == FAST);
    if !fast
        && val(v, "fallback-persistence") != Some(SOURCE)
        && !checks::pairs(list(v, "persist")).any(|(n, _)| n.word == SOURCE)
    {
        return;
    }
    let (status, reason) = configured(db, v, fast, r).unwrap_or_else(|reason| {
        warn(r, reason);
        ("UNRESOLVED", reason)
    });
    let (role, name) = match status {
        "SOURCE_PRIMARY" => (Some("PRIMARY"), Some(SOURCE)),
        "SOURCE_FALLBACK" => (Some("FALLBACK"), Some(SOURCE)),
        "FASTHTTP" => (None, Some(FAST)),
        "FASTHTTP_COOKIE" => (None, Some(COOKIE)),
        _ => (None, None),
    };
    r["affinity"] = json!({
        "status":status, "fasthttp":fast, "source_role":role,
        "configured_profile":name, "reason":reason,
        "native_verified":false,"traffic_verified":false,"persistence_verified":false
    });
}
