//! Shared, bounded HTTP profile grammar for configured diagnostics and
//! dependency-ordered cleanup. Header contents are never read or simulated.
use crate::{checks, Db, Field, Obj, Set};
use serde_json::{json, Value};
const KIND: &str = "ltm profile http";
const HTTP: &str = "/Common/http";
const TCP: &str = "/Common/tcp";
const TLS: &str = "/Common/clientssl";
const REUSE: &str = "/Common/oneconnect";
const WEB: &str = "/Common/websecurity";
pub(crate) const FIELDS: &[&str] = &[
    "defaults-from",
    "insert-xforwarded-for",
    "oneconnect-transformations",
    "accept-xff",
    "proxy-type",
    "redirect-rewrite",
    "request-chunking",
    "response-chunking",
];
pub(crate) const CHUNK_REQUEST: &[&str] = &["rechunk", "sustain"];
pub(crate) const CHUNK_RESPONSE: &[&str] = &["rechunk", "sustain", "unchunk"];

pub(crate) fn option(k: &str, s: &str) -> bool {
    match k {
        "insert-xforwarded-for" | "oneconnect-transformations" | "accept-xff" => {
            matches!(s, "enabled" | "disabled")
        }
        "proxy-type" => matches!(s, "reverse"),
        "redirect-rewrite" => matches!(s, "all" | "matching" | "nodes" | "none"),
        "request-chunking" => CHUNK_REQUEST.contains(&s),
        "response-chunking" => CHUNK_RESPONSE.contains(&s),
        _ => false,
    }
}

pub(crate) fn explicit(p: &Obj) -> bool {
    p.kind == KIND && FIELDS[1..].iter().any(|k| p.fields.contains_key(*k))
}
fn value<'a>(obj: &Obj<'a>, key: &str) -> Option<&'a str> {
    obj.fields.get(key)?.val()
}

fn profile_shadow(db: &Db, name: &str, custom: bool) -> bool {
    (custom
        && (checks::stock("ltm profile", name)
            || matches!(
                name,
                "/Common/fasthttp"
                    | "/Common/dns"
                    | "/Common/httprouter"
                    | "/Common/serverssl-insecure-compatible"
                    | "/Common/clientssl-insecure-compatible"
            )))
        || db.contains_key(&format!("apm profile access {name}"))
        || [
            "tcp",
            "client-ssl",
            "server-ssl",
            "dns",
            "http2",
            "udp",
            "oneconnect",
            "http",
            "http-router",
            "fastl4",
            "fasthttp",
            "web-security",
        ]
        .iter()
        .any(|kind| {
            (!custom || *kind != "http") && db.contains_key(&format!("ltm profile {kind} {name}"))
        })
}
pub(crate) fn identity(db: &Db, p: &Obj) -> bool {
    checks::absolute(&p.name)
        && !profile_shadow(db, &p.name, true)
        && !profile_shadow(db, HTTP, false)
}
pub(crate) fn supported(p: &Obj) -> bool {
    explicit(p)
        && !p.repeated
        && value(p, "defaults-from") == Some(HTTP)
        && p.fields
            .iter()
            .all(|(k, f)| *k == "defaults-from" || f.val().is_some_and(|s| option(k, s)))
}

fn profiles<'a, 'b>(v: &'b Obj<'a>) -> &'b [crate::Tok<'a>] {
    v.fields
        .get("profiles")
        .and_then(Field::list)
        .unwrap_or_default()
}

// Permit a settings-only view alongside exact security attachments. Do
// not infer policy publication, authentication, or any effective action.
// These attachments are excluded from HTTP profile rollback eligibility.
fn access(db: &Db, name: &str) -> bool {
    if !checks::absolute(name) || checks::stock("ltm profile", name) {
        return false;
    }
    let Some(p) = db.get(&format!("apm profile access {name}")) else {
        return false;
    };
    if p.repeated || p.fields.len() != 1 {
        return false;
    }
    let Some(body) = p.fields.get("<body>") else {
        return false;
    };
    let [key, policy, logs, block] = body.args.as_slice() else {
        return false;
    };
    key.word == "access-policy"
        && checks::absolute(policy.word)
        && db.contains_key(&format!("apm policy access-policy {}", policy.word))
        && logs.word == "log-settings"
        && matches!(block.group.as_deref(),Some([x]) if x.word=="/Common/default-log-setting")
        && ![
            "http",
            "tcp",
            "udp",
            "client-ssl",
            "server-ssl",
            "http2",
            "oneconnect",
            "web-security",
            "dns",
        ]
        .iter()
        .any(|kind| db.contains_key(&format!("ltm profile {kind} {name}")))
}

pub(crate) fn simple_binding(db: &Db, v: &Obj, web: bool) -> bool {
    if let Some(f) = v.fields.get("persist") {
        if !matches!(f.list(),Some([name,opts]) if name.word=="/Common/cookie"
            && matches!(opts.group.as_deref(),Some([k,s]) if k.word=="default" && s.word=="yes"))
            || db.contains_key("ltm persistence cookie /Common/cookie")
            || db.contains_key("ltm persistence source-addr /Common/cookie")
        {
            return false;
        }
    }
    if !web {
        return !v.fields.contains_key("policies");
    }
    let Some([name, opts]) = v.fields.get("policies").and_then(Field::list) else {
        return false;
    };
    if !checks::absolute(name.word) || opts.group.as_deref() != Some(&[]) {
        return false;
    }
    db.get(&format!("ltm policy {}",name.word)).is_some_and(|p| {
        !p.repeated && matches!(p.fields.get("controls").and_then(Field::list),Some([x]) if x.word=="asm")
    })
}

// Exclude alias chains, split profiles, extra policy hooks and traffic
// overrides. A configured client SSL profile is not evidence of a handshake.
fn resolve<'a>(db: &'a Db, v: &Obj, settings_only: bool) -> Option<(&'a str, &'a Obj<'a>, bool)> {
    if v.repeated
        || v.kind != "ltm virtual"
        || value(v, "ip-protocol") != Some("tcp")
        || !matches!(profiles(v).len(), 4 | 6 | 8 | 10)
        || v.fields.keys().any(|k| {
            !(settings_only && matches!(*k, "policies" | "persist"))
                && !matches!(
                    *k,
                    "destination"
                        | "pool"
                        | "profiles"
                        | "ip-protocol"
                        | "source"
                        | "source-address-translation"
                        | "vlans"
                        | "vlans-enabled"
                        | "vlans-disabled"
                )
        })
    {
        return None;
    }
    let mut seen = Set::new();
    let mut custom = None;
    let mut access_seen = false;
    for (name, opts) in checks::pairs(profiles(v)) {
        if !seen.insert(name.word) {
            return None;
        }
        let side = match opts? {
            [] => "all",
            [k, x] if k.word == "context" => x.word,
            _ => return None,
        };
        if settings_only && side == "all" && access(db, name.word) {
            if access_seen {
                return None;
            }
            access_seen = true;
            continue;
        }
        if matches!(name.word, TCP | TLS | REUSE) || (settings_only && name.word == WEB) {
            let required = if name.word == TLS {
                "clientside"
            } else {
                "all"
            };
            if side != required || profile_shadow(db, name.word, false) {
                return None;
            }
            continue;
        }
        if side != "all" || custom.is_some() {
            return None;
        }
        let (key, p) = db.get_key_value(&format!("{KIND} {}", name.word))?;
        if !supported(p) || !identity(db, p) {
            return None;
        }
        custom = Some((key.as_str(), p));
    }
    if !seen.contains(TCP) {
        return None;
    }
    let protected = access_seen || seen.contains(WEB);
    if protected || v.fields.contains_key("policies") || v.fields.contains_key("persist") {
        if !settings_only
            || !protected
            || !seen.contains(TLS)
            || seen.contains(REUSE)
            || !simple_binding(db, v, seen.contains(WEB))
        {
            return None;
        }
    }
    let (key, p) = custom?;
    Some((key, p, seen.contains(TLS)))
}

// OneConnect traces can identify this direct HTTP profile without
// treating it as an alias in other (e.g. HTTP/2) combinations.
pub(crate) fn configured_profile<'a>(db: &'a Db, v: &Obj) -> Option<&'a str> {
    let (_, p, _) = resolve(db, v, false)?;
    Some(&p.name)
}

// These declarations can be removed in full. Never turn an implied parent,
// transport, or proxy mode into an inferred flow setting.
type Hold = (&'static str, &'static str);

// A protected proxy may add exactly one policy pair to the original
// HTTPS graph. Match the actual profile and links before stripping that
// attachment from the stack checked below. No effective policy is inferred.
fn protected(db: &Db, v: &Obj, release: Option<[u32; 4]>) -> Option<()> {
    let [_, _, _, _, _, _, attachment, opts] = profiles(v) else {
        return None;
    };
    let web = attachment.word == WEB;
    if opts.group.as_deref() != Some(&[])
        || !simple_binding(db, v, web)
        || !value(v, "destination")?.ends_with(":443")
        || v.fields.len() != 5 + usize::from(web) + usize::from(v.fields.contains_key("persist"))
    {
        return None;
    }
    if !web {
        crate::apm_listener::access_pair(db, release)?;
        return db
            .contains_key(&format!("apm profile access {}", attachment.word))
            .then_some(());
    }
    let rule = v.fields.get("policies")?.list()?.first()?;
    let control = db.get(&format!("ltm policy {}", rule.word))?;
    let policy = db.values().find(|o| o.kind == "asm policy")?;
    (db.contains_key("sys provision asm")
        && policy.line < control.line
        && control.line < v.line
        && control.fields.get("rules")?.list()?.len() == 2
        && crate::asm_recovery::routed_binding(control, db, release))
    .then_some(())
}

fn service<'a>(db: &'a Db, release: Option<[u32; 4]>) -> Option<(&'a Obj<'a>, bool)> {
    if !crate::dns::modeled_lab(db) {
        return None;
    }
    let mut names = Set::new();
    for obj in db.values().filter(|o| o.source == "candidate") {
        if !crate::asm_recovery::declaration(obj, release)
            || !names.insert(obj.name.to_ascii_lowercase())
        {
            return None;
        }
    }
    let profile = db.values().find(|p| p.kind == KIND)?;
    let v = db.values().find(|o| o.kind == "ltm virtual")?;
    crate::snat_recovery::endpoints(v, db)?;
    let pool = db.get(&format!("ltm pool {}", value(v, "pool")?))?;
    if !identity(db, profile)
        || checks::stock("ltm profile", &profile.name.to_ascii_lowercase())
        || value(v, "ip-protocol")? != "tcp"
        || !matches!(v.fields.get("source-address-translation")?.list()?, [k,m] if k.word=="type" && m.word=="automap")
        || !pool
            .fields
            .get("members")?
            .list()?
            .iter()
            .step_by(2)
            .all(|m| m.word.ends_with(":8080"))
    {
        return None;
    }
    let mut stack = profiles(v);
    if db.len() == 11 {
        protected(db, v, release)?;
        stack = &stack[..6];
    } else if v.fields.len() != 5 {
        return None;
    }
    match value(v, "destination")?.rsplit_once(':')?.1 {
        "80" => (),
        "443" => {
            let [rest @ .., client, context] = stack else {
                return None;
            };
            if client.word != TLS
                || !matches!(context.group.as_deref(), Some([k,side]) if k.word=="context" && side.word=="clientside")
            {
                return None;
            }
            stack = rest;
        }
        _ => return None,
    }
    let tcp = match stack {
        [base, opts, name, empty]
            if base.word == TCP
                && opts.group.as_deref() == Some(&[])
                && name.word == profile.name
                && empty.group.as_deref() == Some(&[]) =>
        {
            true
        }
        [name, empty] if name.word == profile.name && empty.group.as_deref() == Some(&[]) => false,
        _ => return None,
    };
    Some((profile, tcp))
}

fn full_settings(profile: &Obj) -> bool {
    [
        ("insert-xforwarded-for", "enabled"),
        ("accept-xff", "disabled"),
        ("oneconnect-transformations", "enabled"),
        ("redirect-rewrite", "matching"),
        ("request-chunking", "rechunk"),
        ("response-chunking", "rechunk"),
    ]
    .iter()
    .all(|(key, expected)| value(profile, key) == Some(*expected))
}

// A newly declared empty resolver and its only consumer can be deleted
// together. This says nothing about name resolution or proxy behavior.
pub(crate) fn explicit_resolver<'a>(db: &'a Db, release: Option<[u32; 4]>) -> Option<&'a str> {
    if !matches!(db.len(), 9 | 11) {
        return None;
    }
    let (p, tcp) = service(db, release)?;
    let [field, name] = p.fields.get("explicit-proxy")?.list()? else {
        return None;
    };
    if !tcp
        || value(p, "defaults-from")? != HTTP
        || value(p, "proxy-type")? != "explicit"
        || field.word != "dns-resolver"
        || name.group.is_some()
        || !(db.len() == 9 && p.fields.len() == 3 || p.fields.len() == 9 && full_settings(p))
    {
        return None;
    }
    let (key, resolver) = db.get_key_value(&format!("net dns-resolver {}", name.word))?;
    let listener = db.values().find(|o| o.kind == "ltm virtual")?;
    let pool = db.values().find(|o| o.kind == "ltm pool")?;
    if resolver.fields.len() != 1
        || !resolver.fields.get("<body>")?.args.is_empty()
        || resolver.line >= p.line
        || p.line >= listener.line
        || pool.line >= listener.line
    {
        return None;
    }
    for o in db.values().filter(|o| o.source == "candidate") {
        let short = o.name.strip_prefix("/Common/")?;
        if !crate::isolated_recovery::partition(short)
            || o.fields.values().any(|f| f.source != "candidate")
            || (o.kind == "ltm node" && o.line >= pool.line)
            || (o.kind != "apm profile access"
                && profile_shadow(db, &format!("/Common/{}", short.to_ascii_lowercase()), true))
        {
            return None;
        }
    }
    Some(key)
}

pub(crate) fn risk(db: &Db, release: Option<[u32; 4]>) -> Option<Hold> {
    if explicit_resolver(db, release).is_some() {
        if db.len() == 11 {
            let message = if db.contains_key("sys provision apm") {
                "The DNS resolver is empty and the access policy has no configured decision path. Confirm resolution, proxy forwarding and authentication before relying on this service."
            } else {
                "The DNS resolver is empty. Confirm resolution, proxy forwarding and WAF enforcement on the target before relying on this service."
            };
            return Some(("HTTP_OPTIONS_PROXY", message));
        }
        return Some(("HTTP_OPTIONS_PROXY", "The DNS resolver is empty. Confirm DNS resolution, proxy forwarding and header handling on the target before relying on this service."));
    }
    if db.len() != 8 {
        return None;
    }
    let (profile, tcp) = service(db, release)?;
    if tcp && profile.fields.len() == 1 && value(profile, "insert-xforwarded-for")? == "enabled" {
        return Some(("HTTP_OPTIONS_PARENT", "Confirm the inherited HTTP settings and trusted proxy boundary before relying on forwarded client addresses."));
    }
    if value(profile, "defaults-from")? != HTTP {
        return None;
    }
    let full = profile.fields.len() == FIELDS.len() && full_settings(profile);
    match value(profile, "proxy-type")? {
        "transparent" if tcp && (profile.fields.len() == 2 || full) =>
            Some(("HTTP_OPTIONS_PROXY", "Confirm transparent proxy routing, header handling and the return path under traffic.")),
        "reverse" if !tcp && full =>
            Some(("HTTP_OPTIONS_TRANSPORT", "Confirm the effective TCP profile and verify client and backend connections under traffic.")),
        _ => None,
    }
}

pub(crate) fn removable<'a>(db: &'a Db, v: &Obj, release: Option<[u32; 4]>) -> Option<&'a str> {
    if let Some(crate::asm_recovery::attachment::Attachment::Http(key)) =
        crate::asm_recovery::attachment::qualified(v, db, release)
    {
        return Some(key);
    }
    if v.kind == "ltm virtual"
        && (risk(db, release).is_some() || crate::apm_listener::risk(db, release)
            || crate::apm_listener::combined(db, release))
    {
        return db
            .iter()
            .find(|(_, p)| p.kind == KIND)
            .map(|(k, _)| k.as_str());
    }
    let (key, p, _) = resolve(db, v, false)?;
    crate::asm_recovery::declaration(p, release).then_some(key)
}

pub(crate) fn attach(db: &Db, v: &Obj, r: &mut Value) {
    if !checks::pairs(profiles(v)).take(64).any(|(name, _)| {
        name.word != HTTP
            && db
                .get(&format!("{KIND} {}", name.word))
                .is_some_and(|p| explicit(p))
    }) {
        return;
    }
    let resolved =
        resolve(db, v, true).filter(|_| r["matching_listeners"] == 1 && r["unresolved_count"] == 0);
    let setting = |k: &str| resolved.and_then(|(_, p, _)| value(p, k));
    let flag = |k: &str| setting(k).map(|s| s == "enabled");
    let reason = if resolved.is_none() {
        "Check the exact TCP, HTTP and client SSL profiles. Use one unambiguous profile derived directly from /Common/http, with supported options and matching contexts."
    } else if flag("accept-xff") == Some(true) {
        "Accepting forwarded addresses is configured. Confirm which proxies supply them before relying on client identity. No supplied header was inspected."
    } else {
        "Only explicit profile settings are shown. Test headers, redirects, chunking and connection reuse with actual traffic."
    };
    r["http_options"] = json!({
        "status":if resolved.is_some(){"CONFIGURED"}else{"UNRESOLVED"},
        "profile":resolved.map(|(_,p,_)|&p.name),
        "client_ssl":resolved.map(|(_,_,tls)|tls),
        "insert_xforwarded_for":flag("insert-xforwarded-for"),
        "accept_xff":flag("accept-xff"),
        "oneconnect_transformations":flag("oneconnect-transformations"),
        "proxy_type":setting("proxy-type"),
        "redirect_rewrite":setting("redirect-rewrite"),
        "request_chunking":setting("request-chunking"),
        "response_chunking":setting("response-chunking"),
        "reason":reason,
        "traffic_verified":false,
        "native_verified":false,
        "headers_verified":false
    });
}

pub(crate) fn resolver_removals(base: &Db, state: &Db) -> Set<String> {
    state
        .iter()
        .filter_map(|(key, p)| {
            if p.kind != KIND
                || base.contains_key(key)
                || p.repeated
                || p.source != "candidate"
                || value(p, "defaults-from") != Some(HTTP)
                || value(p, "proxy-type") != Some("explicit")
            {
                return None;
            }
            let [k, v] = p.fields.get("explicit-proxy")?.list()? else {
                return None;
            };
            if k.word != "dns-resolver"
                || !v
                    .word
                    .strip_prefix("/Common/")
                    .is_some_and(crate::isolated_recovery::partition)
            {
                return None;
            }
            let resolver = format!("net dns-resolver {}", v.word);
            let r = state.get(&resolver)?;
            (!base.contains_key(&resolver)
                && r.source == "candidate"
                && !r.repeated
                && r.fields.len() == 1
                && r.fields.get("<body>")?.args.is_empty())
            .then_some(resolver)
        })
        .collect()
}
