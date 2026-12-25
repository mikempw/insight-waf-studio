//! Explicit profile contexts, independent of TLS negotiation or live traffic.
use super::*;

const H2: &str = "/Common/http2";
const ONE: &str = "/Common/oneconnect";
const MRF: &str = "http-mrf-routing";
const ROUTER: &str = "/Common/httprouter";
const CLIENT: &str = "/Common/clientssl";
const SERVER: &str = "/Common/serverssl";

fn empty() -> Value {
    json!({"transport":null,"http":null,"http2":null,"ssl":null,"oneconnect":null,"router":null})
}

fn ssl(db: &Db, name: &str, client: bool) -> Option<Option<&'static str>> {
    let (kind, stock) = if client {
        ("client-ssl", CLIENT)
    } else {
        ("server-ssl", SERVER)
    };
    let mut parent = name;
    let mut renegotiation = None;
    let mut seen = Set::new();
    while parent != stock {
        if !checks::absolute(parent)
            || seen.len() >= 8
            || !seen.insert(parent)
            || crate::sni::ambiguous(db, parent)
        {
            return None;
        }
        let p = db.get(&format!("ltm profile {kind} {parent}"))?;
        if p.repeated
            || p.fields.len() > 2
            || p.fields
                .keys()
                .any(|k| !matches!(*k, "defaults-from" | "renegotiation"))
        {
            return None;
        }
        if p.fields.contains_key("renegotiation") {
            // The compact trace has no field for server-side renegotiation.
            if !client {
                return None;
            }
            renegotiation.get_or_insert(match val(p, "renegotiation")? {
                "enabled" => "enabled",
                "disabled" => "disabled",
                _ => return None,
            });
        }
        parent = val(p, "defaults-from")?;
    }
    if db.contains_key(&format!("ltm profile {kind} {stock}")) {
        return None;
    }
    Some(renegotiation)
}

pub(super) fn plain_http(db: &Db, name: &str) -> bool {
    let mut current = name;
    let mut seen = Set::new();
    while current != "/Common/http" {
        if !checks::absolute(current)
            || checks::stock("ltm profile", current)
            || seen.len() >= 8
            || !seen.insert(current)
        {
            return false;
        }
        let Some(profile) = db.get(&format!("ltm profile http {current}")) else {
            return false;
        };
        if profile.repeated || profile.fields.len() != 1 {
            return false;
        }
        let Some(parent) = val(profile, "defaults-from") else {
            return false;
        };
        current = parent;
    }
    !seen.is_empty() && !db.contains_key("ltm profile http /Common/http")
}

fn read(db: &Db, v: &Obj, result: &mut Value) -> Option<()> {
    let entries = list(v, "profiles");
    if v.repeated || entries.len() > 64 || !matches!(val(v, "ip-protocol"), Some("tcp" | "udp")) {
        return None;
    }
    let mut seen = Set::new();
    let configured_http = crate::http_options::configured_profile(db, v);
    let mut custom = Set::new();
    for (token, args) in checks::pairs(entries) {
        let name = token.word;
        if !checks::absolute(name)
            || !seen.insert(name)
            || db.contains_key(&format!("apm profile access {name}"))
        {
            return None;
        }
        let context = match args.unwrap_or_default() {
            [] => "all",
            [key, side]
                if key.word == "context"
                    && matches!(side.word, "all" | "clientside" | "serverside") =>
            {
                side.word
            }
            _ => return None,
        };
        let field = match name {
            "/Common/tcp" | "/Common/udp" | "/Common/fastL4" => "transport",
            "/Common/websecurity" if context == "all" => continue,
            "/Common/http" => "http",
            H2 | ROUTER if args.unwrap_or_default().is_empty() => continue,
            H2 => "http2",
            ONE => "oneconnect",
            ROUTER => "router",
            _ if plain_http(db, name) || configured_http == Some(name) => {
                custom.insert(name);
                "http"
            }
            _ => {
                let client =
                    name == CLIENT || db.contains_key(&format!("ltm profile client-ssl {name}"));
                let server =
                    name == SERVER || db.contains_key(&format!("ltm profile server-ssl {name}"));
                if client == server || context != if client { "clientside" } else { "serverside" } {
                    return None;
                }
                let setting = ssl(db, name, client)?;
                if client {
                    result["client_renegotiation"] = json!(setting);
                }
                if !matches!(name, CLIENT | SERVER) {
                    custom.insert(name);
                }
                "ssl"
            }
        };
        for (side, scope) in [("client", "clientside"), ("server", "serverside")] {
            if context == "all" || context == scope {
                if !result[side][field].is_null() {
                    return None;
                }
                result[side][field] = json!(name);
            }
        }
    }
    // Attachment names are untyped. Reject overrides of stock paths and
    // ambiguous declarations of an attached custom profile in another type.
    for (i, (_, item)) in db
        .range("ltm profile ".to_owned()..)
        .take_while(|(key, _)| key.starts_with("ltm profile "))
        .enumerate()
    {
        if i >= 1024 || (seen.contains(item.name.as_str()) && !custom.remove(item.name.as_str())) {
            return None;
        }
    }
    if v.fields.contains_key(MRF) {
        if !matches!(val(v, MRF), Some("enabled" | "disabled")) {
            return None;
        }
    } else if result["client"]["router"] == ROUTER && result["server"]["router"] == ROUTER {
        result["http_mrf_routing"] = json!(true);
    }
    Some(())
}

fn unresolved(v: &Obj, stack: &Value) -> Option<&'static str> {
    let c = &stack["client"];
    let s = &stack["server"];
    if v.fields.contains_key(MRF) {
        return Some("The tested merge syntax rejected http-mrf-routing. Check the field and target version. The supplied value does not establish message routing.");
    }
    if checks::pairs(list(v, "profiles"))
        .any(|(name, args)| name.word == ROUTER && args.unwrap_or_default().is_empty())
    {
        return Some("The HTTP router attachment has no explicit context. Confirm both sides before interpreting message routing.");
    }
    if c["router"] != s["router"] {
        return Some("Check the HTTP router profile context on both sides. A single-sided attachment does not establish message routing.");
    }
    if c["oneconnect"] != s["oneconnect"] {
        return Some("Check OneConnect on both sides of the listener. A one-sided attachment cannot confirm connection reuse.");
    }
    if !c["router"].is_null() {
        if !c["oneconnect"].is_null() {
            return Some("The paired controls rejected OneConnect alongside the HTTP router. Choose the intended connection handling and verify the service again.");
        }
        if !s["http2"].is_null() {
            return Some("Check the HTTP router with server-side HTTP/2. The tested router configurations supported HTTP/2 on the client side only.");
        }
        if c["http"].is_null() || s["http"].is_null() {
            return Some("Check HTTP processing on both sides of the message router before interpreting the request path.");
        }
    }
    if checks::pairs(list(v, "profiles"))
        .any(|(name, args)| name.word == H2 && args.unwrap_or_default().is_empty())
    {
        return Some("HTTP/2 has no explicit context. Confirm which side should negotiate it before interpreting the profile assignments.");
    }
    if val(v, "ip-protocol") != Some("tcp")
        || [c, s].iter().any(|side| side["transport"] != "/Common/tcp")
    {
        return Some(
            "Check TCP transport and profile context on both sides before tracing HTTP processing.",
        );
    }
    if !s["http2"].is_null() && c["http2"].is_null() {
        return Some("Server-side HTTP/2 alone is outside the confirmed gateway combinations. Check HTTP/2 on the client side.");
    }
    if c["http"] != s["http"] || !c["http2"].is_null() && c["http"].is_null() {
        return Some("Check HTTP processing on both sides. A client HTTP/2 profile alone cannot establish an HTTP path to the pool.");
    }
    if !c["http2"].is_null() && stack["client_renegotiation"] != "disabled" {
        return Some("Check the client SSL profile for HTTP/2. Verify renegotiation is disabled on a dedicated client SSL profile.");
    }
    if val(v, "serverssl-use-sni") == Some("enabled") && !c["http2"].is_null() {
        return Some("Check the target build and server-side TLS selection for this HTTP/2 gateway. An upstream name or handshake cannot be inferred.");
    }
    if !list(v, "rules").is_empty() {
        return Some("An iRule may alter protocol handling. This trace does not execute Tcl.");
    }
    None
}

pub(super) fn attach(db: &Db, v: &Obj, r: &mut Value) {
    let entries = list(v, "profiles");
    let has = |name: &str| checks::pairs(entries).take(64).any(|(t, _)| t.word == name);
    let fast = has("/Common/fastL4");
    let datagram = val(v, "ip-protocol") == Some("udp") || has("/Common/udp");
    let mixed = fast && (has("/Common/tcp") || has("/Common/udp"));
    let alternate = fast || datagram;
    let declares = |kinds: &[&str]| {
        checks::pairs(entries).take(64).any(|(t, _)| {
            checks::absolute(t.word)
                && kinds.iter().any(|kind| {
                    t.word.strip_prefix("/Common/") == Some(*kind)
                        || db.contains_key(&format!("ltm profile {kind} {}", t.word))
                })
        })
    };
    let proxy = v.fields.contains_key(MRF)
        || declares(&[
            "http2",
            "oneconnect",
            "httprouter",
            "one-connect",
            "http-router",
        ]);
    if !proxy
        && !(alternate
            && (mixed
                || has(CLIENT)
                || has(SERVER)
                || v.fields.contains_key("serverssl-use-sni")
                || declares(&["http", "client-ssl", "server-ssl"])))
    {
        return;
    }
    let empty_stack = || {
        json!({"client":empty(),"server":empty(),
        "http_mrf_routing":null,"client_renegotiation":null,
        "native_verified":false,"traffic_verified":false,"tls_verified":false})
    };
    let mut stack = empty_stack();
    let issue = if read(db, v, &mut stack).is_some() {
        unresolved(v, &stack)
    } else {
        stack = empty_stack();
        Some("Resolve unknown, overlapping or unsupported HTTP, TLS and transport profiles and check their attachment contexts.")
    };
    let reason = if let Some(reason) = issue {
        let mut detail = reason.to_owned();
        if alternate {
            if fast {
                if mixed {
                    detail.push_str(" Check the transport contexts. More than one transport profile is attached.");
                }
                detail.push_str(" A FastL4 pool match does not establish full-proxy processing.");
            }
            if datagram {
                detail.push_str(" UDP does not establish a TCP stream. Verify datagram handling at both endpoints before relying on TLS, HTTP or connection reuse.");
            }
            if val(v, "serverssl-use-sni") == Some("enabled") {
                detail.push_str(
                    " The server SNI setting cannot confirm an upstream name or TLS handshake.",
                );
            }
            detail.push_str(" TMM delivery is unconfirmed.");
        }
        warn(r, &detail);
        detail
    } else {
        "These attachments describe configured processing only. HTTP/2 negotiation, TLS, connection reuse and backend support require traffic tests.".to_owned()
    };
    stack["status"] = json!(if issue.is_some() {
        "UNRESOLVED"
    } else {
        "CONFIGURED"
    });
    stack["reason"] = json!(reason);
    r["http_stack"] = stack;
}
