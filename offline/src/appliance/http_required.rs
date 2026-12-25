//! Missing HTTP processing on newly declared listeners. The caller restricts
//! this to a modeled empty lab inventory and an existing typed finding.
use super::*;
use crate::{flow, http_options, isolated_recovery::partition};

fn common(path: &str) -> bool {
    path.strip_prefix("/Common/").is_some_and(partition)
}

fn value<'a>(o: &Obj<'a>, key: &str) -> Option<&'a str> {
    o.fields.get(key)?.val()
}

fn candidate<'a>(state: &'a Db, kind: &str, path: &str) -> Option<&'a Obj<'a>> {
    let name = path.strip_prefix("/Common/")?;
    if !partition(name) || state.contains_key(&format!("{kind} {name}")) {
        return None;
    }
    state
        .get(&format!("{kind} {path}"))
        .filter(|o| !o.repeated && o.source == "candidate")
}

fn access(state: &Db, path: &str) -> bool {
    let Some(body) =
        candidate(state, "apm profile access", path).and_then(|o| o.fields.get("<body>"))
    else {
        return false;
    };
    matches!(body.args.as_slice(), [k, p, l, logs] if k.word == "access-policy"
        && candidate(state, "apm policy access-policy", p.word).is_some()
        && l.word == "log-settings"
        && matches!(logs.group.as_deref(),Some([t]) if t.word=="/Common/default-log-setting"))
}

fn cookie(state: &Db, path: &str, depth: u8) -> bool {
    if !common(path) || state.contains_key(&format!("ltm persistence source-addr {path}")) {
        return false;
    }
    if path == "/Common/cookie" {
        return !state.contains_key("ltm persistence cookie /Common/cookie");
    }
    depth > 0
        && candidate(state, "ltm persistence cookie", path).is_some_and(|p| {
            value(p, "defaults-from").is_some_and(|name| cookie(state, name, depth - 1))
                && p.fields
                    .keys()
                    .all(|k| matches!(*k, "defaults-from" | "method" | "cookie-name"))
                && (!p.fields.contains_key("method") || value(p, "method") == Some("insert"))
        })
}

// An attached unknown profile could supply HTTP processing. Accept only
// explicit stock filters and the direct TLS/access forms seen on the VEs.
#[derive(Default)]
struct Stack {
    http: bool,
    web: bool,
    access: bool,
    client: bool,
}
fn stack(o: &Obj, state: &Db, proxy: Option<&str>) -> Option<Stack> {
    let profiles = o.fields.get("profiles")?.list()?;
    if profiles.len() > 16 {
        return None;
    }
    let mut seen = Set::new();
    let mut layers = Stack::default();
    let mut transport = None;
    for (n, opts) in checks::pairs(profiles) {
        let p = n.word;
        if !common(p) || !seen.insert(p) {
            return None;
        }
        let side = match opts? {
            [] => "all",
            [k, s] if k.word == "context" => s.word,
            _ => return None,
        };
        let custom = state
            .values()
            .filter(|obj| {
                (obj.kind.starts_with("ltm profile ") || obj.kind == "apm profile access")
                    && (obj.name == p || obj.name == p.trim_start_matches("/Common/"))
            })
            .collect::<Vec<_>>();
        match (p, side, custom.as_slice()) {
            ("/Common/tcp" | "/Common/udp" | "/Common/fastL4", "all", [])
                if transport.is_none() =>
            {
                transport = Some(if p == "/Common/udp" { "udp" } else { "tcp" });
            }
            ("/Common/http", "all", []) => layers.http = true,
            ("/Common/websecurity", "all", []) => layers.web = true,
            ("/Common/clientssl", "clientside", []) => layers.client = true,
            ("/Common/serverssl", "serverside", []) => (),
            (_, _, [profile])
                if profile.name == p && !profile.repeated && !checks::stock("ltm profile", p) =>
            {
                match (profile.kind.as_str(), side, value(profile, "defaults-from")) {
                    ("ltm profile client-ssl", "clientside", Some("/Common/clientssl")) => {
                        layers.client = true
                    }
                    ("ltm profile server-ssl", "serverside", Some("/Common/serverssl")) => (),
                    ("apm profile access", "all", _) if access(state, p) => layers.access = true,
                    ("ltm profile http", "all", Some("/Common/http")) if proxy == Some(p) => {
                        layers.http = true
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    if transport? != value(o, "ip-protocol")?
        || ((seen.contains("/Common/udp") || seen.contains("/Common/fastL4")) && seen.len() != 1)
    {
        return None;
    }
    Some(layers)
}

fn action(o: &Obj, state: &Db) -> bool {
    let Some(rules) = o.fields.get("rules").and_then(Field::list) else {
        return false;
    };
    rules.len()<=8 && checks::pairs(rules).any(|(_,body)|{
        let Some(body)=body else{return false};
        let (fields,repeat)=parser::fields(body,o.source);
        !repeat && fields.get("actions").and_then(Field::list).is_some_and(|list|checks::pairs(list).any(|(_,a)|{
            matches!(a,Some([key,verb,kind,name]) if key.word=="asm" && verb.word=="enable" && kind.word=="policy" && candidate(state,"asm policy",name.word).is_some())
        }))
    })
}

fn proxy_failure(o: &Obj, state: &Db) -> bool {
    if !http_options::identity(state, o) || value(o, "defaults-from") != Some("/Common/http") {
        return false;
    }
    match value(o, "proxy-type") {
        Some("explicit") if o.fields.len() == 3 => {
            matches!(o.fields.get("explicit-proxy").and_then(Field::list),Some([k,n]) if k.word=="dns-resolver"
                && common(n.word) && !state.contains_key(&format!("net dns-resolver {}",n.word))
                && !state.contains_key(&format!("net dns-resolver {}",n.word.trim_start_matches("/Common/"))))
        }
        Some("transparent")
            if o.fields.iter().all(|(k, v)| {
                matches!(*k, "proxy-type" | "defaults-from")
                    || v.val().is_some_and(|s| http_options::option(k, s))
            }) =>
        {
            state.values().any(|v| {
                v.kind == "ltm virtual"
                    && !v.repeated
                    && v.source == "candidate"
                    && stack(v, state, Some(&o.name))
                        .is_some_and(|s| s.http && s.client && (s.web || s.access))
                    && v.fields
                        .get("profiles")
                        .and_then(Field::list)
                        .is_some_and(|list| checks::pairs(list).any(|(n, _)| n.word == o.name))
            })
        }
        _ => false,
    }
}

pub(super) fn failure(o: &Obj, state: &Db, code: &str) -> bool {
    if !common(&o.name) || state.len() > 64 {
        return false;
    }
    match (o.kind.as_str(), code) {
        ("ltm profile http", "HTTP_OPTIONS_PROXY") => return proxy_failure(o, state),
        ("ltm policy", "ASM_CONTROL_REQUIRED") => return action(o, state),
        ("ltm policy", "POLICY_EMPTY" | "WAF_MISSING_FALLBACK") => {
            if !matches!(o.fields.get("controls").and_then(Field::list),Some([c]) if c.word=="asm")
                || !matches!(o.fields.get("requires").and_then(Field::list),Some([h]) if h.word=="http")
            {
                return false;
            }
            let Some([_, block]) = o.fields.get("rules").and_then(Field::list) else {
                return false;
            };
            let Some(rule) = block.group.as_deref() else {
                return false;
            };
            if code == "POLICY_EMPTY" {
                return rule.is_empty();
            }
            // A forwarding-only conditional rule with no forwarding control
            // cannot provide the unconditional ASM action.
            let (fields, repeat) = parser::fields(rule, o.source);
            return !repeat
                && fields.contains_key("conditions")
                && matches!(fields.get("actions").and_then(Field::list),Some([_,a])
                  if matches!(a.group.as_deref(),Some([f,s,k,n]) if f.word=="forward" && s.word=="select"
                    && k.word=="pool" && candidate(state,"ltm pool",n.word).is_some()));
        }
        (
            "ltm virtual",
            "ASM_HTTP_REQUIRED"
            | "COOKIE_HTTP"
            | "ASM_WEBSECURITY"
            | "ACCESS_HTTP_REQUIRED"
            | "IRULE_HTTP_PROFILE",
        ) => (),
        _ => return false,
    }
    if !value(o, "pool").is_some_and(|p| candidate(state, "ltm pool", p).is_some()) {
        return false;
    }
    let Some(layers) = stack(o, state, None) else {
        return false;
    };
    if layers.http && code != "ASM_WEBSECURITY" {
        return false;
    }
    match code {
        "ASM_HTTP_REQUIRED" | "ASM_WEBSECURITY" => {
            (code != "ASM_WEBSECURITY" || !layers.web)
                && o.fields
                    .get("policies")
                    .and_then(Field::list)
                    .is_some_and(|ps| {
                        ps.len() <= 4
                            && checks::pairs(ps).any(|(n, opts)| {
                                opts.is_none_or(|x| x.is_empty())
                                    && candidate(state, "ltm policy", n.word).is_some_and(|p| {
                                        p.fields
                                            .get("controls")
                                            .and_then(Field::list)
                                            .is_some_and(|cs| cs.iter().any(|c| c.word == "asm"))
                                            && action(p, state)
                                    })
                            })
                    })
        }
        "ACCESS_HTTP_REQUIRED" => layers.access,
        "COOKIE_HTTP" => o
            .fields
            .get("persist")
            .and_then(Field::list)
            .is_some_and(|ps| {
                ps.len() <= 4 && checks::pairs(ps).any(|(n, _)| cookie(state, n.word, 2))
            }),
        "IRULE_HTTP_PROFILE" => matches!(o.fields.get("rules").and_then(Field::list),Some([n])
            if candidate(state,"ltm rule",n.word).is_some_and(|r|r.return_only_rule || flow::literal_irule_pool(r).is_some())),
        _ => false,
    }
}
