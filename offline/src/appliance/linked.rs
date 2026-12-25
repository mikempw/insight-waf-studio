//! Refine a single typed link already reported by the reference scanner.
//! Called only for new declarations in the empty 17.5.1.6 modeled lab.
//! A missing object here says nothing about an incomplete customer export.
use super::dependencies::{absent, common};
use crate::{checks, parser, Db, Field, Obj};

fn field<'a>(o: &Obj<'a>, key: &str) -> Option<&'a str> {
    o.fields.get(key)?.val()
}

// A generic profile, persistence or monitor link can resolve to a subtype.
// The primary scanner indexes all absolute names. Also reject ambiguous
// relative forms and decline to infer absence in large inventories.
fn custom(state: &Db, kind: &str, name: &str) -> bool {
    let short = &name["/Common/".len()..];
    if checks::stock(kind, name)
        || short.starts_with("f5-")
        || short.starts_with("clientssl-")
        || short.starts_with("serverssl-")
        || matches!(
            short,
            "dns"
                | "fasthttp"
                | "httprouter"
                | "analytics"
                | "websecurity"
                | "dest_addr"
                | "ssl"
                | "hash"
                | "universal"
                | "sip_info"
                | "msrdp"
                | "icmp"
                | "ping"
                | "external"
                | "tcp_half_open"
                | "gateway_icmp"
                | "radius"
                | "ldap"
                | "ftp"
                | "smtp"
                | "snmp_dca"
        )
    {
        return false;
    }
    let prefix = format!("{kind} ");
    state
        .range(prefix.clone()..)
        .take_while(|(k, _)| k.starts_with(&prefix))
        .enumerate()
        .all(|(i, (_, obj))| i < 256 && obj.name != name && obj.name != short)
}

fn listener(o: &Obj, state: &Db, kind: &str, name: &str) -> bool {
    if !matches!(field(o, "ip-protocol"), Some("tcp" | "udp"))
        || !field(o, "destination")
            .and_then(|v| v.strip_prefix("/Common/"))
            .and_then(|s| checks::endpoint(s).ok())
            .is_some_and(|(host, port)| {
                port > 0
                    && host.parse::<std::net::IpAddr>().is_ok_and(|ip| {
                        !ip.is_unspecified()
                            && !ip.is_multicast()
                            && !ip.is_loopback()
                            && match ip {
                                std::net::IpAddr::V4(v) => {
                                    !v.is_link_local()
                                        && !v.is_broadcast()
                                        && (1..=223).contains(&v.octets()[0])
                                }
                                std::net::IpAddr::V6(v) => {
                                    !v.is_unicast_link_local() && v.to_ipv4_mapped().is_none()
                                }
                            }
                    })
            })
    {
        return false;
    }
    let list = |k| o.fields.get(k).and_then(Field::list).unwrap_or_default();
    let literal = |k| matches!(list(k), [p] if p.word == name);
    match kind {
        "ltm pool" => field(o, "pool") == Some(name),
        "ltm profile" => {
            custom(state, kind, name)
                && absent(state, "apm profile access", name)
                && checks::pairs(list("profiles")).any(|(p, opts)| {
                    p.word == name && (opts == Some(&[]) || matches!(opts, Some([key, side])
                        if key.word == "context" && matches!(side.word, "clientside" | "serverside" | "all")))
                })
        }
        "ltm persistence" => {
            custom(state, kind, name)
                && (field(o, "fallback-persistence") == Some(name)
                    || checks::pairs(list("persist")).any(|(p, opts)| {
                        p.word == name && matches!(opts, Some([k,v]) if k.word == "default" && v.word == "yes")
                    }))
        }
        "ltm snatpool" => {
            let (args, repeated) = parser::fields(list("source-address-translation"), o.source);
            !repeated && args.len() == 2 && args.get("type").and_then(Field::val) == Some("snat")
                && args.get("pool").and_then(Field::val) == Some(name)
        }
        "net vlan" => literal("vlans"),
        "ltm rule" => literal("rules"),
        "ltm policy" => {
            let policies = list("policies");
            matches!(policies.len(), 2 | 4)
                && checks::pairs(policies).all(|(n, opts)| common(n.word) && opts == Some(&[]))
                && checks::pairs(policies).any(|(n, _)| n.word == name)
        }
        _ => false,
    }
}

fn monitor(f: &Field, name: &str) -> bool {
    match f.args.as_slice() {
        [v] => v.word == name,
        [a, and, b] if and.word == "and" => a.word == name || b.word == name,
        [min, count, list]
            if min.word == "min" && count.word == "1" && f.monitor_syntax.is_none() =>
        {
            matches!(list.group.as_deref(),Some([a,b]) if a.word==name||b.word==name)
        }
        _ => false,
    }
}
fn pool_monitor(o: &Obj, name: &str) -> bool {
    o.fields.get("monitor").is_some_and(|f| monitor(f, name))
        || o.fields
            .get("members")
            .and_then(Field::list)
            .is_some_and(|members| {
                members.len() <= 128
                    && checks::pairs(members).any(|(_, opts)| {
                        let (fields, repeated) = parser::fields(opts.unwrap_or_default(), o.source);
                        !repeated && fields.get("monitor").is_some_and(|f| monitor(f, name))
                    })
            })
}

fn policy(o: &Obj, kind: &str, name: &str) -> bool {
    let expected = match kind {
        "ltm pool" => ["forward", "select", "pool", name],
        "asm policy" => ["asm", "enable", "policy", name],
        _ => return false,
    };
    let Some(rules) = o.fields.get("rules").and_then(Field::list) else {
        return false;
    };
    if rules.len() > 64 || field(o, "strategy") != Some("/Common/first-match") {
        return false;
    }
    checks::pairs(rules).any(|(_, body)| {
        let (fields, repeated) = parser::fields(body.unwrap_or_default(), o.source);
        !repeated
            && fields
                .get("actions")
                .and_then(Field::list)
                .is_some_and(|actions| {
                    checks::pairs(actions).any(|(_, a)| {
                        a.is_some_and(|words| words.iter().map(|t| t.word).eq(expected))
                    })
                })
    })
}

fn parent(o: &Obj, name: &str) -> bool {
    if field(o, "defaults-from") != Some(name) {
        return false;
    }
    match o.kind.as_str() {
        "ltm profile client-ssl" | "ltm profile server-ssl" => {
            !name.starts_with("/Common/clientssl-")
                && !name.starts_with("/Common/serverssl-")
                && !name.starts_with("/Common/f5-")
                && !checks::stock("ltm profile", name)
                && o.fields.iter().all(|(k, v)| match *k {
                    "defaults-from" => true,
                    "renegotiation" => matches!(v.val(), Some("enabled" | "disabled")),
                    "server-name" => v.val().is_some(),
                    "sni-default" => matches!(v.val(), Some("true" | "false")),
                    _ => false,
                })
        }
        "ltm profile http" => {
            name != "/Common/http"
                && !name.starts_with("/Common/http-")
                && o.fields
                    .keys()
                    .all(|k| crate::http_options::FIELDS.contains(k))
        }
        "ltm persistence cookie" => {
            name != "/Common/cookie"
                && o.fields
                    .keys()
                    .all(|k| matches!(*k, "method" | "cookie-name" | "defaults-from"))
        }
        "ltm persistence source-addr" => {
            name != "/Common/source_addr"
                && o.fields
                    .keys()
                    .all(|k| matches!(*k, "mask" | "timeout" | "defaults-from"))
        }
        "ltm monitor http" => {
            name != "/Common/http"
                && !name.starts_with("/Common/http-")
                && o.fields
                    .keys()
                    .all(|k| matches!(*k, "interval" | "timeout" | "defaults-from"))
        }
        _ => false,
    }
}

pub(super) fn failure(o: &Obj, state: &Db, code: &str, message: &str) -> bool {
    if code != "UNRESOLVED" || !common(&o.name) || o.repeated {
        return false;
    }
    // Both scanner messages carry a canonical dependency key. Do not
    // promote a different unresolved link merely because this owner has one.
    let Some(text) = message.strip_prefix("Cannot resolve ") else {
        return false;
    };
    let Some((kind, name)) = text
        .strip_suffix(". Check spelling, partition and companion files.")
        .or_else(|| text.strip_suffix(" in the loaded files."))
        .and_then(|s| s.rsplit_once(' '))
    else {
        return false;
    };
    if !absent(state, kind, name) {
        return false;
    }
    match (o.kind.as_str(), kind) {
        ("ltm virtual", _) => listener(o, state, kind, name),
        ("ltm pool" | "ltm node", "ltm monitor") => {
            custom(state, kind, name) && pool_monitor(o, name)
        }
        ("ltm policy", _) => policy(o, kind, name),
        ("ltm rule", "ltm pool") => crate::flow::literal_irule_pool(o) == Some(name),
        ("net self", "net vlan") => field(o, "vlan") == Some(name),
        ("ltm snatpool", "ltm snat-translation") => {
            matches!(o.fields.get("members").and_then(Field::list),Some([m]) if m.word==name)
        }
        ("ltm profile http", "net dns-resolver") => {
            field(o, "proxy-type") == Some("explicit")
                && matches!(o.fields.get("explicit-proxy").and_then(Field::list),Some([k,v]) if k.word=="dns-resolver"&&v.word==name)
        }
        (owner, _) if owner == kind => parent(o, name),
        _ => false,
    }
}
