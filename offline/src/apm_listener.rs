// RC29 and RC38 established merge behavior for these HTTPS attachments.
// No access-session, authentication, or traffic outcome is inferred.
use crate::{apm_recovery, checks, transaction, Db, Field, Obj, Tok};

fn pair(items: Option<&[Tok]>, key: &str, value: &str) -> bool {
    matches!(items, Some([a, b]) if a.word == key && b.word == value)
}

fn source_network(source: &str) -> bool {
    let Some((address, prefix)) = source.split_once('/') else {
        return false;
    };
    let Ok(address) = address.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    match prefix {
        "24" => address.octets()[3] == 0,
        "25" => address.octets()[3] & 127 == 0,
        _ => false,
    }
}

fn hook(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    let Some([name]) = o.fields.get("rules").and_then(Field::list) else {
        return false;
    };
    let Some(rule) = state.get(&format!("ltm rule {}", name.word)) else {
        return false;
    };
    transaction::return_only_rule(rule, release)
        && matches!(
            rule.fields
                .get("<body>")
                .and_then(|field| field.args.get(1))
                .map(|event| event.word),
            Some("CLIENT_ACCEPTED" | "HTTP_REQUEST")
        )
        && o.fields
            .get("source")
            .and_then(Field::val)
            .is_some_and(source_network)
}

pub(crate) fn supported(o: &Obj, name: &str, state: &Db, release: Option<[u32; 4]>) -> bool {
    if o.kind != "ltm virtual"
        || o.source != "candidate"
        || !crate::asm_recovery::declaration(o, release)
        || !o
            .fields
            .get("profiles")
            .and_then(Field::list)
            .is_some_and(|p| matches!(p.len(), 8 | 10))
        || [
            "ltm profile tcp /Common/tcp",
            "ltm profile http /Common/http",
            "ltm profile client-ssl /Common/clientssl",
            "ltm profile server-ssl /Common/serverssl",
            "ltm monitor https /Common/https",
            "ltm persistence cookie /Common/cookie",
            "ltm persistence source-addr /Common/source_addr",
        ]
        .iter()
        .any(|key| state.contains_key(*key))
        || !o.fields.keys().all(|k| {
            matches!(
                *k,
                "destination"
                    | "ip-protocol"
                    | "pool"
                    | "profiles"
                    | "persist"
                    | "rules"
                    | "source"
                    | "source-address-translation"
            )
        })
    {
        return false;
    }
    let val = |k: &str| o.fields.get(k).and_then(Field::val);
    let list = |k: &str| o.fields.get(k).and_then(Field::list);
    if val("ip-protocol") != Some("tcp")
        || !val("destination")
            .and_then(|v| v.strip_prefix("/Common/")?.strip_suffix(":443"))
            .is_some_and(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        || !pair(list("source-address-translation"), "type", "automap")
        || !val("pool")
            .and_then(|pool| state.get(&format!("ltm pool {pool}")))
            .is_some_and(|pool| {
                pool.fields.get("monitor").and_then(Field::val) == Some("/Common/https")
                    && pool.fields.get("load-balancing-mode").and_then(Field::val)
                        == Some("round-robin")
                    && pool
                        .fields
                        .get("members")
                        .and_then(Field::list)
                        .is_some_and(|m| !m.is_empty())
            })
    {
        return false;
    }
    let with_hook = o.fields.contains_key("rules") || o.fields.contains_key("source");
    if with_hook && !hook(o, state, release) {
        return false;
    }
    if with_hook || o.fields.contains_key("persist") {
        let Some([profile, body]) = list("persist") else {
            return false;
        };
        if !(profile.word == "/Common/cookie" || with_hook && profile.word == "/Common/source_addr")
            || !pair(body.group.as_deref(), "default", "yes")
        {
            return false;
        }
    }

    let mut tcp = false;
    let mut http = false;
    let mut client = false;
    let mut server = false;
    let mut access = false;
    for (profile, options) in checks::pairs(list("profiles").unwrap_or_default()) {
        match profile.word {
            "/Common/tcp" if !tcp && options == Some(&[]) => tcp = true,
            "/Common/http" if !http && options == Some(&[]) => http = true,
            "/Common/clientssl" if !client && pair(options, "context", "clientside") => {
                client = true
            }
            p if p == name && !access && options == Some(&[]) => access = true,
            p if !server && pair(options, "context", "serverside") => {
                server = p == "/Common/serverssl"
                    || with_hook
                        && !checks::stock("ltm profile", p)
                        && state
                            .get(&format!("ltm profile server-ssl {p}"))
                            .is_some_and(|tls| {
                                tls.source == "candidate"
                                    && tls.fields.len() == 1
                                    && tls.fields.get("defaults-from").and_then(Field::val)
                                        == Some("/Common/serverssl")
                            });
                if !server {
                    return false;
                }
            }
            _ => return false,
        }
    }
    tcp && http
        && server
        && access
        && (!with_hook || client)
        && state
            .get(&format!("apm profile access {name}"))
            .is_some_and(|profile| {
                profile.source == "candidate" && apm_recovery::supported(profile, state, release)
            })
}
