//! Additional typed references in the empty, paired lab inventory only.
//! Never infer absence from a partial customer export.
use super::dependencies::{absent, body, common, hostname};
use super::*;
use crate::isolated_recovery::partition;
use crate::parser::{Fields, Tok};

fn attributes<'a>(o: &Obj<'a>) -> Option<Fields<'a>> {
    let (fields, repeated) = parser::fields(body(o)?, o.source);
    (!repeated).then_some(fields)
}

fn named_gap(state: &Db, kind: &str, name: &str) -> bool {
    absent(state, kind, name)
        && !name.starts_with("/Common/f5-")
        && !state.contains_key(&format!("{kind} \"{name}\""))
        && !state.contains_key(&format!("{kind} \"{}\"", &name["/Common/".len()..]))
}

fn access(o: &Obj, state: &Db, code: &str) -> Option<bool> {
    let attrs = attributes(o)?;
    let policy = attrs.get("access-policy")?.val()?;
    if !common(policy) || attrs.len() > 2 {
        return None;
    }
    let log = if attrs.len() == 2 {
        let [log] = attrs.get("log-settings")?.list()? else {
            return None;
        };
        Some(log.word)
    } else {
        None
    };
    match code {
        "ACCESS_POLICY_REFERENCE" => Some(
            matches!(log, None | Some("/Common/default-log-setting"))
                && named_gap(state, "apm policy access-policy", policy),
        ),
        "ACCESS_LOG_REFERENCE" => Some(
            state.contains_key(&format!("apm policy access-policy {policy}"))
                && log? != "/Common/default-log-setting"
                && named_gap(state, "apm log-setting", log?),
        ),
        _ => None,
    }
}

fn virtual_gap(o: &Obj, state: &Db, code: &str) -> Option<bool> {
    let protocol = o.fields.get("ip-protocol")?.val()?;
    if !matches!(protocol, "tcp" | "udp") {
        return None;
    }
    match code {
        "AFM_POLICY_REFERENCE" => {
            // In multi-listener batches both VEs accepted absent policies on
            // later listeners. Do not promote those to standalone failures.
            if state.values().any(|other| {
                other.kind == "ltm virtual" && other.name != o.name && other.line <= o.line
            }) {
                return None;
            }
            Some(
                ["fw-enforced-policy", "fw-staged-policy"]
                    .iter()
                    .any(|key| {
                        o.fields.get(key).and_then(Field::val).is_some_and(|name| {
                            !matches!(name, "/Common/allow-all" | "/Common/deny-all")
                                && named_gap(state, "security firewall policy", name)
                        })
                    }),
            )
        }
        "ASM_ACTION_REFERENCE" | "ASM_BINDING_REFERENCE" if protocol == "tcp" => {
            let [name, opts] = o.fields.get("policies")?.list()? else {
                return None;
            };
            if !common(name.word) || opts.group.as_deref() != Some(&[]) {
                return None;
            }
            if code == "ASM_BINDING_REFERENCE" {
                return Some(named_gap(state, "ltm policy", name.word));
            }
            let policy = state.get(&format!("ltm policy {}", name.word))?;
            Some(named_gap(
                state,
                "asm policy",
                crate::bindings::target(policy)?,
            ))
        }
        "ASM_LOG_REFERENCE" if protocol == "tcp" => {
            let [log] = o.fields.get("security-log-profiles")?.list()? else {
                return None;
            };
            let name = log
                .word
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(log.word);
            Some(named_gap(state, "security log profile", name))
        }
        _ => None,
    }
}

fn wide_pool(o: &Obj, state: &Db) -> Option<bool> {
    let kind = o.kind.strip_prefix("gtm wideip ")?;
    if !matches!(kind, "a" | "aaaa" | "cname" | "mx" | "naptr" | "srv")
        || !hostname(o.name.strip_prefix("/Common/")?)
    {
        return None;
    }
    let pool = format!("gtm pool {kind}");
    let attrs = attributes(o)?;
    match attrs.get("pools")?.list()? {
        [name, opts] if attrs.len() == 1 => {
            let options = opts.group.as_deref()?;
            Some(
                (options.is_empty() || matches!(options,[k,v] if k.word=="order"&&v.word=="0"))
                    && named_gap(state, &pool, name.word),
            )
        }
        [a, first, b, second]
            if attrs.len() == 2 && attrs.get("pool-lb-mode")?.val()? == "round-robin" =>
        {
            let weighted = |opts: &Tok, order: &str| matches!(opts.group.as_deref(),Some([k,v,r,n]) if k.word=="order"&&v.word==order&&r.word=="ratio"&&n.word.parse::<u16>().is_ok_and(|x|x>0));
            Some(
                a.word != b.word
                    && common(a.word)
                    && common(b.word)
                    && weighted(first, "0")
                    && weighted(second, "1")
                    && (named_gap(state, &pool, a.word) || named_gap(state, &pool, b.word)),
            )
        }
        _ => None,
    }
}

fn server_gap(o: &Obj, state: &Db, code: &str) -> Option<bool> {
    let attrs = attributes(o)?;
    if !attrs.contains_key("devices")
        || !matches!(attrs.get("product")?.val()?, "bigip" | "generic-host")
    {
        return None;
    }
    if code == "DNS_SITE_DATACENTER" {
        return Some(named_gap(
            state,
            "gtm datacenter",
            attrs.get("datacenter")?.val()?,
        ));
    }
    let [service, settings] = attrs.get("virtual-servers")?.list()? else {
        return None;
    };
    if !partition(service.word) {
        return None;
    }
    let (fields, repeat) = parser::fields(settings.group.as_deref()?, o.source);
    let name = fields.get("monitor")?.val()?;
    // GTM monitors share a namespace. A stock or ambiguous monitor is a
    // review even if a particular monitor type does not appear in this file.
    Some(
        !repeat
            && fields.len() == 2
            && fields.contains_key("destination")
            && common(name)
            && name.contains('_')
            && !name.starts_with("/Common/f5-")
            && !state.values().any(|m| {
                m.kind.starts_with("gtm monitor ")
                    && m.name.trim_matches('"').trim_start_matches("/Common/")
                        == &name["/Common/".len()..]
            }),
    )
}

fn pool_gap(o: &Obj, state: &Db, code: &str) -> Option<bool> {
    let attrs = attributes(o)?;
    let members = attrs.get("members")?.list()?;
    if attrs.get("load-balancing-mode")?.val()? != "global-availability" || members.len() != 4 {
        return None;
    }
    let mut gap = false;
    for pair in members.chunks_exact(2) {
        let (host, service) = pair[0].word.split_once(':')?;
        if !common(host) || !partition(service) || pair[1].group.is_none() {
            return None;
        }
        if code == "DNS_SITE_SERVER" {
            gap |= named_gap(state, "gtm server", host);
            continue;
        }
        let server = attributes(state.get(&format!("gtm server {host}"))?)?;
        if server.get("product")?.val()? != "generic-host" {
            return None;
        }
        // Dynamic discovery cannot be assessed from a missing declaration.
        match server.get("virtual-servers") {
            None => gap = true,
            Some(v) => {
                let [name, config] = v.list()? else {
                    return None;
                };
                if !partition(name.word) || config.group.is_none() {
                    return None;
                }
                gap |= name.word != service;
            }
        }
    }
    Some(gap)
}

fn missing_port_list(o: &Obj, state: &Db) -> Option<bool> {
    // Declarations containing port-list objects have their own syntax
    // findings. Do not attribute those failures to a missing reference.
    if state.values().any(|row| row.kind == crate::firewall::PORTS) {
        return None;
    }
    let attrs = attributes(o)?;
    let [_, rule, _, _] = attrs.get("rules")?.list()? else {
        return None;
    };
    let (fields, repeat) = parser::fields(rule.group.as_deref()?, o.source);
    let [selector, list] = fields.get("destination")?.list()? else {
        return None;
    };
    let [name] = list.group.as_deref()? else {
        return None;
    };
    Some(
        !repeat
            && selector.word == "port-lists"
            && named_gap(state, crate::firewall::PORTS, name.word),
    )
}

fn typed(o: &Obj, state: &Db, code: &str) -> Option<bool> {
    if code == "WIDEIP_POOL_REFERENCE" {
        return wide_pool(o, state);
    }
    if !common(&o.name) {
        return None;
    }
    match (o.kind.as_str(), code) {
        ("apm profile access", "ACCESS_POLICY_REFERENCE" | "ACCESS_LOG_REFERENCE") => {
            access(o, state, code)
        }
        ("ltm virtual", _) => virtual_gap(o, state, code),
        ("gtm server", "DNS_SITE_DATACENTER" | "DNS_SITE_MONITOR") => server_gap(o, state, code),
        ("gtm pool a", "DNS_SITE_SERVER" | "DNS_SITE_VIRTUAL") => pool_gap(o, state, code),
        ("security firewall policy", "AFM_PORT_LIST_REFERENCE") => missing_port_list(o, state),
        ("security firewall policy", "AFM_RULE_LIST_REFERENCE") => {
            let [rules, list] = body(o)? else { return None };
            let [name, entry] = list.group.as_deref()? else {
                return None;
            };
            let [key, target] = entry.group.as_deref()? else {
                return None;
            };
            Some(
                rules.word == "rules"
                    && partition(name.word)
                    && key.word == "rule-list"
                    && named_gap(state, "security firewall rule-list", target.word),
            )
        }
        ("ltm profile dns", "DNS_PARENT") => Some(
            matches!(body(o)?,[k,n] if k.word=="defaults-from"&&n.word!="/Common/dns"&&!n.word.starts_with("/Common/dns-")&&named_gap(state,"ltm profile dns",n.word)),
        ),
        ("gtm link", "LINK_DATACENTER_REFERENCE") => {
            let fields = attributes(o)?;
            Some(
                fields.len() == 2
                    && matches!(fields.get("router-addresses")?.list()?,[ip] if ip.word.parse::<std::net::Ipv4Addr>().is_ok())
                    && named_gap(state, "gtm datacenter", fields.get("datacenter")?.val()?),
            )
        }
        _ => None,
    }
}

pub(super) fn failure(o: &Obj, state: &Db, code: &str) -> bool {
    typed(o, state, code) == Some(true)
}
