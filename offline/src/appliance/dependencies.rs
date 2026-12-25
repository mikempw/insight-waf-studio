//! The paired merge tests start with an intentionally empty object inventory.
//! Ordinary exports may omit companion files, built-ins and other partitions.
//! Only refine an existing typed finding in the bounded synthetic inventory.
use super::*;
use crate::parser::Tok;

pub(super) fn body<'a, 'b>(o: &'b Obj<'a>) -> Option<&'b [Tok<'a>]> {
    Some(&o.fields.get("<body>")?.args)
}

pub(super) fn hostname(s: &str) -> bool {
    s.len() <= 253
        && s.ends_with(".invalid")
        && s.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn modeled_lab(base: &Db, changed: &Set<String>) -> bool {
    if base.len() != 3
        || base
            .iter()
            .any(|(k, o)| o.source != "baseline" || o.repeated || changed.contains(k))
    {
        return false;
    }
    let nominal = |k: &str| {
        matches!(base.get(k).and_then(body), Some([level, value])
            if level.word == "level" && value.word == "nominal")
    };
    nominal("sys provision ltm")
        && (nominal("sys provision apm") || nominal("sys provision asm"))
        && matches!(base.get("sys global-settings").and_then(body), Some([key, value])
            if key.word == "hostname" && hostname(value.word))
}

pub(super) fn common(name: &str) -> bool {
    name.strip_prefix("/Common/")
        .is_some_and(crate::isolated_recovery::partition)
}

// A relative object name elsewhere in the merge can denote the same path.
pub(super) fn absent(state: &Db, kind: &str, name: &str) -> bool {
    common(name)
        && !state.contains_key(&format!("{kind} {name}"))
        && !state.contains_key(&format!("{kind} {}", &name["/Common/".len()..]))
}

fn single_entry(items: &[Tok], kind: &str, state: &Db) -> bool {
    matches!(items, [name, group] if group.group.as_deref()==Some(&[]) && absent(state,kind,name.word))
}

fn missing_source(o: &Obj, state: &Db) -> Option<bool> {
    let [rules, list] = body(o)? else { return None };
    let [name, entry] = list.group.as_deref()? else {
        return None;
    };
    if rules.word != "rules" || !crate::isolated_recovery::partition(name.word) {
        return None;
    }
    let (fields, repeat) = parser::fields(entry.group.as_deref()?, o.source);
    if repeat
        || fields.len() != 3
        || fields.get("action")?.val() != Some("accept")
        || fields.get("ip-protocol")?.val() != Some("tcp")
    {
        return None;
    }
    let [lists, group] = fields.get("source")?.list()? else {
        return None;
    };
    let [addr] = group.group.as_deref()? else {
        return None;
    };
    Some(
        lists.word == "address-lists" && absent(state, "security firewall address-list", addr.word),
    )
}

fn listener(o: &Obj) -> bool {
    o.fields.len() == 2
        && o.fields
            .get("destination")
            .and_then(Field::val)
            .and_then(|s| s.strip_prefix("/Common/"))
            .and_then(|s| s.split_once(':'))
            .is_some_and(|(address, port)| {
                address.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| {
                    // The missing dependency is independent of the listener's
                    // unicast network. Do not infer wildcard or special routes.
                    !ip.is_multicast()
                        && !ip.is_unspecified()
                        && !ip.is_broadcast()
                        && !ip.is_loopback()
                        && !ip.is_link_local()
                        && (1..=223).contains(&ip.octets()[0])
                }) && port
                    .parse::<u16>()
                    .is_ok_and(|n| n > 0 && n.to_string() == port)
            })
}

fn observed(o: &Obj, code: &str, state: &Db, message: &str) -> bool {
    if o.source != "candidate" || o.repeated {
        return false;
    }
    if super::linked::failure(o, state, code, message)
        || super::limits::failure(o, state, code)
        || super::references::failure(o, state, code)
        || super::http_required::failure(o, state, code)
    {
        return true;
    }
    match (o.kind.as_str(), code) {
        ("ltm virtual", "UNRESOLVED") if common(&o.name) && listener(o) => {
            o.fields
                .get("pool")
                .and_then(Field::val)
                .is_some_and(|n| absent(state, "ltm pool", n))
                || matches!(o.fields.get("rules").and_then(Field::list),Some([rule]) if absent(state,"ltm rule",rule.word))
        }
        ("ltm profile client-ssl", "UNRESOLVED") if common(&o.name) && o.fields.len() == 1 => o
            .fields
            .get("defaults-from")
            .and_then(Field::val)
            .is_some_and(|n| {
                !checks::stock("ltm profile", n)
                    && !n.starts_with("/Common/clientssl-")
                    && !n.starts_with("/Common/f5-")
                    && absent(state, "ltm profile client-ssl", n)
            }),
        ("security firewall rule-list", "AFM_SOURCE_LIST") => {
            common(&o.name) && missing_source(o, state) == Some(true)
        }
        ("gtm wideip a", "WIDEIP_POOL_REFERENCE") => {
            o.name.strip_prefix("/Common/").is_some_and(hostname)
                && matches!(body(o),Some([pools,items]) if pools.word=="pools"
                    && items.group.as_deref().is_some_and(|v|single_entry(v,"gtm pool a",state)))
        }
        ("cm device-group", "DEVICE_GROUP_MEMBER") if common(&o.name) => {
            let Some(raw) = body(o) else {
                return false;
            };
            let (fields, repeat) = parser::fields(raw, o.source);
            !repeat
                && fields.len() == 2
                && fields.get("type").and_then(Field::val) == Some("sync-only")
                && fields
                    .get("devices")
                    .and_then(Field::list)
                    .is_some_and(|v| single_entry(v, "cm device", state))
        }
        // The corresponding findings are issued only on new declarations.
        ("sys url-db url-category", "URL_CATEGORY_DISPLAY_NAME") => {
            common(&o.name) && body(o) == Some(&[])
        }
        ("analytics global-settings", "AVR_OFFBOX_TARGET") => {
            o.name.is_empty()
                && matches!(body(o),Some([key,value]) if key.word=="offbox-protocol" && value.word=="tcp")
        }
        _ => false,
    }
}

pub(super) fn refine(out: &mut checks::Results, base: &Db, state: &Db, changed: &Set<String>) {
    if !modeled_lab(base, changed) {
        return;
    }
    for f in &mut out.issues {
        let Some(key) = f["object"].as_str() else {
            continue;
        };
        let Some(o) = state.get(key) else {
            continue;
        };
        if f["level"] != "REVIEW"
            || !changed.contains(key)
            || !observed(
                o,
                f["code"].as_str().unwrap_or_default(),
                state,
                f["message"].as_str().unwrap_or_default(),
            )
        {
            continue;
        }
        if o.kind == "ltm virtual"
            && f["code"] == "UNRESOLVED"
            && f["message"]
                .as_str()
                .is_some_and(|s| s.starts_with("Cannot resolve ltm pool "))
        {
            // The VEs agree about the rejection, including on renamed
            // services. Neither observed ID uniquely identifies this cause.
            f["f5_reference"] = json!({
                "observed_ids": ["01020036", "01020056"],
                "basis": "Observed on synthetic verify-merge cases. The diagnostic varied across appliances.",
                "target": "17.5.1.6", "build": "0.0.25", "mode": "merge"
            });
        }
        f["level"] = json!("FAIL");
        f["scope"] = json!("Modeled empty lab inventory only. Recheck with a full target export before applying this result to an existing installation.");
        out.fail = true;
    }
    if out.fail {
        return;
    }
    for f in &mut out.issues {
        let Some(key) = f["object"].as_str() else {
            continue;
        };
        let Some(o) = state.get(key) else {
            continue;
        };
        if f["level"] != "REVIEW" || !changed.contains(key) || o.source != "candidate" {
            continue;
        }
        let code = f["code"].as_str().unwrap_or_default();
        let message = f["message"].as_str().unwrap_or_default();
        let problem = if o.repeated {
            super::service::duplicate(o, code)
        } else {
            super::network::failure(o, state, code, message)
                .or_else(|| super::rules::failure(o, state, code, message))
                .or_else(|| super::security::failure(o, state, code, message))
                .or_else(|| super::service::failure(o, state, code, message))
        };
        if let Some((reason, advice)) = problem {
            if code != reason {
                f["prior_code"] = json!(code);
                f.as_object_mut().unwrap().remove("f5_reference");
            }
            f["code"] = json!(reason);
            f["level"] = json!("FAIL");
            f["message"] = json!(advice);
            f["scope"] = json!("Modeled empty lab inventory only. Check this rule against the target configuration and provisioning.");
            out.fail = true;
        }
    }
}
