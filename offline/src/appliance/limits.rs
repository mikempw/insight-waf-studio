//! Only tighten findings on complete, newly declared lab objects. A partial
//! export can hide inherited member settings, monitors and route domains.
use super::dependencies::{body, common};
use super::*;
use std::net::Ipv4Addr;

fn weighted(o: &Obj, state: &Db, node: bool) -> bool {
    let Some(members) = o.fields.get("members").and_then(Field::list) else {
        return false;
    };
    let mode = if node {
        "weighted-least-connections-node"
    } else {
        "weighted-least-connections-member"
    };
    if o.fields.get("load-balancing-mode").and_then(Field::val) != Some(mode) {
        return false;
    }
    let mut missing = false;
    for (member, attrs) in checks::pairs(members) {
        let Ok((name, port)) = checks::endpoint(member.word) else {
            return false;
        };
        let Some(target) = state.get(&format!("ltm node {name}")) else {
            return false;
        };
        if port == 0 || !common(name) || target.source != "candidate" || target.repeated {
            return false;
        }
        let (fields, repeated) = parser::fields(attrs.unwrap_or_default(), o.source);
        if repeated {
            return false;
        }
        let settings = if node { &target.fields } else { &fields };
        match settings.get("connection-limit") {
            None => missing = true,
            Some(f) => match f.val().and_then(|v| v.parse::<u32>().ok()) {
                Some(0) => missing = true,
                None => return false,
                _ => {}
            },
        }
    }
    missing
}

fn address_list(o: &Obj) -> bool {
    let Some([label, group]) = body(o) else {
        return false;
    };
    if label.word != "addresses" {
        return false;
    }
    let value = match group.group.as_deref() {
        Some([v]) => v,
        Some([v, options]) if options.group.as_deref() == Some(&[]) => v,
        _ => return false,
    };
    let (ip, mask) = value.word.split_once('/').unwrap_or((value.word, "32"));
    ip.parse::<Ipv4Addr>().is_ok()
        && mask
            .parse::<u8>()
            .is_ok_and(|m| m <= 33 && m.to_string() == mask)
}

pub(super) fn failure(o: &Obj, state: &Db, code: &str) -> bool {
    if !common(&o.name) {
        return false;
    }
    match (o.kind.as_str(), code) {
        ("ltm pool", "WEIGHTED_NODE_LIMIT" | "WEIGHTED_MEMBER_LIMIT") => {
            weighted(o, state, code == "WEIGHTED_NODE_LIMIT")
        }
        ("ltm node", "NODE_MEMBER_MONITOR") => matches!(
            o.fields.get("monitor").and_then(Field::val),
            Some("/Common/tcp" | "/Common/http" | "/Common/https")
        ),
        ("ltm snatpool", "SNAT_EMPTY") => o.fields.is_empty(),
        ("ltm snatpool", "UNKNOWN_RD") if o.fields.len() == 1 => {
            let Some([entry]) = o.fields.get("members").and_then(Field::list) else {
                return false;
            };
            entry.word.split_once('%').is_some_and(|(ip, id)| {
                ip.parse::<Ipv4Addr>().is_ok()
                    && id
                        .parse::<u16>()
                        .is_ok_and(|n| n > 0 && n.to_string() == id)
            }) && !state.values().any(|v| v.kind == "net route-domain")
        }
        // The list format results are specific to the two non-AFM lab profiles.
        ("security firewall address-list", "AFM_LIST_FORMAT") => {
            !state.contains_key("sys provision afm") && address_list(o)
        }
        ("security firewall port-list", "AFM_PORT_LIST_FORMAT") => {
            !state.contains_key("sys provision afm")
                && crate::firewall::diagnostic_ports(o)
                && matches!(body(o), Some([_,list]) if list.group.as_deref().is_some_and(|v|checks::pairs(v).count()==1))
        }
        _ => false,
    }
}
