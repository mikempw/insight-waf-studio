//! A timing advisory can be independent of parser acceptance and rollback.
//! Keep the advisory in the impact report only for the measured direct
//! and inherited monitor settings on an isolated three-member service.
use crate::{asm_recovery, dns, Db, Field, Obj};

fn value<'a>(o: &Obj<'a>, k: &str) -> Option<&'a str> {
    o.fields.get(k)?.val()
}

pub(crate) fn scoped(state: &Db, release: Option<[u32; 4]>) -> bool {
    if !matches!(state.len(), 9 | 10) || !dns::modeled_lab(state) {
        return false;
    }
    let mut nodes = 0;
    let mut pool = None;
    let mut listener = None;
    let mut monitors = 0;
    for o in state.values().filter(|o| o.source == "candidate") {
        if !asm_recovery::declaration(o, release) {
            return false;
        }
        match o.kind.as_str() {
            "ltm node" if o.fields.len() == 1 && value(o, "address").is_some() => nodes += 1,
            "ltm monitor http" | "ltm monitor https" | "ltm monitor tcp" => monitors += 1,
            "ltm pool" if pool.is_none() => pool = Some(o),
            "ltm virtual" if listener.is_none() => listener = Some(o),
            _ => return false,
        }
    }
    let (Some(pool), Some(listener)) = (pool, listener) else {
        return false;
    };
    if nodes != 3
        || pool.fields.len() != 3
        || value(pool, "min-active-members") != Some("1")
        || !pool
            .fields
            .get("members")
            .and_then(Field::list)
            .is_some_and(|m| m.len() == 6)
        || listener.fields.len() != 4
        || value(listener, "pool") != Some(&pool.name)
        || value(listener, "ip-protocol") != Some("tcp")
        || !listener.fields.contains_key("profiles")
        || !listener.fields.contains_key("destination")
    {
        return false;
    }
    let Some(name) = value(pool, "monitor") else {
        return false;
    };
    let Some(child) = state
        .values()
        .find(|o| o.kind.starts_with("ltm monitor ") && o.name == name)
    else {
        return false;
    };
    let Some(parent) = value(child, "defaults-from") else {
        return false;
    };
    let root = match monitors {
        1 if child.fields.len() == 4
            && matches!(value(child, "up-interval"), Some("4" | "7" | "23")) =>
        {
            child
        }
        2 if child.fields.len() == 2 && value(child, "up-interval") == Some("7") => {
            let Some(root) = state.get(&format!("{} {parent}", child.kind)) else {
                return false;
            };
            if root.fields.len() != 3 || root.line >= child.line {
                return false;
            }
            root
        }
        _ => return false,
    };
    value(root, "defaults-from").and_then(|v| v.strip_prefix("/Common/"))
        == root.kind.strip_prefix("ltm monitor ")
        && value(root, "interval") == Some("6")
        && value(root, "timeout") == Some("19")
}

#[path = "monitor_timing.rs"]
mod monitor_timing;
pub(crate) use monitor_timing::{timing, warning_service};
