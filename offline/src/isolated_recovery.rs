//! RC46 observed removal of three standalone empty declarations.
//! Require a fresh isolated namespace. No membership, sync, role, template
//! expansion, or mutation of an existing object is modeled here.
use crate::{Db, Obj};

pub(crate) fn kind(k: &str) -> bool {
    matches!(
        k,
        "auth partition" | "cm device-group" | "sys application service"
    )
}
pub(crate) fn partition(name: &str) -> bool {
    name.len() <= 63
        && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        && !matches!(
            name.to_ascii_lowercase().as_str(),
            "common"
                | "all"
                | "none"
                | "default"
                | "root"
                | "recursive"
                | "glob"
                | "regex"
                | "shared"
                | "system"
                | "datagroup"
        )
}
pub(crate) fn supported(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    if !kind(&o.kind)
        || release != Some([17, 5, 1, 6])
        || o.source != "candidate"
        || o.repeated
        || !detached(o, state)
    {
        return false;
    }
    let Some(body) = o.fields.get("<body>") else {
        return false;
    };
    let [k, v] = body.args.as_slice() else {
        return false;
    };
    if k.group.is_some() || v.group.is_some() {
        return false;
    }
    let common = o.name.strip_prefix("/Common/").is_some_and(partition);
    let fresh = match o.kind.as_str() {
        "auth partition" => {
            partition(&o.name)
                && k.word == "description"
                && v.word.len() <= 63
                && !v.word.is_empty()
                && v.word
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        }
        "cm device-group" => common && k.word == "type" && v.word == "sync-only",
        "sys application service" => common && k.word == "template" && v.word == "none",
        _ => false,
    };
    fresh
}

// In an empty modeled lab, compose up to three independent declarations or
// services. Never infer isolation from a partial export. Names must remain
// disjoint, and every neighbor is subject to its own validation and inverse.
pub(super) fn detached(object: &Obj, state: &Db) -> bool {
    if !(4..=7).contains(&state.len()) || !crate::dns::modeled_lab(state) {
        return false;
    }
    let short = object.name.strip_prefix("/Common/").unwrap_or(&object.name);
    if !partition(short) {
        return false;
    }
    let mut kinds = std::collections::BTreeSet::new();
    for other in state.values().filter(|o| o.source == "candidate") {
        if !kinds.insert(other.kind.as_str()) {
            return false;
        }
        if std::ptr::eq(other, object) {
            continue;
        }
        let name = other.name.strip_prefix("/Common/").unwrap_or(&other.name);
        if !partition(name) || name.eq_ignore_ascii_case(short)
            || other.fields.values().any(|f| crate::extra_recovery::references(&f.args, &object.name))
        {
            return false;
        }
        // No partition residents, template expansion, failover relationships,
        // security attachments or inherited settings from a new object.
        let safe = match other.kind.as_str() {
            "ltm pool" | "asm policy" => other.fields.is_empty(),
            "ltm virtual" => other.fields.len() == 2
                && other.fields.contains_key("destination")
                && other.fields.get("pool").and_then(crate::Field::val)
                    .is_some_and(|pool| pool.starts_with("/Common/")),
            "ltm rule" => other.return_only_rule,
            "ltm profile client-ssl" => other.fields.len() == 1
                && other.fields.get("defaults-from").and_then(crate::Field::val) == Some("/Common/clientssl"),
            "net vlan" => other.fields.len() == 1 && other.fields.contains_key("tag"),
            "security dos profile" | "sys url-db url-category" => true,
            k => kind(k),
        };
        if !safe || (other.kind != "auth partition" && !other.name.starts_with("/Common/")) {
            return false;
        }
    }
    true
}
