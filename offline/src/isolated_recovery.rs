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

// Extended rehearsals use the same empty lab plus explicit nominal
// provisioning. Never count a proposal as evidence of a module being present.
// A device export with additional objects is not an isolated namespace.
fn provisioned_lab(state: &Db) -> bool {
    let mut candidates = 0;
    for o in state.values() {
        if o.repeated {
            return false;
        }
        match o.source {
            "baseline" if o.kind == "sys global-settings" => {
                if !o.fields.get("<body>").is_some_and(|f| {
                    matches!(f.args.as_slice(), [k, v] if k.word == "hostname"
                        && v.word == "lab.example.invalid" && k.group.is_none() && v.group.is_none())
                }) {
                    return false;
                }
            }
            "baseline" if o.kind == "sys provision" => {
                if !matches!(o.name.as_str(),
                    "ltm" | "apm" | "asm" | "afm" | "gtm" | "avr" | "cgnat" |
                    "dos" | "fps" | "pem" | "urldb" | "swg")
                    || !o.fields.get("<body>").is_some_and(|f| {
                        matches!(f.args.as_slice(), [k, v] if k.word == "level"
                            && v.word == "nominal" && k.group.is_none() && v.group.is_none())
                    })
                {
                    return false;
                }
            }
            "candidate" if !matches!(o.kind.as_str(), "sys provision" | "sys global-settings") => {
                candidates += 1;
            }
            _ => return false,
        }
    }
    (1..=4).contains(&candidates)
        && state.len() - candidates >= 4
        && state.contains_key("sys global-settings")
        && state.contains_key("sys provision ltm")
        && (state.contains_key("sys provision asm") || state.contains_key("sys provision apm"))
}

// In an empty modeled lab, compose at most four independently checked
// declarations. Names must remain disjoint. Each neighbor still needs its
// own coverage checks, dependency validation and verified inverse.
pub(super) fn detached(object: &Obj, state: &Db) -> bool {
    if !(4..=19).contains(&state.len()) {
        return false;
    }
    let extended = provisioned_lab(state);
    if !extended && !crate::sslo::detached_lab(state) && (state.len() > 7 || !crate::dns::modeled_lab(state)) {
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
            "apm url-filter" => extended || crate::extra_recovery::visible_filter(other, state),
            "ltm profile analytics" | "ltm lsn-pool" | "pem policy" | "security anti-fraud profile"
            | "security firewall rule-list" | "gtm datacenter" => extended,
            k => kind(k),
        };
        if !safe || (other.kind != "auth partition" && !other.name.starts_with("/Common/")) {
            return false;
        }
    }
    true
}
