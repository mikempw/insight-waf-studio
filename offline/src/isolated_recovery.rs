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
        || state.len() != 4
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
    // Only an isolated lab baseline with explicit matching provisioning.
    let lab = state.get("sys global-settings").is_some_and(|s| {
        s.source == "baseline" && s.fields.get("<body>").is_some_and(|b| {
            matches!(b.args.as_slice(), [key, value] if key.word == "hostname" && value.word.ends_with(".invalid"))
        })
    });
    fresh
        && lab
        && ["sys provision asm", "sys provision ltm"]
            .iter()
            .all(|key| {
                state.get(*key).is_some_and(|s| {
                    s.source == "baseline" && s.fields.get("<body>").is_some_and(|b| {
                matches!(b.args.as_slice(), [k, v] if k.word == "level" && v.word == "nominal")
            })
                })
            })
}
