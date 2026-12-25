//! SNI recovery only removes newly created TLS profiles. Never serialize
//! key material or infer how to undo edits to existing SSL settings.
use crate::{
    checks,
    parser::{Db, Field, Obj},
    Set,
};

mod traffic;
pub(crate) use traffic::hazard;

const CLIENT: &str = "ltm profile client-ssl";
const SERVER: &str = "ltm profile server-ssl";

fn stock(kind: &str) -> Option<&'static str> {
    match kind {
        CLIENT => Some("/Common/clientssl"),
        SERVER => Some("/Common/serverssl"),
        _ => None,
    }
}
pub(crate) fn name_supported(value: &str) -> bool {
    if value == "none" {
        return true;
    }
    let host = value.strip_prefix("*.").unwrap_or(value);
    value.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// Only identify malformed forms in the measured ASCII hostname grammar.
// Other character sets, quoted syntax and untested lengths stay on review.
pub(crate) fn name_problem(value: &str) -> Option<&'static str> {
    if value.len() > 253
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_*".contains(&b))
    {
        return None;
    }
    let host = value.strip_prefix("*.").unwrap_or(value);
    if host.ends_with('.') {
        Some("Remove the trailing dot from the SSL server name.")
    } else if host.contains("..") {
        Some("Remove empty labels between dots in the SSL server name.")
    } else if host.contains('_') {
        Some("Replace underscores with valid hostname characters in the SSL server name.")
    } else if host.starts_with('-') {
        Some("Start the SSL server name with a letter or digit instead of a hyphen.")
    } else if host.contains('*') && host.contains('.') {
        Some("Use a wildcard only as the entire leftmost label of the SSL server name.")
    } else {
        None
    }
}

// A listener's profiles collection uses names, not typed object keys. Do
// not count a colliding name on both sides or infer a reversible binding.
pub(crate) fn ambiguous(state: &Db, name: &str) -> bool {
    let client = state.contains_key(&format!("{CLIENT} {name}"));
    let server = state.contains_key(&format!("{SERVER} {name}"));
    (client && server)
        || (client || server)
            && (checks::stock("ltm profile", name)
                || matches!(
                    name,
                    "/Common/fasthttp"
                        | "/Common/dns"
                        | "/Common/clientssl-insecure-compatible"
                        | "/Common/serverssl-insecure-compatible"
                )
                || ["http", "tcp", "http2", "dns"]
                    .iter()
                    .any(|other| state.contains_key(&format!("ltm profile {other} {name}"))))
}

// Calibrated only for new declarations on 17.5.1.6. A TMSH transaction
// using this inheritance pattern was accepted. Do not infer the same
// behavior for partial edits or unrelated profiles on existing listeners.
pub(crate) fn merge_bindings(
    result: &mut checks::Results,
    base: &Db,
    state: &Db,
    changed: &Set<String>,
) {
    for key in changed {
        let Some(v) = state.get(key) else { continue };
        if v.kind != "ltm virtual"
            || base.contains_key(key)
            || v.fields.get("ip-protocol").and_then(Field::val) != Some("tcp")
        {
            continue;
        }
        let Some(list) = v.fields.get("profiles").and_then(Field::list) else {
            continue;
        };
        let mut clients = checks::pairs(list).filter_map(|(t, _)| {
            let key = format!("{CLIENT} {}", t.word);
            state.get(&key).map(|p| (key, p))
        });
        let (Some((ka, a)), Some((kb, b)), None) = (clients.next(), clients.next(), clients.next())
        else {
            continue;
        };
        if ka == kb
            || base.contains_key(&ka)
            || base.contains_key(&kb)
            || ![a, b].iter().all(|o| {
                literal_profile(o)
                    && o.fields
                        .get("server-name")
                        .and_then(Field::val)
                        .is_some_and(|n| n != "none")
            })
        {
            continue;
        }
        let Some(parent) = a.fields.get("defaults-from").and_then(Field::val) else {
            continue;
        };
        if b.fields.get("defaults-from").and_then(Field::val) != Some(parent) {
            continue;
        }
        let parent_key = format!("{CLIENT} {parent}");
        let Some(p) = state.get(&parent_key) else {
            continue;
        };
        if base.contains_key(&parent_key)
            || !literal_profile(p)
            || p.fields.get("defaults-from").and_then(Field::val) != stock(CLIENT)
            || p.fields.get("sni-default").and_then(Field::val) != Some("true")
            || !p.fields.contains_key("sni-require")
        {
            continue;
        }
        let inherits = |o: &Obj| {
            !o.fields.contains_key("sni-default") && !o.fields.contains_key("sni-require")
        };
        let optional = |o: &Obj| {
            ["sni-default", "sni-require"]
                .iter()
                .all(|k| o.fields.get(*k).and_then(Field::val) == Some("false"))
        };
        if !(inherits(a) && optional(b) || inherits(b) && optional(a)) {
            continue;
        }
        // The parser keeps line numbers, not column ordering. When either
        // child shares a line with the parent or they straddle the parent,
        // the observed late-parent rejection cannot be assumed.
        if p.line < a.line.min(b.line) {
            continue;
        }
        if p.line <= a.line.max(b.line) {
            result.issue(
                &parent_key,p.source,p.line,"SNI_ORDER_REVIEW",
                "Put the Client SSL parent on its own line before both child profiles. The current order is outside the measured cases.",
                false,
            );
            continue;
        }
        result.issue(
            &parent_key, p.source, p.line, "SNI_CLIENT_INHERITANCE",
            "This Client SSL parent follows both children. Declare it before them, preserving the SNI flags, and verify the merge again.",
            true,
        );
    }
}

fn literal_profile(obj: &Obj) -> bool {
    !obj.repeated
        && obj.name.strip_prefix("/Common/").is_some_and(|id| {
            !matches!(id, "" | "." | "..")
                && id.len() <= 128
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        })
        && obj.fields.iter().all(|(key, f)| match (*key, f.val()) {
            ("defaults-from", Some(name)) => checks::absolute(name),
            ("server-name", Some(value)) => name_supported(value),
            ("sni-default" | "sni-require", Some("true" | "false")) => true,
            // The root can be the same dedicated HTTP/2 profile supported
            // for standalone deletion. This never recreates or edits SSL.
            ("renegotiation", Some("disabled")) => {
                obj.kind == CLIENT
                    && obj.fields.len() == 2
                    && obj.fields.get("defaults-from").and_then(Field::val) == stock(CLIENT)
            }
            _ => false,
        })
}

pub(crate) fn required_default(obj: &Obj) -> bool {
    literal_profile(obj)
        && obj.fields.get("defaults-from").and_then(Field::val) == stock(&obj.kind)
        && ["sni-require", "sni-default"]
            .iter()
            .all(|k| obj.fields.get(*k).and_then(Field::val) == Some("true"))
}

// A service can have several profiles and shared parent chains. Each chain
// must end at the corresponding built-in and have one unambiguous type.
fn chain<'a>(state: &'a Db, first: &str, kind: &str) -> Option<Vec<&'a str>> {
    let root = stock(kind)?;
    let mut next = first;
    let mut names = Vec::new();
    for _ in 0..=64 {
        if next.len() > 136 || ambiguous(state, next) {
            return None;
        }
        if next == root {
            return Some(names);
        }
        let (key, obj) = state.get_key_value(&format!("{kind} {next}"))?;
        if !literal_profile(obj) || names.contains(&key.as_str()) {
            return None;
        }
        names.push(key.as_str());
        next = obj.fields.get("defaults-from")?.val()?;
    }
    None
}

pub(crate) fn removable<'a>(
    base: &Db,
    state: &'a Db,
    keys: &[String],
    release: Option<[u32; 4]>,
) -> Set<&'a str> {
    let mut removable = Set::new();
    if release != Some([17, 5, 1, 6])
        || !keys.iter().any(|key| {
            key.starts_with("ltm profile client-ssl ") || key.starts_with("ltm profile server-ssl ")
        })
    {
        return removable;
    }
    // A detached profile is removable only in a complete new service.
    if base.len() == 3 && hazard(state, release) == Some("SNI_DETACHED") {
        for (key, o) in state {
            if matches!(o.kind.as_str(), CLIENT | SERVER) && !base.contains_key(key) {
                removable.insert(key.as_str());
            }
        }
    }
    let mut roots = Set::new();
    let mut seen = Set::new();
    for key in keys {
        let Some(v) = state
            .get(key)
            .filter(|o| o.kind == "ltm virtual" && o.source == "candidate")
        else {
            continue;
        };
        let Some(list) = v.fields.get("profiles").and_then(Field::list) else {
            continue;
        };
        for (token, _) in checks::pairs(list) {
            if !seen.insert(token.word) {
                continue;
            }
            for side in [CLIENT, SERVER] {
                let Some(names) = chain(state, token.word, side) else {
                    continue;
                };
                for name in names {
                    if !base.contains_key(name) {
                        let profile = &state[name];
                        if profile.fields.contains_key("sni-default")
                            || profile.fields.contains_key("sni-require")
                        {
                            roots.insert(side);
                        }
                        removable.insert(name);
                    }
                }
            }
        }
    }
    // A second new optional named default may intentionally be left detached.
    // It is removable only with a new attached sibling of the same type.
    for key in keys {
        let Some((name, o)) = state.get_key_value(key) else {
            continue;
        };
        if !base.contains_key(key)
            && roots.contains(o.kind.as_str())
            && literal_profile(o)
            && !ambiguous(state, &o.name)
            && o.fields.get("sni-require").and_then(Field::val) != Some("true")
            && o.fields.get("defaults-from").and_then(Field::val) == stock(&o.kind)
            && o.fields.get("sni-default").and_then(Field::val) == Some("true")
            && o.fields.contains_key("server-name")
        {
            removable.insert(name);
        }
    }
    removable
}
