//! Recognizing a port selector does not certify its syntax, native
//! availability or object lifecycle. Only a structural inverse is allowed.
use super::{bounded::identifier, POLICY, PORTS, RULES};
use crate::{
    checks::pairs,
    parser::{Db, Obj, Tok},
};

pub(crate) fn port_range(text: &str) -> Option<(u16, u16)> {
    fn number(word: &str) -> Option<u16> {
        if word.starts_with('0') || !word.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        word.parse().ok()
    }
    let (left, right) = text.split_once('-').unwrap_or((text, text));
    let (a, b) = (number(left)?, number(right)?);
    (a <= b).then_some((a, b))
}

pub(crate) fn diagnostic_ports(o: &Obj) -> bool {
    if o.kind != PORTS
        || o.source != "candidate"
        || o.repeated
        || !o.name.strip_prefix("/Common/").is_some_and(identifier)
    {
        return false;
    }
    let Some([key, body]) = o.fields.get("<body>").map(|f| f.args.as_slice()) else {
        return false;
    };
    key.word == "ports"
        && body.group.as_deref().is_some_and(|items| {
            !items.is_empty()
                && items.len() <= 1024
                && pairs(items).all(|(token, opts)| {
                    port_range(token.word).is_some() && opts.is_none_or(<[_]>::is_empty)
                })
        })
}

pub(super) fn referenced(state: &Db, name: &str) -> bool {
    // Preserve the safety hold even for ambiguous, repeated and quoted
    // references that are outside the trace grammar. Never treat a rule
    // label or address-list of the same name as a port reference.
    fn mentions(items: &[Tok], name: &str) -> bool {
        items.iter().enumerate().any(|(i, token)| {
            if token.word == "port-lists" {
                if let Some(names) = items.get(i + 1).and_then(|t| t.group.as_deref()) {
                    if names.iter().any(|item| {
                        let raw = item.word.trim_matches('"');
                        raw == name || name.strip_prefix("/Common/") == Some(raw)
                    }) {
                        return true;
                    }
                }
            }
            token
                .group
                .as_deref()
                .is_some_and(|group| mentions(group, name))
        })
    }
    state.values().any(|o| {
        matches!(o.kind.as_str(), POLICY | RULES | PORTS)
            && !(o.kind == PORTS && o.name == name)
            && o.fields
                .get("<body>")
                .is_some_and(|f| mentions(&f.args, name))
    })
}
