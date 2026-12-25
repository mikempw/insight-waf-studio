//! Declaration-only AFM subset. No inference about packet disposition.
use super::{ADDRESSES, POLICY, RULES};
use crate::parser::{Db, Field, Obj};

pub(super) fn identifier(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && !matches!(s, "all" | "none" | "default")
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

fn protocol<'a>(o: &'a Obj, state: &'a Db) -> Option<&'a str> {
    if !matches!(o.kind.as_str(), POLICY | RULES)
        || o.source != "candidate"
        || !o.name.strip_prefix("/Common/").is_some_and(identifier)
        || o.repeated
    {
        return None;
    }
    let [rules, list] = o.fields.get("<body>")?.args.as_slice() else {
        return None;
    };
    if rules.word != "rules" {
        return None;
    }
    // RC35 permuted disjoint protocols only. Two rules on the same
    // protocol could shadow one another and still need a separate review.
    if let [a, first, b, second] = list.group.as_deref()? {
        if a.word == b.word || !identifier(a.word) || !identifier(b.word) {
            return None;
        }
        let action = |item: &crate::parser::Tok| {
            let [k, v, p, proto] = item.group.as_deref()? else {
                return None;
            };
            if k.word != "action" || p.word != "ip-protocol" {
                return None;
            }
            Some((
                v.word == "accept",
                v.word == "drop",
                proto.word == "tcp",
                proto.word == "udp",
            ))
        };
        return match (action(first)?, action(second)?) {
            ((true, _, true, _), (_, true, _, true)) | ((_, true, _, true), (true, _, true, _)) => {
                Some("tcp")
            }
            ((true, _, _, true), (_, true, true, _)) | ((_, true, true, _), (true, _, _, true)) => {
                Some("udp")
            }
            _ => None,
        };
    }
    let [name, block] = list.group.as_deref()? else {
        return None;
    };
    if !identifier(name.word) {
        return None;
    }
    let args = block.group.as_deref()?;
    if args.iter().any(|v| v.group.is_some()) {
        return None;
    }
    match args {
        [a, action, p, proto]
            if a.word == "action"
                && matches!(action.word, "accept" | "drop")
                && p.word == "ip-protocol"
                && matches!(proto.word, "tcp" | "udp" | "icmp") =>
        {
            Some(proto.word)
        }
        [k, reference] if o.kind == POLICY && k.word == "rule-list" => {
            let dep = state.get(&format!("{RULES} {}", reference.word))?;
            if dep.kind != RULES || dep.line >= o.line {
                return None;
            }
            protocol(dep, state)
        }
        _ => None,
    }
}

pub(crate) fn supported(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    release == Some([17, 5, 1, 6])
        && super::command_kind(&o.kind)
        && super::provisioned(state)
        && (o.afm_created
            || protocol(o, state).is_some()
            || super::literal::supported(o, state)
            || (o.source == "candidate" && matches!(o.kind.as_str(), POLICY | RULES)
                && super::service_risk(state, release).is_some())
            || (o.source == "candidate"
                && matches!(o.kind.as_str(), POLICY | RULES)
                && super::detached(state, release)))
}

pub(crate) fn attachment(o: &Obj, name: &str, state: &Db, release: Option<[u32; 4]>) -> bool {
    let Some(policy) = state.get(&format!("{POLICY} {name}")) else {
        return false;
    };
    if o.kind == "ltm virtual" && o.source == "candidate"
        && super::service_risk(state, release).is_some() {
        return true;
    }
    let listener_protocol = o.fields.get("ip-protocol").and_then(Field::val);
    o.source == "candidate"
        && (policy.afm_created || policy.line < o.line)
        && supported(policy, state, release)
        && (o.fields.contains_key("fw-enforced-policy") ^ o.fields.contains_key("fw-staged-policy"))
        && matches!(listener_protocol, Some("tcp" | "udp"))
        && if policy.afm_created {
            listener_protocol == Some("tcp")
        } else {
            protocol(policy, state) == listener_protocol || super::literal::supported(policy, state)
        }
}

pub(crate) fn still_referenced(kind: &str, name: &str, state: &Db) -> bool {
    match kind {
        POLICY => state.values().any(|o| {
            o.kind == "ltm virtual"
                && ["fw-enforced-policy", "fw-staged-policy"]
                    .iter()
                    .any(|k| o.fields.get(k).and_then(Field::val).is_some_and(|value| {
                        // A held short or quoted attachment can still point to
                        // this policy. Do not certify a dependency-first delete.
                        let value = value.trim_matches('"');
                        value == name || (!value.contains('/') && name.strip_prefix("/Common/") == Some(value))
                    }))
        }),
        super::PORTS => super::ports::referenced(state, name),
        ADDRESSES => state.values().any(|o| {
            matches!(o.kind.as_str(), POLICY | RULES) && o.fields.get("<body>").is_some_and(|body| {
                fn mentions(tokens: &[crate::parser::Tok], name: &str) -> bool {
                    tokens.iter().any(|t| match &t.group {
                        Some(list) => mentions(list, name),
                        None => t.word.trim_matches('"') == name,
                    })
                }
                mentions(&body.args, name)
            })
        }),
        RULES => state.values().any(|o| {
            o.kind == POLICY
                && o.fields.get("<body>").is_some_and(|body| {
                    let [_, list] = body.args.as_slice() else {
                        return false;
                    };
                    list.group
                        .iter()
                        .flatten()
                        .any(|item| item.group.iter().flatten().any(|t| t.word == name))
                })
        }),
        _ => false,
    }
}
