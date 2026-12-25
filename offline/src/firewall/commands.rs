//! Parse only literal, creation-only firewall commands for a new ACL.
//! Normalize add/place-after syntax for the existing dependency and flow
//! readers. No general TMSH syntax is accepted inside a group.
use super::{bounded::identifier, ADDRESSES, POLICY, RULES};
use crate::parser::{Db, Field, Obj, Tok};

type Issue = (&'static str, &'static str);
const SYNTAX: Issue = (
    "AFM_COMMAND_SCOPE",
    "Use one explicit /Common name and either one IPv4 address or one ordered AFM rule.",
);
const ADDRESS: Issue = (
    "AFM_ADDRESS_REFERENCE",
    "Create the referenced AFM address list before the rule list in this batch.",
);
const RULE_LIST: Issue = (
    "AFM_RULE_REFERENCE",
    "Create the referenced AFM rule list before the policy in this batch.",
);

pub(crate) fn command_kind(kind: &str) -> bool {
    matches!(kind, ADDRESSES | RULES | POLICY)
}

pub(crate) fn provisioned(db: &Db) -> bool {
    db.get("sys provision afm").is_some_and(|p| {
        p.source != "candidate"
            && p.fields.get("<body>").is_some_and(
                |f| matches!(f.args.as_slice(),[k,v] if k.word=="level" && v.word=="nominal"),
            )
    })
}

fn path(name: &str) -> bool {
    name.strip_prefix("/Common/").is_some_and(identifier)
}

fn address(item: &Tok) -> Result<(), Issue> {
    let ip = item
        .word
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| SYNTAX)?;
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Err(SYNTAX);
    }
    Ok(())
}

fn reference(db: &Db, kind: &str, name: &str, err: Issue) -> Result<(), Issue> {
    if !path(name) {
        return Err(SYNTAX);
    }
    if !db
        .get(&format!("{kind} {name}"))
        .is_some_and(|o| o.afm_created)
    {
        return Err(err);
    }
    Ok(())
}

fn group<'a>(token: &Tok<'a>, children: Vec<Tok<'a>>) -> Tok<'a> {
    Tok {
        word: "",
        line: token.line,
        group: Some(children),
    }
}

fn rule<'a>(db: &Db, kind: &str, token: &Tok<'a>) -> Result<Tok<'a>, Issue> {
    let Some([position, last, rest @ ..]) = token.group.as_deref() else {
        return Err(SYNTAX);
    };
    if (position.word, last.word) != ("place-after", "last") {
        return Err(SYNTAX);
    }
    if let [key, target] = rest {
        if kind != POLICY || key.word != "rule-list" {
            return Err(SYNTAX);
        }
        reference(db, RULES, target.word, RULE_LIST)?;
        return Ok(group(token, rest.to_vec()));
    }
    // The unfiltered control is one rule-list entry, never an assumed
    // fallback when the source selector is malformed or incomplete.
    if let [a, v, p, t] = rest {
        if kind == RULES
            && (a.word, v.word, p.word, t.word) == ("action", "accept", "ip-protocol", "tcp")
        {
            return Ok(group(token, rest.to_vec()));
        }
        return Err(SYNTAX);
    }
    let [action, value, proto, tcp, source, filter] = rest else {
        return Err(SYNTAX);
    };
    if (action.word, proto.word, tcp.word, source.word)
        != ("action", "ip-protocol", "tcp", "source")
        || !matches!(value.word, "accept" | "drop" | "accept-decisively")
    {
        return Err(SYNTAX);
    }
    let Some([lists, add, names]) = filter.group.as_deref() else {
        return Err(SYNTAX);
    };
    if add.word != "add" {
        return Err(SYNTAX);
    }
    let Some([target]) = names.group.as_deref() else {
        return Err(SYNTAX);
    };
    match lists.word {
        "address-lists" if kind == RULES => reference(db, ADDRESSES, target.word, ADDRESS)?,
        "addresses" if value.word == "accept" => address(target)?,
        _ => return Err(SYNTAX),
    }
    let mut args = rest[..5].to_vec();
    args.push(group(filter, vec![lists.clone(), names.clone()]));
    Ok(group(token, args))
}

pub(crate) fn create<'a>(
    obj: &mut Obj<'a>,
    db: &Db,
    raw: &str,
    args: &[Tok<'a>],
) -> Result<(), Issue> {
    let [key, add, body] = args else {
        return Err(SYNTAX);
    };
    if obj.source != "candidate" || !path(raw) || add.word != "add" || !obj.fields.is_empty() {
        return Err(SYNTAX);
    }
    let list = body.group.as_deref().ok_or(SYNTAX)?;
    let value = match (obj.kind.as_str(), key.word, list) {
        (ADDRESSES, "addresses", [item]) => {
            address(item)?;
            body.clone()
        }
        (RULES | POLICY, "rules", [name, entry]) if identifier(name.word) => {
            group(body, vec![name.clone(), rule(db, &obj.kind, entry)?])
        }
        _ => return Err(SYNTAX),
    };
    obj.fields.insert(
        "<body>",
        Field {
            source: obj.source,
            line: key.line,
            args: vec![key.clone(), value],
            monitor_syntax: None,
        },
    );
    obj.afm_created = true;
    Ok(())
}
