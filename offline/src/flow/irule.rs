//! Inspect four whole-stanza literal forms, without invoking Tcl or
//! interpreting arbitrary command sequences, expressions or substitutions.
use super::*;
use crate::dns::recovery::name;

const SCOPE: &str = "Check one complete, literal pool-selection rule. Dynamic Tcl, additional commands, multiple rules and competing policies need independent review.";
const PROFILES:&str="Use an explicit TCP listener. HTTP_REQUEST needs a two-sided HTTP profile. Check client-side TLS separately before assuming HTTP content is available.";
const POOL:&str="Resolve the literal target pool, any default pool, members, node addresses and monitors before comparing routes.";

enum Condition<'a> {
    Always,
    Path(&'a str),
    Host(&'a str),
}
struct Route<'a> {
    event: &'static str,
    condition: Condition<'a>,
    target: &'a str,
}

pub(crate) fn literal_irule_pool<'a>(o: &Obj<'a>) -> Option<&'a str> {
    declaration(o).map(|route| route.target)
}

fn declaration<'a>(o: &Obj<'a>) -> Option<Route<'a>> {
    if o.repeated || !name(&o.name) {
        return None;
    }
    let stanza = o.rule_stanza?;
    if stanza.len() > 1024 {
        return None;
    }
    let body = stanza
        .strip_prefix("ltm rule ")?
        .strip_prefix(&o.name)?
        .strip_prefix(" {\n    when ")?
        .strip_suffix(" }\n}")?;
    let (event, command) = body.split_once(" { ")?;
    let event = match event {
        "HTTP_REQUEST" => "HTTP_REQUEST",
        "CLIENT_ACCEPTED" => "CLIENT_ACCEPTED",
        _ => return None,
    };
    let (condition, target) = if let Some(pool) = command.strip_prefix("pool ") {
        (Condition::Always, pool)
    } else {
        if event != "HTTP_REQUEST" {
            return None;
        }
        let (expr, pool) = command
            .strip_prefix("if { ")?
            .strip_suffix(" }")?
            .split_once(" } { pool ")?;
        let literal = expr.strip_suffix('"')?;
        let cond = if let Some(path) = literal.strip_prefix("[HTTP::path] starts_with \"") {
            if !path.starts_with('/')
                || path.len() > 512
                || path.contains("//")
                || path.split('/').any(|v| matches!(v, "." | ".."))
                || !path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
            {
                return None;
            }
            Condition::Path(path)
        } else {
            let host = literal.strip_prefix("[HTTP::host] eq \"")?;
            if !sni::literal(host) {
                return None;
            }
            Condition::Host(host)
        };
        (cond, pool)
    };
    name(target).then_some(Route {
        event,
        condition,
        target,
    })
}

// Dependency-only scan of literal pool references. A positive result blocks
// premature removal, but never authorizes route selection or recovery.
pub(crate) fn references_pool(body: &[Tok], name: &str) -> bool {
    body.windows(2).any(|w| {
        let cmd = w[0].word.trim_start_matches(['[', ';']);
        let value = match w[1].group.as_deref() {
            Some([x]) => x.word,
            _ => w[1].word,
        };
        let to = value.trim_end_matches([']', ';']).trim_matches('"');
        matches!(cmd, "pool" | "active_members" | "members")
            && (to == name || !to.contains('/') && name.strip_prefix("/Common/") == Some(to))
    }) || body
        .iter()
        .any(|t| t.group.as_deref().is_some_and(|g| references_pool(g, name)))
}

fn simple_pool(db: &Db, pool: &str) -> bool {
    if !name(pool) {
        return false;
    }
    let Some(p) = db.get(&format!("ltm pool {pool}")) else {
        return false;
    };
    if p.repeated
        || p.fields
            .keys()
            .any(|k| !matches!(*k, "members" | "monitor" | "min-active-members"))
        || p.fields.get("monitor").is_some_and(|f| {
            !matches!(
                f.val(),
                Some("/Common/http" | "/Common/tcp" | "/Common/https" | "none")
            )
        })
        || priority::pool_issue(p).is_some()
    {
        return false;
    }
    let items = list(p, "members");
    if items.is_empty() || items.len() > 256 {
        return false;
    }
    let mut seen = Set::new();
    for (member, opts) in checks::pairs(items) {
        let Ok((node, port)) = checks::endpoint(member.word) else {
            return false;
        };
        let Some(n) = db.get(&format!("ltm node {node}")) else {
            return false;
        };
        let Some(addr) = val(n, "address") else {
            return false;
        };
        let Some(opts) = opts else { return false };
        let (f, dup) = fields(opts, p.source);
        if port == 0
            || !name(node)
            || dup
            || !seen.insert((node, port))
            || !crate::dns::recovery::address(addr, true)
            || !priority::supported(&f, Some(n), addr)
            || priority::number(&f, "priority-group").is_none()
            || [&f, &n.fields].iter().any(|attrs| {
                attrs.keys().any(|k| {
                    !matches!(
                        *k,
                        "address" | "session" | "state" | "priority-group" | "disabled" | "enabled"
                    )
                })
            })
        {
            return false;
        }
    }
    true
}

fn supports(db: &Db, v: &Obj, q: &Request, event: &str) -> bool {
    if q.protocol != "tcp"
        || val(v, "ip-protocol") != Some("tcp")
        || v.repeated
        || v.fields.keys().any(|k| {
            !matches!(
                *k,
                "destination" | "ip-protocol" | "pool" | "profiles" | "rules"
            )
        })
        || val(v, "destination") != Some(format!("/Common/{}:{}", q.dst, q.port).as_str())
        || q.rd != 0
        || !q.dst.is_ipv4()
    {
        return false;
    }
    let mut seen = Set::new();
    for (profile, body) in checks::pairs(list(v, "profiles")) {
        let valid = match profile.word {
            "/Common/tcp" | "/Common/http" => {
                matches!(body, Some([]))
                    || matches!(body,Some([k,w]) if k.word=="context"&&w.word=="all")
            }
            "/Common/clientssl" => {
                matches!(body,Some([k,w]) if k.word=="context"&&w.word=="clientside")
            }
            _ => false,
        };
        if !valid || !seen.insert(profile.word) {
            return false;
        }
    }
    for (i, (_, o)) in db
        .range("ltm profile ".to_owned()..)
        .take_while(|(k, _)| k.starts_with("ltm profile "))
        .enumerate()
    {
        if i >= 1024 || seen.contains(o.name.as_str()) {
            return false;
        }
    }
    seen.contains("/Common/tcp")
        && (event == "CLIENT_ACCEPTED" || seen.contains("/Common/http"))
        && !seen
            .iter()
            .any(|n| db.contains_key(&format!("apm profile access {n}")))
}

fn decision(db: &Db, v: &Obj, q: &Request, rule: &Obj) -> Result<(Value, String), &'static str> {
    let item = declaration(rule).ok_or(SCOPE)?;
    if !supports(db, v, q, item.event) {
        return Err(PROFILES);
    }
    let default = val(v, "pool").filter(|p| *p != "none");
    if !simple_pool(db, item.target)
        || default.is_some_and(|p| !simple_pool(db, p))
        || v.fields.contains_key("pool") && val(v, "pool").is_none()
    {
        return Err(POOL);
    }
    let (condition, matched) = match item.condition {
        Condition::Always => ("ALWAYS", true),
        Condition::Host(expected) => {
            if !sni::literal(&q.hostname) {
                return Err("Supply a literal request hostname without a port. Confirm the raw Host header separately.");
            }
            ("HOST_EQUALS", q.hostname == expected)
        }
        Condition::Path(prefix) => {
            let path = q.uri.split('?').next().unwrap_or_default();
            if !path.starts_with('/')
                || !path.is_ascii()
                || path.contains(['%', '\\'])
                || path.contains("//")
                || path.split('/').any(|s| matches!(s, "." | ".."))
            {
                return Err("Supply an unambiguous request path. Encodings and path normalization require separate testing.");
            }
            ("PATH_PREFIX", path.starts_with(prefix))
        }
    };
    let pool = if matched {
        item.target
    } else {
        default.ok_or("The condition did not match and no default pool is configured.")?
    };
    let reason=match item.condition{
        Condition::Always=>"The configured event contains a single literal pool action.",
        Condition::Host(_)=>"Case-sensitive equality uses the supplied hostname. Verify the raw Host header and any port separately.",
        Condition::Path(_)=>"Case-sensitive prefix comparison uses the supplied path without the query string.",
    };
    let status = if matched { "SELECTED" } else { "FALLTHROUGH" };
    Ok((
        json!({"status":status,"event":item.event,"condition":condition,"matched":matched,"candidate_pool":pool,"reason":reason}),
        pool.to_owned(),
    ))
}

// Keep the existing indeterminate default-pool preview for return-only
// attachments, including the historical conditional return example.
fn returns_only(rule: &Obj) -> bool {
    if rule.return_only_rule {
        return true;
    }
    rule.rule_stanza
        .and_then(|s| s.strip_prefix("ltm rule "))
        .and_then(|s| s.strip_prefix(&rule.name))
        .and_then(|s| {
            s.strip_prefix(" {\n    when HTTP_REQUEST {\n        if { [HTTP::path] eq \"/")
        })
        .and_then(|s| s.strip_suffix("\" } { return }\n    }\n}"))
        .is_some_and(|path| {
            path.len() <= 512
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
        })
}

pub(super) fn route(
    db: &Db,
    v: &Obj,
    q: &Request,
    r: &mut Value,
) -> Option<Result<Option<String>, &'static str>> {
    let attached = list(v, "rules");
    if attached.is_empty()
        && (!v.fields.contains_key("rules")
            || val(v, "rules") == Some("none")
            || v.fields["rules"].list().is_some())
    {
        return None;
    }
    let rule = match attached {
        [t] if name(t.word) => db.get(&format!("ltm rule {}", t.word)),
        _ => None,
    };
    if rule.is_some_and(returns_only) {
        return None;
    }
    let decision = rule.ok_or(SCOPE).and_then(|o| decision(db, v, q, o));
    let (mut details, answer) = match decision {
        Ok((data, pool)) => (data, Ok(Some(pool))),
        Err(reason) => (
            json!({"status":"UNRESOLVED","event":null,"condition":null,"matched":null,"candidate_pool":null,"reason":reason}),
            Err(reason),
        ),
    };
    details["rule"] = json!(rule.map(|o| o.name.as_str()));
    details["client_ssl"] =
        json!(checks::pairs(list(v, "profiles")).any(|(t, _)| t.word == "/Common/clientssl"));
    for k in [
        "native_verified",
        "traffic_verified",
        "compiled",
        "executed",
    ] {
        details[k] = json!(false);
    }
    r["irule"] = details;
    Some(answer)
}
