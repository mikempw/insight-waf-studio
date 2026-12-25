//! Compare declared SNI settings, never certificate names or a ClientHello.
//! The HTTP host is deliberately not an input to this calculation.
use super::*;

const TYPES: [&str; 2] = ["ltm profile client-ssl", "ltm profile server-ssl"];
const STOCK: [&str; 2] = ["/Common/clientssl", "/Common/serverssl"];
const CONTEXT: [&str; 2] = ["clientside", "serverside"];

pub(super) fn literal(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes().any(|b| b.is_ascii_alphabetic())
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// The generic profiles list has no type tag. A colliding profile path or
// attachment of unknown type cannot be resolved by guessing from its name.
fn role(db: &Db, name: &str) -> Option<usize> {
    STOCK.iter().position(|n| *n == name).or_else(|| {
        TYPES
            .iter()
            .position(|kind| db.contains_key(&format!("{kind} {name}")))
    })
}

fn resolve(db: &Db, side: usize, profile: &str, client_override: &mut bool) -> Option<Value> {
    let mut parent = profile;
    let mut seen = Set::new();
    let mut server_name = None;
    let mut default = None;
    let mut require = None;
    let mut child = None;
    while parent != STOCK[side] {
        if !checks::absolute(parent)
            || seen.len() >= 8
            || !seen.insert(parent)
            || crate::sni::ambiguous(db, parent)
        {
            return None;
        }
        let p = db.get(&format!("{} {parent}", TYPES[side]))?;
        if p.repeated || p.fields.len() > 5 {
            return None;
        }
        // A final field map cannot represent a child submitted before
        // its parent. Preserve the declarations but withhold matches in
        // that case or where source order cannot be established.
        if side == 0 && p.fields.contains_key("sni-require") {
            if let Some((source, line)) = child {
                *client_override |= p.source != source || p.line >= line;
            }
        }
        child = Some((p.source, p.line));
        for (&key, field) in &p.fields {
            let value = field.val()?;
            match key {
                "defaults-from" => {}
                "renegotiation" if side == 0 && matches!(value, "enabled" | "disabled") => {}
                "server-name" => {
                    let host = value
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .unwrap_or(value);
                    let suffix = host.strip_prefix("*.").unwrap_or(host);
                    if host.len() > 254 || !literal(suffix.strip_suffix('.').unwrap_or(suffix)) {
                        return None;
                    }
                    server_name.get_or_insert(host);
                }
                "sni-default" | "sni-require" => {
                    let slot = if key == "sni-default" {
                        &mut default
                    } else {
                        &mut require
                    };
                    slot.get_or_insert(match value {
                        "true" => true,
                        "false" => false,
                        _ => return None,
                    });
                }
                _ => return None,
            }
        }
        parent = val(p, "defaults-from")?;
    }
    // An exported stock override is not a blank external parent.
    if crate::sni::ambiguous(db, parent) || db.contains_key(&format!("{} {parent}", TYPES[side])) {
        return None;
    }
    Some(
        json!({"profile":profile, "server_name":server_name.filter(|s|*s!="none"),
        "sni_default":default, "sni_require":require}),
    )
}

fn inspect(db: &Db, v: &Obj, rows: &mut [Vec<Value>; 2]) -> Result<bool, &'static str> {
    let invalid = "Check TCP and SSL profile types, names and contexts. Resolve duplicate or missing attachments.";
    let attachments = list(v, "profiles");
    if v.repeated || attachments.len() > 64 || val(v, "ip-protocol") != Some("tcp") {
        return Err(invalid);
    }
    let mut names = Set::new();
    let mut client_override = false;
    for (token, opts) in checks::pairs(attachments) {
        let name = token.word;
        if !checks::absolute(name) || !names.insert(name) {
            return Err(invalid);
        }
        let context = match opts {
            Some([]) => "all",
            Some([k, c]) if k.word == "context" => c.word,
            _ => return Err(invalid),
        };
        if let Some(side) = role(db, name) {
            if rows[side].len() >= 8 || context != CONTEXT[side] {
                return Err(invalid);
            }
            rows[side].push(resolve(db,side,name,&mut client_override).ok_or(
                "Check SSL profile settings and resolve each parent chain to its stock profile within eight levels."
            )?);
        } else if matches!(
            name,
            "/Common/http2" | "/Common/oneconnect" | "/Common/httprouter"
        ) && matches!(context, "all" | "clientside" | "serverside")
        {
            continue;
        } else if context != "all"
            || !(matches!(name, "/Common/http" | "/Common/tcp" | "/Common/websecurity")
                || db.contains_key(&format!("apm profile access {name}"))
                || http_stack::plain_http(db, name))
        {
            return Err(invalid);
        }
    }
    if !names.contains("/Common/tcp") || rows.iter().all(Vec::is_empty) {
        return Err(
            "The trace requires a TCP listener with at least one identifiable SSL profile.",
        );
    }
    let mut unique = Set::new();
    for (i, (_, p)) in db
        .range("ltm profile ".to_owned()..)
        .take_while(|(key, _)| key.starts_with("ltm profile "))
        .enumerate()
    {
        if i >= 1024 {
            return Err("The profile inventory exceeds the scope of this trace.");
        }
        if names.contains(p.name.as_str())
            && (!unique.insert(&p.name)
                || db.contains_key(&format!("apm profile access {}", p.name))
                || !(TYPES.contains(&p.kind.as_str())
                    || p.kind == "ltm profile http" && http_stack::plain_http(db, &p.name)))
        {
            return Err(invalid);
        }
    }
    Ok(client_override)
}

fn ambiguity(rows: &[Value]) -> Option<&'static str> {
    let mut names = Set::new();
    for name in rows.iter().filter_map(|row| row["server_name"].as_str()) {
        if !literal(name) {
            return Some("Review wildcard or trailing-dot server names. This trace compares literal DNS names only.");
        }
        if !names.insert(name.to_ascii_lowercase()) {
            return Some("More than one profile on a side declares the same name. No unique match is assumed.");
        }
    }
    let defaults = rows.iter().filter(|r| r["sni_default"] == true).count();
    if defaults > 1
        || (rows.len() > 1 && defaults == 0)
        || rows
            .iter()
            .any(|row| row["sni_require"] == true && row["sni_default"] != true)
    {
        return Some(
            "Review missing or conflicting SNI defaults and name requirements on each side.",
        );
    }
    if rows.len() > names.len() + 1 {
        return Some("Several profiles lack explicit server names. The trace does not inspect certificate names or choose a profile.");
    }
    None
}

pub(super) fn attach(db: &Db, v: &Obj, q: &Request, r: &mut Value) {
    let key = "serverssl-use-sni";
    // A complete HTTP stack already describes SSL profiles restricted to
    // inheritance and renegotiation. Omit an empty supplemental SNI card.
    if q.sni.is_empty()
        && !v.fields.contains_key(key)
        && r.get("http_stack")
            .is_some_and(|h| h["client"]["ssl"].is_string() || h["server"]["ssl"].is_string())
    {
        return;
    }
    if q.sni.is_empty()
        && !v.fields.contains_key(key)
        && !checks::pairs(list(v, "profiles")).take(64).any(|(n, _)| {
            !STOCK.contains(&n.word) && checks::absolute(n.word) && role(db, n.word).is_some()
        })
    {
        return;
    }
    let mut rows = [vec![], vec![]];
    let result = inspect(db, v, &mut rows);
    if result.is_err() {
        rows = [vec![], vec![]];
    }
    let forward = match val(v, key) {
        Some("enabled") => Some(true),
        Some("disabled") => Some(false),
        _ => None,
    };
    let issue = result
        .err()
        .or_else(||(r["http_stack"]["status"]=="UNRESOLVED").then_some("Review the unresolved HTTP profile stack before relying on TLS profile names."))
        .or_else(|| rows.iter().find_map(|side| ambiguity(side)))
        .or_else(|| (result == Ok(true)).then_some("The order of inherited client SSL requirements is uncertain. Declare the parent before its children and verify the complete proposal."))
        .or_else(|| {
            (v.fields.contains_key(key) && forward.is_none())
                .then_some("Check the server-side SNI option.")
        })
        .or_else(|| {
            (!list(v, "rules").is_empty())
                .then_some("An attached iRule may alter TLS settings. This trace does not run Tcl.")
        });
    let clear = issue.is_none();
    let default = |side: usize| {
        rows[side]
            .iter()
            .find(|row| clear && row["sni_default"] == true)
            .map(|row| &row["profile"])
    };
    let matched = rows[0]
        .iter()
        .find(|row| {
            clear
                && row["server_name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(&q.sni))
        })
        .map(|row| &row["profile"]);
    if let Some(reason) = issue {
        warn(r, reason);
    }
    let reason=issue.unwrap_or(if q.sni.is_empty() {
        "No SNI name supplied. The HTTP hostname does not determine the TLS name."
    } else if matched.is_some() {
        "An explicit client-side server name matches. Certificate validity, actual profile selection and upstream TLS are unknown."
    } else {
        "No literal client-side name matched. No certificate name, default fallback, upstream name or rejection was inferred."
    });
    r["sni"] = json!({"status":if clear {"CONFIGURED"} else {"UNRESOLVED"},
        "client":rows[0],"server":rows[1],"client_default":default(0),"server_default":default(1),
        "serverssl_use_sni":forward,"client_name_match":matched,"reason":reason,
        "native_verified":false,"traffic_verified":false,"tls_verified":false});
}
