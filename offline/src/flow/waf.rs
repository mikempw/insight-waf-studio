//! An independent request diagnostic, never a forwarding or enforcement verdict.
//! Inspect the same request as the policy trace, without copying input literals.
use super::*;

type Decision<T> = Result<T, &'static str>;
const PROFILES: &str =
    "Use TCP, HTTP and websecurity profiles on both sides. Check any SSL profile contexts.";
const ATTACHMENT: &str =
    "Check the attached first-match policies, their HTTP requirements and nonoverlapping controls.";
const ACTION: &str = "Use one explicit ASM action or pool selection per control in the rule.";
const POLICY: &str =
    "Resolve the ASM target to one active security policy with unambiguous settings.";
const POOL: &str = "Resolve each configured forwarding target and default pool.";

fn relevant(db: &Db, v: &Obj) -> bool {
    fn uses_asm(o: &Obj) -> bool {
        list(o, "controls").iter().any(|t| t.word == "asm")
            || checks::pairs(list(o, "rules")).any(|(_, rule)| {
                checks::pairs(rule.unwrap_or_default()).any(|(key, entries)| {
                    key.word == "actions"
                        && checks::pairs(entries.unwrap_or_default()).any(|(_, body)| {
                            body.unwrap_or_default().iter().any(|t| t.word == "asm")
                        })
                })
            })
    }
    checks::pairs(list(v, "profiles")).any(|(n, _)| n.word == "/Common/websecurity")
        || checks::pairs(list(v, "policies")).any(|(n, _)| {
            db.get(&format!("ltm policy {}", n.word))
                .is_some_and(uses_asm)
        })
}

pub(super) fn simple_server_ssl(db: &Db, path: &str) -> bool {
    common(path) && !checks::stock("ltm profile", path)
        && !db.contains_key("apm profile access /Common/serverssl")
        && !db.contains_key(&format!("apm profile access {path}"))
        && db.get(&format!("ltm profile server-ssl {path}")).is_some_and(|o| {
            !o.repeated && o.fields.len() == 1 && val(o, "defaults-from") == Some("/Common/serverssl")
        })
        && !db.range("ltm profile ".to_owned()..)
            .take_while(|(key, _)| key.starts_with("ltm profile "))
            .enumerate().any(|(i, (_, o))| i >= 1024 || o.name == "/Common/serverssl"
                || o.name == path && o.kind != "ltm profile server-ssl")
}

fn profiles(db: &Db, v: &Obj) -> Decision<(bool, bool)> {
    let mut seen = Set::new();
    for (name, opts) in checks::pairs(list(v, "profiles")) {
        let context = match opts {
            Some([]) => "all",
            Some([k, c]) if k.word == "context" => c.word,
            _ => return Err(PROFILES),
        };
        let slot = match (name.word, context) {
            ("/Common/tcp" | "/Common/http" | "/Common/websecurity", "all")
            | ("/Common/clientssl", "clientside")
            | ("/Common/serverssl", "serverside") => name.word,
            (path, "serverside") if simple_server_ssl(db, path) => "/Common/serverssl",
            (path, "all") if common(path) && super::access::empty_attachment(db, v, path) => "access",
            _ => return Err(PROFILES),
        };
        if !seen.insert(slot) {
            return Err(PROFILES);
        }
    }
    if !["/Common/tcp", "/Common/http", "/Common/websecurity"]
        .iter()
        .all(|p| seen.contains(p))
    {
        return Err(PROFILES);
    }
    Ok((seen.contains("/Common/clientssl"), seen.contains("access")))
}

fn common(path: &str) -> bool {
    checks::absolute(path)
        && path
            .strip_prefix("/Common/")
            .is_some_and(|n| !n.contains('/'))
}

enum Selection {
    Enabled(String, Option<bool>),
    Disabled,
}
#[derive(Default)]
struct Actions {
    selection: Option<Selection>,
    pool: Option<String>,
}

fn enable(db: &Db, name: &str) -> Decision<Selection> {
    let target = db.get(&format!("asm policy {name}")).ok_or(POLICY)?;
    if !common(name)
        || target.repeated
        || !target.fields.contains_key("active")
        || target.fields.iter().any(|(key, f)| {
            !matches!(
                (*key, f.val()),
                ("active", None)
                    | ("policy-type", Some("security"))
                    | (
                        "blocking-mode" | "policy-builder",
                        Some("enabled" | "disabled")
                    )
                    | ("encoding", Some("utf-8"))
            )
        })
    {
        return Err(POLICY);
    }
    Ok(Selection::Enabled(
        name.to_owned(),
        val(target, "blocking-mode").map(|s| s == "enabled"),
    ))
}

fn resolve_pool(db: &Db, name: &str) -> Decision<String> {
    if !common(name)
        || !db
            .get(&format!("ltm pool {name}"))
            .is_some_and(|p| !p.repeated)
    {
        return Err(POOL);
    }
    Ok(name.to_owned())
}

fn actions(db: &Db, f: &Fields, asm: bool, forward: bool) -> Decision<Actions> {
    let list = f.get("actions").and_then(Field::list).ok_or(ACTION)?;
    if !matches!(list.len(), 2 | 4) {
        return Err(ACTION);
    }
    let mut out = Actions::default();
    for (index, entry) in list.chunks_exact(2).enumerate() {
        if entry[0].word != if index == 0 { "0" } else { "1" } {
            return Err(ACTION);
        }
        match entry[1].group.as_deref().ok_or(ACTION)? {
            [a, b, c, n]
                if asm
                    && out.selection.is_none()
                    && (a.word, b.word, c.word) == ("asm", "enable", "policy") =>
            {
                out.selection = Some(enable(db, n.word)?)
            }
            [a, b] if asm && out.selection.is_none() && (a.word, b.word) == ("asm", "disable") => {
                out.selection = Some(Selection::Disabled)
            }
            [a, b, c, n]
                if forward
                    && out.pool.is_none()
                    && (a.word, b.word, c.word) == ("forward", "select", "pool") =>
            {
                out.pool = Some(resolve_pool(db, n.word)?)
            }
            _ => return Err(ACTION),
        }
    }
    Ok(out)
}

fn evaluate(db: &Db, v: &Obj, q: &Request) -> Decision<Value> {
    if q.protocol != "tcp" || val(v, "ip-protocol") != Some("tcp") {
        return Err(PROFILES);
    }
    let (ssl, access) = profiles(db, v)?;
    if v.fields.contains_key("rules") && val(v, "rules") != Some("none") {
        return Err("Attached iRules may override ASM or routing decisions. Review the request on a sandbox.");
    }
    let mut pool = match val(v, "pool") {
        Some("none") => None,
        Some(name) => Some(resolve_pool(db, name)?),
        None if v.fields.contains_key("pool") => return Err(POOL),
        None => None,
    };
    let links = list(v, "policies");
    if links.len() > 4
        || links.is_empty()
            && v.fields.contains_key("policies")
            && val(v, "policies") != Some("none")
    {
        return Err(ATTACHMENT);
    }
    let mut owner = None;
    let mut rule = None;
    let mut selection = None;
    let mut has_forward = false;
    let mut budget = 4096;
    for (name, opts) in checks::pairs(links) {
        if opts != Some(&[]) || !common(name.word) {
            return Err(ATTACHMENT);
        }
        let p = db
            .get(&format!("ltm policy {}", name.word))
            .ok_or(ATTACHMENT)?;
        if p.repeated
            || val(p, "strategy") != Some("/Common/first-match")
            || p.fields
                .get("status")
                .is_some_and(|s| s.val() != Some("published"))
            || !matches!(list(p, "requires"), [r] if r.word == "http")
            || p.fields.keys().any(|k| {
                !matches!(
                    *k,
                    "status" | "strategy" | "controls" | "requires" | "rules"
                )
            })
        {
            return Err(ATTACHMENT);
        }
        let (asm, forward) = match list(p, "controls") {
            [a] if a.word == "asm" => (true, false),
            [a] if a.word == "forwarding" => (false, true),
            [a, b]
                if matches!(
                    (a.word, b.word),
                    ("asm", "forwarding") | ("forwarding", "asm")
                ) =>
            {
                (true, true)
            }
            _ => return Err(ATTACHMENT),
        };
        if asm && owner.is_some() || forward && has_forward {
            return Err(ATTACHMENT);
        }
        if asm {
            owner = Some(name.word);
        }
        has_forward |= forward;
        let ordered = policy::ordered_rules(p, |f| actions(db, f, asm, forward))?;
        // Both VEs refused conditional-only ASM method policies (0107172c)
        // and unconditional forwarding without an ASM action (0107172b).
        // An individual method hit must never hide an incomplete fallback.
        if asm && ordered.values().any(|(_, f, _)| policy::has_method(f)) {
            let mut fallback = ordered.values().filter(|(_, f, _)| !f.contains_key("conditions"));
            if !fallback.next().is_some_and(|(_, _, actions)| actions.selection.is_some())
                || fallback.next().is_some()
            {
                return Err("Provide one unconditional ASM action for the HTTP method policy. A default pool alone does not define protection.");
            }
        }
        for (_, (label, fields, decision)) in ordered {
            if !policy::evaluate_conditions(&fields, q, &mut budget)?.0 {
                continue;
            }
            if asm {
                rule = Some(label);
                selection = decision.selection;
            }
            if decision.pool.is_some() {
                pool = decision.pool;
            }
            break;
        }
    }
    let (status, target, blocking, reason) = match selection {
        Some(Selection::Enabled(name, blocking)) => {
            let note = if ssl {
                "Selection assumes successful TLS termination. Decryption and enforcement are unverified."
            } else if q.port == 443 {
                "The configured action assumes plaintext HTTP on port 443. No client TLS profile is attached. Verify where HTTPS is decrypted before relying on this policy."
            } else {
                "This action selects the ASM policy. Enforcement and live traffic are unverified."
            };
            ("SELECTED", Some(name), blocking, note)
        }
        Some(Selection::Disabled) => (
            "DISABLED", None, None,
            "The matched rule explicitly disables ASM. Check that the exception is intended.",
        ),
        None => (
            "NO_ACTION", None, None,
            "No matching ASM action was found. Check attachments, rule order and fallback coverage.",
        ),
    };
    // A bare websecurity profile or an unmatched rule cannot establish
    // a conditional WAF binding on a listener with an access policy.
    if access && status != "SELECTED" {
        return Err(ATTACHMENT);
    }
    let mut result = json!({"status":status,"policy":target,"ltm_policy":owner,"rule":rule,
        "blocking":blocking,"candidate_pool":pool,"client_ssl":ssl,"reason":reason,
        "native_verified":false,"enforcement_verified":false});
    if access {
        result["conditional_on_access"] = json!(true);
    }
    Ok(result)
}

pub(super) fn attach(db: &Db, v: &Obj, q: &Request, r: &mut Value) {
    if !relevant(db, v) {
        return;
    }
    let diagnostic=evaluate(db,v,q).unwrap_or_else(|reason|json!({
        "status":"UNRESOLVED","policy":null,"ltm_policy":null,"rule":null,"blocking":null,
        "candidate_pool":null,"client_ssl":checks::pairs(list(v,"profiles")).any(|(n,_)|n.word=="/Common/clientssl"),
        "reason":reason,"native_verified":false,"enforcement_verified":false
    }));
    if diagnostic["conditional_on_access"] == true {
        warn(r, "The WAF action is conditional on access. The attached APM policy has no explicit decision path. Do not infer forwarding.");
    }
    if diagnostic["status"] != "SELECTED" || (q.port == 443 && diagnostic["client_ssl"] == false) {
        warn(r, diagnostic["reason"].as_str().unwrap());
    }
    r["waf"] = diagnostic;
}
