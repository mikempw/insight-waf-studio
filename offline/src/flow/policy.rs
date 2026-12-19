// A deliberately small request-only interpreter. An unknown higher-priority
// rule must never silently fall through to the default pool.
use super::*;
type Decision<T> = Result<T, &'static str>;
const CONDITION: &str = "A policy condition needs unsupported request data or matching logic.";
const ORDER: &str = "Policy rules need unique, explicit ordinals for first-match evaluation.";
const ACTION: &str = "Only a single literal forward-to-pool action is modeled.";

fn matches_condition(body: &[Tok], q: &Request, budget: &mut usize) -> Decision<Value> {
    let mut flags = Set::new();
    let mut values = None;
    let mut it = body.iter();
    while let Some(t) = it.next() {
        if !flags.insert(t.word) {
            return Err(CONDITION);
        }
        match t.word {
            "values" => values = it.next().and_then(|n| n.group.as_deref()),
            "http-host" | "http-uri" | "host" | "request" | "all" | "path" | "equals"
            | "starts-with" | "ends-with" | "contains" | "case-sensitive" | "case-insensitive"
            | "not" => (),
            _ => return Err(CONDITION),
        }
    }
    let has = |s: &str| flags.contains(s);
    if has("http-host") == has("http-uri")
        || has("case-sensitive") && has("case-insensitive")
        || ["equals", "starts-with", "ends-with", "contains"]
            .iter()
            .filter(|s| has(s))
            .count()
            > 1
    {
        return Err(CONDITION);
    }
    let input = if has("http-host") {
        if has("path") || has("all") {
            return Err(CONDITION);
        }
        if q.hostname.is_empty() {
            return Err("Supply a hostname to evaluate the HTTP host condition.");
        }
        q.hostname.as_str()
    } else {
        if has("host") || has("path") && has("all") {
            return Err(CONDITION);
        }
        if q.uri.is_empty() {
            return Err("Supply a URI to evaluate the HTTP request condition.");
        }
        if has("path") {
            q.uri.split('?').next().unwrap()
        } else {
            &q.uri
        }
    };
    let norm = |v: &str| {
        if has("case-sensitive") {
            v.to_owned()
        } else {
            v.to_ascii_lowercase()
        }
    };
    let input = norm(input);
    let mut hit = false;
    for t in values.filter(|v| !v.is_empty()).ok_or(CONDITION)? {
        *budget = budget
            .checked_sub(1)
            .ok_or("Policy exceeds 4,096 literal comparisons.")?;
        let text = t.word.trim_matches('"');
        if text.is_empty() || text.contains(['$', '[', '\\']) || text.starts_with("tcl:") {
            return Err(CONDITION);
        }
        let test = norm(text);
        hit |= if has("starts-with") {
            input.starts_with(&test)
        } else if has("ends-with") {
            input.ends_with(&test)
        } else if has("contains") {
            input.contains(&test)
        } else {
            input == test
        };
    }
    let field = if has("http-host") {
        "hostname"
    } else if has("path") {
        "path"
    } else {
        "uri"
    };
    let op = ["starts-with", "ends-with", "contains"]
        .into_iter()
        .find(|o| has(o))
        .unwrap_or("equals");
    Ok(
        json!({"field":field,"operator":op,"negated":has("not"),"case_sensitive":has("case-sensitive"),"matched":hit!=has("not")}),
    )
}

fn action(body: &[Tok]) -> Decision<String> {
    let mut selected = None;
    let mut it = body.iter();
    let mut forward = false;
    while let Some(t) = it.next() {
        match t.word {
            "forward" if !forward => forward = true,
            "select" | "request" => (),
            "pool" if selected.is_none() => {
                let name = it.next().ok_or(ACTION)?.word.trim_matches('"');
                if !checks::absolute(name) {
                    return Err(ACTION);
                }
                selected = Some(name.to_owned())
            }
            _ => return Err(ACTION),
        }
    }
    if !forward {
        return Err(ACTION);
    }
    selected.ok_or(ACTION)
}

pub(super) fn route(db: &Db, v: &Obj, q: &Request, r: &mut Value) -> Decision<Option<String>> {
    let default = val(v, "pool").filter(|s| *s != "none").map(String::from);
    if !v.fields.contains_key("policies") || val(v, "policies") == Some("none") {
        return Ok(default);
    }
    let mut links = checks::pairs(list(v, "policies"));
    let Some((name, opts)) = links.next() else {
        return Err("Policy attachment is empty or malformed.");
    };
    if links.next().is_some() || opts.is_some_and(|a| !a.is_empty()) {
        return Err("Multiple policies or complex attachment options require review.");
    }
    r["policy"] = json!(name.word);
    let p = db
        .get(&format!("ltm policy {}", name.word))
        .ok_or("Cannot find the attached LTM policy.")?;
    if p.repeated
        || name.word.contains("/Drafts/")
        || !matches!(val(p, "status"), None | Some("published"))
        || !matches!(
            val(p, "strategy"),
            Some("/Common/first-match" | "first-match")
        )
    {
        return Err("Only explicit first-match policies outside Drafts can be traced.");
    }
    let rules = list(p, "rules");
    if rules.is_empty() || rules.len() > 1024 {
        return Err("Expected 1 to 512 structured policy rules.");
    }
    let mut order = Map::new();
    let mut names = Set::new();
    for (key, b) in checks::pairs(rules) {
        let (f, dup) = fields(b.ok_or(ORDER)?, p.source);
        let ordinal = match f.get("ordinal") {
            None if rules.len() == 2 => 0,
            _ => f
                .get("ordinal")
                .and_then(Field::val)
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(ORDER)?,
        };
        if dup
            || !names.insert(key.word)
            || f.keys().any(|s| {
                !matches!(
                    *s,
                    "ordinal" | "conditions" | "actions" | "description" | "app-service"
                )
            })
            || order.insert(ordinal, (key.word, f)).is_some()
        {
            return Err(ORDER);
        }
    }
    let http = checks::pairs(list(v, "profiles")).any(|(name, opts)| {
        (name.word == "/Common/http" || db.contains_key(&format!("ltm profile http {}", name.word)))
            && !opts
                .unwrap_or_default()
                .windows(2)
                .any(|w| w[0].word == "context" && w[1].word == "serverside")
    });
    let mut budget = 4096;
    for (ordinal, (name, f)) in order {
        let mut conditions = vec![];
        let mut matched = true;
        if let Some(c) = f.get("conditions") {
            if !http || q.protocol != "tcp" {
                return Err("HTTP policy evaluation needs TCP and a resolved HTTP profile.");
            }
            let mut ids = Set::new();
            for (key, body) in checks::pairs(c.list().filter(|l| !l.is_empty()).ok_or(CONDITION)?) {
                if !ids.insert(key.word.parse::<u32>().map_err(|_| CONDITION)?) {
                    return Err(CONDITION);
                }
                let check = matches_condition(body.ok_or(CONDITION)?, q, &mut budget)?;
                matched &= check["matched"] == true;
                if conditions.len() >= 32 {
                    return Err("More than 32 conditions in one rule.");
                }
                conditions.push(check);
            }
        }
        let log = r["rules_checked"].as_array_mut().unwrap();
        if log.len() < 64 {
            log.push(
                json!({"rule":name,"ordinal":ordinal,"matched":matched,"conditions":conditions}),
            )
        } else {
            r["rules_truncated"] = json!(true)
        }
        if matched {
            r["rule"] = json!(name);
            let mut actions = checks::pairs(f.get("actions").and_then(Field::list).ok_or(ACTION)?);
            let (id, b) = actions.next().ok_or(ACTION)?;
            if actions.next().is_some() || id.word.parse::<u32>().is_err() {
                return Err(ACTION);
            }
            return action(b.ok_or(ACTION)?).map(Some);
        }
    }
    Ok(default)
}
