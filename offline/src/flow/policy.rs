// A deliberately small request-only interpreter. An unknown higher-priority
// rule must never silently fall through to the default pool.
use super::*;
type Decision<T> = Result<T, &'static str>;
const CONDITION: &str = "A policy condition needs unsupported request data or matching logic.";
const ORDER: &str =
    "Use unique rule names and give each rule in a multi-rule policy a distinct unsigned ordinal.";
const ACTION: &str = "Use one forward select pool action with a literal full pool path.";
const LIMIT: &str = "Policy exceeds 4,096 literal comparisons.";

struct Literal<'s, 'a> {
    field: &'static str,
    operator: &'static str,
    sensitive: bool,
    negated: bool,
    values: &'s [Tok<'a>],
}

fn unquote(word: &str) -> &str {
    word.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(word)
}

fn parse_condition<'s, 'a>(body: &'s [Tok<'a>], remaining: usize) -> Decision<Literal<'s, 'a>> {
    let mut flags = Set::new();
    let mut values = None;
    let mut it = body.iter();
    while let Some(t) = it.next() {
        if t.group.is_some() || !flags.insert(t.word) {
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
    let field = match (
        has("http-host"),
        has("http-uri"),
        has("host"),
        has("path"),
        has("all"),
    ) {
        (true, false, true, false, false) => "hostname",
        (false, true, false, true, false) => "path",
        (false, true, false, false, true) => "uri",
        _ => return Err(CONDITION),
    };
    let mut operators = ["equals", "starts-with", "ends-with", "contains"]
        .into_iter()
        .filter(|s| has(s));
    let operator = operators.next().unwrap_or("equals");
    if operators.next().is_some() || has("case-sensitive") && has("case-insensitive") {
        return Err(CONDITION);
    }
    let values = values.filter(|v| !v.is_empty()).ok_or(CONDITION)?;
    if values.len() > remaining {
        return Err(LIMIT);
    }
    for t in values {
        let text = unquote(t.word);
        if t.group.is_some()
            || text.is_empty()
            || text.len() > 4096
            || !text.bytes().all(|b| b.is_ascii_graphic())
            || text.contains(['$', '[', ']', '\\', '"'])
            || text
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("tcl:"))
        {
            return Err(CONDITION);
        }
    }
    Ok(Literal {
        field,
        operator,
        values,
        sensitive: has("case-sensitive"),
        negated: has("not"),
    })
}

// Share the grammar with the strict model without sharing request data or
// inferring that an arbitrary literal condition has native evidence.
pub(crate) fn literal_condition(body: &[Tok]) -> bool {
    parse_condition(body, 4096).is_ok()
}

pub(super) fn request_method(value: &str) -> bool {
    matches!(
        value,
        "GET" | "POST" | "HEAD" | "OPTIONS" | "PUT" | "PATCH" | "DELETE" | "QATEST" | "REPORT"
    )
}

// Request comparison only. Keep this independent of literal_condition:
// a configured selector neither validates a merge nor proves enforcement.
fn method_condition<'s, 'a>(body: &'s [Tok<'a>], remaining: usize) -> Decision<Literal<'s, 'a>> {
    let [method, flags @ .., key, group] = body else {
        return Err(CONDITION);
    };
    if method.word != "http-method"
        || key.word != "values"
        || flags.len() > 3
        || flags.iter().any(|t| t.group.is_some())
    {
        return Err(CONDITION);
    }
    let words = flags.iter().map(|t| t.word).collect::<Vec<_>>();
    let (negated, sensitive) = match words.as_slice() {
        ["all", "equals"] | ["all"] | ["equals"] | ["request", "all", "equals"] => (false, false),
        ["all", "not", "equals"] => (true, false),
        ["all", "case-sensitive", "equals"] => (false, true),
        ["all", "case-insensitive", "equals"] => (false, false),
        _ => return Err(CONDITION),
    };
    let values = group
        .group
        .as_deref()
        .filter(|v| (1..=8).contains(&v.len()))
        .ok_or(CONDITION)?;
    if values.len() > remaining {
        return Err(LIMIT);
    }
    let mut seen = Set::new();
    for t in values {
        if t.group.is_some() || t.word.len() > 7 || !t.word.bytes().all(|c| c.is_ascii_alphabetic())
        {
            return Err(CONDITION);
        }
        // Validate-only does not establish the case behavior of a
        // non-uppercase literal without an explicit comparison flag.
        let method = t.word.to_ascii_uppercase();
        if t.word != method && !sensitive && !words.contains(&"case-insensitive") {
            return Err("Use an uppercase method or specify the comparison case explicitly.");
        }
        if !request_method(&method) || !seen.insert(method) {
            return Err(CONDITION);
        }
    }
    Ok(Literal {
        field: "method",
        operator: "equals",
        sensitive,
        negated,
        values,
    })
}

fn matches_condition(body: &[Tok], q: &Request, budget: &mut usize) -> Decision<Value> {
    let Literal {
        field,
        operator,
        sensitive,
        negated,
        values,
    } = if body.first().is_some_and(|t| t.word == "http-method") {
        method_condition(body, *budget)?
    } else {
        parse_condition(body, *budget)?
    };
    *budget -= values.len();
    let input = match field {
        "method" => q
            .method
            .as_deref()
            .ok_or("Supply an HTTP method to evaluate this rule. No default method is assumed.")?,
        "hostname" if q.hostname.is_empty() => {
            return Err("Supply a hostname to evaluate the HTTP host condition.")
        }
        "hostname" => q.hostname.as_str(),
        _ if q.uri.is_empty() => {
            return Err("Supply a URI to evaluate the HTTP request condition.")
        }
        "path" => q.uri.split('?').next().unwrap(),
        _ => q.uri.as_str(),
    };
    // Percent decoding, slash collapsing and dot-segment normalization can
    // change which literal wins. Keep those requests outside this interpreter.
    let path = input.split('?').next().unwrap();
    if !input.is_ascii()
        || path.contains(['%', '\\'])
        || path.contains("//")
        || path.split('/').any(|p| matches!(p, "." | ".."))
    {
        return Err(
            "Review HTTP normalization for this request before relying on a literal route.",
        );
    }
    let norm = |v: &str| {
        if sensitive {
            v.to_owned()
        } else {
            v.to_ascii_lowercase()
        }
    };
    let input = norm(input);
    let mut hit = false;
    for t in values {
        let test = norm(unquote(t.word));
        hit |= match operator {
            "starts-with" => input.starts_with(&test),
            "ends-with" => input.ends_with(&test),
            "contains" => input.contains(&test),
            _ => input == test,
        };
    }
    Ok(
        json!({"field":field,"operator":operator,"negated":negated,"case_sensitive":sensitive,"matched":hit!=negated}),
    )
}

fn index(s: &str) -> Option<u32> {
    if s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse().ok()
    } else {
        None
    }
}

fn action(f: &Fields) -> Decision<String> {
    let [id, entry] = f.get("actions").and_then(Field::list).ok_or(ACTION)? else {
        return Err(ACTION);
    };
    if index(id.word).is_none() {
        return Err(ACTION);
    }
    let mut flags = Set::new();
    let mut it = entry.group.as_deref().ok_or(ACTION)?.iter();
    let mut pool = None;
    while let Some(t) = it.next() {
        if t.group.is_some() || !flags.insert(t.word) {
            return Err(ACTION);
        }
        match t.word {
            "forward" | "select" | "request" => (),
            "pool" => {
                let name = unquote(it.next().ok_or(ACTION)?.word);
                if !checks::absolute(name) {
                    return Err(ACTION);
                }
                pool = Some(name);
            }
            _ => return Err(ACTION),
        }
    }
    if !flags.contains("forward") || !flags.contains("select") {
        return Err(ACTION);
    }
    pool.map(String::from).ok_or(ACTION)
}

fn http_profile(db: &Db, v: &Obj) -> bool {
    let mut resolved = false;
    for (name, opts) in checks::pairs(list(v, "profiles")) {
        if !checks::absolute(name.word) {
            return false;
        }
        let custom = db.get(&format!("ltm profile http {}", name.word));
        if name.word != "/Common/http" && custom.is_none() {
            continue;
        }
        let valid = match opts.unwrap_or_default() {
            [] => true,
            // Both one-sided HTTP profiles were rejected in the paired
            // 17.5.1.6 routing observations (01070734).
            [key, context] => key.word == "context" && context.word == "all",
            _ => false,
        };
        if !valid || resolved || custom.is_some_and(|o| o.repeated) {
            return false;
        }
        resolved = true;
    }
    resolved
}

// Validate the whole action inventory before allowing a rule to fall through.
// WAF traces share order and literal matching, but have distinct action semantics.
type Rules<'a, T> = Map<u32, (&'a str, Fields<'a>, T)>;
pub(super) fn ordered_rules<'a, T>(
    p: &Obj<'a>,
    actions: impl Fn(&Fields<'a>) -> Decision<T>,
) -> Decision<Rules<'a, T>> {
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
                .and_then(index)
                .ok_or(ORDER)?,
        };
        if dup
            || key.word.is_empty()
            || key.word == "all"
            || !key
                .word
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
            || !names.insert(key.word)
            || f.keys().any(|s| {
                !matches!(
                    *s,
                    "ordinal" | "conditions" | "actions" | "description" | "app-service"
                )
            })
            || order.contains_key(&ordinal)
        {
            return Err(ORDER);
        }
        // Validate every forwarding declaration before allowing a fallthrough.
        let target = actions(&f)?;
        order.insert(ordinal, (key.word, f, target));
    }
    Ok(order)
}

pub(super) fn has_method(f: &Fields) -> bool {
    f.get("conditions").and_then(Field::list).is_some_and(|c| {
        checks::pairs(c)
            .any(|(_, body)| body.is_some_and(|ts| ts.iter().any(|t| t.word == "http-method")))
    })
}

pub(super) fn evaluate_conditions(
    f: &Fields,
    q: &Request,
    budget: &mut usize,
) -> Decision<(bool, Vec<Value>)> {
    let mut conditions = vec![];
    let mut matched = true;
    if let Some(c) = f.get("conditions") {
        let mut ids = Set::new();
        for (key, body) in checks::pairs(c.list().filter(|l| !l.is_empty()).ok_or(CONDITION)?) {
            if !ids.insert(index(key.word).ok_or(CONDITION)?) {
                return Err(CONDITION);
            }
            let check = matches_condition(body.ok_or(CONDITION)?, q, budget)?;
            matched &= check["matched"] == true;
            if conditions.len() >= 32 {
                return Err("More than 32 conditions in one rule.");
            }
            conditions.push(check);
        }
    }
    Ok((matched, conditions))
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
    if !checks::absolute(name.word) {
        return Err("Supply a full path to one attached LTM policy.");
    }
    r["policy"] = json!(name.word);
    let p = db
        .get(&format!("ltm policy {}", name.word))
        .ok_or("Cannot find the attached LTM policy.")?;
    if p.repeated
        || name.word.contains("/Drafts/")
        || p.fields
            .get("status")
            .is_some_and(|s| s.val() != Some("published"))
        || !matches!(
            val(p, "strategy"),
            Some("/Common/first-match" | "first-match")
        )
    {
        return Err("Only explicit first-match policies outside Drafts can be traced.");
    }
    if !matches!(list(p, "controls"), [control] if control.word == "forwarding")
        || !matches!(list(p, "requires"), [requirement] if requirement.word == "http")
        || p.fields.keys().any(|key| {
            !matches!(
                *key,
                "controls"
                    | "requires"
                    | "rules"
                    | "strategy"
                    | "status"
                    | "app-service"
                    | "description"
            )
        })
    {
        return Err(
            "Trace one HTTP forwarding policy with controls { forwarding } and requires { http }.",
        );
    }
    if q.protocol != "tcp" || !http_profile(db, v) {
        return Err(
            "HTTP policy evaluation needs TCP and one resolved HTTP profile for both sides.",
        );
    }
    let order = ordered_rules(p, action)?;
    if order.values().any(|(_, fields, _)| has_method(fields)) {
        // A request that misses the broken rule cannot establish that
        // a service with unresolved dependencies has a usable fallback.
        let resolved = |name: &str| {
            checks::absolute(name)
                && db
                    .get(&format!("ltm pool {name}"))
                    .is_some_and(|o| !o.repeated)
        };
        if v.repeated
            || v.fields.contains_key("pool") && val(v, "pool").is_none()
            || default.as_deref().is_some_and(|name| !resolved(name))
            || order.values().any(|(_, _, name)| !resolved(name))
        {
            return Err(
                "Resolve every method rule and the listener's default pool before tracing.",
            );
        }
    }
    let mut budget = 4096;
    for (ordinal, (name, f, target)) in order {
        let (matched, conditions) = evaluate_conditions(&f, q, &mut budget)?;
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
            return Ok(Some(target));
        }
    }
    Ok(default)
}
