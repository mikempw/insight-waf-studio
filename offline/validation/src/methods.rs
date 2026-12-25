//! Forward estimates for a complete, isolated two-pool method policy.
//! Parsing a predicate never verifies that a client request will match.
use crate::{
    iroutes::{backend, hostname},
    paired,
    routing::{group, risk},
    sites::{address, common, port, simple},
};
use serde_json::{json, Value};

type Tokens<'a> = &'a [&'a str];
enum Fallback {
    Forward,
    Uncovered,
    PoolOnly,
    Enable,
    Disable,
}
struct Policy<'a> {
    conditions: Tokens<'a>,
    fallback: Fallback,
    shadowed: bool,
    missing_pool: bool,
    http: bool,
}

fn parse<'a>(lines: &'a [&'a str], policy: Tokens<'a>) -> Option<Policy<'a>> {
    let [a, b, c, d, guards @ .., _, listener] = lines else {
        return None;
    };
    let (na, main, ipa) = backend(a, b)?;
    let (nb, shop, ipb) = backend(c, d)?;
    let guard = match guards {
        [] => None,
        [row] => {
            let parts: Vec<_> = row.split_ascii_whitespace().collect();
            let ["asm", "policy", name, "{", "active", "policy-type", "security", "blocking-mode", "enabled", "policy-builder", "disabled", "encoding", "utf-8", "}"] =
                parts.as_slice()
            else {
                return None;
            };
            Some(*name)
        }
        _ => return None,
    };
    let ["ltm", "policy", policy_name, "{", "controls", "{", fields @ .., "}"] = policy else {
        return None;
    };
    let fields = if guard.is_some() {
        fields.strip_prefix(&["asm"])?
    } else {
        fields
    };
    let ["forwarding", "}", "requires", "{", "http", "}", "rules", "{", rules @ .., "}", "strategy", "/Common/first-match"] =
        fields
    else {
        return None;
    };
    let words: Vec<_> = listener.split_ascii_whitespace().collect();
    let ["ltm", "virtual", vip, "{", "destination", endpoint, "ip-protocol", "tcp", "pool", primary, "profiles", "{", "/Common/tcp", "{", "}", options @ .., "}", "policies", "{", attached, "{", "}", "}", "}"] =
        words.as_slice()
    else {
        return None;
    };
    let (ip, service) = endpoint.strip_prefix("/Common/")?.split_once(':')?;
    port(service)?;
    address(ip)?;
    let names = [na, nb, main, shop, *policy_name, *vip];
    if *primary != main
        || attached != policy_name
        || ip == ipa
        || ip == ipb
        || ipa == ipb
        || names
            .iter()
            .enumerate()
            .any(|(i, name)| !common(name) || names[..i].contains(name))
        || guard.is_some_and(|g| !common(g) || names.contains(&g))
    {
        return None;
    }
    let (http, rest) = match options {
        ["/Common/http", "{", "}", rest @ ..] => (true, rest),
        _ => (false, options),
    };
    let rest = if guard.is_some() {
        rest.strip_prefix(&["/Common/websecurity", "{", "}"])?
    } else {
        rest
    };
    if !matches!(
        rest,
        [] | ["/Common/clientssl", "{", "context", "clientside", "}"]
    ) {
        return None;
    }
    let mut rules = rules;
    let first = *rules.first()?;
    if !simple(first) {
        return None;
    }
    let ["ordinal", ordinal @ ("0" | "1"), body @ ..] = group(&mut rules, first)? else {
        return None;
    };
    let mut body = body;
    let conditions = group(&mut body, "conditions")?;
    let actions = group(&mut body, "actions")?;
    if !body.is_empty() {
        return None;
    }
    let target = match (guard, actions) {
        (None, ["0", "{", "forward", "select", "pool", target, "}"]) => *target,
        (
            Some(g),
            ["0", "{", "asm", "enable", "policy", p, "}", "1", "{", "forward", "select", "pool", target, "}"],
        ) if g == *p => *target,
        _ => return None,
    };
    if !common(target) || target != shop && (names.contains(&target) || guard == Some(target)) {
        return None;
    }
    let shadowed = *ordinal == "1";
    let mut fallback = if guard.is_some() {
        Fallback::Uncovered
    } else {
        Fallback::Forward
    };
    if let Some(second) = rules.first().copied() {
        if !simple(second) || second == first {
            return None;
        }
        let ["ordinal", pos, "actions", "{", tail @ .., "}"] = group(&mut rules, second)? else {
            return None;
        };
        if !rules.is_empty() || (*pos, *ordinal) != ("1", "0") && (*pos, *ordinal) != ("0", "1") {
            return None;
        }
        fallback = match tail {
            ["0", "{", "forward", "select", "pool", p, "}"] if *p == main => {
                if guard.is_some() {
                    Fallback::PoolOnly
                } else {
                    Fallback::Forward
                }
            }
            ["0", "{", "asm", "enable", "policy", p, "}", "1", "{", "forward", "select", "pool", m, "}"]
                if guard == Some(*p) && *m == main =>
            {
                Fallback::Enable
            }
            ["0", "{", "asm", "disable", "}", "1", "{", "forward", "select", "pool", m, "}"]
                if guard.is_some() && *m == main =>
            {
                Fallback::Disable
            }
            _ => return None,
        };
    } else if shadowed {
        return None;
    }
    Some(Policy {
        conditions,
        fallback,
        shadowed,
        missing_pool: target != shop,
        http,
    })
}

enum Method {
    Standard,
    Implicit,
    Request,
    Bare,
    Except,
    Sensitive,
    Insensitive,
    Proxy,
    Response,
    Empty,
    Missing,
    Field,
    Operator,
}

fn selector(tokens: Tokens<'_>) -> Option<Method> {
    use Method::*;
    let ["http-method", test @ ..] = tokens else {
        return None;
    };
    let (form, rest) = match test {
        ["all", "equals"] => return Some(Missing),
        ["all", "equals", "values", "{", "}"] => return Some(Empty),
        ["all", "equals", r @ ..] => (Standard, r),
        ["all", "not", "equals", r @ ..] => (Except, r),
        ["all", "case-sensitive", "equals", r @ ..] => (Sensitive, r),
        ["all", "case-insensitive", "equals", r @ ..] => (Insensitive, r),
        ["all", "invalid", r @ ..] => (Operator, r),
        ["all", r @ ..] => (Implicit, r),
        ["equals", r @ ..] => (Bare, r),
        ["path", "equals", r @ ..] => (Field, r),
        ["request", "all", "equals", r @ ..] => (Request, r),
        ["proxy-request", "all", "equals", r @ ..] => (Proxy, r),
        ["response", "all", "equals", r @ ..] => (Response, r),
        _ => return None,
    };
    let ["values", "{", values @ .., "}"] = rest else {
        return None;
    };
    if !(1..=3).contains(&values.len())
        || values.iter().enumerate().any(|(i, v)| {
            v.len() > 16 || !v.bytes().all(|c| c.is_ascii_alphabetic()) || values[..i].contains(v)
        })
    {
        return None;
    }
    Some(form)
}

fn conditions(mut entries: Tokens<'_>) -> Option<Method> {
    let method = selector(group(&mut entries, "0")?)?;
    if entries.is_empty() {
        return Some(method);
    }
    if !matches!(method, Method::Standard) {
        return None;
    }
    let host = |entry: &[&str]| matches!(entry,["http-host","host","equals","values","{",value,"}"] if hostname(value));
    let path = |entry: &[&str]| matches!(entry,["http-uri","path","starts-with","values","{",value,"}"] if value.strip_prefix('/').is_some_and(simple));
    let second = group(&mut entries, "1")?;
    if entries.is_empty() {
        return (host(second) || path(second)).then_some(method);
    }
    (host(second) && path(group(&mut entries, "2")?) && entries.is_empty()).then_some(method)
}

pub(super) fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 4096
        || !change.contains("http-method ")
        || !paired::lab(base)
        || !codes.contains(&"LTM_POLICY_SCOPE")
        || !codes.contains(&"ROLLBACK_REQUIRED")
        || !codes.iter().all(|code| {
            matches!(
                *code,
                "LTM_POLICY_SCOPE"
                    | "ROLLBACK_REQUIRED"
                    | "WAF_MISSING_FALLBACK"
                    | "WAF_FALLBACK_ACTION"
                    | "POLICY_SHADOW"
                    | "POLICY_VALUES"
                    | "UNRESOLVED"
                    | "ASM_HTTP_REQUIRED"
                    | "ASM_DISABLED"
            )
        })
    {
        return None;
    }
    let rows: Vec<_> = change.lines().collect();
    let changes = tx["changes"].as_array()?;
    if !(6..=7).contains(&rows.len())
        || changes.len() != rows.len()
        || changes.iter().any(|c| c["action"] != "create")
    {
        return None;
    }
    let policy = rows[rows.len() - 2]
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    let settings = parse(&rows, &policy)?;
    let method = conditions(settings.conditions)?;
    if settings.missing_pool != codes.contains(&"UNRESOLVED")
        || settings.shadowed != codes.contains(&"POLICY_SHADOW")
        || matches!(settings.fallback, Fallback::Uncovered)
            != codes.contains(&"WAF_MISSING_FALLBACK")
        || matches!(settings.fallback, Fallback::PoolOnly) != codes.contains(&"WAF_FALLBACK_ACTION")
        || matches!(settings.fallback, Fallback::Disable) != codes.contains(&"ASM_DISABLED")
    {
        return None;
    }
    decision(settings, method)
}

fn decision(service: Policy<'_>, method: Method) -> Option<Value> {
    use Method::*;
    let issue = match method {
        Proxy => Some("Use a request event for this method condition. Check whether the listener requires an explicit HTTP proxy."),
        Response => Some("Match the method on the incoming request before forwarding to the pool."),
        Missing | Empty => Some("Specify at least one literal method in the values list."),
        Field => Some("Use the method selector all. Put path matching in a separate HTTP URI condition."),
        Operator => Some("Replace the invalid method comparison with equals and review the intended set of methods."),
        _ => None,
    };
    if let Some(action) = issue {
        return risk("METHOD_CONDITION", action);
    }
    if !service.http {
        return risk("METHOD_HTTP", "Attach an HTTP profile to the listener. Client SSL alone does not supply HTTP method inspection.");
    }
    if service.missing_pool {
        return risk("METHOD_POOL", "Include the selected pool and check its partition and members before attaching the forwarding policy.");
    }
    let note = match service.fallback {
        Fallback::PoolOnly => return risk(
            "METHOD_WAF_ACTION",
            "Forwarding alone leaves the fallback rule without an ASM action. Explicitly enable the intended WAF policy on that rule.",
        ),
        Fallback::Uncovered => return risk(
            "METHOD_WAF_FALLBACK",
            "Add a final unconditional rule enabling the intended WAF policy for requests outside the method condition.",
        ),
        Fallback::Disable if service.shadowed => return None,
        Fallback::Disable =>
            "The fallback disables WAF for requests outside the method rule. Review this exception and verify protection on both paths.",
        Fallback::Forward | Fallback::Enable if service.shadowed =>
            "The unconditional rule has an earlier ordinal. Place the specific method rule first to avoid shadowing.",
        Fallback::Enable =>
            "Both branches select the WAF policy. Confirm its publication and enforcement on matching and unmatched requests.",
        Fallback::Forward if matches!(method, Except) =>
            "Check which methods reach the selected pool after the exclusion, including unexpected methods.",
        Fallback::Forward if matches!(method, Sensitive | Insensitive) =>
            "Test the intended method spelling and capitalization on both branches.",
        Fallback::Forward =>
            "Check the selected pool for matching and nonmatching requests, including client method spelling.",
    };
    let action = format!("{note} Validate traffic and rollback separately.");
    Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"METHOD_SERVICE","action":action}))
}
