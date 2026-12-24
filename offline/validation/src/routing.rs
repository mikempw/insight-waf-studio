//! Forward advisory for an isolated two-pool HTTP service. An accepted
//! declaration says nothing about publication, request handling or recovery.
use crate::paired;
use serde_json::{json, Value};

pub(super) fn common(s: &str) -> bool {
    s.strip_prefix("/Common/").is_some_and(|n| {
        n.len() <= 63
            && n.contains('_')
            && n.starts_with(|c: char| c.is_ascii_alphabetic())
            && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

pub(super) fn group<'a, 'b>(row: &mut &'b [&'a str], key: &str) -> Option<&'b [&'a str]> {
    let [k, "{", rest @ ..] = *row else {
        return None;
    };
    if *k != key {
        return None;
    }
    let mut depth = 1;
    for (i, t) in rest.iter().enumerate() {
        match *t {
            "{" => depth += 1,
            "}" => depth -= 1,
            _ => (),
        }
        if depth == 0 {
            *row = &rest[i + 1..];
            return Some(&rest[..i]);
        }
    }
    None
}

pub(super) fn risk(code: &str, action: &str) -> Option<Value> {
    Some(json!({"prediction":"REJECTION_RISK","code":code,"action":action}))
}
fn possible() -> Option<Value> {
    Some(
        json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"HTTP_FORWARDING",
 "action":"Inspect rule order, policy publication and the selected pool for matching and unmatched requests. Check actual traffic and rollback separately."}),
    )
}

pub fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 4096
        || !paired::lab(base)
        || !codes.iter().any(|c| {
            matches!(
                *c,
                "LTM_POLICY_SCOPE" | "FORWARD_POLICY_SCOPE" | "POLICY_SHADOW"
            )
        })
        || !codes.iter().all(|c| {
            matches!(
                *c,
                "LTM_POLICY_SCOPE"
                    | "FORWARD_POLICY_SCOPE"
                    | "POLICY_SHADOW"
                    | "POLICY_ORDINAL"
                    | "POLICY_EMPTY"
                    | "POLICY_DRAFT"
                    | "POLICY_VALUES"
                    | "POLICY_ENTRY"
                    | "POLICY_MULTIPLE_FORWARD"
                    | "ROLLBACK_REQUIRED"
            )
        })
    {
        return None;
    }
    let changes = tx["changes"].as_array()?;
    if changes.len() != 6 || changes.iter().any(|o| o["action"] != "create") {
        return None;
    }
    let rows: Vec<Vec<_>> = change
        .lines()
        .map(|l| l.split_ascii_whitespace().collect())
        .collect();
    let [na, pa, nb, pb, p, v] = rows.as_slice() else {
        return None;
    };
    let mut pools = Vec::new();
    for (n, p, ip) in [(na, pa, "192.0.2.61"), (nb, pb, "192.0.2.62")] {
        let ["ltm", "node", node, "{", "address", address, "}"] = n.as_slice() else {
            return None;
        };
        let ["ltm", "pool", pool, "{", "members", "{", member, "{", "address", addr, "}", "}", "monitor", "/Common/http", "}"] =
            p.as_slice()
        else {
            return None;
        };
        if !common(node)
            || !common(pool)
            || *address != ip
            || *addr != ip
            || member.strip_suffix(":8080") != Some(*node)
        {
            return None;
        }
        pools.push(*pool);
    }
    let ["ltm", "policy", policy, "{", mut_fields @ .., "}"] = p.as_slice() else {
        return None;
    };
    let ["ltm", "virtual", vip, "{", "destination", "/Common/198.51.100.96:80", "ip-protocol", proto, service @ .., "}"] =
        v.as_slice()
    else {
        return None;
    };
    if !common(policy) || !common(vip) {
        return None;
    }
    let (default, mut tail) = match service {
        ["pool", name, t @ ..] if *name == pools[0] => (true, t),
        ["profiles", ..] => (false, service),
        _ => return None,
    };
    let profiles = group(&mut tail, "profiles")?;
    let attached = match tail {
        [] => false,
        ["policies", "{", name, "{", "}", "}"] if name == policy => true,
        _ => return None,
    };
    let mut fields = mut_fields;
    let controls = group(&mut fields, "controls");
    let requires = group(&mut fields, "requires");
    let rules = group(&mut fields, "rules")?;
    let strategy = match fields {
        [] => None,
        ["strategy", name] => Some(*name),
        ["strategy", "/Common/first-match", "status", "draft"] => Some("draft"),
        _ => return None,
    };
    let normal = controls == Some(&["forwarding"][..])
        && requires == Some(&["http"][..])
        && strategy == Some("/Common/first-match");
    let http = matches!(
        (*proto, profiles),
        ("tcp", ["/Common/tcp", "{", "}", "/Common/http", "{", "}"])
    );
    let standard = normal && http && attached && default;
    let mut rest = rules;
    if rules.is_empty() && standard {
        return no_rules();
    }
    let first = rest.first().copied()?;
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_') {
        return None;
    }
    let mut r = group(&mut rest, first)?;
    if !rest.is_empty() {
        if !standard {
            return None;
        }
        return ordered(r, rest, first, pools[1], pools[0]);
    }
    let ordinal = match r {
        ["ordinal", "0", body @ ..] => {
            r = body;
            true
        }
        _ => false,
    };
    let conditions = group(&mut r, "conditions");
    let actions = group(&mut r, "actions")?;
    if !r.is_empty() {
        return None;
    }
    let simple = matches!(
        conditions,
        Some(
            [
                "0",
                "{",
                "http-host",
                "host",
                "equals",
                "values",
                "{",
                "shop.example.invalid",
                "}",
                "}"
            ] | [
                "0",
                "{",
                "http-uri",
                "path",
                "starts-with",
                "values",
                "{",
                "/shop",
                "}",
                "}"
            ] | [
                "0",
                "{",
                "http-host",
                "host",
                "equals",
                "values",
                "{",
                "shop.example.invalid",
                "}",
                "}",
                "1",
                "{",
                "http-uri",
                "path",
                "starts-with",
                "values",
                "{",
                "/shop",
                "}",
                "}"
            ]
        )
    );
    let forward = matches!(actions,["0","{","forward","select","pool",name,"}"] if *name==pools[1]);
    if !standard {
        if !(ordinal && simple && forward) {
            return None;
        }
        if normal && default && attached {
            return match (*proto, profiles) {
                ("tcp", ["/Common/tcp", "{", "}", "/Common/http", "{", "context", "all", "}"]) => {
                    possible()
                }
                ("tcp", ["/Common/tcp", "{", "}"]) | ("udp", ["/Common/udp", "{", "}"]) => {
                    no_http()
                }
                _ => None,
            };
        }
        if !http {
            return None;
        }
        if normal && attached != default {
            return possible();
        }
        if !(attached && default) {
            return None;
        }
        return settings(controls, requires, strategy);
    }
    if simple && forward {
        return possible();
    }
    if !ordinal {
        return None;
    }
    if !forward {
        if !simple {
            return None;
        }
        return action(actions, pools[1], pools[0]);
    }
    condition(conditions)
}

fn ordered<'a>(
    mut a: &'a [&'a str],
    mut rest: &'a [&'a str],
    first: &str,
    target: &str,
    default: &str,
) -> Option<Value> {
    let second = rest.first().copied()?;
    if second == first
        || second.is_empty()
        || !second.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_')
    {
        return None;
    }
    let mut b = group(&mut rest, second)?;
    if !rest.is_empty() {
        return None;
    }
    let mut order = Vec::new();
    for (r, pool) in [(&mut a, target), (&mut b, default)] {
        let ordinal = match *r {
            ["ordinal", o, body @ ..] => {
                *r = body;
                Some(*o)
            }
            _ => None,
        };
        order.push(ordinal);
        match group(r, "conditions") {
            Some(
                ["0", "{", "http-uri", "path", "equals", "values", "{", "/shop/cart", "}", "}"]
                | ["0", "{", "http-uri", "path", "starts-with", "values", "{", "/shop", "}", "}"]
                | ["0", "{", "http-host", "host", "equals", "values", "{", "shop.example.invalid", "}", "}"],
            )
            | None => (),
            _ => return None,
        }
        if !matches!(group(r,"actions")?,["0","{","forward","select","pool",name,"}"] if *name==pool)
            || !r.is_empty()
        {
            return None;
        }
    }
    ordinal_result(&order)
}

// Unknown keyword-shaped settings with underscores follow the parser
// rejection seen in the paired invalid-operator and action controls.
fn malformed_keyword(token: &str) -> bool {
    token.contains('_')
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn condition(c: Option<&[&str]>) -> Option<Value> {
    let Some(c) = c else { return possible() };
    let bad = || {
        risk("HTTP_CONDITION","Choose one HTTP field, a compatible selector and comparison, and supply at least one literal value.")
    };
    match c {
        ["0", "{", kind, field, op, "values", "{", _, "}", "}"]
            if malformed_keyword(op)
                && matches!(
                    (*kind, *field),
                    ("http-host", "host") | ("http-uri", "path" | "all")
                ) =>
        {
            bad()
        }
        ["0", "{", "http-uri", "path", "starts-with", "}"]
        | ["0", "{", "http-uri", "path", "starts-with", "values", "{", "}", "}"] => bad(),
        ["0", "{", "path", "equals", "values", "{", "/shop", "}", "}"]
        | ["0", "{", "http-host", "http-uri", "equals", "values", "{", "/shop", "}", "}"]
        | ["0", "{", "http-uri", "path", "equals", "starts-with", "values", "{", "/shop", "}", "}"]
        | ["0", "{", "http-uri", "path", "case-sensitive", "case-insensitive", "equals", "values", "{", "/shop", "}", "}"]
        | ["0", "{", "http-host", "path", "equals", "values", "{", "/shop", "}", "}"] => bad(),
        ["0", "{", "http-uri", "host", "equals", "values", "{", "shop.example.invalid", "}", "}"] => {
            possible()
        }
        [] => bad(),
        ["0", "{", "http-uri", "path", "starts-with", "values", "{", "/shop", "}", "}", "0", "{", "http-host", "host", "equals", "values", "{", "shop.example.invalid", "}", "}"] => {
            possible()
        }
        _ => None,
    }
}
fn action(a: &[&str], pool: &str, default: &str) -> Option<Value> {
    let bad = || {
        risk(
            "HTTP_ACTION",
            "Use one forward select pool action with a declared destination pool.",
        )
    };
    match a {
        [] | ["0", "{", "forward", "select", "}"] => bad(),
        ["0", "{", "forward", "select", key, p, "}"] if malformed_keyword(key) && *p == pool => {
            bad()
        }
        ["0", "{", "forward", "pool", p, "}"] if *p == pool => possible(),
        ["0", "{", "forward", "select", "pool", p, "}", "0" | "1", "{", "forward", "select", "pool", q, "}"]
            if *p == pool && *q == default =>
        {
            possible()
        }
        _ => None,
    }
}
fn no_rules() -> Option<Value> {
    risk("HTTP_RULE", "Add a named rule with a forwarding action.")
}
fn no_http() -> Option<Value> {
    risk(
        "HTTP_PROFILE",
        "Use TCP and attach an HTTP profile for an HTTP request condition.",
    )
}
fn settings(
    controls: Option<&[&str]>,
    requires: Option<&[&str]>,
    strategy: Option<&str>,
) -> Option<Value> {
    match (controls, requires, strategy) {
        (
            Some(["forwarding"]),
            Some(["http"]),
            Some("draft" | "/Common/best-match" | "/Common/all-match"),
        ) => possible(),
        (Some(["forwarding"]), Some(["http"]), name) if name.is_none_or(common) => risk(
            "HTTP_STRATEGY",
            "Specify an available policy strategy and review rule order.",
        ),
        (Some(["forwarding"]), None | Some(["tcp"]), Some("/Common/first-match")) => risk(
            "HTTP_REQUIREMENT",
            "Include HTTP in the policy requirements.",
        ),
        (None, Some(["http"]), Some("/Common/first-match")) => {
            risk("HTTP_CONTROL", "Declare the forwarding control.")
        }
        _ => None,
    }
}
fn ordinal_result(order: &[Option<&str>]) -> Option<Value> {
    match order {
        [Some("0"), Some("1")] | [None, None] | [None, Some("1")] => possible(),
        [Some("1"), Some("1")] => possible(),
        [Some(x), Some(y)]
            if [*x, *y].iter().any(|v| {
                let n = v.strip_prefix('-').unwrap_or(v);
                !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && v.parse::<u32>().is_err()
            }) =>
        {
            risk(
                "HTTP_ORDINAL",
                "Give each rule a distinct unsigned ordinal.",
            )
        }
        _ => None,
    }
}
