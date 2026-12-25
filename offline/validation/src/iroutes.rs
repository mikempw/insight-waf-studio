//! Forward advisory for a single literal pool action in one event. Match
//! complete declarations and a fixed grammar. There is no Tcl interpreter.
use crate::{
    paired,
    routing::group,
    sites::{address, common, port, simple},
};
use serde_json::{json, Value};

fn words(line: &str) -> Vec<&str> {
    line.split_ascii_whitespace().collect()
}

pub(super) fn backend<'a>(
    node_line: &'a str,
    pool_line: &'a str,
) -> Option<(&'a str, &'a str, &'a str)> {
    let node_fields = words(node_line);
    let ["ltm", "node", node, "{", "address", ip, "}"] = node_fields.as_slice() else {
        return None;
    };
    let pool_fields = words(pool_line);
    let ["ltm", "pool", pool, "{", "members", "{", member, "{", "address", addr, "}", "}", "monitor", "/Common/http", "}"] =
        pool_fields.as_slice()
    else {
        return None;
    };
    let (name, service) = member.split_once(':')?;
    address(ip)?;
    port(service)?;
    (*node == name && ip == addr).then_some((node, pool, ip))
}

fn quoted(s: &str) -> Option<&str> {
    s.strip_prefix('"')?.strip_suffix('"')
}

pub(super) fn hostname(s: &str) -> bool {
    s.ends_with(".invalid")
        && s.len() <= 253
        && s.split('.')
            .all(|label| simple(label) && !label.contains('_') && !label.ends_with('-'))
}

fn event(line: &str) -> Option<(bool, &str)> {
    let tokens = words(line.strip_prefix("    when ")?);
    match tokens.as_slice() {
        ["CLIENT_ACCEPTED", "{", "pool", target, "}"] => Some((false, target)),
        ["HTTP_REQUEST", "{", "pool", target, "}"] => Some((true, target)),
        ["HTTP_REQUEST", "{", "if", "{", "[HTTP::path]", "starts_with", path, "}", "{", "pool", target, "}", "}"]
            if simple(quoted(path)?.strip_prefix('/')?) =>
        {
            Some((true, target))
        }
        ["HTTP_REQUEST", "{", "if", "{", "[HTTP::host]", "eq", host, "}", "{", "pool", target, "}", "}"]
            if hostname(quoted(host)?) =>
        {
            Some((true, target))
        }
        _ => None,
    }
}

enum Stack {
    Http,
    Https,
    Explicit,
    Tcp,
    Tls,
    Udp,
    Fast,
    FastHttp,
}

fn profiles(protocol: &str, fields: &[&str]) -> Option<Stack> {
    use Stack::*;
    Some(match (protocol, fields) {
        ("tcp", ["/Common/tcp", "{", "}", "/Common/http", "{", "}"]) => Http,
        (
            "tcp",
            ["/Common/tcp", "{", "}", "/Common/http", "{", "}", "/Common/clientssl", "{", "context", "clientside", "}"],
        ) => Https,
        ("tcp", ["/Common/tcp", "{", "}", "/Common/http", "{", "context", "all", "}"]) => Explicit,
        ("tcp", ["/Common/tcp", "{", "}"]) => Tcp,
        (
            "tcp",
            ["/Common/tcp", "{", "}", "/Common/clientssl", "{", "context", "clientside", "}"],
        ) => Tls,
        ("udp", ["/Common/udp", "{", "}"]) => Udp,
        ("tcp", ["/Common/fastL4", "{", "}"]) => Fast,
        ("tcp", ["/Common/fastL4", "{", "}", "/Common/http", "{", "}"]) => FastHttp,
        _ => return None,
    })
}

pub(super) fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 3072
        || !codes.contains(&"IRULE_STATIC")
        || !codes.contains(&"ROLLBACK_REQUIRED")
        || !paired::lab(base)
        || !change.lines().all(|line| {
            line.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b" {}_./:-[]\"".contains(&c))
        })
    {
        return None;
    }
    let changes = tx["changes"].as_array()?;
    if changes.len() != 6 || changes.iter().any(|c| c["action"] != "create") {
        return None;
    }
    let lines = change.lines().collect::<Vec<_>>();
    let [a, b, c, d, header, body, "}", listener] = lines.as_slice() else {
        return None;
    };
    let (n1, main, ip1) = backend(a, b)?;
    let (n2, shop, ip2) = backend(c, d)?;
    let declaration = words(header);
    let ["ltm", "rule", rule, "{"] = declaration.as_slice() else {
        return None;
    };
    let (http_event, target) = event(body)?;
    let vip = words(listener);
    let ["ltm", "virtual", name, "{", "destination", dest, "ip-protocol", protocol, options @ .., "}"] =
        vip.as_slice()
    else {
        return None;
    };
    let (ip, service) = dest.strip_prefix("/Common/")?.split_once(':')?;
    address(ip)?;
    port(service)?;
    let names = [n1, n2, main, shop, *rule, *name];
    if ip1 == ip2
        || ip == ip1
        || ip == ip2
        || names
            .iter()
            .enumerate()
            .any(|(i, n)| !common(n) || names[..i].contains(n))
    {
        return None;
    }
    let (fallback, mut rest) = match options {
        ["pool", p, tail @ ..] if *p == main => (true, tail),
        other => (false, other),
    };
    let stack = profiles(protocol, group(&mut rest, "profiles")?)?;
    let bindings = match rest {
        [] => 0,
        ["rules", "{", r, "}"] if r == rule => 1,
        ["rules", "{", r, r2, "}"] if r == rule && r2 == rule => 2,
        _ => return None,
    };

    // Do not combine independent variations into claims for untested stacks.
    use Stack::*;
    let (extra, advice) = match (stack, bindings, fallback, target) {
        (Http | Https | Explicit, 1, true, t) if t == shop => (
            None,
            "Check matching and unmatched requests against both pools.",
        ),
        (Tcp | Tls | Udp | Fast, 1, true, t) if t == shop && !http_event => (
            None,
            "Check CLIENT_ACCEPTED timing and pool selection on this transport.",
        ),
        (Http, 1, false, t) if t == shop => (
            None,
            "There is no default pool. Check requests that do not execute the pool action.",
        ),
        (Http, 1, true, t) if t == main => (None, "The rule and the default select the same pool."),
        (Http | Tcp, 0, true, t) if t == shop => (
            None,
            "The rule is detached. It cannot direct this listener to its target pool.",
        ),
        (Http, 2, true, t) if t == shop => (
            Some("DUPLICATE_REF"),
            "Remove the duplicate attachment. Do not infer repeated execution.",
        ),
        (FastHttp, 1, true, t) if t == shop => (
            Some("FASTL4_CONFLICT"),
            "Check FastL4 compatibility with HTTP and the event using traffic tests.",
        ),
        _ => return None,
    };
    if codes.len() != 2 + usize::from(extra.is_some())
        || extra.is_some_and(|code| !codes.contains(&code))
    {
        return None;
    }
    Some(
        json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"IRULE_SERVICE",
        "action":format!("{advice} This static check does not execute Tcl, verify traffic or establish rollback.")}),
    )
}
