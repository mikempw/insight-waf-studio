//! Advisory for the measured two-pool WAF service topology. Verify the
//! entire graph before interpreting the single setting under comparison.
//! Never turn attachment acceptance into evidence of HTTP enforcement.
use crate::{
    paired,
    routing::{common, group, risk},
};
use serde_json::{json, Value};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Variation {
    Transparent,
    Inactive,
    Draft,
    Late,
    Disable,
    TwoActions,
    NoControl,
    RequiresTcp,
    Strategy,
    MissingWeb,
    MissingHttp,
    Unattached,
    ForwardFirst,
    ReverseLinks,
    Host,
    Fallback,
    Exception,
    DefaultOff,
    NoFallback,
    Empty,
    Tie,
    Early,
    Gap,
    Second,
    PoolOnly,
    PoolAndWaf,
}

fn rule_name(s: &str) -> bool {
    !matches!(s, "all" | "none" | "default")
        && s.len() <= 63
        && s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
fn actions(a: &[&str], guard: &str, target: &str, d: &mut Vec<Variation>) -> Option<bool> {
    use Variation::*;
    let mut forward = false;
    let mut enabled = false;
    let mut rest = a;
    for id in ["0", "1", "2"] {
        if rest.is_empty() {
            break;
        }
        match group(&mut rest, id)? {
            ["asm", "enable", "policy", p] if *p == guard && !enabled => {
                enabled = true;
                if forward {
                    d.push(ForwardFirst)
                }
            }
            ["asm", "disable"] if id == "0" => {
                d.push(Disable);
                enabled = true
            }
            ["asm", "disable"] if enabled => d.push(TwoActions),
            ["forward", "select", "pool", p] if *p == target && !forward => forward = true,
            _ => return None,
        }
    }
    (enabled && rest.is_empty()).then_some(forward)
}

fn front(
    row: &[&str],
    guard: &str,
    pool: &str,
    main: &str,
    split: bool,
    d: &mut Vec<Variation>,
) -> Option<()> {
    use Variation::*;
    let mut fields = row;
    let controls = group(&mut fields, "controls")?;
    match group(&mut fields, "requires")? {
        ["http"] => (),
        ["tcp"] => d.push(RequiresTcp),
        _ => return None,
    }
    let mut rules = group(&mut fields, "rules")?;
    match fields {
        ["strategy", "/Common/first-match"] => (),
        ["strategy", "/Common/first-match", "status", "draft"] => d.push(Draft),
        ["strategy", "/Common/best-match" | "/Common/all-match"] => d.push(Strategy),
        _ => return None,
    }
    let first = *rules.first()?;
    if !rule_name(first) {
        return None;
    }
    let ["ordinal", order @ ("0" | "1"), r @ ..] = group(&mut rules, first)? else {
        return None;
    };
    if *order == "1" {
        d.push(Early)
    }
    let mut r = r;
    let conditional = match group(&mut r, "conditions") {
        Some(["0", "{", "http-uri", "path", "starts-with", "values", "{", "/shop", "}", "}"]) => {
            true
        }
        Some(
            ["0", "{", "http-host", "host", "equals", "values", "{", "shop.example.invalid", "}", "}"],
        ) => {
            d.push(Host);
            true
        }
        None => false,
        _ => return None,
    };
    let forward = actions(group(&mut r, "actions")?, guard, pool, d)?;
    if !r.is_empty()
        || (forward && split)
        || (!conditional && (split || forward || !rules.is_empty()))
    {
        return None;
    }
    match (forward, controls) {
        (true, ["asm", "forwarding"]) | (false, ["asm"]) => (),
        (true, ["asm"]) => d.push(NoControl),
        _ => return None,
    }
    if conditional && rules.is_empty() {
        d.push(NoFallback)
    }
    if !rules.is_empty() {
        let second = *rules.first()?;
        if first == second || !rule_name(second) {
            return None;
        }
        match group(&mut rules, second)? {
            ["ordinal", "1", "conditions", "{", "}", "actions", "{", "0", "{", "asm", "enable", "policy", p, "}", "}"]
                if *p == guard =>
            {
                d.push(Empty)
            }
            ["ordinal", "1", "conditions", "{", "0", "{", "http-uri", "path", "starts-with", "values", "{", "/", "}", "}", "}", "actions", "{", "0", "{", "asm", "enable", "policy", p, "}", "}"]
                if *p == guard =>
            {
                d.push(Second)
            }
            ["ordinal", "1", "actions", "{", "0", "{", "forward", "select", "pool", p, "}", "}"]
                if forward && *p == main =>
            {
                d.push(PoolOnly)
            }
            ["ordinal", "1", "actions", "{", "0", "{", "asm", "enable", "policy", p, "}", "1", "{", "forward", "select", "pool", m, "}", "}"]
                if forward && *p == guard && *m == main =>
            {
                d.push(PoolAndWaf)
            }
            ["ordinal", pos @ ("0" | "10"), "actions", "{", "0", "{", "asm", "enable", "policy", p, "}", "}"]
                if *p == guard =>
            {
                match (*order, *pos) {
                    ("0", "0") => d.push(Tie),
                    ("1", "0") => (),
                    ("0", "10") => d.push(Gap),
                    _ => return None,
                }
            }
            ["ordinal", "1", "actions", "{", "0", "{", "asm", "enable", "policy", p, "}", "}"]
                if *p == guard =>
            {
                if d.last() == Some(&Disable) {
                    *d.last_mut()? = Exception
                } else {
                    d.push(Fallback)
                }
            }
            ["ordinal", "1", "actions", "{", "0", "{", "asm", "disable", "}", "}"] => {
                d.push(DefaultOff)
            }
            _ => return None,
        }
    }
    rules.is_empty().then_some(())
}

pub fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    use Variation::*;
    if change.len() > 4096
        || !paired::lab(base)
        || !codes.iter().all(|c| {
            matches!(
                *c,
                "LTM_POLICY_SCOPE"
                    | "FORWARD_POLICY_SCOPE"
                    | "ASM_ASSOCIATION"
                    | "ASM_DISABLED"
                    | "ASM_WEBSECURITY"
                    | "ASM_HTTP_REQUIRED"
                    | "POLICY_DRAFT"
                    | "ROLLBACK_REQUIRED"
                    | "WAF_COVERAGE"
                    | "WAF_MISSING_FALLBACK"
                    | "WAF_FALLBACK_ACTION"
                    | "POLICY_SHADOW"
                    | "POLICY_ORDINAL"
                    | "POLICY_EMPTY"
                    | "WAF_ATTACHMENT_SCOPE"
            )
        })
    {
        return None;
    }
    let rows: Vec<_> = change
        .lines()
        .map(|l| l.split_ascii_whitespace().collect::<Vec<_>>())
        .collect();
    let changes = tx["changes"].as_array()?;
    if !matches!(rows.len(), 7 | 8)
        || rows.len() != changes.len()
        || changes.iter().any(|o| o["action"] != "create")
    {
        return None;
    }
    let mut pools = Vec::new();
    for (pair, ip) in rows[..4].chunks_exact(2).zip(["192.0.2.71", "192.0.2.72"]) {
        let ["ltm", "node", node, "{", "address", address, "}"] = pair[0].as_slice() else {
            return None;
        };
        let ["ltm", "pool", pool, "{", "members", "{", member, "{", "address", addr, "}", "}", "monitor", "/Common/http", "}"] =
            pair[1].as_slice()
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
    let mut d = Vec::new();
    let middle = &rows[4..rows.len() - 1];
    let (asm, bindings) = match middle {
        [a, b @ ..] if a.first() == Some(&"asm") => (a, b),
        [b @ .., a] => {
            d.push(Late);
            (a, b)
        }
        _ => return None,
    };
    let ["asm", "policy", guard, "{", state, "policy-type", "security", "blocking-mode", blocking, "policy-builder", "disabled", "encoding", "utf-8", "}"] =
        asm.as_slice()
    else {
        return None;
    };
    if !common(guard) {
        return None;
    }
    match (*state, *blocking) {
        ("active", "enabled") => (),
        ("inactive", "enabled") => d.push(Inactive),
        ("active", "disabled") => d.push(Transparent),
        _ => return None,
    }
    let ["ltm", "policy", name, "{", policy @ .., "}"] = bindings.first()?.as_slice() else {
        return None;
    };
    if !common(name) {
        return None;
    }
    let mut linked = vec![*name];
    if let Some(other) = bindings.get(1) {
        let ["ltm", "policy", route, "{", "controls", "{", "forwarding", "}", "requires", "{", "http", "}", "rules", "{", rule, "{", "ordinal", "0", "conditions", "{", "0", "{", "http-uri", "path", "starts-with", "values", "{", "/shop", "}", "}", "}", "actions", "{", "0", "{", "forward", "select", "pool", p, "}", "}", "}", "}", "strategy", "/Common/first-match", "}"] =
            other.as_slice()
        else {
            return None;
        };
        if !common(route) || name == route || !rule_name(rule) || *p != pools[1] {
            return None;
        }
        linked.push(*route);
    }
    front(policy, guard, pools[1], pools[0], linked.len() == 2, &mut d)?;
    let ["ltm", "virtual", vip, "{", "destination", dest, "ip-protocol", "tcp", "pool", default, rest @ .., "}"] =
        rows.last()?.as_slice()
    else {
        return None;
    };
    if !common(vip) || *default != pools[0] {
        return None;
    }
    let mut rest = rest;
    let profiles = group(&mut rest, "profiles")?;
    let ["/Common/tcp", "{", "}", filters @ ..] = profiles else {
        return None;
    };
    let filters = match (*dest, filters) {
        ("/Common/198.51.100.97:80", tail) => tail,
        (
            "/Common/198.51.100.97:443",
            [tail @ .., "/Common/clientssl", "{", "context", "clientside", "}"],
        ) => tail,
        _ => return None,
    };
    match filters {
        ["/Common/http", "{", "}", "/Common/websecurity", "{", "}"] => (),
        ["/Common/http", "{", "}"] => d.push(MissingWeb),
        ["/Common/websecurity", "{", "}"] | [] => d.push(MissingHttp),
        _ => return None,
    }
    let mut actual = Vec::new();
    if let Some(mut links) = group(&mut rest, "policies") {
        while let [link, "{", "}", tail @ ..] = links {
            actual.push(*link);
            links = tail
        }
        if !links.is_empty() {
            return None;
        }
    }
    if !rest.is_empty() {
        return None;
    }
    if linked != actual {
        if linked[1..] == actual {
            d.push(Unattached)
        } else if linked.len() == 2 && linked.iter().rev().eq(actual.iter()) {
            d.push(ReverseLinks)
        } else {
            return None;
        }
    }
    verdict(&d)
}

fn verdict(d: &[Variation]) -> Option<Value> {
    use Variation::*;
    if d.contains(&NoFallback) || matches!(d, [Second] | [PoolOnly]) {
        return risk("WAF_MISSING_FALLBACK","Add an unconditional ASM enable rule after the specific rule. Check the intended WAF for every unmatched request.");
    }
    // One fallback and one other measured variation at most.
    let settings: Vec<_> = d.iter().copied().filter(|x| *x != Fallback).collect();
    let advice=match settings.as_slice(){
  [Empty]=>return risk("WAF_EMPTY","Omit the empty conditions list for an unconditional rule."),
  [MissingWeb]=>return risk("WAF_WEBSECURITY","Attach the Web Security profile and check the HTTP profile on both sides."),
  [MissingHttp]=>return risk("WAF_HTTP","Attach HTTP alongside Web Security on the TCP listener."),
  [NoControl]=>return risk("WAF_CONTROL","Include the forwarding control with the ASM control for a combined policy."),
  [RequiresTcp]=>return risk("WAF_REQUIREMENT","Require HTTP in the policy that selects the WAF."),
  [Inactive]=>"An inactive policy declaration does not establish protection. Verify activation and publication.",
  [TwoActions]=>"This rule includes conflicting ASM actions. Use a single explicit action.",
  [Transparent]=>"Blocking is disabled. Check the intended enforcement mode.",
  [Draft]=>"A draft declaration does not establish that the policy will handle requests.",
  [Unattached]=>"Attach the WAF policy to the intended service and check its request scope.",
  [Disable|Exception|DefaultOff]=>"At least one rule disables WAF. Check which requests can skip protection.",
  [Strategy]=>"Review this strategy on a VE. Offline routing only traces first-match policies.",
  []|[Host|Late|ForwardFirst|ReverseLinks|Tie|Early|Gap|PoolAndWaf]=>"Test matching and unmatched requests and verify enforcement on a VE.",
  _=>return None
 };
    Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"WAF_ROUTING","action":advice}))
}
