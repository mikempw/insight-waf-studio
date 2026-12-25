//! A published WAF application must describe both pools and the complete
//! routing graph. Keep this grammar separate from standalone WAF examples.
use super::{address, common, group, port, risk, simple};
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn host(name: &str) -> bool {
    name.len() <= 253
        && name.ends_with(".invalid")
        && name
            .split('.')
            .all(|l| simple(l) && !l.contains('_') && !l.ends_with('-'))
}

fn rule(s: &str) -> bool {
    simple(s) && !matches!(s, "all" | "none" | "default")
}

fn segment(s: &str) -> bool {
    s.strip_prefix('/').is_some_and(simple)
}

// Check the extracted service itself. DNS preconditions are evaluated
// separately by the caller before any positive advisory can be returned.
pub(super) fn service(change: &str, hostname: &str) -> Option<Value> {
    let lines: Vec<Vec<_>> = change
        .lines()
        .map(|s| s.split_ascii_whitespace().collect())
        .collect();
    if !matches!(lines.len(), 7 | 8) || !host(hostname) {
        return None;
    }
    let mut names = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    let mut pools = Vec::new();
    for pair in lines[..4].chunks_exact(2) {
        let ["ltm", "node", node, "{", "address", ip, "}"] = pair[0].as_slice() else {
            return None;
        };
        let ["ltm", "pool", pool, "{", "members", "{", member, "{", "address", addr, "}", "}", "monitor", "/Common/http", "}"] =
            pair[1].as_slice()
        else {
            return None;
        };
        let (reference, p) = member.split_once(':')?;
        port(p)?;
        if !common(node)
            || !common(pool)
            || !names.insert(*node)
            || !names.insert(*pool)
            || *node != reference
            || ip != addr
            || !addresses.insert(address(ip)?)
        {
            return None;
        }
        pools.push(*pool);
    }
    let ["asm", "policy", guard, "{", state, "policy-type", "security", "blocking-mode", blocking, "policy-builder", "disabled", "encoding", "utf-8", "}"] =
        lines[4].as_slice()
    else {
        return None;
    };
    if !common(guard) || !names.insert(*guard) {
        return None;
    }
    let mut caution = match (*state, *blocking) {
        ("active", "enabled") => None,
        ("inactive", "enabled") => {
            Some("The WAF policy is inactive. Verify activation and publication.")
        }
        ("active", "disabled") => {
            Some("Blocking is disabled. Confirm whether the WAF should enforce the policy.")
        }
        _ => return None,
    };
    let ["ltm", "policy", front, "{", fields @ .., "}"] = lines[5].as_slice() else {
        return None;
    };
    if !common(front) || !names.insert(*front) {
        return None;
    }
    let mut fields = fields;
    let separate = lines.len() == 8;
    match (separate, group(&mut fields, "controls")?) {
        (true, ["asm"]) | (false, ["asm", "forwarding"]) => (),
        _ => return None,
    }
    if group(&mut fields, "requires")? != ["http"] {
        return None;
    }
    let mut rules = group(&mut fields, "rules")?;
    match fields {
        ["strategy", "/Common/first-match"] => (),
        ["strategy", "/Common/first-match", "status", "draft"] if caution.is_none() => {
            caution=Some("The selection policy is a draft. Confirm that a published policy handles requests.");
        }
        _ => return None,
    }
    let first = *rules.first()?;
    if !rule(first) {
        return None;
    }
    let ["ordinal", "0", tail @ ..] = group(&mut rules, first)? else {
        return None;
    };
    let mut tail = tail;
    let condition = group(&mut tail, "conditions")?;
    let mismatch = match condition {
        ["0", "{", "http-uri", "path", "starts-with", "values", "{", p, "}", "}"] if segment(p) => {
            false
        }
        ["0", "{", "http-host", "host", "equals", "values", "{", name, "}", "}"]
            if !separate && host(name) =>
        {
            !name.eq_ignore_ascii_case(hostname)
        }
        _ => return None,
    };
    let ["0", "{", "asm", "enable", "policy", policy, "}", more @ ..] =
        group(&mut tail, "actions")?
    else {
        return None;
    };
    let forward = ["forward", "select", "pool", pools[1]];
    let valid_forward = if separate {
        more.is_empty()
    } else {
        matches!(more,["1","{",action @ ..,"}"] if action==forward)
    };
    if !tail.is_empty() || policy != guard || !valid_forward {
        return None;
    }
    let fallback = !rules.is_empty();
    if fallback {
        let second = *rules.first()?;
        if !rule(second)
            || second == first
            || group(&mut rules, second)?
                != [
                    "ordinal", "1", "actions", "{", "0", "{", "asm", "enable", "policy", guard,
                    "}", "}",
                ]
            || !rules.is_empty()
        {
            return None;
        }
    }
    let mut bindings = vec![*front, "{", "}"];
    if separate {
        let ["ltm", "policy", route, "{", "controls", "{", "forwarding", "}", "requires", "{", "http", "}", "rules", "{", name, "{", "ordinal", "0", actions @ .., "}", "}", "strategy", "/Common/first-match", "}"] =
            lines[6].as_slice()
        else {
            return None;
        };
        let mut actions = actions;
        if !rule(name)
            || !common(route)
            || !names.insert(*route)
            || group(&mut actions, "conditions")? != condition
            || !matches!(actions,["actions","{","0","{",action @ ..,"}","}"] if action==forward)
        {
            return None;
        }
        bindings.extend([*route, "{", "}"]);
    }
    let ["ltm", "virtual", vip, "{", "destination", target, "ip-protocol", "tcp", "pool", default, "profiles", "{", "/Common/tcp", "{", "}", "/Common/http", "{", "}", "/Common/websecurity", "{", "}", more @ .., "}"] =
        lines.last()?.as_slice()
    else {
        return None;
    };
    if !common(vip) || !names.insert(*vip) || *default != pools[0] {
        return None;
    }
    let (ip, p) = target.strip_prefix("/Common/")?.split_once(':')?;
    port(p)?;
    if addresses.contains(&address(ip)?) {
        return None;
    }
    let policies = match more {
        ["/Common/clientssl", "{", "context", "clientside", "}", "}", rest @ ..] => rest,
        ["}", rest @ ..] if p == "443" && caution.is_none() => {
            caution = Some(
                "The web listener uses port 443 without client SSL. Confirm where TLS terminates.",
            );
            rest
        }
        _ => return None,
    };
    if !matches!(policies,["policies","{",attached @ ..,"}"] if attached==bindings) {
        return None;
    }
    if !fallback {
        if caution.is_some() || mismatch {
            return None;
        }
        return risk("WAF_MISSING_FALLBACK","Add an unconditional ASM enable rule after the specific rule. Check the intended WAF for every unmatched request.");
    }
    let action = if mismatch {
        if caution.is_some() {
            return None;
        }
        "The Wide IP differs from the HTTP host condition. Verify the requested hostname and the fallback policy."
    } else {
        caution.unwrap_or("Test matched and unmatched requests on the local listener and verify WAF enforcement separately.")
    };
    Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","action":action}))
}
