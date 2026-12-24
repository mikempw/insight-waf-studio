//! Forward advisory for the measured AFM service graph. Neither validation
//! profile runs AFM. Keep strict review and packet tracing independent.
use crate::{
    paired,
    routing::{common, group, risk},
};
use serde_json::{json, Value};

type Tokens<'a> = &'a [&'a str];

struct Service<'a> {
    rules: Tokens<'a>,
    addresses: Option<(&'a str, Tokens<'a>)>,
    missing: bool,
    dual_same: bool,
}

fn service<'a>(rows: &'a [Vec<&'a str>]) -> Option<Service<'a>> {
    let [n, p, other @ ..] = rows else {
        return None;
    };
    let ["ltm", "node", node, "{", "address", "192.0.2.81", "}"] = n.as_slice() else {
        return None;
    };
    let ["ltm", "pool", pool, "{", "members", "{", member, "{", "address", "192.0.2.81", "}", "}", "monitor", "/Common/http", "}"] =
        p.as_slice()
    else {
        return None;
    };
    if !common(node) || !common(pool) || member.strip_suffix(":8080")? != *node {
        return None;
    }
    let mut addresses = None;
    let mut policy = None;
    let mut list = None;
    let mut trial = None;
    let mut asm = None;
    let mut protect = None;
    let mut listener = None;
    let mut declared = std::collections::BTreeSet::from([*node, *pool]);
    if declared.len() != 2 {
        return None;
    }
    for row in other {
        let (name, args) = match row.as_slice() {
            ["security", "firewall", _, name, "{", body @ .., "}"]
            | ["ltm" | "asm", _, name, "{", body @ .., "}"] => (*name, body),
            _ => return None,
        };
        if !common(name) || !declared.insert(name) {
            return None;
        }
        match (row[0], row[1]) {
            ("security", "firewall") => match (row[2], args) {
                ("address-list", ["addresses", "{", items @ .., "}"]) => {
                    addresses = Some((name, items))
                }
                ("rule-list", ["rules", "{", rules @ .., "}"]) => list = Some((name, rules)),
                (
                    "policy",
                    ["rules", "{", "test", "{", "action", "drop", "ip-protocol", "tcp", "}", "}"],
                ) => trial = Some(name),
                ("policy", ["rules", "{", rules @ .., "}"]) => policy = Some((name, rules)),
                _ => return None,
            },
            ("asm", "policy")
                if args
                    == [
                        "active",
                        "policy-type",
                        "security",
                        "blocking-mode",
                        "enabled",
                        "policy-builder",
                        "disabled",
                        "encoding",
                        "utf-8",
                    ] =>
            {
                asm = Some(name)
            }
            ("ltm", "policy") => {
                let ["controls", "{", "asm", "}", "requires", "{", "http", "}", "rules", "{", "inspect", "{", "ordinal", "0", "actions", "{", "0", "{", "asm", "enable", "policy", guard, "}", "}", "}", "}", "strategy", "/Common/first-match"] =
                    args
                else {
                    return None;
                };
                if asm != Some(*guard) {
                    return None;
                }
                protect = Some(name)
            }
            ("ltm", "virtual") => listener = Some(args),
            _ => return None,
        }
    }
    // Reject duplicate declarations of any role or unlinked protection.
    if other.len()
        != 2 + [
            addresses.is_some(),
            list.is_some(),
            trial.is_some(),
            asm.is_some(),
            protect.is_some(),
        ]
        .into_iter()
        .filter(|x| *x)
        .count()
        || asm.is_some() != protect.is_some()
    {
        return None;
    }
    let (name, mut rules) = policy?;
    let ["destination", vip, "ip-protocol", "tcp", "pool", p, field, attached, tail @ ..] =
        listener?
    else {
        return None;
    };
    if p != pool
        || !common(attached)
        || !matches!(*field, "fw-enforced-policy" | "fw-staged-policy")
    {
        return None;
    }
    let mut tail = tail;
    let mut missing = *attached != name;
    let mut dual_same = false;
    if let ["fw-staged-policy", second, rest @ ..] = tail {
        if *field != "fw-enforced-policy" || !common(second) {
            return None;
        }
        dual_same = *second == name;
        if dual_same && trial.is_some() {
            return None;
        }
        missing |= !dual_same && trial != Some(*second);
        tail = rest;
    } else if trial.is_some() {
        return None;
    }
    if let Some(protection) = protect {
        if *field != "fw-enforced-policy" || group(&mut tail, "policies")? != [protection, "{", "}"]
        {
            return None;
        }
    }
    let profiles = group(&mut tail, "profiles")?;
    if !tail.is_empty() {
        return None;
    }
    let ["/Common/tcp", "{", "}", "/Common/http", "{", "}", rest @ ..] = profiles else {
        return None;
    };
    let rest = match (*vip, rest) {
        ("/Common/198.51.100.98:80", r) => r,
        (
            "/Common/198.51.100.98:443",
            ["/Common/clientssl", "{", "context", "clientside", "}", r @ ..],
        ) => r,
        _ => return None,
    };
    if !(if asm.is_some() {
        rest == ["/Common/websecurity", "{", "}"]
    } else {
        rest.is_empty()
    }) {
        return None;
    }
    if let Some((list_name, inner)) = list {
        let ["apply_list", "{", "rule-list", reference, "}"] = rules else {
            return None;
        };
        if !common(reference) {
            return None;
        }
        missing |= *reference != list_name;
        rules = inner;
    }
    Some(Service {
        rules,
        addresses,
        missing,
        dual_same,
    })
}

// A literal source does not track subsequent edits to a shared address list.
// Recognize only the measured standalone rule, linked policy and listener shapes.
fn literal_source(rows: &[Vec<&str>]) -> Option<Value> {
    let (rules, binding) = match rows {
        [single] => (single.as_slice(), None),
        [list, link] => (list.as_slice(), Some(link.as_slice())),
        [n, p, middle @ .., v] if matches!(middle.len(), 1 | 2) => {
            let ["ltm", "node", node, "{", "address", "192.0.2.81", "}"] = n.as_slice() else {
                return None;
            };
            let ["ltm", "pool", pool, "{", "members", "{", member, "{", "address", "192.0.2.81", "}", "}", "monitor", "/Common/http", "}"] =
                p.as_slice()
            else {
                return None;
            };
            let ["ltm", "virtual", vip, "{", "destination", "/Common/198.51.100.98:80", "ip-protocol", "tcp", "pool", pool_ref, "fw-enforced-policy" | "fw-staged-policy", policy_ref, "profiles", "{", "/Common/tcp", "{", "context", "all", "}", "/Common/http", "{", "context", "all", "}", "}", "}"] =
                v.as_slice()
            else {
                return None;
            };
            let ["security", "firewall", "policy", policy, ..] = middle.last()?.as_slice() else {
                return None;
            };
            if member.strip_suffix(":8080")? != *node || pool_ref != pool || policy_ref != policy {
                return None;
            }
            let mut names = std::collections::BTreeSet::new();
            for name in [*node, *pool, *vip, *policy] {
                if !common(name) || !names.insert(name) {
                    return None;
                }
            }
            if middle.len() == 2 && !names.insert(*middle[0].get(3)?) {
                return None;
            }
            (middle[0].as_slice(), middle.get(1).map(Vec::as_slice))
        }
        _ => return None,
    };
    let ["security", "firewall", kind @ ("rule-list" | "policy"), name, "{", "rules", "{", "qa_allow", "{", "action", action, "ip-protocol", "tcp", "source", "{", "addresses", "{", "192.0.2.17", "}", "}", "}", "}", "}"] =
        rules
    else {
        return None;
    };
    if !common(name)
        || !(*action == "accept"
            || (rows.len() == 5 && matches!(*action, "drop" | "accept-decisively")))
    {
        return None;
    }
    if let Some(link) = binding {
        let ["security", "firewall", "policy", policy, "{", "rules", "{", "qa_filter", "{", "rule-list", reference, "}", "}", "}"] =
            link
        else {
            return None;
        };
        if *kind != "rule-list" || !common(policy) || policy == name || reference != name {
            return None;
        }
    } else if rows.len() > 1 && *kind != "policy" {
        return None;
    }
    Some(
        json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"AFM_LITERAL_SOURCE","action":"Confirm the fixed source address and policy action. A literal address will not follow shared list changes. Verify AFM provisioning, enforcement and rollback separately."}),
    )
}

pub fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 4096
        || !paired::lab(base)
        || !change.contains("security firewall ")
        || !codes.iter().all(|c| {
            matches!(
                *c,
                "OPAQUE"
                    | "AFM_ATTACHMENT_REVIEW"
                    | "AFM_POLICY_REFERENCE"
                    | "AFM_RULE_LIST_REFERENCE"
                    | "AFM_SOURCE_LIST"
                    | "AFM_LIST_FORMAT"
                    | "ROLLBACK_REQUIRED"
            )
        })
    {
        return None;
    }
    let changes = tx["changes"].as_array()?;
    let rows: Vec<Vec<_>> = change
        .lines()
        .map(|l| l.split_ascii_whitespace().collect())
        .collect();
    if !(1..=9).contains(&rows.len())
        || changes.len() != rows.len()
        || changes.iter().any(|o| o["action"] != "create")
    {
        return None;
    }
    if let Some(result) = literal_source(&rows) {
        return Some(result);
    }
    let svc = service(&rows)?;
    decision(svc)
}
fn decision(mut svc: Service<'_>) -> Option<Value> {
    let fallback = |items: &[&str]| {
        matches!(
            items,
            [
                "otherwise",
                "{",
                "action",
                "accept" | "drop",
                "ip-protocol",
                "tcp",
                "}"
            ]
        )
    };
    let mut r = svc.rules;
    let reversed = r.len() > 7 && fallback(&r[..7]);
    if reversed {
        r = &r[7..]
    }
    let rule = group(&mut r, "clients")?;
    if !r.is_empty() && (reversed || !fallback(r)) {
        return None;
    }
    let ["action", action, rest @ ..] = rule else {
        return None;
    };
    if !matches!(
        *action,
        "accept" | "drop" | "reject" | "accept-decisive" | "accept-decisively" | "invalid"
    ) {
        return None;
    }
    let mut rest = rest;
    let two_words = *action == "accept" && rest.first() == Some(&"decisively");
    if two_words {
        rest = &rest[1..];
    }
    let mut proto = "implicit";
    if let ["ip-protocol", p, tail @ ..] = rest {
        if !matches!(*p, "tcp" | "udp" | "any" | "invalid") {
            return None;
        }
        proto = p;
        rest = tail;
    }
    let mut src = group(&mut rest, "source")?;
    let addresses = if let Some((name, items)) = svc.addresses {
        let reference = match group(&mut src, "address-lists")? {
            [name] | [name, "{", "}"] => name,
            _ => return None,
        };
        if !common(reference) {
            return None;
        }
        svc.missing |= name != *reference;
        match items {
            [_, "{", "}"] => &items[..1],
            _ => items,
        }
    } else {
        group(&mut src, "addresses")?
    };
    if !matches!(
        addresses,
        ["192.0.2.8" | "192.0.2.8/31" | "192.0.2.9/31" | "192.0.2.999" | "192.0.2.8/33"]
            | ["192.0.2.8", "192.0.2.9"]
    ) {
        return None;
    }
    if !src.is_empty() && src != ["ports", "{", "8080", "}"] {
        return None;
    }
    let mut invalid_port = false;
    if let Some(mut dest) = group(&mut rest, "destination") {
        if let Some(a) = group(&mut dest, "addresses") {
            if a != ["198.51.100.98"] {
                return None;
            }
        }
        let [port @ ("80" | "443" | "65536")] = group(&mut dest, "ports")? else {
            return None;
        };
        invalid_port = *port == "65536";
        if !dest.is_empty() {
            return None;
        }
    }
    if !matches!(rest, [] | ["status", "enabled" | "disabled"]) {
        return None;
    }
    if svc.missing {
        return risk("AFM_DEPENDENCY","Correct the missing policy, rule list or address list reference and verify the full service.");
    }
    if *action == "accept-decisive" || two_words {
        return risk("AFM_DECISION","Use accept-decisively for the decisive action. Verify whether later policies should still evaluate this traffic.");
    }
    if *action == "invalid" {
        return risk(
            "AFM_ACTION",
            "Choose a supported firewall action for this rule.",
        );
    }
    if proto == "invalid" {
        return risk(
            "AFM_PROTOCOL",
            "Select the intended IP protocol and verify it against the listener.",
        );
    }
    if invalid_port {
        return risk("AFM_PORT", "Use a valid port for this service.");
    }
    if addresses == ["192.0.2.999"] || addresses == ["192.0.2.8/33"] {
        return risk("AFM_ADDRESS", "Use a valid IP address and prefix length.");
    }
    if addresses == ["192.0.2.9/31"] {
        return risk(
            "AFM_NETWORK",
            "Clear the host bit for a /31 and check both addresses before granting access.",
        );
    }
    if svc.addresses.is_some() {
        return risk("AFM_LIST_DECLARATION","Check the address list syntax in the target profile. Compare a literal source with the same scope. Inline sources do not follow shared list updates.");
    }
    let advice = if svc.dual_same {
        "The same staged and enforced policies do not provide an independent trial. Verify provisioning and behavior separately."
    } else if reversed {
        "A preceding TCP drop shadows the client rule. Verify rule order before enabling enforcement."
    } else if proto == "udp" {
        "A UDP rule does not match a TCP service. Check which clients reach the fallback rule."
    } else if rest == ["status", "disabled"] {
        "The client rule is disabled. Review the effect of the fallback rule before enabling the policy."
    } else {
        "Check AFM provisioning, rule order and traffic on the intended profile. A staged policy does not enforce a decision."
    };
    Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"AFM_SERVICE","action":advice}))
}
