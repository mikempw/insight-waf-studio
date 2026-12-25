//! Closed recovery graphs for the paired waf, guards, methods and methodguard
//! merges. Only deleting the new declarations is modeled. The corresponding
//! risk factor must still block traffic, even for a complete generated undo.
use super::{
    address, declaration, dns, list, members, name, policy, same, value, Db, Obj, Risk, Set, Tok,
    DISABLED, INACTIVE, RELEASE,
};
use crate::http_routing::{simple_host, simple_prefix};

#[cfg(test)]
mod tests;

const SHADOW: Risk = ("POLICY_SHADOW", "An unconditional rule precedes the specific rule. Verify rule order and both request paths before use.");
const ORDINAL: Risk = (
    "POLICY_ORDINAL",
    "Assign distinct rule ordinals. The order of protection and forwarding is ambiguous.",
);
const CASE: Risk = ("POLICY_METHOD_CASE", "A lowercase method has no explicit case comparison. Check the intended method and case behavior on an appliance.");
const SEPARATE: Risk = ("WAF_ATTACHMENT_SCOPE", "Separate forwarding and web security policies share this listener. Verify both policies on matching and fallback requests.");
const DETACHED: Risk = (
    "WAF_COVERAGE",
    "No listener uses the new web security policy. Attach the rule and verify protection.",
);
const CONFLICT: Risk = ("WAF_CONFLICT", "One rule both enables and disables web security. Remove the conflicting action and verify protection.");
const TRANSPARENT: Risk = (
    "ASM_TRANSPARENT",
    "Blocking is disabled on this security policy. Check the intended protection before use.",
);
const STRATEGY: Risk = (
    "POLICY_STRATEGY",
    "Check matching and fallback behavior under the selected policy strategy before use.",
);
const DRAFT: Risk = (
    "POLICY_DRAFT",
    "A draft rule is attached. Verify publication and request handling before use.",
);
const ORDER: Risk = (
    "WAF_ORDER",
    "Verify the configured ordering of web security and routing on matching and fallback requests.",
);

struct Rule<'a> {
    ordinal: &'a str,
    test: Option<&'a [Tok<'a>]>,
    actions: &'a [Tok<'a>],
}

fn rules<'a>(o: &'a Obj<'a>) -> Option<(Rule<'a>, Option<Rule<'a>>)> {
    let parse = |t: &'a Tok<'a>| {
        let [ordinal, n, rest @ ..] = t.group.as_deref()? else {
            return None;
        };
        if ordinal.word != "ordinal" {
            return None;
        }
        let (test, actions) = match rest {
            [key, body, k, actions] if key.word == "conditions" && k.word == "actions" => {
                let [id, cond] = body.group.as_deref()? else {
                    return None;
                };
                if id.word != "0" {
                    return None;
                }
                (Some(cond.group.as_deref()?), actions)
            }
            [k, actions] if k.word == "actions" => (None, actions),
            _ => return None,
        };
        Some(Rule {
            ordinal: n.word,
            test,
            actions: actions.group.as_deref()?,
        })
    };
    let [first, a, rest @ ..] = list(o, "rules")? else {
        return None;
    };
    if !name(first.word) || !same(list(o, "requires")?, "http") {
        return None;
    }
    let second = match rest {
        [] => None,
        [other, b] if name(other.word) && !other.word.eq_ignore_ascii_case(first.word) => {
            Some(parse(b)?)
        }
        _ => return None,
    };
    Some((parse(a)?, second))
}

fn method(
    first: &Rule,
    second: Option<&Rule>,
    guard: Option<&Obj>,
    main: &str,
    other: &str,
) -> Option<Risk> {
    let target = |pool: &str| match guard {
        None => format!("0 {{ forward select pool {pool} }}"),
        Some(g) => format!(
            "0 {{ asm enable policy {} }} 1 {{ forward select pool {pool} }}",
            g.name
        ),
    };
    if !same(first.actions, &target(other))
        || second.is_some_and(|s| s.test.is_some() || !same(s.actions, &target(main)))
    {
        return None;
    }
    let cond = first.test?;
    match (first.ordinal, second.map(|s| s.ordinal)) {
        ("1", Some("0")) if same(cond, "http-method all equals values { POST }") => Some(SHADOW),
        ("0", index)
            if index == guard.map(|_| "1")
                && same(cond, "http-method all equals values { post }") =>
        {
            Some(CASE)
        }
        _ => None,
    }
}

// Each approved shape has exactly one known source of uncertainty. Keep
// unknown combinations on review rather than hiding a second defect.
fn one(risks: &[Option<Risk>]) -> Option<Risk> {
    let mut risks = risks.iter().flatten();
    let r = *risks.next()?;
    risks.next().is_none().then_some(r)
}

fn web(
    control: &Obj,
    guard: &Obj,
    route: Option<&Obj>,
    detached: bool,
    main: &str,
    other: &str,
    tls: bool,
) -> Option<Risk> {
    let controls = list(control, "controls")?;
    let forward = same(controls, "asm forwarding");
    if forward && route.is_some() || !forward && !same(controls, "asm") {
        return None;
    }
    let (first, second) = rules(control)?;
    let draft = control.fields.len() == 5 && value(control, "status")? == "draft";
    if control.fields.len() != 4 + usize::from(draft) {
        return None;
    }
    let strategy = match value(control, "strategy")? {
        "/Common/first-match" => None,
        "/Common/all-match" | "/Common/best-match" => Some(STRATEGY),
        _ => return None,
    };
    let protection = match (
        guard.fields.contains_key("active"),
        value(guard, "blocking-mode")?,
    ) {
        (true, "enabled") => None,
        (true, "disabled") => Some(TRANSPARENT),
        (false, "enabled") if route.is_some() => Some(INACTIVE),
        _ => return None,
    };
    if first
        .test
        .is_some_and(|t| t.first().is_some_and(|t| t.word == "http-method"))
    {
        if !forward || draft || detached || strategy.is_some() || protection.is_some() {
            return None;
        }
        return method(&first, second.as_ref(), Some(guard), main, other);
    }
    let enable = format!("0 {{ asm enable policy {} }}", guard.name);
    let select = format!("forward select pool {other}");
    let ordinary = if forward {
        format!("{enable} 1 {{ {select} }}")
    } else {
        enable.clone()
    };
    let mut flags = [None; 8];
    flags[0] = strategy;
    flags[1] = protection;
    flags[2] = draft.then_some(DRAFT);
    flags[3] = detached.then_some(DETACHED);

    if let Some(r) = route {
        let (branch, None) = rules(r)? else {
            return None;
        };
        let test = branch.test?;
        if r.fields.len() != 4
            || value(r, "strategy")? != "/Common/first-match"
            || !same(list(r, "controls")?, "forwarding")
            || branch.ordinal != "0"
            || !simple_prefix(test)
            || !same(branch.actions, &format!("0 {{ {select} }}"))
            || first.test.is_none_or(|t| !simple_host(t) && t != test)
        {
            return None;
        }
    }
    let mut disabled = false;
    if let Some(last) = second {
        if last.test.is_some() {
            return None;
        }
        if !same(last.actions, &enable) {
            if route.is_none() || !same(last.actions, "0 { asm disable }") {
                return None;
            }
            disabled = true;
        }
        flags[4] = match (first.ordinal, last.ordinal) {
            ("0", "1") => None,
            ("0", "0") => Some(ORDINAL),
            ("1", "0") => Some(SHADOW),
            ("0", "10") if !forward => Some(ORDER),
            _ => return None,
        };
        let test = first.test?;
        if simple_host(test) && !forward {
            flags[5] = Some(ORDER);
        } else if !simple_prefix(test) {
            return None;
        }
    } else if first.ordinal != "0" || first.test.is_some() || route.is_some() || forward {
        return None;
    }

    if !same(first.actions, &ordinary) {
        let n = if forward { 2 } else { 1 };
        flags[6] = Some(
            if same(first.actions, &format!("{ordinary} {n} {{ asm disable }}")) {
                CONFLICT
            } else if forward
                && same(
                    first.actions,
                    &format!("0 {{ {select} }} 1 {{ asm enable policy {} }}", guard.name),
                )
            {
                ORDER
            } else if route.is_some() && same(first.actions, "0 { asm disable }") {
                DISABLED
            } else {
                return None;
            },
        );
    }
    flags[7] = disabled.then_some(DISABLED);
    if tls && (route.is_none() || flags.iter().any(Option::is_some)) {
        return None;
    }
    if flags.iter().all(Option::is_none) {
        route.map(|_| SEPARATE)
    } else {
        one(&flags)
    }
}

pub(crate) fn guard_risk(db: &Db, release: Option<[u32; 4]>) -> Option<Risk> {
    if release != RELEASE || !(9..=11).contains(&db.len()) || !dns::modeled_lab(db) {
        return None;
    }
    let (mut vip, mut control, mut guard, mut route) = (None, None, None, None);
    let mut names = Set::new();
    let mut pools = Set::new();
    for o in db.values().filter(|o| o.source != "baseline") {
        if !declaration(o, release)
            || !crate::isolated_recovery::partition(o.name.strip_prefix("/Common/")?)
            || !names.insert(o.name.to_ascii_lowercase())
        {
            return None;
        }
        match o.kind.as_str() {
            "ltm virtual" if vip.is_none() => vip = Some(o),
            "asm policy"
                if guard.is_none()
                    && db.contains_key("sys provision asm")
                    && policy(o, release)
                    && o.fields.len() == 5
                    && value(o, "policy-builder")? == "disabled" =>
            {
                guard = Some(o)
            }
            "ltm policy" if same(list(o, "controls")?, "forwarding") && route.is_none() => {
                route = Some(o)
            }
            "ltm policy" if control.is_none() => control = Some(o),
            "ltm pool" => {
                pools.insert(o.name.as_str());
            }
            "ltm node" => (),
            _ => return None,
        }
    }
    let v = vip?;
    let (ip, port) = value(v, "destination")?
        .strip_prefix("/Common/")?
        .split_once(':')?;
    let main = value(v, "pool")?;
    if pools.len() != 2
        || !pools.contains(main)
        || !address(ip)
        || !matches!(port, "80" | "443")
        || value(v, "ip-protocol")? != "tcp"
        || db.len()
            != 8 + usize::from(guard.is_some())
                + usize::from(route.is_some())
                + usize::from(control.is_some())
    {
        return None;
    }
    let other = *pools.iter().find(|p| **p != main)?;
    let mut seen = Set::from([ip]);
    for pool in pools {
        members(db.get(&format!("ltm pool {pool}"))?, db, false, &mut seen)?;
    }
    let mut profiles = "/Common/tcp { } /Common/http { }".to_string();
    if guard.is_some() {
        profiles.push_str(" /Common/websecurity { }");
    }
    if port == "443" {
        profiles.push_str(" /Common/clientssl { context clientside }");
    }
    if !same(list(v, "profiles")?, &profiles) {
        return None;
    }
    let links = list(v, "policies");
    if v.fields.len() != 4 + usize::from(links.is_some()) {
        return None;
    }
    if let Some(g) = guard {
        let c = control?;
        let detached = match (links, route) {
            (None, None) => true,
            (Some(t), None) if same(t, &format!("{} {{ }}", c.name)) => false,
            (Some(t), Some(r)) if same(t, &format!("{} {{ }}", r.name)) => true,
            (Some(t), Some(r))
                if same(t, &format!("{} {{ }} {} {{ }}", r.name, c.name))
                    || same(t, &format!("{} {{ }} {} {{ }}", c.name, r.name)) =>
            {
                false
            }
            _ => return None,
        };
        web(c, g, route, detached, main, other, port == "443")
    } else {
        let r = route?;
        if control.is_some()
            || !same(links?, &format!("{} {{ }}", r.name))
            || r.fields.len() != 4
            || value(r, "strategy")? != "/Common/first-match"
        {
            return None;
        }
        let (first, second) = rules(r)?;
        method(&first, second.as_ref(), None, main, other)
    }
}
