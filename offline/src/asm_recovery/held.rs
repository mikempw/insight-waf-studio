//! Isolated creation-only inverses for a service with deliberately disabled
//! web security or an inactive policy. Nothing here establishes protection.
use super::{declaration, name, policy, single_action};
use crate::{dns, transaction, Db, Obj, Set, Tok};
const RELEASE: Option<[u32; 4]> = Some([17, 5, 1, 6]);
type Risk = (&'static str, &'static str);
mod guards;
pub(crate) use guards::guard_risk;
const INACTIVE: Risk = (
    "ASM_ASSOCIATION",
    "The listener references an inactive ASM policy. Attach an active security policy and verify publication and traffic protection before deployment.",
);
const DISABLED: Risk = (
    "ASM_DISABLED",
    "An attached rule disables ASM. Remove the disable action or review the intended exception, then check protected and unprotected requests on a provisioned target.",
);

#[cfg(test)]
mod tests;

fn value<'a>(o: &Obj<'a>, key: &str) -> Option<&'a str> {
    o.fields.get(key)?.val()
}
fn list<'a, 'b>(o: &'b Obj<'a>, key: &str) -> Option<&'b [Tok<'a>]> {
    o.fields.get(key)?.list()
}

// Compare full tokens, including nested option boundaries. Dynamic names are
// restricted to unquoted /Common/ identifiers before reaching a comparison.
fn same(body: &[Tok], pattern: &str) -> bool {
    crate::parser::command_tokens(pattern, 1).is_ok_and(|v| v == body)
}
fn address(ip: &str) -> bool {
    dns::recovery::address(ip, true)
        && ip
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|v| v.octets()[0] < 224)
}

fn members<'a>(pool: &Obj<'a>, db: &Db<'a>, classic: bool, seen: &mut Set<&'a str>) -> Option<()> {
    let (count, port, monitor) = if classic {
        (2, "8443", "/Common/https")
    } else {
        (1, "8080", "/Common/http")
    };
    let members = list(pool, "members")?;
    if members.len() != count * 2
        || pool.fields.len() != count + 1
        || value(pool, "monitor")? != monitor
        || classic && value(pool, "load-balancing-mode")? != "round-robin"
    {
        return None;
    }
    for pair in members.chunks_exact(2) {
        let (node, n) = pair[0].word.split_once(':')?;
        let obj = db.get(&format!("ltm node {node}"))?;
        let ip = value(obj, "address")?;
        if obj.fields.len() != 1
            || n != port
            || !address(ip)
            || !seen.insert(ip)
            || !same(pair[1].group.as_deref()?, &format!("address {ip}"))
        {
            return None;
        }
    }
    Some(())
}

fn original(v: &Obj, control: &Obj, guard: &Obj, rule: Option<&Obj>, tls: bool) -> Option<Risk> {
    let [name, opts] = list(v, "persist")? else {
        return None;
    };
    if name.word != "/Common/cookie"
        || !same(opts.group.as_deref()?, "default yes")
        || !same(list(v, "source-address-translation")?, "type automap")
    {
        return None;
    }
    let ssl = if tls {
        "/Common/clientssl { context clientside }"
    } else {
        ""
    };
    if !same(list(v,"profiles")?,&format!("/Common/websecurity {{ }} /Common/tcp {{ }} /Common/http {{ }} {ssl} /Common/serverssl {{ context serverside }}")){return None}
    let action = single_action(control, "asm", RELEASE)?;
    if let Some(rule) = rule {
        if !tls
            || v.fields.len() != 8
            || !transaction::return_only_rule(rule, RELEASE)
            || !same(list(v, "rules")?, &rule.name)
            || guard.fields.len() != 1
        {
            return None;
        }
        if guard.fields.contains_key("active") && same(action, "asm disable") {
            return Some(DISABLED);
        }
    } else {
        let log = v.fields.contains_key("security-log-profiles");
        if guard.fields.len() != 5
            || v.fields.len() != 7 + usize::from(log)
            || log
                && !same(
                    list(v, "security-log-profiles")?,
                    r#""/Common/Log illegal requests""#,
                )
        {
            return None;
        }
    }
    (guard.fields.contains_key("inactive")
        && same(action, &format!("asm enable policy {}", guard.name)))
    .then_some(INACTIVE)
}

fn method(body: &[Tok]) -> bool {
    [
        "0 { http-method all equals values { POST } }",
        "0 { http-method all equals values { GET } }",
        "0 { http-method all equals values { POST PUT PATCH } }",
        "0 { http-method all not equals values { GET HEAD } }",
    ]
    .iter()
    .any(|s| same(body, s))
        || matches!(body,[_,_,h,host,p,path] if same(&body[..2],"0 { http-method all equals values { POST } }")&&h.word=="1"&&p.word=="2"
      && host.group.as_deref().is_some_and(crate::http_routing::simple_host)
      && path.group.as_deref().is_some_and(crate::http_routing::simple_prefix))
}

fn routed(v: &Obj, control: &Obj, guard: &Obj, alt: &str, tls: bool) -> Option<Risk> {
    if v.fields.len() != 5
        || guard.fields.len() != 5
        || value(guard, "blocking-mode")? != "enabled"
        || value(guard, "policy-builder")? != "disabled"
        || control.fields.len() != 4
        || value(control, "strategy")? != "/Common/first-match"
        || !same(list(control, "requires")?, "http")
    {
        return None;
    }
    let profiles = list(v, "profiles")?;
    if !same(
        profiles,
        if tls {
            "/Common/tcp { } /Common/http { } /Common/websecurity { } /Common/clientssl { context clientside }"
        } else {
            "/Common/tcp { } /Common/http { } /Common/websecurity { }"
        },
    ) {
        return None;
    }
    let controls = list(control, "controls")?;
    let forward = same(controls, "asm forwarding");
    if !forward && !same(controls, "asm") {
        return None;
    }
    let rules = list(control, "rules")?;
    if !matches!(rules.len(), 2 | 4)
        || rules.len() == 4 && rules[0].word.eq_ignore_ascii_case(rules[2].word)
    {
        return None;
    }
    let mut method_rule = false;
    let mut disabled = 0;
    for (index, pair) in rules.chunks_exact(2).enumerate() {
        let condition = index == 0 && rules.len() == 4;
        let (fields, duplicate) = crate::fields(pair[1].group.as_deref()?, control.source);
        if duplicate
            || !name(pair[0].word)
            || fields.len() != 2 + usize::from(condition)
            || fields.get("ordinal")?.val()? != if index == 0 { "0" } else { "1" }
        {
            return None;
        }
        if condition {
            let cond = fields.get("conditions")?.list()?;
            method_rule = method(cond);
            if !method_rule
                && !matches!(cond,[n,c] if n.word=="0"&&c.group.as_deref().is_some_and(crate::http_routing::simple_prefix))
            {
                return None;
            }
        }
        let actions = fields.get("actions")?.list()?;
        let [id, action, tail @ ..] = actions else {
            return None;
        };
        if id.word != "0" {
            return None;
        }
        let first = action.group.as_deref()?;
        let disable = same(first, "asm disable");
        if disable {
            disabled += 1;
        } else if !same(first, &format!("asm enable policy {}", guard.name)) {
            return None;
        }
        if method_rule && (!forward || disable != (index == 1)) {
            return None;
        }
        if forward && (condition || method_rule) {
            let pool = if condition { alt } else { value(v, "pool")? };
            if !same(tail, &format!("1 {{ forward select pool {pool} }}")) {
                return None;
            }
        } else if !tail.is_empty() || forward && rules.len() == 2 {
            return None;
        }
    }
    if tls && !method_rule {
        return None;
    }
    match (disabled, guard.fields.contains_key("active")) {
        (1, true) => Some(DISABLED),
        (0, false) if !method_rule => Some(INACTIVE),
        _ => None,
    }
}

pub(crate) fn risk(db: &Db) -> Option<Risk> {
    guard_risk(db, RELEASE).or_else(|| existing_risk(db))
}

// The RC.30 service was created on this inventory. GTM is unchanged
// throughout the rehearsal. Keep the general two-module model separate.
fn historical_inventory(state: &Db) -> bool {
    state.len() == 10
        && state.values().filter(|o| o.source == "baseline").count() == 4
        && [
            ("sys global-settings", "hostname lab.example.invalid"),
            ("sys provision asm", "level nominal"),
            ("sys provision gtm", "level nominal"),
            ("sys provision ltm", "level nominal"),
        ]
        .iter()
        .all(|(key, body)| {
            state.get(*key).is_some_and(|o| {
                o.source == "baseline"
                    && !o.repeated
                    && o.fields.get("<body>").is_some_and(|f| same(&f.args, body))
            })
        })
}

pub(crate) fn historical_merge(base: &Db, state: &Db, release: Option<[u32; 4]>) -> bool {
    release == RELEASE
        && base.len() == 4
        && base.keys().all(|k| state.get(k).is_some_and(|o| o.source == "baseline"))
        && historical_inventory(state)
        && existing_risk(state) == Some(INACTIVE)
}

fn existing_risk(db: &Db) -> Option<Risk> {
    let historical = historical_inventory(db);
    if !historical
        && (!matches!(db.len(), 9 | 10) || !dns::modeled_lab(db) || !db.contains_key("sys provision asm"))
    {
        return None;
    }
    let mut names = Set::new();
    let (mut virtual_server, mut control, mut guard, mut rule) = (None, None, None, None);
    let mut pools = Set::new();
    for o in db.values().filter(|o| o.source != "baseline") {
        if !declaration(o, RELEASE) || !names.insert(o.name.to_ascii_lowercase()) {
            return None;
        }
        match o.kind.as_str() {
            "asm policy" if guard.is_none() && policy(o, RELEASE) => guard = Some(o),
            "ltm policy" if control.is_none() => control = Some(o),
            "ltm virtual" if virtual_server.is_none() => virtual_server = Some(o),
            "ltm rule" if rule.is_none() => rule = Some(o),
            "ltm node" => (),
            "ltm pool" => {
                pools.insert(o.name.as_str());
            }
            _ => return None,
        }
    }
    let (v, c, g) = (virtual_server?, control?, guard?);
    let (vip, port) = value(v, "destination")?
        .strip_prefix("/Common/")?
        .split_once(':')?;
    let main = value(v, "pool")?;
    if !matches!(port, "80" | "443")
        || !address(vip)
        || value(v, "ip-protocol")? != "tcp"
        || !same(list(v, "policies")?, &format!("{} {{ }}", c.name))
        || !pools.contains(main)
    {
        return None;
    }
    let mut seen = Set::from([vip]);
    let classic = pools.len() == 1;
    for pool in &pools {
        members(db.get(&format!("ltm pool {pool}"))?, db, classic, &mut seen)?;
    }
    if historical {
        if !classic || rule.is_some() {
            return None;
        }
        return original(v, c, g, None, port == "443").filter(|risk| *risk == INACTIVE);
    }
    if classic && db.len() == 9 + usize::from(rule.is_some()) {
        original(v, c, g, rule, port == "443")
    } else if pools.len() == 2 && db.len() == 10 && rule.is_none() {
        let other = pools.into_iter().find(|s| *s != main)?;
        routed(v, c, g, other, port == "443")
    } else {
        None
    }
}
pub(crate) fn held_binding(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    o.kind == "ltm policy" && declaration(o, release) && risk(state).is_some()
}
