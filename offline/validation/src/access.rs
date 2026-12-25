//! Forward advisory for a static APM fallback on one HTTPS listener.
//! Access decisions and policy activation are outside merge validation.
use crate::{
    paired,
    routing::{common, group, risk},
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

#[derive(Default)]
struct Service<'a> {
    groups: BTreeMap<&'a str, (&'a str, &'a str)>,
    profile_ui: Vec<(&'a str, &'a str)>,
    english: bool,
    typed: bool,
    log_default: bool,
    agent: Option<(&'a str, &'a str)>,
    deny: Option<(&'a str, &'a str)>,
    start: Option<(&'a str, &'a str)>,
    policy: Option<&'a str>,
    graph: Option<(&'a str, &'a str, Vec<&'a str>)>,
    profile: Option<(&'a str, &'a str)>,
    attached: Option<&'a str>,
    node: Option<(&'a str, Ipv4Addr)>,
    pool: Option<(&'a str, &'a str, Ipv4Addr)>,
    listener: Option<(&'a str, Ipv4Addr)>,
    hook: Option<&'a str>,
    rule: Option<&'a str>,
    waf: Option<&'a str>,
    front: Option<(&'a str, &'a str)>,
    binding: Option<&'a str>,
}

fn endpoint(text: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = text.parse().ok()?;
    (!matches!(ip.octets()[0], 0 | 127 | 224..=255)).then_some(ip)
}

impl<'a> Service<'a> {
    fn virtual_server(&mut self, mut args: &[&'a str]) -> Option<()> {
        let ["destination", dest, "ip-protocol", "tcp", tail @ ..] = args else {
            return None;
        };
        let (address, port) = dest.strip_prefix("/Common/")?.split_once(':')?;
        if !matches!(port, "443" | "8443" | "9443") {
            return None;
        }
        args = tail;
        if let ["source", source, "rules", "{", name, "}", rest @ ..] = args {
            let net = source.strip_suffix("/24")?;
            if endpoint(net)?.octets()[3] != 0 || !common(name) {
                return None;
            }
            self.hook = Some(*name);
            args = rest;
        }
        let ["pool", pool, tail @ ..] = args else {
            return None;
        };
        if !common(pool) {
            return None;
        }
        self.listener = Some((*pool, endpoint(address)?));
        let mut rest = tail;
        let ["/Common/tcp", "{", "}", "/Common/http", "{", "}", profiles @ ..] =
            group(&mut rest, "profiles")?
        else {
            return None;
        };
        let (security, profiles) = match profiles {
            ["/Common/websecurity", "{", "}", more @ ..] => (true, more),
            other => (false, other),
        };
        let ["/Common/clientssl", "{", "context", "clientside", "}", "/Common/serverssl", "{", "context", "serverside", "}", apm @ ..] =
            profiles
        else {
            return None;
        };
        self.attached = match apm {
            [] => None,
            [profile, "{", "}"] if common(profile) => Some(*profile),
            _ => return None,
        };
        if security {
            let ([name] | [name, "{", "}"]) = group(&mut rest, "policies")? else {
                return None;
            };
            if !common(name) || self.hook.is_some() {
                return None;
            }
            self.binding = Some(*name);
        }
        (rest
            == [
                "persist",
                "{",
                "/Common/cookie",
                "{",
                "default",
                "yes",
                "}",
                "}",
                "source-address-translation",
                "{",
                "type",
                "automap",
                "}",
            ])
        .then_some(())
    }

    fn access_profile(&mut self, name: &'a str, body: &[&'a str]) -> Option<()> {
        let rest = if let ["type", "ltm-apm", rest @ ..] = body {
            self.typed = true;
            rest
        } else {
            body
        };
        let ["access-policy", policy, rest @ ..] = rest else {
            return None;
        };
        if !common(policy) {
            return None;
        }
        self.profile = Some((name, *policy));
        let rest = if let ["accept-languages", "{", "en", "}", "default-language", "en", rest @ ..] =
            rest
        {
            self.english = true;
            rest
        } else {
            rest
        };
        let settings = match rest {
            [settings @ .., "log-settings", "{", "/Common/default-log-setting", "}"] => settings,
            [] if !self.typed && !self.english => {
                self.log_default = true;
                return Some(());
            }
            _ => return None,
        };
        if settings.is_empty() {
            return Some(());
        }
        let ["customization-group", logout, "eps-group", eps, "errormap-group", error, "framework-installation-group", framework, "general-ui-group", general] =
            settings
        else {
            return None;
        };
        if !self.typed || !self.english {
            return None;
        }
        self.profile_ui = vec![
            (*logout, "logout"),
            (*eps, "eps"),
            (*error, "errormap"),
            (*framework, "framework-installation"),
            (*general, "general-ui"),
        ];
        Some(())
    }

    fn parse(change: &'a str, count: usize) -> Option<Self> {
        let mut s = Self::default();
        let mut lines = change.lines();
        let mut names = BTreeSet::new();
        while let Some(line) = lines.next() {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            let (kind, name, body) = match fields.as_slice() {
                ["ltm", "rule", name, "{"]
                    if s.rule.is_none()
                        && lines.next() == Some("    when HTTP_REQUEST { return }")
                        && lines.next() == Some("}") =>
                {
                    s.rule = Some(*name);
                    ("rule", *name, &[] as &[&str])
                }
                ["apm", "policy", "agent", "ending-deny", name, "{", body @ .., "}"] => {
                    ("agent", *name, body)
                }
                ["apm", "policy", kind @ ("customization-group" | "policy-item" | "access-policy"), name, "{", body @ .., "}"] => {
                    (*kind, *name, body)
                }
                ["apm", "profile", "access", name, "{", body @ .., "}"] => ("profile", *name, body),
                ["ltm", kind @ ("pool" | "node" | "virtual" | "policy"), name, "{", body @ .., "}"] => {
                    (*kind, *name, body)
                }
                ["asm", "policy", name, "{", body @ .., "}"] => ("asm", *name, body),
                _ => return None,
            };
            if !common(name) || !names.insert(name) {
                return None;
            }
            match (kind, body) {
                ("rule", []) => {}
                (
                    "customization-group",
                    ["source", source @ ("modern" | "standard"), "type", kind
                    @ ("logout" | "eps" | "errormap" | "framework-installation" | "general-ui")],
                ) => {
                    s.groups.insert(name, (*source, *kind));
                }
                ("agent", []) if s.agent.is_none() => s.agent = Some((name, "")),
                ("agent", ["customization-group", ui]) if s.agent.is_none() && common(ui) => {
                    s.agent = Some((name, *ui))
                }
                (
                    "policy-item",
                    ["agents", "{", agent, "{", "type", "ending-deny", "}", "}", "caption", "Deny", "item-type", "ending"],
                ) if s.deny.is_none() && common(agent) => s.deny = Some((name, *agent)),
                (
                    "policy-item",
                    ["caption", "Start", "rules", "{", "{", "caption", "fallback", "next-item", next, "}", "}"],
                ) if s.start.is_none() && common(next) => s.start = Some((name, *next)),
                ("access-policy", ["type", "access-policy"]) if s.policy.is_none() => {
                    s.policy = Some(name)
                }
                (
                    "access-policy",
                    ["default-ending", end, "items", "{", items @ .., "}", "start-item", start],
                ) if s.policy.is_none() && common(start) && common(end) => {
                    let items = match items {
                        [a, "{", "}"] => vec![*a],
                        [a, "{", "}", b, "{", "}"] if a != b => vec![*a, *b],
                        _ => return None,
                    };
                    if !items.iter().all(|i| common(i)) {
                        return None;
                    }
                    s.policy = Some(name);
                    s.graph = Some((*start, *end, items));
                }
                ("profile", body) if s.profile.is_none() => s.access_profile(name, body)?,
                ("node", ["address", ip]) if s.node.is_none() => {
                    s.node = Some((name, endpoint(ip)?))
                }
                (
                    "pool",
                    ["members", "{", member, "{", "address", ip, "}", "}", "monitor", "/Common/https"],
                ) if s.pool.is_none() => {
                    let (node, port) = member.split_once(':')?;
                    if !matches!(port, "443" | "8443" | "9443") {
                        return None;
                    }
                    s.pool = Some((name, node, endpoint(ip)?))
                }
                (
                    "asm",
                    ["active", "policy-type", "security", "blocking-mode", "enabled", "policy-builder", "disabled", "encoding", "utf-8"],
                ) if s.waf.is_none() => s.waf = Some(name),
                (
                    "policy",
                    ["controls", "{", "asm", "}", "requires", "{", "http", "}", "rules", "{", "protect", "{", "ordinal", "0", "actions", "{", "0", "{", "asm", "enable", "policy", guard, "}", "}", "}", "}", "strategy", "/Common/first-match"],
                ) if s.front.is_none() && common(guard) => s.front = Some((name, *guard)),
                ("virtual", args) if s.listener.is_none() => s.virtual_server(args)?,
                _ => return None,
            }
        }
        (count == names.len()).then_some(s)
    }

    fn predict(self) -> Option<Value> {
        let (pool, node, ip) = self.pool?;
        let (target, vip) = self.listener?;
        let (profile, policy) = self.profile?;
        if pool != target
            || self.node != Some((node, ip))
            || ip == vip
            || self.hook != self.rule
            || self.binding != self.front.map(|p| p.0)
            || self.waf != self.front.map(|p| p.1)
            || self.attached.is_some_and(|p| p != profile)
            || self.policy? != policy
        {
            return None;
        }
        let action = if let Some((start, end, items)) = self.graph {
            let (agent, ui) = self.agent?;
            let (entry, next) = self.start?;
            for (group, kind) in &self.profile_ui {
                if self.groups.get(group) != Some(&("modern", kind)) || *group == ui {
                    return None;
                }
            }
            let source = if ui.is_empty() {
                if !self.groups.is_empty() {
                    return None;
                }
                None
            } else {
                if self.groups.len() != self.profile_ui.len() + 1 {
                    return None;
                }
                match self.groups.get(ui) {
                    Some((source, "logout")) => Some(*source),
                    None if self.profile_ui.is_empty()
                        && self.groups.values().next() == Some(&("modern", "logout")) =>
                    {
                        if self.log_default
                            || self.english
                            || self.typed
                            || self.deny? != (next, agent)
                            || start != entry
                            || end != next
                            || !items.contains(&entry)
                            || !items.contains(&next)
                            || self.attached.is_none()
                        {
                            return None;
                        }
                        return Some(
                            json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"ACCESS_UI_UNRESOLVED","action":"The Deny agent names an undeclared logout group. MCPD may accept the declaration. Resolve the reference and verify policy activation before relying on it."}),
                        );
                    }
                    _ => return None,
                }
            };
            let Some((deny, bound)) = self.deny else {
                return risk(
                    "ACCESS_ITEM",
                    "Declare the ending item and its agent before relying on the policy.",
                );
            };
            if agent != bound {
                return risk(
                    "ACCESS_AGENT",
                    "Connect the Deny item to a declared ending agent.",
                );
            }
            if start != entry {
                return risk(
                    "ACCESS_START",
                    "Select a declared start item in this policy.",
                );
            }
            if end != deny {
                return risk(
                    "ACCESS_END",
                    "Select a declared default ending in this policy.",
                );
            }
            if next != deny {
                return risk(
                    "ACCESS_FALLBACK",
                    "Point the fallback at an ending item in this policy.",
                );
            }
            if !items.contains(&entry) || !items.contains(&deny) {
                return risk(
                    "ACCESS_ITEMS",
                    "List all reachable policy items, including the default ending.",
                );
            }
            if source == Some("modern") && self.profile_ui.is_empty() {
                return risk("ACCESS_CUSTOMIZATION","Check the modern logout group with the full set of profile customization groups. A standard logout source also passed the paired comparison. Check the display and denial behavior separately.");
            }
            if self.log_default {
                return Some(
                    json!({"prediction":"WARNING_RISK","code":"ACCESS_LOG_DEFAULT","action":"Choose explicit access logging and check the effective log destination. The only configured fallback ends in Deny."}),
                );
            }
            "The only configured fallback ends in Deny. This example has no sign-in or Allow branch. Confirm the intended access policy and test real sessions."
        } else {
            if !self.groups.is_empty()
                || self.log_default
                || self.english
                || self.typed
                || self.agent.is_some()
                || self.start.is_some()
                || self.deny.is_some()
            {
                return None;
            }
            "The policy has no explicit start item. Verify the intended access controls and active policy on the target."
        };
        let action = if self.attached.is_none() {
            "This virtual server does not attach the defined access profile. Check whether the application requires access controls."
        } else {
            action
        };
        Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"ACCESS_SERVICE","action":action}))
    }
}

// Reuse the same linked Deny graph, ASM guard, node and pool checks when
// the TLS listener itself has been validated in a separate projection.
pub(super) fn tls_overlay<'a>(
    rows: &'a str,
    access: Option<&'a str>,
    front: Option<&'a str>,
    pool: &'a str,
    address: &'a str,
) -> Option<Value> {
    let mut service = Service::parse(rows, rows.lines().count())?;
    let vip = endpoint(address)?;
    let (node_pool, node, ip) = service.pool?;
    if pool != node_pool
        || service.node != Some((node, ip))
        || vip == ip
        || service.listener.is_some()
        || service.rule.is_some()
        || front != service.front.map(|p| p.0)
        || service.waf != service.front.map(|p| p.1)
    {
        return None;
    }
    if let Some(profile) = access {
        if service.graph.is_none()
            || service.groups.len() != 1
            || service.typed
            || service.english
            || service.log_default
            || !service.profile_ui.is_empty()
        {
            return None;
        }
        service.attached = Some(profile);
        service.binding = front;
        service.listener = Some((pool, vip));
        let advice = service.predict()?;
        return matches!(
            advice["code"].as_str(),
            Some("ACCESS_CUSTOMIZATION" | "ACCESS_SERVICE")
        )
        .then_some(advice);
    }
    if front.is_none() || rows.lines().any(|line| line.starts_with("apm ")) {
        return None;
    }
    Some(
        json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"SNI_WAF_SERVICE",
        "action":"Only the isolated TLS service passed strict checks. Test certificate selection and verify that the active WAF policy inspects the intended traffic."}),
    )
}

pub fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if !change.contains("apm profile access ")
        || change.len() > 4096
        || !paired::lab(base)
        || !change
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._:/{-}\n\r\t".contains(&b))
        || codes.iter().any(|c| {
            !matches!(
                *c,
                "APM_BASELINE"
                    | "APM_PAIR"
                    | "OPAQUE"
                    | "ACCESS_PROFILE_REVIEW"
                    | "ROLLBACK_REQUIRED"
                    | "WAF_ATTACHMENT_SCOPE"
                    | "ACCESS_LOG_DEFAULT"
            )
        })
    {
        return None;
    }
    let changes = tx["changes"].as_array()?;
    if !changes.iter().all(|c| c["action"] == "create") {
        return None;
    }
    Service::parse(change, changes.len())?.predict()
}
