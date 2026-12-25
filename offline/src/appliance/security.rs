//! Bounded APM and AFM findings for the paired empty merge inventories.
//! Unknown graph shapes, omitted customization targets and imported settings stay under review.
use super::dependencies::{body, common};
use super::*;
use crate::isolated_recovery::partition;
use crate::parser::Tok;

type Issue = (&'static str, &'static str);

fn access(policy: &Obj, state: &Db) -> Option<Issue> {
    let [default, end, items, list, entry, start] = body(policy)? else {
        return None;
    };
    if [default.word, items.word, entry.word] != ["default-ending", "items", "start-item"]
        || !common(end.word)
        || !common(start.word)
    {
        return None;
    }
    let members = list.group.as_deref()?;
    if !matches!(members.len(), 2 | 4)
        || !members
            .chunks_exact(2)
            .all(|pair| common(pair[0].word) && pair[1].group.as_deref() == Some(&[]))
    {
        return None;
    }
    let mut profile = None;
    let mut begin = None;
    let mut deny = None;
    let mut agent = None;
    let mut logout = None;
    // Scope this to a single simple Start -> Deny graph. A second profile,
    // another ending or a complete set of UI groups changes the comparison.
    for o in state.values().filter(|o| o.kind.starts_with("apm ")) {
        if o.repeated || !common(&o.name) || o.source != "candidate" {
            return None;
        }
        match (o.kind.as_str(), body(o)?) {
            ("apm policy access-policy", _) if o.name == policy.name => (),
            ("apm profile access", tokens) if profile.is_none() => {
                let (attrs, repeated) = parser::fields(tokens, o.source);
                if repeated || attrs.get("access-policy")?.val()? != policy.name {
                    return None;
                }
                for (key, field) in attrs {
                    let known = match key {
                        "access-policy" => true,
                        "type" => field.val() == Some("ltm-apm"),
                        "default-language" => field.val() == Some("en"),
                        "accept-languages" => matches!(field.list()?,[lang] if lang.word=="en"),
                        "log-settings" => {
                            matches!(field.list()?,[log] if log.word=="/Common/default-log-setting")
                        }
                        _ => false,
                    };
                    if !known {
                        return None;
                    }
                }
                profile = Some(o);
            }
            ("apm policy customization-group", [s, style, t, group])
                if logout.is_none()
                    && s.word == "source"
                    && matches!(style.word, "modern" | "standard")
                    && t.word == "type"
                    && group.word == "logout" =>
            {
                logout = Some((o.name.as_str(), style.word));
            }
            ("apm policy agent ending-deny", [k, target])
                if agent.is_none() && k.word == "customization-group" && common(target.word) =>
            {
                agent = Some((o.name.as_str(), target.word));
            }
            ("apm policy policy-item", [cap, title, rules, values])
                if begin.is_none()
                    && [cap.word, title.word, rules.word] == ["caption", "Start", "rules"] =>
            {
                let [rule] = values.group.as_deref()? else {
                    return None;
                };
                let [k, f, n, next] = rule.group.as_deref()? else {
                    return None;
                };
                if [k.word, f.word, n.word] != ["caption", "fallback", "next-item"]
                    || !common(next.word)
                {
                    return None;
                }
                begin = Some((o.name.as_str(), next.word));
            }
            ("apm policy policy-item", [agents, values, cap, title, k, ending])
                if deny.is_none()
                    && [agents.word, cap.word, title.word, k.word, ending.word]
                        == ["agents", "caption", "Deny", "item-type", "ending"] =>
            {
                let [target, opts] = values.group.as_deref()? else {
                    return None;
                };
                if !common(target.word)
                    || !matches!(opts.group.as_deref()?,[k,v] if k.word=="type"&&v.word=="ending-deny")
                {
                    return None;
                }
                deny = Some((o.name.as_str(), target.word));
            }
            _ => return None,
        }
    }
    profile?;
    let (first, next) = begin?;
    let (handler, ui) = agent?;
    let (group, style) = logout?;
    if group != ui {
        return None;
    }
    let listed = |name: &str| members.chunks_exact(2).any(|p| p[0].word == name);
    let Some((last, bound)) = deny else {
        return (end.word == next && listed(next) && next != first).then_some((
            "ACCESS_ITEM",
            "Declare the referenced ending item and its Deny agent.",
        ));
    };
    if bound != handler {
        return Some((
            "ACCESS_AGENT",
            "Point the Deny item at its declared ending agent.",
        ));
    }
    if start.word != first {
        return Some(("ACCESS_START", "Set start-item to the declared Start item."));
    }
    if end.word != last {
        return Some((
            "ACCESS_END",
            "Set default-ending to the declared Deny item.",
        ));
    }
    if next != last {
        return Some((
            "ACCESS_FALLBACK",
            "Point the Start fallback at the declared Deny item.",
        ));
    }
    if !listed(first) || !listed(last) {
        return Some((
            "ACCESS_ITEMS",
            "Include both the Start and Deny items in the access policy.",
        ));
    }
    (style=="modern").then_some(("ACCESS_CUSTOMIZATION","The minimal profile omits the UI groups for modern logout. Compare a standard logout source or configure all required UI groups. Check denial behavior separately."))
}

fn invalid_port(word: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|n| n.is_ascii_digit());
    if let Some(value) = word.strip_prefix('-') {
        return digits(value);
    }
    let bad = |s: &str| !s.parse::<u16>().is_ok_and(|n| n > 0);
    match word.split_once('-') {
        Some((lo, hi)) => digits(lo) && digits(hi) && (bad(lo) || bad(hi)),
        None => digits(word) && bad(word),
    }
}

fn address(value: &str) -> Option<Issue> {
    let (raw, length) = value.split_once('/').unwrap_or((value, "32"));
    if raw.split('.').count() != 4
        || !raw.split('.').all(|n| {
            !n.is_empty()
                && n.len() <= 3
                && n.bytes().all(|c| c.is_ascii_digit())
                && (n.len() == 1 || !n.starts_with('0'))
        })
    {
        return None;
    }
    let prefix = length.parse::<u8>().ok()?;
    let ip = raw.parse::<std::net::Ipv4Addr>();
    if ip.is_err() || prefix > 32 {
        return Some((
            "AFM_ADDRESS",
            "Use four IPv4 octets from 0 to 255 and a prefix from /0 to /32.",
        ));
    }
    // /0 behavior differs from other prefixes. Do not interpret it as a specific client.
    if prefix > 0 && u32::from(ip.ok()?) & (u32::MAX.checked_shr(prefix.into()).unwrap_or(0)) != 0 {
        return Some((
            "AFM_NETWORK",
            "Clear the IPv4 host bits for this prefix or use /32 for a single client.",
        ));
    }
    None
}

fn firewall(rule: &[Tok]) -> Option<Issue> {
    let [a, action, rest @ ..] = rule else {
        return None;
    };
    if a.word != "action" {
        return None;
    }
    if action.word == "accept-decisive"
        || action.word == "accept" && rest.first()?.word == "decisively"
    {
        return Some(("AFM_DECISION","Use accept-decisively for the decisive action and review the effect on later policies."));
    }
    if action.word == "invalid" {
        return Some((
            "AFM_ACTION",
            "Choose a supported firewall action, such as drop or reject to deny traffic.",
        ));
    }
    let [key, protocol, source, selectors, tail @ ..] = rest else {
        return None;
    };
    if key.word != "ip-protocol" || source.word != "source" {
        return None;
    }
    if protocol.word == "invalid" {
        return Some((
            "AFM_PROTOCOL",
            "Choose the intended IP protocol for this rule.",
        ));
    }
    if !matches!(protocol.word, "tcp" | "udp") {
        return None;
    }
    let [k, ips, src @ ..] = selectors.group.as_deref()? else {
        return None;
    };
    let [ip] = ips.group.as_deref()? else {
        return None;
    };
    if k.word != "addresses" {
        return None;
    }
    if let Some(issue) = address(ip.word) {
        return Some(issue);
    }
    let dst = match tail {
        [] => &[][..],
        [key, value] if key.word == "destination" => value.group.as_deref()?,
        _ => return None,
    };
    for ports in [src, dst] {
        if ports.is_empty() {
            continue;
        }
        let [k, list] = ports else { return None };
        if k.word != "ports" {
            return None;
        }
        let [port] = list.group.as_deref()? else {
            return None;
        };
        if port.word == "any" {
            return Some(("AFM_PORT_WILDCARD","Use a numeric destination port or review whether the rule should omit port filtering."));
        }
        if invalid_port(port.word) {
            return Some((
                "AFM_PORT_NUMBER",
                "Use a port or range with both endpoints from 1 to 65535.",
            ));
        }
    }
    None
}

pub(super) fn failure(o: &Obj, state: &Db, code: &str, _message: &str) -> Option<Issue> {
    if !common(&o.name) {
        return None;
    }
    match (o.kind.as_str(), code, body(o)?) {
        ("apm resource webtop", "WEBTOP_PROPERTY", [k, v])
            if k.word == "type" && v.word == "full" =>
        {
            Some((
                "WEBTOP_PROPERTY",
                "Use webtop-type instead of type for the webtop declaration.",
            ))
        }
        ("apm resource webtop", "WEBTOP_TYPE", []) => {
            Some(("WEBTOP_TYPE", "Declare the webtop type explicitly."))
        }
        ("apm policy access-policy", "ACCESS_PROFILE_BINDING", [k, v])
            if k.word == "caption"
                && partition(v.word)
                && !state.values().any(|o| o.kind == "apm profile access") =>
        {
            Some((
                "ACCESS_PROFILE_BINDING",
                "Bind the access policy to an access profile in the same inventory.",
            ))
        }
        ("apm policy access-policy", "OPAQUE", _) => access(o, state),
        ("security firewall policy", "OPAQUE", [k, v]) if k.word == "rules" => {
            let entries = v.group.as_deref()?;
            if !matches!(entries.len(), 4 | 8) {
                return None;
            }
            for pair in entries.chunks_exact(2) {
                if !partition(pair[0].word) {
                    return None;
                }
                if let Some(issue) = firewall(pair[1].group.as_deref()?) {
                    return Some(issue);
                }
            }
            None
        }
        _ => None,
    }
}
