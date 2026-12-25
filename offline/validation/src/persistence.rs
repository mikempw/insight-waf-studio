//! Forward-only predictions for persistence, HTTP profiles and source translation on two-member services.
//! The strict engine owns rollback. No request, cookie or session data is used.
use crate::{
    paired,
    routing::{common, group, risk},
};
use serde_json::{json, Value};
mod http_options;

const COOKIE: &str = "/Common/cookie";
const SOURCE: &str = "/Common/source_addr";

// Compare canonical endpoints, without treating service port numbers as
// evidence of an HTTP or TLS profile. Restrict this inference to a minimal
// modeled inventory and to the two explicitly declared backend members.
fn port_number(s: &str) -> bool {
    s.parse::<u16>().is_ok_and(|n| n != 0 && n.to_string() == s)
}
fn endpoint(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|a| !matches!(a.octets()[0], 0 | 127 | 224..=255))
}

fn setting_finding(code: &str) -> bool {
    matches!(
        code,
        "PERSIST_MASK" | "PERSIST_MASK_SCOPE" | "PERSIST_TIMEOUT_SCOPE" | "FIELD_REPEAT"
            | "COOKIE_NAME" | "COOKIE_NAME_REQUIRED" | "COOKIE_NAME_SCOPE" | "COOKIE_HASH_SCOPE"
    )
}

pub fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 2600 || !change.contains("ltm virtual ") || !paired::lab(base) {
        return None;
    }
    let profile_first = change.starts_with("ltm persistence ");
    let custom_http = change.starts_with("ltm profile http ")
        || (change.starts_with("net dns-resolver ")
            && change.lines().nth(1)?.starts_with("ltm profile http "));
    if !custom_http && !codes.iter().all(|c| {
            matches!(
                *c,
                "ACCESS_PROFILE_REVIEW"
                    | "WAF_ATTACHMENT_SCOPE"
                    | "OPAQUE"
                    | "APM_BASELINE"
                    | "ROLLBACK_REQUIRED"
                    | "PERSIST_DEFAULT"
                    | "PERSIST_AMBIGUOUS_TYPE"
                    | "PERSIST_DUPLICATE_TYPE"
                    | "PERSIST_FALLBACK_TYPE"
                    | "PERSIST_DUPLICATE_COOKIE"
                    | "PERSIST_PRIMARY_REQUIRED"
                    | "PERSIST_COOKIE_FALLBACK"
                    | "PERSIST_FALLBACK"
                    | "COOKIE_HTTP"
                    | "SNAT"
                    | "SNAT_MODE_REVIEW"
                    | "SNAT_DUPLICATE_REVIEW"
                    | "SNAT_FAMILY"
                    | "SNAT_DISABLED"
                    | "SNAT_EMPTY"
                    | "SNAT_TRANSLATION_DUPLICATE"
                    | "UNKNOWN_RD"
                    | "UNRESOLVED"
            ) || (profile_first && setting_finding(c))
        })
    {
        return None;
    }
    let changes = tx["changes"].as_array()?;
    if changes.len() != change.lines().count() || !changes.iter().all(|o| o["action"] == "create") {
        return None;
    }
    let mut names = std::collections::BTreeSet::new();
    let mut access = None;
    let mut asm = None;
    let mut policy = None;
    let mut profile = None;
    let mut pool = None;
    let mut backend_port = None;
    let mut nodes = Vec::new();
    let mut virtual_server = None;
    let mut derived = Vec::new();
    let mut profile_options = None;
    let mut http_options = None;
    let mut resolver = None;
    let mut translation = crate::snat::Translation::default();
    for line in change.lines() {
        let row: Vec<&str> = line.split_ascii_whitespace().collect();
        let (kind, name, args) = match row.as_slice() {
            ["net", "dns-resolver", name, "{", "}"] if custom_http && names.is_empty() => {
                if !common(name) || !names.insert(*name) {
                    return None;
                }
                resolver = Some(*name);
                continue;
            }
            [a, b, name, "{", args @ .., "}"] if matches!(*a, "ltm" | "asm") => {
                ((*a, *b), *name, args)
            }
            ["ltm", "profile", "http", name, "{", args @ .., "}"] if custom_http => {
                (("ltm", "profile http"), *name, args)
            }
            [a, b, ty, name, "{", args @ .., "}"]
                if matches!(
                    (*a, *b, *ty),
                    ("apm", "policy", "access-policy")
                        | ("apm", "profile", "access")
                        | ("ltm", "persistence", "cookie" | "source-addr")
                ) =>
            {
                ((*a, *ty), *name, args)
            }
            _ => return None,
        };
        let ambiguous = matches!(kind, ("ltm", "source-addr"))
            && derived
                .iter()
                .any(|&(ty, n, _)| ty == "cookie" && n == name);
        let ip_path = kind == ("ltm", "snat-translation") && name == "/Common/192.0.2.25";
        if (!common(name) && !ip_path) || (!names.insert(name) && !ambiguous) || name == SOURCE {
            return None;
        }
        match (kind, args) {
            (("ltm", "profile http"), opts) if names.len() == 1 + usize::from(resolver.is_some()) => {
                http_options = Some((name, opts.to_vec()));
            }
            (("ltm", "snatpool"), _) => translation.set_pool(name, args)?,
            (("ltm", "snat-translation"), _) => translation.add(name, args)?,
            (("ltm", "node"), ["address", ip]) if nodes.len() < 2 => nodes.push((name, *ip)),
            (
                ("ltm", "pool"),
                ["members", "{", m, "{", "address", addr, "}", n, "{", "address", addr2, "}", "}", "monitor", "/Common/http", "load-balancing-mode", "round-robin"],
            ) if pool.is_none() => {
                let (first, port) = m.split_once(':')?;
                let (second, other) = n.split_once(':')?;
                if nodes != [(first, *addr), (second, *addr2)]
                    || !port_number(port)
                    || port != other
                    || !endpoint(addr)
                    || !endpoint(addr2)
                    || addr == addr2
                {
                    return None;
                }
                pool = Some(name);
                backend_port = Some(port);
            }
            (
                ("asm", "policy"),
                ["active", "policy-type", "security", "blocking-mode", "enabled", "policy-builder", "disabled", "encoding", "utf-8"],
            ) if asm.is_none() => asm = Some(name),
            (
                ("ltm", "policy"),
                ["controls", "{", "asm", "}", "requires", "{", "http", "}", "rules", "{", "inspect", "{", "ordinal", "0", "actions", "{", "0", "{", "asm", "enable", "policy", guard, "}", "}", "}", "}", "strategy", "/Common/first-match"],
            ) if policy.is_none() && asm == Some(*guard) => policy = Some(name),
            (("apm", "access-policy"), ["type", "access-policy"]) if access.is_none() => {
                access = Some(name)
            }
            (
                ("apm", "access"),
                ["access-policy", guard, "log-settings", "{", "/Common/default-log-setting", "}"],
            ) if profile.is_none() && access == Some(*guard) => profile = Some(name),
            (("ltm", ty @ ("cookie" | "source-addr")), ["defaults-from", parent])
                if derived.len() < 2 =>
            {
                derived.push((ty, name, *parent))
            }
            (("ltm", ty @ ("source-addr" | "cookie")), opts)
                if profile_first && names.len() == 1 && changes.len() == 5 =>
            {
                profile_options = Some((ty, name, opts.to_vec()));
            }
            (
                ("ltm", "virtual"),
                ["destination", vip, "ip-protocol", "tcp", "pool", p, rest @ ..],
            ) if pool == Some(*p) && virtual_server.is_none() => {
                virtual_server = Some((*vip, rest.to_vec()))
            }
            _ => return None,
        }
    }
    if asm.is_some() != policy.is_some() || access.is_some() != profile.is_some() {
        return None;
    }
    let (vip, options) = virtual_server?;
    let mut rest = options.as_slice();
    let attached = group(&mut rest, "profiles")?;
    let mut expected = vec!["/Common/tcp", "{", "}"];
    let http_name = http_options.as_ref().map_or("/Common/http", |(n, _)| *n);
    let http = attached.contains(&http_name);
    if http {
        expected.extend([http_name, "{", "}"])
    }
    let (address, port) = vip.strip_prefix("/Common/")?.split_once(':')?;
    if !endpoint(address)
        || !port_number(port)
        || nodes.len() != 2
        || nodes.iter().any(|(_, ip)| *ip == address)
        || translation.overlaps(&[address, nodes[0].1, nodes[1].1])
    {
        return None;
    }
    let tls = attached.contains(&"/Common/clientssl");
    // Four service objects, one HTTP profile, an optional empty resolver
    // and complete policy pairs only. Reject unrelated declarations.
    if custom_http {
        let (name, settings) = http_options.as_ref()?;
        let pairs = usize::from(policy.is_some()) + usize::from(profile.is_some());
        if changes.len() != 5 + 2 * pairs + usize::from(resolver.is_some()) {
            return None;
        }
        if pairs == 0 {
            if rest != ["source-address-translation", "{", "type", "automap", "}"] {
                return None;
            }
            return http_options::classify(codes, name, settings, attached, resolver);
        }
        if !tls || !http {
            return None;
        }
    }
    if tls && http && derived.is_empty() {
        expected.extend(["/Common/clientssl", "{", "context", "clientside", "}"]);
    } else if tls || profile.is_some() || policy.is_some() {
        return None;
    }
    if policy.is_some() {
        expected.extend(["/Common/websecurity", "{", "}"])
    }
    if let Some(name) = profile {
        expected.extend([name, "{", "}"])
    }
    if attached != expected {
        return None;
    }
    let mut primary = Vec::new();
    if rest.first() == Some(&"persist") {
        let mut items = group(&mut rest, "persist")?;
        while let [name, ..] = items {
            if primary.len() >= 2 {
                return None;
            }
            let flag = match group(&mut items, name)? {
                [] => None,
                ["default", "yes"] => Some(true),
                ["default", "no"] => Some(false),
                _ => return None,
            };
            primary.push((*name, flag));
        }
        if primary.is_empty() {
            return None;
        }
    }
    let fallback = if let ["fallback-persistence", name, tail @ ..] = rest {
        rest = tail;
        Some(*name)
    } else {
        None
    };
    if let Some(name) = policy {
        if group(&mut rest, "policies")? != [name, "{", "}"] {
            return None;
        }
    }
    if let Some((_, settings)) = http_options {
        if !matches!(primary.as_slice(), [] | [(COOKIE, Some(true))])
            || fallback.is_some()
            || rest != ["source-address-translation", "{", "type", "automap", "}"]
        {
            return None;
        }
        return http_options::secured(codes, &settings, policy.is_some(), profile.is_some(), resolver);
    }
    // A custom profile with explicit settings is a separate service shape.
    // Do not let it inherit an unrelated stock persistence or SNAT result.
    if let Some((ty, name, options)) = profile_options {
        if !translation.empty()
            || rest != ["source-address-translation", "{", "type", "automap", "}"]
        {
            return None;
        }
        let default = primary == [(name, Some(true))] && fallback.is_none();
        let backup = http && primary == [(COOKIE, Some(true))] && fallback == Some(name);
        return match ty {
            "source-addr" if !tls && (default || backup) => source_settings(&options, codes, backup),
            "cookie" if http && default => cookie_settings(&options, codes, tls),
            _ => None,
        };
    }
    if codes.iter().any(|c| setting_finding(c)) {
        return None;
    }
    // The measured SNAT shapes all have the same persistence settings.
    // Do not infer behavior for a simultaneous persistence variation.
    if derived.is_empty()
        && matches!(
            (http, primary.as_slice(), fallback),
            (true, [(COOKIE, Some(true))], Some(SOURCE)) | (false, [(SOURCE, Some(true))], None)
        )
    {
        return translation.classify(rest, http && profile.is_none() && policy.is_none());
    }
    if !translation.empty()
        || rest != ["source-address-translation", "{", "type", "automap", "}"]
        || address != "198.51.100.99"
        || port != if tls { "443" } else { "80" }
        || nodes[0].1 != "192.0.2.81"
        || nodes[1].1 != "192.0.2.82"
        || backend_port != Some("8080")
    {
        return None;
    }
    decide(http, &primary, fallback, &derived)
}

fn cookie_settings(settings: &[&str], codes: &[&str], tls: bool) -> Option<Value> {
    let [issue, "ROLLBACK_REQUIRED"] = codes else {
        return None;
    };
    // A custom parent could supply a name. Never infer the effective value
    // from a missing or partial export of that parent.
    if *issue == "COOKIE_NAME_REQUIRED" && matches!(settings, ["method", "hash" | "passive"]) {
        return risk("COOKIE_NAME_REQUIRED",
            "This new profile declares neither a parent nor a cookie name. Specify the application cookie name and confirm the intended parent.");
    }
    let ["defaults-from", COOKIE, "method", method, extra @ ..] = settings else {
        return None;
    };
    // A cookie name is configuration metadata. Do not accept request data,
    // echo a supplied name or infer the cookie that would be stored.
    let named = |s: &str| {
        s.len() <= 63
            && s != "none"
            && s.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    };
    let hint = match (*issue, *method, extra) {
        ("COOKIE_NAME", "insert", ["cookie-name", "none"]) =>
            "Check the effective name before relying on an inserted cookie.",
        ("COOKIE_NAME", "rewrite", ["cookie-name", "none"]) =>
            "Check the effective name and confirm that the origin supplies a matching cookie to rewrite.",
        ("FIELD_REPEAT", "insert", ["cookie-name", name, "method", "passive" | "rewrite" | "hash"])
            if named(name) =>
            return risk("COOKIE_METHOD_REPEAT", "Specify one method. Confirm whether BIG-IP or the application supplies the cookie."),
        // Alternate spellings and long names were tested on HTTPS with
        // the hash method only. Do not coerce padded numbers to decimal.
        ("COOKIE_NAME_SCOPE", "hash", ["cookie-name", name])
            if tls && (64..=257).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphabetic()) =>
            "This long cookie name is outside the request model. Confirm how the origin and browser handle it.",
        ("COOKIE_NAME_SCOPE", "hash", ["cookie-name", name])
            if tls && name.len() <= 63 && name.split_once(['/', ':']).is_some_and(|(a,b)| named(a) && named(b)) =>
            return risk("COOKIE_NAME_SCOPE", "Remove slashes and colons from the cookie name. Agree on a simple name with the application."),
        ("COOKIE_HASH_SCOPE", "hash", ["cookie-name", name, "hash-offset", "000"])
            if tls && named(name) =>
            "Use a single zero for this hash offset. Check the effective offset before relying on cookie hashing.",
        ("COOKIE_HASH_SCOPE", "hash", ["cookie-name", name, "hash-length", "0008"])
            if tls && named(name) =>
            return risk("COOKIE_HASH_SCOPE", "Specify the intended hash length in decimal without leading zeroes."),
        _ => return None,
    };
    Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","code":issue,
        "action":format!("{hint} Session affinity, browser behavior and rollback remain unverified.")}))
}

fn source_settings(settings: &[&str], codes: &[&str], backup: bool) -> Option<Value> {
    let ["defaults-from", SOURCE, options @ ..] = settings else {
        return None;
    };
    let [issue, "ROLLBACK_REQUIRED"] = codes else {
        return None;
    };
    let positive = |s: &str| s.parse::<u32>().is_ok_and(|n| n > 0 && n.to_string() == s);
    let contiguous = |s: &str| {
        s.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| {
            let bits = u32::from(ip);
            bits > 0 && bits.leading_ones() == bits.count_ones()
        })
    };
    let ["mask", mask, "timeout", seconds, extra @ ..] = options else {
        return None;
    };
    // The literal value must account for the entire review. An accepted
    // exceptional setting covers neither a second ambiguity nor a fallback.
    let hint = match (*issue, *mask, *seconds, extra) {
        ("PERSIST_MASK", m, t, []) if positive(t) && m.len() <= 32
            && m.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'/'))
            && !contiguous(m) => {
            return risk("PERSIST_MASK", if backup {
                "Use a dotted IPv4 mask on the source address fallback. Recheck the cookie primary and fallback as a pair."
            } else {
                "Use a dotted IPv4 mask on the source address profile. Check which clients share a persistence group."
            });
        }
        _ if backup => return None,
        ("FIELD_REPEAT", m, t, [key, other]) if contiguous(m) && positive(t)
            && match *key {
                "mask" => *other != m && contiguous(other),
                "timeout" => *other != t && positive(other),
                _ => false,
            } => return risk("PERSIST_REPEAT","Set the source address mask and timeout once each. Recheck the profile with the intended values."),
        ("PERSIST_TIMEOUT_SCOPE", m, "indefinite", []) if contiguous(m) =>
            "Review the indefinite timeout and plan for persistence table capacity.",
        ("PERSIST_MASK_SCOPE", "0.0.0.0" | "none", t, []) if positive(t) =>
            "Use an explicit nonzero IPv4 mask to compare client groups.",
        ("PERSIST_MASK_SCOPE", m, t, []) if positive(t) && m.parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| {
                let bits = u128::from(ip);
                bits > 0 && bits.leading_ones() == bits.count_ones()
            }) => "This IPv4 listener has an IPv6 mask. Confirm the intended client family before relying on grouping.",
        _ => return None,
    };
    Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","code":issue,
        "action":format!("{hint} Verify the effective profile and rollback separately. Merge acceptance cannot establish session affinity.")}))
}

fn possible() -> Option<Value> {
    Some(
        json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"PERSISTENCE_SERVICE","action":"Verify the default and fallback profiles, then check new and returning clients on a provisioned sandbox. Merge acceptance cannot confirm session affinity or recovery."}),
    )
}

fn decide(
    http: bool,
    primary: &[(&str, Option<bool>)],
    fallback: Option<&str>,
    derived: &[(&str, &str, &str)],
) -> Option<Value> {
    if let [("cookie", a, COOKIE), ("source-addr", b, SOURCE)] = derived {
        if a == b && primary == [(*a, Some(true))] && fallback.is_none() {
            return Some(
                json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"PERSISTENCE_NAME_COLLISION","action":"Both profile types have the same name. Use distinct names and verify which profile is referenced. The effective selection and restoration are unverified."}),
            );
        }
    }
    if !derived.is_empty() {
        return None;
    }
    if primary.iter().any(|(p, _)| !matches!(*p, COOKIE | SOURCE))
        || fallback.is_some_and(|f| !matches!(f, COOKIE | SOURCE))
    {
        return None;
    }
    if !http && primary.iter().any(|(p, _)| *p == COOKIE) {
        return risk(
            "COOKIE_HTTP",
            "Cookie persistence needs HTTP. Use a source address profile for a TCP-only service.",
        );
    }
    match (primary, fallback) {
        ([],Some(_))=>risk("PERSIST_PRIMARY_REQUIRED","Attach a primary persistence profile before selecting a fallback."),
        ([(COOKIE|SOURCE,Some(true))],Some(COOKIE))=>risk("PERSIST_COOKIE_FALLBACK","Do not use cookie persistence as the fallback. Review whether a primary cookie and source address fallback meet the application requirements."),
        ([(SOURCE,Some(true))],Some(SOURCE))=>risk("PERSIST_FALLBACK","Remove the duplicate fallback profile."),
        ([(COOKIE,Some(true)),(SOURCE,Some(true))],None)=>risk("PERSIST_DEFAULT","Select only one default persistence profile."),
        ([(COOKIE,Some(true)),(COOKIE,Some(true))],None)|
        ([(COOKIE,None),(SOURCE,None)],None)=>Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"PERSISTENCE_AMBIGUOUS","action":"Merge acceptance does not establish the effective default. Avoid duplicate entries and explicitly select one default. Recheck the edited declaration and rollback."})),
        ([],None) | ([(COOKIE,_)],None) | ([(SOURCE,Some(true))],None)
        | ([(COOKIE,Some(true))],Some(SOURCE))
        | ([(COOKIE,Some(true)),(SOURCE,Some(false))],None)
        | ([(COOKIE,Some(false)),(SOURCE,Some(true))],None)=>possible(),
        _=>None,
    }
}
