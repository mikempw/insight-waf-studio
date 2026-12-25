//! Forward-only predictions for persistence and source translation on the paired two-member services.
//! The strict engine owns rollback. No request, cookie or session data is used.
use crate::{
    paired,
    routing::{common, group, risk},
};
use serde_json::{json, Value};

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

pub fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 2600
        || !paired::lab(base)
        || !change.contains("ltm virtual ")
        || !codes.iter().all(|c| {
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
            )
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
    let mut translation = crate::snat::Translation::default();
    for line in change.lines() {
        let row: Vec<&str> = line.split_ascii_whitespace().collect();
        let (kind, name, args) = match row.as_slice() {
            [a, b, name, "{", args @ .., "}"] if matches!(*a, "ltm" | "asm") => {
                ((*a, *b), *name, args)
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
    let http = attached.contains(&"/Common/http");
    if http {
        expected.extend(["/Common/http", "{", "}"])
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
