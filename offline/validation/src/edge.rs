//! Forecast only a complete, two-site publication with a protected web VIP
//! and two DNS listeners. The AFM rule grammar is checked separately. The
//! original model and every recovery or provisioning hold remain unchanged.
use crate::{
    paired,
    routing::{common, group, risk},
    sites, VERSION,
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, net::Ipv4Addr};

#[derive(Default)]
struct Filter {
    udp: bool,
    shadowed: bool,
    disabled: bool,
    destination: Option<(u16, u16)>,
    invalid_action: bool,
    wide_prefix: bool,
    host_bits: bool,
    any_source: bool,
}
fn port(token: &str) -> Option<u16> {
    token
        .parse::<u16>()
        .ok()
        .filter(|v| *v > 0 && v.to_string() == token)
}

// One literal client exception and one unconditional drop per protocol.
// Preserve order for the warning. Never sort rules or infer actual traffic.
fn filter(body: &[&str]) -> Option<Filter> {
    let mut rule_names = BTreeSet::new();
    let mut result = Filter::default();
    let mut tail = body;
    for proto in ["tcp", "udp"] {
        if proto == "udp" {
            if tail.is_empty() {
                break;
            }
            result.udp = true;
        }
        let mut exception = None;
        for position in 0..2 {
            let name = *tail.first()?;
            if name.is_empty()
                || name.len() > 63
                || !name.starts_with(|c: char| c.is_ascii_alphabetic())
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
                || !rule_names.insert(name)
            {
                return None;
            }
            let rule = group(&mut tail, name)?;
            let ["action", action, "ip-protocol", protocol, rest @ ..] = rule else {
                return None;
            };
            if *protocol != proto {
                return None;
            }
            match *action {
                "drop" if rest.is_empty() => continue,
                "accept" => {}
                "accept-decisive" => result.invalid_action = true,
                _ => return None,
            }
            if exception.replace(position).is_some() {
                return None;
            }
            let mut options = rest;
            if proto == "tcp" {
                if let ["status", "disabled", more @ ..] = options {
                    result.disabled = true;
                    options = more;
                }
                if options.first() == Some(&"destination") {
                    let ["ports", "{", value, "}"] = group(&mut options, "destination")? else {
                        return None;
                    };
                    let (a, b) = value.split_once('-').unwrap_or((value, value));
                    result.destination = Some((port(a)?, port(b)?));
                }
            }
            let ["source", "{", "addresses", "{", client, "}", "}"] = options else {
                return None;
            };
            let (ip, suffix) = client
                .split_once('/')
                .map_or((*client, None), |(addr, n)| (addr, Some(n)));
            let address = ip.parse::<Ipv4Addr>().ok()?;
            let private = address.is_private();
            match suffix {
                None if private || address.is_documentation() => {}
                Some("31") if proto == "tcp" && (private || address.is_documentation()) => {
                    result.host_bits |= u32::from(address) & 1 != 0;
                }
                Some("32") if private => {}
                Some("24") if private => result.host_bits |= u32::from(address) & 255 != 0,
                Some("33") if private => result.wide_prefix = true,
                Some("0") if address.is_unspecified() => result.any_source = true,
                _ => return None,
            }
        }
        result.shadowed |= exception? == 1;
    }
    tail.is_empty().then_some(result)
}

pub fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 5000
        || !codes.contains(&"AFM_ATTACHMENT_REVIEW")
        || !paired::lab(base)
        || !change
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" {}_./:-\n\r\t".contains(&b))
        || tx["rollback_gate"]["verified"] != false
        || !codes.iter().all(|c| {
            matches!(
                *c,
                "AFM_ATTACHMENT_REVIEW"
                    | "OPAQUE"
                    | "DNS_SCOPE"
                    | "DNS_DEPENDENCY"
                    | "DNS_SITE_COVERAGE"
                    | "DNS_SITE_VIRTUAL"
                    | "DNS_SITE_MONITOR"
                    | "AFM_POLICY_REFERENCE"
                    | "WIDEIP_POOL_REFERENCE"
                    | "ROLLBACK_REQUIRED"
            )
        })
    {
        return None;
    }
    let changes = tx["changes"].as_array()?;
    if changes.len() != 16
        || change.lines().count() != changes.len()
        || !changes.iter().all(|c| c["action"] == "create")
    {
        return None;
    }
    let mut filter_decl = None;
    let mut bindings = BTreeSet::new();
    let mut roles = BTreeSet::new();
    let mut order = Vec::new();
    let mut observed_ports = true;
    let mut staged = 0usize;
    let mut cleartext = false;
    let mut residual = String::new();
    for line in change.lines() {
        let mut row: Vec<_> = line.split_ascii_whitespace().collect();
        match row.as_slice() {
            ["security", "firewall", "policy", name, "{", "rules", "{", body @ .., "}", "}"]
                if common(name) =>
            {
                if filter_decl.replace((*name, filter(body)?)).is_some() {
                    return None;
                }
                continue;
            }
            ["ltm", "virtual", name, "{", "destination", destination, "ip-protocol", proto @ ("tcp" | "udp"), rest @ .., "}"]
                if common(name) =>
            {
                let (role, tail) = match rest {
                    ["pool", pool, tail @ ..] if common(pool) && *proto == "tcp" => ("web", tail),
                    _ => (*proto, rest),
                };
                if filter_decl.is_none() || !roles.insert(role) {
                    return None;
                }
                order.push(role);
                observed_ports &= match role {
                    "web" => destination.ends_with(":443"),
                    "udp" => destination.ends_with(":53") || destination.ends_with(":5353"),
                    _ => destination.ends_with(":53"),
                };
                let mut options = tail;
                if let [key @ ("fw-enforced-policy" | "fw-staged-policy"), reference, more @ ..] =
                    options
                {
                    if !common(reference) || !bindings.insert((role, *reference)) {
                        return None;
                    }
                    staged += usize::from(*key == "fw-staged-policy");
                    options = more;
                } else if role == "web" {
                    return None;
                }
                let profiles = group(&mut options, "profiles")?;
                if role == "web" {
                    let ["/Common/tcp", "{", "}", "/Common/http", "{", "}", "/Common/websecurity", "{", "}", tls @ ..] =
                        profiles
                    else {
                        return None;
                    };
                    cleartext = match tls {
                        [] => true,
                        ["/Common/clientssl", "{", "context", "clientside", "}"] => false,
                        _ => return None,
                    };
                    if !matches!(options,["policies","{",policy,"{","}","}"] if common(policy)) {
                        return None;
                    }
                } else if !options.is_empty() {
                    return None;
                }
                if bindings.iter().any(|(bound, _)| *bound == role) {
                    let idx = row.len() - tail.len() - 1;
                    row.drain(idx..idx + 2);
                }
            }
            _ => {}
        }
        residual.push_str(&row.join(" "));
        residual.push('\n');
    }
    let (name, policy) = filter_decl?;
    if roles.len() != 3 || bindings.len() != if policy.udp { 3 } else { 1 } {
        return None;
    }
    let missing: Vec<_> = bindings
        .iter()
        .filter(|(_, target)| *target != name)
        .map(|(role, _)| *role)
        .collect();
    // The paired three-listener controls rejected missing references on
    // the first declaration. Later ones passed even on different DNS IPs.
    // This is a forecast about merge validation only. Keep every missing
    // reference on the original strict report and block recovery.
    if !missing.is_empty()
        && !(codes
            .iter()
            .filter(|&&c| c == "AFM_POLICY_REFERENCE")
            .count()
            == missing.len()
            && matches!(staged, 0 | 3)
            && !cleartext
            && observed_ports
            && policy.udp
            && !policy.shadowed
            && !policy.disabled
            && policy.destination.is_none()
            && !policy.any_source
            && matches!(
                order.as_slice(),
                ["web", "udp", "tcp"] | ["udp", "tcp", "web"]
            )
            && !missing.contains(order.first()?))
    {
        return None;
    }
    if policy.invalid_action {
        return risk("AFM_DECISION","Use accept-decisively for the decisive action, or accept for an ordinary exception. Recheck the policy order.");
    }
    if policy.wide_prefix {
        return risk("AFM_ADDRESS", "Choose an IPv4 prefix between /0 and /32. To keep this rule limited to one client, use /32.");
    }
    if policy.host_bits {
        return risk("AFM_NETWORK","Clear the client subnet's host bits (010715cb on the tested IPv4 network), or use /32 to restrict the exception to one address.");
    }
    if policy
        .destination
        .is_some_and(|(a, b)| a > b && (a, b) != (443, 53))
    {
        return None;
    }
    // Strip only the checked AFM declaration and its verified references.
    // The remaining graph still needs the full site and local service checks.
    let model = bigip_offline::verify_config("merge", base, &residual, "", VERSION, 0, None, true);
    if model["status"] != "REVIEW" || model["rollback_gate"]["verified"] != false {
        return None;
    }
    let reasons: Vec<_> = model["findings"]
        .as_array()?
        .iter()
        .map(|item| item["code"].as_str())
        .collect::<Option<_>>()?;
    let result = sites::classify(&model, base, &residual, &reasons)?;
    if result["prediction"] != "ACCEPTANCE_POSSIBLE" {
        return Some(result);
    }
    let action = if !missing.is_empty() {
        "A later listener references an undeclared firewall policy. A successful merge does not prove the intended binding. Correct every missing reference and inspect all three listeners."
    } else if policy.destination == Some((443, 53)) {
        "The destination port range is reversed. Specify the lower port first and check the effective range on the device."
    } else if policy.any_source {
        "The exception includes every IPv4 source. Restrict it to the intended clients."
    } else if cleartext {
        "The listener has no client TLS profile. Confirm where TLS terminates."
    } else if policy.shadowed {
        "A drop precedes the client exception. Recheck rule order for the affected protocol."
    } else if policy.disabled {
        "The TCP exception is disabled. Review the fallback drop."
    } else if policy.destination.is_some() {
        "Check which listener ports the client exception covers."
    } else {
        result["action"].as_str()?
    };
    let provisioning = if staged > 0 {
        "Staged rules do not enforce a decision. Verify AFM provisioning and the active policy."
    } else {
        "Verify AFM provisioning and test the active policy."
    };
    Some(
        json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"EDGE_SERVICE",
        "action":format!("{action} {provisioning} Validate service recovery separately.")}),
    )
}
