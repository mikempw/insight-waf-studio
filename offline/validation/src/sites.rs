//! Forward risk for self-contained A pools with named, static GTM servers.
//! This is deliberately separate from strict restoration and TMM traffic.
use crate::{
    paired,
    routing::{group, risk},
    VERSION,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
mod published;

pub(super) fn simple(name: &str) -> bool {
    name.len() <= 63
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
pub(super) fn common(name: &str) -> bool {
    name.strip_prefix("/Common/").is_some_and(simple)
}
pub(super) fn address(s: &str) -> Option<Ipv4Addr> {
    s.parse::<Ipv4Addr>()
        .ok()
        .filter(|a| !matches!(a.octets()[0], 0 | 127 | 224..=255))
}
pub(super) fn port(s: &str) -> Option<u16> {
    s.parse::<u16>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == s)
}

struct Host<'a> {
    dc: &'a str,
    device: &'a str,
    address: Option<Ipv4Addr>,
    service: Option<&'a str>,
    monitor: Option<&'a str>,
    port: Option<u16>,
    bigip: bool,
}

fn server<'a>(args: &[&'a str]) -> Option<Host<'a>> {
    let ["datacenter", dc, "product", product, tail @ ..] = args else {
        return None;
    };
    if !common(dc) {
        return None;
    }
    let mut tail = tail;
    let [device, "{", "addresses", "{", addresses @ .., "}", "}"] = group(&mut tail, "devices")?
    else {
        return None;
    };
    if !simple(device) {
        return None;
    }
    let ip = match addresses {
        [ip] | [ip, "{", "}"] => Some(address(ip)?),
        [] if *product == "bigip" => None,
        _ => return None,
    };
    let mut host = Host {
        dc,
        device,
        address: ip,
        service: None,
        monitor: None,
        port: None,
        bigip: *product == "bigip",
    };
    if host.bigip {
        return (tail == ["virtual-server-discovery", "disabled"]).then_some(host);
    }
    if *product != "generic-host" {
        return None;
    }
    if !tail.is_empty() {
        let [name, "{", "destination", destination, extra @ .., "}"] =
            group(&mut tail, "virtual-servers")?
        else {
            return None;
        };
        let (ip, service_port) = destination.split_once(':')?;
        if !simple(name) || Some(address(ip)?) != host.address || !tail.is_empty() {
            return None;
        }
        host.service = Some(name);
        host.port = Some(port(service_port)?);
        host.monitor = match extra {
            [] => None,
            ["monitor", monitor] if common(monitor) => Some(monitor),
            _ => return None,
        };
    }
    Some(host)
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Order {
    Rank(u16),
    Legacy,
    Negative,
}

struct Member<'a> {
    server: &'a str,
    service: &'a str,
    order: Order,
}
fn pool<'a>(args: &[&'a str]) -> Option<Vec<Member<'a>>> {
    let ["load-balancing-mode", "global-availability" | "round-robin", "alternate-mode", "none", "fallback-mode", "none", "ttl", ttl, "members", "{", members @ .., "}"] =
        args
    else {
        return None;
    };
    port(ttl)?;
    let mut entries = vec![];
    let mut rest = members;
    while let [key, "{", field, value, "}", tail @ ..] = rest {
        let (server, service) = key.split_once(':')?;
        if !common(server) || !simple(service) {
            return None;
        }
        entries.push(Member {
            server,
            service,
            order: match (*field, *value) {
                ("member-order", "-1") => Order::Negative,
                ("member-order", "0") => Order::Rank(0),
                ("member-order", n) if n.len() == 1 => Order::Rank(port(n)?),
                ("order", "1") => Order::Legacy,
                _ => return None,
            },
        });
        rest = tail;
    }
    (rest.is_empty() && matches!(entries.len(), 1 | 2)).then_some(entries)
}

pub fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 5000 || !change.contains("gtm server ") {
        return None;
    }
    let published_waf = change.contains("asm policy ") && change.contains("forward select pool ");
    let web_code = |c: &str| {
        matches!(
            c,
            "LTM_POLICY_SCOPE"
                | "WAF_ATTACHMENT_SCOPE"
                | "FORWARD_POLICY_SCOPE"
                | "WAF_MISSING_FALLBACK"
                | "ASM_ASSOCIATION"
                | "POLICY_DRAFT"
        )
    };
    if tx["rollback_gate"]["verified"] != false
        || !change.is_ascii()
        || !paired::lab(base)
        || !change
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" {}_./:-\n\r\t".contains(&c))
        || codes.iter().any(|c| {
            !matches!(
                *c,
                "DNS_SCOPE"
                    | "DNS_DEPENDENCY"
                    | "DNS_PARENT"
                    | "OPAQUE"
                    | "ROLLBACK_REQUIRED"
                    | "UNRESOLVED"
                    | "DNS_SITE_COVERAGE"
                    | "DNS_SITE_ORDER"
                    | "DNS_SITE_DATACENTER"
                    | "DNS_SITE_DEVICE"
                    | "DNS_SITE_MONITOR"
                    | "DNS_SITE_SERVER"
                    | "DNS_SITE_SERVICES"
                    | "DNS_SITE_VIRTUAL"
                    | "WIDEIP_POOL_REFERENCE"
                    | "DNS_SITE_DUPLICATE"
                    | "DNS_SITE_MEMBER_ORDER"
                    | "DNS_SITE_HEALTH"
            ) && !(published_waf && web_code(c))
        })
    {
        return None;
    }
    let changes = tx["changes"].as_array()?;
    if changes.len() != change.lines().count() || !changes.iter().all(|c| c["action"] == "create") {
        return None;
    }
    let mut names = BTreeSet::new();
    let mut dcs = BTreeSet::new();
    let mut hosts = BTreeMap::new();
    let mut monitor = None;
    let mut members = None;
    let mut round_robin = false;
    let mut wide = None;
    let mut local = String::new();
    let mut vip = None;
    let mut query_profile = None;
    let mut listeners = BTreeMap::new();
    for line in change.lines() {
        let t: Vec<_> = line.split_ascii_whitespace().collect();
        match t.as_slice() {
            ["gtm", "datacenter", name, "{", "}"] if common(name) && names.insert(*name) => {
                dcs.insert(*name);
            }
            ["gtm", "server", name, "{", args @ .., "}"] if common(name) && names.insert(*name) => {
                hosts.insert(*name, server(args)?);
            }
            ["gtm", "monitor", "tcp", name, "{", "defaults-from", "/Common/tcp", "interval", "5", "timeout", "16", "}"]
                if common(name) && monitor.is_none() && names.insert(*name) =>
            {
                monitor = Some(*name)
            }
            ["gtm", "pool", "a", name, "{", args @ .., "}"]
                if common(name) && members.is_none() && names.insert(*name) =>
            {
                round_robin = args.get(1) == Some(&"round-robin");
                members = Some((*name, pool(args)?))
            }
            ["gtm", "wideip", "a", name, "{", "pools", "{", reference, "{", "order", "0", "}", "}", "}"]
                if common(reference) && wide.is_none() && names.insert(*name) =>
            {
                let fqdn = name.strip_prefix("/Common/")?;
                if fqdn.len() > 253
                    || !fqdn.contains('.')
                    || !fqdn
                        .split('.')
                        .all(|label| simple(label) && !label.contains('_') && !label.ends_with('-'))
                {
                    return None;
                }
                wide = Some((*reference, fqdn));
            }
            ["ltm", "profile", "dns", name, "{", "defaults-from", parent, "}"]
                if common(name)
                    && common(parent)
                    && query_profile.is_none()
                    && names.insert(*name)
                    && *name != "/Common/dns" =>
            {
                query_profile = Some((*name, *parent));
            }
            ["ltm", "virtual", name, "{", "destination", destination, "ip-protocol", proto @ ("udp" | "tcp"), "profiles", "{", transport, "{", "}", dns, "{", "}", "}", "}"]
                if common(name)
                    && common(dns)
                    && names.insert(*name)
                    && transport.strip_prefix("/Common/") == Some(*proto) =>
            {
                let (ip, p) = destination.strip_prefix("/Common/")?.split_once(':')?;
                if listeners
                    .insert(*proto, (address(ip)?, port(p)?, *dns))
                    .is_some()
                {
                    return None;
                }
            }
            ["ltm", "virtual", _, "{", "destination", destination, ..] if vip.is_none() => {
                let (ip, p) = destination.strip_prefix("/Common/")?.split_once(':')?;
                vip = Some((address(ip)?, port(p)?));
                local.push_str(line);
                local.push('\n');
            }
            ["ltm", "node" | "pool" | "policy", ..] | ["asm", "policy", ..] => {
                local.push_str(line);
                local.push('\n');
            }
            _ => return None,
        }
    }
    let mut probers = hosts.values().filter(|h| h.bigip);
    let prober = probers.next();
    if probers.next().is_some() {
        return None;
    }
    let probing = prober.is_some() && !listeners.is_empty();
    let empty = prober.is_some_and(|p| p.address.is_none());
    let unusual = members.as_ref().and_then(|(_, entries)| {
        entries
            .iter()
            .map(|m| m.order)
            .find(|o| !matches!(o, Order::Rank(0 | 1)))
    });
    if codes.contains(&"DNS_SITE_DEVICE") != empty {
        return None;
    }
    if empty || unusual.is_some() {
        // Only a single variation of a linked two-site publication. Never
        // infer a missing address, member order or listener from the others.
        let (_, entries) = members.as_ref()?;
        let endpoint = listeners.get("tcp")?;
        let primary = hosts.get(entries.first()?.server)?;
        let secondary = hosts.get(entries.get(1)?.server)?;
        let local_shape = local
            .lines()
            .map(|line| line.split_once(" /Common/").map(|p| p.0))
            .collect::<Option<Vec<_>>>()?;
        if !matches!(
            local_shape.as_slice(),
            [] | ["ltm node", "ltm pool", "ltm virtual"]
                | [
                    "ltm node",
                    "ltm pool",
                    "asm policy",
                    "ltm policy",
                    "ltm virtual"
                ]
        ) {
            return None;
        }
        if !probing
            || published_waf
            || round_robin
            || dcs.len() != 2
            || hosts.len() != 3
            || monitor.is_none()
            || primary.dc == secondary.dc
            || prober?.dc != primary.dc
            || hosts.values().any(|h| h.address == Some(endpoint.0))
            || entries.len() != 2
            || entries[0].order != Order::Rank(0)
            || entries[1].order != unusual.unwrap_or(Order::Rank(1))
            || empty && unusual.is_some()
            || entries[0].server == entries[1].server
            || listeners.get("udp") != Some(endpoint)
            || endpoint.1 != 53
            || endpoint.2 != "/Common/dns"
            || query_profile.is_some()
            || hosts.values().any(|h| !h.bigip && h.monitor != monitor)
        {
            return None;
        }
    }
    if let Some((name, parent)) = query_profile {
        if !listeners.values().any(|(_, _, profile)| *profile == name) {
            return None;
        }
        if parent != "/Common/dns" {
            return risk(
                "DNS_PARENT",
                "Select the built-in DNS parent or supply its complete definition.",
            );
        }
    }
    for (_, _, profile) in listeners.values() {
        if *profile != "/Common/dns" && query_profile.map(|p| p.0) != Some(*profile) {
            return risk(
                "DNS_PROFILE",
                "Include the DNS profile attached to each query listener.",
            );
        }
    }
    let (reference, hostname) = wide?;
    let mut web_advice = None;
    if !local.is_empty() {
        // A local service is a separate dependency graph. Do not authorize
        // it by association with a syntactically valid DNS publication.
        vip?;
        let r = bigip_offline::verify_config("merge", base, &local, "", VERSION, 0, None, true);
        if published_waf {
            // Restrict the additional review path to a self-contained web
            // service followed by static sites and two DNS transports.
            if !matches!(changes.len(), 16..=18)
                || !change.lines().take(local.lines().count()).eq(local.lines())
                || listeners.len() != 2
                || query_profile.is_none()
                || !(1..=2).contains(&hosts.len())
                || hosts.values().any(|h| h.bigip)
                || r["status"] != r["forward_status"]
                || !(r["status"] == "PASS" && r["rollback_gate"]["verified"] == true
                    || r["status"] == "REVIEW" && r["rollback_gate"]["verified"] == false)
            {
                return None;
            }
            // Do not discard a finding by stripping out another module.
            let mut outer: Vec<_> = codes.iter().copied().filter(|s| web_code(s)).collect();
            let mut inner: Vec<_> = r["findings"]
                .as_array()?
                .iter()
                .map(|f| f["code"].as_str())
                .collect::<Option<_>>()?;
            inner.retain(|&s| s != "ROLLBACK_REQUIRED");
            outer.sort_unstable();
            inner.sort_unstable();
            // Two isolated web graphs can remove their own objects. DNS
            // remains outside either inverse. Preserve the full outer hold
            // and require the complete publication grammar below.
            let restored = inner.is_empty()
                && r["status"] == "PASS"
                && r["rollback_gate"]["verified"] == true
                && r["generated_rollback"]["matches_baseline"] == true;
            let split_policy = restored
                && outer == ["FORWARD_POLICY_SCOPE", "WAF_ATTACHMENT_SCOPE"]
                && local.lines().count() == 8
                && r["change_report"]["decision"] == "BLOCK"
                && r["change_report"]["factors"][0]["code"] == "WAF_ATTACHMENT_SCOPE"
                && r["change_report"]["factors"][0]["points"] == 80;
            let isolated_host = restored && outer == ["LTM_POLICY_SCOPE"]
                && local.lines().count() == 7
                && local.split_ascii_whitespace().any(|t| t == "http-host")
                && !local
                    .split_ascii_whitespace()
                    .any(|t| t == "/Common/clientssl");
            if outer != inner && !isolated_host && !split_policy {
                return None;
            }
            let result = published::service(&local, hostname)?;
            if result["prediction"] != "ACCEPTANCE_POSSIBLE" {
                return Some(result);
            }
            web_advice = Some(result);
        } else if r["status"] != "PASS"
            || r["rollback_gate"]["verified"] != true
            || r["finding_count"] != 0
        {
            return None;
        }
    }
    if !(1..=2).contains(&dcs.len()) || !(1..=3).contains(&hosts.len()) {
        return None;
    }
    let mut devices = BTreeSet::new();
    let mut ips = BTreeSet::new();
    for h in hosts.values() {
        if !devices.insert(h.device) || !ips.insert(h.address) {
            return None;
        }
    }
    let Some((pool, entries)) = members else {
        return risk(
            "DNS_SITE_POOL",
            "Include the referenced A pool before publishing the Wide IP.",
        );
    };
    if reference != pool {
        return risk(
            "DNS_SITE_POOL",
            "The Wide IP must reference a declared A pool.",
        );
    }
    for host in hosts.values() {
        if !dcs.contains(host.dc) {
            return risk(
                "DNS_SITE_DATACENTER",
                "Declare the referenced data center or select a declared one on the server.",
            );
        }
        if host.monitor.is_some() && host.monitor != monitor {
            return risk(
                "DNS_SITE_MONITOR",
                "Declare the TCP monitor or select an existing monitor of the intended type.",
            );
        }
    }
    let mut keys = BTreeSet::new();
    let mut orders = BTreeSet::new();
    for m in &entries {
        let Some(host) = hosts.get(m.server) else {
            return risk(
                "DNS_SITE_SERVER",
                "Declare the GTM server before using it in an A pool.",
            );
        };
        if host.service != Some(m.service) {
            return risk("DNS_SITE_VIRTUAL","Choose the virtual server declared on this GTM server. A service on the other site cannot satisfy this reference.");
        }
        keys.insert((m.server, m.service));
        orders.insert(m.order);
    }
    if empty {
        return risk("DNS_PROBER_ADDRESS", "Specify a valid address for the BIG-IP prober and verify that it can reach the monitored sites.");
    }
    match unusual {
      Some(Order::Negative)=>return risk("DNS_SITE_ORDER_RANGE","Choose a nonnegative member-order value. Use distinct values to express site preference."),
      Some(Order::Legacy)=>return risk("DNS_SITE_ORDER_FIELD","Use member-order on each A pool member. The order field in a Wide IP pool binding is a different setting."),
      _=>()
    }
    // MCPD accepted repeated members and tied orders. Preserve a warning
    // about effective membership without predicting a transaction failure.
    let action = if keys.len() != entries.len() {
        "A member is repeated. Check the effective pool membership and ensure both sites can respond."
    } else if orders.len() != entries.len() {
        "Two members have equal order. Set distinct orders to specify a primary site."
    } else if !listeners.is_empty()
        && (listeners.len() != 2
            || listeners
                .values()
                .any(|(ip, p, _)| *p != 53 || listeners.values().any(|(other, _, _)| other != ip)))
    {
        "Verify the intended DNS clients can use both UDP and TCP on the published query address and port."
    } else if let Some((ip, _)) = vip.filter(|&(ip, port)| {
        !entries.iter().any(|m| {
            let host = &hosts[m.server];
            host.address == Some(ip) && host.port == Some(port)
        })
    }) {
        if entries.iter().any(|m| hosts[m.server].address == Some(ip)) {
            "No listed service matches the local listener port. DNS A records carry an address only. Check the monitor target and intended application port."
        } else {
            "No listed service address matches this local listener. Check whether the published services are intentionally remote."
        }
    } else if unusual.is_some() {
        "Member order has a gap. Check the effective site preference and confirm the intended behavior when the preferred site goes down."
    } else if probing && round_robin {
        "Round robin can use either site. Member order alone does not make one site a standby."
    } else if probing
        && vip.is_some()
        && !entries
            .iter()
            .any(|m| m.order == Order::Rank(0) && hosts[m.server].address == vip.map(|v| v.0))
    {
        "The preferred site is remote. Check its own listener, TLS configuration and any WAF protection."
    } else if published_waf && entries.len() == 1 {
        "Only one service is in the published pool. Check the intended fallback if that service becomes unavailable."
    } else if published_waf
        && !entries.iter().any(|m| {
            let h = &hosts[m.server];
            m.order == Order::Rank(0) && h.address == vip.map(|(ip, _)| ip)
        })
    {
        "The preferred site is remote. Verify its own TLS settings, routing and WAF policy independently."
    } else if hosts.values().any(|h| !h.bigip && h.monitor.is_none()) {
        "Check how each site is monitored. Verify GTM provisioning, health, actual answers and failover before relying on this publication."
    } else if probing {
        "Check GTM provisioning, monitor results and the application on both published addresses."
    } else {
        "Check GTM provisioning and site health. Test actual answers, failover and the application on every published address."
    };
    if probing {
        let action=format!("{action} A declared prober does not prove site reachability. Verify DNS answers on both transports and test failover.");
        return Some(
            json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"DNS_SITE_SERVICE","action":action}),
        );
    }
    if let Some(web) = web_advice {
        let action = format!("{} {action}", web["action"].as_str()?);
        return Some(
            json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"DNS_WAF_SERVICE","action":action}),
        );
    }
    Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"DNS_SITE_SERVICE","action":action}))
}
