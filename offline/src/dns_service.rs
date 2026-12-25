//! Creation-only, configuration-level inverse for two monitored IPv4 sites.
//! No inference about prober availability, DNS answers or committed recovery.
use super::{
    nominal,
    recovery::{address, custom_listener, listener_supported, recovery_rank, simple},
};
use crate::{
    flow::publication::{ordered_members, service},
    Db, Obj, Set, Tok,
};

#[path = "dns_publication.rs"]
mod publication;
pub(crate) use publication::firewall_site;

const TMOS: Option<[u32; 4]> = Some([17, 5, 1, 6]);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Standard,
    Late,
    Transport,
    RoundRobin,
    Waf,
    Firewall(&'static str),
}

pub(crate) fn site_hazard(
    state: &Db,
    release: Option<[u32; 4]>,
) -> Option<(&'static str, &'static str)> {
    if release != TMOS {
        return None;
    }
    match service_graph(state)? {
        Scope::Standard => None,
        Scope::Firewall(why) => Some(("DNS_FIREWALL_SITE", why)),
        Scope::Waf => Some(("DNS_WAF_SITE", "Only one site has a local web listener. Verify DNS failover and WAF enforcement on both sites, including the default route and the protected route.")),
        Scope::Late => Some(("DNS_SITE_ORDER", "Reorder declarations so each prerequisite precedes its consumers. Only removal of this complete merged graph was modeled. Verify DNS resolution and failover separately.")),
        Scope::Transport => Some(("DNS_QUERY_TRANSPORT", "Configure both TCP and UDP on the same DNS endpoint. Test both transports and failover before using this publication.")),
        Scope::RoundRobin => Some(("DNS_SITE_METHOD", "Round-robin does not establish ordered site failover. Confirm the intended selection method and verify monitored DNS answers before using this publication.")),
    }
}

fn body<'b, 'a>(o: &'b Obj<'a>) -> Option<&'b [Tok<'a>]> {
    if o.fields.len() != 1 || o.repeated {
        return None;
    }
    Some(&o.fields.get("<body>")?.args)
}

fn safe_ip(host: &str) -> bool {
    address(host, true)
        && host
            .split('.')
            .next()
            .is_some_and(|n| n.parse::<u8>().is_ok_and(|v| v < 224))
}

// Only the syntactic device and address are modeled. This does not imply
// that the named BIG-IP has iQuery connectivity or will perform probes.
fn device<'a>(block: &Tok<'a>) -> Option<(&'a str, &'a str)> {
    let [name, settings] = block.group.as_deref()? else {
        return None;
    };
    let [addresses, list] = settings.group.as_deref()? else {
        return None;
    };
    let ip = match list.group.as_deref()? {
        [x] => x.word,
        [x, b] if b.group.as_deref() == Some(&[]) => x.word,
        _ => return None,
    };
    (simple(name.word) && addresses.word == "addresses" && safe_ip(ip)).then_some((name.word, ip))
}

fn supplemental(db: &Db, app: Option<&Obj>, waf: bool, no_tls: bool) -> Option<()> {
    let settings = db.get("sys global-settings")?;
    if !matches!(body(settings)?, [key, host] if key.word == "hostname"
        && host.word.len()<=253 && host.word.ends_with(".invalid")
        && host.word.split('.').all(|s| simple(s) && !s.contains('_') && !s.ends_with('-')))
        || !(nominal(db, "sys provision asm") || nominal(db, "sys provision apm"))
    {
        return None;
    }
    let Some(v) = app else { return Some(()) };
    let profiles = v.fields.get("profiles")?.list()?;
    let expected = if waf {
        let [policy, opts] = v.fields.get("policies")?.list()? else {
            return None;
        };
        let binding = db.get(&format!("ltm policy {}", policy.word))?;
        if opts.group.as_deref() != Some(&[])
            || binding.line >= v.line
            || !crate::asm_recovery::binding(binding, db, TMOS)
            || binding.fields.get("rules")?.list()?.len() != 2
        {
            return None;
        }
        if no_tls {
            "/Common/tcp { } /Common/http { } /Common/websecurity { }"
        } else {
            "/Common/tcp { } /Common/http { } /Common/websecurity { } /Common/clientssl { context clientside }"
        }
    } else {
        "/Common/tcp { } /Common/http { } /Common/clientssl { context clientside }"
    };
    let pool = db.get(&format!("ltm pool {}", v.fields.get("pool")?.val()?))?;
    let [member, opts] = pool.fields.get("members")?.list()? else {
        return None;
    };
    let node = db.get(&format!("ltm node {}", member.word.strip_suffix(":8080")?))?;
    let [k, ip] = opts.group.as_deref()? else {
        return None;
    };
    (profiles == crate::parser::command_tokens(expected, 1).ok()?.as_slice()
        && node.line < pool.line
        && pool.line < v.line
        && pool.fields.len() == 2
        && pool.fields.get("monitor")?.val()? == "/Common/http"
        && k.word == "address"
        && safe_ip(ip.word)
        && node.fields.len() == 1
        && node.fields.get("address")?.val()? == ip.word)
        .then_some(())
}

// Validate the complete web side of a two-site publication. A single
// matching HTTP request cannot establish coverage of the fallback route.
pub(crate) fn waf_site(db: &Db, release: Option<[u32; 4]>) -> bool {
    release == TMOS
        && (21..=23).contains(&db.len())
        && db.values().filter(|o| o.kind == "ltm pool").count() == 2
        && service_graph(db) == Some(Scope::Waf)
}

fn origin<'a>(db: &'a Db, pool: &str, port: &str, before: usize) -> Option<&'a str> {
    let p = db.get(&format!("ltm pool {pool}"))?;
    let [member, options] = p.fields.get("members")?.list()? else {
        return None;
    };
    let (node, service) = member.word.split_once(':')?;
    let n = db.get(&format!("ltm node {node}"))?;
    let [address, ip] = options.group.as_deref()? else {
        return None;
    };
    (service == port
        && address.word == "address"
        && safe_ip(ip.word)
        && p.fields.len() == 2
        && p.fields.get("monitor")?.val()? == "/Common/http"
        && n.fields.len() == 1
        && n.fields.get("address")?.val()? == ip.word
        && n.line < p.line
        && p.line < before)
        .then_some(ip.word)
}

fn web_routes(
    db: &Db,
    v: &Obj,
    wide: &Obj,
    policies: usize,
    port: &str,
    ips: &Set<&str>,
) -> Option<()> {
    let settings = db.get("sys global-settings")?;
    if !matches!(body(settings)?, [k,h] if k.word=="hostname" && h.word=="lab.example.invalid")
        || v.fields.get("profiles")?.list()? != crate::parser::command_tokens(
            "/Common/tcp { } /Common/http { } /Common/websecurity { } /Common/clientssl { context clientside }",1).ok()?.as_slice()
    {return None}
    let [guard, opts, tail @ ..] = v.fields.get("policies")?.list()? else {
        return None;
    };
    let policy = db.get(&format!("ltm policy {}", guard.word))?;
    let asm = db.values().find(|o| o.kind == "asm policy")?;
    if opts.group.as_deref() != Some(&[])
        || asm.line >= policy.line
        || policy.line >= v.line
        || !crate::asm_recovery::literal_route(policy, db, TMOS)
    {
        return None;
    }
    let [_, branch, _, _] = policy.fields.get("rules")?.list()? else {
        return None;
    };
    let [_, _, cond, tests, act, actions] = branch.group.as_deref()? else {
        return None;
    };
    let [_, test] = tests.group.as_deref()? else {
        return None;
    };
    let terms = test.group.as_deref()?;
    if cond.word != "conditions" || act.word != "actions" {
        return None;
    }
    if crate::http_routing::simple_host(terms) {
        let [host] = terms.last()?.group.as_deref()? else {
            return None;
        };
        if wide.name.strip_prefix("/Common/")? != host.word {
            return None;
        }
    }
    let (target, line) = match (policies, tail, actions.group.as_deref()?) {
        (1, [], [_, _, _, forward]) => (forward, policy.line),
        (2, [other, options], [_, _]) if options.group.as_deref() == Some(&[]) => {
            let route = db.get(&format!("ltm policy {}", other.word))?;
            if route.line >= v.line || !crate::transaction::forwarding_policy(route, db, TMOS) {
                return None;
            }
            let [_, first] = route.fields.get("rules")?.list()? else {
                return None;
            };
            let [_, _, conditions, same, key, items] = first.group.as_deref()? else {
                return None;
            };
            let [_, forward] = items.group.as_deref()? else {
                return None;
            };
            if conditions.word != "conditions" || key.word != "actions" || same != tests {
                return None;
            }
            (forward, route.line)
        }
        _ => return None,
    };
    let [f, s, p, to] = target.group.as_deref()? else {
        return None;
    };
    if [f.word, s.word, p.word] != ["forward", "select", "pool"] {
        return None;
    }
    let backend = match port {
        "443" => "8080",
        "8443" => "9443",
        _ => return None,
    };
    let first = origin(db, v.fields.get("pool")?.val()?, backend, v.line)?;
    let second = origin(db, to.word, backend, line)?;
    (first != second && !ips.contains(first) && !ips.contains(second)).then_some(())
}

fn service_graph(db: &Db) -> Option<Scope> {
    if db.contains_key("sys provision afm") {
        return firewall_site(db, TMOS).map(|(why, _)| Scope::Firewall(why));
    }
    graph(db, false)
}

fn graph(db: &Db, protected: bool) -> Option<Scope> {
    if !(10..=23).contains(&db.len())
        || !nominal(db, "sys provision gtm")
        || !nominal(db, "sys provision ltm")
    {
        return None;
    }
    let mut dcs = Set::new();
    let mut hosts = Set::new();
    let mut devices = Set::new();
    let mut names = Set::new();
    let mut servers = Set::new();
    let mut ips = Set::new();
    let mut monitor = None;
    let mut prober = false;
    let mut pool = None;
    let mut wide = None;
    let mut profile = None;
    let mut listeners = Vec::new();
    let mut app = None;
    let mut late_dc = 0;
    let (mut nodes, mut origins, mut policies, mut guards) = (0, 0, 0, 0);
    for (key, o) in db {
        if o.repeated {
            return None;
        }
        if o.source == "baseline" {
            match key.as_str() {
                "sys provision asm" | "sys provision apm" | "sys provision ltm"
                | "sys provision gtm"
                    if nominal(db, key) =>
                {
                    ()
                }
                "sys global-settings" if matches!(body(o)?,[k,v] if k.word=="hostname" && v.word.ends_with(".invalid")) => {
                    ()
                }
                _ => return None,
            }
            continue;
        }
        if o.source != "candidate" || !names.insert(o.name.to_ascii_lowercase()) {
            return None;
        }
        if o.kind != "gtm wideip a" && !crate::asm_recovery::declaration(o, TMOS) {
            return None;
        }
        match o.kind.as_str() {
            "gtm datacenter" if body(o)?.is_empty() => {
                dcs.insert(o.name.as_str());
            }
            "gtm server" => {
                let [dc, region, product, kind, dev, block, mode, tail] = body(o)? else {
                    return None;
                };
                let site = db.get(&format!("gtm datacenter {}", region.word))?;
                if (dc.word, product.word, dev.word) != ("datacenter", "product", "devices") {
                    return None;
                }
                late_dc += usize::from(site.line >= o.line);
                let (label, ip) = device(block)?;
                if !devices.insert(label.to_ascii_lowercase()) || !ips.insert(ip) {
                    return None;
                }
                match (kind.word, mode.word) {
                    ("bigip", "virtual-server-discovery") if tail.word == "disabled" && !prober => {
                        prober = true
                    }
                    ("generic-host", "virtual-servers") if hosts.insert(region.word) => {
                        servers.insert(o.name.as_str());
                    }
                    _ => return None,
                }
            }
            "gtm monitor tcp" if monitor.is_none() => {
                recovery_rank(o, TMOS)?;
                monitor = Some(o);
            }
            "gtm pool a" if pool.is_none() => pool = Some(o),
            "gtm wideip a" if wide.is_none() => {
                recovery_rank(o, TMOS)?;
                wide = Some(o);
            }
            "ltm profile dns" if profile.is_none() => {
                recovery_rank(o, TMOS)?;
                profile = Some(o);
            }
            "ltm virtual" if o.fields.contains_key("pool") && app.is_none() => app = Some(o),
            "ltm virtual" => listeners.push(o),
            "ltm node" => nodes += 1,
            "ltm pool" => origins += 1,
            "asm policy" => guards += 1,
            "ltm policy" => policies += 1,
            _ => return None,
        }
    }
    let waf = guards != 0;
    let routed = nodes == 2 && waf && app.is_some() && matches!(policies, 1 | 2);
    if hosts.len() != 2
        || dcs != hosts
        || servers.len() != 2
        || !routed && (nodes != usize::from(app.is_some()) || db.len() > 20)
        || nodes != origins
        || !routed && guards != policies
        || guards > 1
        || waf && (!nominal(db, "sys provision asm") || app.is_none())
    {
        return None;
    }
    let (monitor, pool, wide) = (monitor?, pool?, wide?);
    let [pools, list] = body(wide)? else {
        return None;
    };
    let [target, settings] = list.group.as_deref()? else {
        return None;
    };
    if pools.word != "pools"
        || target.word != pool.name
        || !matches!(settings.group.as_deref(),Some([k,v]) if k.word=="order" && v.word=="0")
        || !matches!(body(pool)?.get(7)?.word, "5" | "15" | "300")
    {
        return None;
    }
    // Do not change the global-availability grammar shared by the traffic
    // simulator. The round-robin alternative is for deletion only.
    let (members, round_robin) = if let Some(members) = ordered_members(pool) {
        (members, false)
    } else {
        let [m, mode, a, alt, f, fallback, t, ttl, key, block] = body(pool)? else {
            return None;
        };
        if [
            m.word,
            mode.word,
            a.word,
            alt.word,
            f.word,
            fallback.word,
            t.word,
            ttl.word,
            key.word,
        ] != [
            "load-balancing-mode",
            "round-robin",
            "alternate-mode",
            "none",
            "fallback-mode",
            "none",
            "ttl",
            "5",
            "members",
        ] {
            return None;
        }
        (block.group.as_deref()?, true)
    };
    if members.len() != 4 {
        return None;
    }
    let mut orders = Set::new();
    let mut endpoints = Set::new();
    let mut port = None;
    let (mut late_monitor, mut late_hosts) = (0, 0);
    for pair in members.chunks_exact(2) {
        let [k, v] = pair[1].group.as_deref()? else {
            return None;
        };
        let member = pair[0].word;
        let (name, _) = member.split_once(':')?;
        let server = db.get(&format!("gtm server {name}"))?;
        if !servers.remove(name)
            || k.word != "member-order"
            || !matches!(v.word, "0" | "1")
            || !orders.insert(v.word)
        {
            return None;
        }
        late_monitor += usize::from(monitor.line >= server.line);
        late_hosts += usize::from(server.line >= pool.line);
        let (_, endpoint) = service(db, member)?;
        let (_, number) = endpoint.rsplit_once(':')?;
        if port.replace(number).is_some_and(|prior| prior != number) {
            return None;
        }
        endpoints.insert(endpoint);
    }
    if let Some(v) = app {
        let dst = v
            .fields
            .get("destination")?
            .val()?
            .strip_prefix("/Common/")?;
        if (!protected && !endpoints.contains(dst))
            || v.fields.get("ip-protocol")?.val()? != "tcp"
            || v.fields.len() != if waf { 5 } else { 4 }
            || v.fields.contains_key("policies") != waf
            || !protected && !v
                .fields
                .get("profiles")?
                .list()?
                .iter()
                .any(|t| t.word == "/Common/clientssl")
        {
            return None;
        }
    }
    let split = match listeners.as_slice() {
        [] if profile.is_none() => false,
        [_] if profile.is_some() => true,
        [a, b] if a.fields.get("ip-protocol")?.val()? != b.fields.get("ip-protocol")?.val()? => {
            a.fields.get("destination")?.val()? != b.fields.get("destination")?.val()?
        }
        _ => return None,
    };
    let mut late_profile = 0;
    for listener in &listeners {
        match profile {
            Some(p) if custom_listener(listener, p)
                || protected && super::recovery::alternate_udp(listener, p) => {
                late_profile += usize::from(p.line >= listener.line);
            }
            None if listener_supported(listener, TMOS) => (),
            _ => return None,
        }
    }
    let order = (
        late_dc,
        late_monitor,
        late_hosts,
        pool.line >= wide.line,
        late_profile,
    );
    let normal = (0, 0, 0, false, 0);
    if protected {
        if order != normal || round_robin || prober || !waf || routed || profile.is_none()
            || listeners.len() != 2 || port != Some("443") || body(pool)?[7].word != "5"
            || !matches!(body(monitor)?, [_,_,_,i,_,t] if i.word=="5" && t.word=="16")
            || !matches!(members[1].group.as_deref()?, [_,n] if n.word=="0")
        {
            return None;
        }
        let v = app?;
        let guard = db.values().find(|o| o.kind == "asm policy")?;
        let binding = db.values().find(|o| o.kind == "ltm policy")?;
        if guard.line >= binding.line || guard.fields.len()!=5
            || !guard.fields.contains_key("active")
            || guard.fields.get("blocking-mode")?.val()? != "enabled"
            || guard.fields.get("policy-builder")?.val()? != "disabled"
        {return None;}
        let no_tls = v.fields.get("profiles")?.list()?.len() == 6;
        supplemental(db, app, true, no_tls)?;
        let local = v.fields.get("destination")?.val()?.strip_prefix("/Common/")?;
        let (address, local_port) = local.rsplit_once(':')?;
        let web_port = local_port == "8443";
        let primary = service(db, members[0].word)?.1;
        if !matches!(local_port, "443" | "8443") || primary != format!("{address}:443")
            || usize::from(no_tls)+usize::from(web_port)+usize::from(split)>1 {
            return None;
        }
        let udp = listeners.iter().find(|x| x.fields.get("ip-protocol").and_then(|f| f.val())==Some("udp"))?;
        let reason = if no_tls {
            "The listener on port 443 has no client TLS profile. Verify TLS termination and WAF enforcement on both sites."
        } else if web_port {
            "The local listener uses port 8443 but the DNS service monitors port 443. Align the destination and verify failover."
        } else if udp.fields.get("destination")?.val()?.ends_with(":5353") {
            "UDP uses port 5353 while TCP uses port 53. Verify DNS answers and firewall handling over both transports."
        } else if split {
            "TCP and UDP use different DNS addresses. Verify both transports and firewall attachments before relying on failover."
        } else {
            "Only one of two sites has a local web listener. Verify DNS answers, failover and WAF enforcement on both sites."
        };
        return Some(Scope::Firewall(reason));
    }
    if routed {
        if order != normal
            || split
            || round_robin
            || listeners.len() != 2
            || profile.is_none()
            || prober
            || !matches!(db.len(), 21..=23)
            || body(pool)?[7].word != "5"
            || !matches!(body(monitor)?, [_,_,_,i,_,t] if i.word=="5" && t.word=="16")
        {
            return None;
        }
        web_routes(db, app?, wide, policies, port?, &ips)?;
        return Some(Scope::Waf);
    }
    if order == normal && !split && !round_robin {
        return Some(Scope::Standard);
    }
    // The supplemental controls use a complete, empty inventory with GTM
    // explicitly provisioned. A configuration proposal cannot supply it.
    supplemental(db, app, waf, false)?;
    if port != Some("443")
        || body(pool)?[7].word != "5"
        || !matches!(body(monitor)?, [_,_,_,interval,_,timeout] if interval.word=="5" && timeout.word=="16")
        || !matches!(members[1].group.as_deref()?, [_,n] if n.word=="0")
    {
        return None;
    }
    match (
        order,
        round_robin,
        split,
        listeners.len(),
        prober,
        profile.is_some(),
    ) {
        (
            (1, 0, 0, false, 0) | (0, 2, 0, false, 0) | (0, 0, 2, false, 0) | (0, 0, 0, true, 0),
            false,
            false,
            0,
            false,
            false,
        )
        | ((0, 0, 0, false, 2), false, false, 2, false, true) => Some(Scope::Late),
        (o, false, true, 1 | 2, false, true) if o == normal => Some(Scope::Transport),
        (o, true, false, 0, false, false) | (o, true, false, 2, true, false) if o == normal => {
            Some(Scope::RoundRobin)
        }
        _ => None,
    }
}

pub(crate) fn site_rank(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> Option<u8> {
    if release != TMOS || o.source != "candidate" {
        return None;
    }
    let rank = match o.kind.as_str() {
        "gtm datacenter" | "gtm monitor tcp" => 0,
        "gtm server" => 1,
        "gtm pool a" => 2,
        "gtm wideip a" => 3,
        _ => return None,
    };
    service_graph(state)?;
    Some(rank)
}
