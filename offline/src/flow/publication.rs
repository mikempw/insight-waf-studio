//! Compare the HTTP host and selected listener to explicit GTM service
//! declarations. A DNS A record carries no port. Do not predict a reply,
//! monitor health, site selection, TLS negotiation or WAF enforcement.
use super::*;
use crate::dns::recovery::{address, custom_listener, name, recovery_rank, simple};
const RELEASE: Option<[u32; 4]> = Some([17, 5, 1, 6]);
const INCOMPLETE:&str="Check the HTTPS listener, WAF selection and backend references, both DNS transports on port 53, and every published site, datacenter and monitor. Only simple literal A records are compared.";

pub(super) fn body<'b, 'a>(o: &'b Obj<'a>) -> Option<&'b [Tok<'a>]> {
    if o.repeated || o.fields.len() != 1 {
        return None;
    }
    Some(&o.fields.get("<body>")?.args)
}

fn query_pair(db: &Db) -> Option<()> {
    let mut address = None;
    let mut protocols = Set::new();
    for (i, (_, v)) in db
        .range("ltm virtual ".to_owned()..)
        .take_while(|(k, _)| k.starts_with("ltm virtual "))
        .enumerate()
    {
        let profiles = list(v, "profiles");
        if i >= 128 || profiles.len() > 64 {
            return None;
        }
        let query = checks::pairs(profiles)
            .find_map(|(p, _)| db.get(&format!("ltm profile dns {}", p.word)));
        let stock = checks::pairs(profiles).any(|(p, _)| p.word == "/Common/dns");
        if !stock && query.is_none() {
            continue;
        }
        match query {
            Some(profile)
                if recovery_rank(profile, RELEASE).is_some() && custom_listener(v, profile) =>
            {
                ()
            }
            None if crate::dns::listener_supported(v, RELEASE) => (),
            _ => return None,
        }
        let protocol = val(v, "ip-protocol")?;
        let profile = query.map_or("/Common/dns", |p| p.name.as_str());
        if !dns_listener::profile_ok(db, profile, &format!("/Common/{protocol}")) {
            return None;
        }
        let dst = val(v, "destination")?;
        if address.replace(dst).is_some_and(|old| old != dst) || !protocols.insert(protocol) {
            return None;
        }
    }
    (protocols.len() == 2).then_some(())
}

// The bounded example uses one named node per origin and both a default and
// optional routed pool. Selection is a configuration hint even when complete.
fn backend(db: &Db, pool: &str) -> Option<()> {
    let p = db.get(&format!("ltm pool {pool}"))?;
    if p.repeated || p.fields.len() != 2 || val(p, "monitor") != Some("/Common/http") || !name(pool)
    {
        return None;
    }
    let [member, options] = list(p, "members") else {
        return None;
    };
    let (node, port) = checks::endpoint(member.word).ok()?;
    let n = db.get(&format!("ltm node {node}"))?;
    let [key, ip] = options.group.as_deref()? else {
        return None;
    };
    (name(node)
        && !n.repeated
        && n.fields.len() == 1
        && port != 0
        && key.word == "address"
        && address(ip.word, true)
        && val(n, "address") == Some(ip.word))
    .then_some(())
}

fn web(db: &Db, v: &Obj, q: &Request, r: &Value) -> Option<()> {
    if !q.dst.is_ipv4()
        || q.rd != 0
        || v.repeated
        || v.fields.len() != 5
        || val(v, "destination")? != format!("/Common/{}:{}", q.dst, q.port)
        || r["waf"]["status"] != "SELECTED"
        || r["waf"]["client_ssl"] != true
        || !r["waf"]["blocking"].is_boolean()
        || !r["warnings"].as_array()?.is_empty()
    {
        return None;
    }
    backend(db, val(v, "pool")?)?;
    backend(db, r["waf"]["candidate_pool"].as_str()?)?;
    // A matching branch cannot compensate for missing fallback or a
    // broken route elsewhere. Inspect all literal actions, including those
    // on a separately attached forwarding policy.
    let mut fallback = false;
    for (policy, _) in checks::pairs(list(v, "policies")) {
        let p = db.get(&format!("ltm policy {}", policy.word))?;
        let rules = list(p, "rules");
        if rules.len() > 4 {
            return None;
        }
        for (_, block) in checks::pairs(rules) {
            let parts = block?;
            let unconditional = !parts.iter().any(|t| t.word == "conditions");
            let actions = parts.windows(2).find(|kv| kv[0].word == "actions")?[1]
                .group
                .as_deref()?;
            for (_, body) in checks::pairs(actions) {
                match body? {
                    [a, b, c, d] if (a.word, b.word, c.word) == ("forward", "select", "pool") => {
                        backend(db, d.word)?
                    }
                    [a, b, c, d]
                        if (a.word, b.word, c.word) == ("asm", "enable", "policy")
                            && d.word == r["waf"]["policy"].as_str()? =>
                    {
                        fallback |= unconditional
                    }
                    _ => return None,
                }
            }
        }
    }
    fallback.then_some(())
}

pub(crate) fn service<'a>(db: &Db<'a>, member: &str) -> Option<(&'a str, &'a str)> {
    let (server, vs) = member.split_once(':')?;
    if !name(server) || !simple(vs) {
        return None;
    }
    let [dc, d, product, kind, devices, device_block, services, service_block] =
        body(db.get(&format!("gtm server {server}"))?)?
    else {
        return None;
    };
    if (
        dc.word,
        product.word,
        kind.word,
        devices.word,
        services.word,
    ) != (
        "datacenter",
        "product",
        "generic-host",
        "devices",
        "virtual-servers",
    ) || !name(d.word)
    {
        return None;
    }
    if !body(db.get(&format!("gtm datacenter {}", d.word))?)?.is_empty() {
        return None;
    }
    let [device, settings] = device_block.group.as_deref()? else {
        return None;
    };
    let [addresses, items] = settings.group.as_deref()? else {
        return None;
    };
    let device_ip = match items.group.as_deref()? {
        [x] => x.word,
        [x, b] if b.group.as_deref() == Some(&[]) => x.word,
        _ => return None,
    };
    let [service, options] = service_block.group.as_deref()? else {
        return None;
    };
    let [dest, end, monitor, probe] = options.group.as_deref()? else {
        return None;
    };
    let (host, port) = end.word.rsplit_once(':')?;
    port.parse::<u16>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == port)?;
    if addresses.word != "addresses"
        || !simple(device.word)
        || host != device_ip
        || !address(host, true)
        || (service.word, dest.word, monitor.word) != (vs, "destination", "monitor")
        || !name(probe.word)
    {
        return None;
    }
    let monitor = db.get(&format!("gtm monitor tcp {}", probe.word))?;
    recovery_rank(monitor, RELEASE)?;
    if db.contains_key(&format!("gtm monitor http {}", probe.word))
        || db.contains_key(&format!("gtm monitor https {}", probe.word))
    {
        return None;
    }
    Some((host, end.word))
}

// The publication comparison and hypothetical failover share one
// declaration grammar. The latter additionally requires both members.
pub(crate) fn ordered_members<'b, 'a>(pool: &'b Obj<'a>) -> Option<&'b [Tok<'a>]> {
    let [mode, method, a, alt, f, fallback, ttl, t, m, block] = body(pool)? else {
        return None;
    };
    if (
        mode.word,
        method.word,
        a.word,
        alt.word,
        f.word,
        fallback.word,
        ttl.word,
        m.word,
    ) != (
        "load-balancing-mode",
        "global-availability",
        "alternate-mode",
        "none",
        "fallback-mode",
        "none",
        "ttl",
        "members",
    ) || t.word.parse::<u16>().is_err()
    {
        return None;
    }
    block.group.as_deref()
}

fn compare(db: &Db, v: &Obj, q: &Request, r: &Value) -> Option<Value> {
    let host = q.hostname.trim_end_matches('.');
    if !sni::literal(host) {
        return None;
    }
    web(db, v, q, r)?;
    query_pair(db)?;
    let mut selected = None;
    let mut names = Set::new();
    for (i, (_, wide)) in db
        .range("gtm wideip ".to_owned()..)
        .take_while(|(k, _)| k.starts_with("gtm wideip "))
        .enumerate()
    {
        if i >= 128 || wide.kind != "gtm wideip a" || wide.repeated || wide.name.len() > 261 {
            return None;
        }
        let domain = wide.name.strip_prefix("/Common/")?;
        if !sni::literal(domain) || !names.insert(domain.to_ascii_lowercase()) {
            return None;
        }
        let [pools, entries] = body(wide)? else {
            return None;
        };
        let [pool, settings] = entries.group.as_deref()? else {
            return None;
        };
        if pools.word != "pools"
            || !name(pool.word)
            || !matches!(settings.group.as_deref(),Some([k,n]) if k.word=="order" && n.word=="0")
        {
            return None;
        }
        if host.eq_ignore_ascii_case(domain) {
            selected = Some((wide, pool.word));
        }
    }
    let Some((wide, pool_name)) = selected else {
        return (!names.is_empty()).then(||json!({"status":"HOST_UNLISTED","reason":"The supplied HTTP hostname has no matching literal A Wide IP in this configuration. Check aliases and other DNS providers separately."}));
    };
    let pool = db.get(&format!("gtm pool a {pool_name}"))?;
    let members = ordered_members(pool)?;
    if !matches!(members.len(), 2 | 4) {
        return None;
    }
    let mut orders = Set::new();
    let mut ips = Set::new();
    let mut matched = None;
    for (n, opts) in checks::pairs(members) {
        let [key, order] = opts? else { return None };
        if key.word != "member-order"
            || !matches!(order.word, "0" | "1")
            || !orders.insert(order.word)
        {
            return None;
        }
        let (ip, end) = service(db, n.word)?;
        if !ips.insert(ip) {
            return None;
        }
        if ip == q.dst.to_string() {
            matched = Some((n.word, end));
        }
    }
    if !orders.contains("0") {
        return None;
    }
    let mut result = json!({"wide_ip":wide.name,"pool":pool_name});
    let (status, reason) = if let Some((member, endpoint)) = matched {
        result["member"] = json!(member);
        result["endpoint"] = json!(endpoint);
        if endpoint == format!("{}:{}", q.dst, q.port) {
            ("MATCHED_ENDPOINT","A configured GTM member has the same address and service port as the listener. This comparison does not verify DNS answers, site health, TLS or WAF enforcement.")
        } else {
            ("PORT_DIFFERS","A GTM member has the listener address but a different service port. DNS A answers carry no port. Check the monitor and intended service separately.")
        }
    } else {
        ("ADDRESS_UNLISTED","No member of this Wide IP pool uses the selected listener address. Confirm the intended site, external gateway or address translation.")
    };
    result["status"] = json!(status);
    result["reason"] = json!(reason);
    Some(result)
}

pub(super) fn attach(db: &Db, v: &Obj, q: &Request, r: &mut Value) {
    if r.get("waf").is_none()
        || !db
            .range("gtm wideip ".to_owned()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with("gtm wideip "))
    {
        return;
    }
    let mut data =
        compare(db, v, q, r).unwrap_or_else(|| json!({"status":"UNRESOLVED","reason":INCOMPLETE}));
    for field in ["wide_ip", "pool", "member", "endpoint"] {
        if data.get(field).is_none() {
            data[field] = Value::Null;
        }
    }
    for field in ["native_verified", "response_verified", "traffic_verified"] {
        data[field] = json!(false);
    }
    if data["status"] != "MATCHED_ENDPOINT" {
        warn(r, data["reason"].as_str().unwrap());
    }
    r["publication"] = data;
}
