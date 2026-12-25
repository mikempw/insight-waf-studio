// Pure, read-only simulation on the exact graph used by the verifier.
// No sockets, DNS, Tcl, packet replay or modeled health checks.
mod access;
mod affinity;
mod availability;
mod dnat;
mod dns_listener;
mod dns_site;
mod egress;
pub(super) use egress::destination_risks;
mod firewall;
mod health;
mod http_stack;
mod irule;
pub(crate) use irule::{literal_irule_pool, references_pool};
mod limits;
mod listener;
mod observations;
mod policy;
pub(crate) use policy::literal_condition;
mod priority;
pub(crate) mod publication;
pub(crate) mod resilience;
mod sni;
mod suite;
mod waf;
pub(super) const SUITE_LIMIT: usize = 8 * 1024 * 1024;
pub(super) enum Probe {
    One(Request),
    Many(suite::Suite),
}
impl Probe {
    pub fn parse(one: Option<&str>, many: Option<&str>) -> Result<Option<Self>, Value> {
        match (one, many) {
            (None, None) => Ok(None),
            (Some(s), None) => Request::parse_request(s, true)
                .map(|q| Some(Self::One(q)))
                .map_err(|e| error("flow", 0, e)),
            (None, Some(s)) => suite::parse(s).map(|cases| Some(Self::Many(cases))),
            _ => Err(error(
                "suite",
                0,
                "Choose one request or a regression suite.",
            )),
        }
    }
    pub fn attach(
        &self,
        report: &mut Value,
        base: &Db,
        state: &Db,
        valid: bool,
        restored: Option<&Db>,
    ) {
        match self {
            Self::One(q) => attach(
                report,
                base,
                state,
                q,
                valid,
                restored,
            ),
            Self::Many(cases) => suite::evaluate(report, base, state, cases, valid, restored),
        }
    }
}

use super::*;
use std::net::IpAddr;

pub(super) struct Request {
    src: IpAddr,
    dst: IpAddr,
    rd: u16,
    port: u16,
    source_port: Option<u16>,
    protocol: String,
    method: Option<String>,
    hostname: String,
    sni: String,
    uri: String,
    vlan: String,
    down: Option<Vec<String>>,
    observations: Option<observations::Observations>,
    dns_query: Option<dns_site::Query>,
}
impl Request {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        Self::parse_request(raw, false)
    }
    fn outages(value: &Value) -> Result<Vec<String>, &'static str> {
        const BAD: &str = "Supply down as an array of up to 128 distinct partition-qualified members or one pool. Use [] for no outage.";
        let items = value.as_array().filter(|v| v.len() <= 128).ok_or(BAD)?;
        let mut names = Set::new();
        items
            .iter()
            .map(|name| {
                let s = name.as_str().ok_or(BAD)?;
                if !checks::absolute(s) || !names.insert(s) {
                    return Err(BAD);
                }
                Ok(s.to_owned())
            })
            .collect()
    }
    fn parse_request(raw: &str, scenario: bool) -> Result<Self, &'static str> {
        if raw.len() > 16384 {
            return Err("Flow input exceeds 16 KiB.");
        }
        let doc = serde_json::from_str::<unique::Unique>(raw.trim_start_matches('\u{feff}'))
            .map_err(|_| "Supply a valid JSON flow with unique keys.")?
            .0;
        let map = doc.as_object().ok_or("Expected a JSON request object.")?;
        if map.keys().any(|k| {
            !(scenario && matches!(k.as_str(),"down" | "observations" | "dns_query"))
                && !matches!(
                    k.as_str(),
                    "source"
                        | "source_port"
                        | "destination"
                        | "port"
                        | "protocol"
                        | "method"
                        | "hostname"
                        | "sni"
                        | "uri"
                        | "vlan"
                )
        }) {
            return Err("Unknown flow field. Use source, source_port, destination, port, protocol, method, hostname, sni, uri and vlan.");
        }
        let down = map.get("down").map(Self::outages).transpose()?;
        let observations = map.get("observations")
            .map(observations::Observations::parse)
            .transpose()?;
        let string = |k: &str| {
            map.get(k).map_or(Ok(""), |s| {
                s.as_str()
                    .ok_or("Flow values other than ports must be strings.")
            })
        };
        let address = |s: &str| {
            let (a, d) = s.split_once('%').unwrap_or((s, "0"));
            if !d.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            Some((a.parse::<IpAddr>().ok()?, d.parse::<u16>().ok()?))
        };
        let (src, srd) = address(string("source")?)
            .ok_or("Enter a literal source IP, optionally followed by % and a route domain.")?;
        let (dst, rd) = address(string("destination")?).ok_or(
            "Enter a literal destination IP, optionally followed by % and a route domain.",
        )?;
        if src.is_ipv4() != dst.is_ipv4()
            || srd != rd
            || src.is_unspecified()
            || dst.is_unspecified()
        {
            return Err("Use two specific IPs of the same family and route domain. Include %N on both for a nonzero domain.");
        }
        let port = doc["port"]
            .as_u64()
            .filter(|p| (1..=65535).contains(p))
            .ok_or("Enter an integer destination port from 1 to 65535.")? as u16;
        let source_port = map
            .get("source_port")
            .map(|v| {
                v.as_u64()
                    .filter(|p| (1..=65535).contains(p))
                    .map(|p| p as u16)
                    .ok_or("Enter an integer source port from 1 to 65535 or omit it.")
            })
            .transpose()?;
        let protocol = string("protocol")?.to_ascii_lowercase();
        if !matches!(protocol.as_str(), "tcp" | "udp" | "sctp") {
            return Err("Choose TCP, UDP or SCTP.");
        }
        // Do not infer GET when the request has no method. Omission is
        // distinct from an invalid, empty or unsupported explicit method.
        let method = map.get("method").map(|value| {
            value.as_str().filter(|s| protocol == "tcp" && policy::request_method(s))
                .map(str::to_owned)
                .ok_or("Use a supported uppercase HTTP method with TCP, or omit the method.")
        }).transpose()?;
        let vlan = string("vlan")?.to_owned();
        if !vlan.is_empty() && !checks::absolute(&vlan) {
            return Err("Supply a full VLAN path such as /Common/frontend.");
        }
        let hostname = string("hostname")?.to_owned();
        let sni = string("sni")?.to_ascii_lowercase();
        if !sni.is_empty() && (protocol != "tcp" || !sni::literal(&sni)) {
            return Err("For SNI use TCP and a DNS name without a scheme, port, trailing dot, wildcard or IP address.");
        }
        if hostname.len() > 253
            || hostname.ends_with("..")
            || (!hostname.is_empty()
                && hostname.trim_end_matches('.').split('.').any(|s| {
                    s.is_empty()
                        || s.len() > 63
                        || s.starts_with('-')
                        || s.ends_with('-')
                        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }))
        {
            return Err("Enter the hostname without a scheme, port or path.");
        }
        let uri = string("uri")?.to_owned();
        if uri.len() > 4096
            || (!uri.is_empty()
                && (!uri.starts_with('/')
                    || uri.contains('#')
                    || uri.bytes().any(|b| b <= 32 || b == 127)))
        {
            return Err(
                "Enter a URI beginning with / up to 4096 bytes, without spaces or a fragment.",
            );
        }
        if protocol != "tcp" && (!uri.is_empty() || !hostname.is_empty()) {
            return Err("Clear HTTP fields for UDP or SCTP.");
        }
        let dns_query = map.get("dns_query").map(dns_site::Query::parse).transpose()?;
        if dns_query.is_some() && (port != 53 || !matches!(protocol.as_str(), "tcp" | "udp")
            || !hostname.is_empty() || !sni.is_empty() || !uri.is_empty() || method.is_some()
            || down.is_some() || observations.is_some())
        {
            return Err("Supply a DNS query on TCP or UDP port 53 without HTTP, SNI, outage or observation fields.");
        }
        Ok(Self {
            src,
            dst,
            rd,
            port,
            source_port,
            protocol,
            method,
            hostname,
            sni,
            uri,
            vlan,
            down,
            observations,
            dns_query,
        })
    }
}
fn val<'a>(o: &Obj<'a>, k: &str) -> Option<&'a str> {
    o.fields.get(k)?.val()
}
fn list<'a, 'b>(o: &'b Obj<'a>, k: &str) -> &'b [Tok<'a>] {
    o.fields.get(k).and_then(Field::list).unwrap_or_default()
}
fn names(o: &Obj, k: &str) -> Value {
    json!(checks::pairs(list(o, k))
        .map(|(n, _)| n.word)
        .take(64)
        .collect::<Vec<_>>())
}
fn warn(r: &mut Value, msg: &str) {
    let a = r["warnings"].as_array_mut().unwrap();
    if a.len() < 24 && !a.iter().any(|x| x == msg) {
        a.push(json!(msg))
    }
}
// Report only an unambiguous configured default. No claim about the
// appliance's implicit default or the contents of persistence records.
fn default_persistence<'a>(v: &Obj<'a>) -> Option<&'a str> {
    if v.repeated {
        return None;
    }
    let mut default = None;
    let mut names = Set::new();
    for (name, opts) in checks::pairs(list(v, "persist")) {
        if !checks::absolute(name.word) || !names.insert(name.word) {
            return None;
        }
        match opts.unwrap_or_default() {
            [] => {}
            [key, value] if key.word == "default" => match value.word {
                "yes" if default.is_none() => default = Some(name.word),
                "no" => {}
                _ => return None,
            },
            _ => return None,
        }
    }
    default
}
fn check_snat_members(db: &Db, pool: &Obj, q: &Request, r: &mut Value) -> Option<Vec<String>> {
    let mut seen = Set::new();
    let mut addresses = Vec::new();
    let mut qualified = false;
    let mut valid = !pool.repeated && list(pool, "members").len() <= 64 && pool.fields.len() == 1;
    if pool.repeated {
        warn(
            r,
            "The SNAT pool has repeated settings. Review its effective membership.",
        );
    }
    for (member, opts) in checks::pairs(list(pool, "members")).take(64) {
        if opts.is_some_and(|values| !values.is_empty()) {
            valid = false;
            warn(r, "Nested SNAT pool member settings need review.");
        }
        let name = member.word;
        qualified |= checks::absolute(name);
        let path = if name.contains('/') {
            name.to_string()
        } else {
            format!("/Common/{name}")
        };
        let resolved = if let Some(obj) = db.get(&format!("ltm snat-translation {path}")) {
            if obj.repeated || obj.fields.contains_key("disabled") {
                valid = false;
                warn(
                    r,
                    "A SNAT translation has repeated settings or is disabled. Verify availability.",
                );
            }
            if !obj.fields.iter().all(|(key, f)| match *key {
                "address" => f.val().is_some_and(|s| !s.contains('/')),
                "enabled" | "disabled" => f.args.is_empty(),
                "arp" => matches!(f.val(), Some("enabled" | "disabled")),
                "tcp-idle-timeout" | "udp-idle-timeout" | "ip-idle-timeout" => f
                    .val()
                    .is_some_and(|s| s == "indefinite" || s.parse::<u32>().is_ok()),
                _ => false,
            }) {
                valid = false;
                warn(r, "Check the named SNAT translation settings before relying on address resolution.");
            }
            if obj.fields.contains_key("address") {
                val(obj, "address").and_then(extended::snat_address)
            } else {
                extended::snat_address(&obj.name)
            }
        } else {
            extended::snat_address(name)
        };
        if let Some((ip, rd)) = resolved {
            if !checks::absolute(name) && extended::snat_address(name).is_none()
                || extended::snat_address(name).is_some_and(|a| a != (ip, rd))
            {
                valid = false;
                warn(r, "The translation name and address are ambiguous.");
            }
            if !seen.insert((ip, rd)) {
                valid = false;
                warn(
                    r,
                    "Repeated SNAT translation address. Verify effective pool membership.",
                );
            }
            if ip.is_ipv4() != q.dst.is_ipv4() {
                valid = false;
                warn(r, "SNAT and listener address families differ. Verify the backend path and translation choice.");
            }
            if rd != q.rd {
                valid = false;
                warn(r, "SNAT and listener route domains differ. Check the network inventory and routing.");
            }
            addresses.push(if rd == 0 {
                ip.to_string()
            } else {
                format!("{ip}%{rd}")
            });
        } else {
            valid = false;
            warn(r, "Cannot resolve a SNAT member to a translation address.");
        }
    }
    (qualified && valid && !addresses.is_empty()).then_some(addresses)
}
fn translation(db: &Db, v: &Obj, q: &Request, r: &mut Value, standalone: bool) {
    let args = list(v, "source-address-translation");
    let (f, dup) = fields(args, v.source);
    let mut mode = f.get("type").and_then(Field::val).unwrap_or("none");
    let valid = match f.get("type").and_then(Field::val) {
        Some("automap" | "none") => f.len() == 1,
        Some("snat") => {
            f.len() == 2
                && f.get("pool")
                    .and_then(Field::val)
                    .is_some_and(checks::absolute)
        }
        _ => false,
    };
    if v.fields.contains_key("source-address-translation") && (v.repeated || dup || !valid) {
        warn(r, "Source translation is unclear.");
        mode = "unknown";
    }
    let mut snat = json!({"type":mode});
    if mode == "snat" {
        let name = f.get("pool").and_then(Field::val).unwrap_or("");
        snat["pool"] = json!(name);
        if let Some(p) = db.get(&format!("ltm snatpool {name}")) {
            snat["addresses"] = names(p, "members");
            if let Some(addresses) = check_snat_members(db, p, q, r) {
                snat["configured_addresses"] = json!(addresses);
            }
            if list(p, "members").is_empty() {
                warn(r, "No SNAT pool addresses were found.")
            }
            if list(p, "members").len() > 64 {
                warn(r, "Only the first 64 SNAT addresses are shown.")
            }
        } else {
            warn(r, "Cannot resolve the SNAT pool.")
        }
    }
    if mode == "none" && standalone {
        warn(
            r,
            "Standalone SNAT selection is outside this listener trace.",
        )
    }
    r["snat"] = snat;
    r["persistence"] = names(v, "persist");
    r["default_persistence"] = json!(default_persistence(v));
    r["fallback_persistence"] = json!(val(v, "fallback-persistence").filter(|s| *s != "none"));
    dnat::flags(v, r);
}
fn backends(db: &Db, p: &Obj, v: &Obj, q: &Request, r: &mut Value) {
    let mut choices = vec![];
    let mut destinations = vec![];
    let mut availability = availability::Availability::default();
    let explicit = dnat::explicit(v);
    let mut count = 0;
    let mut possible = 0;
    let mut issue = priority::pool_issue(p);
    let mut monitor_override = false;
    let mut caps = limits::Members::default();
    let mut endpoints = Set::new();
    let mut addresses = Set::new();
    for (member, b) in checks::pairs(list(p, "members")) {
        count += 1;
        if count > 128 {
            issue =
                Some("Priority activation needs the entire pool. Limit the trace to 128 members.");
            warn(
                r,
                "Pool has more than 128 members. Further candidates omitted.",
            );
            continue;
        }
        let Ok((node, port)) = checks::endpoint(member.word) else {
            issue.get_or_insert("Resolve all endpoint names and service ports.");
            warn(r, "A pool member endpoint could not be parsed.");
            continue;
        };
        let (opts, dup) = fields(b.unwrap_or_default(), p.source);
        let parent = db.get(&format!("ltm node {node}"));
        caps.record(member.word, &opts, parent);
        availability.add(member.word, &opts, dup, parent);
        monitor_override |= opts.contains_key("monitor")
            || parent.is_some_and(|o| o.fields.contains_key("monitor"));
        let get = |k: &str| opts.get(k).and_then(Field::val);
        let addr = get("address")
            .or_else(|| parent.and_then(|o| val(o, "address")))
            .unwrap_or_else(|| node.rsplit('/').next().unwrap());
        let endpoint = listeners::ip(addr);
        let valid = endpoint.is_some_and(|(a, _)| !a.is_unspecified());
        let group = if dup {
            None
        } else {
            priority::number(&opts, "priority-group")
        };
        if !valid
            || b.is_none()
            || group.is_none()
            || !node.starts_with('/')
            || !endpoints.insert((node, port))
            || !addresses.insert((endpoint, port))
            || listeners::ip(node.rsplit('/').next().unwrap())
                .is_some_and(|ip| Some(ip) != endpoint)
            || !priority::supported(&opts, parent, addr)
        {
            issue.get_or_insert("Resolve duplicate, missing or unsupported member addresses, states or priority settings.");
        }
        if !valid || dup {
            warn(r, "A member address or its settings could not be resolved.")
        }
        let disabled =
            |s: Option<&str>| matches!(s, Some("user-disabled" | "user-down"));
        let off = disabled(get("session"))
            || disabled(get("state"))
            || parent.is_some_and(|o| {
                o.fields.contains_key("disabled")
                    || disabled(val(o, "session"))
                    || disabled(val(o, "state"))
            });
        if !off {
            possible += 1
        }
        let target = if r["translate_address"].is_null() {
            Value::Null
        } else if r["translate_address"] == false {
            json!(q.dst)
        } else if valid {
            json!(addr)
        } else {
            Value::Null
        };
        let service = r["translate_port"]
            .as_bool()
            .map(|translate| if port == 0 || !translate { q.port } else { port });
        if explicit {
            destinations.push(json!({"member":member.word,"configured_address":addr,"configured_port":port,
                "address":target,"port":service}));
        }
        choices.push(
            json!({"member":member.word,"address":target,"port":service,"admin_disabled":off,"priority_group":group}),
        );
    }
    let minimum = priority::number(&p.fields, "min-active-members");
    let activation = priority::activate(&mut choices, minimum, issue, |_| false);
    if let Some(reason) = activation["reason"].as_str() {
        warn(r, reason)
    } else if activation["threshold_met"] == false {
        warn(r, "Available members cannot meet min-active-members even with all priority groups active.")
    }
    r["priority"] = activation;
    r["member_count"] = json!(count);
    r["members"] = json!(choices);
    dnat::attach(v, q, r, destinations);
    availability.attach(r);
    caps.attach(p, v, r);
    health::attach(db, p, r, monitor_override, q.down.is_none());
    egress::attach(db, v, q, r);
    r["load_balancing"] = json!(val(p, "load-balancing-mode").unwrap_or("round-robin"));
    if count == 0 {
        r["outcome"] = json!("EMPTY_POOL");
        warn(r, "The configured pool has no listed members.")
    } else if possible == 0 && count <= 128 {
        r["outcome"] = json!("NO_CANDIDATES");
        warn(
            r,
            "No administratively enabled member was resolved for a new connection.",
        )
    }
}
// Use the WAF policy evaluator only for a complete new publication. Keep
// generic policy tracing unchanged on other releases and partial exports.
fn published_service(report: &Value, base: &Db, state: &Db) -> bool {
    let release = Some([17, 5, 1, 6]);
    report["mode"] == "merge" && report["target_version"] == "17.5.1.6"
        && crate::dns::waf_site(state, release)
        && crate::dns::supplemental_merge(base, state, release)
}

fn trace(db: &Db, q: &Request, published: bool) -> Value {
    let mut path = trace_with(
        db,
        q,
        db.values().filter(|o| o.kind == "ltm virtual"),
        db.values().any(|o| o.kind == "ltm snat"),
        published,
    );
    if let Some(query) = &q.dns_query {
        query.attach(db, q, &mut path);
    }
    if let Some(down) = &q.down {
        path["resilience"] = resilience::configured(db, &path, down, q);
    }
    path
}
fn trace_with<'a, 'b: 'a>(
    db: &Db,
    q: &Request,
    listeners: impl Iterator<Item = &'a Obj<'b>>,
    standalone: bool,
    published: bool,
) -> Value {
    let mut r = json!({"outcome":"NO_MATCH","virtual":null,"pool":null,"members":[],"warnings":[],"rules_checked":[]});
    let Some(v) = listener::select(db, q, &mut r, listeners) else {
        return r;
    };
    let address_disabled = val(v, "destination")
        .and_then(|d| checks::endpoint(d).ok())
        .and_then(|(host, _)| db.get(&format!("ltm virtual-address {host}")))
        .and_then(|a| a.fields.get("<body>"))
        .is_some_and(|b| {
            b.args
                .windows(2)
                .any(|w| w[0].word == "enabled" && matches!(w[1].word, "no" | "false" | "disabled"))
        });
    if v.fields.contains_key("disabled") || address_disabled {
        r["outcome"] = json!("DISABLED");
        warn(
            &mut r,
            "The best matching listener or virtual address is disabled. Runtime fallback was not assumed.",
        );
        return r;
    }
    if ["rate-limit", "connection-limit"]
        .iter()
        .any(|k| val(v, k).is_some_and(|v| v != "0"))
    {
        warn(
            &mut r,
            "Listener admission depends on live connection and rate counters. The configured path does not predict admission.",
        );
    }
    if q.dst.is_ipv4() && ["rate-limit-src-mask", "rate-limit-dst-mask"]
        .iter()
        .any(|k| val(v, k).is_some_and(|raw| raw.parse::<u32>().is_ok_and(|width| width > 32)))
    {
        warn(
            &mut r,
            "A rate mask exceeds the IPv4 address width. Verify source and destination grouping separately. Admission is unknown.",
        );
    }
    r["profiles"] = names(v, "profiles");
    r["irules"] = names(v, "rules");
    if !list(v, "rules").is_empty() {
        warn(
            &mut r,
            "Attached iRules can override this configured path. Tcl was not executed.",
        )
    }
    if ["profiles", "rules", "persist"]
        .iter()
        .any(|k| list(v, k).len() > 64)
    {
        warn(&mut r, "Some attachment details may be omitted.")
    }
    if v.fields.contains_key("reject") {
        r["outcome"] = json!("REJECT");
        return r;
    }
    let allowed = firewall::allows_path(db, v, q, &mut r);
    dns_listener::attach(db, v, q, &mut r);
    if !allowed {
        return r;
    }
    translation(db, v, q, &mut r, standalone);
    if let Some(kind) = ["ip-forward", "l2-forward", "dhcp-relay"]
        .iter()
        .find(|k| v.fields.contains_key(**k))
    {
        r["outcome"] = json!("FORWARD");
        r["mode"] = json!(kind);
        warn(
            &mut r,
            "Forwarding requires the runtime routing or switching table.",
        );
        return r;
    }
    r["default_pool"] = json!(val(v, "pool").filter(|s| *s != "none"));
    affinity::attach(db, v, q, &mut r);
    http_stack::attach(db, v, &mut r);
    crate::http_options::attach(db, v, &mut r);
    sni::attach(db, v, q, &mut r);
    waf::attach(db, v, q, &mut r);
    publication::attach(db, v, q, &mut r);
    access::attach(db, v, &mut r);
    // The WAF evaluator checks every attached action and resolves first
    // match and fallback together. Do not reinterpret the pair as a lone
    // forwarding policy. An address match alone never selects a pool.
    let selected = published && r["publication"]["status"] == "MATCHED_ENDPOINT"
        && r["waf"]["status"] == "SELECTED" && r["waf"]["blocking"] == true
        && r["waf"]["client_ssl"] == true && r["warnings"].as_array().is_some_and(Vec::is_empty)
        && (q.sni.is_empty() || q.hostname.eq_ignore_ascii_case(&q.sni));
    let route = if let Some(pool) = selected.then(|| r["waf"]["candidate_pool"].as_str()).flatten().map(String::from) {
        warn(&mut r, "Configured route only. Confirm TLS, WAF enforcement and site health with traffic before deployment.");
        Ok(Some(pool))
    } else {
        irule::route(db, v, q, &mut r).unwrap_or_else(|| policy::route(db, v, q, &mut r))
    };
    match route {
        Ok(Some(name)) => {
            r["pool"] = json!(name);
            if let Some(p) = db.get(&format!("ltm pool {name}")) {
                r["outcome"] = json!("POOL");
                backends(db, p, v, q, &mut r);
            } else {
                r["outcome"] = json!("UNRESOLVED_POOL");
                warn(
                    &mut r,
                    "The selected pool was not found in the supplied files.",
                )
            }
        }
        Ok(None) => {
            r["outcome"] = json!("NO_POOL");
            if r.get("dns").is_none() {
                warn(
                    &mut r,
                    "No static pool was selected. Check dynamic routing and local responses.",
                )
            }
        }
        Err(msg) => {
            r["outcome"] = json!("UNRESOLVED_POLICY");
            warn(&mut r, msg)
        }
    }
    r
}

const STEPS: &[&str] = &[
    "outcome",
    "virtual",
    "match",
    "mode",
    "profiles",
    "http_stack",
    "http_options",
    "sni",
    "irules",
    "irule",
    "firewall",
    "dns",
    "dns_site",
    "policy",
    "waf",
    "publication",
    "access",
    "rule",
    "pool",
    "load_balancing",
    "priority",
    "availability",
    "limits",
    "resilience",
    "members",
    "egress",
    "member_count",
    "snat",
    "dnat",
    "translate_address",
    "translate_port",
    "persistence",
    "source_group",
    "cookie_persistence",
    "fallback_persistence",
    "default_persistence",
];
fn diff(a: &Value, b: &Value) -> Vec<&'static str> {
    let mut changes: Vec<_> = STEPS.iter().copied().filter(|k| a[*k] != b[*k]).collect();
    // Changed attachment names already explain a change in the derived role.
    // Catch changes of context or definition under otherwise identical names.
    if a["affinity"] != b["affinity"]
        && !changes.iter().any(|k| {
            matches!(
                *k,
                "profiles" | "persistence" | "fallback_persistence" | "default_persistence"
            )
        })
    {
        changes.push("affinity");
    }
    // The hypothetical fallback group is derived from priority and members.
    // Only the monitor expression and its referenced definitions are new
    // independent inputs to the trace.
    if [
        "status",
        "mode",
        "monitors",
        "required",
        "definitions",
        "reason",
    ]
    .iter()
    .any(|k| a["health"][*k] != b["health"][*k])
    {
        changes.push("health");
    }
    changes
}
pub(super) fn attach(
    report: &mut Value,
    base: &Db,
    state: &Db,
    q: &Request,
    valid: bool,
    restored: Option<&Db>,
) {
    let before = trace(base, q, false);
    let audit = report["mode"] == "audit";
    let after = (valid && !audit).then(|| trace(state, q, published_service(report, base, state)));
    let changes = after
        .as_ref()
        .map(|after| diff(&before, after))
        .unwrap_or_default();
    let unclear = |v: &Value| v["warnings"].as_array().is_some_and(|a| !a.is_empty());
    let uncertain = unclear(&before) || after.as_ref().is_some_and(unclear);
    let pool_changed = after.as_ref().map(|a| a["pool"] != before["pool"]);
    let status = if audit {
        "BASELINE"
    } else if !valid {
        "NOT_RUN"
    } else if uncertain {
        "INDETERMINATE"
    } else if changes.is_empty() {
        "UNCHANGED"
    } else {
        "CHANGED"
    };
    let risk = after.as_ref().unwrap_or(&before);
    // A clean baseline cannot establish the path of a failed or cancelled
    // change. Baseline-only audits intentionally have no candidate trace.
    let review = (!audit && !valid)
        || uncertain
        || matches!(risk["outcome"].as_str(), Some("REJECT" | "NO_MATCH"));
    // Preserve the independent configuration verdict. A request is a diagnostic,
    // and a deliberate reject or change can be exactly what the user intended.
    let mut result = json!({"status":status,"review":review,"changed_fields":changes,"pool_changed":pool_changed,"before":before,"after":after,
        "request":{"source":q.src,"destination":q.dst,"route_domain":q.rd,"port":q.port,"protocol":q.protocol,"vlan":q.vlan,"hostname":q.hostname,"path":q.uri.split('?').next(),"query_supplied":q.uri.contains('?')},
        "scope":"Configured new-connection path only. No packets sent. Live health, persistence records, TLS, iRules, and individual member selection are not simulated."});
    if let Some(query) = &q.dns_query {
        result["request"]["dns_query"] = query.echo();
        result["review"] = json!(true);
    }
    if let Some(method) = &q.method {
        result["request"]["method"] = json!(method);
        result["review"] = json!(true);
    }
    if let Some(port) = q.source_port {
        result["request"]["source_port"] = json!(port);
    }
    if !q.sni.is_empty() {
        result["request"]["sni"] = json!(q.sni);
    }
    if ["sni","http_stack","http_options","source_group","cookie_persistence"].iter().any(|k|before.get(*k).is_some()||risk.get(*k).is_some()) {
        result["review"] = json!(true);
    }
    // Comparing configured limits is possible without live connection counters.
    // Leave actual admission and the fate of existing connections under review.
    if before.get("limits").is_some() || risk.get("limits").is_some() {
        result["review"] = json!(true);
    }
    if before["availability"]["status"] == "UNRESOLVED"
        || risk["availability"]["status"] == "UNRESOLVED"
        || before["availability"] != risk["availability"]
    {
        result["review"] = json!(true);
    }
    if dnat::review(&before) || dnat::review(risk) {
        result["review"] = json!(true);
    }
    if before["egress"]["status"] == "REVIEW" || risk["egress"]["status"] == "REVIEW" {
        result["review"] = json!(true);
    }
    if let Some(down) = &q.down {
        result["request"]["down"] = json!(down);
        // A hypothetical outage may warrant review, but must not change
        // the configuration or rollback verdict below.
        if !down.is_empty() || risk["resilience"]["status"] != "MODELED" {
            result["review"] = json!(true);
        }
    }
    if let Some(back) = restored.map(|db| trace(db, q, false)) {
        let matches = diff(&result["before"], &back).is_empty()
            && back["availability"]["status"] != "UNRESOLVED"
            && back["dns_site"]["status"] != "UNRESOLVED"
            && back["dnat"]["status"] != "UNRESOLVED"
            && back["limits"]["status"] != "UNRESOLVED"
            && back["source_group"]["status"] != "UNRESOLVED"
            && back["cookie_persistence"]["status"] != "UNRESOLVED"
            && back["sni"]["status"] != "UNRESOLVED"
            && back["http_stack"]["status"] != "UNRESOLVED"
            && back["http_options"]["status"] != "UNRESOLVED"
            && back["irule"]["status"] != "UNRESOLVED"
            && result["before"]["warnings"] == back["warnings"]
            && result["before"]["top_candidates"] == back["top_candidates"];
        result["rollback"] = json!({"matches_modeled_path":matches,"trace":back});
    }
    if let Some(samples) = &q.observations {
        // This caller-supplied diagnostic must never change the independent
        // verdict, its findings, change identity, or the rollback gate.
        result["observations"] = samples.compare(q, base, state, restored, &result);
        result["review"] = json!(true);
    }
    report["flow"] = result;
    if valid && review && report["status"] == "PASS" {
        report["configuration_status"] = json!("PASS");
        report["status"] = json!("REVIEW");
        report["finding_count"] = json!(report["finding_count"].as_u64().unwrap_or(0) + 1);
        report["findings"].as_array_mut().unwrap().push(json!({"code":"FLOW_REVIEW","level":"REVIEW","line":0,"object":"","source":"flow","message":"Review the request trace for missing routes, rejection or unresolved decisions. The separate configuration checks passed."}));
    }
}
