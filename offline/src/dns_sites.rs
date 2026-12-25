//! DNS service dependency diagnostics. Strict undo is separately scoped to
//! a complete, explicitly provisioned graph. Site availability is unverified.
use crate::{
    checks::{absolute, endpoint, pairs, Results},
    parser::{fields, Db, Field, Fields, Obj, Tok},
};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    net::IpAddr,
};

type Services<'a> = Map<&'a str, Option<IpAddr>>;
type Monitors<'a> = Map<&'a str, Option<&'a str>>;

// Only the manual rollback replay may remove a newly introduced GTM server.
// Keep the ordered dependency check separate from recovery qualification.
#[derive(Default)]
pub(crate) struct SiteUndo {
    pub(crate) supplemental: bool,
    allowed: Set<String>,
    modeled: Set<String>,
    edges: crate::checks::Graph,
}

impl SiteUndo {
    pub(crate) fn inspect(base: &Db, state: &Db) -> Self {
        if !state.values().any(|o| o.kind == "gtm server") {
            return Self::default();
        }
        let mut result = Results::default();
        super::check(
            &mut result,
            state,
            &Set::new(),
            &Set::new(),
            false,
            Some([17, 5, 1, 6]),
            false,
        );
        let allowed = state
            .iter()
            .filter(|(k, o)| {
                o.kind == "gtm server"
                    && !base.contains_key(*k)
                    && o.source == "candidate"
                    && removable(o, state)
            })
            .map(|(k, _)| k.clone())
            .collect();
        result.edges.retain(|k, consumers| {
            if k.starts_with("gtm server ") {
                return true;
            }
            if k.starts_with("gtm monitor ") || k.starts_with("gtm datacenter ") {
                consumers.retain(|name| name.starts_with("gtm server "));
                return !consumers.is_empty();
            }
            k.starts_with("gtm pool ")
                && state
                    .get(k)
                    .and_then(|p| p.fields.get("<body>"))
                    .is_some_and(|body| body.args.iter().any(|t| t.word == "members"))
        });
        // Capture the qualified set before the first inverse deletion. Each
        // later step must still satisfy the live dependency graph below.
        let modeled = state
            .iter()
            .filter(|(k, o)| {
                !base.contains_key(*k) && super::site_rank(o, state, Some([17, 5, 1, 6])).is_some()
            })
            .map(|(k, _)| k.clone())
            .collect();
        Self {
            supplemental: super::supplemental_merge(base, state, Some([17, 5, 1, 6])),
            allowed,
            modeled,
            edges: result.edges,
        }
    }
    pub(crate) fn allowed(&self, key: &str) -> bool {
        self.allowed.contains(key)
    }
    pub(crate) fn modeled(&self, key: &str, state: &Db, release: Option<[u32; 4]>) -> bool {
        release == Some([17, 5, 1, 6])
            && self.modeled.contains(key)
            && super::nominal(state, "sys provision gtm")
            && state.get(key).is_some_and(|o| o.source == "candidate")
            && !self.referenced(key, state)
    }
    pub(crate) fn referenced(&self, key: &str, state: &Db) -> bool {
        self.edges
            .get(key)
            .is_some_and(|names| names.iter().any(|k| state.contains_key(k)))
    }
}

fn removable(o: &Obj, state: &Db) -> bool {
    use super::recovery::{name as common, simple};
    let Some(body) = o.fields.get("<body>") else {
        return false;
    };
    if !common(&o.name) || body.args.len() != 8 {
        return false;
    }
    let (attrs, repeated) = fields(&body.args, o.source);
    if repeated
        || attrs.len() != 4
        || !attrs
            .get("datacenter")
            .and_then(Field::val)
            .is_some_and(|n| common(n) && state.contains_key(&format!("gtm datacenter {n}")))
    {
        return false;
    }
    let Some([device, settings]) = attrs.get("devices").and_then(Field::list) else {
        return false;
    };
    let Some([addresses, list]) = settings.group.as_deref() else {
        return false;
    };
    if !simple(device.word) || addresses.word != "addresses" {
        return false;
    }
    let Some(items) = list.group.as_deref() else {
        return false;
    };
    let ip_ok = match items {
        [a] => super::recovery::address(a.word, true),
        [a, empty] => super::recovery::address(a.word, true) && empty.group.as_deref() == Some(&[]),
        _ => false,
    };
    if !ip_ok {
        return false;
    }
    match attrs.get("product").and_then(Field::val) {
        Some("bigip") => {
            attrs.get("virtual-server-discovery").and_then(Field::val) == Some("disabled")
        }
        Some("generic-host") => {
            let Some([name, block]) = attrs.get("virtual-servers").and_then(Field::list) else {
                return false;
            };
            let Some(options) = block.group.as_deref() else {
                return false;
            };
            let (settings, duplicate) = fields(options, o.source);
            simple(name.word)
                && !duplicate
                && settings
                    .keys()
                    .all(|k| matches!(*k, "destination" | "monitor"))
                && settings
                    .get("destination")
                    .and_then(Field::val)
                    .and_then(|s| s.rsplit_once(':'))
                    .is_some_and(|(host, port)| {
                        super::recovery::address(host, true)
                            && port
                                .parse::<u16>()
                                .is_ok_and(|n| n > 0 && n.to_string() == port)
                    })
                && settings.get("monitor").is_none_or(|m| {
                    m.val().is_some_and(|n| {
                        common(n)
                            && (matches!(n, "/Common/tcp" | "/Common/http" | "/Common/https")
                                || ["tcp", "http", "https"]
                                    .iter()
                                    .filter(|p| state.contains_key(&format!("gtm monitor {p} {n}")))
                                    .count()
                                    == 1)
                    })
                })
        }
        _ => false,
    }
}

struct Site<'s, 'a> {
    key: &'s str,
    obj: &'s Obj<'a>,
    active: bool,
    supplemental: bool,
    release: Option<[u32; 4]>,
    state: &'s Db<'a>,
    removed: &'s Set<String>,
}

fn local_name(s: &str) -> bool {
    !s.is_empty()
        && !matches!(s, "." | "..")
        && s.len() < 512
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn ip(text: &str) -> Option<IpAddr> {
    text.parse::<IpAddr>()
        .ok()
        .filter(|a| super::recovery::address(text, a.is_ipv4()))
}

impl<'s, 'a> Site<'s, 'a> {
    fn note(&self, r: &mut Results, code: &str, detail: &str) {
        if self.active {
            r.issue(
                self.key,
                self.obj.source,
                self.obj.line,
                code,
                detail,
                false,
            );
        }
    }

    fn link(&self, r: &mut Results, kind: &str, name: &str, code: &str, detail: &str) -> bool {
        if !absolute(name) {
            self.note(
                r,
                "DNS_PATH",
                "Supply a partition-qualified path for the referenced GTM object.",
            );
            return false;
        }
        let target = format!("{kind} {name}");
        let found = self.state.get(&target);
        if let Some(other) = found {
            if self.obj.source == other.source && other.line > self.obj.line && !self.supplemental {
                self.note(r,"DNS_SITE_ORDER","This service references an object declared later in the same file. Place prerequisites first for ordered replay.");
            }
        } else if self.removed.contains(&target) {
            r.issue(
                self.key,
                self.obj.source,
                self.obj.line,
                "REMOVED_DEPENDENCY",
                "Restore the referenced GTM object or remove its consumer first.",
                false,
            );
        } else {
            self.note(r, code, detail);
        }
        r.edges
            .entry(target)
            .or_default()
            .insert(self.key.to_owned());
        found.is_some()
    }

    fn monitor(&self, r: &mut Results, monitors: &Monitors, attrs: &Fields) {
        let Some(name) = attrs.get("monitor").and_then(Field::val) else {
            self.note(r,"DNS_SITE_HEALTH","No single virtual-server monitor is modeled. Verify inherited monitors, probe port and prober health separately.");
            return;
        };
        if matches!(name, "none" | "default") {
            self.note(
                r,
                "DNS_SITE_HEALTH",
                "Confirm how the GTM virtual server is monitored before relying on DNS failover.",
            );
            return;
        }
        if matches!(name, "/Common/tcp" | "/Common/http" | "/Common/https")
            && !monitors.contains_key(name)
        {
            return;
        }
        match monitors.get(name) {
            Some(Some(kind @ ("gtm monitor tcp"|"gtm monitor http"|"gtm monitor https")))=>{
                self.link(r,kind,name,"DNS_SITE_MONITOR","Include the exact GTM monitor in the configuration.");
            }
            Some(_)=>self.note(r,"DNS_SITE_MONITOR_SCOPE","Use one distinct TCP, HTTP or HTTPS GTM monitor. The monitor type or name is ambiguous."),
            None=>{
                if absolute(name) && ["tcp","http","https"].iter().any(|p| self.removed.contains(&format!("gtm monitor {p} {name}"))) {
                    r.issue(self.key,self.obj.source,self.obj.line,"REMOVED_DEPENDENCY","Remove the virtual server monitor reference before deleting its GTM monitor.",false);
                }else{
                    self.note(r,"DNS_SITE_MONITOR","Include the referenced GTM monitor and check its partition. An LTM monitor does not resolve this reference.");
                }
            }
        }
    }

    fn devices(&self, r: &mut Results, attrs: &Fields) {
        let mut names = Set::new();
        let mut seen = Set::new();
        let mut invalid = false;
        for (device, body) in pairs(
            attrs
                .get("devices")
                .and_then(Field::list)
                .unwrap_or_default(),
        ) {
            let (device_fields, repeated) = fields(body.unwrap_or_default(), self.obj.source);
            let addresses = device_fields
                .get("addresses")
                .and_then(Field::list)
                .unwrap_or_default();
            invalid |= !local_name(device.word)
                || !names.insert(device.word)
                || repeated
                || device_fields.len() != 1
                || addresses.is_empty();
            for (address, opts) in pairs(addresses) {
                if opts.is_some_and(|o| !o.is_empty())
                    || !ip(address.word).is_some_and(|a| seen.insert(a))
                {
                    invalid = true;
                }
            }
        }
        if invalid || seen.is_empty() {
            self.note(r,"DNS_SITE_DEVICE","Declare distinct devices with literal unicast addresses in devices { name { addresses { ... } } }. Check repeated addresses and unsupported address options.");
        }
    }

    fn server(&self, r: &mut Results, attrs: &Fields<'a>, monitors: &Monitors) -> Services<'a> {
        if !absolute(&self.obj.name)
            || !matches!(
                attrs.get("product").and_then(Field::val),
                Some("generic-host" | "bigip")
            )
            || attrs.keys().any(|k| {
                !matches!(
                    *k,
                    "datacenter"
                        | "product"
                        | "devices"
                        | "virtual-servers"
                        | "virtual-server-discovery"
                )
            })
            || attrs
                .get("virtual-server-discovery")
                .is_some_and(|d| d.val() != Some("disabled"))
        {
            self.note(r,"DNS_SITE_SCOPE","Check the GTM product, discovery mode and extra server fields. This review covers explicit generic-host services and a BIG-IP prober.");
        }
        match attrs.get("datacenter").and_then(Field::val) {
            Some(name) => {
                self.link(
                    r,
                    "gtm datacenter",
                    name,
                    "DNS_SITE_DATACENTER",
                    "Include the GTM datacenter in the same partition as the reference.",
                );
            }
            None => self.note(
                r,
                "DNS_SITE_DATACENTER",
                "Supply the GTM server's datacenter path.",
            ),
        }
        self.devices(r, attrs);
        let mut services = Map::new();
        for (vs, body) in pairs(
            attrs
                .get("virtual-servers")
                .and_then(Field::list)
                .unwrap_or_default(),
        ) {
            let (settings, repeated) = fields(body.unwrap_or_default(), self.obj.source);
            let address = settings
                .get("destination")
                .and_then(Field::val)
                .and_then(|s| endpoint(s).ok())
                .filter(|(_, port)| *port != 0)
                .and_then(|(host, _)| ip(host));
            if address.is_none() {
                self.note(r,"DNS_SITE_DESTINATION","Supply a literal GTM virtual server address and a nonzero service port. Verify the actual remote service separately.");
            }
            if !local_name(vs.word)
                || repeated
                || settings
                    .keys()
                    .any(|k| !matches!(*k, "destination" | "monitor"))
            {
                self.note(
                    r,
                    "DNS_SITE_VIRTUAL_SCOPE",
                    "Check the local virtual server name, duplicated settings and extra fields.",
                );
            }
            if services.insert(vs.word, address).is_some() {
                services.insert(vs.word, None);
                self.note(
                    r,
                    "DNS_SITE_VIRTUAL_SCOPE",
                    "Use distinct virtual server names within each GTM server.",
                );
            }
            self.monitor(r, monitors, &settings);
        }
        if services.is_empty()
            && (attrs.contains_key("virtual-servers")
                || attrs.get("product").and_then(Field::val) == Some("generic-host"))
        {
            self.note(r,"DNS_SITE_SERVICES","No explicit virtual servers are modeled for this GTM server. Include named services to validate its pool references.");
        }
        services
    }

    fn members(
        &self,
        r: &mut Results,
        attrs: &Fields,
        servers: &Map<&str, Services>,
        rr: &str,
        items: &[Tok],
    ) {
        let mut members = Set::new();
        let mut orders = Set::new();
        let ordered =
            attrs.get("load-balancing-mode").and_then(Field::val) == Some("global-availability");
        let mut ambiguous = false;
        for (member, body) in pairs(items) {
            let (opts, repeated) = fields(body.unwrap_or_default(), self.obj.source);
            let order = opts.get("member-order").and_then(Field::val);
            if repeated
                || opts.keys().any(|k| *k != "member-order")
                || (ordered && order.is_none())
                || order.is_some_and(|n| {
                    !n.bytes().all(|x| x.is_ascii_digit())
                        || !n.parse::<u32>().is_ok_and(|v| orders.insert(v))
                })
            {
                ambiguous = true;
            }
            if !members.insert(member.word) {
                self.note(
                    r,
                    "DNS_SITE_DUPLICATE",
                    "Use only one entry per GTM server and virtual server pair in this pool.",
                );
            }
            let Some((server, vs)) = member
                .word
                .split_once(':')
                .filter(|(s, v)| absolute(s) && local_name(v))
            else {
                self.note(r,"DNS_SITE_MEMBER","Use a partition-qualified GTM server and its own virtual server name, for example /Common/host:service.");
                continue;
            };
            if !self.link(
                r,
                "gtm server",
                server,
                "DNS_SITE_SERVER",
                "Include the GTM server named before the colon in the pool member.",
            ) {
                continue;
            }
            match servers.get(server).and_then(|s|s.get(vs)) {
                None=>self.note(r,"DNS_SITE_VIRTUAL","The selected GTM server does not declare this virtual server. Check the service name on that server."),
                Some(None)=>self.note(r,"DNS_SITE_VIRTUAL_SCOPE","Resolve the ambiguous or incomplete GTM virtual server destination."),
                Some(Some(ip)) if ip.is_ipv4()!=(rr=="a")=>self.note(r,"DNS_SITE_FAMILY","Check A versus AAAA record type and any address translation for this destination."),
                _=>{}
            }
        }
        if members.is_empty() {
            self.note(
                r,
                "DNS_SITE_MEMBER",
                "Declare server:virtual pool members in a members block.",
            );
        }
        if ambiguous {
            self.note(r,"DNS_SITE_MEMBER_ORDER","Use distinct numeric member-order values for global availability. Declaration order alone cannot establish failover preference.");
        }
        if super::site_rank(self.obj, self.state, self.release).is_none()
            || (!self.supplemental && super::site_hazard(self.state, self.release).is_some()) {
            self.note(r,"DNS_SITE_COVERAGE","Static DNS links do not verify prober reachability, monitored availability, answer selection or service recovery. Test these separately.");
        }
    }
}

pub(super) fn check(
    r: &mut Results,
    state: &Db,
    changed: &Set<String>,
    removed: &Set<String>,
    all: bool,
    release: Option<[u32; 4]>,
    supplemental: bool,
) {
    let mut monitors = Map::new();
    for o in state
        .values()
        .filter(|o| o.kind.starts_with("gtm monitor "))
    {
        monitors
            .entry(o.name.as_str())
            .and_modify(|v| *v = None)
            .or_insert(Some(o.kind.as_str()));
    }
    let mut servers = Map::new();
    for kind in ["gtm server", "gtm pool a", "gtm pool aaaa"] {
        for (key, obj) in state.iter().filter(|(_, o)| o.kind == kind) {
            let Some(body) = obj.fields.get("<body>") else {
                continue;
            };
            let (attrs, repeated) = fields(&body.args, obj.source);
            let site = Site {
                obj,
                key,
                state,
                removed,
                active: all || changed.contains(key),
                release,
                supplemental,
            };
            if kind == "gtm server" {
                if repeated {
                    site.note(
                        r,
                        "DNS_FIELDS",
                        "Consolidate repeated GTM server fields before checking the service.",
                    );
                    continue;
                }
                servers.insert(obj.name.as_str(), site.server(r, &attrs, &monitors));
            } else if let Some(members) = attrs.get("members") {
                site.members(
                    r,
                    &attrs,
                    &servers,
                    kind.trim_start_matches("gtm pool "),
                    members.list().unwrap_or_default(),
                );
            }
        }
    }
}
