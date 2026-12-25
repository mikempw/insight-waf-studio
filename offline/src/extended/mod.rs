mod fastpath;
pub(crate) use fastpath::transaction_ids;
mod logic;
// Cross-object checks. Keep declaration lookup separate from native acceptance.
mod network;
pub(crate) mod routes;
mod policy;
mod profiles;
mod security;
mod traffic;
pub(crate) use traffic::address as snat_address;
use crate::{
    checks::{absolute, pairs, Results},
    parser::*,
};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

pub fn structured(kind: &str) -> bool {
    matches!(
        kind,
        "ltm pool"
            | "ltm snat"
            | "ltm snatpool"
            | "ltm snat-translation"
            | "ltm persistence cookie"
            | "ltm persistence source-addr"
            | "ltm profile http"
            | "ltm profile tcp"
            | "ltm virtual"
            | "ltm node"
            | "ltm policy"
            | "asm policy"
            | "net vlan"
            | "net route"
            | "net route-domain"
            | "net self"
            | "sys file ssl-cert"
            | "sys file ssl-key"
            | "ltm profile client-ssl"
            | "ltm profile server-ssl"
            | "ltm cipher rule"
            | "ltm cipher group"
            | "ltm monitor http"
            | "ltm monitor https"
            | "ltm monitor tcp"
    )
}
type Version = [u32; 4];
pub fn version(s: &str) -> Option<Version> {
    let mut v = [0; 4];
    let mut n = 0;
    for p in s.split('.') {
        // Release-specific gates also bind the exact version spelling.
        // Reject aliases so modeled recovery and traffic checks cannot diverge.
        if n == 4 || p.is_empty() || p.len() > 5 || (p.len() > 1 && p.starts_with('0'))
            || !p.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        v[n] = p.parse().ok()?;
        n += 1
    }
    (n >= 2 && v[0] > 0).then_some(v)
}
fn val<'a>(o: &Obj<'a>, name: &str) -> Option<&'a str> {
    o.fields.get(name)?.val()
}
fn list<'a, 'b>(o: &'b Obj<'a>, name: &str) -> &'b [Tok<'a>] {
    o.fields.get(name).and_then(Field::list).unwrap_or_default()
}
fn present(v: Option<&str>) -> bool {
    !matches!(v, None | Some("none" | "" | "\"\""))
}
fn builtin(kind: &str, name: &str) -> bool {
    if matches!(
        (kind, name),
        ("ltm persistence cookie", "/Common/cookie")
            | ("ltm persistence source-addr", "/Common/source_addr")
    ) {
        return true;
    }
    if kind == "ltm profile http" && name == "/Common/http" {
        return true;
    }
    if kind == "ltm profile tcp"
        && crate::checks::stock("ltm profile", name)
        && name.contains("tcp")
    {
        return true;
    }
    matches!(
        (kind, name),
        (
            "ltm profile client-ssl",
            "/Common/clientssl" | "/Common/clientssl-insecure-compatible"
        ) | (
            "ltm profile server-ssl",
            "/Common/serverssl" | "/Common/serverssl-insecure-compatible"
        ) | ("ltm monitor http", "/Common/http")
            | ("ltm monitor https", "/Common/https")
            | ("ltm monitor tcp", "/Common/tcp")
            | ("net route-domain", "/Common/0")
            | (
                "sys file ssl-cert",
                "/Common/default.crt" | "/Common/ca-bundle.crt"
            )
            | ("sys file ssl-key", "/Common/default.key")
            | (
                "ltm cipher group",
                "/Common/f5-default" | "/Common/f5-secure" | "/Common/f5-legacy"
            )
    )
}
struct Scan<'a, 'b> {
    out: &'b mut Results,
    state: &'b Db<'a>,
    base: &'b Db<'a>,
    changed: &'b Set<String>,
    removed: &'b Set<String>,
    audit: bool,
    release: Option<Version>,
    now: u64,
    translations: Map<(std::net::IpAddr, u16), String>,
    prior_translations: Map<(std::net::IpAddr, u16), String>,
    ids: Map<u32, String>,
    removed_ids: Set<u32>,
    vlan_owners: Map<String, String>,
    untagged: Map<String, String>,
    tags: Map<u32, String>,
    self_ips: Map<(std::net::IpAddr, u16),String>,
    parents: Map<String, String>,
    new_attachments: Set<String>,
    priority_families: Map<String, Set<bool>>,
}
struct Item<'a, 'b> {
    key: &'b str,
    o: &'b Obj<'a>,
    active: bool,
}
impl<'a, 'b> Scan<'a, 'b> {
    fn emit(&mut self, i: &Item, field: &str, code: &str, msg: &str, bad: bool) {
        let (src, line) =
            i.o.fields
                .get(field)
                .map(|f| (f.source, f.line))
                .unwrap_or((i.o.source, i.o.line));
        self.out.issue(i.key, src, line, code, msg, bad)
    }
    fn note(&mut self, i: &Item, field: &str, code: &str, msg: &str, bad: bool) {
        if i.active {
            self.emit(i, field, code, msg, bad)
        }
    }
    fn link(&mut self, i: &Item, field: &str, kind: &str, name: &str, line: usize) {
        let name = name.trim_matches('"');
        if !absolute(name) {
            self.note(
                i,
                field,
                "REFERENCE_PATH",
                "Expected an absolute /Partition/name reference.",
                false,
            );
            return;
        }
        let key = format!("{kind} {name}");
        let src = i.o.fields.get(field).map_or(i.o.source, |f| f.source);
        let gone = self.removed.contains(&key);
        if (i.active || gone) && !self.state.contains_key(&key) && !builtin(kind, name) {
            self.out.issue(
                i.key,
                src,
                line,
                if gone {
                    "REMOVED_DEPENDENCY"
                } else {
                    "UNRESOLVED"
                },
                &format!("Cannot resolve {key} in the loaded files."),
                false,
            );
        }
        if self.state.contains_key(&key)
            && matches!(field, "parent" | "parent-policy" | "defaults-from")
        {
            self.parents.insert(i.key.to_owned(), key.clone());
        }
        self.out
            .edges
            .entry(key)
            .or_default()
            .insert(i.key.to_string());
    }
    fn reference(&mut self, i: &Item, field: &str, kind: &str) {
        if let Some(f) = i.o.fields.get(field) {
            match f.val() {
                Some("none") => {}
                Some(v) => self.link(i, field, kind, v, f.line),
                None => self.note(
                    i,
                    field,
                    "INVALID_REFERENCE",
                    "Expected a single object name.",
                    true,
                ),
            }
        }
    }
    fn supported(&mut self, i: &Item, allowed: &[&str]) {
        if !i.active {
            return;
        }
        for (&key, f) in &i.o.fields {
            if !(self.audit || matches!(f.source, "candidate" | "rollback")) {
                continue;
            }
            if key == "description" && f.val().is_some() {
                continue;
            }
            if !allowed.contains(&key) {
                self.note(
                    i,
                    key,
                    "UNMODELED_FIELD",
                    "This setting is outside the offline checks. Review the indicated line.",
                    false,
                )
            }
        }
    }
    fn enums(&mut self, i: &Item, keys: &[&str], values: &[&str]) {
        for k in keys {
            if i.o.fields.contains_key(k) && !val(i.o, k).is_some_and(|v| values.contains(&v)) {
                self.note(
                    i,
                    k,
                    "FIELD_VALUE",
                    &format!("Expected {} for {k}.", values.join(" or ")),
                    true,
                )
            }
        }
    }
    // Iterative traversal avoids recursion for deep defaults-from or route-domain hierarchies.
    fn cycles(&mut self) {
        let mut done = Set::new();
        for key in self.parents.keys() {
            if done.contains(key.as_str()) {
                continue;
            }
            let mut visited = Map::new();
            let mut path: Vec<&str> = vec![];
            let mut current = key;
            while let Some(next) = self.parents.get(current) {
                if done.contains(current.as_str()) {
                    break;
                }
                if let Some(start) = visited.insert(current, path.len()) {
                    if let Some(k) = path[start..]
                        .iter()
                        .find(|k| self.audit || self.changed.contains(**k))
                    {
                        let o = &self.state[*k];
                        self.out.issue(
                            k,
                            o.source,
                            o.line,
                            "DEPENDENCY_CYCLE",
                            "A parent or defaults-from chain points back to itself.",
                            true,
                        )
                    }
                    break;
                }
                path.push(current);
                current = next;
            }
            done.extend(path);
        }
    }
}
pub fn check(
    out: &mut Results,
    base: &Db,
    state: &Db,
    changed: &Set<String>,
    removed: &Set<String>,
    audit: bool,
    release: Option<Version>,
    now: u64,
) {
    routes::check(out, state, changed, removed, audit, release);
    // A new VLAN-scoped listener with omitted self-IP service settings has
    // no explicit administrative access decision. Keep the forward review
    // separate from the unavailable inverse rather than predicting refusal.
    if release == Some([17,5,1,6]) && !audit
        && !(out.modeled_merge && crate::gateway_recovery::implicit(state))
        && changed.iter().any(|key| {
        !base.contains_key(key) && state.get(key).is_some_and(|v|
            v.kind == "ltm virtual" && v.source=="candidate"
                && !list(v,"vlans").is_empty() && val(v,"pool").is_some())
    }) {
        for key in changed {
            let Some(local)=state.get(key) else {continue};
            if local.kind=="net self" && local.source=="candidate" && !base.contains_key(key)
                && local.name.starts_with("/Common/") && local.fields.len()==2
                && val(local,"address").and_then(routes::cidr).is_some()
                && val(local,"vlan").is_some_and(|v|v.starts_with("/Common/"))
            {
                out.issue(key,local.source,local.line,"SELF_SERVICE_SCOPE",
                    "Self IP service access is implicit. Review the required services and use allow-service none when inbound self-IP services are not needed. Automatic recovery requires an explicit supported setting.",false);
            }
        }
    }
    let new_attachments = state.iter()
        .filter(|(k,v)| v.kind == "ltm virtual" && v.source == "candidate" && (audit || !base.contains_key(*k)))
        .flat_map(|(_,v)| pairs(list(v, "policies")).map(|(n,_)| n.word.to_owned()))
        .collect();
    let mut s = Scan {
        priority_families: Map::new(),
        new_attachments,
        out,
        state,
        base,
        changed,
        removed,
        audit,
        release,
        now,
        translations: Map::new(),
        prior_translations: changed
            .union(removed)
            .filter_map(|k| {
                let old = base.get(k)?;
                if old.kind != "ltm snat-translation" {
                    return None;
                }
                Some((
                    traffic::address(val(old, "address").unwrap_or(&old.name))?,
                    k.clone(),
                ))
            })
            .collect(),
        ids: Map::new(),
        removed_ids: removed
            .iter()
            .filter_map(|key| base.get(key))
            .filter(|o| o.kind == "net route-domain")
            .filter_map(|o| val(o, "id")?.parse().ok())
            .collect(),
        vlan_owners: Map::new(),
        untagged: Map::new(),
        tags: Map::new(),
        self_ips: Map::new(),
        parents: Map::new(),
    };
    // Check effective HTTP and persistence profiles even if only the listener
    // changed. An existing malformed mask can otherwise evade validation.
    // Continue checking previously declared TLS profiles on attachment.
    let mut linked_profiles = Set::new();
    for key in changed {
        let Some(o) = state.get(key) else { continue };
        if o.kind == "ltm virtual" {
            if release == Some([17, 5, 1, 6]) {
                for name in pairs(list(o, "persist")).map(|(p, _)| p.word)
                    .chain(val(o, "fallback-persistence"))
                {
                    for kind in ["ltm persistence source-addr", "ltm persistence cookie"] {
                        let key = format!("{kind} {name}");
                        if state.contains_key(&key) {
                            linked_profiles.insert(key);
                        }
                    }
                }
            }
            for (t, _) in pairs(list(o, "profiles")) {
                for kind in ["ltm profile client-ssl", "ltm profile server-ssl"] {
                    linked_profiles.insert(format!("{kind} {}", t.word));
                }
                if release == Some([17, 5, 1, 6]) {
                    let http = format!("ltm profile http {}", t.word);
                    if state.get(&http).is_some_and(crate::http_options::explicit) {
                        linked_profiles.insert(http);
                    }
                }
            }
        }
        if o.kind == "ltm monitor https" {
            if let Some(name) = val(o, "ssl-profile") {
                linked_profiles.insert(format!("ltm profile server-ssl {name}"));
            }
        }
    }
    // Check the parent chain when a profile becomes newly attached.
    let mut parents: Vec<_> = linked_profiles.iter().chain(changed).cloned().collect();
    while let Some(key) = parents.pop() {
        if let Some(o) = state.get(&key) {
            if matches!(
                o.kind.as_str(),
                "ltm profile client-ssl" | "ltm profile server-ssl"
            ) || (release == Some([17, 5, 1, 6]) && matches!(o.kind.as_str(), "ltm persistence source-addr" | "ltm persistence cookie")) {
                if let Some(p) = val(o, "defaults-from").filter(|n| absolute(n)) {
                    let parent = format!("{} {p}", o.kind);
                    if linked_profiles.insert(parent.clone()) {
                        parents.push(parent)
                    }
                }
            }
        }
    }
    for (k, o) in state {
        if o.kind == "ltm snat-translation" {
            if let Some(addr) = traffic::address(val(o, "address").unwrap_or(&o.name)) {
                if let Some(other) = s.translations.insert(addr, k.clone()) {
                    if audit || changed.contains(k) || changed.contains(&other) {
                        s.out.issue(
                            k,
                            o.source,
                            o.line,
                            "SNAT_TRANSLATION_DUPLICATE",
                            "Another translation uses this address. Check route domains.",
                            false,
                        )
                    }
                }
            }
        }
        if o.kind == "net route-domain" {
            if let Some(id) = val(o, "id").and_then(|n| n.parse::<u32>().ok()) {
                if let Some(other) = s.ids.insert(id, k.clone()) {
                    if audit || changed.contains(k) || changed.contains(&other) {
                        s.out.issue(
                            k,
                            o.source,
                            o.line,
                            "DUPLICATE_RD",
                            &format!("Route domain ID {id} is also used by {other}."),
                            true,
                        )
                    }
                }
            }
        }
    }
    for (k, o) in state {
        let i = &Item {
            key: k,
            o,
            active: audit || changed.contains(k) || linked_profiles.contains(k),
        };
        if matches!(o.kind.as_str(), "ltm virtual" | "ltm node" | "ltm pool") {
            s.address_domains(i);
            if o.kind == "ltm pool" {
                if s.release == Some([17, 5, 1, 6]) {
                    s.pool_limits(i);
                } else if matches!(val(o, "load-balancing-mode"), Some("weighted-least-connections-node" | "weighted-least-connections-member")) {
                    s.note(i,"load-balancing-mode","WEIGHTED_VERSION","Weighted connection checks are calibrated only for 17.5.1.6.",false);
                }
            }
            if s.release == Some([17,5,1,6]) {
                if o.kind=="ltm virtual" { s.service_dependencies(i); }
                if o.kind=="ltm node" && matches!(val(o,"monitor"),Some("/Common/tcp"|"/Common/http"|"/Common/https")) {
                    s.note(i,"monitor","NODE_MEMBER_MONITOR","Check monitor compatibility. These service monitors require a pool member with a service port.",false);
                }
            }
            if o.kind == "ltm virtual" {
                s.forwarding(i);
                s.ssl_context(i);
                s.rule_profiles(i)
            }
            continue;
        }
        if !structured(&o.kind) && o.kind != "ltm rule" {
            continue;
        }
        if !absolute(&o.name) {
            s.note(i, "", "NAME", "Use an absolute object path.", false)
        }
        if o.repeated {
            s.note(
                i,
                "",
                "FIELD_REPEAT",
                "Duplicate field or unrecognized block structure.",
                false,
            )
        }
        match o.kind.as_str() {
            "net vlan" | "net route-domain" | "net self" => s.network(i),
            "ltm profile client-ssl" | "ltm profile server-ssl" => s.ssl(i),
            "ltm profile http" | "ltm profile tcp" => s.transport_profile(i),
            "sys file ssl-cert" | "sys file ssl-key" => s.file(i),
            "ltm monitor http" | "ltm monitor https" | "ltm monitor tcp" => s.monitor(i),
            "ltm cipher rule" | "ltm cipher group" => s.cipher(i),
            "asm policy" => s.asm(i),
            "ltm policy" => s.policy(i),
            "ltm snat" | "ltm snatpool" | "ltm snat-translation" => s.snat(i),
            "ltm persistence cookie" | "ltm persistence source-addr" => s.persistence(i),
            "ltm rule" => s.irule(i),
            _ => {}
        }
    }
    s.cycles();
    s.attachments();
}
