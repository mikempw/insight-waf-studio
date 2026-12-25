// RC29 and RC38 established merge behavior for these HTTPS attachments.
// No access-session, authentication, or traffic outcome is inferred.
use crate::{apm_recovery, checks, transaction, Db, Field, Obj, Set, Tok};
mod combined;
mod edges;
pub(crate) use edges::supplemental;
pub(crate) use combined::{combined, service, Service};

fn pair(items: Option<&[Tok]>, key: &str, value: &str) -> bool {
    matches!(items, Some([a, b]) if a.word == key && b.word == value)
}

fn source_network(source: &str) -> bool {
    let Some((address, prefix)) = source.split_once('/') else {
        return false;
    };
    let Ok(address) = address.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    match prefix {
        "24" => address.octets()[3] == 0,
        "25" => address.octets()[3] & 127 == 0,
        _ => false,
    }
}

fn hook(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    let Some([name]) = o.fields.get("rules").and_then(Field::list) else {
        return false;
    };
    let Some(rule) = state.get(&format!("ltm rule {}", name.word)) else {
        return false;
    };
    transaction::return_only_rule(rule, release)
        && matches!(
            rule.fields
                .get("<body>")
                .and_then(|field| field.args.get(1))
                .map(|event| event.word),
            Some("CLIENT_ACCEPTED" | "HTTP_REQUEST")
        )
        && o.fields
            .get("source")
            .and_then(Field::val)
            .is_some_and(source_network)
}

// The service graph is removable even though the policy only declares its
// type. No start item, access decision, session or monitor result is inferred.
pub(crate) fn risk(state: &Db, release: Option<[u32; 4]>) -> bool {
    (8..=11).contains(&state.len())
        && (empty_policy_service(state, release, false).is_some()
            || stock_web_bridge(state, release).is_some())
}

// This stock profile is only an attachment on the listener. There is no
// ASM policy to remove or infer. Keep the entire graph for undo and flow.
fn stock_web_bridge(state: &Db, release: Option<[u32; 4]>) -> Option<()> {
    if release != Some([17, 5, 1, 6]) || !matches!(state.len(), 10 | 11) {
        return None;
    }
    access_pair(state, release)?;
    let v = state.values().find(|o| o.kind == "ltm virtual")?;
    let pool = state.get(&format!("ltm pool {}", val(v, "pool")?))?;
    let access = state.values().find(|o| o.kind == "apm profile access")?;
    let [web, w, tcp, t, http, h, client, c, server, s, attachment, a] = list(v, "profiles")?
    else {
        return None;
    };
    let both_sides = match (t.group.as_deref(), h.group.as_deref()) {
        (Some([]), Some([])) => true,
        (tcp, http) => pair(tcp, "context", "all") && pair(http, "context", "all"),
    };
    let vip = val(v, "destination")?
        .strip_prefix("/Common/")?
        .strip_suffix(":443")?;
    if web.word != "/Common/websecurity"
        || w.group.as_deref() != Some(&[])
        || tcp.word != "/Common/tcp"
        || http.word != "/Common/http"
        || !both_sides
        || client.word != "/Common/clientssl"
        || !pair(c.group.as_deref(), "context", "clientside")
        || server.word == "/Common/serverssl"
        || !pair(s.group.as_deref(), "context", "serverside")
        || attachment.word != access.name
        || a.group.as_deref() != Some(&[])
        || !ipv4(vip)
        || !pair(list(v, "source-address-translation"), "type", "automap")
        || v.fields.contains_key("policies")
        || v.fields.contains_key("persist")
    {
        return None;
    }
    bridge(v, pool, vip, server.word, state, release, true)
}

fn val<'a>(o: &Obj<'a>, field: &str) -> Option<&'a str> {
    o.fields.get(field)?.val()
}

fn list<'s, 'a>(o: &'s Obj<'a>, field: &str) -> Option<&'s [Tok<'a>]> {
    o.fields.get(field)?.list()
}

fn ipv4(s: &str) -> bool {
    crate::dns::recovery::address(s, true)
        && s.parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.octets()[0] < 224)
}

fn new_name(o: &Obj, release: Option<[u32; 4]>) -> Option<String> {
    let short = o.name.strip_prefix("/Common/")?.to_ascii_lowercase();
    let folded = format!("/Common/{short}");
    if !crate::asm_recovery::declaration(o, release)
        || !crate::isolated_recovery::partition(&short)
        || checks::stock("ltm profile", &folded)
        || matches!(
            short.as_str(),
            "access"
                | "http"
                | "fastl4"
                | "dns"
                | "fasthttp"
                | "httprouter"
                | "websecurity"
                | "default-log-setting"
                | "cookie"
                | "source_addr"
        )
        || o.fields.values().any(|f| f.source != "candidate")
    {
        return None;
    }
    Some(folded)
}

pub(crate) fn access_pair(state: &Db, release: Option<[u32; 4]>) -> Option<()> {
    if !state.contains_key("sys provision apm") || !crate::dns::modeled_lab(state) {
        return None;
    }
    let find = |kind: &str| state.values().find(|o| o.kind == kind);
    let v = find("ltm virtual")?;
    let pool = state.get(&format!("ltm pool {}", val(v, "pool")?))?;
    let access = find("apm profile access")?;
    let policy = find("apm policy access-policy")?;
    if !apm_recovery::supported(access, state, release)
        || !apm_recovery::supported(policy, state, release)
        || !pair(
            Some(&policy.fields.get("<body>")?.args),
            "type",
            "access-policy",
        )
        || policy.line >= access.line
        || val(v, "ip-protocol")? != "tcp"
    {
        return None;
    }
    let mut names = Set::new();
    for o in state.values().filter(|o| o.source == "candidate") {
        if !names.insert(new_name(o, release)?)
            || o.kind == "ltm node" && o.line >= pool.line
            || !matches!(o.kind.as_str(), "ltm virtual" | "ltm snatpool") && o.line >= v.line
        {
            return None;
        }
    }
    Some(())
}

fn empty_policy_service(
    state: &Db,
    release: Option<[u32; 4]>,
    no_cookie_bridge: bool,
) -> Option<()> {
    access_pair(state, release)?;
    let v = state.values().find(|o| o.kind == "ltm virtual")?;
    let pool = state.get(&format!("ltm pool {}", val(v, "pool")?))?;
    let access = state.values().find(|o| o.kind == "apm profile access")?;
    let [tcp, t, http, h, client, c, rest @ .., attachment, a] = list(v, "profiles")? else {
        return None;
    };
    if tcp.word != "/Common/tcp"
        || client.word != "/Common/clientssl"
        || attachment.word != access.name
        || [t, h, a].iter().any(|o| o.group.as_deref() != Some(&[]))
        || !pair(c.group.as_deref(), "context", "clientside")
    {
        return None;
    }
    let (vip, port) = val(v, "destination")?
        .strip_prefix("/Common/")?
        .split_once(':')?;
    if !ipv4(vip) {
        return None;
    }
    let cookie = matches!(list(v,"persist"),Some([n,opts]) if n.word=="/Common/cookie"&&pair(opts.group.as_deref(),"default","yes"));
    let auto = pair(list(v, "source-address-translation"), "type", "automap");
    if let [server, options] = rest {
        if !auto
            || (!cookie && !no_cookie_bridge)
            || http.word != "/Common/http"
            || port != "443"
            || !pair(options.group.as_deref(), "context", "serverside")
        {
            return None;
        }
        return bridge(v, pool, vip, server.word, state, release, no_cookie_bridge);
    }
    if !rest.is_empty() {
        return None;
    }
    let endpoints = crate::snat_recovery::endpoints(v, state)?;
    let ordinary = port == "443"
        && list(pool, "members")?
            .chunks_exact(2)
            .all(|pair| pair[0].word.ends_with(":8080"));
    let attached = v.fields.contains_key("persist");
    let primary = 5 + usize::from(attached);
    if http.word != "/Common/http" {
        let profile = state.get(&format!("ltm profile http {}", http.word))?;
        return (state.len() == 10
            && v.fields.len() == primary
            && ordinary
            && auto
            && (!attached || cookie)
            && custom_http(profile, state))
        .then_some(());
    }
    if v.fields.contains_key("fallback-persistence") {
        if !cookie
            || val(v, "fallback-persistence")? != "/Common/source_addr"
            || v.fields.len()
                != 6 + usize::from(v.fields.contains_key("source-address-translation"))
        {
            return None;
        }
        return translation(v, state, endpoints);
    }
    (state.len() == 9
        && v.fields.len() == primary
        && ordinary
        && auto
        && (!attached || primary_profiles(list(v, "persist")?)))
    .then_some(())
}

fn primary_profiles(items: &[Tok]) -> bool {
    match items {
        [name, opts] if name.word == "/Common/cookie" => {
            matches!(opts.group.as_deref(), Some([]))
                || ["yes", "no"]
                    .iter()
                    .any(|s| pair(opts.group.as_deref(), "default", s))
        }
        [name, opts] if name.word == "/Common/source_addr" => {
            pair(opts.group.as_deref(), "default", "yes")
        }
        [cookie, c, source, s]
            if cookie.word == "/Common/cookie" && source.word == "/Common/source_addr" =>
        {
            [("yes", "no"), ("no", "yes")].iter().any(|(a, b)| {
                pair(c.group.as_deref(), "default", a) && pair(s.group.as_deref(), "default", b)
            })
        }
        _ => false,
    }
}

fn translation<'a>(v: &Obj<'a>, state: &Db<'a>, mut endpoints: Set<&'a str>) -> Option<()> {
    if state.len() == 9 {
        return (!v.fields.contains_key("source-address-translation")
            || matches!(list(v,"source-address-translation"),Some([k,t]) if k.word=="type"&&matches!(t.word,"automap"|"none"))).then_some(());
    }
    let [key, mode, p, name] = list(v, "source-address-translation")? else {
        return None;
    };
    if state.len() != 10 || [key.word, mode.word, p.word] != ["type", "snat", "pool"] {
        return None;
    }
    let pool = state.get(&format!("ltm snatpool {}", name.word))?;
    let addresses = list(pool, "members")?;
    (pool.fields.len() == 1
        && matches!(addresses.len(), 1 | 2)
        && (pool.line < v.line || addresses.len() == 2)
        && addresses
            .iter()
            .all(|a| a.group.is_none() && ipv4(a.word) && endpoints.insert(a.word)))
    .then_some(())
}

fn custom_http(p: &Obj, state: &Db) -> bool {
    if !crate::http_options::identity(state, p) || val(p, "defaults-from") != Some("/Common/http") {
        return false;
    }
    let exact = |attrs: &[(&str, &str)]| {
        p.fields.len() == attrs.len() + 1 && attrs.iter().all(|(k, v)| val(p, k) == Some(*v))
    };
    exact(&[])
        || exact(&[("insert-xforwarded-for", "enabled")])
        || exact(&[("accept-xff", "enabled")])
        || exact(&[
            ("insert-xforwarded-for", "enabled"),
            ("accept-xff", "enabled"),
        ])
        || exact(&[("response-chunking", "unchunk")])
        || exact(&[
            ("insert-xforwarded-for", "enabled"),
            ("accept-xff", "disabled"),
            ("oneconnect-transformations", "enabled"),
            ("proxy-type", "reverse"),
            ("redirect-rewrite", "matching"),
            ("request-chunking", "rechunk"),
            ("response-chunking", "rechunk"),
        ])
}

fn bridge(
    v: &Obj,
    pool: &Obj,
    vip: &str,
    server: &str,
    state: &Db,
    release: Option<[u32; 4]>,
    no_cookie_bridge: bool,
) -> Option<()> {
    let stock = server == "/Common/serverssl";
    let members = list(pool, "members")?;
    if val(pool, "monitor")? != "/Common/https" || members.len() != if stock { 2 } else { 4 } {
        return None;
    }
    let mut ips = Set::from([vip]);
    for member in members.chunks_exact(2) {
        let node = state.get(&format!(
            "ltm node {}",
            member[0].word.strip_suffix(":8443")?
        ))?;
        let [field, addr] = member[1].group.as_deref()? else {
            return None;
        };
        if field.word != "address"
            || !ipv4(addr.word)
            || !ips.insert(addr.word)
            || node.fields.len() != 1
            || val(node, "address")? != addr.word
        {
            return None;
        }
    }
    if stock {
        let linked = v.fields.contains_key("rules");
        return (pool.fields.len() == 2
            && state.len() == 8 + usize::from(linked)
            && v.fields.len() == if linked { 8 } else { 6 }
            && (!linked
                || (hook(v, state, release)
                    && val(v, "source")?.ends_with("/24")
                    && state.values().any(|o| {
                        o.kind == "ltm rule"
                            && o.fields
                                .get("<body>")
                                .and_then(|b| b.args.get(1))
                                .is_some_and(|e| e.word == "HTTP_REQUEST")
                    }))))
        .then_some(());
    }
    let tls = state.get(&format!("ltm profile server-ssl {server}"))?;
    if pool.fields.len() != 3
        || val(pool, "load-balancing-mode")? != "round-robin"
        || tls.fields.len() != 1
        || val(tls, "defaults-from")? != "/Common/serverssl"
    {
        return None;
    }
    let size = if no_cookie_bridge { 5 } else { 6 };
    if state.len() == 10 && v.fields.len() == size {
        return Some(());
    }
    let [name] = list(v, "vlans")? else {
        return None;
    };
    let vlan = state.get(&format!("net vlan {}", name.word))?;
    (state.len() == 11
        && v.fields.len() == size + 2
        && v.fields.get("vlans-enabled")?.args.is_empty()
        && vlan.fields.len() == 1
        && val(vlan, "tag")? == "312"
        && name.word != "/Common/vlan")
        .then_some(())
}

pub(crate) fn supported(o: &Obj, name: &str, state: &Db, release: Option<[u32; 4]>) -> bool {
    if o.kind != "ltm virtual"
        || o.source != "candidate"
        || !crate::asm_recovery::declaration(o, release)
        || !o
            .fields
            .get("profiles")
            .and_then(Field::list)
            .is_some_and(|p| matches!(p.len(), 8 | 10))
        || [
            "ltm profile tcp /Common/tcp",
            "ltm profile http /Common/http",
            "ltm profile client-ssl /Common/clientssl",
            "ltm profile server-ssl /Common/serverssl",
            "ltm monitor https /Common/https",
            "ltm persistence cookie /Common/cookie",
            "ltm persistence source-addr /Common/source_addr",
        ]
        .iter()
        .any(|key| state.contains_key(*key))
        || !o.fields.keys().all(|k| {
            matches!(
                *k,
                "destination"
                    | "ip-protocol"
                    | "pool"
                    | "profiles"
                    | "persist"
                    | "rules"
                    | "source"
                    | "source-address-translation"
            )
        })
    {
        return false;
    }
    let val = |k: &str| o.fields.get(k).and_then(Field::val);
    let list = |k: &str| o.fields.get(k).and_then(Field::list);
    if val("ip-protocol") != Some("tcp")
        || !val("destination")
            .and_then(|v| v.strip_prefix("/Common/")?.strip_suffix(":443"))
            .is_some_and(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        || !pair(list("source-address-translation"), "type", "automap")
        || !val("pool")
            .and_then(|pool| state.get(&format!("ltm pool {pool}")))
            .is_some_and(|pool| {
                pool.fields.get("monitor").and_then(Field::val) == Some("/Common/https")
                    && pool.fields.get("load-balancing-mode").and_then(Field::val)
                        == Some("round-robin")
                    && pool
                        .fields
                        .get("members")
                        .and_then(Field::list)
                        .is_some_and(|m| !m.is_empty())
            })
    {
        return false;
    }
    let with_hook = o.fields.contains_key("rules") || o.fields.contains_key("source");
    if with_hook && !hook(o, state, release) {
        return false;
    }
    if with_hook || o.fields.contains_key("persist") {
        let Some([profile, body]) = list("persist") else {
            return false;
        };
        if !(profile.word == "/Common/cookie" || with_hook && profile.word == "/Common/source_addr")
            || !pair(body.group.as_deref(), "default", "yes")
        {
            return false;
        }
    }

    let mut tcp = false;
    let mut http = false;
    let mut client = false;
    let mut server = false;
    let mut access = false;
    for (profile, options) in checks::pairs(list("profiles").unwrap_or_default()) {
        match profile.word {
            "/Common/tcp" if !tcp && options == Some(&[]) => tcp = true,
            "/Common/http" if !http && options == Some(&[]) => http = true,
            "/Common/clientssl" if !client && pair(options, "context", "clientside") => {
                client = true
            }
            p if p == name && !access && options == Some(&[]) => access = true,
            p if !server && pair(options, "context", "serverside") => {
                server = p == "/Common/serverssl"
                    || with_hook
                        && !checks::stock("ltm profile", p)
                        && state
                            .get(&format!("ltm profile server-ssl {p}"))
                            .is_some_and(|tls| {
                                tls.source == "candidate"
                                    && tls.fields.len() == 1
                                    && tls.fields.get("defaults-from").and_then(Field::val)
                                        == Some("/Common/serverssl")
                            });
                if !server {
                    return false;
                }
            }
            _ => return false,
        }
    }
    tcp && http
        && server
        && access
        && (!with_hook || client)
        && state
            .get(&format!("apm profile access {name}"))
            .is_some_and(|profile| {
                profile.source == "candidate" && apm_recovery::supported(profile, state, release)
            })
}
