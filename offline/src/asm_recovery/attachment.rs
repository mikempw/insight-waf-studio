//! Creation-only HTTP or SNI stack with a single unconditional ASM action.
//! Only declaration removal is modeled, never TLS or policy enforcement.
use super::{declaration, routed_binding};
use crate::{checks, dns, http_options, sni, Db, Obj, Set, Tok};
type Release = Option<[u32; 4]>;

fn val<'a>(obj: &Obj<'a>, key: &str) -> Option<&'a str> {
    obj.fields.get(key)?.val()
}
fn list<'a, 'b>(obj: &'b Obj<'a>, key: &str) -> Option<&'b [Tok<'a>]> {
    obj.fields.get(key)?.list()
}

fn backend(state: &Db, v: &Obj, bridge: bool) -> Option<()> {
    let vip = val(v, "destination")?
        .strip_prefix("/Common/")?
        .strip_suffix(":443")?;
    let pool = state.get(&format!("ltm pool {}", val(v, "pool")?))?;
    let members = list(pool, "members")?;
    let (port, monitor, count) = if bridge {
        ("8443", "/Common/https", 1)
    } else {
        ("8080", "/Common/http", 2)
    };
    if val(pool, "monitor")? != monitor
        || members.len() != 2 * count
        || pool.fields.len() != 1 + count
        || (!bridge && val(pool, "load-balancing-mode")? != "round-robin")
    {
        return None;
    }
    let mut addresses = Set::from([vip]);
    for pair in members.chunks_exact(2) {
        let (name, n) = pair[0].word.split_once(':')?;
        let node = state.get(&format!("ltm node {name}"))?;
        let [k, ip] = pair[1].group.as_deref()? else {
            return None;
        };
        if n != port
            || k.word != "address"
            || node.fields.len() != 1
            || val(node, "address")? != ip.word
            || !addresses.insert(ip.word)
        {
            return None;
        }
    }
    addresses
        .iter()
        .all(|s| {
            dns::recovery::address(s, true)
                && s.parse::<std::net::Ipv4Addr>()
                    .is_ok_and(|a| a.octets()[0] < 224)
        })
        .then_some(())
}

pub(crate) fn sni_names<'a>(
    state: &Db<'a>,
    items: &[Tok],
    side: &str,
    kind: &str,
    stock: &str,
    derived: bool,
) -> Option<[&'a str; 2]> {
    let mut names = [""; 2];
    let mut parents = Set::new();
    for (index, pair) in items.chunks_exact(2).enumerate() {
        let [k, value] = pair[1].group.as_deref()? else {
            return None;
        };
        let p = state.get(&format!("{kind} {}", pair[0].word))?;
        let parent = val(p, "defaults-from")?;
        let host = val(p, "server-name")?;
        if [k.word, value.word] != ["context", side]
            || sni::ambiguous(state, &p.name)
            || !sni::name_supported(host)
            || host.contains('*')
            || !host.contains('.')
            || !host.bytes().any(|b| b.is_ascii_alphabetic())
        {
            return None;
        }
        if derived {
            let root = state.get(&format!("{kind} {parent}"))?;
            if root.fields.len() != 2
                || val(root, "defaults-from")? != stock
                || val(root, "sni-default")? != "true"
                || sni::ambiguous(state, parent)
            {
                return None;
            }
        } else if parent != stock {
            return None;
        }
        parents.insert(parent);
        if index == 0 && derived {
            if p.fields.len() != 2 {
                return None;
            }
        } else if p.fields.len() != 3
            || val(p, "sni-default")? != if index == 0 { "true" } else { "false" }
        {
            return None;
        }
        names[index] = host;
    }
    (parents.len() == 1 && !names[0].eq_ignore_ascii_case(names[1])).then_some(names)
}

fn profile<'a>(state: &'a Db, v: &Obj) -> Option<&'a str> {
    let [tcp, t, custom, h, ssl, c, web, w] = list(v, "profiles")? else {
        return None;
    };
    if [tcp.word, ssl.word, web.word] != ["/Common/tcp", "/Common/clientssl", "/Common/websecurity"]
        || ![t, h, w].iter().all(|t| t.group.as_deref() == Some(&[]))
        || !matches!(c.group.as_deref(),Some([k,v]) if k.word=="context" && v.word=="clientside")
        || !http_options::simple_binding(state, v, true)
    {
        return None;
    }
    let (key, p) = state.get_key_value(&format!("ltm profile http {}", custom.word))?;
    if !http_options::identity(state, p) || val(p, "defaults-from")? != "/Common/http" {
        return None;
    }
    let matches = |pairs: &[(&str, &str)]| {
        p.fields.len() == pairs.len() + 1 && pairs.iter().all(|(k, s)| val(p, k) == Some(*s))
    };
    (matches(&[])
        || matches(&[("insert-xforwarded-for", "enabled")])
        || matches(&[("accept-xff", "enabled")])
        || matches(&[
            ("insert-xforwarded-for", "enabled"),
            ("accept-xff", "enabled"),
        ])
        || matches(&[("response-chunking", "unchunk")])
        || matches(&[
            ("insert-xforwarded-for", "enabled"),
            ("accept-xff", "disabled"),
            ("oneconnect-transformations", "enabled"),
            ("proxy-type", "reverse"),
            ("redirect-rewrite", "matching"),
            ("request-chunking", "rechunk"),
            ("response-chunking", "rechunk"),
        ]))
    .then_some(key.as_str())
}

// An explicit HTTP profile is eligible for deletion only with this whole
// graph. The SNI variant uses the existing TLS parent-chain planner.
pub(crate) enum Attachment<'a> {
    Http(&'a str),
    Bridge,
}

pub(crate) fn qualified<'a>(v: &Obj, state: &'a Db, release: Release) -> Option<Attachment<'a>> {
    // Only the complete resolver + HTTPS + policy graph is reversible.
    if state.len() == 11 && state.contains_key("sys provision asm") && v.kind == "ltm virtual" {
        http_options::explicit_resolver(state, release)?;
        return state
            .iter()
            .find(|(_, o)| o.kind == "ltm profile http")
            .map(|(key, _)| Attachment::Http(key));
    }
    if !matches!(state.len(), 10 | 12 | 14)
        || !dns::modeled_lab(state)
        || !state.contains_key("sys provision asm")
        || v.kind != "ltm virtual"
        || !declaration(v, release)
        || val(v, "ip-protocol")? != "tcp"
        || !matches!(list(v,"source-address-translation")?,[k,s] if k.word=="type"&&s.word=="automap")
    {
        return None;
    }
    let mut names = Set::new();
    for o in state.values().filter(|o| o.source != "baseline") {
        if !declaration(o, release)
            || !names.insert(o.name.to_ascii_lowercase())
            || o.kind.starts_with("ltm profile ") && checks::stock("ltm profile", &o.name)
        {
            return None;
        }
    }
    let policy = list(v, "policies")?;
    let control = state.get(&format!("ltm policy {}", policy.first()?.word))?;
    if list(control, "rules")?.len() != 2 || !routed_binding(control, state, release) {
        return None;
    }
    let bridge = state.len() != 10;
    backend(state, v, bridge)?;
    if !bridge {
        if v.fields.len() != 6 + usize::from(v.fields.contains_key("persist")) {
            return None;
        }
        return profile(state, v).map(Attachment::Http);
    }
    let derived = state.len() == 14;
    let profiles = list(v, "profiles")?;
    if policy.len() != 1
        || profiles.len() != 14
        || profiles[..6]
            .chunks_exact(2)
            .zip(["/Common/websecurity", "/Common/tcp", "/Common/http"])
            .any(|(pair, name)| pair[0].word != name || pair[1].group.as_deref() != Some(&[]))
    {
        return None;
    }
    match v.fields.len() {
        6 => (),
        7 if !derived && val(v, "serverssl-use-sni") == Some("enabled") => (),
        7 if !derived => {
            let source = val(v, "source")?.strip_suffix("/24")?;
            if !dns::recovery::address(source, true) || !source.ends_with(".0") {
                return None;
            }
        }
        _ => return None,
    }
    let clients = sni_names(
        state,
        &profiles[6..10],
        "clientside",
        "ltm profile client-ssl",
        "/Common/clientssl",
        derived,
    )?;
    let servers = sni_names(
        state,
        &profiles[10..],
        "serverside",
        "ltm profile server-ssl",
        "/Common/serverssl",
        derived,
    )?;
    (clients == servers).then_some(Attachment::Bridge)
}
