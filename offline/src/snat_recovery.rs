//! Narrow creation-only recovery for a listener and its new SNAT pool.
//! A literal merge can be removed even when its effective translation is
//! unknown. Keep the traffic block separate from that structural proof.
use crate::{asm_recovery, dns, Db, Obj, Set, Tok};

const RELEASE: Option<[u32; 4]> = Some([17, 5, 1, 6]);
type Hazard = (&'static str, &'static str);
const IMPLICIT: Hazard=("SNAT","A pool was declared without a translation type. Choose type snat or remove the pool. Confirm the effective mode and return path before deployment.");
const MODE: Hazard=("SNAT_MODE_REVIEW","The configured mode conflicts with a pool reference. Remove the pool or choose type snat, then check the effective setting and return path.");
const DUPLICATE: Hazard=("SNAT_DUPLICATE_REVIEW","The same translation occurs twice. Keep one reference and verify effective pool membership and capacity.");
const FAMILY: Hazard=("SNAT_FAMILY","The only translation is IPv6 and the backends are IPv4. Configure a matching translation and verify the return path.");
const DISABLED: Hazard=("SNAT_DISABLED","The only named translation is disabled. Supply a usable translation and check the return path.");

fn val<'a>(o: &Obj<'a>, k: &str) -> Option<&'a str> {
    o.fields.get(k)?.val()
}
fn list<'a, 'b>(o: &'b Obj<'a>, k: &str) -> Option<&'b [Tok<'a>]> {
    o.fields.get(k)?.list()
}
fn ipv4(s: &str) -> bool {
    dns::recovery::address(s, true)
        && s.parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| a.octets()[0] < 224)
}
fn endpoint(s: &str) -> Option<(&str, &str)> {
    let (host, port) = s.split_once(':')?;
    let n = port.parse::<u16>().ok()?;
    (n != 0 && n.to_string() == port).then_some((host, port))
}

// Require stock TCP, HTTP and TLS contexts in the recorded combinations.
// Do not infer processing by a profile from the numeric service port.
fn listener(v: &Obj, state: &Db) -> Option<bool> {
    let profiles = list(v, "profiles")?;
    let count = profiles.len() / 2;
    if !(1..=4).contains(&count) || profiles.len() != count * 2 {
        return None;
    }
    let http = count > 1;
    let waf = count == 4;
    if v.fields.len() != 6 + usize::from(http) + usize::from(waf) || val(v, "ip-protocol")? != "tcp"
    {
        return None;
    }
    for (pair, name) in profiles.chunks_exact(2).zip([
        "/Common/tcp",
        "/Common/http",
        "/Common/clientssl",
        "/Common/websecurity",
    ]) {
        let options = pair[1].group.as_deref()?;
        if pair[0].word != name
            || if name == "/Common/clientssl" {
                !matches!(options,[k,s] if k.word=="context"&&s.word=="clientside")
            } else {
                !options.is_empty()
            }
        {
            return None;
        }
    }
    let [primary, opts] = list(v, "persist")? else {
        return None;
    };
    if primary.word
        != if http {
            "/Common/cookie"
        } else {
            "/Common/source_addr"
        }
        || !matches!(opts.group.as_deref(),Some([k,s]) if k.word=="default"&&s.word=="yes")
        || http && val(v, "fallback-persistence")? != "/Common/source_addr"
    {
        return None;
    }
    if waf {
        let [n, opts] = list(v, "policies")? else {
            return None;
        };
        let binding = state.get(&format!("ltm policy {}", n.word))?;
        if !state.contains_key("sys provision asm")
            || opts.group.as_deref() != Some(&[])
            || list(binding, "rules")?.len() != 2
            || !asm_recovery::routed_binding(binding, state, RELEASE)
        {
            return None;
        }
    }
    Some(waf)
}

pub(super) fn endpoints<'a>(v: &Obj<'a>, state: &Db<'a>) -> Option<Set<&'a str>> {
    let (vip, _) = endpoint(val(v, "destination")?.strip_prefix("/Common/")?)?;
    let pool = state.get(&format!("ltm pool {}", val(v, "pool")?))?;
    let members = list(pool, "members")?;
    if !ipv4(vip)
        || pool.fields.len() != 3
        || val(pool, "monitor")? != "/Common/http"
        || val(pool, "load-balancing-mode")? != "round-robin"
        || members.len() != 4
    {
        return None;
    }
    let mut addresses = Set::from([vip]);
    let mut ports = Set::new();
    for pair in members.chunks_exact(2) {
        let (name, port) = endpoint(pair[0].word)?;
        let node = state.get(&format!("ltm node {name}"))?;
        let [field, ip] = pair[1].group.as_deref()? else {
            return None;
        };
        if node.fields.len() != 1
            || field.word != "address"
            || val(node, "address")? != ip.word
            || !ipv4(ip.word)
            || !addresses.insert(ip.word)
        {
            return None;
        }
        ports.insert(port);
    }
    (ports.len() == 1).then_some(addresses)
}

// Only an isolated APM pair with the observed stock profile stack can
// reuse the literal SNAT removal check. No access path is inferred.
pub(crate) fn access_risk(v: &Obj, state: &Db, release: Option<[u32; 4]>) -> Option<Hazard> {
    if release != RELEASE
        || v.kind != "ltm virtual"
        || state.len() != 10
        || v.fields.len() != 7
        || val(v, "ip-protocol")? != "tcp"
    {
        return None;
    }
    let [tcp, a, http, b, tls, context, apm, c] = list(v, "profiles")? else {
        return None;
    };
    let [primary, opts] = list(v, "persist")? else {
        return None;
    };
    if tcp.word != "/Common/tcp"
        || http.word != "/Common/http"
        || tls.word != "/Common/clientssl"
        || [a, b, c].iter().any(|o| o.group.as_deref() != Some(&[]))
        || !matches!(context.group.as_deref(), Some([k,s]) if k.word=="context" && s.word=="clientside")
        || primary.word != "/Common/cookie"
        || !matches!(opts.group.as_deref(),Some([k,s]) if k.word=="default"&&s.word=="yes")
        || val(v, "fallback-persistence")? != "/Common/source_addr"
    {
        return None;
    }
    crate::apm_listener::access_pair(state, release)?;
    let profile = state.get(&format!("apm profile access {}", apm.word))?;
    if profile.source != "candidate"
        || state
            .values()
            .any(|o| o.kind == "ltm snatpool" && o.line >= v.line)
    {
        return None;
    }
    let hazard = pool_hazard(v, state, Attachment::Access)?;
    Some((hazard.0, match hazard.0 {
        "SNAT" => "The pool has no translation type. Specify type snat or remove the pool. Verify access policy behavior and the return path.",
        "SNAT_MODE_REVIEW" => "The mode conflicts with the translation pool. Choose type snat or remove the pool. Check the access policy and return path.",
        "SNAT_DUPLICATE_REVIEW" => "Remove the duplicate translation. Verify pool capacity and test access and denial before rollout.",
        "SNAT_FAMILY" => "The IPv6 translation does not match the IPv4 backends. Check address families, the return path and access policy behavior.",
        _ => return None,
    }))
}

fn classify(v: &Obj, state: &Db) -> Option<Hazard> {
    if v.kind != "ltm virtual" || !matches!(state.len(), 8..=10) || !dns::modeled_lab(state) {
        return None;
    }
    let mut names = Set::new();
    for o in state.values().filter(|o| o.source != "baseline") {
        if !asm_recovery::declaration(o, RELEASE) || !names.insert(o.name.to_ascii_lowercase()) {
            return None;
        }
    }
    let waf = listener(v, state)?;
    pool_hazard(
        v,
        state,
        if waf {
            Attachment::Waf
        } else {
            Attachment::None
        },
    )
}

enum Attachment {
    None,
    Waf,
    Access,
}

fn pool_hazard(v: &Obj, state: &Db, attachment: Attachment) -> Option<Hazard> {
    let attached = !matches!(attachment, Attachment::None);
    let addresses = endpoints(v, state)?;
    let (mode, target) = match list(v, "source-address-translation")? {
        [k, t] if k.word == "pool" => (None, t.word),
        [k, s, p, t] if k.word == "type" && p.word == "pool" => (Some(s.word), t.word),
        _ => return None,
    };
    let pool = state.get(&format!("ltm snatpool {target}"))?;
    let members = list(pool, "members")?;
    if pool.fields.len() != 1
        || members
            .iter()
            .any(|x| x.group.is_some() || addresses.contains(x.word))
    {
        return None;
    }
    // Count the fully resolved graph, excluding unrelated work and dangling
    // declarations. A parent in the imported file cannot supply a missing node.
    if state.len() == if attached { 10 } else { 8 } {
        return match (mode, members) {
            (None | Some("none" | "automap"), [a, b])
                if a.word != b.word && ipv4(a.word) && ipv4(b.word) =>
            {
                Some(if mode.is_none() { IMPLICIT } else { MODE })
            }
            (Some("snat"), [a, b]) if a.word == b.word && ipv4(a.word) => Some(DUPLICATE),
            (Some("snat"), [a]) if dns::recovery::address(a.word, false) => Some(FAMILY),
            (Some("snat"), [a, b])
                if matches!(attachment, Attachment::Access)
                    && ipv4(a.word)
                    && dns::recovery::address(b.word, false) =>
            {
                Some(FAMILY)
            }
            _ => None,
        };
    }
    // Named translation controls used an HTTP listener, optionally with
    // client SSL, and one translation with a literal address.
    if attached
        || state.len() != 9
        || mode != Some("snat")
        || !matches!(list(v, "profiles")?.len(), 4 | 6)
    {
        return None;
    }
    let translation = state.get(&format!("ltm snat-translation {}", members.first()?.word))?;
    let ip = val(translation, "address")?;
    if addresses.contains(ip) {
        return None;
    }
    match members {
        [a, b] if a.word == b.word && ipv4(ip) && translation.fields.len() == 1 => Some(DUPLICATE),
        [_] if dns::recovery::address(ip, false) && translation.fields.len() == 1 => Some(FAMILY),
        [_] if ipv4(ip)
            && translation.fields.len() == 2
            && translation.fields.get("disabled")?.args.is_empty() =>
        {
            Some(DISABLED)
        }
        _ => None,
    }
}

pub(crate) fn risk(v: &Obj, state: &Db) -> Option<Hazard> {
    classify(v, state).or_else(|| access_risk(v, state, RELEASE))
}

// This exemption is called only for a file merge with an isolated baseline.
// The planner and supplied-rollback checks still follow every dependency.
pub(crate) fn modeled(state: &Db, release: Option<[u32; 4]>, code: &str) -> bool {
    release == RELEASE
        && matches!(state.len(), 8..=10)
        && state
            .values()
            .any(|o| risk(o, state).is_some_and(|(c, _)| c == code))
}
