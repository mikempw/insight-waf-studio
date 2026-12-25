//! Mixed priority members can be removed as a unit. No address translation
//! or return path is inferred from the presence of automap.
use super::{val, Db, IpAddr, Set};
use crate::{
    asm_recovery::declaration,
    dns::{modeled_lab, recovery::address},
};

pub(crate) fn cross_family(state: &Db, release: Option<[u32; 4]>) -> bool {
    state.len() == 7 && modeled_lab(state) && service(state, release).is_some()
}

fn service(state: &Db, release: Option<[u32; 4]>) -> Option<()> {
    let mut names = Set::new();
    for o in state.values().filter(|o| o.source == "candidate") {
        if !declaration(o, release)
            || !names.insert(o.name.to_ascii_lowercase())
            || o.fields.values().any(|f| f.source != "candidate")
        {
            return None;
        }
    }
    let v = state.values().find(|v| v.kind == "ltm virtual")?;
    let pool = state.get(&format!("ltm pool {}", val(v, "pool")?))?;
    if v.fields.len() != 6
        || val(v, "ip-protocol")? != "tcp"
        || pool.fields.len() != 3
        || val(pool, "min-active-members")? != "1"
        || val(pool, "monitor")? != "/Common/http"
        || pool.line >= v.line
    {
        return None;
    }
    let [k, mode] = v.fields.get("source-address-translation")?.list()? else {
        return None;
    };
    let [tcp, front, http, back] = v.fields.get("profiles")?.list()? else {
        return None;
    };
    if [k.word, mode.word, tcp.word, http.word]
        != ["type", "automap", "/Common/tcp", "/Common/http"]
        || ![front, back]
            .iter()
            .all(|a| matches!(a.group.as_deref(),Some([k,v]) if k.word=="context" && v.word=="all"))
    {
        return None;
    }
    let dest = val(v, "destination")?.strip_prefix("/Common/")?;
    let (host, v4) = if let Some(ip) = dest.strip_suffix(":80") {
        (ip, true)
    } else {
        (dest.strip_suffix(".80")?, false)
    };
    let ip = host.parse::<IpAddr>().ok()?;
    let (network, n) = super::source(v, ip, 0)?;
    let shift = super::width(ip) - n;
    if !address(host, v4)
        || val(v, "source")?.contains('%')
        || n != if v4 { 29 } else { 64 }
        || (super::network(super::bits(ip), shift) << shift) != network
    {
        return None;
    }
    let [a, opts_a, b, opts_b] = pool.fields.get("members")?.list()? else {
        return None;
    };
    let mut endpoints = Set::from([host]);
    for (member, opts, group) in [(a, opts_a, "10"), (b, opts_b, "5")] {
        let node = state.get(&format!("ltm node {}", member.word.strip_suffix(":8443")?))?;
        let [addr, raw, key, priority] = opts.group.as_deref()? else {
            return None;
        };
        let backend = raw.word;
        let member_v4 = backend.parse::<IpAddr>().ok()?.is_ipv4();
        if node.fields.len() != 1
            || node.line >= pool.line
            || !endpoints.insert(backend)
            || [addr.word, key.word, priority.word] != ["address", "priority-group", group]
            || val(node, "address")? != backend
            || !address(backend, member_v4)
            || group == "5" && member_v4 == v4
        {
            return None;
        }
    }
    Some(())
}
