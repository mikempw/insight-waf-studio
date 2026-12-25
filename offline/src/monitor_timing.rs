//! Paired 17.5.1.6 file loaders accepted a zero interval with a 16-second
//! timeout and a 5-second interval with a zero timeout. The synthetic graph
//! can be removed in full. Neither setting establishes operational health.
use super::value;
use crate::{
    asm_recovery, checks,
    dns::{modeled_lab, recovery::address},
    isolated_recovery::partition,
    parser::{Db, Obj, Tok},
};

fn profile(t: &Tok, context: Option<&str>) -> bool {
    match (t.group.as_deref(), context) {
        (Some([]), None) => true,
        (Some([k, v]), Some(side)) => k.word == "context" && v.word == side,
        _ => false,
    }
}

fn listener<'a>(o: &Obj<'a>, https: bool, bridge: bool) -> Option<&'a str> {
    let dst = value(o, "destination")?.strip_prefix("/Common/")?;
    let ip = dst.strip_suffix(if bridge { ":443" } else { ":80" })?;
    if !address(ip, true) || value(o, "ip-protocol")? != "tcp" {
        return None;
    }
    let p = o.fields.get("profiles")?.list()?;
    let tcp_http = |items: &[Tok]| {
        matches!(items,[t,tc,h,hc] if
        t.word=="/Common/tcp" && h.word=="/Common/http" && profile(tc,None) && profile(hc,None))
    };
    let valid = if bridge {
        let [first @ .., c, client, s, server] = p else {
            return None;
        };
        let [cookie, args] = o.fields.get("persist")?.list()? else {
            return None;
        };
        let [k, v] = args.group.as_deref()? else {
            return None;
        };
        let [mode, translation] = o.fields.get("source-address-translation")?.list()? else {
            return None;
        };
        https
            && o.fields.len() == 6
            && tcp_http(first)
            && c.word == "/Common/clientssl"
            && profile(client, Some("clientside"))
            && s.word == "/Common/serverssl"
            && profile(server, Some("serverside"))
            && [cookie.word, k.word, v.word] == ["/Common/cookie", "default", "yes"]
            && [mode.word, translation.word] == ["type", "automap"]
    } else if https {
        let [s, side, rest @ ..] = p else {
            return None;
        };
        o.fields.len() == 4
            && s.word == "/Common/serverssl"
            && profile(side, Some("serverside"))
            && tcp_http(rest)
    } else {
        o.fields.len() == 4 && tcp_http(p)
    };
    valid.then_some(ip)
}

fn service(state: &Db, release: Option<[u32; 4]>) -> Option<()> {
    if release != Some([17, 5, 1, 6]) || !matches!(state.len(), 8 | 9) || !modeled_lab(state) {
        return None;
    }
    let mut names = std::collections::BTreeSet::new();
    let (mut vip, mut pool, mut monitor) = (None, None, None);
    for obj in state.values().filter(|o| o.source == "candidate") {
        if !asm_recovery::declaration(obj, release)
            || !partition(obj.name.strip_prefix("/Common/")?)
            || !names.insert(&obj.name)
            || obj.fields.values().any(|f| f.source != "candidate")
        {
            return None;
        }
        match obj.kind.as_str() {
            "ltm monitor http" | "ltm monitor https" | "ltm monitor tcp" if monitor.is_none() => {
                monitor = Some(obj)
            }
            "ltm pool" if pool.is_none() => pool = Some(obj),
            "ltm virtual" if vip.is_none() => vip = Some(obj),
            "ltm node" if obj.fields.len() == 1 => (),
            _ => return None,
        }
    }
    let (v, p, m) = (vip?, pool?, monitor?);
    let kind = m.kind.strip_prefix("ltm monitor ")?;
    if m.fields.len() != 3
        || checks::stock("ltm monitor", &m.name)
        || value(m, "defaults-from")?.strip_prefix("/Common/")? != kind
        || !matches!(
            (value(m, "interval")?, value(m, "timeout")?),
            ("0", "16") | ("5", "0")
        )
        || value(v, "pool")? != p.name
        || value(p, "monitor")? != m.name
        || p.fields.len() != 3
        || m.line >= p.line
        || p.line >= v.line
    {
        return None;
    }

    links(state, v, p, state.len() == 8, kind == "https").map(|_| ())
}

fn links(state: &Db, v: &Obj, p: &Obj, bridge: bool, https: bool) -> Option<u16> {
    if bridge && value(p, "load-balancing-mode")? != "round-robin"
        || !bridge && value(p, "min-active-members")? != "1"
    {
        return None;
    }
    let mut addresses = std::collections::BTreeSet::from([listener(v, https, bridge)?]);
    let members = p.fields.get("members")?.list()?;
    if members.len() != if bridge { 4 } else { 6 } {
        return None;
    }
    let mut port = None;
    for (index, pair) in members.chunks_exact(2).enumerate() {
        let (name, raw) = pair[0].word.rsplit_once(':')?;
        let n = raw.parse::<u16>().ok()?;
        if n == 0 || raw != n.to_string() || port.replace(n).is_some_and(|p| p != n) {
            return None;
        }
        let node = state.get(&format!("ltm node {name}"))?;
        let ip = value(node, "address")?;
        if node.line >= p.line || !address(ip, true) || !addresses.insert(ip) {
            return None;
        }
        let [key, addr, extra @ ..] = pair[1].group.as_deref()? else {
            return None;
        };
        if key.word != "address" || addr.word != ip {
            return None;
        }
        match extra {
            [] if bridge => (),
            [k, g]
                if !bridge
                    && k.word == "priority-group"
                    && g.word == if index == 2 { "5" } else { "10" } =>
            {
                ()
            }
            _ => return None,
        }
    }
    port
}

// Reuse precisely the same shape in the independent operational risk gate.
pub(crate) fn timing(state: &Db, release: Option<[u32; 4]>) -> Option<&'static str> {
    service(state, release).map(|_| "MONITOR_ZERO")
}

// The timing warning stays on the forward proposal and on the removed
// declaration during coverage review. Only the whole new service may be
// rehearsed, never a change to an existing or implicitly shared monitor.
pub(crate) fn warning_service(state: &Db, key: &str, release: Option<[u32; 4]>) -> Option<()> {
    if !(8..=10).contains(&state.len()) || !modeled_lab(state) {
        return None;
    }
    let mut names = std::collections::BTreeSet::new();
    let (mut vip, mut pool, mut nodes, mut monitors) = (None, None, 0, 0);
    for o in state.values().filter(|o| o.source == "candidate") {
        if !asm_recovery::declaration(o, release)
            || !partition(o.name.strip_prefix("/Common/")?)
            || !names.insert(o.name.to_ascii_lowercase())
            || o.duplicate_scalar.is_some()
            || o.fields.values().any(|f| f.source != "candidate")
        {
            return None;
        }
        match o.kind.as_str() {
            "ltm virtual" if vip.is_none() => vip = Some(o),
            "ltm pool" if pool.is_none() => pool = Some(o),
            "ltm node" if o.fields.len() == 1 => nodes += 1,
            "ltm monitor http" | "ltm monitor https" | "ltm monitor tcp"
                if !checks::stock("ltm monitor", &o.name) =>
            {
                monitors += 1
            }
            _ => return None,
        }
    }
    let (v, p, m) = (vip?, pool?, state.get(key)?);
    let kind = m.kind.strip_prefix("ltm monitor ")?;
    let root = value(m, "defaults-from")?;
    let bridge = nodes == 2;
    if !matches!(nodes, 2 | 3)
        || value(v, "pool")? != p.name
        || value(p, "monitor")? != m.name
        || p.fields.len() != 3
        || m.line >= p.line
        || p.line >= v.line
        || links(state, v, p, bridge, kind == "https")? != if kind == "https" { 8443 } else { 8080 }
    {
        return None;
    }
    let interval = value(m, "interval");
    let timeout = value(m, "timeout");
    let valid = match monitors {
        1 if m.fields.len() == 3 && root.strip_prefix("/Common/")? == kind => {
            matches!(
                (bridge, interval?, timeout?),
                (true, "5", "4" | "5") | (false, "5" | "10", "5")
            )
        }
        2 if !bridge && m.fields.len() == 2 => {
            let parent = state.get(&format!("{} {root}", m.kind))?;
            parent.line < m.line
                && parent.fields.len() == 3
                && value(parent, "defaults-from")?.strip_prefix("/Common/")? == kind
                && matches!(
                    (
                        value(parent, "interval")?,
                        value(parent, "timeout")?,
                        interval,
                        timeout
                    ),
                    ("5", "16", Some("20"), None)
                        | ("5", "16", None, Some("3"))
                        | ("6", "19", None, Some("6"))
                )
        }
        _ => false,
    };
    valid.then_some(())
}
