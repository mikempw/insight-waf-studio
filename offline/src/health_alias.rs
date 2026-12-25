//! The paired file loader accepted two short monitor names and one alias
//! of an explicit /Common name in a new priority service. Resolve references
//! for graph and removal ordering only. Never normalize the original expression
//! or count aliases as independent health checks.
use crate::{asm_recovery, checks, dns, Db, Field, Obj, Set};

pub(crate) fn scoped(state: &Db, release: Option<[u32; 4]>) -> bool {
    matches!(state.len(), 8 | 11) && dns::modeled_lab(state) && service(state, release).is_some()
}

fn val<'a>(o: &Obj<'a>, key: &str) -> Option<&'a str> {
    o.fields.get(key)?.val()
}

fn ipv4(s: &str) -> bool {
    dns::recovery::address(s, true)
        && s.parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.octets()[0] < 224)
}

fn service(state: &Db, release: Option<[u32; 4]>) -> Option<()> {
    let mut names = Set::new();
    let mut monitors = Vec::new();
    let (mut pool, mut v) = (None, None);
    for o in state.values().filter(|o| o.source == "candidate") {
        let local = o.name.strip_prefix("/Common/")?;
        if !asm_recovery::declaration(o, release)
            || !crate::isolated_recovery::partition(local)
            || matches!(
                local.to_ascii_lowercase().as_str(),
                "min" | "of" | "and" | "or"
            )
            || !names.insert(o.name.to_ascii_lowercase())
            || o.fields.values().any(|f| f.source != "candidate")
        {
            return None;
        }
        match o.kind.as_str() {
            "ltm node" if o.fields.len() == 1 => (),
            "ltm pool" if pool.is_none() => pool = Some(o),
            "ltm virtual" if v.is_none() => v = Some(o),
            "ltm monitor http" | "ltm monitor tcp"
                if o.fields.len() == 3
                    && !checks::stock("ltm monitor", &o.name.to_ascii_lowercase()) =>
            {
                monitors.push(o)
            }
            _ => return None,
        }
    }
    let (pool, v) = (pool?, v?);
    let vip = val(v, "destination")?
        .strip_prefix("/Common/")?
        .strip_suffix(":80")?;
    let [tcp, t, http, h] = v.fields.get("profiles")?.list()? else {
        return None;
    };
    if !ipv4(vip)
        || v.fields.len() != 4
        || val(v, "pool")? != pool.name
        || val(v, "ip-protocol")? != "tcp"
        || [tcp.word, http.word] != ["/Common/tcp", "/Common/http"]
        || !t.group.as_deref()?.is_empty()
        || !h.group.as_deref()?.is_empty()
        || pool.line >= v.line
        || pool.fields.len() != 3
        || val(pool, "min-active-members")? != "1"
    {
        return None;
    }
    let members = pool.fields.get("members")?.list()?;
    if members.len() != 6 {
        return None;
    }
    let mut addresses = Set::from([vip]);
    for (pair, priority) in members.chunks_exact(2).zip(["10", "10", "5"]) {
        let name = pair[0].word.strip_suffix(":8080")?;
        let node = state.get(&format!("ltm node {name}"))?;
        let [k, ip, p, n] = pair[1].group.as_deref()? else {
            return None;
        };
        if node.line >= pool.line
            || [k.word, p.word, n.word] != ["address", "priority-group", priority]
            || val(node, "address")? != ip.word
            || !ipv4(ip.word)
            || !addresses.insert(ip.word)
        {
            return None;
        }
    }
    let expr = pool.fields.get("monitor")?;
    let [a, and, b] = expr.args.as_slice() else {
        return None;
    };
    if and.word != "and" || expr.args.iter().any(|arg| arg.group.is_some()) {
        return None;
    }
    monitors.sort_by_key(|o| o.line);
    let (http, tcp) = match monitors.as_slice() {
        [] => ("/Common/http", "/Common/tcp"),
        [head, transport, other] => {
            if !monitors.iter().all(|o| o.line < pool.line)
                || head.line >= transport.line
                || transport.line >= other.line
                || !monitor(head, "ltm monitor http", "/Common/http", "5", "16")
                || !monitor(transport, "ltm monitor tcp", "/Common/tcp", "5", "16")
            {
                return None;
            }
            let primary = if monitor(other, "ltm monitor http", &head.name, "10", "31") {
                other
            } else if monitor(other, "ltm monitor http", "/Common/http", "10", "31") {
                head
            } else {
                return None;
            };
            (primary.name.as_str(), transport.name.as_str())
        }
        _ => return None,
    };
    let short = http.strip_prefix("/Common/")?;
    let pair = a.word == short && b.word == tcp.strip_prefix("/Common/")?;
    let alias = a.word == http && b.word == short;
    (pair || alias).then_some(())
}

fn monitor(o: &Obj, kind: &str, parent: &str, interval: &str, timeout: &str) -> bool {
    o.kind == kind
        && o.fields.get("defaults-from").and_then(Field::val) == Some(parent)
        && val(o, "interval") == Some(interval)
        && val(o, "timeout") == Some(timeout)
}
