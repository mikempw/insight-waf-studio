//! Forward advisory only. An overlapping listener can be accepted without
//! establishing which pool a request will reach or whether undo will work.
use crate::paired;
use serde_json::{json, Value};

#[derive(PartialEq)]
enum Scope<'a> {
    All,
    Include(Vec<&'a str>),
    Exclude(&'a str),
    Unflagged(&'a str),
}

struct Listener<'a> {
    dest: &'a str,
    source: &'a str,
    tcp: bool,
    scope: Scope<'a>,
}
fn name(s: &str) -> bool {
    s.strip_prefix("/Common/").is_some_and(|n| {
        n.len() <= 63
            && n.contains('_')
            && n.starts_with(|c: char| c.is_ascii_alphabetic())
            && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}
fn listener<'a>(row: &[&'a str], pool: &str, vlans: &[&str]) -> Option<Listener<'a>> {
    let ["ltm", "virtual", vip, "{", "destination", dest, tail @ .., "}"] = row else {
        return None;
    };
    if !name(vip) {
        return None;
    }
    let tail = match (*dest, tail) {
        ("/Common/198.51.100.91:443", rest) => rest,
        ("/Common/198.51.100.0:443", ["mask", "255.255.255.0", rest @ ..]) => rest,
        ("/Common/0.0.0.0:443" | "/Common/0.0.0.0:0", ["mask", "0.0.0.0", rest @ ..]) => rest,
        _ => return None,
    };
    let (source, tail) = match tail {
        ["source", s @ ("192.0.2.0/24" | "192.0.2.0/25"), rest @ ..] => (*s, rest),
        rest => ("", rest),
    };
    let (tcp, tail) = match tail {
        ["ip-protocol", "tcp", "pool", p, "profiles", "{", "/Common/tcp", "{", "}", "}", rest @ ..]
            if *p == pool =>
        {
            (true, rest)
        }
        ["pool", p] | ["ip-protocol", "any", "pool", p] if *p == pool => (false, &[][..]),
        _ => return None,
    };
    let scope = match tail {
        [] => Scope::All,
        ["vlans", "{", v, "}"] if vlans.contains(v) => Scope::Unflagged(v),
        ["vlans", "{", v, "}", "vlans-disabled"] if vlans.contains(v) => Scope::Exclude(v),
        ["vlans", "{", vs @ .., "}", "vlans-enabled"]
            if (1..=2).contains(&vs.len())
                && vs.iter().all(|v| vlans.contains(v))
                && vs.windows(2).all(|w| w[0] != w[1]) =>
        {
            Scope::Include(vs.to_vec())
        }
        _ => return None,
    };
    Some(Listener {
        dest,
        source,
        tcp,
        scope,
    })
}

pub fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 4096
        || !paired::lab(base)
        || !codes
            .iter()
            .any(|c| matches!(*c, "LISTENER_OVERLAP" | "LISTENER_MASK"))
        || !codes.iter().all(|c| {
            matches!(
                *c,
                "LISTENER_OVERLAP" | "LISTENER_MASK" | "ROLLBACK_REQUIRED"
            )
        })
    {
        return None;
    }
    let rows: Vec<_> = change
        .lines()
        .map(|s| s.split_ascii_whitespace().collect::<Vec<_>>())
        .collect();
    let changes = tx["changes"].as_array()?;
    if rows.len() != changes.len() || changes.iter().any(|o| o["action"] != "create") {
        return None;
    }
    let mut vlans = Vec::new();
    if rows.len() == 8 {
        for (row, tag) in rows.iter().zip(["1701", "1702"]) {
            let ["net", "vlan", v, "{", "tag", t, "}"] = row.as_slice() else {
                return None;
            };
            if !name(v) || *t != tag {
                return None;
            }
            vlans.push(*v);
        }
    }
    let [na, pa, nb, pb, va, vb] = &rows[vlans.len()..] else {
        return None;
    };
    let mut pools = Vec::new();
    for (n, p, ip) in [(na, pa, "192.0.2.81"), (nb, pb, "192.0.2.82")] {
        let ["ltm", "node", node, "{", "address", addr, "}"] = n.as_slice() else {
            return None;
        };
        let ["ltm", "pool", pool, "{", "members", "{", member, "{", "address", target, "}", "}", "}"] =
            p.as_slice()
        else {
            return None;
        };
        if !name(node)
            || !name(pool)
            || *addr != ip
            || *target != ip
            || member.strip_suffix(":8443") != Some(*node)
        {
            return None;
        }
        pools.push(*pool);
    }
    let a = listener(va, pools[0], &vlans)?;
    let b = listener(vb, pools[1], &vlans)?;
    if b.dest != "/Common/198.51.100.91:443" || !a.tcp {
        return None;
    }
    let nested = matches!(
        (a.source, b.source),
        ("192.0.2.0/24", "192.0.2.0/25") | ("192.0.2.0/25", "192.0.2.0/24")
    );
    let distinct = if vlans.is_empty() {
        match (a.dest == b.dest, b.tcp) {
            (true, true) => nested || (a.source.is_empty() && b.source == "192.0.2.0/25"),
            (true, false) => a.source.is_empty() && b.source.is_empty(),
            (false, true) => {
                a.source.is_empty()
                    && (b.source.is_empty()
                        || (a.dest == "/Common/198.51.100.0:443" && b.source == "192.0.2.0/25"))
            }
            _ => false,
        }
    } else {
        a.dest == b.dest
            && b.tcp
            && (nested && a.source == "192.0.2.0/24"
                || a.source.is_empty()
                    && b.source.is_empty()
                    && matches!((a.scope,b.scope),(Scope::Exclude(x),Scope::Exclude(y)) if x!=y))
    };
    distinct.then(||json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"LISTENER_SELECTION",
        "action":"Compare source, destination, protocol and VLAN matches. Verify the selected pool with traffic and check recovery separately."}))
}
