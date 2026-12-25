use super::*;
use crate::listeners::{bits, ip, network, source, width};

type Rank = (u8, u8, bool);
fn prefix(o: &Obj, a: IpAddr) -> Option<u8> {
    let w = width(a);
    if !o.fields.contains_key("mask") {
        return Some(if a.is_unspecified() { 0 } else { w });
    }
    let s = val(o, "mask")?;
    if let Ok(n) = s.trim_start_matches('/').parse::<u8>() {
        return (n <= w).then_some(n);
    }
    let m = s.parse::<IpAddr>().ok()?;
    let n = bits(m).count_ones() as u8;
    (width(m) == w && bits(m).trailing_zeros().min(w as u32) == (w - n) as u32).then_some(n)
}

fn uses_lists(o: &Obj) -> bool {
    [
        "traffic-matching-criteria",
        "source-address-list",
        "destination-address-list",
        "destination-port-list",
        "source-port-list",
    ]
    .iter()
    .any(|k| o.fields.contains_key(k) && val(o, k) != Some("none"))
}
fn candidate(db: &Db, o: &Obj, q: &Request) -> Result<Option<Rank>, &'static str> {
    if o.fields.contains_key("internal") {
        return Ok(None);
    }
    let protocol = val(o, "ip-protocol").unwrap_or("any");
    if matches!(protocol, "tcp" | "udp" | "sctp") && protocol != q.protocol {
        return Ok(None);
    }
    if uses_lists(o) {
        return Err("Address lists or traffic matching criteria may alter listener selection.");
    }
    let invalid = "Cannot resolve a listener destination or mask.";
    let (host, port) =
        checks::endpoint(val(o, "destination").ok_or(invalid)?).map_err(|_| invalid)?;
    if port != 0 && port != q.port {
        return Ok(None);
    }
    let binding = db.get(&format!("ltm virtual-address {host}"));
    let raw = host.rsplit('/').next().ok_or(invalid)?;
    let (dst, domain) = ip(raw)
        .or_else(|| {
            let b = binding?;
            let args = &b.fields.get("<body>")?.args;
            ip(args.windows(2).find(|a| a[0].word == "address")?[1].word)
        })
        .ok_or(invalid)?;
    if dst.is_ipv4() != q.dst.is_ipv4() {
        return Ok(None);
    }
    let n = prefix(o, dst).ok_or(invalid)?;
    if network(bits(dst), width(dst) - n) != network(bits(q.dst), width(dst) - n) {
        return Ok(None);
    }
    if !raw.contains('%') && !o.name.starts_with("/Common/") {
        return Err("The default route domain for this partition is unknown.");
    }
    if domain != q.rd {
        return Ok(None);
    }
    let (src, m) = source(o, dst, domain).ok_or("The source prefix or route domain is unclear.")?;
    if network(src, width(dst) - m) != network(bits(q.src), width(dst) - m) {
        return Ok(None);
    }
    if !matches!(protocol, "tcp" | "udp" | "sctp" | "any") || o.repeated {
        return Err("An overlapping listener has an unsupported protocol or repeated fields.");
    }
    let include = o.fields.contains_key("vlans-enabled");
    let exclude = o.fields.contains_key("vlans-disabled");
    let vlans = list(o, "vlans");
    if include && exclude
        || include && vlans.is_empty()
        || !vlans.is_empty() && !include && !exclude
        || o.fields.contains_key("vlans") && vlans.is_empty() && val(o, "vlans") != Some("none")
    {
        return Err("An overlapping listener has an ambiguous VLAN filter.");
    }
    if !vlans.is_empty() {
        if q.vlan.is_empty() {
            return Err("Specify the ingress VLAN to resolve this listener.");
        }
        if vlans.iter().any(|v| {
            !checks::absolute(v.word) || db.contains_key(&format!("net vlan-group {}", v.word))
        }) {
            return Err("VLAN groups and relative VLAN names require review.");
        }
        if include != vlans.iter().any(|v| v.word == q.vlan) {
            return Ok(None);
        }
    }
    Ok(Some((n, m, port != 0)))
}

// Use destination, source, then port specificity. Never break a tie by name.
pub(super) fn select<'d, 's: 'd>(
    db: &Db,
    q: &Request,
    r: &mut Value,
    listeners: impl Iterator<Item = &'d Obj<'s>>,
) -> Option<&'d Obj<'s>> {
    let mut best = None;
    let mut best_exact_port = None;
    let mut hits = vec![];
    let mut possible = 0usize;
    let mut unresolved = vec![];
    let mut count = 0;
    for v in listeners {
        match candidate(db, v, q) {
            Ok(None) => (),
            Err(msg) => {
                possible += 1;
                if unresolved.len() < 8 {
                    unresolved.push(&v.name);
                    warn(r, msg);
                }
            }
            Ok(Some(rank)) => {
                count += 1;
                if rank.2 && best_exact_port.is_none_or(|exact| rank > exact) {
                    best_exact_port = Some(rank);
                }
                if best.is_none_or(|b| rank > b) {
                    best = Some(rank);
                    hits.clear()
                }
                if best == Some(rank) {
                    hits.push(v)
                }
            }
        }
    }
    r["matching_listeners"] = json!(count);
    r["unresolved_count"] = json!(possible);
    r["unresolved_listeners"] = json!(unresolved);
    r["top_candidates"] = json!(hits.iter().take(8).map(|o| &o.name).collect::<Vec<_>>());
    if hits.len() > 1 {
        warn(
            r,
            "Multiple listeners share the highest precedence. No winner was assumed.",
        )
    }
    if possible > 0 || hits.len() > 1 {
        r["outcome"] = json!("AMBIGUOUS");
        return None;
    }
    let (d, s, p) = best?;
    let selected = hits[0];
    if count > 1 && crate::listeners::reversible_pair(db) {
        warn(
            r,
            "Two listeners match. The model prefers the narrower source prefix. Verify TMM selection with traffic on the intended ingress VLAN.",
        );
    }
    // Only matched candidates at the winning destination prefix compete.
    // Keep the modeled path while flagging a source-versus-port tie-break.
    if !p && best_exact_port.is_some_and(|(dest, src, _)| dest == d && src < s) {
        warn(
            r,
            "The model chose a more specific source range over an exact service port. Verify this request on a sandbox before relying on the selected pool.",
        );
    }
    r["match"] = json!({"destination_prefix":d,"source_prefix":s,"exact_port":p,"destination":val(selected,"destination")});
    r["virtual"] = json!(selected.name);
    Some(selected)
}

// Preselect host listeners once per snapshot. Keep complex and network
// listeners on the normal evaluator so the index cannot hide an ambiguity.
pub(super) struct Index<'a, 'b> {
    db: &'a Db<'b>,
    exact: Map<(IpAddr, u16), Vec<&'a Obj<'b>>>,
    others: Vec<&'a Obj<'b>>,
    standalone: bool,
}
impl<'a, 'b> Index<'a, 'b> {
    pub fn new(db: &'a Db<'b>) -> Self {
        let mut index = Self {
            db,
            exact: Map::new(),
            others: vec![],
            standalone: false,
        };
        for v in db.values() {
            if v.kind == "ltm snat" {
                index.standalone = true;
            }
            if v.kind != "ltm virtual" || v.fields.contains_key("internal") {
                continue;
            }
            let host = val(v, "destination")
                .and_then(|s| checks::endpoint(s).ok())
                .and_then(|(s, p)| {
                    let (ip, _) = ip(s.rsplit('/').next()?)?;
                    (!uses_lists(v) && prefix(v, ip) == Some(width(ip))).then_some((ip, p))
                });
            if let Some(k) = host {
                index.exact.entry(k).or_default().push(v)
            } else {
                index.others.push(v)
            }
        }
        index
    }
    pub fn trace(&self, q: &Request, published: bool) -> Value {
        let exact = self.exact.get(&(q.dst, q.port)).into_iter().flatten();
        let any = self.exact.get(&(q.dst, 0)).into_iter().flatten();
        trace_with(
            self.db,
            q,
            exact.chain(any).chain(&self.others).copied(),
            self.standalone,
            published,
        )
    }
}
