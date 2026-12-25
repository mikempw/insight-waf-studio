//! Listener-local, configuration-only AFM decisions. Staged rules never
//! suppress the configured application path. An unknown enforced decision does.
use super::*;
use crate::listeners::{bits, network, width};

type Decision<T> = Result<T, &'static str>;
const LIMIT: &str = "Limit the firewall trace to 128 rules and 1,024 selectors per policy.";
const SHAPE: &str = "Review malformed or unsupported firewall settings and rule order.";
const REF: &str = "Supply the referenced policy and lists using full paths in /Common.";
const ADDRESS: &str = "Use literal addresses or canonical IP networks with a clear route domain.";
const PORT: &str = "Use a port or ascending port range from 1 to 65535.";
const GLOBAL: &str =
    "Review global and route-domain firewall attachments before tracing the listener.";
const SOURCE: &str = "Supply the client source port to evaluate this firewall rule.";
const ENFORCED: &str = "fw-enforced-policy";
const STAGED: &str = "fw-staged-policy";

fn path(s: &str) -> bool {
    checks::absolute(s) && s.strip_prefix("/Common/").is_some_and(|n| !n.contains('/'))
}

// Read the original tokens without flattening rule order or silently
// discarding duplicate keys. Opaque AFM objects preserve their entire body.
fn options<'s, 'a>(items: &'s [Tok<'a>], allowed: &[&str]) -> Decision<Map<&'a str, &'s Tok<'a>>> {
    if items.is_empty() || items.len() > 2 * allowed.len() || !items.len().is_multiple_of(2) {
        return Err(SHAPE);
    }
    let mut out = Map::new();
    for pair in items.chunks_exact(2) {
        let key = pair[0].word;
        if !allowed.contains(&key) || out.insert(key, &pair[1]).is_some() {
            return Err(SHAPE);
        }
    }
    Ok(out)
}

fn collection<'s, 'a>(
    db: &'s Db<'a>,
    kind: &str,
    name: &str,
    field: &str,
) -> Decision<&'s [Tok<'a>]> {
    if !path(name) {
        return Err(REF);
    }
    let obj = db
        .get(&format!("security firewall {kind} {name}"))
        .ok_or(REF)?;
    // The static trace can inspect a simple exported list. It cannot
    // establish a proposed list from merge syntax refused by the lab.
    if kind == "port-list" && obj.source == "candidate" {
        return Err("The proposed port-list declaration is unverified. Use literal ports or supply a confirmed AFM export.");
    }
    let body = &obj.fields.get("<body>").ok_or(SHAPE)?.args;
    let [key, values] = body.as_slice() else {
        return Err(SHAPE);
    };
    if key.word != field || obj.repeated {
        return Err(SHAPE);
    }
    values
        .group
        .as_deref()
        .filter(|items| !items.is_empty())
        .ok_or(SHAPE)
}

fn decimal(s: &str) -> Option<u16> {
    if !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn address(text: &str, probe: IpAddr, domain: u16) -> Decision<bool> {
    let (literal, prefix) = text
        .split_once('/')
        .map_or((text, None), |(ip, n)| (ip, Some(n)));
    let (ip, rd) = match literal.split_once('%') {
        Some((ip, d)) => (ip, decimal(d).ok_or(ADDRESS)?),
        None if domain == 0 => (literal, 0),
        _ => return Err(ADDRESS),
    };
    let ip = ip.parse::<IpAddr>().map_err(|_| ADDRESS)?;
    let size = width(ip);
    let len = match prefix {
        Some(p) => decimal(p)
            .filter(|n| *n <= u16::from(size))
            .ok_or(ADDRESS)? as u8,
        None => size,
    };
    let shift = size - len;
    if bits(ip).trailing_zeros() < u32::from(shift) {
        return Err(ADDRESS);
    }
    Ok(rd == domain
        && size == width(probe)
        && network(bits(ip), shift) == network(bits(probe), shift))
}

fn port(text: &str, n: Option<u16>) -> Decision<bool> {
    let (first, last) = crate::firewall::port_range(text).ok_or(PORT)?;
    Ok(n.is_some_and(|v| (first..=last).contains(&v)))
}

struct Scan<'s, 'a> {
    db: &'s Db<'a>,
    q: &'s Request,
    checked: usize,
    remaining: usize,
}
struct Hit<'a> {
    rule_list: Option<&'a str>,
    rule: &'a str,
    action: &'a str,
}

impl<'a> Scan<'_, 'a> {
    fn charge(&mut self, count: usize) -> Decision<()> {
        self.remaining = self.remaining.checked_sub(count).ok_or(LIMIT)?;
        Ok(())
    }
    fn literals(&mut self, items: &[Tok], ports: bool, source: bool) -> Decision<bool> {
        if items.is_empty() {
            return Err(SHAPE);
        }
        self.charge(items.len())?;
        let mut matched = false;
        for (token, opts) in checks::pairs(items) {
            if opts.is_some_and(|o| !o.is_empty()) {
                return Err(SHAPE);
            }
            matched |= if ports {
                port(
                    token.word,
                    if source {
                        self.q.source_port
                    } else {
                        Some(self.q.port)
                    },
                )?
            } else {
                address(
                    token.word,
                    if source { self.q.src } else { self.q.dst },
                    self.q.rd,
                )?
            }
        }
        Ok(matched)
    }

    // Source and destination are ANDed, as are address and port gates.
    // Unknown client port matters only when all known constraints match.
    fn endpoint(&mut self, t: &Tok, source: bool) -> Decision<Option<bool>> {
        let fields = options(
            t.group.as_deref().ok_or(SHAPE)?,
            &["addresses", "address-lists", "ports", "port-lists"],
        )?;
        let mut matched = true;
        let mut missing = false;
        for (key, refs, kind, ports) in [
            ("addresses", "address-lists", "address-list", false),
            ("ports", "port-lists", "port-list", true),
        ] {
            let hit = match (fields.get(key), fields.get(refs)) {
                (None, None) => continue,
                (Some(item), None) => {
                    self.literals(item.group.as_deref().ok_or(SHAPE)?, ports, source)?
                }
                (None, Some(item)) => {
                    let names = item
                        .group
                        .as_deref()
                        .filter(|n| !n.is_empty())
                        .ok_or(SHAPE)?;
                    self.charge(names.len())?;
                    let mut hit = false;
                    for name in names {
                        let entries = collection(self.db, kind, name.word, key)?;
                        hit |= self.literals(entries, ports, source)?;
                    }
                    hit
                }
                _ => return Err(SHAPE),
            };
            if ports && source && self.q.source_port.is_none() {
                missing = true
            } else {
                matched &= hit;
            }
        }
        Ok((!matched || !missing).then_some(matched))
    }

    fn rules(&mut self, name: &'a str, linked: bool) -> Decision<Option<Hit<'a>>> {
        let items = collection(
            self.db,
            if linked { "rule-list" } else { "policy" },
            name,
            "rules",
        )?;
        if items.len() > 256 {
            return Err(LIMIT);
        }
        let mut names = Set::new();
        for (key, entry) in checks::pairs(items) {
            if key.word.is_empty()
                || key.word.len() > 128
                || !key
                    .word
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
                || entry.is_none()
                || !names.insert(key.word)
            {
                return Err(SHAPE);
            }
        }
        for (key, entry) in checks::pairs(items) {
            let attrs = options(
                entry.ok_or(SHAPE)?,
                &[
                    "action",
                    "ip-protocol",
                    "source",
                    "destination",
                    "status",
                    "rule-list",
                ],
            )?;
            let disabled = match attrs.get("status").map(|t| t.word) {
                None | Some("enabled") => false,
                Some("disabled") => true,
                _ => return Err(SHAPE),
            };
            if let Some(reference) = attrs.get("rule-list") {
                if linked || attrs.keys().any(|k| !matches!(*k, "rule-list" | "status")) {
                    return Err(SHAPE);
                }
                if !disabled {
                    if let Some(hit) = self.rules(reference.word, true)? {
                        return Ok(Some(hit));
                    }
                }
                continue;
            }
            if self.checked >= 128 {
                return Err(LIMIT);
            }
            self.checked += 1;
            let action = attrs.get("action").ok_or(SHAPE)?.word;
            // Paired 17.5.1.6 observations distinguish the single token
            // accept-decisively from both shorter and split spellings.
            if !matches!(action, "accept" | "accept-decisively" | "drop" | "reject") {
                return Err(
                    "Check the firewall action. Use accept, accept-decisively, drop or reject.",
                );
            }
            let protocol = attrs.get("ip-protocol").ok_or(SHAPE)?.word;
            if !matches!(
                protocol,
                "tcp" | "udp" | "sctp" | "icmp" | "ipv6-icmp" | "any"
            ) {
                return Err("Use a supported literal firewall protocol.");
            }
            if disabled || protocol != "any" && protocol != self.q.protocol {
                continue;
            }
            let src = match attrs.get("source") {
                Some(t) => self.endpoint(t, true)?,
                None => Some(true),
            };
            let dst = match attrs.get("destination") {
                Some(t) => self.endpoint(t, false)?,
                None => Some(true),
            };
            if src == Some(false) || dst == Some(false) {
                continue;
            }
            if src.is_none() {
                return Err(SOURCE);
            }
            return Ok(Some(Hit {
                rule_list: linked.then_some(name),
                rule: key.word,
                action,
            }));
        }
        Ok(None)
    }
}

fn active(o: &Obj, key: &str) -> bool {
    o.fields.contains_key(key) && (o.repeated || val(o, key) != Some("none"))
}

fn wider(db: &Db, domain: u16, key: &str) -> bool {
    if db
        .get("security firewall global-rules")
        .is_some_and(|global| {
            global.fields.get("<body>").is_some_and(|f| {
                f.args.iter().any(|t| {
                    t.word == key
                        || key.strip_prefix("fw-") == Some(t.word)
                        || (key == ENFORCED && t.word == "rules")
                })
            })
        })
    {
        return true;
    }
    db.range("net route-domain ".to_owned()..)
        .take_while(|(name, _)| name.starts_with("net route-domain "))
        .any(|(_, o)| {
            active(o, key)
                && (o.repeated || val(o, "id").and_then(decimal).is_none_or(|id| id == domain))
        })
}

fn entry(db: &Db, v: &Obj, q: &Request, key: &str) -> Value {
    let external = wider(db, q.rd, key);
    if !external && !active(v, key) {
        return Value::Null;
    }
    let name = val(v, key).filter(|s| path(s));
    let mut scan = Scan {
        db,
        q,
        checked: 0,
        remaining: 1024,
    };
    let decision = if external {
        Err(GLOBAL)
    } else if v.repeated {
        Err(SHAPE)
    } else {
        name.ok_or(REF).and_then(|n| scan.rules(n, false))
    };
    let (status, hit, reason) = match decision {
        Ok(Some(hit)) => (
            "MATCH",
            Some(hit),
            if key == STAGED {
                "Staged rule match only. It does not control the path."
            } else {
                "Configured listener rule match. Actual packet handling is unverified."
            },
        ),
        Ok(None) => (
            "NO_MATCH",
            None,
            "No enabled rule matched. The effective fallback is unknown.",
        ),
        Err(reason) => ("UNRESOLVED", None, reason),
    };
    json!({"status":status,"policy":name,"checked":scan.checked,"reason":reason,
        "rule_list":hit.as_ref().and_then(|h|h.rule_list),"rule":hit.as_ref().map(|h|h.rule),"action":hit.map(|h|h.action)})
}

pub(super) fn allows_path(db: &Db, v: &Obj, q: &Request, r: &mut Value) -> bool {
    let enforced = entry(db, v, q, ENFORCED);
    let staged = entry(db, v, q, STAGED);
    if enforced.is_null() && staged.is_null() {
        return true;
    }
    let blocked = if enforced.is_null() {
        None
    } else {
        match enforced["action"].as_str() {
            Some("accept" | "accept-decisively") => None,
            Some("drop") => Some("AFM_DROP"),
            Some("reject") => Some("AFM_REJECT"),
            _ => Some("UNRESOLVED_FIREWALL"),
        }
    };
    r["firewall"] = json!({"enforced":enforced,"staged":staged,"native_verified":false,"traffic_verified":false});
    warn(
        r,
        "Check target AFM provisioning and verify the effective policy. This trace uses configuration only. No packets were sent.",
    );
    if let Some(outcome) = blocked {
        r["outcome"] = json!(outcome);
        return false;
    }
    true
}
