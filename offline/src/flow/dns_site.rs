//! A bounded A-record exercise. Availability is supplied by the caller.
//! Never turn monitor configuration or a matching listener into live evidence.
use super::publication::{body, ordered_members, service};
use super::*;
use crate::dns::recovery::{address, name, simple};

const LISTENER: &str =
    "Check the exact DNS listener, transport and profile at the requested address on port 53.";
const WIDE: &str = "Use one matching literal A Wide IP with one explicit pool at order zero.";
const POOL: &str = "Use two distinct monitored sites with the same service port and member orders 0 and 1. Check the datacenters, monitor and global-availability settings.";
const PROBER: &str = "Include a single BIG-IP prober with a distinct address in one of the two datacenters. Its operating state is unverified.";
const HEALTH: &str = "Supply assumed availability for exactly the two configured members. Missing or unknown state cannot establish a site.";
const INPUT: &str = "Use dns_query with a literal DNS name and a health object mapping up to two /Common/server:service names to available, offline or unknown.";
type Check<T> = Result<T, &'static str>;

pub(super) struct Query {
    name: String,
    health: Map<String, String>,
}

struct Site<'a> {
    member: &'a str,
    ip: &'a str,
    port: u16,
    dc: &'a str,
}

fn prober(db: &Db, sites: &[Site; 2]) -> Option<()> {
    // Only the two monitored sites and one local prober are modeled.
    let servers = db
        .range("gtm server ".to_owned()..)
        .take_while(|(k, _)| k.starts_with("gtm server "));
    let mut probe = None;
    for (index, (_, o)) in servers.enumerate() {
        if index >= 3 {
            return None;
        }
        if sites
            .iter()
            .any(|s| s.member.split_once(':').is_some_and(|(n, _)| n == o.name))
        {
            continue;
        }
        if probe.replace(o).is_some() || !name(&o.name) {
            return None;
        }
    }
    let [dc, d, product, p, devices, dev, mode, disabled] = body(probe?)? else {
        return None;
    };
    if (
        dc.word,
        product.word,
        p.word,
        devices.word,
        mode.word,
        disabled.word,
    ) != (
        "datacenter",
        "product",
        "bigip",
        "devices",
        "virtual-server-discovery",
        "disabled",
    ) || !sites.iter().any(|s| s.dc == d.word)
    {
        return None;
    }
    let [device, settings] = dev.group.as_deref()? else {
        return None;
    };
    let [addresses, items] = settings.group.as_deref()? else {
        return None;
    };
    let ip = match items.group.as_deref()? {
        [x] => x.word,
        [x, b] if b.group.as_deref() == Some(&[]) => x.word,
        _ => return None,
    };
    (simple(device.word)
        && addresses.word == "addresses"
        && address(ip, true)
        && sites.iter().all(|s| s.ip != ip))
    .then_some(())
}

fn sites<'a>(db: &'a Db, domain: &str) -> Check<[Site<'a>; 2]> {
    let mut wide_ips = db
        .range("gtm wideip ".to_owned()..)
        .take_while(|(k, _)| k.starts_with("gtm wideip "));
    let (_, wide) = wide_ips.next().ok_or(WIDE)?;
    if wide_ips.next().is_some()
        || wide.kind != "gtm wideip a"
        || !wide
            .name
            .strip_prefix("/Common/")
            .is_some_and(|n| n.eq_ignore_ascii_case(domain))
    {
        return Err(WIDE);
    }
    let [pools, list] = body(wide).ok_or(WIDE)? else {
        return Err(WIDE);
    };
    let [pool, opts] = list.group.as_deref().ok_or(WIDE)? else {
        return Err(WIDE);
    };
    if pools.word != "pools"
        || !name(pool.word)
        || !matches!(opts.group.as_deref(), Some([key, n]) if key.word == "order" && n.word == "0")
    {
        return Err(WIDE);
    }
    let obj = db.get(&format!("gtm pool a {}", pool.word)).ok_or(POOL)?;
    let entries = ordered_members(obj).ok_or(POOL)?;
    if entries.len() != 4 {
        return Err(POOL);
    }
    let mut ordered = [None, None];
    for (member, options) in checks::pairs(entries) {
        let [k, n] = options.ok_or(POOL)? else {
            return Err(POOL);
        };
        let rank = match (k.word, n.word) {
            ("member-order", "0") => 0,
            ("member-order", "1") => 1,
            _ => return Err(POOL),
        };
        let (ip, endpoint) = service(db, member.word).ok_or(POOL)?;
        let port = endpoint
            .rsplit_once(':')
            .and_then(|(_, n)| n.parse().ok())
            .ok_or(POOL)?;
        let (server, _) = member.word.split_once(':').ok_or(POOL)?;
        let [_, dc, ..] = db
            .get(&format!("gtm server {server}"))
            .and_then(body)
            .ok_or(POOL)?
        else {
            return Err(POOL);
        };
        if ordered[rank]
            .replace(Site {
                member: member.word,
                ip,
                port,
                dc: dc.word,
            })
            .is_some()
        {
            return Err(POOL);
        }
    }
    let [Some(first), Some(second)] = ordered else {
        return Err(POOL);
    };
    if first.dc == second.dc || first.ip == second.ip || first.port != second.port {
        return Err(POOL);
    }
    let sites = [first, second];
    prober(db, &sites).ok_or(PROBER)?;
    Ok(sites)
}

impl Query {
    pub(super) fn parse(value: &Value) -> Check<Self> {
        let map = value.as_object().filter(|o| o.len() == 2).ok_or(INPUT)?;
        let raw = map.get("name").and_then(Value::as_str).ok_or(INPUT)?;
        let domain = raw.strip_suffix('.').unwrap_or(raw);
        if !domain.contains('.') || !sni::literal(domain) {
            return Err(INPUT);
        }
        let members = map
            .get("health")
            .and_then(Value::as_object)
            .filter(|map| map.len() <= 2)
            .ok_or(INPUT)?;
        let mut health = Map::new();
        for (member, value) in members {
            let (server, vs) = member.split_once(':').ok_or(INPUT)?;
            if !name(server) || !simple(vs) {
                return Err(INPUT);
            }
            let status = value
                .as_str()
                .filter(|s| matches!(*s, "available" | "offline" | "unknown"))
                .ok_or(INPUT)?;
            health.insert(member.to_owned(), status.to_owned());
        }
        Ok(Self {
            name: domain.to_ascii_lowercase(),
            health,
        })
    }

    pub(super) fn echo(&self) -> Value {
        json!({"name":self.name,"health":self.health})
    }

    fn choose<'a>(&self, db: &'a Db, q: &Request, r: &Value) -> Check<Option<Site<'a>>> {
        if q.rd != 0
            || !q.dst.is_ipv4()
            || r["matching_listeners"] != 1
            || r["unresolved_count"] != 0
            || r["dns"]["status"] != "CANDIDATE"
            || r["outcome"] != "NO_POOL"
            || r["firewall"].is_object()
        {
            return Err(LISTENER);
        }
        if [
            "sys provision /Common/gtm",
            "sys provision \"gtm\"",
            "sys provision \"/Common/gtm\"",
        ]
        .iter()
        .any(|key| db.contains_key(*key))
            || db.get("sys provision gtm").is_some_and(
                |p| !matches!(body(p), Some([k, v]) if k.word == "level" && v.word == "nominal"),
            )
        {
            return Err("Confirm GTM provisioning before comparing site order.");
        }
        let ordered = sites(db, &self.name)?;
        let mut selected = None;
        for site in ordered {
            match self.health.get(site.member).map(String::as_str) {
                Some("available") if selected.is_none() => selected = Some(site),
                Some("offline" | "available") => (),
                _ => return Err(HEALTH),
            }
        }
        Ok(selected)
    }
    pub(super) fn attach(&self, db: &Db, q: &Request, r: &mut Value) {
        let (status, selected, reason) = match self.choose(db, q, r) {
            Ok(Some(site)) => (
                "CANDIDATE",
                Some(site),
                "First available site in configured order using supplied health only. The port belongs to the monitored service. An A record contains no port.",
            ),
            Ok(None) => (
                "NO_AVAILABLE",
                None,
                "Both supplied member states are offline. No DNS answer or fallback behavior is predicted.",
            ),
            Err(reason) => ("UNRESOLVED", None, reason),
        };
        r["dns_site"] = json!({
            "status": status,
            "member": selected.as_ref().map(|s| s.member),
            "address": selected.as_ref().map(|s| s.ip),
            "port": selected.as_ref().map(|s| s.port),
            "reason": reason,
            "native_verified": false,
            "traffic_verified": false,
            "response_verified": false,
            "health_verified": false
        });
    }
}
