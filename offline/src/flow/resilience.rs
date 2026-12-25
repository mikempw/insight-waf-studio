// Evaluate a hypothetical outage on the selected pool, without live state.
use super::*;
use crate::lab::get;

struct Route {
    ip: IpAddr,
    rd: u16,
    prefix: u8,
    name: String,
    via: String,
}
fn route(o: &Obj) -> Option<Route> {
    let connected = o.kind == "net self";
    let fs = &o.fields;
    if o.repeated {
        return None;
    }
    let value = |k: &str| fs.get(k).and_then(Field::val);
    let raw = value(if connected { "address" } else { "network" })?;
    let (ip, rd, prefix) = match raw {
        "default" => ("0.0.0.0".parse().ok()?, 0, 0),
        "default-inet6" => ("::".parse().ok()?, 0, 0),
        _ => {
            let (a, l) = raw.split_once('/')?;
            let (ip, rd) = listeners::ip(a)?;
            (ip, rd, l.parse::<u8>().ok()?)
        }
    };
    if prefix > listeners::width(ip) {
        return None;
    }
    let via = if connected {
        value("vlan")?.to_owned()
    } else {
        let gateway = value("gw").filter(|s| *s != "none");
        let intf = value("interface").filter(|s| *s != "none");
        if gateway.is_some() == intf.is_some() || value("pool").is_some_and(|s| s != "none") {
            return None;
        }
        if let Some(g) = gateway {
            let (a, d) = listeners::ip(g)?;
            if d != rd || ip.is_ipv4() != a.is_ipv4() || a.is_unspecified() {
                return None;
            }
        }
        gateway.or(intf)?.to_owned()
    };
    Some(Route {
        ip,
        rd,
        prefix,
        name: o.name.clone(),
        via,
    })
}
fn lookup(routes: &[Route], addr: &str) -> Value {
    let Some((ip, rd)) = listeners::ip(addr) else {
        return json!({"status":"UNKNOWN_ADDRESS"});
    };
    let width = listeners::width(ip);
    let matching = routes
        .iter()
        .filter(|r| {
            r.rd == rd
                && ip.is_ipv4() == r.ip.is_ipv4()
                && listeners::network(listeners::bits(ip), width - r.prefix)
                    == listeners::network(listeners::bits(r.ip), width - r.prefix)
        })
        .collect::<Vec<_>>();
    let Some(prefix) = matching.iter().map(|r| r.prefix).max() else {
        return json!({"status":"NO_EXPORTED_ROUTE","domain":rd});
    };
    let best = matching
        .iter()
        .filter(|r| r.prefix == prefix)
        .collect::<Vec<_>>();
    if best.len() != 1 {
        return json!({"status":"AMBIGUOUS","prefix":prefix,"domain":rd,"choices":best.len()});
    }
    let winner = best[0];
    json!({"status":"MATCH","domain":rd,"prefix":prefix,"route":winner.name,"via":winner.via})
}
pub(crate) fn run(q: &Value) -> Value {
    let mut db = Db::new();
    for (key, source) in [("base", "baseline"), ("network", "network")] {
        let raw = get(q, key);
        if key == "network" && raw.is_empty() {
            continue;
        }
        let items = match parse(raw, source) {
            Ok(v) if !v.is_empty() => v,
            Err((l, m)) => return error(source, l, m),
            _ => return error(source, 0, "Empty configuration."),
        };
        for (k, o) in items {
            if db.insert(k, o).is_some() {
                return error(source, 0, "Duplicate object across files.");
            }
        }
    }
    let req = match Request::parse(get(q, "flow")) {
        Ok(v) => v,
        Err(m) => return error("flow", 0, m),
    };
    let mut down = Set::new();
    let fault = get(q, "down").trim();
    if !fault.is_empty() {
        for s in fault.split(',').map(str::trim) {
            if s.is_empty() || !down.insert(s) || down.len() > 128 {
                return error(
                    "down",
                    0,
                    "Use up to 128 distinct, comma-separated member names or the selected pool.",
                );
            }
        }
    }
    let t = trace(&db, &req);
    let pool = get(&t, "pool");
    let members = t["members"].as_array().unwrap();
    if t["member_count"].as_u64().unwrap_or(0) > 128 {
        return error("pool", 0, "Simulate a pool with up to 128 members.");
    }
    if down
        .iter()
        .any(|x| *x != pool && !members.iter().any(|m| m["member"] == *x))
    {
        return error(
            "down",
            0,
            "Outage name does not match this request's pool or members.",
        );
    }
    let mut result = assess(&db, &t, &down, false, &req);
    result["trace"] = t;
    result
}

// A scenario is attached to the already selected path, separately for each
// graph supplied by the verifier. A pre-change inventory (or restored graph)
// can legitimately have no listener for a newly created service.
pub(super) fn configured(db: &Db, t: &Value, names: &[String], q: &Request) -> Value {
    let pool = get(t, "pool");
    let members = t["members"].as_array().unwrap();
    let hold = |status: &str, reason: &str| {
        json!({
            "status":status, "pool":t["pool"], "eligible_before":null, "eligible_after":null,
            "members":[], "priority_before":null, "priority_after":null, "unsupported_routes":null,
            "reason":reason, "native_verified":false, "traffic_verified":false
        })
    };
    match get(t, "outcome") {
        "NO_MATCH" | "NO_POOL" => {
            return hold("NO_POOL", "No configured pool was selected in this state.")
        }
        "POOL" | "NO_CANDIDATES" | "EMPTY_POOL" if !pool.is_empty() => {}
        _ => {
            return hold(
                "UNRESOLVED",
                "Resolve the listener and its pool before simulating an outage.",
            )
        }
    }
    if members.len() > 128
        || t["member_count"].as_u64() != Some(members.len() as u64)
        || !matches!(get(&t["priority"], "status"), "MODELED" | "DISABLED")
    {
        return hold(
            "UNRESOLVED",
            "Resolve all member and priority settings. Simulate at most 128 members.",
        );
    }
    let down: Set<_> = names.iter().map(String::as_str).collect();
    if (down.contains(pool) && down.len() != 1)
        || down
            .iter()
            .any(|&n| n != pool && !members.iter().any(|m| m["member"] == n))
    {
        return hold(
            "UNRESOLVED",
            "Use only members of this request's selected pool or that pool alone.",
        );
    }
    if let Some(monitor) = db
        .get(&format!("ltm pool {pool}"))
        .and_then(|p| p.fields.get("monitor"))
    {
        // A reference can be checked without simulating the monitor itself.
        let resolved = monitor.val().is_some_and(|name| {
            matches!(name, "default" | "none")
                || checks::stock("ltm monitor", name)
                || (checks::absolute(name)
                    && ["http", "https", "tcp"]
                        .iter()
                        .filter(|kind| db.contains_key(&format!("ltm monitor {kind} {name}")))
                        .count()
                        == 1)
        });
        if !resolved {
            return hold("UNRESOLVED", "Resolve the selected pool's monitor reference or review compound monitor settings.");
        }
    }
    assess(db, t, &down, true, q)
}

// Looking up an address in its own route table is insufficient evidence
// for cross-family translation or crossing a listener's route domain.
fn same_scope(db: &Db, t: &Value, q: &Request) -> bool {
    if t["translate_address"] == false {
        return false;
    }
    if q.rd != 0 {
        let mut domains = db.values().filter(|o| {
            o.kind == "net route-domain"
                && val(o, "id").and_then(|s| s.parse::<u16>().ok()) == Some(q.rd)
        });
        if domains.next().is_none_or(|o| o.repeated) || domains.next().is_some() {
            return false;
        }
    }
    t["members"].as_array().is_some_and(|members| {
        members.iter().all(|m| {
            listeners::ip(get(m, "address"))
                .is_some_and(|(ip, rd)| ip.is_ipv4() == q.dst.is_ipv4() && rd == q.rd)
        })
    })
}

fn assess(db: &Db, t: &Value, down: &Set<&str>, configured: bool, q: &Request) -> Value {
    let pool = get(t, "pool");
    let members = t["members"].as_array().unwrap();
    let same_scope = same_scope(db, t, q);
    let mut routes = vec![];
    let mut unsupported = 0;
    for o in db
        .values()
        .filter(|o| matches!(o.kind.as_str(), "net route" | "net self"))
    {
        // Single-request scenarios may inspect up to three separate states.
        // Bound per-member route lookups and withhold incomplete inventories.
        match route(o) {
            Some(r)
                if !configured
                    || (routes.len() < 4096
                        && r.via.len() <= 512
                        && (o.kind != "net self"
                            || (checks::absolute(&r.via)
                                && db.contains_key(&format!("net vlan {}", r.via))))) =>
            {
                routes.push(r)
            }
            _ => unsupported += 1,
        }
    }
    let mut rows = vec![];
    let mut active = 0;
    let mut after = 0;
    let mut unresolved = false;
    let group = db.get(&format!("ltm pool {pool}")).is_some_and(|o| {
        o.repeated
            || val(o, "min-active-members").is_some_and(|v| v != "0")
            || o.fields.contains_key("min-up-members")
    });
    let mut remaining = members.clone();
    let priority = &t["priority"];
    let priority_after = if priority.is_null() {
        Value::Null
    } else {
        priority::activate(
            &mut remaining,
            priority["min_active_members"].as_u64().map(|n| n as u32),
            priority["reason"].as_str(),
            |name| down.contains(pool) || down.contains(name),
        )
    };
    for (m, surviving) in members.iter().zip(&remaining) {
        let name = get(m, "member");
        let off = m["admin_disabled"] == true;
        let failed = down.contains(pool) || down.contains(name);
        let path = lookup(&routes, get(m, "address"));
        if !off {
            active += 1;
            // The pre-outage set also needs a route to every candidate.
            if path["status"] != "MATCH" {
                unresolved = true
            }
            if !failed {
                after += 1;
            }
        }
        rows.push(json!({"member":name,"address":m["address"],"port":m["port"],"eligible_before":!off,"eligible_after":!off&&!failed,"failed":failed,"route":path,
            "priority_group":m["priority_group"],"priority_active_before":m["priority_active"],"priority_active_after":surviving["priority_active"]}))
    }
    if configured {
        let (status, reason) = if after == 0 {
            (
                "NO_CANDIDATES",
                "No administratively eligible members remain under this hypothetical outage.",
            )
        } else if !same_scope {
            (
                "UNRESOLVED",
                "Check address translation and route domains. The model requires member addresses in the listener's address family and known route domain.",
            )
        } else if unresolved || unsupported > 0 {
            (
                "UNRESOLVED",
                "Review missing, ambiguous or unsupported routes to candidates before and during the outage.",
            )
        } else if t["warnings"].as_array().is_some_and(|a| !a.is_empty())
            || priority_after["threshold_met"] == false
        {
            ("UNRESOLVED", "Review listener warnings and priority thresholds before relying on the candidate set.")
        } else {
            ("MODELED", "Configured candidates and routes only. No health, member selection or traffic was measured.")
        };
        let mut result = json!({"status":status,"reason":reason,"native_verified":false,"traffic_verified":false,
            "pool":pool,"eligible_before":active,"eligible_after":after,"members":rows,
            "unsupported_routes":unsupported,"priority_before":priority,"priority_after":priority_after});
        // A second static priority calculation describes an outage only.
        // Returning a member to service can involve an intermediate period
        // which cannot be reconstructed from a configuration or rollback.
        if !down.is_empty() && priority["status"] == "MODELED" && status != "UNRESOLVED" {
            result["recovery"] = json!({
                "status":"UNKNOWN","active_members":null,"convergence_seconds":null,
                "native_verified":false,"traffic_verified":false,
                "reason":"The two candidate sets assume healthy members before the outage and healthy survivors during it. The return to service, timing and actual traffic distribution are unknown."
            });
        }
        return result;
    }
    let unknown = t["warnings"].as_array().is_some_and(|a| !a.is_empty())
        || !same_scope
        || unsupported > 0
        || group
        || unresolved;
    let status = if after == 0
        && matches!(
            get(t, "outcome"),
            "POOL" | "NO_CANDIDATES" | "EMPTY_POOL" | "DISABLED" | "REJECT" | "NO_MATCH"
        ) {
        "FAIL"
    } else if after == 0 || unknown || after < active {
        "REVIEW"
    } else {
        "PASS"
    };
    json!({"operation":"resilience","status":status,"native_verified":false,"pool":pool,"eligible_before":active,"eligible_after":after,"members":rows,"unsupported_routes":unsupported,"priority_or_threshold_review":group,
 "priority_before":priority,"priority_after":priority_after,
 "scope":"New connection and configured candidates only. Priority groups assume healthy available members. Longest matching connected or static route in the same domain. Health, persistence, actual selection, dynamic routing and next-hop reachability are unknown."})
}
