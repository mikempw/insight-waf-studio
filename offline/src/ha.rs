// HA observations are configuration evidence. They never claim live ownership.
use super::*;
use lab::get;
#[derive(Default)]
struct Findings {
    count: usize,
    fail: bool,
    rows: Vec<Value>,
}
impl Findings {
    fn flag(&mut self, k: &str, code: &str, message: &str, bad: bool) {
        self.count += 1;
        self.fail |= bad;
        if self.rows.len() < 300 {
            self.rows.push(json!({"object":k,"code":code,"level":if bad{"FAIL"}else{"REVIEW"},"message":message}))
        }
    }
}
fn props<'a>(o: &Obj<'a>) -> (Fields<'a>, bool) {
    if let Some(f) = o.fields.get("<body>") {
        fields(&f.args, o.source)
    } else {
        (o.fields.clone(), o.repeated)
    }
}
fn attr<'a>(f: &Fields<'a>, key: &str) -> &'a str {
    f.get(key).and_then(Field::val).unwrap_or("")
}
fn names<'a>(f: &Fields<'a>, key: &str) -> Vec<&'a str> {
    checks::pairs(f.get(key).and_then(Field::list).unwrap_or_default())
        .map(|(n, _)| n.word)
        .collect()
}
fn local(n: &str) -> bool {
    matches!(
        n,
        "/Common/traffic-group-local-only" | "traffic-group-local-only" | "none"
    )
}
fn read<'a>(base: &'a str, net: &'a str) -> Result<Db<'a>, Value> {
    let mut db = parse(base, "baseline").map_err(|(l, m)| error("baseline", l, m))?;
    if !net.is_empty() {
        for (k, o) in parse(net, "network").map_err(|(l, m)| error("network", l, m))? {
            if db.insert(k, o).is_some() {
                return Err(error(
                    "network",
                    0,
                    "Duplicate declaration across input files.",
                ));
            }
        }
    }
    if db.is_empty() {
        return Err(error("baseline", 0, "Supply a configuration export."));
    }
    Ok(db)
}
fn analyze(db: &Db, f: &mut Findings) -> Value {
    let mut devices = Set::new();
    let mut ips = Set::new();
    let mut own = vec![];
    let mut groups = vec![];
    let mut eligible = Set::new();
    let mut membership = Map::new();
    for (key, o) in db.iter().filter(|(_, o)| o.kind == "cm device") {
        let (fields, dup) = props(o);
        if dup {
            f.flag(
                key,
                "HA_FIELDS",
                "Repeated device settings require review.",
                false,
            )
        }
        devices.insert(o.name.as_str());
        if attr(&fields, "self-device") == "true" {
            own.push(&o.name)
        }
        match listeners::ip(attr(&fields, "configsync-ip")) {
            Some(ip) if !ip.0.is_unspecified() => {
                if !ips.insert(ip) {
                    f.flag(
                        key,
                        "SYNC_DUPLICATE",
                        "Two declared devices share a ConfigSync address.",
                        true,
                    )
                }
            }
            _ => f.flag(
                key,
                "SYNC_ADDRESS",
                "No usable literal ConfigSync address was found.",
                false,
            ),
        }
    }
    if own.len() != 1 {
        f.flag(
            "cm device",
            "HA_SELF",
            "Expected one self-device per export.",
            own.len() > 1,
        )
    }
    for (key, o) in db.iter().filter(|(_, o)| o.kind == "cm device-group") {
        let (x, dup) = props(o);
        let kind = attr(&x, "type");
        let members = names(&x, "devices");
        let unique = members.iter().copied().collect::<Set<_>>();
        if dup || unique.len() != members.len() {
            f.flag(
                key,
                "GROUP_DUPLICATE",
                "Duplicate device or group setting.",
                true,
            )
        }
        if !matches!(kind, "sync-only" | "sync-failover") {
            f.flag(
                key,
                "GROUP_TYPE",
                "Group type is absent or unsupported.",
                false,
            )
        }
        for name in &unique {
            if !devices.contains(name) {
                f.flag(
                    key,
                    "DEVICE_MISSING",
                    "Referenced device is absent from this export.",
                    false,
                )
            }
            if kind == "sync-failover" {
                if membership.insert(*name, key).is_some() {
                    f.flag(
                        key,
                        "FAILOVER_MEMBERSHIP",
                        "A device appears in multiple failover groups.",
                        true,
                    )
                }
                if devices.contains(name) {
                    eligible.insert(*name);
                }
            }
        }
        if kind == "sync-failover" && unique.len() < 2 {
            f.flag(
                key,
                "NO_PEER",
                "Fewer than two distinct members in a failover group.",
                false,
            )
        }
        if kind == "sync-failover" && attr(&x, "network-failover") == "disabled" {
            f.flag(
                key,
                "NETWORK_FAILOVER",
                "Network failover is disabled. Confirm the failover mechanism.",
                false,
            )
        }
        groups.push(json!({"group":o.name,"type":kind,"devices":unique,"auto_sync":attr(&x,"auto-sync"),"network_failover":attr(&x,"network-failover")}))
    }
    if eligible.len() < 2 {
        f.flag(
            "cm device-group",
            "HA_INCOMPLETE",
            "A redundant failover pair cannot be confirmed from these files.",
            false,
        )
    }
    let mut owners: Map<String, Vec<String>> = Map::new();
    for (key, o) in db.iter().filter(|(_, o)| {
        matches!(
            o.kind.as_str(),
            "ltm virtual-address" | "net self" | "ltm snat-translation"
        )
    }) {
        let (x, _) = props(o);
        let tg = attr(&x, "traffic-group");
        if tg.is_empty() || local(tg) {
            continue;
        }
        if !db.contains_key(&format!("cm traffic-group {tg}")) {
            f.flag(
                key,
                "TRAFFIC_GROUP_MISSING",
                "Floating assignment refers to a group absent from the export.",
                false,
            )
        }
        owners.entry(tg.into()).or_default().push(key.clone());
    }
    let mut traffic = vec![];
    for (key, o) in db
        .iter()
        .filter(|(_, o)| o.kind == "cm traffic-group" && !local(&o.name))
    {
        let (x, dup) = props(o);
        let order = names(&x, "ha-order");
        let mut seen = Set::new();
        let mut cluster = Set::new();
        let method = attr(&x, "failover-method");
        if dup {
            f.flag(
                key,
                "TRAFFIC_FIELDS",
                "Repeated traffic-group attributes.",
                false,
            )
        }
        for name in &order {
            if !seen.insert(*name) {
                f.flag(
                    key,
                    "HA_ORDER_DUPLICATE",
                    "Repeated entry in the preferred device order.",
                    true,
                )
            }
            if !eligible.contains(name) {
                f.flag(
                    key,
                    "HA_ORDER_MEMBER",
                    "Preferred device lacks a declared failover membership.",
                    false,
                )
            }
            if let Some(group) = membership.get(name) {
                cluster.insert(*group);
            }
        }
        if cluster.len() > 1 {
            f.flag(
                key,
                "HA_SPLIT",
                "Preferred devices span multiple failover groups.",
                true,
            )
        }
        if method == "ha-score" {
            f.flag(
                key,
                "HA_SCORE",
                "Runtime health scores are unknown offline.",
                false,
            )
        } else if method != "ha-order" || seen.len() < 2 {
            f.flag(
                key,
                "HA_ORDER",
                "A complete preferred order could not be confirmed.",
                false,
            )
        }
        let resources = owners.remove(&o.name).unwrap_or_default();
        traffic.push(json!({"group":o.name,"method":method,"order":order,"auto_failback":attr(&x,"auto-failback"),"resources":resources,"preferred":if method=="ha-order"{order.first()}else{None}}))
    }
    if traffic.is_empty() {
        f.flag(
            "cm traffic-group",
            "HA_TRAFFIC_UNKNOWN",
            "No floating traffic group is declared.",
            false,
        )
    }
    json!({"devices":devices,"self":own.first(),"groups":groups,"traffic_groups":traffic})
}
fn shared(db: &Db) -> Value {
    let subset = db
        .iter()
        .filter(|(_, o)| {
            o.kind.starts_with("ltm ")
                || matches!(
                    o.kind.as_str(),
                    "asm policy" | "cm traffic-group" | "cm device-group" | "net self"
                )
        })
        .filter(|(_, o)| {
            if o.kind == "cm traffic-group" && local(&o.name) {
                return false;
            }
            if matches!(
                o.kind.as_str(),
                "net self" | "ltm virtual-address" | "ltm snat-translation"
            ) {
                let (x, _) = props(o);
                let tg = attr(&x, "traffic-group");
                if local(tg) || o.kind == "net self" && tg.is_empty() {
                    return false;
                }
            }
            true
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    lifecycle::snapshot(&subset)
}
pub(super) fn run(q: &Value) -> Value {
    let db = match read(get(q, "base"), get(q, "network")) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let mut f = Findings::default();
    let left = analyze(&db, &mut f);
    let mut right = Value::Null;
    let mut differences = vec![];
    let mut count = 0;
    if q.get("peer").is_some() {
        let peer = match read(get(q, "peer"), get(q, "peer_network")) {
            Ok(d) => d,
            Err(e) => return e,
        };
        let mut other = Findings::default();
        right = analyze(&peer, &mut other);
        for row in &mut other.rows {
            row["side"] = json!("peer")
        }
        f.count += other.count;
        f.fail |= other.fail;
        f.rows.extend(other.rows);
        if left["self"].is_string() && left["self"] == right["self"] {
            f.flag(
                "cm device",
                "SELF_SAME",
                "Both exports identify the same device.",
                true,
            )
        }
        for (one, two) in [(&left, &right), (&right, &left)] {
            if !one["groups"].as_array().unwrap().iter().any(|g| {
                g["type"] == "sync-failover"
                    && [&one["self"], &two["self"]]
                        .iter()
                        .all(|name| g["devices"].as_array().unwrap().contains(name))
            }) {
                f.flag(
                    "cm device-group",
                    "PEER_GROUP",
                    "Pair membership was not confirmed on both sides.",
                    false,
                );
                break;
            }
        }
        let l = shared(&db);
        let r = shared(&peer);
        let delta = lifecycle::delta(&l, &r);
        // Device declarations contain local-only fields such as self-device.
        // Compare only the normalized ConfigSync endpoint of a common identity.
        for (key, device) in db.iter().filter(|(_, o)| o.kind == "cm device") {
            let Some(other) = peer.get(key) else { continue };
            let endpoint = |o: &Obj| listeners::ip(attr(&props(o).0, "configsync-ip"));
            if endpoint(device) != endpoint(other) {
                f.flag(
                    key,
                    "SYNC_ADDRESS_DRIFT",
                    "The exports disagree on this device's ConfigSync address or route domain. Confirm both endpoints before syncing.",
                    false,
                );
                count += 1;
                if differences.len() < 200 {
                    differences.push(json!({"object":key,"difference":"CHANGED"}));
                }
            }
        }
        count += delta.len();
        for k in delta.iter().take(200 - differences.len()) {
            differences.push(json!({"object":k,"difference":if l[k].is_null(){"PEER_ONLY"}else if r[k].is_null(){"LOCAL_ONLY"}else{"CHANGED"}}))
        }
        if count > 0 {
            f.flag(
                "peer",
                "SYNC_DRIFT",
                "Shared-scope definitions differ. Inspect intended exclusions before any sync.",
                false,
            )
        }
    } else {
        f.flag(
            "peer",
            "PEER_UNKNOWN",
            "Supply a peer export for comparison.",
            false,
        )
    }
    json!({"operation":"ha","status":if f.fail{"FAIL"}else if f.count>0{"REVIEW"}else{"PASS"},"local":left,"peer":right,
 "sync_model":if q.get("peer").is_none(){"UNKNOWN"}else if count==0{"MATCHING_SELECTION"}else{"DIFFERENCES"},
 "difference_count":count,"differences":differences,"findings":f.rows,"finding_count":f.count,"native_verified":false,
 "scope":"Selected LTM, ASM, group, floating self declarations and common device ConfigSync endpoints only. Failover order describes preference. Runtime ownership, reachability, trust, actual sync state and health remain unknown."})
}
