//! Inspect the selected query listener independently for each transport.
//! A listener attachment does not link a query to a Wide IP or establish a
//! DNS response, a selected site, or the web path taken by a different client.
use super::*;

const DNS: &str = "/Common/dns";
const LIMIT: usize = 1024;

fn declared(db: &Db, name: &str) -> bool {
    name == DNS || (checks::absolute(name) && db.contains_key(&format!("ltm profile dns {name}")))
}

pub(super) fn profile_ok(db: &Db, name: &str, transport: &str) -> bool {
    // A name shared with a traffic or access profile is ambiguous. A
    // derived DNS profile may only inherit directly from the built-in one.
    if [name, transport, DNS]
        .iter()
        .any(|n| db.contains_key(&format!("apm profile access {n}")))
    {
        return false;
    }
    let mut found = name == DNS;
    for (i, (_, p)) in db
        .range("ltm profile ".to_owned()..)
        .take_while(|(k, _)| k.starts_with("ltm profile "))
        .enumerate()
    {
        if i >= LIMIT || p.name == transport || p.name == DNS {
            return false;
        }
        if p.name == name {
            if found
                || p.kind != "ltm profile dns"
                || p.repeated
                || checks::stock("ltm profile", name)
            {
                return false;
            }
            found = p.fields.get("<body>").is_some_and(
                |f| matches!(f.args.as_slice(), [k, v] if k.word=="defaults-from" && v.word==DNS),
            );
            if !found {
                return false;
            }
        }
    }
    found
}

fn simple(db: &Db, v: &Obj, q: &Request, name: &str) -> bool {
    let transport = match q.protocol.as_str() {
        "udp" => "/Common/udp",
        "tcp" => "/Common/tcp",
        _ => return false,
    };
    if q.port != 53
        || q.method.is_some()
        || !q.uri.is_empty()
        || !q.hostname.is_empty()
        || !val(v, "destination")
            .and_then(|d| checks::endpoint(d).ok())
            .is_some_and(|(host, port)| {
                port == 53
                    && host.strip_prefix("/Common/").and_then(listeners::ip) == Some((q.dst, q.rd))
            })
        || v.repeated
        || val(v, "ip-protocol") != Some(&q.protocol)
        || !v.fields.keys().all(|k| {
            matches!(
                *k,
                "destination"
                    | "ip-protocol"
                    | "profiles"
                    | "fw-enforced-policy"
                    | "fw-staged-policy"
            )
        })
    {
        return false;
    }
    let profiles = list(v, "profiles");
    matches!(profiles, [a,x,b,y] if x.group.as_deref()==Some(&[]) && y.group.as_deref()==Some(&[])
        && ((a.word==transport && b.word==name) || (a.word==name && b.word==transport)))
        && profile_ok(db, name, transport)
}

pub(super) fn attach(db: &Db, v: &Obj, q: &Request, r: &mut Value) {
    let profiles = list(v, "profiles");
    let mut attached = checks::pairs(profiles)
        .take(64)
        .filter_map(|(t, _)| declared(db, t.word).then_some(t.word));
    let first = attached.next();
    // Include incomplete query listeners in a GTM inventory, including
    // references to an undeclared DNS profile. Leave unrelated services alone.
    if first.is_none() && (q.port != 53 || v.fields.contains_key("pool")) {
        return;
    }
    let count = db
        .range("gtm wideip ".to_owned()..)
        .take_while(|(k, _)| k.starts_with("gtm wideip "))
        .take(LIMIT + 1)
        .count();
    if first.is_none() && count == 0 {
        return;
    }
    let profile = first.filter(|_| profiles.len() <= 64 && attached.next().is_none());
    let (status, reason) = match r["outcome"].as_str() {
        Some("AFM_DROP" | "AFM_REJECT") => (
            "BLOCKED",
            "The enforced firewall rule stops this resolver on this transport before DNS processing. Check the resolver source and test TCP and UDP separately.",
        ),
        Some("UNRESOLVED_FIREWALL") => (
            "UNRESOLVED",
            "Resolve the enforced firewall decision before evaluating this DNS path.",
        ),
        _ if count > LIMIT || !profile.is_some_and(|n| simple(db, v, q, n)) => (
            "UNRESOLVED",
            "Check the DNS profile and parent, matching transport and port 53. Use a simple listener without HTTP fields and at most 1,024 Wide IPs.",
        ),
        _ => (
            "CANDIDATE",
            "Configured DNS listener only. Wide IP declarations do not prove a DNS response or site health. Check both transports with the actual resolver source, then test the web client separately.",
        ),
    };
    r["dns"] = json!({"status":status,"transport":q.protocol,"profile":profile,
        "wide_ip_count":(count <= LIMIT).then_some(count),"reason":reason,
        "native_verified":false,"traffic_verified":false,"response_verified":false});
    warn(r, reason);
}
