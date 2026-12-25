#[path = "admin_flags.rs"]
mod admin_flags;
pub(crate) use admin_flags::modeled_admin_flag;
mod capacity;
pub(crate) use capacity::capacity_hold;
use crate::parser::*;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    net::IpAddr,
};
pub type Graph = Map<String, Set<String>>;
#[derive(Default)]
pub struct Results {
    pub(crate) modeled_merge: bool,
    pub(crate) access_hazard: Option<&'static str>,
    pub issues: Vec<Value>,
    pub total: usize,
    pub fail: bool,
    pub edges: Graph,
    pub ssl_profiles: Vec<Value>,
    pub(crate) evidence: Map<String, crate::coverage::Evidence>,
}
impl Results {
    pub(crate) fn issue(
        &mut self,
        k: &str,
        src: &str,
        line: usize,
        code: &str,
        msg: &str,
        fail: bool,
    ) {
        if !k.is_empty() {
            let ev = self.evidence.entry(k.to_owned()).or_default();
            if ev.source.is_empty() {
                ev.source = src.to_string();
                ev.line = line
            }
            ev.causes.insert(code.to_owned());
        }
        self.total += 1;
        self.fail |= fail;
        if self.issues.len() < 500 {
            let mut finding = json!({"level":if fail{"FAIL"}else{"REVIEW"},"object":k,"source":src,"line":line,"code":code,"message":msg});
            match code {
                "DNS_SITE_DATACENTER" | "DNS_SITE_MONITOR" | "DNS_SITE_SERVER" | "DNS_SITE_VIRTUAL" => {
                    let id = match code {
                        "DNS_SITE_DATACENTER" => "01070189",
                        "DNS_SITE_MONITOR" => "01070022",
                        _ => "01070226",
                    };
                    finding["f5_reference"] = json!({"message_id":id,"source":"17.5.1.6 VE missing-reference example"});
                    finding["remediation"] = json!("Load the referenced objects and verify the exact partition, server and virtual server names. An incomplete export can hide an existing dependency.");
                }
                "DUPLICATE_NODE_ADDRESS" => {
                    finding["f5_reference"] = json!({"message_id":"0107176c","source":"17.5.1.6 VE"});
                    finding["remediation"] = json!("Reuse the existing node for another pool or supply a distinct address in this route domain.");
                }
                "COOKIE_NAME_INVALID" => {
                    finding["f5_reference"] = json!({"message_id":"01070703","source":"17.5.1.6 VE hash cookie name example"});
                }
                "COOKIE_NAME_REQUIRED" | "COOKIE_MIRROR" if fail => {
                    let id = if code == "COOKIE_NAME_REQUIRED" { "01070345" } else { "01070632" };
                    finding["f5_reference"] = json!({"message_id":id,"source":"17.5.1.6 VE cookie persistence example"});
                }
                "PERSIST_TIMEOUT_ZERO" | "PERSIST_MASK_NONCONTIGUOUS" => {
                    let id = if code == "PERSIST_TIMEOUT_ZERO" { "01070695" } else { "01071329" };
                    finding["f5_reference"] = json!({"message_id":id,"source":"17.5.1.6 VE source-address persistence example"});
                }
                "FASTHTTP_SOURCE_PERSISTENCE" => {
                    finding["f5_reference"] = json!({"message_id":"01070650","source":"17.5.1.6 VE FastHTTP and source-address example"});
                    finding["remediation"] = json!("To keep source-address persistence use TCP and HTTP profiles. To keep FastHTTP remove persistence if the service allows it. Recheck the entire change and its rollback.");
                }
                "HTTPS_MONITOR_BATCH_RECOVERY" | "MONITOR_BATCH_RECOVERY" => {
                    finding["f5_reference"] = json!({"message_id":"01020036","source":"17.5.1.6 VE"});
                    finding["remediation"] = json!("Supply deletion as a separate rollback. Reuse an existing monitor only if its health settings match the service.");
                }
                "MONITOR_ZERO" => {
                    finding["remediation"] = json!("Review zero interval and timeout values before relying on monitor health. For the lab HTTPS monitor, interval 5 and timeout 16 passed merge validation. Test the resulting health transitions separately.")
                }
                "MONITOR_TIMING" => {
                    finding["remediation"] = json!("Check inherited and explicit monitor settings. Set the timeout longer than the interval and validate again. Both TMOS 17.5.1.6 VEs warned on HTTP, HTTPS and TCP examples with equal or shorter timeouts.")
                }
                "POOL_PRIORITY_CAPACITY" => {
                    finding["remediation"] = json!("Lower min-active-members to an attainable threshold or add eligible members. Validate priority group activation under partial outage.")
                }
                "RATE_MASK_SCOPE" => {
                    finding["remediation"] = json!("Check one mask at a time with a positive rate and object-source-destination mode. Use a width through 32 on the IPv4 test listener. Confirm source and destination grouping with actual traffic.")
                }
                "LISTENER_CONFLICT" => {
                    finding["f5_reference"] =
                        json!({"message_id":"01070333","document":"K000164107"})
                }
                "DESTINATION_HOST_BITS" => {
                    finding["f5_reference"] = json!({"message_id":"01070348","source":"17.5.1.6 VE"});
                    finding["remediation"] = json!("Use the network address for the selected mask or select a full host mask for this destination.");
                }
                "SNI_MISSING_DEFAULT" => {
                    finding["f5_reference"] =
                        json!({"message_id":"0107149c","document":"BIG-IP Log Messages Reference"})
                }
                "SNI_CLIENT_INHERITANCE" | "SSL_PROFILE_IDENTITY" | "SNI_SERVER_MISSING_DEFAULT" | "SNI_MULTIPLE_DEFAULTS" | "SNI_REQUIRE_DEFAULT"
                | "SNI_NAME_SYNTAX" | "SNI_DUPLICATE_NAME" if fail => {
                    let (id, remedy) = match code {
                        "SNI_CLIENT_INHERITANCE" => ("010717e2", "Move the Client SSL parent before both child declarations and rerun the same verification without changing the SNI settings."),
                        "SSL_PROFILE_IDENTITY" => ("01070293", "Use different names for client SSL and server SSL profiles, then update the corresponding listener references."),
                        "SNI_REQUIRE_DEFAULT" => ("0107150a", "Keep sni-require true only on the designated default. Override any conflicting inherited value on the other profiles."),
                        "SNI_NAME_SYNTAX" => ("0107149f", "Use a valid host name without a trailing dot. Limit wildcards to an entire leftmost label and recheck client-side uniqueness."),
                        "SNI_DUPLICATE_NAME" => ("0107149e", "Give client SSL profiles distinct effective names. Check inherited and missing names as well as case-insensitive duplicates."),
                        "SNI_SERVER_MISSING_DEFAULT" => ("0107180b", "Choose one default server SSL profile for the listener."),
                        _ => ("01071809", "Keep one SNI default per side. Explicitly override inherited defaults on other profiles."),
                    };
                    finding["f5_reference"] = json!({"message_id":id,"source":"17.5.1.6 VE SNI example"});
                    finding["remediation"] = json!(remedy);
                }
                "VERSION_SNI_GATEWAY" => finding["f5_reference"] = json!({"bug_id":"2199469"}),
                _ => {}
            }
            self.issues.push(finding)
        }
    }
}
pub(crate) fn absolute(s: &str) -> bool {
    s.starts_with('/')
        && s[1..].contains('/')
        && s.len() < 512
        && s[1..].split('/').all(|p| {
            !p.is_empty()
                && p != ".."
                && p != "."
                && p.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-:%".contains(&c))
        })
}
fn literal(s: &str) -> bool {
    let (ip, rd) = s.split_once('%').map_or((s, "0"), |(i, r)| (i, r));
    ip.parse::<IpAddr>().is_ok() && rd.parse::<u16>().is_ok()
}
pub(crate) fn endpoint(s: &str) -> Result<(&str, u16), (&'static str, &'static str, bool)> {
    let sep = if s.matches(':').count() > 1 { '.' } else { ':' };
    let Some((host, port)) = s.rsplit_once(sep) else {
        return Err(("ENDPOINT", "Expected a host and service port.", false));
    };
    if host.is_empty() {
        return Err(("ENDPOINT", "Missing endpoint host.", true));
    }
    let p = match port {
        "any" => 0,
        "http" => 80,
        "https" => 443,
        _ if !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit()) => port
            .parse::<u16>()
            .map_err(|_| ("PORT", "Numeric port must be in 0..65535.", true))?,
        _ => {
            return Err((
                "SERVICE",
                "Unknown or absent service name. Use a numeric port.",
                false,
            ))
        }
    };
    Ok((host, p))
}
pub(crate) fn pairs<'s, 'a>(
    items: &'s [Tok<'a>],
) -> impl Iterator<Item = (&'s Tok<'a>, Option<&'s [Tok<'a>]>)> {
    let mut it = items.iter().peekable();
    std::iter::from_fn(move || {
        let t = it.next()?;
        let nested = if it.peek().is_some_and(|n| n.group.is_some()) {
            it.next()?.group.as_deref()
        } else {
            None
        };
        Some((t, nested))
    })
}
// Keep settings separate from cookie values. Only emit an unambiguous
// configured name and canonical unsigned numeric fields in a trace.
pub(crate) fn cookie_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 63 && s != "none"
        && (s.as_bytes()[0].is_ascii_alphanumeric() || s.starts_with('_'))
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
// Canonical decimal only. Both VEs accepted 65535 and rejected 65536,
// but 000 and 0008 did not share a result. Do not normalize leading zeroes.
pub(crate) fn cookie_hash_number(s: &str) -> Option<u32> {
    s.parse::<u16>().ok().filter(|n| n.to_string() == s).map(u32::from)
}

// Shared by the configuration and flow checks. A literal IP address
// alone does not establish a supported IPv4 persistence mask.
pub(crate) fn source_mask(input: &str) -> Option<std::net::Ipv4Addr> {
    let mask = input.parse::<std::net::Ipv4Addr>().ok()?;
    let bits = u32::from(mask);
    (bits != 0 && bits.leading_ones() == bits.count_ones()).then_some(mask)
}

pub(crate) fn source_timeout(input: &str) -> Option<u32> {
    input.parse::<u32>().ok().filter(|n| *n > 0 && n.to_string() == input)
}

// Some stock names are known only as primary attachments in a qualified
// listener. Protect their identity without making them universal fallbacks.
pub(crate) fn reserved_persistence(name: &str) -> bool {
    stock("ltm persistence", name) || matches!(name,
        "/Common/ssl" | "/Common/dest_addr" | "/Common/hash" | "/Common/universal")
}

// Both paired VEs accepted two identical cookie defaults with HTTP.
// Validation-only did not establish stored multiplicity.
pub(crate) fn duplicate_cookie(o: &Obj, entries: &[Tok]) -> bool {
    let [a, first, b, second] = entries else { return false };
    if a.word != "/Common/cookie" || a != b || first != second
        || !matches!(first.group.as_deref(), Some([k, v]) if k.word == "default" && v.word == "yes")
        || val(o, "ip-protocol") != Some("tcp")
    {
        return false;
    }
    let profiles = o.fields.get("profiles").and_then(Field::list).unwrap_or_default();
    ["/Common/tcp", "/Common/http"].iter().all(|name|
        pairs(profiles).any(|(p,opts)| p.word == *name && opts == Some(&[])))
}

// Paired controls on 17.5.1.6 used one explicit FastHTTP context and one
// default cookie. FastHTTP cannot substitute for HTTP in other checks.
pub(crate) fn fast_cookie(o: &Obj) -> bool {
    let entry = |key: &str, profile: &str, option: &str, value: &str| {
        matches!(o.fields.get(key).and_then(Field::list), Some([name, settings])
            if name.word == profile && matches!(settings.group.as_deref(),
                Some([k, v]) if k.word == option && v.word == value))
    };
    val(o, "ip-protocol") == Some("tcp")
        && entry("profiles", "/Common/fasthttp", "context", "all")
        && entry("persist", "/Common/cookie", "default", "yes")
}

fn fast_http(o: &Obj) -> Option<(&'static str, &'static str)> {
    let profiles = o.fields.get("profiles")?.list()?;
    let persist = o.fields.get("persist").and_then(Field::list).unwrap_or_default();
    let proto = val(o, "ip-protocol")?;
    let fallback = val(o, "fallback-persistence");
    let single = pairs(profiles).count() == 1;
    let all = pairs(profiles).all(|(_, opts)| {
        matches!(opts, Some([k, v]) if k.word == "context" && v.word == "all")
    });
    if proto == "tcp" && (single || pairs(profiles).count() == 2) && pairs(profiles).all(|(p, opts)| {
        p.word == "/Common/fasthttp" &&
        matches!(opts, Some([k,v]) if k.word == "context" && matches!(v.word, "clientside" | "serverside"))
    }) {
        return Some(("FASTHTTP_CONTEXT",
            "Use context all for the FastHTTP profile. The one-sided and split declarations were rejected (01070288)."));
    }
    if fallback == Some("/Common/source_addr") && fast_cookie(o) {
        return Some(("FASTHTTP_FALLBACK",
            "Remove the source-address fallback from FastHTTP with cookie persistence (01070397), or use TCP and HTTP to keep that fallback."));
    }
    if !all || !persist.is_empty() || fallback.is_some() {
        return None;
    }
    if single && proto == "udp" {
        return Some(("FASTHTTP_PROTOCOL",
            "FastHTTP on a UDP virtual server failed validation (01070096). Use TCP for FastHTTP or a UDP profile for UDP."));
    }
    if pairs(profiles).count() == 2 && pairs(profiles).any(|(p,_)| {
        matches!((proto, p.word), ("tcp", "/Common/tcp" | "/Common/http") | ("udp", "/Common/udp"))
    }) {
        return Some(("FASTHTTP_CONFLICT",
            "FastHTTP conflicts with the additional protocol profile (01070734). Use FastHTTP alone on TCP, or remove FastHTTP and select compatible profiles."));
    }
    None
}

pub(crate) fn stock(kind: &str, name: &str) -> bool {
    let Some(x) = name.strip_prefix("/Common/") else {
        return false;
    };
    match kind {
        "ltm persistence" => matches!(x, "cookie" | "source_addr"),
        "ltm profile" => matches!(
            x,
            "tcp"
                | "udp"
                | "http"
                | "http2"
                | "fastL4"
                | "clientssl"
                | "serverssl"
                | "oneconnect"
                | "httpcompression"
                | "websecurity"
                | "stream"
                | "tcp-lan-optimized"
                | "tcp-wan-optimized"
                | "f5-tcp-progressive"
                | "f5-tcp-mobile"
                | "f5-tcp-lan"
                | "f5-tcp-wan"
        ),
        "ltm monitor" => matches!(
            x,
            "tcp" | "http" | "https" | "gateway_icmp" | "tcp_half_open" | "udp" | "icmp" | "inband"
        ),
        _ => false,
    }
}
// Only classify unambiguous negative or overflowing decimal values.
// Other representations retain the unsupported-field review.
fn invalid_unsigned_limit(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits.parse::<u32>().is_err() || (s.starts_with('-') && digits.bytes().any(|b| b != b'0')))
}

// Only these typed scalars can enter a pool edit preview or a generated
// inverse. Never propagate arbitrary values from an untrusted baseline.
pub(crate) fn pool_control(field: &str) -> bool {
    matches!(
        field,
        "queue-on-connection-limit"
            | "queue-depth-limit"
            | "queue-time-limit"
            | "slow-ramp-time"
            | "reselect-tries"
            | "service-down-action"
    )
}
pub(crate) fn control_value(kind: &str, field: &str, value: &str) -> bool {
    if field == "service-down-immediate-action" {
        return kind == "ltm virtual" && matches!(value, "none" | "drop" | "reset");
    }
    kind == "ltm pool"
        && match field {
            "queue-on-connection-limit" => matches!(value, "enabled" | "disabled"),
            "service-down-action" => matches!(value, "none" | "drop" | "reset" | "reselect"),
            "queue-depth-limit" | "queue-time-limit" | "slow-ramp-time" | "reselect-tries" => {
                value.bytes().all(|b| b.is_ascii_digit())
                    && value
                        .parse::<u32>()
                        .is_ok_and(|n| field != "reselect-tries" || n <= u16::MAX as u32)
            }
            _ => false,
        }
}

// A listener cap cannot satisfy this pool prerequisite. Every member and
// its own node are separate possible sources of a positive limit.
pub(crate) fn queue_has_limit(pool: &Obj, state: &Db) -> bool {
    queue_has_limit_except(pool, state, "")
}
pub(crate) fn queue_has_limit_except(pool: &Obj, state: &Db, except: &str) -> bool {
    let positive = |value: &Field| {
        value.val().is_some_and(|s| {
            s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u32>().is_ok_and(|n| n > 0)
        })
    };
    let members = pool
        .fields
        .get("members")
        .and_then(Field::list)
        .unwrap_or_default();
    pairs(members).any(|(endpoint_token, body)| {
        let (options, repeated) = fields(body.unwrap_or_default(), pool.source);
        if !repeated && options.get("connection-limit").is_some_and(positive) {
            return true;
        }
        let Ok((name, _)) = endpoint(endpoint_token.word) else {
            return false;
        };
        name != except && state.get(&format!("ltm node {name}")).is_some_and(|node| {
            !node.repeated && node.fields.get("connection-limit").is_some_and(positive)
        })
    })
}
pub(crate) fn queue_enabled(pool: &Obj) -> bool {
    pool.kind == "ltm pool" && val(pool, "queue-on-connection-limit")==Some("enabled")
}
pub(crate) fn removing_node_limit(before:&Obj,after:&Obj)->bool {
    before.kind=="ltm node" && val(before,"connection-limit")
        .and_then(|s|s.parse::<u32>().ok()).is_some_and(|n|n>0)
        && val(after,"connection-limit").and_then(|s|s.parse::<u32>().ok())==Some(0)
}
pub(crate) const QUEUE_LIMIT_MESSAGE: &str = "Set a positive connection limit on at least one member or its node before enabling queuing. A virtual server limit alone does not qualify (0107006b).";

// The HTTP control was observed with a TCP listener, an explicit pool,
// and both stock profiles in the default (both sides) context.
pub(crate) fn simple_http_listener(o: &Obj) -> bool {
    if val(o, "ip-protocol") != Some("tcp") || !val(o, "pool").is_some_and(absolute) {
        return false;
    }
    let Some(items) = o.fields.get("profiles").and_then(Field::list) else {
        return false;
    };
    let (mut http, mut tcp) = (false, false);
    for (p, context) in pairs(items) {
        if !context.is_some_and(|args| {
            args.is_empty()
                || matches!(args,[key,value] if key.word=="context" && value.word=="all")
        }) {
            return false;
        }
        match p.word {
            "/Common/http" if !http => http = true,
            "/Common/tcp" if !tcp => tcp = true,
            _ => return false,
        }
    }
    http && tcp
}

fn unmodeled_member(f: &Fields, monitor_supported: bool, reported: bool) -> bool {
    f.iter().any(|(k, v)| match (*k, v.val()) {
        ("monitor", _) if monitor_supported => false,
        ("address" | "description", Some(_)) => false,
        (
            "session",
            Some("user-enabled" | "user-disabled" | "monitor-enabled" | "monitor-disabled"),
        ) => false,
        ("state", Some("user-up" | "user-down" | "up" | "down")) => false,
        ("state", Some("checking" | "unchecked" | "disabled")) if reported => false,
        ("connection-limit" | "priority-group" | "ratio", Some(n)) => n.parse::<u32>().is_err(),
        _ => true,
    })
}

// Pool, pool-member and node monitor expressions have common syntax. Collect
// every reference (even optional checks) for graph impact and removal checks.
fn monitor_refs<'a>(
    f: &Field<'a>,
    known: bool,
    submitted: bool,
    refs: &mut Vec<(&'static str, &'a str, usize)>,
    mut issue: impl FnMut(&str, &str, bool),
) {
    if f.args.is_empty() {
        issue("MONITOR", "Missing monitor expression.", true);
    } else if f.args[0].word == "min" {
        let [_, count, group] = f.args.as_slice() else {
            issue(
                "MONITOR_EXPR",
                "Malformed minimum monitor expression.",
                true,
            );
            return;
        };
        let list = group.group.as_deref().unwrap_or_default();
        if known {
            match f.monitor_syntax {
                Some(MonitorSyntax::Bare) => issue("MONITOR_EXPR",
                    "Use min N of { /Common/http /Common/tcp }. The minimum needs the of keyword.", true),
                Some(MonitorSyntax::Conjunction) if submitted => issue("MONITOR_EXPR",
                    "Separate monitor names with spaces inside a minimum list. The 17.5.1.6 configuration loader treated and as an unknown monitor (01070022).", true),
                _ => {}
            }
        }
        let n = count.word.parse::<usize>().unwrap_or(0);
        if n == 0 || n > list.len() {
            issue(
                "MONITOR_QUORUM",
                "Monitor minimum must be between one and the number listed.",
                true,
            );
        }
        for t in list {
            refs.push(("ltm monitor", t.word, t.line));
        }
    } else {
        for (index, t) in f.args.iter().enumerate() {
            if index % 2 == 1 {
                if t.word != "and" {
                    issue("MONITOR_EXPR", "Expected and between monitor names.", true);
                }
            } else if !matches!(t.word, "none" | "default") {
                refs.push(("ltm monitor", t.word, t.line));
            } else if f.args.len() > 1 {
                issue("MONITOR_EXPR", "Review compound defaults.", false);
            }
        }
        if f.args.len() % 2 == 0 {
            issue("MONITOR_EXPR", "Missing monitor after and.", true);
        }
    }
}

fn node_endpoint(address: &str) -> Option<(IpAddr, u16)> {
    let (ip, domain) = address.split_once('%').unwrap_or((address, "0"));
    Some((ip.parse().ok()?, domain.parse().ok()?))
}
fn val<'a>(o: &Obj<'a>, k: &str) -> Option<&'a str> {
    o.fields.get(k)?.val()
}
pub fn check(state: &Db, changed: &Set<String>, removed: &Set<String>, all: bool, release: Option<[u32; 4]>) -> Results {
    check_with_attachments(state, changed, removed, all, release, None)
}

// A command-local check inspects only the edited object. Its firewall and SNAT
// references must still resolve against the graph at that step, including
// dependencies that remain unchanged during a manual rollback.
pub(crate) fn check_with_attachments(
    state: &Db,
    changed: &Set<String>,
    removed: &Set<String>,
    all: bool,
    release: Option<[u32; 4]>,
    staging: Option<&Db>,
) -> Results {
    check_inner(state, changed, removed, all, release, staging, MergeScope::default())
}

#[derive(Default)]
struct MergeScope {
    original: bool,
    sites: bool,
    access: Option<crate::apm_listener::Service>,
    firewall: bool,
}

// Keep the supplemental model confined to new objects on the exact
// inventory. A candidate replacing an existing object must not borrow it.
pub(crate) fn combined_access(base: &Db, state: &Db, release: Option<[u32; 4]>) -> bool {
    access_service(base, state, release).is_some()
}

pub(crate) fn access_service(base: &Db, state: &Db, release: Option<[u32; 4]>) -> Option<crate::apm_listener::Service> {
    if base.contains_key("sys provision afm") || base.contains_key("sys provision gtm") {
        return crate::apm_listener::supplemental(base, state, release);
    }
    (release == Some([17, 5, 1, 6])
        && base.len() == 4
        && ["sys global-settings", "sys provision apm", "sys provision asm", "sys provision ltm"]
            .iter().all(|key| base.contains_key(*key)
                && state.get(*key).is_some_and(|o| o.source == "baseline"))
    ).then(|| crate::apm_listener::service(state, release))?
}

// File loader evidence must not qualify TMSH edits, restore scripts,
// replacement files or services superimposed on a populated export.
pub(crate) fn check_merge(
    base: &Db,
    state: &Db,
    changed: &Set<String>,
    removed: &Set<String>,
    all: bool,
    release: Option<[u32; 4]>,
) -> Results {
    let scope = if removed.is_empty() {
        MergeScope {
            original: base.len() == 3 && crate::dns::modeled_lab(base)
                || crate::asm_recovery::historical_merge(base, state, release),
            sites: crate::dns::supplemental_merge(base, state, release),
            access: access_service(base, state, release),
            firewall: crate::firewall::service_merge(base, state, release),
        }
    } else {
        MergeScope::default()
    };
    let mut result = check_inner(state, changed, removed, all, release, None, scope);
    // Detached declarations do not establish the service-to-policy binding.
    if release == Some([17,5,1,6]) && removed.is_empty()
        && base.contains_key("sys provision apm")
        && (base.contains_key("sys provision afm") || base.contains_key("sys provision gtm"))
        && ["apm profile access", "ltm pool", "ltm profile server-ssl"].iter()
            .all(|kind| state.values().any(|o| o.source == "candidate" && o.kind == *kind))
        && state.values().any(|o| o.source == "candidate"
            && matches!(o.kind.as_str(),"gtm wideip a" | "security firewall policy"))
        && !state.values().any(|o| o.kind == "ltm virtual" && o.source == "candidate"
            && o.fields.get("profiles").and_then(Field::list).is_some_and(|profiles|
                profiles.iter().any(|p| state.get(&format!("apm profile access {}", p.word))
                    .is_some_and(|a| a.source == "candidate"))))
    {
        result.issue("", "candidate", 0, "ACCESS_LISTENER_MISSING",
            "No new virtual server uses the proposed access profile. Verify the listener and its access policy attachment.", false);
    }
    result
}

fn check_inner(
    state: &Db,
    changed: &Set<String>,
    removed: &Set<String>,
    all: bool,
    release: Option<[u32; 4]>,
    staging: Option<&Db>,
    scope: MergeScope,
) -> Results {
    let merge = scope.original;
    let access = scope.access.is_some();
    let access_hazard = scope.access.as_ref().and_then(|s| s.hazard).map(|(code, _)| code);
    let snat_hold = |code| access_hazard == Some(code)
        || merge && crate::snat_recovery::modeled(state, release, code);
    let firewall = scope.firewall || crate::firewall::service_risk(state, release).is_none();
    let reported = merge && release == Some([17, 5, 1, 6]) && modeled_admin_flag(state);
    let capacity = if merge && release == Some([17, 5, 1, 6]) {
        capacity_hold(state)
    } else {
        None
    };
    let attachments = staging.unwrap_or(state);
    let mut r = Results {
        modeled_merge: merge,
        access_hazard,
        issues: vec![],
        total: 0,
        fail: false,
        edges: Map::new(),
        ssl_profiles: vec![],
        evidence: Default::default(),
    };
    let mut lookup = Map::new();
    let mut ambiguous_monitors = Set::new();
    let removed_types: Set<String> = removed
        .iter()
        .filter_map(|s| {
            for prefix in ["ltm profile ", "ltm monitor ", "ltm persistence "] {
                if s.starts_with(prefix) {
                    return s.rsplit_once(' ').map(|(_, n)| format!("{prefix}{n}"));
                }
            }
            None
        })
        .collect();
    let mut nodes = Map::<String, String>::new();
    let mut addresses = Map::new();
    crate::provisioning::check(state, changed, all, &mut r);
    crate::listeners::check(&mut r, state, changed, all, release, merge);
    crate::apm_recovery::check(&mut r, state, changed, removed, all, release, access);
    crate::dns::check(&mut r, state, changed, removed, all, release, scope.sites);
    for (k, o) in state {
        for prefix in ["ltm profile", "ltm monitor", "ltm persistence"] {
            if o.kind.starts_with(&format!("{prefix} ")) {
                let prior = lookup.insert(format!("{prefix} {}", o.name), k.as_str());
                if prefix == "ltm monitor" && release == Some([17, 5, 1, 6])
                    && (prior.is_some() || stock(prefix, &o.name)) {
                    ambiguous_monitors.insert(o.name.as_str());
                    if all || changed.contains(k) || prior.is_some_and(|other| changed.contains(other)) {
                        r.issue(k, o.source, o.line, "MONITOR_AMBIGUOUS",
                            "Give each monitor a distinct name that does not overlap a built-in. The resolved type and recovery target are uncertain.", false);
                    }
                }
            }
        }
        if o.kind == "ltm node" {
            if let Some(a) = val(o, "address") {
                nodes.insert(o.name.clone(), a.into());
                let (ip, rd) = a.split_once('%').unwrap_or((a, "0"));
                if let (Ok(ip), Ok(rd)) = (ip.parse::<IpAddr>(), rd.parse::<u16>()) {
                    // Unqualified addresses outside Common can inherit a different
                    // route domain. Do not infer a shared default across partitions.
                    let scope = o.name.trim_start_matches('/').split('/').next();
                    if let Some((prior, previous)) = addresses.insert((scope, ip, rd), (k, o)) {
                        if all || changed.contains(prior) || changed.contains(k) {
                            let (key, at) = if changed.contains(prior) && !changed.contains(k) {
                                (prior, previous)
                            } else {
                                (k, o)
                            };
                            r.issue(key, at.source, at.line, "DUPLICATE_NODE_ADDRESS",
                                "Two LTM nodes share an address. Reuse the existing node or assign a distinct address.", true);
                        }
                    }
                }
            }
        }
    }
    for o in state.values().filter(|x| x.kind == "ltm pool") {
        if let Some(list) = o.fields.get("members").and_then(Field::list) {
            for (t, b) in pairs(list) {
                if let Ok((n, _)) = endpoint(t.word) {
                    let (options, _) = fields(b.unwrap_or_default(), o.source);
                    if let Some(a) = options.get("address").and_then(Field::val) {
                        nodes.entry(n.into()).or_insert_with(|| a.to_string());
                    }
                }
            }
        }
    }
    for (k, o) in state {
        let active = all || changed.contains(k);
        let virtual_ = o.kind == "ltm virtual";
        let pool = o.kind == "ltm pool";
        let node = o.kind == "ltm node";
        macro_rules! issue {
            ($f:expr,$code:expr,$msg:expr,$bad:expr) => {
                if active {
                    r.issue(k, $f.source, $f.line, $code, $msg, $bad)
                }
            };
        }
        if !(virtual_ || pool || node) {
            if o.platform_change.is_some() || crate::extended::structured(&o.kind) || o.kind == "ltm rule" || crate::dns::supported(&o.kind, release)
                || crate::dns::site_rank(o, state, release).is_some()
                || firewall && crate::firewall::supported(o, state, release)
                || (merge && o.kind == "net dns-resolver"
                    && crate::http_options::explicit_resolver(state, release) == Some(k.as_str()))
                || crate::extra_recovery::supported(o, state, release)
                || crate::isolated_recovery::supported(o, state, release)
                || (merge || access) && crate::apm_recovery::deny_rank(o,state,release).is_some()
                || crate::apm_recovery::supported(o, state, release) {
                continue;
            }
            if active {
                r.issue(
                    k,
                    o.source,
                    o.line,
                    "OPAQUE",
                    if crate::firewall::namespace_hold(&o.kind, state, release) {
                        "AFM provisioning is unconfirmed. A merge can pass even when TMSH cannot read or remove this object. Check AFM provisioning and object visibility on the target, then verify rollback."
                    } else {
                        "Object is indexed only. Its body requires separate validation."
                    },
                    false,
                )
            }
            continue;
        }
        if !absolute(&o.name) {
            issue!(o, "NAME", "Use a fully qualified /Partition/name.", false)
        }
        if o.repeated {
            issue!(
                o,
                "FIELD_REPEAT",
                "Repeated field or unsupported block syntax.",
                false
            )
        }
        if node && release == Some([17, 5, 1, 6])
            && (o.fields.contains_key("enabled") || o.fields.contains_key("disabled"))
            && (o.fields.contains_key("session") || o.fields.contains_key("state"))
        {
            issue!(o, "NODE_ADMINISTRATION",
                "Separate the node's session and state from ambiguous enable or disable flags. Verify the explicit user settings.",
                false)
        }
        if node && !o.fields.contains_key("address") {
            issue!(
                o,
                "NODE_ADDRESS",
                "No literal address available. Check FQDN or inherited settings.",
                false
            )
        }
        if virtual_ {
            let modes = ["ip-forward", "l2-forward", "dhcp-relay", "reject"];
            if modes.iter().filter(|m| o.fields.contains_key(**m)).count() > 1 {
                issue!(
                    o,
                    "VIRTUAL_MODES",
                    "Conflicting virtual modes. Choose only one forwarding, relay or reject mode.",
                    true
                )
            }
            if o.fields.contains_key("enabled") && o.fields.contains_key("disabled") {
                issue!(o, "STATE", "Both enabled and disabled were supplied.", true)
            }
            if !o.fields.contains_key("destination") {
                issue!(
                    o,
                    "DESTINATION",
                    "No destination available. Confirm the virtual and its defaults.",
                    false
                )
            }
        }
        for (&key, f) in &o.fields {
            let edited = all || matches!(f.source, "candidate" | "rollback");
            let v = f.val().unwrap_or("");
            let mut refs: Vec<(&str, &str, usize)> = vec![];
            match key {
                "description" if f.val().is_some() => {}
                // Both lab profiles accepted these explicit administrative
                // overrides on static nodes, including with enabled children.
                // Other runtime and inherited states stay under review.
                "session" | "state"
                    if node && release == Some([17, 5, 1, 6])
                        && val(o, "address").is_some_and(literal)
                        && matches!((key, v), ("session", "user-disabled" | "user-enabled")
                            | ("state", "user-down" | "user-up")) => {}
                "session" | "state" if node && reported => {}
                "session" if node && release == Some([17, 5, 1, 6])
                    && f.source == "candidate" && v == "disabled" => {
                    issue!(f, "ADMIN_SESSION", "Use session user-disabled to exclude new sessions on a node.", true)
                }
                "address" if node => {
                    if !literal(v) {
                        issue!(
                            f,
                            "ADDRESS",
                            "Expected a literal IPv4 or IPv6 node address.",
                            !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                        )
                    }
                    let name = o.name.rsplit('/').next().unwrap();
                    if literal(name) && name != v {
                        issue!(
                            f,
                            "ADDRESS_CONFLICT",
                            "Node name and address disagree.",
                            false
                        )
                    }
                }
                "members" if pool && v == "none" => {}
                "members" if pool && f.list().is_some() => {
                    let mut seen = Set::new();
                    for (t, body) in pairs(f.list().unwrap()) {
                        match endpoint(t.word) {
                            Err((c, m, b)) => {
                                issue!(f, c, m, b)
                            }
                            Ok((name, port)) => {
                                if !seen.insert((name, port)) {
                                    issue!(
                                        f,
                                        "DUPLICATE_MEMBER",
                                        "Duplicate node and service port in pool.",
                                        true
                                    )
                                }
                                let (options, repeated) = fields(body.unwrap_or_default(), f.source);
                                let address = options.get("address").and_then(Field::val).map(String::from);
                                let known = release == Some([17, 5, 1, 6]);
                                let extra = edited && (repeated || unmodeled_member(&options, known, reported));
                                if known && f.source == "candidate" && options.get("session").and_then(Field::val) == Some("disabled") {
                                    issue!(f, "ADMIN_SESSION", "Use session user-disabled to exclude new sessions on a pool member.", true)
                                }
                                if let Some(m) = options.get("monitor") {
                                    monitor_refs(m, known, true, &mut refs, |code, message, fail| {
                                        issue!(m, code, message, fail)
                                    });
                                }
                                if edited {
                                    if release == Some([17, 5, 1, 6]) && options
                                        .get("connection-limit").and_then(Field::val)
                                        .is_some_and(invalid_unsigned_limit) {
                                        issue!(f, "MEMBER_CONNECTION_LIMIT", "Use a member connection limit from 0 through 4294967295. Weighted least connections requires a positive limit on the selected level.", true)
                                    }
                                    for key in ["priority-group", "ratio"] {
                                        if options.get(key).is_some_and(|arg| {
                                            !arg.val().is_some_and(|x| x.parse::<u32>().is_ok())
                                        }) {
                                            issue!(f,"MEMBER_NUMBER","Member priority group and ratio must be nonnegative integers.",true)
                                        }
                                    }
                                }
                                if extra || body.is_none() {
                                    issue!(
                                        f,
                                        "MEMBER_FIELDS",
                                        "Review member settings outside the supported fields or values.",
                                        false
                                    )
                                }
                                if !absolute(name) {
                                    issue!(f, "MEMBER_PATH", "Use a full member path.", false)
                                }
                                let ip = name.rsplit('/').next().unwrap();
                                if let Some(a) = &address {
                                    if !literal(a) {
                                        issue!(
                                            f,
                                            "MEMBER_ADDRESS",
                                            "Member address requires a valid IP literal.",
                                            true
                                        )
                                    }
                                    // Only compare a canonical address within the same
                                    // route domain. An inline member can create a new node.
                                    let known = release == Some([17, 5, 1, 6])
                                        && name.starts_with("/Common/");
                                    let dep = format!("ltm node {name}");
                                    let target = node_endpoint(a);
                                    let conflict = |other: &str| other != a
                                        && (target.is_none() || node_endpoint(other) != target);
                                    if nodes.get(name).is_some_and(|n| conflict(n))
                                        || (literal(ip) && conflict(ip))
                                    {
                                        if active || changed.contains(&dep) {
                                            let confirmed = known && edited && target.is_some() && state.get(&dep)
                                                .and_then(|node| val(node, "address"))
                                                .and_then(node_endpoint).is_some();
                                            r.issue(
                                                k, f.source, t.line, "ADDRESS_CONFLICT",
                                                "Member and node addresses disagree. Reuse the declared node address.",
                                                confirmed,
                                            )
                                        }
                                    } else if known && edited && !state.contains_key(&dep) {
                                        if let Some((prior, _)) = target.and_then(|(ip, rd)|
                                            addresses.get(&(Some("Common"), ip, rd)))
                                        {
                                            if active || changed.contains(*prior) {
                                                r.issue(k, f.source, t.line, "POOL_MEMBER_DUPLICATE",
                                                    "This address already belongs to another node. Use its name in the pool or assign a distinct address.", true);
                                            }
                                        }
                                    }
                                }
                                let dep = format!("ltm node {name}");
                                if state.contains_key(&dep)
                                    || removed.contains(&dep)
                                    || (!nodes.contains_key(name) && !literal(ip))
                                {
                                    refs.push(("ltm node", name, t.line))
                                }
                            }
                        }
                    }
                }
                "monitor" if pool || node => {
                    monitor_refs(f, release == Some([17, 5, 1, 6]), staging.is_none(), &mut refs, |code, message, fail| {
                        issue!(f, code, message, fail)
                    });
                }
                "pool" | "last-hop-pool" if virtual_ && v == "none" => {}
                "pool" | "last-hop-pool" if virtual_ => refs.push(("ltm pool", v, f.line)),
                "destination" if virtual_ => match endpoint(v) {
                    Err((c, m, b)) => {
                        issue!(f, c, m, b)
                    }
                    Ok((host, _)) => {
                        let ip = host.rsplit('/').next().unwrap();
                        if !literal(ip) && !matches!(ip, "any" | "any6") {
                            if ip.bytes().all(|c| c == b'.' || c.is_ascii_digit()) {
                                issue!(f, "DEST_IP", "Invalid destination IPv4 address.", true)
                            } else {
                                refs.push(("ltm virtual-address", host, f.line))
                            }
                        }
                    }
                },
                "source" | "mask" if virtual_ && f.val().is_some() => {}
                "http-mrf-routing" if virtual_ && release == Some([17, 5, 1, 6]) => {
                    issue!(f, "HTTP_MRF_ROUTING",
                        "The lab parsers rejected http-mrf-routing as a virtual-server field. Remove this field and verify the intended HTTP routing profiles separately.",
                        true)
                }
                "serverssl-use-sni" if virtual_ && matches!(v, "enabled" | "disabled") => {}
                "ip-protocol" if virtual_ && matches!(v, "tcp" | "udp" | "any" | "sctp") => {}
                "fw-enforced-policy" | "fw-staged-policy"
                    if edited && virtual_ && release == Some([17, 5, 1, 6]) && absolute(v) =>
                {
                    if attachments.contains_key(&format!("security firewall policy {v}")) {
                        if firewall && (scope.firewall || crate::firewall::service_risk(attachments, release).is_none())
                            && crate::firewall::attachment(o, v, attachments, release) {
                            continue;
                        }
                        issue!(f, "AFM_ATTACHMENT_REVIEW", "The AFM policy is present. Verify listener attachment, rule ordering and enforcement on the target.", false)
                    } else {
                        issue!(f, "AFM_POLICY_REFERENCE", "The referenced AFM policy is absent from this export. Check the partition and include the required policy. TMOS 17.5.1.6 returned 01070712 for some missing attachments and accepted others during merge validation. Confirm the effective policy on every listener.", false)
                    }
                }
                "security-log-profiles"
                    if edited && virtual_ && release == Some([17, 5, 1, 6])
                        && o.fields.contains_key("policies")
                        && o.fields.get("profiles").and_then(Field::list).is_some_and(|profiles| {
                            pairs(profiles).any(|(t, _)| t.word == "/Common/websecurity")
                        }) =>
                {
                    // A missing export entry does not prove absence on the target.
                    let builtin = f.list().is_some_and(|items| {
                        items.len() == 1 && items[0].word == r#""/Common/Log illegal requests""#
                    });
                    if builtin {
                        if !crate::asm_recovery::builtin_log(o, state, release) {
                            issue!(f, "ASM_LOG_REVIEW", "Check the built-in illegal-request log profile and log delivery on the target.", false)
                        }
                    } else {
                        issue!(f, "ASM_LOG_REFERENCE", "Verify the security log profile path and partition. A missing profile produced 01020036 on TMOS 17.5.1.6. The lab control used /Common/Log illegal requests.", false)
                    }
                }
                "rules" | "profiles" | "policies" | "vlans" if virtual_ && v == "none" => {}
                "rules" | "profiles" | "policies" | "vlans" if virtual_ && f.list().is_some() => {
                    let dep = match key {
                        "rules" => "ltm rule",
                        "profiles" => "ltm profile",
                        "policies" => "ltm policy",
                        _ => "net vlan",
                    };
                    let mut seen = Set::new();
                    for (t, sub) in pairs(f.list().unwrap()) {
                        if !seen.insert(t.word)
                            && !(merge && key == "rules" && crate::irule_selection::hazard(state, release)
                                .is_some_and(|(code, _)| code == "DUPLICATE_REF"))
                        {
                            issue!(f, "DUPLICATE_REF", "Repeated attachment.", false)
                        }
                        refs.push((dep, t.word, t.line));
                        if key == "profiles" {
                            if let Some(body) = sub {
                                let (opts, dup) = fields(body, f.source);
                                if opts.get("context").is_some_and(|x| {
                                    !matches!(x.val(), Some("clientside" | "serverside" | "all"))
                                }) {
                                    issue!(
                                        f,
                                        "PROFILE_CONTEXT",
                                        "Profile context must be clientside, serverside or all.",
                                        true
                                    )
                                }
                                if edited && (dup || opts.keys().any(|a| *a != "context")) {
                                    issue!(
                                        f,
                                        "PROFILE_OPTIONS",
                                        "Unmodeled profile options.",
                                        false
                                    )
                                }
                            } else if edited {
                                issue!(
                                    f,
                                    "PROFILE_OPTIONS",
                                    "Expected a profile settings block.",
                                    false
                                )
                            }
                        } else if edited && sub.is_some_and(|x| !x.is_empty()) {
                            issue!(
                                f,
                                "ATTACHMENT",
                                "Nested attachment options require review.",
                                false
                            )
                        }
                    }
                }
                "persist" | "fallback-persistence" if virtual_ && v == "none" => {}
                "fallback-persistence" if virtual_ => {
                    refs.push(("ltm persistence", v, f.line));
                    if release == Some([17,5,1,6]) && stock("ltm persistence", v) {
                        let primary = o.fields.get("persist").and_then(Field::list).unwrap_or_default();
                        if primary.is_empty() {
                            issue!(f, "PERSIST_PRIMARY_REQUIRED",
                                "A fallback needs a primary persistence profile (01070396). Add a compatible primary or remove fallback persistence.", true)
                        } else if v == "/Common/cookie" && !pairs(primary).any(|(t,_)| t.word == v) {
                            issue!(f, "PERSIST_COOKIE_FALLBACK",
                                "Cookie persistence cannot be the fallback (01070397). Use cookie as primary with HTTP and source address as fallback, or remove the fallback.", true)
                        }
                    }
                }
                "persist" if virtual_ && f.list().is_some() => {
                    let mut defaults = 0;
                    let mut seen = Set::new();
                    let identical = release == Some([17,5,1,6]) && duplicate_cookie(o, f.list().unwrap());
                    let stock_hold = if merge && f.list().unwrap().len() == 4 {
                        crate::persistence_recovery::risk(state, release).map(|(code, _)| code)
                    } else {
                        access_hazard
                    };
                    for (t, b) in pairs(f.list().unwrap()) {
                        if !seen.insert(t.word) {
                            if !identical {
                                issue!(
                                    f,
                                    "PERSIST_DUPLICATE",
                                    "Persistence profile attached more than once.",
                                    true
                                )
                            } else if stock_hold != Some("PERSIST_DUPLICATE_COOKIE") {
                                issue!(f, "PERSIST_DUPLICATE_COOKIE",
                                    "Two identical cookie defaults were accepted with HTTP. Keep one attachment and verify again before relying on rollback.", false)
                            }
                        }
                        let (opts, dup) = fields(b.unwrap_or_default(), f.source);
                        if dup || opts.keys().any(|k| *k != "default") {
                            issue!(
                                f,
                                "PERSIST_OPTIONS",
                                "Check additional persistence attachment settings.",
                                false
                            )
                        }
                        if let Some(opt) = opts.get("default") {
                            match opt.val() {
                                Some("yes") => defaults += 1,
                                Some("no") => {}
                                _ => issue!(
                                    f,
                                    "PERSIST_DEFAULT",
                                    "Expected default yes or no.",
                                    true
                                ),
                            }
                        }
                        refs.push(("ltm persistence", t.word, t.line))
                    }
                    if defaults > 1 && !identical {
                        issue!(
                            f,
                            "PERSIST_DEFAULT",
                            "Select only one default persistence profile.",
                            true
                        )
                    }
                    if defaults == 0 && seen.len() > 1 && stock_hold != Some("PERSIST_DEFAULT") {
                        issue!(
                            f,
                            "PERSIST_DEFAULT",
                            "Multiple persistence profiles have no explicit default.",
                            false
                        )
                    }
                    if val(o, "fallback-persistence").is_some_and(|n| seen.contains(n)) {
                        issue!(
                            f,
                            "PERSIST_FALLBACK",
                            "The fallback profile is also a primary attachment.",
                            false
                        )
                    }
                }
                "source-address-translation" if virtual_ && f.list().is_some() => {
                    let (opts, dup) = fields(f.list().unwrap(), f.source);
                    let ty = opts.get("type").and_then(Field::val);
                    let target = opts.get("pool").and_then(Field::val);
                    if ty == Some("snat") {
                        if let Some(name) = target {
                            refs.push(("ltm snatpool", name, f.line))
                        } else {
                            issue!(f, "SNAT_POOL", "SNAT pool is missing.", true)
                        }
                    } else if let Some(name) = target.filter(|n| {
                        release == Some([17, 5, 1, 6]) && !dup && opts.len() == 2
                            && matches!(ty, Some("automap" | "none")) && absolute(n)
                            && attachments.contains_key(&format!("ltm snatpool {n}"))
                    }) {
                        refs.push(("ltm snatpool", name, f.line));
                        if !snat_hold("SNAT_MODE_REVIEW") {
                            issue!(f, "SNAT_MODE_REVIEW",
                                "The VE accepted an explicit non-SNAT mode with a pool. Remove the extra pool or explicitly choose type snat. Verify the effective setting before recovery.", false)
                        }
                    } else if let Some(name) = target.filter(|_| snat_hold("SNAT")) {
                        // A pool-only declaration has a removable dependency,
                        // but no verified effective source-translation type.
                        refs.push(("ltm snatpool", name, f.line));
                    } else if !matches!(ty, Some("automap" | "none")) || target.is_some() {
                        issue!(
                            f,
                            "SNAT",
                            "Review source translation type and pool.",
                            matches!(ty, Some("automap" | "none")) && target.is_some()
                        )
                    }
                    if edited && (dup || opts.keys().any(|a| !matches!(*a, "type" | "pool"))) {
                        issue!(
                            f,
                            "SNAT_OPTIONS",
                            "Unmodeled source translation settings.",
                            false
                        )
                    }
                }
                "enabled" | "disabled" if f.args.is_empty() => {}
                "ip-forward" | "l2-forward" | "reject" | "dhcp-relay" | "vlans-enabled"
                | "vlans-disabled"
                    if virtual_ && f.args.is_empty() => {}
                "connection-limit" if v.parse::<u32>().is_ok() => {}
                "connection-limit" if node && release == Some([17, 5, 1, 6]) && invalid_unsigned_limit(v) => {
                    issue!(f, "NODE_CONNECTION_LIMIT", "Use a node connection limit from 0 through 4294967295. Weighted least connections on nodes requires a positive limit.", true)
                }
                "connection-limit" if virtual_ => {
                    issue!(f, "LISTENER_CONNECTION_LIMIT", "Use a connection limit from 0 through 4294967295.", release == Some([17, 5, 1, 6]))
                }
                "rate-limit" | "rate-limit-mode" | "rate-limit-src-mask" | "rate-limit-dst-mask"
                    if virtual_ =>
                {
                    if release != Some([17, 5, 1, 6]) {
                        issue!(f, "RATE_VERSION", "Listener rate checks require TMOS 17.5.1.6.", false)
                    } else if key == "rate-limit-mode" {
                        if !matches!(v, "object" | "object-source" | "object-destination"
                            | "object-source-destination" | "source" | "destination" | "source-destination")
                        {
                            issue!(f, "RATE_MODE", "Select a supported rate limit mode such as object.", true)
                        }
                    } else if let Ok(n) = v.parse::<u32>() {
                        if key.ends_with("-mask") {
                            let reason = if o.fields.get("rate-limit-mode").and_then(Field::val)
                                != Some("object-source-destination")
                            {
                                Some("The selected rate mode is outside the tested mask combination.")
                            } else if !o.fields.get("rate-limit").and_then(Field::val)
                                .and_then(|rate| rate.parse::<u32>().ok()).is_some_and(|rate| rate > 0)
                            {
                                Some("Mask grouping requires a positive rate for offline assessment.")
                            } else if o.fields.contains_key("rate-limit-src-mask")
                                && o.fields.contains_key("rate-limit-dst-mask")
                            {
                                Some("Simultaneous source and destination masks have no paired test evidence.")
                            } else if n > 32 && capacity != Some("RATE_MASK_SCOPE") {
                                Some("Wide values passed individual lab merge checks, but grouping beyond 32 bits remains unverified.")
                            } else {
                                None
                            };
                            if let Some(reason) = reason {
                                issue!(f, "RATE_MASK_SCOPE", &format!("{key} {n}. {reason}"), false)
                            }
                        }
                    } else {
                        issue!(f, "RATE_NUMBER", "Use a decimal value from 0 through 4294967295.", v.parse::<i128>().is_ok())
                    }
                }
                "address-status" | "auto-lasthop" | "cmp-enabled" | "translate-port"
                | "service-down-immediate-action" | "source-port" if virtual_ => {
                    let choices: &[&str] = match key {
                        "address-status" | "cmp-enabled" => &["yes", "no"],
                        "auto-lasthop" => &["default", "enabled", "disabled"],
                        "service-down-immediate-action" => &["none", "drop", "reset"],
                        "source-port" => &["change", "preserve", "preserve-strict"],
                        "translate-port" => &["enabled", "disabled"],
                        _ => unreachable!(),
                    };
                    let profiles = o.fields.get("profiles").and_then(Field::list).unwrap_or_default();
                    let https = o.fields.get("ip-protocol").and_then(Field::val) == Some("tcp")
                        && ["tcp", "http", "clientssl", "serverssl"].iter().all(|name| {
                            pairs(profiles).any(|(t, _)| t.word.trim_start_matches("/Common/") == *name)
                        });
                    if release == Some([17, 5, 1, 6]) && !choices.contains(&v) {
                        let message = format!("For {key}, select one of {}.", choices.join(", "));
                        issue!(f, "VIRTUAL_OPTION_SYNTAX", &message, true)
                    } else if !choices.contains(&v) || (key != "translate-port" && (release != Some([17, 5, 1, 6])
                        || !(https || key == "service-down-immediate-action" && simple_http_listener(o)))) {
                        issue!(f, "HTTPS_OPTION_REVIEW", "Check virtual server options against TMOS 17.5.1.6 with TCP, HTTP and both SSL profiles.", false)
                    }
                }
                "translate-address"
                    if virtual_ && matches!(v, "enabled" | "disabled") => {}
                // Both lab profiles refused a malformed TMSH toggle at
                // staging, even when followed by a valid replacement.
                // This does not infer a merge-file rejection.
                "translate-address" if virtual_ && staging.is_some()
                    && edited && release == Some([17, 5, 1, 6]) => {
                    issue!(f, "VIRTUAL_OPTION_SYNTAX",
                        "For translate-address, select enabled or disabled.", true)
                }
                "queue-on-connection-limit" | "queue-depth-limit" | "queue-time-limit" if pool => {
                    if release != Some([17, 5, 1, 6]) {
                        issue!(f,"POOL_QUEUE_SCOPE","Queue controls require a verified target version and an explicit baseline for rollback.",false)
                    } else if !control_value(&o.kind,key,v) {
                        if key == "queue-on-connection-limit" {
                            issue!(f,"POOL_QUEUE_TOGGLE","Set queue-on-connection-limit to enabled or disabled.",true)
                        } else {
                            issue!(f,"POOL_QUEUE_LIMIT",&format!("Use unsigned decimal digits from 0 through 4294967295 for {key}."),invalid_unsigned_limit(v))
                        }
                    }
                }
                "min-active-members" | "slow-ramp-time" | "reselect-tries" if pool => {
                    if !v.parse::<u32>().is_ok() {
                        issue!(f, "POOL_NUMBER", "Expected a nonnegative integer.", true)
                    } else if key == "reselect-tries" && v.parse::<u16>().is_err() {
                        issue!(
                            f,
                            "POOL_RESELECT_LIMIT",
                            "Use 0 through 65535 for reselect-tries. Larger values were rejected on TMOS 17.5.1.6. Verify other releases separately.",
                            release == Some([17, 5, 1, 6])
                        )
                    } else if key != "min-active-members" && !v.bytes().all(|b| b.is_ascii_digit()) {
                        issue!(f,"POOL_NUMBER","Use unsigned decimal digits for this pool value.",false)
                    } else if key == "min-active-members" {
                        let configured = pairs(o.fields.get("members").and_then(Field::list)
                            .unwrap_or_default()).count();
                        let minimum = v.parse::<u32>().unwrap_or_default();
                        if minimum as usize > configured && capacity != Some("POOL_PRIORITY_CAPACITY") {
                            issue!(f, "POOL_PRIORITY_CAPACITY", &format!(
                                "min-active-members requests {minimum} but the pool has {configured} configured members. Merge acceptance cannot establish sufficient capacity."
                            ), false)
                        }
                    }
                }
                "service-down-action" if pool => {
                    if !matches!(v, "drop" | "none" | "reselect" | "reset") {
                        issue!(
                            f,
                            "POOL_DOWN_ACTION",
                            "Expected drop, none, reselect or reset.",
                            true
                        )
                    }
                }
                // Configuration acceptance only. Scheduling and statistics are not simulated.
                "load-balancing-mode"
                    if pool && release == Some([17, 5, 1, 6])
                        && matches!(
                            v,
                            "observed-node" | "predictive-node"
                                | "dynamic-ratio-member" | "dynamic-ratio-node"
                                | "fastest-node" | "fastest-app-response" | "least-sessions"
                                | "ratio-least-connections-member" | "ratio-least-connections-node"
                        ) => {}
                "load-balancing-mode"
                    if pool
                        && matches!(
                            v,
                            "round-robin"
                                | "least-connections-member"
                                | "least-connections-node"
                                | "ratio-member"
                                | "ratio-node"
                                | "observed-member"
                                | "predictive-member"
                                | "weighted-least-connections-node"
                                | "weighted-least-connections-member"
                        ) => {}
                _ if edited => {
                    issue!(
                        f,
                        "UNMODELED_FIELD",
                        "Unknown field, value or structure. Check this line separately.",
                        false
                    )
                }
                _ => {}
            }
            for (kind, name, line) in refs {
                let qualified;
                let name = if merge && pool && key == "monitor" && kind == "ltm monitor"
                    && !name.contains('/') && crate::health_alias::scoped(state, release) {
                    qualified = format!("/Common/{name}");
                    qualified.as_str()
                } else {
                    name
                };
                let mut refkey = format!("{kind} {name}");
                if let Some(x) = lookup.get(&refkey) {
                    refkey = x.to_string()
                }
                if kind == "ltm monitor" && active && ambiguous_monitors.contains(name) {
                    r.issue(k, f.source, line, "MONITOR_AMBIGUOUS",
                        "Multiple checks share this path. Resolve the monitor type and use an unambiguous name before changing its consumers.", false);
                }
                if kind == "ltm monitor" && node && release == Some([17, 5, 1, 6])
                    && (active || changed.contains(&refkey))
                {
                    if let Some(custom) = state.get(&refkey) {
                        let service = matches!(custom.kind.as_str(),
                            "ltm monitor tcp" | "ltm monitor http" | "ltm monitor https")
                            && !custom.fields.contains_key("destination")
                            && matches!(val(custom, "defaults-from"),
                                Some("/Common/tcp" | "/Common/http" | "/Common/https"));
                        let (code, message) = if service {
                            ("NODE_MEMBER_MONITOR",
                                "A service check without a fixed destination needs a member port (01070588). Assign the check to the pool or member.")
                        } else {
                            ("NODE_MONITOR_REVIEW",
                                "Confirm the custom check's inherited destination and node compatibility on the target.")
                        };
                        r.issue(k, f.source, line, code, message, false);
                    } else if stock(kind, name) && f.val().is_none() {
                        r.issue(k, f.source, line, "NODE_MONITOR_REVIEW",
                            "Check node monitor compatibility for every name in the expression.", false);
                    }
                }
                if kind == "ltm profile" {
                    let access = format!("apm profile access {name}");
                    let ambiguous = stock(kind, name) || state.contains_key(&refkey);
                    if state.contains_key(&access) && (active || changed.contains(&access))
                        && (ambiguous || !crate::apm_listener::supported(o, name, state, release)
                            && scope.access.is_none() && !(merge && (crate::apm_recovery::deny_graph(state, release)
                                || crate::apm_listener::risk(state, release)
                                || crate::http_options::explicit_resolver(state, release).is_some()
                                || crate::persistence_recovery::access_hazard(state, release).is_some()
                                || crate::snat_recovery::access_risk(o, state, release).is_some()))) {
                        r.issue(k,f.source,line,"ACCESS_PROFILE_REVIEW","Access profile found. Verify its policy, logging, name conflicts and provisioning on the target.",false);
                    }
                    if !ambiguous && (state.contains_key(&access) || removed.contains(&access)) {
                        refkey = access;
                    }
                }
                let gone = removed.contains(&refkey) || removed_types.contains(&refkey);
                if name.len() > 512 || !absolute(name) {
                    if active {
                        r.issue(
                            k,
                            f.source,
                            line,
                            "REFERENCE_PATH",
                            "Expected a fully qualified object path.",
                            false,
                        )
                    }
                    continue;
                }
                // Only explicit primary attachments were observed. Do not infer
                // fallback support or resurrect a dependency removed in this plan.
                let observed = release == Some([17, 5, 1, 6]) && virtual_ && !gone
                    && match (key, kind, name) {
                        // Attachment context and compatible profile pairs
                        // are validated on the assembled virtual server.
                        ("profiles", "ltm profile", "/Common/httprouter") => true,
                        ("profiles", "ltm profile", "/Common/dns")
                            if matches!(val(o,"ip-protocol"), Some("udp" | "tcp")) => {
                                if !crate::dns::listener_supported(o, release)
                                    && !(merge && crate::standalone_listener::hazard(state, release)
                                        .is_some_and(|(code, _)| code == "DNS_SCOPE"))
                                {
                                    issue!(f, "DNS_SCOPE", "Use a TCP or UDP DNS listener on port 53 with its matching transport profile. Other ports require separate listener and recovery verification.", false);
                                }
                                true
                            }
                        ("persist", "ltm persistence", "/Common/ssl") => true,
                        ("profiles", "ltm profile", "/Common/fasthttp") => {
                            // A same-path TCP/HTTP or access profile would otherwise
                            // bypass the limited stock FastHTTP observation entirely.
                            if state.contains_key(&refkey) && (active || changed.contains(&refkey)) {
                                r.issue(k, f.source, line, "FASTHTTP_IDENTITY",
                                    "Another profile uses the stock FastHTTP path. Give the custom profile a distinct name and recheck the attachment.", false);
                            }
                            let persist = o.fields.get("persist").and_then(Field::list).unwrap_or_default();
                            let source_addr = pairs(persist).any(|(t, _)| t.word == "/Common/source_addr");
                            if source_addr {
                                issue!(f, "FASTHTTP_SOURCE_PERSISTENCE", "TMOS 17.5.1.6 rejected FastHTTP with source-address persistence (01070650). Use TCP and HTTP to keep persistence, or remove persistence if appropriate.", true);
                                true
                            } else if let Some((code, message)) = fast_http(o) {
                                issue!(f, code, message, true);
                                // A recognized incompatible attachment is not missing.
                                true
                            } else {
                                val(o, "ip-protocol") == Some("tcp")
                                    && pairs(o.fields.get("profiles").and_then(Field::list).unwrap_or_default()).count() == 1
                                    && (persist.is_empty() || fast_cookie(o))
                                    && !o.fields.contains_key("fallback-persistence")
                            }
                        }
                        ("persist", "ltm persistence", "/Common/dest_addr" | "/Common/hash" | "/Common/universal")
                        | ("profiles", "ltm profile", "/Common/analytics") => {
                            let profiles = o.fields.get("profiles").and_then(Field::list).unwrap_or_default();
                            o.fields.get("ip-protocol").and_then(Field::val) == Some("tcp")
                                && ["/Common/tcp", "/Common/http", "/Common/clientssl", "/Common/serverssl"]
                                    .iter().all(|p| pairs(profiles).any(|(t, _)| t.word == *p))
                        }
                        _ => false,
                    };
                if !state.contains_key(&refkey) && !stock(kind, name) && !observed && (active || gone) {
                    let code = if gone {
                        "REMOVED_DEPENDENCY"
                    } else {
                        "UNRESOLVED"
                    };
                    r.issue(k,f.source,line,code,&format!("Cannot resolve {refkey}. Check spelling, partition and companion files."),gone&&kind=="ltm pool");
                }
                r.edges.entry(refkey).or_default().insert(k.clone());
            }
        }
    }
    crate::firewall::check(&mut r, state, changed, removed, all, release);
    crate::bindings::check(&mut r, state, changed, removed, all, release);
    r
}
