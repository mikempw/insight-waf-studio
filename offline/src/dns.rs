//! Partial DNS structure and dependency checks. Never imply native acceptance.
use crate::{
    checks::{absolute, pairs, Results},
    parser::{fields, Db, Field},
};
use std::collections::BTreeSet;

#[path = "dns_recovery.rs"]
pub(crate) mod recovery;
#[path = "dns_sites.rs"]
mod sites;
#[path = "dns_service.rs"]
mod service;
pub(crate) use service::{firewall_site, site_hazard, site_rank, waf_site};

// Only a fresh merge against the separate nominal GTM inventory can
// qualify a supplemental rehearsal. No existing declaration was replaced.
pub(crate) fn supplemental_merge(base: &Db, state: &Db, release: Option<[u32;4]>) -> bool {
    (matches!(base.len(),4|5) || base.len()==6 && base.contains_key("sys provision afm"))
        && site_hazard(state,release).is_some()
        && base.keys().all(|k| state.get(k).is_some_and(|o| o.source=="baseline"))
}
pub(crate) use sites::SiteUndo;
pub(crate) use recovery::{deletable, listener_supported, recovery_rank};

fn typed(kind: &str, prefix: &str) -> bool {
    matches!(
        kind.strip_prefix(prefix),
        Some("a" | "aaaa" | "cname" | "mx" | "naptr" | "srv")
    )
}

pub(super) fn supported(kind: &str, release: Option<[u32; 4]>) -> bool {
    release == Some([17, 5, 1, 6])
        && (typed(kind, "gtm wideip ")
            || typed(kind, "gtm pool ")
            || matches!(
                kind,
                "gtm link"
                    | "gtm datacenter"
                    | "ltm profile dns"
                    | "gtm monitor tcp"
                    | "gtm monitor http"
                    | "gtm monitor https"
            ))
}

fn nominal(state: &Db, key: &str) -> bool {
    state.get(key).is_some_and(|o| {
        o.source != "candidate"
            && o.fields.get("<body>").is_some_and(
                |f| matches!(f.args.as_slice(), [k,v] if k.word=="level" && v.word=="nominal"),
            )
    })
}

/// Exact synthetic inventory used for the two modeled lab profiles. This
/// describes a local file, never device provisioning. A staged state may add
/// declarations but may not replace or supplement the baseline inventory.
pub(crate) fn modeled_lab(state: &Db) -> bool {
    if state.len() < 3 || state.len() > 64 {
        return false;
    }
    let mut count = 0;
    for obj in state.values() {
        if obj.repeated {
            return false;
        }
        match obj.source {
            "baseline" => count += 1,
            "candidate" if !obj.kind.starts_with("sys ")
                || matches!(obj.kind.as_str(), "sys application service" | "sys url-db url-category") => (),
            _ => return false,
        }
    }
    count == 3
        && nominal(state, "sys provision ltm")
        && (nominal(state, "sys provision asm") || nominal(state, "sys provision apm"))
        && state.get("sys global-settings").is_some_and(|o| {
            o.fields.get("<body>").is_some_and(|f| {
                matches!(f.args.as_slice(), [key,v] if key.word == "hostname"
                    && v.word.len() <= 253 && v.word.ends_with(".invalid")
                    && v.word.split('.').all(|label| !label.is_empty()
                        && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
                        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')))
            })
        })
}

// RC.46 live recovery also covered datacenter and link declarations with
// Link Controller alone. It does not grant access to other GTM objects.
fn available(state: &Db, kind: &str) -> bool {
    !kind.starts_with("gtm ")
        || nominal(state, "sys provision gtm")
        || (matches!(kind, "gtm datacenter" | "gtm link") && nominal(state, "sys provision lc"))
}

pub(super) fn check(
    result: &mut Results,
    state: &Db,
    changed: &BTreeSet<String>,
    removed: &BTreeSet<String>,
    all: bool,
    release: Option<[u32; 4]>,
    supplemental: bool,
) {
    if release == Some([17, 5, 1, 6]) {
        sites::check(result, state, changed, removed, all, release, supplemental);
    }
    // Profile and monitor namespaces span protocol-specific object types.
    // Ambiguous lookups cannot prove which object would be removed.
    let mut names = BTreeSet::new();
    let mut collisions = BTreeSet::new();
    for o in state.values() {
        for prefix in ["ltm profile ", "gtm monitor "] {
            if o.kind.starts_with(prefix) && !names.insert((prefix, o.name.as_str())) {
                collisions.insert((prefix, o.name.as_str()));
            }
        }
    }
    for (key, obj) in state {
        if obj.kind == "ltm virtual"
            && release == Some([17, 5, 1, 6])
            && (all || changed.contains(key))
        {
            if let Some(profiles) = obj.fields.get("profiles").and_then(Field::list) {
                for (token, _) in pairs(profiles) {
                    if let Some(profile) = state.get(&format!("ltm profile dns {}", token.word)) {
                        if recovery_rank(profile, release).is_none()
                            || !recovery::custom_listener(obj, profile)
                                && !(supplemental && firewall_site(state, release).is_some())
                        {
                            result.issue(key,obj.source,obj.line,"DNS_SCOPE","Use a TCP or UDP listener on port 53 with the matching transport profile and a simple DNS profile.",false)
                        }
                    }
                }
            }
        }
        if !supported(&obj.kind, release) {
            continue;
        }
        let active = all || changed.contains(key);
        let note = |r: &mut Results, code: &str, why: &str| {
            if active {
                r.issue(key, obj.source, obj.line, code, why, false)
            }
        };
        if ["ltm profile ", "gtm monitor "].iter().any(|prefix| {
            obj.kind.starts_with(prefix) && collisions.contains(&(*prefix, obj.name.as_str()))
        }) {
            note(
                result,
                "DNS_NAME",
                "Choose a distinct name for each profile or monitor in its namespace.",
            );
        }
        if recovery_rank(obj, release).is_none() && site_rank(obj, state, release).is_none() {
            note(result,"DNS_SCOPE","This DNS declaration is outside the modeled recovery shapes. Check its fields and dependencies, then verify object readback and rollback on a matching sandbox.");
        } else if !available(state, &obj.kind) {
            // See RC.46. A matching visible listing on a VE without the
            // module did not prove that the proposed object was absent.
            let requirement = if matches!(obj.kind.as_str(), "gtm datacenter" | "gtm link") {
                "GTM or Link Controller"
            } else {
                "GTM"
            };
            note(result, "DNS_SCOPE", &format!(
                "The baseline does not confirm nominal {requirement} provisioning. An accepted merge can leave objects hidden from readback. Load the target's original sys provision settings and verify readback and removal on a matching sandbox."
            ));
        }
        if !absolute(&obj.name) {
            note(
                result,
                "DNS_PATH",
                "Use an absolute partition-qualified DNS object name.",
            );
        }
        let Some(body) = obj.fields.get("<body>") else {
            continue;
        };
        let (attrs, repeated) = fields(&body.args, obj.source);
        if repeated || obj.repeated {
            note(
                result,
                "DNS_FIELDS",
                "Consolidate repeated DNS fields and check block structure.",
            );
            continue;
        }
        let value = |k: &str| attrs.get(k).and_then(Field::val);
        let edge = |r: &mut Results, kind: &str, name: &str| {
            if !absolute(name) {
                note(
                    r,
                    "DNS_PATH",
                    "Use an absolute partition-qualified DNS reference.",
                );
                return;
            }
            let target = format!("{kind} {name}");
            // Bound per-reference work even when many Wide IPs reuse a large pool.
            let site_pool = state.get(&target).filter(|pool| kind.starts_with("gtm pool ") &&
                pool.fields.get("<body>").is_some_and(|b| b.args.iter().take(32).any(|t| t.word=="members")));
            if let Some(pool) = site_pool {
                if pool.source == obj.source && pool.line > obj.line && !supplemental {
                    note(r,"DNS_SITE_ORDER","Declare the GTM service pool before the Wide IP for ordered replay.");
                }
                if site_rank(pool, state, release).is_none() {
                    note(r,"DNS_DEPENDENCY","The referenced pool has GTM service members. Verify their dependencies and native recovery separately.");
                }
            } else if (kind.starts_with("gtm pool ") || kind == "gtm datacenter")
                && !state.get(&target).is_some_and(|other| {
                    recovery_rank(other, release).is_some()
                        && (other.source != obj.source || other.line < obj.line)
                })
            {
                note(r,"DNS_DEPENDENCY","Include a modeled prerequisite of the same type and partition before its consumer.");
            }
            if removed.contains(&target) && !state.contains_key(&target) {
                r.issue(key,obj.source,obj.line,"REMOVED_DEPENDENCY","Restore the referenced DNS prerequisite or update its consumer before deleting it.",false);
            }
            r.edges.entry(target).or_default().insert(key.clone());
        };
        // Missing pool, link and profile references in new merge proposals
        // receive their appliance-specific diagnostics in appliance::calibrate.
        if let Some(rr) = obj.kind.strip_prefix("gtm wideip ") {
            if let Some(block) = attrs.get("pools") {
                let Some(list) = block.list() else {
                    note(
                        result,
                        "DNS_POOLS",
                        "Use a pools block with one settings block per pool.",
                    );
                    continue;
                };
                let mut seen = BTreeSet::new();
                for (pool, settings) in pairs(list) {
                    if settings.is_none() || !seen.insert(pool.word) {
                        note(
                            result,
                            "DNS_POOLS",
                            "Check duplicate pool references and missing settings blocks.",
                        );
                    }
                    edge(result, &format!("gtm pool {rr}"), pool.word);
                }
            }
            if let Some(mode) = value("pool-lb-mode") {
                if !matches!(mode, "ratio" | "round-robin" | "global-availability") {
                    note(result,"DNS_METHOD","The selected Wide IP method is outside the tested round-robin, global-availability and ratio cases.");
                }
            }
        } else if let Some(rr) = obj.kind.strip_prefix("gtm pool ") {
            if attrs.contains_key("ttl")
                && value("ttl").and_then(|v| v.parse::<u32>().ok()).is_none()
            {
                note(
                    result,
                    "DNS_TTL",
                    "Check the DNS pool TTL in seconds against the target build.",
                );
            }
            if value("load-balancing-mode") == Some("fallback-ip") {
                let valid = match (
                    rr,
                    value("fallback-ip").and_then(|v| v.parse::<std::net::IpAddr>().ok()),
                ) {
                    ("a", Some(addr)) => addr.is_ipv4(),
                    ("aaaa", Some(addr)) => addr.is_ipv6(),
                    _ => false,
                };
                if !valid {
                    note(result,"DNS_FALLBACK","Supply an IPv4 fallback for an A pool or IPv6 for an AAAA pool. Review other record types on the target.");
                }
            }
        } else if obj.kind == "gtm link" {
            if let Some(dc) = value("datacenter") {
                edge(result, "gtm datacenter", dc)
            }
        } else if let Some(proto) = obj.kind.strip_prefix("gtm monitor ") {
            if let Some(parent) = value("defaults-from") {
                edge(result, &obj.kind, parent);
                if parent != format!("/Common/{proto}")
                    && !state.contains_key(&format!("{} {parent}", obj.kind))
                {
                    note(result,"DNS_MONITOR_PARENT","Include the referenced GTM monitor parent of the same protocol or confirm the built-in parent on the target.");
                }
            }
            if let (Some(interval), Some(timeout)) = (value("interval"), value("timeout")) {
                if !matches!((interval.parse::<u32>(),timeout.parse::<u32>()),(Ok(i),Ok(t)) if i>0 && t>i)
                {
                    note(result,"DNS_MONITOR_TIMING","Check the interval and timeout together. Tested examples use 5 and 16 or 10 and 31 seconds.");
                }
            }
        } else if obj.kind == "ltm profile dns" {
            if let Some(parent) = value("defaults-from") {
                edge(result, "ltm profile dns", parent)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse;

    fn inspect(input: &str, version: [u32; 4]) -> Results {
        let db = parse(input, "candidate").unwrap();
        crate::checks::check(
            &db,
            &db.keys().cloned().collect(),
            &BTreeSet::new(),
            false,
            Some(version),
        )
    }

    fn has(r: &Results, code: &str) -> bool {
        r.issues.iter().any(|f| f["code"] == code)
    }

    const LAB: [u32; 4] = [17, 5, 1, 6];

    #[test]
    fn typed_edges_are_partition_specific() {
        for rr in ["a", "aaaa", "mx", "cname", "srv", "naptr"] {
            let r = inspect(
                &format!(
                    "gtm wideip {rr} /Common/qa.invalid {{ pools {{ /Tenant/p {{ order 0 }} }} }}"
                ),
                LAB,
            );
            assert!(r.edges[&format!("gtm pool {rr} /Tenant/p")]
                .contains(&format!("gtm wideip {rr} /Common/qa.invalid")));
            assert!(has(&r, "DNS_SCOPE"));
            assert!(!has(&r, "OPAQUE"));
        }
    }

    #[test]
    fn monitor_and_link_dependencies() {
        let r = inspect("gtm monitor tcp /Common/probe { defaults-from /Common/absent interval 10 timeout 10 }\ngtm link /Common/site { datacenter /Common/east router-addresses { 192.0.2.4 } }", LAB);
        assert!(has(&r, "DNS_MONITOR_PARENT"));
        assert!(has(&r, "DNS_MONITOR_TIMING"));
        assert!(r.edges["gtm datacenter /Common/east"].contains("gtm link /Common/site"));
        assert!(r.edges["gtm monitor tcp /Common/absent"].contains("gtm monitor tcp /Common/probe"));
    }

    #[test]
    fn fallback_family_and_version_hold() {
        let input = "gtm pool aaaa /Common/p { ttl -1 load-balancing-mode fallback-ip fallback-ip 192.0.2.5 }";
        let r = inspect(input, LAB);
        assert!(has(&r, "DNS_FALLBACK"));
        assert!(has(&r, "DNS_TTL"));
        let other = inspect(input, [17, 5, 1, 5]);
        assert!(has(&other, "OPAQUE"));
        assert!(!has(&other, "DNS_FALLBACK"));
    }

    #[test]
    fn builtin_profile_does_not_grant_offline_permission() {
        for proto in ["tcp", "udp"] {
            let input = format!("ltm virtual /Common/qa {{ destination /Common/192.0.2.55:53 ip-protocol {proto} profiles {{ /Common/dns {{ }} /Common/{proto} {{ }} }} }}");
            let r = inspect(&input, LAB);
            assert!(has(&r, "DNS_SCOPE"));
            assert!(!has(&r, "UNRESOLVED"));
            assert!(has(&inspect(&input, [17, 5, 1, 5]), "UNRESOLVED"));
            assert!(has(
                &inspect(&input.replace("/Common/dns", "/Tenant/dns"), LAB),
                "UNRESOLVED"
            ));
        }
    }
}
