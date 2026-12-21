//! Partial DNS structure and dependency checks. Never imply native acceptance.
use crate::{
    checks::{absolute, pairs, Results},
    parser::{fields, Db, Field},
};
use std::collections::BTreeSet;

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

pub(super) fn check(
    result: &mut Results,
    state: &Db,
    changed: &BTreeSet<String>,
    removed: &BTreeSet<String>,
    all: bool,
    release: Option<[u32; 4]>,
) {
    for (key, obj) in state {
        if !supported(&obj.kind, release) {
            continue;
        }
        let active = all || changed.contains(key);
        let note = |r: &mut Results, code: &str, why: &str| {
            if active {
                r.issue(key, obj.source, obj.line, code, why, false)
            }
        };
        note(result,"DNS_SCOPE","DNS checks cover selected fields and dependencies only. Verify GTM provisioning, monitor behavior and rollback on a trusted appliance.");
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
