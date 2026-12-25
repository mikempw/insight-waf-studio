// Coverage counts local declarations, never lines, native commands or traffic.
// Keep counts independent of the cap on displayed findings.
use super::*;
use checks::{Graph, Results};

#[derive(Default)]
pub struct Evidence {
    pub causes: Set<String>,
    pub line: usize,
    pub source: String,
}
fn closure(graph: &Graph, roots: &Set<String>) -> Set<String> {
    let mut scope = roots.clone();
    let mut queue: VecDeque<_> = roots.iter().cloned().collect();
    while let Some(k) = queue.pop_front() {
        if let Some(neighbors) = graph.get(&k) {
            for v in neighbors {
                if scope.insert(v.clone()) {
                    queue.push_back(v.clone())
                }
            }
        }
    }
    scope
}
fn related(graph: &Graph, roots: &Set<String>) -> Set<String> {
    // Reverse first, then follow dependencies. Do not pull in every other
    // application just because it shares a stock TCP or HTTP profile.
    let users = closure(graph, roots);
    let mut deps = Graph::new();
    for (target, owners) in graph {
        for owner in owners {
            deps.entry(owner.clone())
                .or_default()
                .insert(target.clone());
        }
    }
    closure(&deps, &users)
}
fn inspect(state: &Db, release: Option<[u32; 4]>, now: u64, merge_base: Option<&Db>) -> Results {
    let empty = Set::new();
    let mut result = if let Some(base) = merge_base {
        checks::check_merge(base, state, &empty, &empty, true, release)
    } else {
        checks::check(state, &empty, &empty, true, release)
    };
    extended::check(
        &mut result,
        state,
        state,
        &empty,
        &empty,
        true,
        release,
        now,
    );
    result
}
pub fn attach(
    report: &mut Value,
    base: &Db,
    state: &Db,
    roots: &Set<String>,
    all: bool,
    release: Option<[u32; 4]>,
    now: u64,
    strict: bool,
) {
    let mut scope = Set::new();
    let mut evidence = Map::new();
    let public = report["mode"].is_string();
    let mut original = None;
    if !all && !roots.is_empty() {
        // During inverse replay the starting snapshot is the newly created
        // graph. Recheck that graph in its original merge scope only when the
        // rollback returned to the complete three-object modeled baseline.
        let restored = (!public
            && state.len() == 3
            && (checks::modeled_admin_flag(base)
                || listeners::reversible_pair(base)
                || listeners::hazard(base, release).is_some()
                || crate::transport_recovery::risk(base, release).is_some()
                || crate::http_options::risk(base, release).is_some()
                || crate::irule_selection::hazard(base, release).is_some()
                || crate::health_alias::scoped(base, release)
                || crate::standalone_listener::hazard(base, release).is_some()
                || crate::apm_recovery::deny_graph(base, release)
                || crate::apm_listener::risk(base, release)
                || crate::gateway_recovery::risk(base).is_some()
                || checks::capacity_hold(base).is_some()
                || crate::cadence::timing(base, release).is_some()
                || crate::asm_recovery::risk(base).is_some()
                || crate::http_routing::route_hazard(base, release).is_some()
                || crate::sni::hazard(base, release).is_some()
                || crate::persistence_recovery::risk(base, release).is_some()
                || base.values().any(|v| v.kind == "ltm virtual"
                    && crate::snat_recovery::risk(v, base).is_some())))
            .then_some(state);
        // Recheck a supplemental service only after returning to its
        // original explicit provisioning. Never borrow it for public audit.
        let restored = restored.or_else(|| {
            (!public && (crate::dns::supplemental_merge(state, base, release)
                || crate::asm_recovery::historical_merge(state, base, release)
                || checks::combined_access(state, base, release)
                || crate::firewall::service_merge(state, base, release))).then_some(state)
        });
        let before = inspect(base, release, now, restored);
        scope = related(&before.edges, roots);
        if public {
            original = Some(before.edges);
        }
        for (key, reason) in before.evidence {
            if !state.contains_key(&key) {
                evidence.insert(key, reason);
            }
        }
    }
    if all || !roots.is_empty() || public {
        let merge_base = (report["mode"] == "merge").then_some(base);
        let after = inspect(state, release, now, merge_base);
        if public {
            if all {
                topology::attach(report, state, &after.edges, None)
            } else {
                topology::attach(
                    report,
                    base,
                    original.as_ref().unwrap_or(&after.edges),
                    Some((state, &after.edges)),
                )
            }
        }
        if all {
            scope.extend(state.keys().cloned())
        } else {
            scope.extend(related(&after.edges, roots))
        }
        evidence.extend(after.evidence);
    }
    for f in report["findings"].as_array().into_iter().flatten() {
        let Some(key) = f["object"].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        if !state.contains_key(key) && !base.contains_key(key) {
            continue;
        }
        scope.insert(key.into());
        let reason = evidence.entry(key.to_owned()).or_default();
        reason
            .causes
            .insert(f["code"].as_str().unwrap_or("REVIEW").into());
        if reason.source.is_empty() {
            reason.line = f["line"].as_u64().unwrap_or(0) as usize;
            reason.source = f["source"].as_str().unwrap_or("input").into()
        }
    }
    let (mut total, mut indexed, mut gaps) = (0usize, 0usize, 0usize);
    let mut by_kind = Map::new();
    let mut details = vec![];
    for key in scope {
        let Some(o) = state.get(&key).or_else(|| base.get(&key)) else {
            continue;
        };
        total += 1;
        let context = if state.contains_key(&key) { state } else { base };
        let opaque = o.platform_change.is_none() && !extended::structured(&o.kind) && o.kind != "ltm rule"
            && crate::dns::recovery_rank(o, release).is_none()
            && crate::dns::site_rank(o, context, release).is_none()
            && !crate::extra_recovery::supported(o, context, release)
            && !crate::isolated_recovery::supported(o, context, release)
            && !crate::apm_recovery::supported(o, context, release)
            && crate::apm_recovery::deny_rank(o,context,release).is_none()
            && !crate::firewall::supported(o, context, release)
            && !(o.kind == "net dns-resolver"
                && crate::http_options::explicit_resolver(context, release) == Some(key.as_str()));
        let mut ev = evidence.remove(&key).unwrap_or_default();
        if opaque {
            indexed += 1;
            ev.causes.insert("OPAQUE".into());
        }
        if matches!(
            o.kind.as_str(),
            "ltm cipher group"
                | "ltm cipher rule"
                | "sys file ssl-cert"
                | "sys file ssl-key"
        ) || (o.kind == "asm policy" && !crate::asm_recovery::coverage(&key, base, state, release)) {
            ev.causes.insert("PARTIAL_MODEL".into());
        }
        if o.repeated {
            ev.causes.insert("FIELD_REPEAT".into());
        }
        if ev.causes.is_empty() {
            continue;
        }
        gaps += 1;
        *by_kind.entry(&o.kind).or_insert(0usize) += 1;
        if details.len() < 500 {
            let line = if ev.line > 0 { ev.line } else { o.line };
            let source = if ev.source.is_empty() {
                o.source
            } else {
                &ev.source
            };
            let fields = o
                .fields
                .iter()
                .filter(|(k, f)| {
                    f.line == line
                        && f.source == source
                        && k.len() < 64
                        && k.bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                })
                .map(|(k, _)| *k)
                .take(12)
                .collect::<Vec<_>>();
            details.push(json!({"object":key,"kind":o.kind,"source":source,"line":line,"fields_on_line":fields,"codes":ev.causes,"indexed_only":opaque,"removed":!state.contains_key(&key)}));
        }
    }
    let clear = total - gaps;
    let pct = if total == 0 {
        Value::Null
    } else {
        json!(((clear as u64 * 1000 / total as u64) as f64) / 10.0)
    };
    report["strict"] = json!(strict);
    report["coverage"] = json!({"scope":if all{"configuration"}else{"change_and_dependencies"},"in_scope":total,"clear":clear,"percent":pct,"gap_count":gaps,"indexed_only":indexed,"by_kind":by_kind,"gaps":details,"truncated":gaps>details.len()});
    if strict && gaps > 0 && report["status"] == "PASS" {
        report["status"] = json!("REVIEW");
        report["finding_count"] = json!(report["finding_count"].as_u64().unwrap_or(0) + 1);
        report["findings"].as_array_mut().unwrap().push(json!({"level":"REVIEW","code":"STRICT_COVERAGE","source":"coverage","line":0,"object":"","message":format!("Strict mode requires review of {gaps} object(s) in scope. See the coverage details.")}));
    }
}
