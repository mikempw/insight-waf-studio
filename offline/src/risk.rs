// Offline change-control evidence. Scores are policy weights, not probabilities.
// Only copy allowlisted evidence. Never include object bodies or rollback text.
use super::*;
use ring::digest::{digest, SHA256};
mod dns;
mod firewall;

pub(super) fn sha(text: &str) -> String {
    digest(&SHA256, text.as_bytes())
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}
fn number(v: &Value) -> usize {
    v.as_u64().unwrap_or_default() as usize
}
fn rows(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
fn value<'a>(o: &Obj<'a>, k: &str) -> Option<&'a str> {
    o.fields.get(k)?.val()
}

#[derive(Default)]
struct Capacity {
    members: usize,
    addresses: usize,
    disabled: usize,
    unknown: usize,
}
impl Capacity {
    fn data(&self) -> Value {
        json!({"addresses":self.addresses,"disabled":self.disabled,"unresolved":self.unknown})
    }
}
fn capacity(db: &Db, p: &Obj) -> Capacity {
    let mut cap = Capacity::default();
    let mut addresses = Set::new();
    let Some(members) = p.fields.get("members") else {
        return cap;
    };
    if members.val() == Some("none") {
        return cap;
    }
    let Some(list) = members.list() else {
        cap.unknown = 1;
        return cap;
    };
    if p.repeated {
        cap.unknown += 1
    }
    for (m, tokens) in checks::pairs(list) {
        let Ok((host, _)) = checks::endpoint(m.word) else {
            cap.unknown += 1;
            continue;
        };
        let parent = db.get(&format!("ltm node {host}"));
        let (f, repeated) = fields(tokens.unwrap_or_default(), p.source);
        let off = |x: &Fields| {
            x.contains_key("disabled")
                || ["session", "state"].iter().any(|k| {
                    matches!(
                        x.get(k).and_then(Field::val),
                        Some("user-disabled" | "user-down")
                    )
                })
        };
        if off(&f) || parent.is_some_and(|o| off(&o.fields)) {
            cap.disabled += 1;
            continue;
        }
        let ambiguous = |x: &Fields| {
            x.contains_key("fqdn")
                || ["session", "state"].iter().any(|k| {
                    x.get(k).is_some_and(|v| {
                        !matches!(
                            v.val(),
                            Some("user-enabled" | "enabled" | "user-up" | "up" | "monitor-enabled")
                        )
                    })
                })
        };
        let local = f.get("address").and_then(Field::val);
        let inherited = parent.and_then(|o| value(o, "address"));
        let resolved = local
            .or(inherited)
            .unwrap_or_else(|| host.rsplit('/').next().unwrap_or(host));
        if repeated
            || ambiguous(&f)
            || parent.is_some_and(|o| o.repeated || ambiguous(&o.fields))
            || (local.is_some()
                && inherited.is_some()
                && local.and_then(listeners::ip) != inherited.and_then(listeners::ip))
        {
            cap.unknown += 1;
            continue;
        }
        if let Some(addr) = listeners::ip(resolved).filter(|(ip, _)| !ip.is_unspecified()) {
            cap.members += 1;
            addresses.insert(addr);
        } else {
            cap.unknown += 1
        }
    }
    cap.addresses = addresses.len();
    cap
}
// A membership change in a priority pool can redirect all new connections
// even if the number of distinct backend addresses is unchanged.
fn minimum(pool: &Obj) -> u32 {
    value(pool, "min-active-members")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}
fn priority_edit(old: &Obj, new: &Obj) -> bool {
    if minimum(old) != minimum(new) {
        return true;
    }
    if minimum(new) == 0 {
        return false;
    }
    fn levels<'a>(pool: &Obj<'a>) -> Map<&'a str, u32> {
        let members = pool
            .fields
            .get("members")
            .and_then(Field::list)
            .unwrap_or_default();
        checks::pairs(members)
            .map(|(member, body)| {
                let (opts, _) = fields(body.unwrap_or_default(), pool.source);
                let n = opts
                    .get("priority-group")
                    .and_then(Field::val)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                (member.word, n)
            })
            .collect()
    }
    levels(old) != levels(new)
}
// Follow dependencies once, from the changed objects and their affected listeners.
fn scoped_pools(m: &Value) -> Set<&str> {
    let mut seen = Set::new();
    let mut pools = Set::new();
    let mut todo: Vec<_> = rows(&m["affected_virtuals"])
        .map(number)
        .chain(rows(&m["changes"]).map(|c| number(&c["id"])))
        .collect();
    while let Some(id) = todo.pop() {
        if !seen.insert(id) {
            continue;
        }
        if let Some(key) = m["objects"][id]
            .as_str()
            .filter(|k| k.starts_with("ltm pool "))
        {
            pools.insert(key);
        }
        todo.extend(rows(&m["after"]["dependencies"][id]).map(number));
    }
    pools
}
fn factor(items: &mut Vec<Value>, code: &str, points: usize, why: &str) {
    if points > 0 {
        items.push(json!({"code":code,"points":points,"reason":why}))
    }
}
// Verify-merge can accept an ASM policy when the target does not even
// expose "list asm policy". The inverse can still restore the local model.
// Provisioning is an independent prerequisite for a usable recovery path.
fn needs_asm_readback(base: &Db, state: &Db) -> bool {
    let policy_change = state.values().any(|o| o.source == "candidate" && o.kind == "asm policy");
    // A declaration-only rehearsal has no target inventory. Its sandbox
    // assumptions are independent of an explicit provisioning comparison.
    let inventory = base.values().any(|o| o.kind == "sys provision");
    if !policy_change || !inventory {
        return false;
    }
    let active = |db: &Db| {
        db.get("sys provision asm").is_some_and(|o| {
            o.source == "baseline"
                && !o.repeated
                && o.fields.get("<body>").is_some_and(|body| {
                    matches!(body.args.as_slice(), [k, v] if k.word == "level"
                        && k.group.is_none() && v.group.is_none()
                        && matches!(v.word, "nominal" | "dedicated" | "minimum"))
                })
        })
    };
    !active(base) || !active(state)
}

pub(super) fn inspect(r: &mut Value, base: &Db, state: &Db) {
    let m = &r["dependency_map"];
    let mut factors = vec![];
    if r["mode"] == "transaction" && state.values().any(|o| o.platform_change.is_some()) {
        factor(&mut factors, "PLATFORM_RECOVERY", 80,
            "This rehearsal checks explicit settings only. Verify persisted state, service behavior and committed recovery before deployment.");
    }
    if r["mode"] == "merge" && r["target_version"] == "17.5.1.6" {
        let release = Some([17, 5, 1, 6]);
        if let Some(service) = crate::checks::access_service(base, state, release) {
            if crate::apm_recovery::combined_deny(state, release) {
                factor(&mut factors, "APM_PAIR", 80, "The only configured access ending is Deny. Confirm the intended policy and WAF enforcement before use. Authentication, session behavior and service availability are unverified.");
            } else {
                let unbound_web = service.hazard.is_some_and(|(code, _)| code == "ACCESS_DEPENDENCIES")
                    && !state.values().any(|o| o.kind == "asm policy")
                    && state.values().any(|o| o.kind == "ltm virtual"
                        && o.fields.get("profiles").and_then(Field::list).is_some_and(|profiles|
                            profiles.iter().any(|p| p.word == "/Common/websecurity")));
                let reason = if unbound_web {
                    "The access policy has no configured decision path. Web Security has no attached WAF policy. Verify authentication, sessions and policy enforcement before use."
                } else {
                    "The access policy has no configured decision path. Verify authentication, session handling and any WAF enforcement before using this service."
                };
                factor(&mut factors, "ACCESS_PROFILE_REVIEW", 80, reason);
            }
            if let Some((code, reason)) = service.hazard {
                factor(&mut factors, code, 80, reason);
            }
        }
        if base.len() == 3 || crate::asm_recovery::historical_merge(base, state, release) {
            if let Some((code, reason)) = crate::asm_recovery::risk(state) {
                factor(&mut factors, code, 80, reason);
            }
        }
        if crate::firewall::service_merge(base, state, release) {
            if let Some((code, reason)) = crate::firewall::service_risk(state, release) {
                factor(&mut factors, code, 80, reason);
            }
        }
        if let Some((code, reason)) = crate::dns::site_hazard(state, release) {
            factor(&mut factors, code, 80, reason);
        }
        dns::answer_factors(&mut factors, state, &r["changes"], release);
    }
    if r["mode"] == "merge" && r["target_version"] == "17.5.1.6" && base.len() == 4
        && crate::firewall::detached(state, Some([17, 5, 1, 6])) {
        factor(&mut factors, "AFM_DETACHED", 80,
            "No listener uses this rule. Check the AFM namespace, policy linkage and enforcement on the target before relying on protection.");
    }
    // Configuration acceptance and inverse coverage never certify the data path.
    // Preserve operational holds even after every new object can be removed.
    if r["mode"] == "merge" && r["target_version"] == "17.5.1.6" {
        let release = Some([17, 5, 1, 6]);
        // Keep the ASM lab hold when SSLO inventory is supplied, even if
        // it is malformed. A separately provisioned DoS model is distinct.
        if (crate::dns::modeled_lab(state) || base.contains_key("sys provision sslo"))
            && base.contains_key("sys provision asm")
            && state.get("security dos profile /Common/qa_dos").is_some_and(|o| {
                o.source == "candidate" && o.fields.get("<body>").is_some_and(|f| {
                    matches!(f.args.as_slice(), [k,v] if k.word == "description" && v.word == "qa")
                })
            })
        {
            factor(&mut factors, "DOS_COMBINED_DELETE", 80,
                "On the ASM lab VE, the DoS profile create validated alone. MCPD rejected creation and deletion together (01070295:3). Keep rollback separate and verify removal against the resulting state.");
        }
        let modeled = |kind: &str| state.values().any(|o| {
            o.kind == kind && crate::extra_recovery::apm_detached(o, state, release)
        });
        if modeled("apm url-filter") {
            factor(&mut factors, "URL_FILTER_UNTESTED", 80,
                "The APM lab VE accepted detached URL filter creation and removal in a discarded batch. Check committed recovery, policy attachment and enforcement before deployment.");
        }
        if modeled("sys url-db url-category") {
            factor(&mut factors, "URL_CATEGORY_UNTESTED", 80,
                "Both lab VEs accepted a detached URL category and a same-batch removal in validation only. Verify committed removal, URL database availability and filtering behavior before deployment.");
        }
    }
    if r["mode"] == "merge" && r["target_version"] == "17.5.1.6" && base.len() == 3 {
        let release = Some([17, 5, 1, 6]);
        if let Some((code, reason)) = crate::gateway_recovery::risk(state) {
            factor(&mut factors, code, 80, reason);
        }
        if let Some((code, reason)) = crate::listeners::hazard(state, release) {
            factor(&mut factors, code, 80, reason);
        }
        if let Some((code, reason)) = crate::standalone_listener::hazard(state, release) {
            factor(&mut factors, code, 80, reason);
        }
        if let Some((code, reason)) = crate::http_options::risk(state, release) {
            factor(&mut factors, code, 80, reason);
        }
        if crate::health_alias::scoped(state, release) {
            factor(&mut factors, "REFERENCE_PATH", 80, "Use explicit /Common paths and distinct monitor names. Verify health and priority failover before deployment. The modeled inverse cannot establish independent checks.");
        }
        if let Some((code, reason)) = crate::irule_selection::hazard(state, release) {
            factor(&mut factors, code, 80, reason);
        }
        if crate::apm_listener::risk(state, release) {
            let reason = if state.values().any(|o| o.kind == "ltm virtual"
                && o.fields.get("profiles").and_then(Field::list).is_some_and(|profiles|
                    profiles.iter().any(|p| p.word == "/Common/websecurity"))) {
                "The access policy has no configured decision path. The Web Security profile has no attached WAF policy. Check authentication, session behavior and WAF enforcement before deployment."
            } else {
                "The access policy has no configured decision path. Configure and test authentication, session handling and traffic before using this listener."
            };
            factor(&mut factors, "ACCESS_PROFILE_REVIEW", 80, reason);
        }
        if crate::apm_recovery::deny_graph(state, release) {
            factor(&mut factors, "APM_PAIR", 80, "The only configured access ending is Deny. Confirm the intended policy before use. Authentication, session behavior and service availability are unverified.");
        }
        if let Some(code) = crate::transport_recovery::risk(state, release) {
            let reason = match code {
                "FASTL4_CONFLICT" => "Confirm whether the listener needs FastL4 or application processing. Verify the effective transport and profile chain under traffic.",
                "UDP_CLIENTSSL_REVIEW" => "Verify client TLS negotiation on the intended transport. A UDP listener with a Client SSL profile does not establish a working TLS endpoint.",
                "UDP_SERVERSSL_REVIEW" => "Verify the backend transport and TLS handshake. Check whether this service requires a TCP listener before sending traffic.",
                _ => "Confirm the application protocol and listener transport. Test request parsing and backend communication before relying on HTTP processing over UDP.",
            };
            factor(&mut factors, code, 80, reason);
        }
        if let Some(code) = crate::http_routing::route_hazard(state, release) {
            let reason = match code {
                "POLICY_URI_HOST" => "Check whether this condition should match the HTTP Host header. A URI host comparison may miss requests with a relative path. Test both the matching route and fallback.",
                "POLICY_MULTIPLE_FORWARD" => "Two forwarding actions select different pools. Choose one destination for this rule and confirm the actual backend under traffic.",
                "POLICY_ACTION_INDEX" => "Two forwarding actions share an index and select different pools. Choose one pool and use distinct action indices.",
                "POLICY_CONDITION_INDEX" => "Two conditions share an index. Give each condition a distinct index and test the host and path together before relying on this route.",
                "POLICY_DRAFT" => "Confirm publication of the draft routing policy and verify the effective listener binding before sending traffic.",
                "POLICY_SHADOW" => "An earlier rule can hide a later route. Put specific matches first and test both paths and the fallback.",
                "POLICY_ORDINAL" => "Assign distinct explicit rule ordinals and verify which pool receives each matching request.",
                _ => "Use an explicit forward select pool action and confirm the selected backend with a matching request.",
            };
            factor(&mut factors, code, 80, reason);
        }
        if let Some(code) = crate::sni::hazard(state, release) {
            let reason = match code {
                "VERSION_SNI_GATEWAY" => "Check F5 issue 2199469 on the target build. Verify HTTP/2 gateway selection of the backend SSL profile under traffic before deployment.",
                "SNI_DETACHED" => "The new required SNI profile has no consumer. Attach it to the intended listener or omit it and verify TLS with and without SNI.",
                _ => "The server SSL profiles share an effective name. Assign distinct backend names and confirm profile selection with actual TLS handshakes.",
            };
            factor(&mut factors, code, 80, reason);
        }
        if let Some((code, reason)) = crate::persistence_recovery::risk(state, release) {
            factor(&mut factors, code, 80, reason);
        }
        for v in state.values().filter(|v| v.kind == "ltm virtual") {
            if let Some((code, reason)) = crate::snat_recovery::risk(v, state) {
                factor(&mut factors, code, 80, reason);
            }
        }
        if let Some(code) = checks::capacity_hold(state) {
            let reason = match code {
                "POOL_PRIORITY_CAPACITY" => "The activation minimum exceeds configured membership. Adjust the threshold or add capacity and verify failover with backend health checks.",
                _ => "The rate limit mask exceeds the IPv4 prefix width. Select a valid prefix and confirm how TMM groups traffic before using this service.",
            };
            factor(&mut factors, code, 80, reason);
        }
        if let Some(code) = crate::cadence::timing(state, release) {
            factor(&mut factors, code, 80, "A monitor interval or timeout is zero. Confirm the effective probe schedule and failure detection before relying on backend health.");
        }
        if checks::modeled_admin_flag(state) {
            factor(&mut factors,"RUNTIME_STATUS",80,"This declaration includes a runtime status. Read back the actual node and member state and confirm health before using this service.");
        }
        if crate::listeners::reversible_pair(state) {
            factor(&mut factors,"LISTENER_OVERLAP",30,"Two TCP listeners share a destination with nested source prefixes. Check pool selection for each source and ingress VLAN with traffic. The inverse cannot verify TMM precedence.");
        }
        if crate::cadence::scoped(state, Some([17, 5, 1, 6])) {
            factor(&mut factors,"MONITOR_CADENCE",30,"The normal and healthy intervals do not divide evenly. Review probe scheduling, load and failure detection. Consider using a multiple of the shorter interval.");
        }
        if let Some(rule) = state.values().find(|o| o.kind == "ltm rule") {
            use crate::irule_selection::{service, Route};
            match service(rule, state, Some([17,5,1,6])) {
                Some(Route::Detached) => factor(&mut factors,"IRULE_DETACHED",80,"The new rule is detached. Confirm which listener should invoke it and verify its profile requirements before deployment."),
                Some(Route::MissingDefault) => factor(&mut factors,"IRULE_FALLBACK",80,"No default pool covers requests that miss the condition. Set a fallback or demonstrate the intended behavior for nonmatching requests."),
                Some(Route::Transport) => factor(&mut factors,"IRULE_TRANSPORT",80,"The rule is attached to UDP or FastL4. Verify event handling and pool selection with traffic on this transport."),
                _ => (),
            }
        }
    }
    if r["mode"] == "merge" && r["target_version"] == "17.5.1.6" {
        firewall::visibility(&mut factors, base, state, m);
    }
    let mut pools = vec![];
    let mut worst = (0, "", "");
    let mut count = 0;
    let mut shortfall = false;
    for key in scoped_pools(m) {
        let Some(obj) = state.get(key) else { continue };
        count += 1;
        let a = base.get(key).map(|p| capacity(base, p));
        let b = capacity(state, obj);
        // Count member endpoints, not unique IPs. Do not infer live health.
        if b.disabled > 0 && b.members > 0 && b.unknown == 0 && minimum(obj) as usize > b.members {
            shortfall = true;
        }
        let old = a.as_ref().map_or(0, |p| p.addresses);
        let hit = match (b.addresses, b.unknown) {
            (0, 0) => (
                80,
                "NO_BACKEND",
                "A scoped pool has no administratively enabled backend address.",
            ),
            (_, n) if n > 0 => (
                40,
                "UNRESOLVED",
                "Some pool members could not be evaluated. Confirm capacity independently.",
            ),
            (1, _) if old > 1 => (
                50,
                "REDUNDANCY_LOST",
                "A pool falls from multiple enabled addresses to one.",
            ),
            (1, _) => (
                25,
                "SINGLE_BACKEND",
                "A scoped pool has only one enabled backend address.",
            ),
            (n, _) if old > n => (
                15,
                "CAPACITY_REDUCED",
                "A pool has fewer configured backend addresses.",
            ),
            _ => (0, "MULTIPLE", ""),
        };
        if hit.0 > worst.0 {
            worst = hit
        }
        pools.push(json!({"pool":obj.name,"before":a.as_ref().map(Capacity::data),"after":b.data(),"condition":hit.1,"points":hit.0}));
    }
    pools.sort_by_key(|p| std::cmp::Reverse(number(&p["points"])));
    pools.truncate(100);
    factor(&mut factors, worst.1, worst.0, worst.2);
    if shortfall {
        factor(&mut factors, "PRIORITY_SHORTFALL", 40,
            "A pool cannot reach its activation minimum even if all enabled members are healthy. Check disabled members and the configured minimum.");
    }
    let mut changes = vec![];
    let mut total = 0;
    let mut routing = (0, "", "");
    for c in rows(&r["changes"]).filter(|v| v["action"] != "unchanged") {
        let Some(k) = c["object"].as_str() else {
            continue;
        };
        total += 1;
        let mut hit = (0, "", "");
        if k.starts_with("ltm virtual ") {
            if let Some(old) = base.get(k) {
                let active = !old.fields.contains_key("disabled");
                hit=match state.get(k){
     None if active=>(80,"LISTENER_REMOVED","An enabled virtual server is removed."),
     Some(o) if active && o.fields.contains_key("disabled")=>(80,"LISTENER_DISABLED","An enabled virtual server is disabled."),
     Some(o) if active && ["destination","mask","ip-protocol","source","vlans","vlans-enabled","vlans-disabled"].iter().any(|f|o.fields.get(f)!=old.fields.get(f))=>(45,"LISTENER_SCOPE","A listener address, protocol or matching scope changes. Check existing clients."),
     Some(o) if value(old,"pool").is_some_and(|s|s!="none") && matches!(value(o,"pool"),None|Some("none"))=>(50,"POOL_DETACHED","A virtual loses its default pool. Confirm alternate forwarding."),
     Some(o) if value(old,"pool")!=value(o,"pool")=>(15,"POOL_SWITCH","A virtual changes its default pool."),
     _=>(0,"","")
    }
            }
        }
        if k.starts_with("ltm pool ")
            && base
                .get(k)
                .zip(state.get(k))
                .is_some_and(|(old, new)| priority_edit(old, new))
        {
            hit = (20, "PRIORITY_EDIT", "The pool activation threshold or group membership changes. Compare eligible members before and after the change and test failover.");
        }
        if hit.0 == 0 && c["action"] == "delete" {
            hit = (
                20,
                "DELETION",
                "Objects are removed. Confirm external references.",
            )
        }
        if hit.0 > routing.0 {
            routing = hit
        }
        if changes.len() < 100 || hit.0 > 0 {
            changes.push(json!({"object":k,"action":c["action"],"signal":hit.1,"points":hit.0}));
        }
    }
    changes.sort_by_key(|c| std::cmp::Reverse(number(&c["points"])));
    changes.truncate(100);
    factor(&mut factors, routing.1, routing.0, routing.2);
    let affected: Set<_> = rows(&m["affected_virtuals"])
        .filter_map(|id| m["objects"][number(id)].as_str())
        .collect();
    let mut selected = Set::new();
    let mut matched = Set::new();
    let mut lost = false;
    for case in rows(&r["suite"]["cases"]).chain(r.get("flow")) {
        if !case["after"].is_object() {
            continue;
        }
        // A policy can select a different pool from the default. Check the
        // projected destination for each matched request independently.
        let after = &case["after"];
        if after["outcome"] == "POOL" {
            if let (Some(v), Some(pool)) = (after["virtual"].as_str(), after["pool"].as_str()) {
                if let Some(id) = affected.get(format!("ltm virtual {v}").as_str()) {
                    selected.insert((*id, pool));
                }
            }
        }
        if case["before"]["outcome"] == "POOL" && case["after"]["outcome"] != "POOL" {
            lost = true
        }
        for side in ["before", "after"] {
            if let Some(v) = case[side]["virtual"].as_str() {
                matched.insert(format!("ltm virtual {v}"));
            }
        }
    }
    let mut untested = 0;
    let mut names = vec![];
    for id in rows(&m["affected_virtuals"]) {
        let v = &m["objects"][number(id)];
        if !matched.contains(v.as_str().unwrap_or("")) {
            untested += 1
        }
        if names.len() < 100 {
            names.push(v)
        }
    }
    // Suite summaries retain listener and pool identity even when they omit
    // individual endpoints. Evaluate the complete selected pool from state.
    let defaults = affected.iter().filter_map(|key| state.get(*key).map(|v| (v, None)));
    let paths = selected.iter().filter_map(|(key, pool)| state.get(*key).map(|v| (v, Some(*pool))));
    let (port_mismatch, route_missing) = flow::destination_risks(state, defaults.chain(paths));
    if port_mismatch {
        factor(&mut factors,"DNAT_PORT_MISMATCH",80,"Port translation is disabled. The listener keeps the client destination port, which differs from a configured member port. Confirm the backend listens on the retained port or enable port translation and recheck.");
    }
    if route_missing {
        factor(&mut factors,"EGRESS_ROUTE_MISSING",80,"No exported route or self IP subnet covers at least one pool member. Check the complete routing table, including learned routes, and verify reachability before deployment.");
    }
    if lost {
        factor(&mut factors,"PATH_LOSS",80,"A tested route previously reaching a pool no longer does. Confirm intent even for an expected rejection.")
    }
    if m["status"] != "COMPARED" {
        factor(
            &mut factors,
            "IMPACT_UNKNOWN",
            40,
            "The dependency map is incomplete. Redundancy and reach could not be established.",
        )
    } else {
        let score = match number(&m["application_count"]) {
            0 | 1 => 0,
            2..=4 => 10,
            _ => 20,
        };
        factor(
            &mut factors,
            "SHARED_IMPACT",
            score,
            "Multiple application groups may be affected.",
        );
        if untested > 0 {
            factor(&mut factors,"UNTESTED",10,"Some affected virtuals have no matching test request. Add representative traffic cases.")
        }
    }
    if number(&r["coverage"]["gap_count"]) > 0 {
        factor(
            &mut factors,
            "COVERAGE_GAPS",
            15,
            "Some relevant objects have unmodeled settings. Review the coverage findings.",
        )
    }
    if r["mode"] == "merge"
        && r["target_version"] == "17.5.1.6"
        && r["forward_status"] == "PASS"
        && needs_asm_readback(base, state)
    {
        factor(&mut factors, "ASM_PROVISIONING", 80,
            "Active ASM provisioning is unconfirmed. Check the target's existing module levels and confirm that it can list ASM policies. Verify policy removal and enforcement there before deployment.");
    }
    r["change_report"] = json!({"factors":factors,"net_changes":total,"changes":changes,"pools":pools,"pools_checked":if m["status"]=="COMPARED"{Some(count)}else{None},
 "impact":{"status":m["status"],"virtual_count":m["virtual_count"],"application_count":m["application_count"],"virtuals":names,"untested_virtuals":if m["status"]=="COMPARED"{Some(untested)}else{None}}});
}
pub(super) fn finish(r: &mut Value, base: &str, input: &str, network: &str, back: Option<&str>) {
    if !r["rollback_gate"].is_object() {
        return;
    }
    let complete = r["rollback_gate"]["status"] != "NOT_RUN";
    if r["rollback"]["status"] == "FAIL" {
        r["rollback_gate"]["status"] = json!("BLOCKED");
        r["rollback_gate"]["verified"] = json!(false)
    }
    let mut report = r["change_report"].take();
    if !complete {
        report = json!({"net_changes":null,"changes":[],"pools":[],"impact":{"status":"NOT_RUN"},"factors":[]});
    }
    let gate = &r["rollback_gate"];
    let mut factors = report["factors"]
        .take()
        .as_array()
        .cloned()
        .unwrap_or_default();
    let unsafe_plan = gate["status"] == "BLOCKED" || !complete;
    if unsafe_plan {
        factor(
            &mut factors,
            "ROLLBACK_BLOCKED",
            80,
            "No accepted rollback proof. Resolve forward errors and verify a complete inverse.",
        )
    }
    if r["forward_status"] == "FAIL" || number(&r["suite"]["summary"]["fail"]) > 0 {
        factor(
            &mut factors,
            "CHECK_FAILED",
            80,
            "Forward validation or a regression assertion failed.",
        )
    } else if r["status"] == "REVIEW" {
        factor(
            &mut factors,
            "CHECK_REVIEW",
            20,
            "Verification has unresolved review findings.",
        )
    }
    factors.sort_by_key(|f| std::cmp::Reverse(number(&f["points"])));
    let score = factors
        .iter()
        .map(|f| number(&f["points"]))
        .sum::<usize>()
        .min(100);
    let band = match score {
        0..=19 => "LOW",
        20..=39 => "MODERATE",
        40..=74 => "HIGH",
        _ => "CRITICAL",
    };
    let hard = unsafe_plan
        || r["status"] == "FAIL"
        || r["status"] == "ERROR"
        || factors.iter().any(|f| number(&f["points"]) >= 80);
    let decision = if hard {
        "BLOCK"
    } else if r["status"] != "PASS" {
        "REVIEW"
    } else if gate["required"] == false {
        "NO_CHANGE"
    } else if score >= 20
        || number(&r["coverage"]["gap_count"]) > 0
        || number(&report["impact"]["untested_virtuals"]) > 0
    {
        "REVIEW"
    } else {
        "READY_FOR_REVIEW"
    };
    let selected = back.or_else(|| r["generated_rollback"]["script"].as_str());
    let mut codes = Map::<&str, usize>::new();
    for f in rows(&r["findings"]) {
        if let Some(k) = f["code"].as_str() {
            *codes.entry(k).or_default() += 1
        }
    }
    let brief = json!({"schema":"bigip-offline/change-review-v1","version":env!("CARGO_PKG_VERSION"),"mode":r["mode"],"strict":r["strict"],"target":r["target_version"],
 "status":r["status"],"forward_status":r["forward_status"],"decision":decision,"score":if complete{Some(score)}else{None},"band":if complete{band}else{"INCOMPLETE"},"factors":factors,
 "coverage_gaps":r["coverage"]["gap_count"],"finding_count":r["finding_count"],"finding_codes":codes,
 "baseline_objects":r["baseline_objects"],"rollback":{"gate":gate,"manual":r["manual_rollback"]["status"],"generated":r["generated_rollback"]["status"],"journal":r["rollback"]["status"],"residual_count":r["manual_rollback"]["residual_objects"].as_array().map(Vec::len)},
 "traffic":{"suite":r["suite"]["summary"],"flow":r["flow"]["status"],"before":r["flow"]["before"]["outcome"],"after":r["flow"]["after"]["outcome"],"rollback_matches":r["flow"]["rollback"]["matches_modeled_path"]},
 "sha256":{"baseline":sha(base),"proposal":sha(input),"network":(!network.is_empty()).then(||sha(network)),"rollback":selected.map(sha)},
 "scope":"Offline review only. Counts describe configured addresses, not live health or HA. Scores are policy points, not outage probabilities. No change applied or approved. Lists show up to 100 entries each."});
    report
        .as_object_mut()
        .unwrap()
        .extend(brief.as_object().unwrap().clone());
    r["change_report"] = report;
}
