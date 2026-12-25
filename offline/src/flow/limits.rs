//! Static pool settings, never counters, queue contents or admission decisions.
//! A member outage is not the same event as reaching a connection limit.
use super::*;

const QUEUE: &str = "queue-on-connection-limit";
const DEPTH: &str = "queue-depth-limit";
const TIME: &str = "queue-time-limit";
const RAMP: &str = "slow-ramp-time";
const TRIES: &str = "reselect-tries";
const ACTION: &str = "service-down-action";
const IMMEDIATE: &str = "service-down-immediate-action";
const CAP: &str = "connection-limit";
const CONTROLS: [&str; 6] = [QUEUE, DEPTH, TIME, RAMP, TRIES, ACTION];

// Omission and an explicit zero must remain distinct in diffs and recovery.
fn number(fields: &Fields, key: &str) -> Option<Option<u32>> {
    let Some(field) = fields.get(key) else {
        return Some(None);
    };
    let raw = field.val()?;
    let n = raw.parse::<u32>().ok()?;
    (raw == n.to_string()).then_some(Some(n))
}

#[derive(Default)]
pub(super) struct Members {
    rows: Vec<Value>,
    invalid: bool,
}

impl Members {
    // Called by the bounded member walk, before applying simulated outages.
    // Node caps can be shared across services. Never add or combine them.
    pub(super) fn record(&mut self, name: &str, opts: &Fields, node: Option<&Obj>) {
        if !opts.contains_key(CAP) && !node.is_some_and(|o| o.fields.contains_key(CAP)) {
            return;
        }
        let member = number(opts, CAP);
        let node = node.map_or(Some(None), |o| number(&o.fields, CAP));
        if member.is_none() || node.is_none() || name.len() > 512 {
            self.invalid = true;
            return;
        }
        self.rows.push(json!({
            "member": name, "connection_limit": member, "node_connection_limit": node
        }));
    }

    pub(super) fn attach(self, p: &Obj, v: &Obj, r: &mut Value) {
        if !self.invalid
            && self.rows.is_empty()
            && !v.fields.contains_key(IMMEDIATE)
            && !v.fields.contains_key(CAP)
            && !CONTROLS.iter().any(|k| p.fields.contains_key(*k))
        {
            return;
        }
        // Paired 17.5.1.6 declarations accepted a positive cap on just one
        // node or member. Listener-only and all-zero limits gave 0107006b.
        // This is a configuration prerequisite, not a runtime trigger.
        let missing = val(p, QUEUE) == Some("enabled")
            && !self.rows.iter().any(|row| {
                ["connection_limit", "node_connection_limit"]
                    .iter()
                    .any(|key| row[*key].as_u64().is_some_and(|n| n > 0))
            });
        let clear =
            !self.invalid && !p.repeated && !v.repeated && r["priority"]["status"] != "UNKNOWN";
        if clear && !missing {
            if let Some(policy) = configured(p, v, &self.rows) {
                r["limits"] = policy;
                return;
            }
        }
        let issue = if clear && missing {
            "Queueing needs a positive connection limit on at least one pool member or its node. A listener limit alone does not qualify."
        } else {
            "Resolve repeated, incomplete or unsupported connection limits, pool settings and member definitions before comparing admission policies."
        };
        warn(r, issue);
        r["limits"] = json!({
            "status":"UNRESOLVED", "queue_on_connection_limit":null, "queue_depth_limit":null,
            "queue_time_limit":null, "slow_ramp_time":null, "reselect_tries":null,
            "service_down_action":null, "service_down_immediate_action":null,
            "virtual_connection_limit":null, "member_limits":[],
            "reason":issue, "native_verified":false, "traffic_verified":false
        });
    }
}

fn configured(p: &Obj, v: &Obj, rows: &[Value]) -> Option<Value> {
    // Use the same typed vocabulary as the strict edit and inverse path.
    // Do not infer that a combination is valid just because it parses.
    for key in CONTROLS {
        let Some(f) = p.fields.get(key) else { continue };
        if !checks::control_value(&p.kind, key, f.val()?) {
            return None;
        }
    }
    if let Some(f) = v.fields.get(IMMEDIATE) {
        if !checks::control_value(&v.kind, IMMEDIATE, f.val()?) {
            return None;
        }
    }
    let enabled = val(p, QUEUE).map(|s| s == "enabled");
    let reason = match enabled {
        Some(true) => "Reaching a connection limit differs from losing all members. Live counters, queue occupancy and admission are unknown.",
        Some(false) => "Queueing is explicitly disabled. Configured queue limits alone do not enable it.",
        None if p.fields.contains_key(DEPTH) || p.fields.contains_key(TIME) => "Queue limits alone do not determine whether queueing is enabled.",
        None => "The configuration cannot determine live admission, retries, recovery timing or the fate of existing connections.",
    };
    Some(json!({
        "status":"CONFIGURED", "queue_on_connection_limit":enabled,
        "queue_depth_limit":number(&p.fields, DEPTH)?,
        "queue_time_limit":number(&p.fields, TIME)?,
        "slow_ramp_time":number(&p.fields, RAMP)?,
        "reselect_tries":number(&p.fields, TRIES)?,
        "service_down_action":val(p,ACTION), "service_down_immediate_action":val(v,IMMEDIATE),
        "virtual_connection_limit":number(&v.fields,CAP)?,
        "member_limits":rows, "reason":reason, "native_verified":false, "traffic_verified":false
    }))
}
