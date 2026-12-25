// Model the activated sets for new connections, never a load-balancing winner.
// The caller has already applied the trace's administrative filters.
use super::*;

pub(super) fn number(fields: &Fields, key: &str) -> Option<u32> {
    let Some(f) = fields.get(key) else {
        return Some(0);
    };
    let s = f.val()?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

pub(super) fn pool_issue(pool: &Obj) -> Option<&'static str> {
    if pool.repeated
        || pool
            .fields
            .get("members")
            .is_some_and(|f| f.list().is_none() && f.val() != Some("none"))
    {
        Some("Resolve repeated pool settings and use one explicit member list.")
    } else if pool.fields.keys().any(|s| s.starts_with("min-up-members")) {
        Some("Minimum-up thresholds require a separate availability review.")
    } else if number(&pool.fields, "min-active-members").is_none() {
        Some("Use one nonnegative integer for min-active-members.")
    } else {
        None
    }
}

// Only explicit administrative states can override the healthy assumption.
// Never coerce a runtime down indication or ambiguous attribute into a vote.
pub(super) fn supported(opts: &Fields, parent: Option<&Obj>, addr: &str) -> bool {
    let clear = |f: &Fields| {
        !f.contains_key("fqdn")
            && f.get("address").is_none_or(|s| s.val() == Some(addr))
            && f.get("session").is_none_or(|s| {
                matches!(
                    s.val(),
                    Some("user-enabled" | "user-disabled" | "monitor-enabled")
                )
            })
            && f.get("state")
                .is_none_or(|s| matches!(s.val(), Some("user-up" | "user-down" | "up")))
    };
    clear(opts)
        && parent.is_none_or(|o| {
            !o.repeated
                && !o.fields.contains_key("disabled")
                && !o.fields.contains_key("enabled")
                && clear(&o.fields)
        })
        && opts.iter().all(|(key, f)| match *key {
            "address" | "state" | "session" => true,
            "description" => f.val().is_some(),
            "connection-limit" | "priority-group" | "ratio" => number(opts, key).is_some(),
            _ => false,
        })
}

pub(super) fn activate(
    members: &mut [Value],
    minimum: Option<u32>,
    issue: Option<&str>,
    failed: impl Fn(&str) -> bool,
) -> Value {
    const ASSUMPTION: &str = "Assumes every administratively available member outside the simulated outage is healthy. No live health or traffic measured.";
    let unknown = || {
        json!({"status":"UNKNOWN","min_active_members":minimum,
        "active_groups":null,"active_members":null,"active_count":null,"threshold_met":null,
        "assumption":ASSUMPTION,"reason":issue.unwrap_or("Resolve missing or ambiguous priority settings."),"native_verified":false})
    };
    let mut counts = Map::new();
    for member in &mut *members {
        member["priority_active"] = Value::Null;
    }
    let Some(min) = minimum.filter(|_| issue.is_none()) else {
        return unknown();
    };
    let available =
        |m: &Value| m["admin_disabled"] == false && !failed(m["member"].as_str().unwrap());
    for member in members.iter().filter(|m| available(m)) {
        let Some(group) = member["priority_group"].as_u64() else {
            return unknown();
        };
        *counts.entry(group).or_insert(0u32) += 1;
    }
    let mut groups = Vec::new();
    let mut total = 0;
    // Activate entire tiers, including ties, even if the last tier exceeds
    // the threshold. Lower tiers stay on standby while the minimum is met.
    for (group, n) in counts.into_iter().rev() {
        if total >= min {
            break;
        }
        groups.push(group);
        total += n;
    }
    let mut active = vec![];
    for member in members {
        let tier = member["priority_group"].as_u64();
        let activated = tier
            .zip(groups.last())
            .is_some_and(|(id, last)| id >= *last);
        let selected = available(member) && (min == 0 || activated);
        member["priority_active"] = json!(selected);
        if selected {
            active.push(&member["member"]);
        }
    }
    json!({"status":if min == 0 {"DISABLED"} else {"MODELED"},
        "min_active_members":min,"active_groups":(min>0).then_some(groups),
        "active_members":active,"active_count":active.len(),"threshold_met":(min>0).then_some(total>=min),
        "assumption":ASSUMPTION,"reason":null,"native_verified":false})
}
