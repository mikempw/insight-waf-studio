//! Configured pool checks only. A monitor vote is a distinct check per
//! member, never a count of consecutive probe attempts or an elapsed time.
use super::*;

const FORM: &str =
    "Use one pool monitor, checks joined by and, or a valid minimum of up to 32 distinct checks.";
const REF: &str = "Resolve each monitor to one full path and a compatible stock parent. Check for missing names, overrides, cycles and unsupported settings.";
const OVERRIDE: &str = "Review node and member monitor settings separately. A single pool-wide check threshold cannot describe these members.";

fn expression<'a>(args: &[Tok<'a>]) -> Result<(&'static str, Vec<&'a str>, usize), &'static str> {
    let (mode, names, required) = match args {
        [m, n, group] if m.word == "min" => {
            let list = group.group.as_deref().ok_or(FORM)?;
            if list.is_empty() || list.len() > 32 || list.iter().any(|t| t.group.is_some()) {
                return Err(FORM);
            }
            let required = n
                .word
                .parse::<usize>()
                .ok()
                .filter(|v| *v > 0 && *v <= list.len() && v.to_string() == n.word)
                .ok_or(FORM)?;
            (
                "MIN",
                list.iter().map(|t| t.word).collect::<Vec<_>>(),
                required,
            )
        }
        _ if args.len() <= 63 && args.len() % 2 == 1 => {
            if args
                .iter()
                .enumerate()
                .any(|(i, t)| t.group.is_some() || (i % 2 == 1 && t.word != "and"))
            {
                return Err(FORM);
            }
            let names = args.iter().step_by(2).map(|t| t.word).collect::<Vec<_>>();
            let n = names.len();
            (if n == 1 { "SINGLE" } else { "AND" }, names, n)
        }
        _ => return Err(FORM),
    };
    let mut seen = Set::new();
    for name in &names {
        if name.len() > 256 || !checks::absolute(name) || !seen.insert(*name) {
            return Err("Use distinct, partition-qualified monitor names. Repeated names cannot be counted as independent checks.");
        }
    }
    Ok((mode, names, required))
}

// Only expose references and timing fields. Never copy arbitrary monitor
// payloads (send, receive, credentials, scripts) into request diagnostics.
fn definitions(db: &Db, names: &[&str]) -> Result<Value, &'static str> {
    let mut lookup = Map::new();
    for (i, (_, o)) in db
        .range("ltm monitor ".to_owned()..)
        .take_while(|(k, _)| k.starts_with("ltm monitor "))
        .enumerate()
    {
        if i >= 1024 {
            return Err(REF);
        }
        lookup
            .entry(o.name.as_str())
            .and_modify(|entry| *entry = None)
            .or_insert(Some(o));
    }
    let mut resolved = json!({});
    for &name in names {
        let mut parent = name;
        let mut kind = None;
        let mut seen = Set::new();
        loop {
            if checks::stock("ltm monitor", parent) {
                if !matches!(parent, "/Common/http" | "/Common/https" | "/Common/tcp")
                    || lookup.contains_key(parent)
                    || kind.is_some_and(|k| parent.strip_prefix("/Common/") != Some(k))
                {
                    return Err(REF);
                }
                break;
            }
            if seen.len() >= 8 || !seen.insert(parent) || !checks::absolute(parent) {
                return Err(REF);
            }
            let o = lookup.get(parent).copied().flatten().ok_or(REF)?;
            let actual = o.kind.strip_prefix("ltm monitor ").ok_or(REF)?;
            if !matches!(actual, "http" | "https" | "tcp")
                || kind.is_some_and(|k| k != actual)
                || o.repeated
            {
                return Err(REF);
            }
            // Configuration acceptance cannot predict the application's reply,
            // the selected path, or the actions needed for a disabled member.
            // Keep the trace closed and never interpolate monitor content.
            let has = |key: &str| o.fields.contains_key(key);
            if has("recv-disable") || has("reverse") {
                return Err("Check how the monitor interprets responses that disable or reverse a member. Verify the member state with real responses before relying on failover.");
            }
            if has("destination") || has("transparent") {
                return Err("Confirm which endpoint the monitor reaches from each member. A fixed address can stay healthy while a member fails.");
            }
            if has("manual-resume") || has("time-until-up") || has("up-interval") {
                return Err("Check the healthy interval, recovery delay and manual recovery settings. Test how a member rejoins after an outage.");
            }
            if has("send") || has("recv") {
                return Err("Confirm the application responds to the configured request and that an error response cannot pass the monitor.");
            }
            if !o
                .fields
                .keys()
                .all(|k| matches!(*k, "defaults-from" | "interval" | "timeout"))
            {
                return Err(REF);
            }
            kind = Some(actual);
            let next = val(o, "defaults-from")
                .filter(|p| checks::absolute(p))
                .ok_or(REF)?;
            let time = |key: &str| {
                if o.fields.contains_key(key) {
                    priority::number(&o.fields, key)
                        .filter(|n| *n > 0)
                        .map(Some)
                        .ok_or(REF)
                } else {
                    Ok(None)
                }
            };
            let interval = time("interval")?;
            let timeout = time("timeout")?;
            if interval.is_some() != timeout.is_some()
                || interval.zip(timeout).is_some_and(|(i, t)| i >= t)
            {
                return Err("Check the monitor timing. Use a positive interval and a longer timeout before interpreting failures.");
            }
            resolved[parent] = json!({"parent":next,"interval":interval,"timeout":timeout});
            parent = next;
        }
    }
    Ok(resolved)
}

// Apply one explicit hypothetical loss of the highest active tier. No
// health data are injected into the main trace or a requested outage.
fn failover(t: &Value) -> Option<Value> {
    let p = &t["priority"];
    if p["status"] != "MODELED" || p["threshold_met"] != true {
        return None;
    }
    let group = p["active_groups"].as_array()?.first()?.as_u64()?;
    let min = u32::try_from(p["min_active_members"].as_u64()?).ok()?;
    let rows = t["members"].as_array()?;
    if rows.len() > 128 || t["member_count"].as_u64()? != rows.len() as u64 {
        return None;
    }
    let down: Vec<_> = rows
        .iter()
        .filter(|m| m["priority_active"] == true && m["priority_group"] == group)
        .filter_map(|m| m["member"].as_str())
        .collect();
    if down.is_empty() {
        return None;
    }
    let lost: Set<_> = down.iter().copied().collect();
    let after = priority::activate(&mut rows.clone(), Some(min), None, |member| {
        lost.contains(member)
    });
    if after["status"] != "MODELED" {
        return None;
    }
    Some(
        json!({"status":if after["active_count"]==0 {"NO_CANDIDATES"} else {"MODELED"},
        "failed_group":group,"down_members":down,"active_groups":after["active_groups"],
        "active_members":after["active_members"],"threshold_met":after["threshold_met"]}),
    )
}

fn inspect(db: &Db, pool: &Obj, override_present: bool) -> Result<Value, &'static str> {
    let mut result = json!({"status":"OMITTED","mode":null,"monitors":[],"definitions":{},
        "required":null,"tolerated_failures":null,"failover":null,
        "reason":"No pool monitor is declared. Confirm the effective health checks separately.",
        "native_verified":false,"health_verified":false,"traffic_verified":false});
    if override_present {
        return Err(OVERRIDE);
    }
    if pool.repeated || pool.fields.keys().any(|k| *k == "or" || k.starts_with('/')) {
        return Err(FORM);
    }
    let Some(f) = pool.fields.get("monitor") else {
        return Ok(result);
    };
    // Parsed reference lists alone cannot distinguish a valid minimum
    // from spelling variants normalized by the configuration reader.
    match f.monitor_syntax {
        Some(MonitorSyntax::Bare) => return Err("Add of before the minimum monitor list. Use min N of { /Common/http /Common/tcp }."),
        Some(MonitorSyntax::Conjunction) => return Err("List monitor names separated by spaces inside min N of { ... }. Use and only between required checks outside a minimum list."),
        None => {}
    }
    if f.val() == Some("default") {
        return Err("The pool requests default monitoring. Confirm which checks apply before interpreting member health.");
    }
    if f.val() == Some("none") {
        result["status"] = json!("DISABLED");
        result["reason"] = json!(
            "Pool checks are explicitly disabled. This does not establish member availability."
        );
        return Ok(result);
    }
    let (mode, names, required) = expression(&f.args)?;
    result["definitions"] = definitions(db, &names)?;
    result["status"] = json!("MODELED");
    result["mode"] = json!(mode);
    result["monitors"] = json!(names);
    result["required"] = json!(required);
    result["tolerated_failures"] = json!(names.len() - required);
    result["reason"]=json!("Counts apply to distinct checks per member. Verify protocol compatibility, actual monitor state and recovery timing separately.");
    Ok(result)
}

pub(super) fn attach(db: &Db, pool: &Obj, t: &mut Value, override_present: bool, scenario: bool) {
    let mut h = inspect(db, pool, override_present).unwrap_or_else(|reason| {
        warn(t, reason);
        json!({"status":"UNRESOLVED","mode":null,"monitors":[],"definitions":{},
            "required":null,"tolerated_failures":null,"failover":null,"reason":reason,
            "native_verified":false,"health_verified":false,"traffic_verified":false})
    });
    if scenario && h["status"] == "MODELED" {
        h["failover"] = json!(failover(t));
    }
    t["health"] = h;
}
