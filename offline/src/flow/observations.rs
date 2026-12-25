//! Compare caller-supplied HTTP samples with one static priority choice.
//! Samples cannot change the candidate, execution gates or rollback proof.
use super::*;

type Round = Vec<Option<(String, u16)>>;
pub(super) struct Observations(Map<String, Vec<Round>>);

const SHAPE: &str =
    "Use before, after or rollback with 1 to 16 rounds of 1 to 32 HTTP samples per round.";
const SAMPLE:&str="Supply an exact partition-qualified member with numeric port and HTTP status 100 through 599, or null for both fields.";

fn member_path(path: &str) -> bool {
    checks::endpoint(path).is_ok_and(|(name, port)| {
        checks::absolute(name)
            && path.len() <= 512
            && port > 0
            && path[name.len() + 1..] == port.to_string()
    })
}
fn sample(v: &Value) -> Result<Option<(String, u16)>, &'static str> {
    let pair = v.as_object().filter(|m| m.len() == 2).ok_or(SAMPLE)?;
    let name = pair.get("member").ok_or(SAMPLE)?;
    let code = pair.get("status").ok_or(SAMPLE)?;
    if name.is_null() && code.is_null() {
        return Ok(None);
    }
    let path = name.as_str().filter(|s| member_path(s)).ok_or(SAMPLE)?;
    let status = code
        .as_u64()
        .filter(|n| (100..=599).contains(n))
        .ok_or(SAMPLE)?;
    Ok(Some((path.to_owned(), status as u16)))
}

impl Observations {
    pub(super) fn parse(input: &Value) -> Result<Self, &'static str> {
        let entries = input.as_object().filter(|m| !m.is_empty()).ok_or(SHAPE)?;
        let mut phases = Map::new();
        for (phase, raw) in entries {
            if !matches!(phase.as_str(), "before" | "after" | "rollback") {
                return Err(SHAPE);
            }
            let mut rounds = Vec::new();
            for row in raw
                .as_array()
                .filter(|a| (1..=16).contains(&a.len()))
                .ok_or(SHAPE)?
            {
                let group = row
                    .as_array()
                    .filter(|a| (1..=32).contains(&a.len()))
                    .ok_or(SHAPE)?;
                rounds.push(group.iter().map(sample).collect::<Result<Round, _>>()?);
            }
            phases.insert(phase.clone(), rounds);
        }
        Ok(Self(phases))
    }

    pub(super) fn compare(
        &self,
        request: &Request,
        base: &Db,
        state: &Db,
        restored: Option<&Db>,
        flow: &Value,
    ) -> Value {
        let mut report = json!({"native_verified":false,"traffic_verified":false,"committed_recovery":false,"deployment_enabled":false});
        for (phase, rounds) in &self.0 {
            let expected = match phase.as_str() {
                "before" => target(base, request, &flow["before"]),
                "after" => target(state, request, &flow["after"]),
                "rollback" => {
                    restored.and_then(|db| target(db, request, &flow["rollback"]["trace"]))
                }
                _ => None,
            };
            report[phase] = compare(rounds, expected);
        }
        report
    }
}

// An active set is not a load-balancer prediction. Compare a singleton
// only, and never substitute an outage simulation for configured state.
fn target<'a>(db: &Db, q: &Request, t: &'a Value) -> Option<&'a str> {
    let priority = &t["priority"];
    if t["outcome"] != "POOL"
        || t["pool"] != t["default_pool"]
        || q.protocol != "tcp"
        || q.rd != 0
        || q.down.as_ref().is_some_and(|d| !d.is_empty())
        || t["matching_listeners"] != 1
        || t["unresolved_count"] != 0
        || t["match"]["exact_port"] != true
        || t["match"]["destination_prefix"] != listeners::width(q.dst)
        || !t["warnings"].as_array()?.is_empty()
        || t["translate_address"] != true
        || t["translate_port"] != true
        || t.get("egress").is_some() && t["egress"]["status"] != "CONFIGURED"
        || t["health"]["status"] == "UNRESOLVED"
        || priority["status"] != "MODELED"
        || priority["threshold_met"] != true
        || priority["active_count"] != 1
    {
        return None;
    }
    let listener = db.get(&format!("ltm virtual {}", t["virtual"].as_str()?))?;
    if listener.repeated
        || !checks::simple_http_listener(listener)
        || listener.fields.keys().any(|k| {
            !matches!(
                *k,
                "destination"
                    | "mask"
                    | "source"
                    | "ip-protocol"
                    | "pool"
                    | "profiles"
                    | "source-address-translation"
                    | "vlans"
                    | "vlans-enabled"
                    | "vlans-disabled"
                    | "translate-address"
                    | "translate-port"
                    | "enabled"
                    | "description"
            )
        })
    {
        return None;
    }
    if db.contains_key("ltm profile http /Common/http")
        || db.contains_key("ltm profile tcp /Common/tcp")
    {
        return None;
    }
    let pool = db.get(&format!("ltm pool {}", t["pool"].as_str()?))?;
    if pool.repeated
        || pool.fields.keys().any(|k| {
            !matches!(
                *k,
                "members"
                    | "description"
                    | "monitor"
                    | "min-active-members"
                    | "load-balancing-mode"
            )
        })
        || !matches!(
            val(pool, "load-balancing-mode"),
            None | Some("round-robin" | "ratio-member")
        )
    {
        return None;
    }
    let [active] = priority["active_members"].as_array()?.as_slice() else {
        return None;
    };
    let expected = active.as_str()?;
    let rows = t["members"].as_array()?;
    if !member_path(expected)
        || t["member_count"] != rows.len()
        || !rows.iter().all(|m| {
            m["port"].as_u64().is_some_and(|n| n > 0)
                && m["address"]
                    .as_str()
                    .and_then(listeners::ip)
                    .is_some_and(|(ip, rd)| {
                        rd == 0
                            && ip.is_ipv4() == q.dst.is_ipv4()
                            && !ip.is_unspecified()
                            && !ip.is_multicast()
                    })
        })
        || !rows.iter().any(|m| {
            m["member"] == expected && m["admin_disabled"] == false && m["priority_active"] == true
        })
    {
        return None;
    }
    Some(expected)
}

fn compare(rounds: &[Round], expected: Option<&str>) -> Value {
    let width = rounds.iter().map(Vec::len).max().unwrap_or_default();
    // A shortened last round must not turn a captured prefix into a
    // confirmation. Older incomplete rounds remain visible in the totals.
    let mut complete = rounds.len() >= 2 && expected.is_some();
    let mut all_matched = complete;
    let mut all_2xx = complete;
    let mut final_2xx = complete;
    let mut final_match = complete;
    let mut last_mismatch = false;
    let mut output = vec![];
    for (i, round) in rounds.iter().enumerate() {
        let (mut matched, mut unexpected, mut unknown, mut success) =
            (0usize, 0usize, 0usize, 0usize);
        let mut codes = Map::<u16, usize>::new();
        for observation in round {
            let Some((actual, code)) = observation else {
                unknown += 1;
                continue;
            };
            *codes.entry(*code).or_default() += 1;
            if (200..=299).contains(code) {
                success += 1
            }
            if let Some(member) = expected {
                if actual == member {
                    matched += 1
                } else {
                    unexpected += 1
                }
            }
        }
        let full = round.len() == width && unknown == 0;
        all_matched &= full && matched == width;
        all_2xx &= full && success == width;
        if i + 2 >= rounds.len() {
            complete &= full;
            final_match &= matched == width;
            final_2xx &= full && success == width;
            last_mismatch = unexpected > 0;
        }
        output.push(
            json!({"samples":round.len(),"matched":matched,"unexpected":unexpected,
      "unknown":unknown,"success":success,"http_statuses":codes}),
        );
    }
    let stable = complete && final_match;
    let (status, reason) = if expected.is_none() {
        ("UNRESOLVED","This phase needs an unambiguous HTTP pool with one active priority member and a comparable configured path.")
    } else if !complete {
        (
            "INCOMPLETE",
            "Supply two consecutive full final rounds without unknown samples.",
        )
    } else if last_mismatch {
        ("MISMATCH","The last round includes a different member. Check the endpoint labels, active priority groups and monitor state.")
    } else if !stable {
        ("UNSTABLE","The last round matches, but the preceding round does not. Collect another complete round.")
    } else if !final_2xx {
        ("STABLE","The final rounds match the expected member but include non-2xx responses. Review application errors separately.")
    } else if !all_matched || !all_2xx {
        ("STABLE","The final rounds match and returned 2xx responses. Review earlier inconsistent rounds or HTTP errors.")
    } else {
        ("STABLE","Both final rounds match the expected member and returned 2xx responses. This comparison cannot establish uptime or recovery.")
    };
    json!({"status":status,"stable":stable,"all_matched":all_matched,"all_2xx":all_2xx,"final_2xx":final_2xx,
      "rounds":output,"reason":reason,"expected_members":expected.into_iter().collect::<Vec<_>>()})
}
