//! Strictly diagnostic removal after a timing warning. No rollback script
//! or authorization is returned. The original report remains blocked.
use super::*;

fn only_warning(report: &Value, key: &str, removed: bool, count: usize) -> bool {
    let coverage = &report["coverage"];
    let gap = &coverage["gaps"][0];
    report["strict"] == true
        && coverage["truncated"] == false
        && coverage["in_scope"] == count
        && coverage["gap_count"] == 1
        && gap["object"] == key
        && gap["removed"] == removed
        && gap["indexed_only"] == false
        && gap["codes"] == json!(["MONITOR_TIMING"])
}

pub(crate) fn monitor_removal(
    report: &Value,
    base: &Db,
    state: &Db,
    release: Option<[u32; 4]>,
    now: u64,
) -> Option<Value> {
    let [warning, gate] = report["findings"].as_array()?.as_slice() else {
        return None;
    };
    let key = warning["object"].as_str()?;
    if warning["code"] != "MONITOR_TIMING"
        || warning["level"] != "REVIEW"
        || warning["source"] != "candidate"
        || gate["code"] != "ROLLBACK_REQUIRED"
        || report["forward_status"] != "REVIEW"
        || base.len() != 3
        || !crate::dns::modeled_lab(base)
    {
        return None;
    }
    crate::cadence::warning_service(state, key, release)?;
    let keys = differences(base, state);
    if keys.len() + base.len() != state.len()
        || keys.iter().any(|k| base.contains_key(k))
        || !only_warning(report, key, false, keys.len())
    {
        return None;
    }
    let text = plan::render(base, state, &keys, release).ok()?;
    let script = Script::new(&text).ok()?;
    let mut restored = state.clone();
    let reverse = Batch::play(&mut restored, &script, "rollback", release);
    if reverse.stopped
        || reverse.cancelled
        || reverse.journal.len() != keys.len()
        || !differences(base, &restored).is_empty()
    {
        return None;
    }
    let ordered: Vec<_> = reverse
        .journal
        .iter()
        .map(|step| step.key.as_str())
        .collect();
    let roots: Set<_> = ordered.iter().map(|s| s.to_string()).collect();
    if roots.len() != keys.len()
        || !keys.iter().all(|k| roots.contains(k))
        || !text
            .lines()
            .eq(ordered.iter().map(|object| format!("delete {object}")))
    {
        return None;
    }
    let mut result = reverse.validate(state, &restored, json!({}), release, now);
    if result["status"] != "PASS" || result["finding_count"] != 0 {
        return None;
    }
    // The ordinary strict check must preserve the original timing gap on
    // the removed monitor and find nothing else, including on the baseline.
    coverage::attach(
        &mut result,
        state,
        &restored,
        &roots,
        false,
        release,
        now,
        true,
    );
    if result["status"] != "REVIEW"
        || result["finding_count"] != 1
        || result["findings"][0]["code"] != "STRICT_COVERAGE"
        || !only_warning(&result, key, true, keys.len())
    {
        return None;
    }
    Some(
        json!({"status":"MODELED_REMOVAL_ONLY","ordered_objects":ordered,
        "matches_baseline":true,"native_verified":false,"deployment_enabled":false}),
    )
}

// A final-state diff cannot see the monitor after an entire service is
// created and torn down. Follow the old listener and pool in the deletion
// journal. Require the references to belong to objects created in this
// batch. Never transfer this result to a later, separate rollback.
impl Batch<'_> {
    pub(super) fn removed_service_monitors(&self) -> Set<usize> {
        let mut created = Map::new();
        let mut pools = Map::new();
        let mut monitors = Map::new();
        let mut conflicts = Set::new();
        for entry in &self.journal {
            let step = &self.trace[entry.step - 1];
            if step["action"] == "create" {
                created.insert(entry.key.as_str(), entry.step);
                continue;
            }
            if step["action"] != "delete" {
                continue;
            }
            let Some(start) = created.remove(entry.key.as_str()) else {
                continue;
            };
            let Some(old) = entry.old.as_ref() else {
                continue;
            };
            match old.kind.as_str() {
                "ltm virtual" => {
                    if let Some(pool) = old.fields.get("pool").and_then(Field::val) {
                        pools.insert(pool, start);
                    }
                }
                "ltm pool" if pools.get(old.name.as_str()).is_some_and(|&vip| start < vip) => {
                    if let Some(name) = old.fields.get("monitor").and_then(Field::val) {
                        monitors.insert(name, start);
                    }
                }
                "ltm monitor http" | "ltm monitor tcp"
                    if monitors.get(old.name.as_str()).is_some_and(|&pool| start < pool) =>
                {
                    conflicts.insert(entry.step);
                }
                _ => {}
            }
        }
        conflicts
    }
}
