//! Declaration-level rehearsal only. Never emit a device plan or authorize rollback.
use super::*;

fn same(left: &Db, right: &Db) -> bool {
    left.len() == right.len()
        && left.iter().all(|(key, obj)| {
            right.get(key).is_some_and(|other| obj.fields == other.fields)
        })
}

/// Check independently supplied pre/post snapshots and undo the observed prefix
/// in memory. Capture whole objects, including fields outside the merge.
pub fn replay(base: &str, change: &str, before: &str, after: &str) -> Value {
    let report = |reason: &str, count: usize| {
        let matched = reason == "MATCH";
        json!({"mode":"checkpoint","status":if matched {"REVIEW"} else {"FAIL"},
            "reason":reason,"restored_objects":count,"matches_baseline":matched,
            "native_verified":false,"rollback_gate":{"required":true,"verified":false,"status":"BLOCKED"}})
    };
    let mut inputs = Vec::new();
    for text in [base, change, before, after] {
        if text.len() > LIMIT {
            return report("SIZE", 0);
        }
        match parse(text, "checkpoint") {
            Ok(db) if !db.is_empty() && db.values().all(|o| !o.repeated) => inputs.push(db),
            _ => return report("AMBIGUOUS_INPUT", 0),
        }
    }
    let mut observed = inputs.pop().unwrap();
    let mut expected = inputs.pop().unwrap();
    let delta = inputs.pop().unwrap();
    let original = inputs.pop().unwrap();
    if !same(&original, &expected) {
        return report("BASELINE_DRIFT", 0);
    }
    let mut entries: Vec<_> = delta.into_iter().collect();
    entries.sort_by_key(|(_, o)| o.line);
    let mut journal = Vec::new();
    for (key, mut obj) in entries {
        if let Some(old) = expected.get(&key) {
            merge_fields(&key, &mut obj, old, &mut Vec::new());
            if obj.fields == old.fields {
                return report("NO_CHANGE", 0);
            }
        }
        let prior = expected.insert(key.clone(), obj);
        journal.push((key, prior));
    }
    if !same(&expected, &observed) {
        return report("POST_CHANGE_DRIFT", 0);
    }
    let count = journal.len();
    for (key, prior) in journal.into_iter().rev() {
        if let Some(old) = prior {
            observed.insert(key, old);
        } else {
            observed.remove(&key);
        }
    }
    if same(&original, &observed) {
        report("MATCH", count)
    } else {
        report("RESTORE_MISMATCH", 0)
    }
}

#[test]
fn retains_fields_and_blocks_ambiguous_or_stale_checkpoints() {
    let base = "ltm node /Common/n { address 192.0.2.1\n description old }";
    let edit = "ltm node /Common/n { description new }";
    let post = base.replace("old", "new");
    let result = replay(base, edit, base, &post);
    assert_eq!(result["reason"], "MATCH");
    assert_eq!(result["rollback_gate"]["verified"], false);
    assert_eq!(replay(base, edit, &post, &post)["reason"], "BASELINE_DRIFT");
    assert_eq!(replay(base, edit, base, edit)["reason"], "POST_CHANGE_DRIFT");
    assert_eq!(replay(base, base, base, base)["reason"], "NO_CHANGE");
    for bad in ["", "sys ntp {", &format!("{edit}\n{edit}")] {
        assert_eq!(replay(base, bad, base, &post)["reason"], "AMBIGUOUS_INPUT");
    }
}
