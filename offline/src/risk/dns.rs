//! Static Wide IP configuration only. A checked inverse cannot prove a
//! returned record, availability, or the result of a query on the target.
use super::*;
use crate::dns::recovery::recovery_rank;

#[derive(Clone, Copy, PartialEq)]
enum Answer {
    Empty,
    Fallback,
}

fn answer(
    state: &Db,
    wide: &Obj,
    mut changed: bool,
    edited: &Set<&str>,
    release: Option<[u32; 4]>,
) -> Option<Answer> {
    // Restrict parsing to the bounded one- or two-pool Wide IP grammar.
    let rr = wide.kind.strip_prefix("gtm wideip ")?;
    recovery_rank(wide, release)?;
    let (options, _) = fields(&wide.fields.get("<body>")?.args, wide.source);
    let mut found = None;
    for (reference, _) in checks::pairs(options.get("pools")?.list()?) {
        let key = format!("gtm pool {rr} {}", reference.word);
        let pool = state.get(&key)?;
        // Only the modeled empty pool shapes and family-checked A/AAAA
        // fallback addresses qualify. Member-bearing pools, opaque options,
        // and ambiguous aliases cannot establish the absence of answers.
        recovery_rank(pool, release)?;
        let (settings, _) = fields(&pool.fields.get("<body>")?.args, pool.source);
        // Keep this assertion independent of any future expansion of
        // deletion support to additional pool types.
        if settings.contains_key("members") {
            return None;
        }
        let kind = match settings.get("load-balancing-mode").and_then(Field::val) {
            Some("fallback-ip") if settings.contains_key("fallback-ip") => Answer::Fallback,
            None | Some("round-robin") if !settings.contains_key("fallback-ip") => Answer::Empty,
            _ => return None,
        };
        if found.replace(kind).is_some_and(|previous| previous != kind) {
            return None;
        }
        changed |= edited.contains(key.as_str());
    }
    found.filter(|_| changed)
}

pub(super) fn answer_factors(
    factors: &mut Vec<Value>,
    state: &Db,
    changes: &Value,
    release: Option<[u32; 4]>,
) {
    let edited: Set<_> = rows(changes)
        .filter(|row| row["action"] != "unchanged")
        .filter_map(|row| row["object"].as_str())
        .filter(|key| key.starts_with("gtm wideip ") || key.starts_with("gtm pool "))
        .collect();
    if edited.is_empty() {
        return;
    }
    let (mut empty, mut fallback) = (false, false);
    for (key, wide) in state
        .range("gtm wideip ".to_owned()..)
        .take_while(|(key, _)| key.starts_with("gtm wideip "))
    {
        match answer(state, wide, edited.contains(key.as_str()), &edited, release) {
            Some(Answer::Empty) => empty = true,
            Some(Answer::Fallback) => fallback = true,
            None => (),
        }
        if empty && fallback {
            break;
        }
    }
    if empty {
        factor(factors, "DNS_EMPTY_ANSWER", 30,
            "A Wide IP references only pools without members or a fallback address. Configure the intended records and verify DNS answers on the target.");
    }
    if fallback {
        factor(factors, "DNS_FALLBACK_ONLY", 30,
            "A Wide IP references only fallback IP addresses without pool members. Confirm each address, test DNS answers and check service reachability and failover.");
    }
}
