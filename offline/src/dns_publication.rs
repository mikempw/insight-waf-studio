//! Combined AFM and WAF service in front of two monitored DNS sites.
//! This model checks configuration ownership and removal only. A published
//! endpoint mismatch must remain visible even when every inverse is known.
use super::{body, graph, Scope, TMOS};
use crate::{Db, Set, Tok};

fn bounded(tokens: &[Tok], remaining: &mut usize) -> Option<()> {
    *remaining = remaining.checked_sub(tokens.len())?;
    for t in tokens {
        if let Some(group) = t.group.as_deref() {
            bounded(group, remaining)?;
        }
    }
    Some(())
}

// Keep both risks bound to one complete graph. The caller must also bind
// the original inventory before admitting an inverse or attachment.
pub(crate) fn firewall_site(
    state: &Db,
    release: Option<[u32; 4]>,
) -> Option<(&'static str, &'static str)> {
    // The APM comparison starts with one additional nominal module. It must
    // stay unchanged and cannot substitute for the other four modules.
    let apm = state.contains_key("sys provision apm");
    if release != TMOS || state.len() != 21 + usize::from(apm) {
        return None;
    }
    let base = [
        "sys global-settings",
        "sys provision ltm",
        "sys provision asm",
        "sys provision gtm",
        "sys provision afm",
    ];
    let mut names = Set::new();
    let mut budget = 512;
    let mut policy = None;
    for (k, o) in state {
        if o.repeated || o.duplicate_scalar.is_some() {
            return None;
        }
        for f in o.fields.values() {
            bounded(&f.args, &mut budget)?
        }
        if base.contains(&k.as_str()) || k == "sys provision apm" {
            let [field, value] = body(o)? else {
                return None;
            };
            let pair = if k == "sys global-settings" {
                ("hostname", "lab.example.invalid")
            } else {
                ("level", "nominal")
            };
            if o.source != "baseline"
                || field.group.is_some()
                || value.group.is_some()
                || (field.word, value.word) != pair
            {
                return None;
            }
        } else {
            if o.source != "candidate" || !names.insert(o.name.to_ascii_lowercase()) {
                return None;
            }
            if o.kind == "security firewall policy" && policy.replace(k).is_some() {
                return None;
            }
        }
    }
    if !base.iter().all(|k| state.contains_key(*k)) {
        return None;
    }
    let afm = crate::firewall::publication_policy(state)?;
    // Strip only the separately checked attachment edges for the existing
    // site validator. Neither the input nor the rollback graph is rewritten.
    let mut view = state.clone();
    if apm {
        view.remove("sys provision apm")?;
    }
    view.remove("sys provision afm")?;
    view.remove(policy?)?;
    for v in view.values_mut().filter(|o| o.kind == "ltm virtual") {
        v.fields.remove("fw-enforced-policy");
        v.fields.remove("fw-staged-policy");
    }
    match graph(&view, true)? {
        Scope::Firewall(reason) => Some((reason, afm)),
        _ => None,
    }
}
