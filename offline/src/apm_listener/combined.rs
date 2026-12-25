//! Structural rehearsal against a separate APM + ASM + LTM inventory.
//! Both policy bindings are checked in the original graph. The reduced
//! view below is only for matching the already supported LTM/APM forms.
//! Dependency discovery and all inverse commands use the original graph.
use super::{empty_policy_service, list, pair, val};
use crate::{asm_recovery, Db, Set, Tok};

pub(crate) fn combined(state: &Db, release: Option<[u32; 4]>) -> bool {
    service(state, release).is_some()
}

// An additional hazard describes a removable setting, never a working
// service. Keep it attached to the proof used by both checks and impact.
#[derive(Default)]
pub(crate) struct Service {
    pub(crate) hazard: Option<(&'static str, &'static str)>,
}

pub(crate) fn service(state: &Db, release: Option<[u32; 4]>) -> Option<Service> {
    (release == Some([17, 5, 1, 6])
        && (9..=21).contains(&state.len())
        && state.contains_key("sys provision asm")
        && state.contains_key("sys provision apm")
        && state.contains_key("sys provision ltm")
    ).then(|| graph(state, release))?
}

pub(super) fn bounded(items: &[Tok], left: &mut usize) -> Option<()> {
    *left = left.checked_sub(items.len())?;
    for item in items {
        if let Some(group) = &item.group {
            bounded(group, left)?;
        }
    }
    Some(())
}

fn graph(state: &Db, release: Option<[u32; 4]>) -> Option<Service> {
    let asm = state.get("sys provision asm")?;
    if asm.source != "baseline"
        || asm.repeated
        || !pair(Some(&asm.fields.get("<body>")?.args), "level", "nominal")
    {
        return None;
    }
    // Only the Deny variants add policy items, an agent and optional
    // customization or inherited TLS objects to the smaller service.
    let deny = state.values().any(|o| o.kind == "apm policy agent ending-deny");
    if !deny && state.len() > 14 {
        return None;
    }
    let mut budget: usize = 512;
    let mut names = Set::new();
    for o in state.values() {
        budget = budget.checked_sub(o.fields.len())?;
        for f in o.fields.values() {
            bounded(&f.args, &mut budget)?;
        }
        if o.source == "baseline" {
            continue;
        }
        if !names.insert(super::new_name(o, release)?) {
            return None;
        }
    }
    let (key, v) = state.iter().find(|(_, o)| o.kind == "ltm virtual")?;
    let mut view = state.clone();
    view.remove("sys provision asm")?;
    let profiles = list(v, "profiles")?;
    if !profiles.iter().any(|p| p.word == "/Common/websecurity") {
        // A separate nominal ASM stanza may be present without a WAF.
        // Policy or profile objects cannot disappear into this branch.
        if deny || v.fields.contains_key("policies")
            || state
                .values()
                .any(|o| matches!(o.kind.as_str(), "ltm policy" | "asm policy"))
        {
            return None;
        }
        return empty_policy_service(&view, release, false).map(|_| Service::default());
    }
    let [control, opts @ ..] = list(v, "policies")? else {
        return None;
    };
    let controller = state.get(&format!("ltm policy {}", control.word))?;
    let (policy_key, policy) = state.iter().find(|(_, o)| o.kind == "asm policy")?;
    if policy.line >= controller.line
        || controller.line >= v.line
        || policy.fields.len() != 5
        || !policy.fields.contains_key("active")
        || val(policy, "blocking-mode")? != "enabled"
        || val(policy, "policy-builder")? != "disabled"
        || !asm_recovery::policy(policy, release)
        || list(controller, "rules")?.len() != 2
    {
        return None;
    }
    let web = profiles
        .iter()
        .position(|p| p.word == "/Common/websecurity")?;
    if profiles.get(web + 1)?.group.as_deref() != Some(&[]) {
        return None;
    }
    let no_cookie_bridge = web == 0 && !v.fields.contains_key("persist");
    match (web, profiles.len(), opts) {
        // A single unconditional WAF policy, either stock TLS after
        // Web Security or SNI pairs after the access profile.
        (4, 12, []) | (0, 16, []) if deny => {
            if state.values().any(|o| o.kind == "ltm rule")
                || !asm_recovery::routed_binding(controller, state, release)
            {
                return None;
            }
        }
        _ if deny => return None,
        // Custom server TLS. A single unconditional ASM enable without
        // an ordinal was measured only in this profile order.
        (0, 12, [o]) if o.group.as_deref() == Some(&[]) => {
            let [asm, enable, k, target] = asm_recovery::single_action(controller, "asm", release)?
            else {
                return None;
            };
            if [asm.word, enable.word, k.word, target.word]
                != ["asm", "enable", "policy", policy.name.as_str()]
                || profiles[4].word != "/Common/http"
                || profiles[8].word == "/Common/serverssl"
            {
                return None;
            }
        }
        // Stock server TLS and one backend, or two backends with no server TLS.
        (4, 12, []) if profiles[8].word == "/Common/serverssl" => {
            if !asm_recovery::routed_binding(controller, state, release) {
                return None;
            }
        }
        (6, 10, [o]) if o.group.as_deref() == Some(&[]) => {
            if !asm_recovery::routed_binding(controller, state, release) {
                return None;
            }
        }
        _ => return None,
    }
    view.remove(policy_key)?;
    view.remove(&format!("ltm policy {}", control.word))?;
    let listener = view.get_mut(key)?;
    listener.fields.remove("policies")?;
    let stack = listener
        .fields
        .get_mut("profiles")?
        .args
        .first_mut()?
        .group
        .as_mut()?;
    stack.drain(web..web + 2);
    if deny {
        // Keep the original graph for all deletions. The reduced view
        // must independently satisfy the complete single-path Deny checks.
        return crate::apm_recovery::deny_graph(&view, release).then(Service::default);
    }
    if no_cookie_bridge
        && pair(stack[1].group.as_deref(), "context", "all")
        && pair(stack[3].group.as_deref(), "context", "all")
    {
        // Both explicit all-side attachments were also tested together.
        stack[1].group.as_mut()?.clear();
        stack[3].group.as_mut()?.clear();
    }
    // Only the stock client TLS form with an unconditional ASM binding
    // was observed with these pool and cookie settings. Validate the
    // complete reduced service before moving any warning into impact.
    if web == 6 {
        let listener = view.get(key)?;
        let hazard = crate::snat_recovery::access_risk(listener, &view, release)
            .or_else(|| crate::persistence_recovery::access_hazard(&view, release));
        if hazard.is_some() {
            return Some(Service { hazard });
        }
    }
    empty_policy_service(&view, release, no_cookie_bridge).map(|_| Service::default())
}
