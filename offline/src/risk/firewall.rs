//! Describe only the intended attachment in the supplied configuration.
//! Neither a successful merge nor a readable virtual proves AFM is active.
use super::*;

pub(super) fn visibility(factors: &mut Vec<Value>, base: &Db, state: &Db, graph: &Value) {
    if graph["status"] != "COMPARED"
        || crate::firewall::provisioned(base)
        || factors
            .iter()
            .any(|item| item["code"].as_str().is_some_and(|c| c.starts_with("AFM_")))
    {
        return;
    }
    if let Some((code, reason)) = advisory(state, graph) {
        factor(factors, code, 30, reason);
    }
}

fn advisory(state: &Db, graph: &Value) -> Option<(&'static str, &'static str)> {
    let objects = graph["objects"].as_array()?;
    let mut policies = Set::new();
    let mut lists = Set::new();
    let mut listeners = Set::new();
    for row in rows(&graph["changes"]) {
        let id = number(&row["id"]);
        let Some(obj) = state.get(objects.get(id)?.as_str()?) else {
            continue;
        };
        match obj.kind.as_str() {
            "security firewall policy" | "security firewall rule-list" => {
                if obj.repeated || !checks::absolute(&obj.name) {
                    return None;
                }
                if obj.kind == "security firewall policy" {
                    policies.insert(obj.name.as_str());
                } else {
                    lists.insert(id);
                }
            }
            "ltm virtual" => {
                listeners.insert(obj.name.as_str());
            }
            _ => (),
        }
    }
    let declarations = !policies.is_empty() || !lists.is_empty();
    if !declarations && listeners.is_empty() {
        return None;
    }
    // An unchanged policy can reference a modified rule list. Use typed
    // graph edges instead of searching descriptions or guessing short names.
    if !lists.is_empty() {
        for (id, key) in objects.iter().enumerate() {
            let Some(name) = key.as_str()?.strip_prefix("security firewall policy ") else {
                continue;
            };
            if rows(&graph["after"]["dependencies"][id])
                .any(|ref_id| lists.contains(&number(ref_id)))
            {
                policies.insert(name);
            }
        }
    }
    let mut staged = false;
    let mut enforced = false;
    for (_, v) in state
        .range("ltm virtual ".to_owned()..)
        .take_while(|(key, _)| key.starts_with("ltm virtual "))
    {
        for (field, mode) in [
            ("fw-staged-policy", &mut staged),
            ("fw-enforced-policy", &mut enforced),
        ] {
            let Some(setting) = v.fields.get(field) else {
                continue;
            };
            let path = setting.val()?;
            if v.repeated || (path != "none" && !checks::absolute(path)) {
                return None;
            }
            if path != "none" && (listeners.contains(v.name.as_str()) || policies.contains(path)) {
                *mode = true;
            }
        }
    }
    match (staged,enforced) {
        (true,true) => Some(("AFM_BOTH_MODES", "The affected listeners request both staged and enforced firewall policies. Verify the target AFM inventory, compare the two modes and test traffic before deployment.")),
        (true,false) => Some(("AFM_STAGE_ONLY","The affected firewall attachment is staged only. Verify the target AFM inventory and inspect staged matches before relying on any enforcement.")),
        (false,true) => Some(("AFM_ENFORCEMENT_UNVERIFIED","A listener requests an enforced firewall policy. Verify the target AFM inventory, read back the binding and test allowed and denied traffic.")),
        (false,false) if declarations => Some(("AFM_NO_LISTENER","No modeled listener reference to the changed firewall declarations was resolved. Verify the target AFM inventory and check listener, global and route-domain bindings.")),
        _ => None,
    }
}
