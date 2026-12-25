//! Track only the AFM links observed in 17.5.1.6 verification fixtures.
//! Keep the opaque-object and attachment reviews. Missing export entries
//! alone are not evidence of a deletion or a failed native validation.
mod bounded;
mod publication;
pub(crate) use publication::publication_policy;
mod commands;
mod literal;
pub(crate) use literal::{detached, removable};
pub(crate) use literal::supplemental::{service_merge, service_risk};
mod ports;
pub(crate) use ports::{port_range, diagnostic_ports};
pub(crate) use commands::{command_kind, create, provisioned};
pub(crate) use bounded::{attachment, still_referenced, supported};
use crate::{
    checks::{absolute, Results},
    parser::{fields, Db, Field},
};
use std::collections::BTreeSet;

pub(crate) const PORTS: &str = "security firewall port-list";
const POLICY: &str = "security firewall policy";
const RULES: &str = "security firewall rule-list";
const ADDRESSES: &str = "security firewall address-list";

// Both recorded profiles accepted some AFM declarations at merge time
// without exposing the corresponding TMSH namespace. Preserve the review.
pub(crate) fn namespace_hold(kind: &str, state: &Db, release: Option<[u32; 4]>) -> bool {
    release == Some([17, 5, 1, 6]) && matches!(kind, POLICY | RULES) && !provisioned(state)
}

pub(crate) fn check(
    out: &mut Results,
    state: &Db,
    changed: &BTreeSet<String>,
    removed: &BTreeSet<String>,
    all: bool,
    release: Option<[u32; 4]>,
) {
    if release != Some([17, 5, 1, 6]) {
        return;
    }
    for (key, obj) in state {
        if obj.kind == PORTS && obj.source == "candidate" && (all || changed.contains(key))
            && obj.fields.get("<body>").is_some_and(|body| {
                matches!(body.args.as_slice(), [field, values] if field.word == "ports" && values.group.is_some())
            })
        {
            out.issue(key, obj.source, obj.line, "AFM_PORT_LIST_FORMAT",
                "The paired 17.5.1.6 merge tests refused numeric firewall port-list declarations. Use explicit numeric ports in the rule or confirm the list on a provisioned AFM target.", false);
        }
        if obj.repeated || !matches!(obj.kind.as_str(), POLICY | RULES | "ltm virtual") {
            continue;
        }
        let mut link = |kind: &str, name: &str, line: usize| {
            if !absolute(name) {
                if all || changed.contains(key) {
                    out.issue(key, obj.source, line, "AFM_PATH",
                        "Use a partition-qualified AFM reference and verify the dependency on the target.", false);
                }
                return;
            }
            let target = format!("{kind} {name}");
            if kind == PORTS && (all || changed.contains(key))
                && !state.contains_key(&target) && !removed.contains(&target)
            {
                out.issue(key, obj.source, line, "AFM_PORT_LIST_REFERENCE",
                    "The firewall port list is missing from the export. Include the named list or correct the source or destination selector.", false);
            }
            if removed.contains(&target) && !state.contains_key(&target) {
                out.issue(key, obj.source, line, "REMOVED_DEPENDENCY",
                    &format!("The comparison removes {target} while this reference remains. Restore it or update the reference first."), true);
            }
            out.edges.entry(target).or_default().insert(key.clone());
        };
        if obj.kind == "ltm virtual" {
            for field in ["fw-enforced-policy", "fw-staged-policy"] {
                if let Some(f) = obj.fields.get(field) {
                    if let Some(name) = f.val().filter(|v| *v != "none") {
                        link(POLICY, name, f.line);
                    }
                }
            }
            continue;
        }
        let Some(body) = obj.fields.get("<body>") else {
            continue;
        };
        let (attrs, repeated) = fields(&body.args, obj.source);
        let Some(items) = attrs.get("rules").and_then(Field::list) else {
            continue;
        };
        if repeated || items.len() % 2 != 0 {
            continue;
        }
        for pair in items.chunks_exact(2) {
            let Some(block) = &pair[1].group else {
                continue;
            };
            if pair[0].group.is_some() {
                continue;
            }
            let (rule, repeated) = fields(block, obj.source);
            if repeated {
                continue;
            }
            if obj.kind == POLICY {
                if let Some(f) = rule.get("rule-list") {
                    if let Some(name) = f.val() {
                        link(RULES, name, f.line);
                    }
                    continue;
                }
            }
            for side in ["source", "destination"] {
                let Some(filter) = rule.get(side).and_then(Field::list) else {continue};
                let (attrs, repeated) = fields(filter, obj.source);
                // An empty per-name block still identifies a dependency.
                // Do not infer that the spelling is allowed on the device.
                if let Some(names) = attrs.get("port-lists").and_then(Field::list) {
                    if !repeated {
                        for (name, body) in crate::checks::pairs(names) {
                            if name.group.is_none() && body.is_none_or(<[_]>::is_empty) {
                                link(PORTS, name.word, name.line);
                            }
                        }
                    }
                }
                if let Some(names) = attrs.get("address-lists").and_then(Field::list) {
                    if !repeated && names.iter().all(|t| t.group.is_none()) {
                        for name in names {
                            link(ADDRESSES, name.word, name.line);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{checks, parser::parse};

    const LIST: &str = "security firewall rule-list /Common/qa_set { rules { qa_flow { action accept ip-protocol tcp source { address-lists { /Common/qa_addr } } } } }";
    const POLICY_TEXT: &str = "security firewall policy /Common/qa_guard { rules { qa_reference { rule-list /Common/qa_set } } }";
    const VIP: &str = "ltm virtual /Common/v { destination /Common/198.51.100.24:8443 ip-protocol tcp fw-enforced-policy /Common/qa_guard }";

    fn analyze(text: &str, removed: &str, release: [u32; 4]) -> Results {
        let state = parse(text, "candidate").unwrap();
        let removed = if removed.is_empty() {
            BTreeSet::new()
        } else {
            BTreeSet::from([removed.to_string()])
        };
        checks::check(&state, &BTreeSet::new(), &removed, true, Some(release))
    }

    #[test]
    fn references_propagate_to_both_listener_modes_without_authorizing() {
        for mode in ["enforced", "staged"] {
            let vip = VIP.replace("enforced", mode);
            let text = format!("{LIST}\n{POLICY_TEXT}\n{vip}");
            let result = analyze(&text, "", [17, 5, 1, 6]);
            assert!(!result.fail);
            assert!(
                result.edges["security firewall address-list /Common/qa_addr"]
                    .contains("security firewall rule-list /Common/qa_set")
            );
            assert!(result.edges["security firewall rule-list /Common/qa_set"]
                .contains("security firewall policy /Common/qa_guard"));
            assert!(result.edges["security firewall policy /Common/qa_guard"]
                .contains("ltm virtual /Common/v"));
            for code in ["OPAQUE", "AFM_ATTACHMENT_REVIEW"] {
                assert!(result.issues.iter().any(|f| f["code"] == code));
            }
        }
    }

    #[test]
    fn missing_export_is_not_equivalent_to_removal() {
        for (text, target) in [
            (LIST, "security firewall address-list /Common/qa_addr"),
            (POLICY_TEXT, "security firewall rule-list /Common/qa_set"),
            (VIP, "security firewall policy /Common/qa_guard"),
        ] {
            assert!(!analyze(text, "", [17, 5, 1, 6]).fail);
            let removed = analyze(text, target, [17, 5, 1, 6]);
            assert!(removed.fail);
            assert!(removed
                .issues
                .iter()
                .any(|f| f["code"] == "REMOVED_DEPENDENCY"));
            assert!(!analyze(text, target, [17, 5, 1, 5])
                .edges
                .contains_key(target));
        }
    }

    #[test]
    fn uncertain_syntax_never_proves_a_dependency() {
        let target = "security firewall rule-list /Common/qa_set";
        for text in [
            POLICY_TEXT.replace("rule-list", "description"),
            POLICY_TEXT.replace("rule-list", "rule-list /Common/other rule-list"),
            POLICY_TEXT.replace("/Common/qa_set", "qa_set"),
        ] {
            let r = analyze(&text, target, [17, 5, 1, 6]);
            assert!(!r.fail && !r.edges.contains_key(target));
            assert!(r.issues.iter().any(|f| f["code"] == "OPAQUE"));
        }
    }
}
