//! Inventory checks for TMSH ACL creation only. A key missing from the
//! parsed map does not prove that the proposed name is new. An alias or
//! pre-existing reference would invalidate the generated delete inverse.
use super::*;
use std::collections::BTreeSet;

fn local(s: &str) -> &str {
    let s = s.trim_matches('"');
    match s.rsplit_once('/') {
        Some((prefix, name)) if prefix.eq_ignore_ascii_case("/Common") => name,
        _ => s,
    }
}

// Only names in reference positions matter. A key like "rules" or a
// sibling entry with the same name as a new rule list is not a link.
fn refers(tokens: &[Tok], names: &BTreeSet<(&str, &str)>, group: &str) -> bool {
    let mut scope = group;
    for t in tokens {
        let found = if let Some(children) = &t.group {
            refers(children, names, scope)
        } else {
            !scope.is_empty() && names.contains(&(scope, local(t.word)))
        };
        if found {
            return true;
        }
        scope = match t.word {
            "address-lists" | "address-list" => "address-list",
            "rule-list" => "rule-list",
            "fw-enforced-policy" | "fw-staged-policy" | "policy" => "policy",
            "add" | "replace-all-with" => scope,
            _ => group,
        };
    }
    false
}

impl Script {
    pub(super) fn afm_inventory(
        &self,
        db: &Db,
        base: &str,
        network: &str,
        change: &str,
        undo: &str,
        target: &str,
    ) -> Option<Value> {
        let mut names = BTreeSet::new();
        for (line, span) in &self.parts {
            let mut words = self.text[span.clone()].split_ascii_whitespace();
            let mut action = words.next();
            if action == Some("tmsh") {
                action = words.next();
            }
            if action != Some("create")
                || !matches!(words.next(), Some("security" | "/security"))
                || words.next() != Some("firewall")
            {
                continue;
            }
            let (Some(kind @ ("policy" | "address-list" | "rule-list")), Some(name)) =
                (words.next(), words.next())
            else {
                continue;
            };
            if !names.insert((kind, local(name))) {
                return Some(error("candidate", *line, "Create each new AFM object once. Split replacements into separate changes and verify the intervening configuration."));
            }
        }
        if names.is_empty() {
            return None;
        }
        if target != "17.5.1.6" {
            return Some(error(
                "target",
                0,
                "AFM transaction checks require the exact TMOS release 17.5.1.6.",
            ));
        }
        for (source, text) in [
            ("baseline", base),
            ("network", network),
            ("candidate", change),
            ("rollback", undo),
        ] {
            if let Some(line) = conflicting_platform_header(text, target) {
                return Some(error(source,line,"The TMOS header conflicts with AFM transaction validation. Confirm the source export and target are both 17.5.1.6."));
            }
        }
        for (header, o) in db {
            // Do not accept an alternative spelling alongside a nominal
            // record. Duplicated exact headers already fail in parse().
            let mut words = header.split_ascii_whitespace();
            let module = words.next().unwrap_or_default().trim_start_matches('/');
            let section = words.next().unwrap_or_default();
            if module.eq_ignore_ascii_case("sys") && section.eq_ignore_ascii_case("provision") {
                if header != "sys provision afm"
                    && (o.name.is_empty() || words.any(|v| local(v).eq_ignore_ascii_case("afm")))
                {
                    return Some(error(o.source,o.line,"Ambiguous AFM provisioning inventory. Supply one canonical sys provision afm record."));
                }
                continue;
            }
            let firewall =
                module.eq_ignore_ascii_case("security") && section.eq_ignore_ascii_case("firewall");
            if firewall {
                let kind = words.next().unwrap_or_default().to_ascii_lowercase();
                if matches!(kind.as_str(), "policy" | "rule-list" | "address-list") {
                    let first = words.next();
                    if first.is_none()
                        || words.next().is_some()
                        || first.is_some_and(|v| names.contains(&(kind.as_str(), local(v))))
                    {
                        return Some(error(o.source,o.line,"Existing or ambiguous AFM object header. Select a new name and include the complete original inventory."));
                    }
                }
            }
            for (field, value) in &o.fields {
                let conflict = if matches!(o.kind.as_str(), "ltm virtual" | "net route-domain") {
                    matches!(*field, "fw-enforced-policy" | "fw-staged-policy")
                        && (o.repeated || refers(&value.args, &names, "policy"))
                } else if firewall {
                    // An existing opaque rule may point at one of these
                    // names, including through a short or quoted path.
                    refers(&value.args, &names, "")
                } else {
                    false
                };
                if conflict {
                    return Some(error(o.source,value.line,"An existing firewall binding may already use a proposed ACL name. Resolve the reference or choose an unreferenced name before modeling its removal."));
                }
            }
        }
        None
    }
}
