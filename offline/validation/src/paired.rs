//! Some provisioning checks require a single create in a minimal inventory.
//! Split only self-contained, non-referencing families, and only to estimate
//! forward acceptance. The complete batch retains every rollback/risk hold.
use crate::{positive, VERSION};
use serde_json::{json, Value};

fn simple_name(s: &str) -> bool {
    let Some(name) = s.strip_prefix("/Common/") else {
        return false;
    };
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}

fn listener(value: &str) -> bool {
    let Some((ip, port)) = value
        .strip_prefix("/Common/")
        .and_then(|s| s.split_once(':'))
    else {
        return false;
    };
    ip.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|a| a.is_documentation())
        && port
            .parse::<u16>()
            .is_ok_and(|n| n > 0 && n.to_string() == port)
}

pub(crate) fn lab(base: &str) -> bool {
    let mut modules = Vec::new();
    let mut host = false;
    for line in base.lines() {
        match line.split_ascii_whitespace().collect::<Vec<_>>().as_slice() {
            ["sys", "global-settings", "{", "hostname", name, "}"]
                if !host
                    && name.len() <= 253
                    && name.ends_with(".invalid")
                    && name.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    }) =>
            {
                host = true
            }
            ["sys", "provision", name, "{", "level", "nominal", "}"] => modules.push(*name),
            _ => return false,
        }
    }
    modules.sort_unstable();
    host && matches!(modules.as_slice(), ["apm" | "asm", "ltm"])
}

fn family(s: &str) -> Option<&'static str> {
    // Only allow fields without cross-group references. The LTM pool and
    // its consumer are one inseparable component with an explicit binding.
    let words: Vec<_> = s.split_ascii_whitespace().collect();
    let w = words.as_slice();
    if let ["ltm", "pool", pool, "{", "}", "ltm", "virtual", vs, "{", "destination", address, "pool", bound, "}"] =
        w
    {
        return (simple_name(pool) && simple_name(vs) && pool == bound && listener(address))
            .then_some("service");
    }
    if w == ["sys", "provision", "sslo", "{", "level", "nominal", "}"] {
        return Some("sslo");
    }
    if let ["auth", "partition", _, "{", "description", _, "}"] = w {
        return Some("partition");
    }
    let split = words.iter().position(|v| *v == "{")?.checked_sub(1)?;
    let (kind, tail) = words.split_at(split);
    if !simple_name(tail[0]) {
        return None;
    }
    let body = &tail[1..];
    match (kind, body) {
        (["asm", "policy"], ["{", "}"]) => Some("asm"),
        (["apm", "url-filter"], ["{", "description", _, "}"]) => Some("filter"),
        (
            ["security", "firewall", "rule-list"],
            ["{", "rules", "{", _, "{", "action", "accept", "ip-protocol", "tcp", "}", "}", "}"],
        ) => Some("firewall"),
        (["gtm", "datacenter"], ["{", "description", _, "}"]) => Some("datacenter"),
        (["ltm", "lsn-pool"], ["{", "members", "{", _, "}", "}"]) => Some("lsn"),
        (["pem", "policy"], ["{", "description", _, "}"]) => Some("pem"),
        (["ltm", "profile", "analytics"], ["{", "defaults-from", "/Common/analytics", "}"]) => {
            Some("analytics")
        }
        (["ltm", "rule"], ["{", "when", "HTTP_REQUEST", "{", "return", "}", "}"]) => Some("rule"),
        (["ltm", "profile", "client-ssl"], ["{", "defaults-from", "/Common/clientssl", "}"]) => {
            Some("tls")
        }
        (["net", "vlan"], ["{", "tag", tag, "}"])
            if !tail[0].eq_ignore_ascii_case("/Common/vlan")
                && tag
                    .parse::<u16>()
                    .is_ok_and(|v| (1..=4094).contains(&v) && v.to_string() == *tag) =>
        {
            Some("vlan")
        }
        (["sys", "application", "service"], ["{", "template", "none", "}"]) => Some("application"),
        (["cm", "device-group"], ["{", "type", "sync-only", "}"]) => Some("group"),
        (["security", "dos", "profile"], ["{", "description", _, "}"]) => Some("dos"),
        (["security", "anti-fraud", "profile"], ["{", "description", _, "}"]) => Some("fraud"),
        (["sys", "url-db", "url-category"], ["{", "display-name", _, "}"]) => Some("category"),
        _ => None,
    }
}

fn plausible(base: &str, part: &str) -> bool {
    let tx = bigip_offline::verify_config("merge", base, part, "", VERSION, 0, None, true);
    match tx["status"].as_str() {
        Some("PASS") => tx["rollback_gate"]["verified"] == true && tx["finding_count"] == 0,
        Some("REVIEW") => positive::classify(&tx, part).is_some(),
        _ => false,
    }
}

// Model the access profile with its explicit log and policy as one group.
// The complete listener must point to that profile, and the service with
// only that attachment removed must independently pass strict verification.
// Do not project either subcheck onto the safety decision of the whole batch.
fn access_service(tx: &Value, change: &str) -> Option<Value> {
    let mut access = String::new();
    let mut service = String::new();
    let mut profile = None;
    let mut access_keys = std::collections::BTreeSet::new();
    let mut service_keys = std::collections::BTreeSet::new();
    for obj in tx["changes"].as_array()? {
        let key = obj["object"].as_str()?;
        if key.starts_with("apm ") {
            access_keys.insert(key);
        } else {
            service_keys.insert(key);
        }
    }
    if access_keys.len() != 2
        || service_keys.len() < 5
        || service_keys.len() > 11
        || service_keys
            .iter()
            .filter(|s| s.starts_with("ltm virtual "))
            .count()
            != 1
    {
        return None;
    }
    for line in change.lines() {
        if line.starts_with("apm ") {
            match line.split_ascii_whitespace().collect::<Vec<_>>().as_slice() {
                ["apm", "policy", "access-policy", name, "{", "type", "access-policy", "}"]
                    if simple_name(name) => {}
                ["apm", "profile", "access", name, "{", "access-policy", policy, "log-settings", "{", "/Common/default-log-setting", "}", "}"]
                    if simple_name(name) && simple_name(policy) =>
                {
                    profile = Some(*name)
                }
                _ => return None,
            }
            access.push_str(line);
            access.push('\n');
        } else if line.starts_with("ltm virtual ") {
            let needle = format!(" {} {{ }}", profile?);
            let (before, after) = line.split_once(&needle)?;
            if !before.contains(" profiles { ")
                || !before.ends_with(" { context serverside }")
                // The same access profile can be the last attachment on a
                // Web Security service without cookie persistence. Keep the
                // HTTP requirement and recheck both full components below.
                || !(after.starts_with(" } persist { ")
                    || (before.contains(" /Common/websecurity { }")
                        && (before.contains(" /Common/http { }")
                            || before.contains(" /Common/http { context all }"))
                        && (after.starts_with(" } policies { ")
                            || after.starts_with(" } source-address-translation { "))))
                || change.matches(&needle).count() != 1
            {
                return None;
            }
            service.push_str(before);
            service.push_str(after);
            service.push('\n');
        } else if [
            "asm policy ",
            "ltm policy ",
            "net vlan ",
            "gtm pool a ",
            "gtm wideip a ",
            "security firewall policy ",
            "ltm node ",
            "ltm pool ",
            "ltm profile server-ssl ",
        ]
        .iter()
        .any(|s| line.starts_with(s))
        {
            service.push_str(line);
            service.push('\n');
        } else {
            return None;
        }
    }
    if change.lines().count() != service_keys.len() + access_keys.len()
        || service.contains(profile?)
    {
        return None;
    }
    let access_base="sys global-settings { hostname model.invalid }\nsys provision apm { level nominal }\nsys provision ltm { level nominal }\n";
    let service_base="sys global-settings { hostname model.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\nsys provision afm { level nominal }\nsys provision gtm { level nominal }\n";
    (positive::strict_example(access_base,&access,&access_keys)&&
      positive::strict_example(service_base,&service,&service_keys)).then(||json!({
      "prediction":"ACCEPTANCE_POSSIBLE","code":"ACCESS_SERVICE_COMPONENTS",
      "action":"The access policy and the remaining HTTPS service passed separate synthetic checks. Verify the combined attachment, access sessions and recovery on a provisioned sandbox."
    }))
}

// REVIEWs only. Three independent families may create four objects because
// the listener and its pool must stay together. Keep the broader two-family
// grammar unchanged. Only names may vary in the fixed component shapes.
fn triple(tx: &Value, base: &str, change: &str) -> Option<Value> {
    let changes = tx["changes"].as_array()?;
    if !matches!(changes.len(), 3 | 4)
        || change.len() >= 2048
        || !change.ends_with('\n')
        || change.contains(['\r', '\t'])
        || tx["status"] != "REVIEW"
        || tx["forward_status"] != "REVIEW"
        || tx["change_report"]["decision"] != "BLOCK"
        || tx["rollback_gate"]["verified"] != false
        || tx["baseline_objects"] != 3
        || tx["result_objects"] != 3 + changes.len()
        || tx["coverage"]["truncated"] != false
        || tx["coverage"]["in_scope"] != changes.len()
        || !["asm", "apm"].iter().any(|m| base == format!(
            "sys global-settings {{ hostname lab.example.invalid }}\nsys provision {m} {{ level nominal }}\nsys provision ltm {{ level nominal }}\n"
        ))
    {
        return None;
    }
    let mut objects = std::collections::BTreeSet::new();
    let mut names = std::collections::BTreeSet::new();
    let mut kinds = std::collections::BTreeSet::new();
    let mut parts = Vec::new();
    let mut start = 0;
    // Consume whole lines only. Never split a multiline rule into separate
    // declarations or drop unmatched trailing text.
    for (end, _) in change.match_indices('\n') {
        let part = &change[start..=end];
        let Some(kind) = family(part) else {
            continue;
        };
        if !kinds.insert(kind) || kinds.len() > 3 {
            return None;
        }
        let (key, body) = part.split_once(" {")?;
        if !objects.insert(key) {
            return None;
        }
        if kind != "partition" && kind != "sslo" {
            let name = key.rsplit_once(' ')?.1;
            if !simple_name(name)
                || matches!(name, "/Common/clientssl" | "/Common/analytics")
                || !names.insert(name)
            {
                return None;
            }
        }
        // family() checks complete token shapes, including the explicit
        // virtual-to-pool binding. Narrow its free text and scalar fields.
        let supported = match kind {
            "service" => {
                let (pool, vs) = part.split_once('\n')?;
                let listener = vs.split_once(" {")?.0;
                let name = listener.strip_prefix("ltm virtual ")?;
                pool.ends_with(" { }")
                    && vs.lines().count() == 1
                    && vs.contains(" destination /Common/198.51.100.31:443 pool ")
                    && names.insert(name)
                    && objects.insert(listener)
            }
            "partition" => part == "auth partition qa_tenant { description qa }\n",
            "filter" | "datacenter" | "pem" | "dos" | "fraud" => body == " description qa }\n",
            "category" => body == " display-name qa }\n",
            "lsn" => body == " members { 192.0.2.0/28 } }\n",
            "vlan" => body == " tag 301 }\n",
            "firewall" => body == " rules { qa_allow { action accept ip-protocol tcp } } }\n",
            "rule" => body == "\n    when HTTP_REQUEST { return }\n}\n",
            "asm" | "sslo" | "analytics" | "tls" | "application" | "group" => {
                part.lines().count() == 1
            }
            _ => false,
        };
        if !supported {
            return None;
        }
        parts.push(part);
        start = end + 1;
    }
    if parts.len() != 3
        || start != change.len()
        || objects.len() != changes.len()
        || !changes
            .iter()
            .all(|c| c["object"].as_str().is_some_and(|k| objects.remove(k)))
        || !parts.iter().all(|part| plausible(base, part))
    {
        return None;
    }
    Some(json!({
        "prediction":"ACCEPTANCE_POSSIBLE","code":"INDEPENDENT_TRIPLE",
        "action":"Three separate forward checks passed. Verify their interaction and recovery together in a sandbox. Provisioning can leave residual state."
    }))
}

pub fn classify(tx: &Value, base: &str, change: &str) -> Option<Value> {
    if change.len() > 4096
        || base.len() > 2048
        || !change.is_ascii()
        || !change
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" {}_./:-\t\r\n".contains(&c))
        || !tx["changes"]
            .as_array()?
            .iter()
            .all(|v| v["action"] == "create")
        || !tx["findings"].as_array()?.iter().all(|v| {
            v["level"] == "REVIEW"
                && matches!(
                    v["code"].as_str(),
                    Some(
                        "OPAQUE"
                            | "DNS_SCOPE"
                            | "FIRST_USE_RESIDUE"
                            | "ROLLBACK_REQUIRED"
                            | "APM_BASELINE"
                            | "ACCESS_PROFILE_REVIEW"
                            | "AFM_ATTACHMENT_REVIEW"
                    )
                )
        })
    {
        return None;
    }
    let inventory = tx["inventory"].as_object()?;
    if inventory.get("sys global-settings")? != 1
        || !inventory
            .keys()
            .all(|k| matches!(k.as_str(), "sys global-settings" | "sys provision"))
        || !lab(base)
    {
        return None;
    }
    if tx["findings"]
        .as_array()?
        .iter()
        .any(|f| f["code"] == "ACCESS_PROFILE_REVIEW")
    {
        return access_service(tx, change);
    }
    if tx["findings"].as_array()?.iter().any(|f| {
        matches!(
            f["code"].as_str(),
            Some("APM_BASELINE" | "AFM_ATTACHMENT_REVIEW")
        )
    }) {
        return None;
    }
    if change.lines().count() > 6 {
        return None;
    }
    for (cut, _) in change.match_indices('\n') {
        let (left, right) = change.split_at(cut + 1);
        let (Some(a), Some(b)) = (family(left), family(right)) else {
            continue;
        };
        let required = if a == "service" || b == "service" {
            3
        } else {
            2
        };
        if a == b
            || tx["changes"].as_array()?.len() != required
            || !plausible(base, left)
            || !plausible(base, right)
        {
            return None;
        }
        return Some(
            json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"INDEPENDENT_DECLARATIONS",
          "action":"Each independent component passed a separate forward model. Check provisioning, interactions and rollback together on a sandbox. First-use provisioning can leave residual state."}),
        );
    }
    triple(tx, base, change)
}

#[cfg(test)]
mod triple_tests {
    use crate::{predict, VERSION};

    const BASE: &str = "sys global-settings { hostname lab.example.invalid }\nsys provision asm { level nominal }\nsys provision ltm { level nominal }\n";
    const SERVICE: &str = "ltm pool /Common/backends { }\nltm virtual /Common/front { destination /Common/198.51.100.31:443 pool /Common/backends }\n";
    const FILTER: &str = "apm url-filter /Common/example { description qa }\n";
    const RULE: &str = "ltm rule /Common/rule {\n    when HTTP_REQUEST { return }\n}\n";
    const VLAN: &str = "net vlan /Common/example_vlan { tag 301 }\n";

    fn triple(base: &str, change: &str) -> bool {
        let Some(p) = predict(base, change) else {
            return false;
        };
        p["result"]["code"] == "INDEPENDENT_TRIPLE"
    }

    #[test]
    fn advisory_keeps_every_hold_and_never_splits_a_pool_or_rule() {
        for base in [BASE.to_owned(), BASE.replace("asm", "apm")] {
            for change in [
                format!("{SERVICE}{FILTER}{RULE}"),
                format!("{RULE}{SERVICE}{FILTER}"),
                format!("{FILTER}{RULE}{SERVICE}"),
                format!("{FILTER}{VLAN}sys provision sslo {{ level nominal }}\n"),
            ] {
                let p = predict(&base, &change).unwrap();
                assert_eq!(p["result"]["code"], "INDEPENDENT_TRIPLE");
                assert_eq!(p["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
                assert_eq!(p["strict"], "REVIEW");
                for flag in ["nativeVerified", "eligible", "deploymentEnabled"] {
                    assert_eq!(p[flag], false);
                }
                let tx = bigip_offline::verify_config(
                    "merge", &base, &change, "", VERSION, 0, None, true,
                );
                assert_eq!(tx["change_report"]["decision"], "BLOCK");
                assert_eq!(tx["rollback_gate"]["verified"], false);
                assert_eq!(tx["rollback_gate"]["required"], true);
            }
        }
    }

    #[test]
    fn unrelated_settings_aliases_and_different_contexts_do_not_inherit_the_advisory() {
        let original = format!("{SERVICE}{FILTER}{VLAN}");
        assert!(triple(BASE, &original));
        for change in [
            original.replace("description qa", "description other"),
            original.replace("tag 301", "tag 302"),
            original.replace("31:443", "31:8443"),
            original.replace("pool /Common/backends }", "pool /Common/missing }"),
            original.replace("/Common/front", "/Common/example"),
            original.replace("/Common/front", "/Other/front"),
            original.replace("/Common/example ", "/Common/clientssl "),
            format!("{original}{RULE}"),
            format!("{FILTER}{VLAN}{}", FILTER.replace("example", "other")),
            format!("{FILTER}{VLAN}{}", RULE.replace("return", "reject")),
            format!("{FILTER}{VLAN}ltm lsn-pool /Common/x {{ members {{ 192.0.2.0/29 }} }}\n"),
            format!("{FILTER}{VLAN}auth partition alternate {{ description qa }}\n"),
        ] {
            assert!(!triple(BASE, &change), "{change}");
        }
        for base in [
            BASE.replace("lab.example.invalid", "other.invalid"),
            BASE.replace("asm", "afm"),
            format!("{BASE}sys provision apm {{ level nominal }}\n"),
            format!("{BASE}{VLAN}"),
        ] {
            assert!(!triple(&base, &original));
        }
    }

    #[test]
    fn adverse_controls_keep_precedence_over_independent_components() {
        for control in [
            "ltm profile client-ssl /Common/c { defaults-from /Common/missing }\n",
            "gtm wideip a /Common/qa.example.invalid { pools { /Common/missing { } } }\n",
            "cm device-group /Common/g { type sync-only devices { /Common/missing { } } }\n",
            "sys url-db url-category /Common/category { }\n",
            "analytics global-settings { offbox-protocol tcp }\n",
        ] {
            let p = predict(BASE, &format!("{FILTER}{VLAN}{control}")).unwrap();
            assert_eq!(p["result"]["prediction"], "REJECTION_RISK");
        }
    }
}
