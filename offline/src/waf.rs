// Selected checks for F5 declarative WAF policy JSON. Never resolve references.
use crate::checks::Results;
use crate::unique::Unique;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn parse(text: &str, source: &str) -> Result<Value, Value> {
    if text.len() > 16 * 1024 * 1024 {
        return Err(crate::error(source, 0, "WAF file exceeds 16 MiB."));
    }
    let mut v = serde_json::from_str::<Unique>(text.trim_start_matches('\u{feff}'))
        .map_err(|e| {
            crate::error(
                source,
                e.line(),
                if e.to_string().starts_with("duplicate JSON key") {
                    "Duplicate JSON key. Remove the ambiguous setting."
                } else {
                    "Invalid policy JSON. Check syntax and nesting depth."
                },
            )
        })?
        .0;
    if !v["policy"].is_object() {
        return Err(crate::error(
            source,
            0,
            "Expected an object containing a policy object.",
        ));
    }
    let extras = v.as_object().unwrap().len() > 1;
    let mut policy = v["policy"].take();
    if extras {
        policy["<unmodeled-envelope>"] = json!(true)
    }
    Ok(policy)
}
fn text(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| !s.trim().is_empty())
}
fn external(v: &Value) -> bool {
    match v {
        Value::Array(a) => a.iter().any(external),
        Value::Object(m) => m.iter().any(|(k, v)| {
            matches!(
                k.as_str(),
                "$ref" | "link" | "reference" | "policyReference" | "references"
            ) || external(v)
        }),
        _ => false,
    }
}
struct Review<'a> {
    r: &'a mut Results,
    src: &'static str,
}
impl Review<'_> {
    fn note(&mut self, path: &str, code: &str, msg: &str, bad: bool) {
        self.r.issue(path, self.src, 0, code, msg, bad)
    }
    fn shape(&mut self, v: &Value, path: &str, known: &[&str]) {
        if v.as_object()
            .is_some_and(|m| m.keys().any(|k| !known.contains(&k.as_str())))
        {
            self.note(
                path,
                "WAF_SCOPE",
                "This section contains additional fields outside the checked subset.",
                false,
            )
        }
    }
    fn bools(&mut self, v: &Value, path: &str, keys: &[&str]) {
        for k in keys {
            if v.get(k).is_some_and(|x| !x.is_boolean()) {
                self.note(
                    &format!("{path}/{k}"),
                    "WAF_BOOLEAN",
                    "Expected a JSON boolean.",
                    true,
                )
            }
        }
    }
    fn array<'a>(&mut self, v: &'a Value, key: &str, path: &str) -> &'a [Value] {
        match v.get(key) {
            None => &[],
            Some(Value::Array(a)) => a,
            _ => {
                self.note(path, "WAF_ARRAY", "Expected an array of entries.", true);
                &[]
            }
        }
    }
    fn signatures(&mut self, v: &Value, key: &str, root: &str) {
        let mut seen = BTreeSet::new();
        for (index, x) in self.array(v, key, root).iter().enumerate() {
            let path = format!("{root}/{index}");
            if !x.is_object() {
                self.note(&path, "WAF_OBJECT", "Expected a signature object.", true);
                continue;
            }
            self.shape(
                x,
                &path,
                &["signatureId", "name", "tag", "enabled", "performStaging"],
            );
            self.bools(x, &path, &["enabled", "performStaging"]);
            if x.get("signatureId").is_some() {
                let id = &x["signatureId"];
                let numeric = id.as_u64().or_else(|| {
                    text(id)
                        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<u64>().ok())
                });
                if let Some(n) = numeric.filter(|n| *n > 0) {
                    if !seen.insert(n) {
                        self.note(
                            &path,
                            "WAF_DUPLICATE_SIGNATURE",
                            "Repeated signature ID in this section.",
                            true,
                        )
                    }
                    if id.is_string() {
                        self.note(&path,"WAF_STRING_ID","Numeric string signature ID found. Some BIG-IP exports use this form. Confirm the target schema.",false)
                    }
                } else {
                    self.note(
                        &path,
                        "WAF_SIGNATURE_ID",
                        "Expected a positive integer signature ID.",
                        true,
                    )
                }
            } else if text(&x["name"]).is_none() {
                self.note(
                    &path,
                    "WAF_SIGNATURE_ID",
                    "No usable signature identifier.",
                    false,
                )
            }
            if x["enabled"] == false || x["performStaging"] == true {
                self.note(
                    &path,
                    "WAF_SIGNATURE_REVIEW",
                    "A signature is disabled or staged. Confirm intended scope.",
                    false,
                )
            }
        }
    }
    fn inspect(&mut self, p: &Value) -> BTreeMap<String, bool> {
        let mut blocks = BTreeMap::new();
        self.shape(
            p,
            "/policy",
            &[
                "name",
                "enforcementMode",
                "template",
                "description",
                "blocking-settings",
                "urls",
                "signatures",
            ],
        );
        if external(p) {
            self.note(
                "/policy",
                "WAF_EXTERNAL",
                "References were not fetched or expanded. Confirm referenced content separately.",
                false,
            )
        }
        if text(&p["name"]).is_none() {
            self.note(
                "/policy/name",
                "WAF_NAME",
                "Supply a policy name for an unambiguous comparison.",
                false,
            )
        }
        match p.get("enforcementMode") {
            Some(v) if v == "blocking" => {}
            Some(v) if v == "transparent" => self.note(
                "/policy/enforcementMode",
                "WAF_TRANSPARENT",
                "Transparent mode does not block requests.",
                false,
            ),
            None => self.note(
                "/policy/enforcementMode",
                "WAF_INHERITED",
                "Enforcement mode is unspecified. Verify template defaults.",
                false,
            ),
            _ => self.note(
                "/policy/enforcementMode",
                "WAF_MODE",
                "Expected blocking or transparent.",
                true,
            ),
        }
        if let Some(t) = p.get("template") {
            if text(&t["name"]).is_none() {
                self.note(
                    "/policy/template",
                    "WAF_TEMPLATE",
                    "Expected a named template object.",
                    true,
                )
            }
            self.shape(t, "/policy/template", &["name"])
        }
        if let Some(b) = p.get("blocking-settings") {
            let root = "/policy/blocking-settings";
            if !b.is_object() {
                self.note(
                    root,
                    "WAF_OBJECT",
                    "Expected a blocking settings object.",
                    true,
                )
            }
            self.shape(b, root, &["violations"]);
            let mut names = BTreeSet::new();
            for (idx, x) in self
                .array(b, "violations", "/policy/blocking-settings/violations")
                .iter()
                .enumerate()
            {
                let path = format!("{root}/violations/{idx}");
                let Some(n) = text(&x["name"]) else {
                    self.note(&path, "WAF_VIOLATION", "Each violation needs a name.", true);
                    continue;
                };
                if !names.insert(n) {
                    self.note(
                        &path,
                        "WAF_DUPLICATE_VIOLATION",
                        "Repeated violation name.",
                        true,
                    )
                }
                self.shape(x, &path, &["name", "block", "alarm", "learn"]);
                self.bools(x, &path, &["block", "alarm", "learn"]);
                if let Some(v) = x["block"].as_bool() {
                    blocks.insert(n.to_owned(), v);
                }
                if x["alarm"] == false && x["block"] == false {
                    self.note(
                        &path,
                        "WAF_NO_ACTION",
                        "Both blocking and alarms are disabled for this violation.",
                        false,
                    )
                }
            }
        }
        self.signatures(p, "signatures", "/policy/signatures");
        let mut urls = BTreeSet::new();
        for (idx, x) in self.array(p, "urls", "/policy/urls").iter().enumerate() {
            let path = format!("/policy/urls/{idx}");
            let Some(name) = text(&x["name"]) else {
                self.note(&path, "WAF_URL", "Expected a nonempty URL name.", true);
                continue;
            };
            self.shape(
                x,
                &path,
                &[
                    "name",
                    "protocol",
                    "type",
                    "method",
                    "performStaging",
                    "signatureOverrides",
                    "isAllowed",
                ],
            );
            self.bools(x, &path, &["performStaging", "isAllowed"]);
            if x.get("type").is_some()
                && !matches!(x["type"].as_str(), Some("explicit" | "wildcard"))
            {
                self.note(
                    &path,
                    "WAF_URL_TYPE",
                    "Expected explicit or wildcard URL type.",
                    true,
                )
            }
            if x["type"] == "explicit" && !name.starts_with('/') {
                self.note(
                    &path,
                    "WAF_URL_PATH",
                    "Review explicit URL without a leading slash.",
                    false,
                )
            }
            if x.get("protocol").is_some()
                && !matches!(x["protocol"].as_str(), Some("http" | "https"))
            {
                self.note(
                    &path,
                    "WAF_PROTOCOL",
                    "Review URL protocol. Only http and https are modeled.",
                    false,
                )
            }
            if !urls.insert((
                name,
                x["type"].as_str(),
                x["protocol"].as_str(),
                x["method"].as_str(),
            )) {
                self.note(
                    &path,
                    "WAF_DUPLICATE_URL",
                    "Repeated URL selector. Review collisions.",
                    false,
                )
            }
            if x["performStaging"] == true {
                self.note(
                    &path,
                    "WAF_STAGING",
                    "This URL is staged. Check intended enforcement.",
                    false,
                )
            }
            self.signatures(
                x,
                "signatureOverrides",
                &format!("{path}/signatureOverrides"),
            )
        }
        blocks
    }
}
// Compare explicit settings in their original scope. Inherited template
// behavior and the signature database on the target remain unknown.
#[derive(Default)]
struct SignatureChanges {
    omitted: usize,
    disabled: usize,
    staged: usize,
    inherited: usize,
}

fn entries(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn signature_key(row: &Value) -> Option<(u64, &str, &str)> {
    let id = &row["signatureId"];
    if let Some(n) = id.as_u64().or_else(|| id.as_str()?.parse::<u64>().ok()) {
        return Some((n, "", ""));
    }
    Some((0, text(&row["name"])?, row["tag"].as_str().unwrap_or("")))
}

impl SignatureChanges {
    fn compare(&mut self, before: &Value, after: &Value) {
        let current: BTreeMap<_, _> = entries(after)
            .iter()
            .filter_map(|r| Some((signature_key(r)?, r)))
            .collect();
        for old in entries(before) {
            let Some(key) = signature_key(old) else { continue };
            let Some(next) = current.get(&key) else {
                self.omitted += 1;
                continue;
            };
            if old["enabled"] != false && next["enabled"] == false {
                self.disabled += 1;
            }
            if old["performStaging"] != true && next["performStaging"] == true {
                self.staged += 1;
            }
            if ["enabled", "performStaging"].iter().any(|k| old.get(*k).is_some() && next.get(*k).is_none()) {
                self.inherited += 1;
            }
        }
    }
}

fn selector(url: &Value) -> [Option<&str>; 4] {
    ["name", "type", "protocol", "method"].map(|k| url[k].as_str())
}

fn protection_changes(before: &Value, after: &Value, diff: &mut Review, summary: &mut Value) {
    let mut changes = SignatureChanges::default();
    changes.compare(&before["signatures"], &after["signatures"]);
    let mut urls: BTreeMap<_, _> = entries(&after["urls"]).iter().map(|u| (selector(u), u)).collect();
    let mut denials = 0;
    for old in entries(&before["urls"]) {
        // Consume once. Duplicate URL selectors already require review.
        let next = urls.remove(&selector(old)).unwrap_or(&Value::Null);
        if old["isAllowed"] == false && next["isAllowed"] != false {
            denials += 1;
        }
        changes.compare(&old["signatureOverrides"], &next["signatureOverrides"]);
    }
    if denials > 0 {
        diff.note("/policy/urls", "WAF_URL_DENY_REMOVED",
            "An explicit URL denial is missing or changed. Check its path, method, protocol and inherited behavior.", false);
    }
    if changes.omitted > 0 {
        diff.note("/policy", "WAF_SIGNATURE_OMITTED",
            "A signature override is absent from its original scope. Confirm the effective signature settings on the target.", false);
    }
    if changes.inherited > 0 {
        diff.note("/policy", "WAF_SIGNATURE_INHERITED",
            "An explicit signature enablement or staging setting was removed. Verify its inherited value.", false);
    }
    summary["signature_changes"] = json!({"omitted":changes.omitted,"disabled":changes.disabled,
        "staged":changes.staged,"inherited":changes.inherited});
    summary["url_denials_removed"] = json!(denials);
}

pub fn check(proposed: &str, previous: Option<&str>) -> Value {
    let p = match parse(proposed, "candidate") {
        Ok(x) => x,
        Err(e) => return e,
    };
    let base = match previous.map(|s| parse(s, "previous")).transpose() {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut r = Results {
        modeled_merge: false,
        access_hazard: None,
        issues: vec![],
        total: 0,
        fail: false,
        edges: Default::default(),
        ssl_profiles: vec![],
        evidence: Default::default(),
    };
    let blocks = Review {
        r: &mut r,
        src: "candidate",
    }
    .inspect(&p);
    let mut summary = json!({"mode":"waf","scope":"Selected declarative BIG-IP WAF JSON checks","native_verified":false,"compiled":false,"changes":[],"affected":[],"compared":base.is_some(),
 "url_count":p["urls"].as_array().map_or(0,Vec::len),"explicit_blocks":blocks.values().filter(|v|**v).count(),
 "enforcement":p["enforcementMode"].as_str().filter(|s|matches!(*s,"blocking"|"transparent"))});
    if let Some(b) = base {
        let prior = Review {
            r: &mut r,
            src: "previous",
        }
        .inspect(&b);
        let mut diff = Review {
            r: &mut r,
            src: "candidate",
        };
        protection_changes(&b, &p, &mut diff, &mut summary);
        if b["name"] != p["name"] {
            diff.note(
                "/policy/name",
                "WAF_IDENTITY",
                "Baseline and proposed policy names differ.",
                false,
            )
        }
        if b["template"] != p["template"] {
            diff.note(
                "/policy/template",
                "WAF_TEMPLATE_CHANGE",
                "Template selection changed. Check inherited settings.",
                false,
            )
        }
        if b["enforcementMode"] == "blocking" && p["enforcementMode"] == "transparent" {
            diff.note(
                "/policy/enforcementMode",
                "WAF_MODE_CHANGE",
                "The proposed policy switches from blocking to transparent.",
                false,
            )
        }
        let mut details = Vec::new();
        let mut removed = 0;
        let mut disabled = 0;
        for (n, old) in prior {
            if old {
                let action = match blocks.get(&n) {
                    None => {
                        removed += 1;
                        "omitted"
                    }
                    Some(false) => {
                        disabled += 1;
                        "disabled"
                    }
                    Some(true) => continue,
                };
                if details.len() < 500 {
                    let label = if n.starts_with("VIOL_")
                        && n.len() <= 100
                        && n.bytes()
                            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                    {
                        n.as_str()
                    } else {
                        "Custom violation"
                    };
                    details.push(json!({"violation":label,"change":action}));
                }
            }
        }
        if removed > 0 {
            diff.note(
                "/policy/blocking-settings",
                "WAF_OVERRIDE_REMOVED",
                "A previously explicit block is omitted. Template defaults may now apply.",
                false,
            )
        }
        if disabled > 0 {
            diff.note(
                "/policy/blocking-settings",
                "WAF_BLOCK_DISABLED",
                "One or more explicit blocks changed from true to false.",
                false,
            )
        }
        summary["block_changes"] = json!(details);
        summary["omitted_blocks"] = json!(removed);
        summary["disabled_blocks"] = json!(disabled);
    }
    summary["status"] = json!(if r.fail {
        "FAIL"
    } else if r.total > 0 {
        "REVIEW"
    } else {
        "PASS"
    });
    summary["finding_count"] = json!(r.total);
    summary["findings"] = json!(r.issues);
    summary
}
