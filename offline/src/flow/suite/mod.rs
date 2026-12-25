// One baseline, one candidate and optionally one restored snapshot per suite.
// Retain compact per-case decisions only. Full traces are discarded each row.
mod input;
use super::*;
pub(super) use input::parse;
use listener::Index;
pub(crate) struct Suite(Vec<Case>);
struct Case {
    id: String,
    app: String,
    q: Request,
    expected: Value,
}

#[derive(Default)]
struct Counts {
    pass: usize,
    review: usize,
    fail: usize,
    changed: usize,
    broken: usize,
    pool_changes: usize,
    unexpected: usize,
    restored: usize,
    drift: usize,
    unknown: usize,
}
impl Counts {
    fn add(&mut self, level: &str, kind: &str, changed: bool, pool_change: bool, undo: &str) {
        match level {
            "FAIL" => self.fail += 1,
            "REVIEW" => self.review += 1,
            _ => self.pass += 1,
        }
        self.changed += changed as usize;
        self.broken += (kind == "BROKEN") as usize;
        self.pool_changes += pool_change as usize;
        self.unexpected += (kind == "UNEXPECTED_POOL") as usize;
        match undo {
            "RESTORED" => self.restored += 1,
            "DIFFERENT" => self.drift += 1,
            "UNCERTAIN" => self.unknown += 1,
            _ => (),
        }
    }
    fn value(&self) -> Value {
        json!({"total":self.pass+self.review+self.fail,"pass":self.pass,"review":self.review,"fail":self.fail,
            "changed":self.changed,"broken":self.broken,"pool_changes":self.pool_changes,"unexpected_pools":self.unexpected,
            "rollback_restored":self.restored,"rollback_different":self.drift,"rollback_uncertain":self.unknown})
    }
}
fn summary(t: &Value) -> Value {
    let preview=t["members"].as_array().into_iter().flatten().take(3).map(|m|
        json!({"address":m["address"],"port":m["port"],"admin_disabled":m["admin_disabled"]})
    ).collect::<Vec<_>>();
    let mut report = json!({
        "virtual":t["virtual"],"pool":t["pool"],"outcome":t["outcome"],
        "rule":t["rule"],"policy":t["policy"],"member_count":t["member_count"],
        "member_preview":preview,"snat_type":t["snat"]["type"],"snat_pool":t["snat"]["pool"],
        "warnings":t["warnings"]
    });
    if let Some(firewall) = t.get("firewall") {
        report["firewall"] = firewall.clone();
    }
    if let Some(access) = t.get("access") {
        report["access"] = access.clone();
    }
    if let Some(sni) = t.get("sni") {
        // Keep each case compact even when many profiles are attached.
        report["sni"] = json!({
            "status":sni["status"], "client_name_match":sni["client_name_match"],
            "tls_verified":false, "native_verified":false, "traffic_verified":false
        });
    }
    if let Some(stack) = t.get("http_stack") {
        report["http_stack"] = json!({
            "status":stack["status"], "http_mrf_routing":stack["http_mrf_routing"],
            "client_http2":stack["client"]["http2"],"server_http2":stack["server"]["http2"],
            "client_transport":stack["client"]["transport"],"server_transport":stack["server"]["transport"],
            "native_verified":false,"traffic_verified":false,"tls_verified":false
        });
    }
    report
}
fn certain(t: &Value) -> bool {
    if t["http_stack"]["status"] == "UNRESOLVED" {
        return false;
    }
    // A static lack of a target can be determined even though the single
    // trace warns the operator. Other warnings must never certify a route.
    let w = t["warnings"].as_array().unwrap();
    w.is_empty()
        || (w.len() == 1
            && matches!(
                t["outcome"].as_str(),
                Some("DISABLED" | "EMPTY_POOL" | "NO_CANDIDATES" | "NO_POOL" | "UNRESOLVED_POOL")
            )
            && !t["irules"].as_array().is_some_and(|a| !a.is_empty()))
}
fn classify(
    c: &Case,
    old: Option<&Value>,
    now: &Value,
    changes: &[&str],
    pool_change: bool,
) -> (&'static str, &'static str, &'static str) {
    let e = c.expected.as_object().unwrap();
    if !certain(now) {
        return (
            "REVIEW",
            "INDETERMINATE",
            "The selected path depends on unresolved behavior.",
        );
    }
    let loss =
        old.is_some_and(|a| certain(a) && a["outcome"] == "POOL") && now["outcome"] != "POOL";
    let explicit = e.get("outcome") == Some(&now["outcome"]);
    if loss && !explicit {
        return (
            "FAIL",
            "BROKEN",
            "A route that had a pool no longer has a usable modeled target.",
        );
    }
    if e.iter().any(|(k, v)| now[k] != *v) {
        return (
            "FAIL",
            "MISMATCH",
            "The selected path differs from the expected result.",
        );
    }
    if old.is_some_and(|a| !certain(a)) {
        return (
            "REVIEW",
            "INDETERMINATE",
            "The original route is uncertain.",
        );
    }
    if now["outcome"] != "POOL" && !explicit {
        return (
            "REVIEW",
            "NO_ROUTE",
            "No usable pool was resolved. Check whether this is intended.",
        );
    }
    if pool_change && !e.contains_key("pool") && now["outcome"] == "POOL" {
        return (
            "REVIEW",
            "UNEXPECTED_POOL",
            "The selected pool changed without an expected pool.",
        );
    }
    // A pool or listener assertion cannot cover a change to its limits.
    if changes.contains(&"limits") {
        return (
            "REVIEW",
            "CHANGED",
            "Connection handling changed. Inspect the individual request trace and verify admission under load.",
        );
    }
    if changes.contains(&"http_stack") || now.get("http_stack").is_some() {
        return (
            "REVIEW",
            "HTTP_PROFILE_REVIEW",
            "Check both HTTP profile stacks. Matching a pool cannot confirm protocol negotiation or backend connection reuse.",
        );
    }
    if changes.contains(&"sni") || !c.q.sni.is_empty() {
        return (
            "REVIEW",
            "TLS_REVIEW",
            "Inspect the SSL profile settings separately. Matching the route cannot confirm a TLS handshake.",
        );
    }
    if c.q.method.is_some() {
        return (
            "REVIEW",
            "HTTP_METHOD_REVIEW",
            "This configured path cannot establish method handling, traffic or enforcement.",
        );
    }
    if !e.is_empty() {
        return ("PASS", "EXPECTED", "The supplied assertions match.");
    }
    if !changes.is_empty() {
        return (
            "REVIEW",
            "CHANGED",
            "Other modeled settings changed. Inspect the affected stages.",
        );
    }
    if old.is_none() {
        ("PASS", "BASELINE", "Baseline route resolved.")
    } else {
        ("PASS", "UNCHANGED", "No modeled path differences.")
    }
}

pub(super) fn evaluate(
    report: &mut Value,
    base: &Db,
    state: &Db,
    suite: &Suite,
    valid: bool,
    restored: Option<&Db>,
) {
    let audit = report["mode"] == "audit";
    let cases = &suite.0;
    if !valid && !audit {
        report["suite"] = json!({"status":"NOT_RUN","total":cases.len(),"reason":"Forward checks failed or the transaction was cancelled. No partial candidate was tested.","cases":[]});
        return;
    }
    let published = super::published_service(report, base, state);
    let original = Index::new(base);
    let proposed = (!audit).then(|| Index::new(state));
    let reverse = restored.map(Index::new);
    let mut rows = Vec::with_capacity(cases.len());
    let mut groups = Map::<&str, Counts>::new();
    let mut totals = Counts::default();
    for c in cases {
        let a = original.trace(&c.q, false);
        let b = proposed.as_ref().map(|index| index.trace(&c.q, published));
        let changes = b.as_ref().map(|b| diff(&a, b)).unwrap_or_default();
        let pool_change = b.as_ref().is_some_and(|b| b["pool"] != a["pool"]);
        let (mut level, kind, reason) = classify(
            c,
            b.as_ref().map(|_| &a),
            b.as_ref().unwrap_or(&a),
            &changes,
            pool_change,
        );
        let mut undo = "NOT_RUN";
        let mut back = Value::Null;
        let mut rollback_diff = vec![];
        if let Some(idx) = reverse.as_ref() {
            let t = idx.trace(&c.q, false);
            rollback_diff = diff(&a, &t);
            undo = if !certain(&a) || !certain(&t) {
                if level == "PASS" {
                    level = "REVIEW"
                }
                "UNCERTAIN"
            } else if !rollback_diff.is_empty() {
                level = "FAIL";
                "DIFFERENT"
            } else {
                "RESTORED"
            };
            back = summary(&t);
        }
        totals.add(level, kind, !changes.is_empty(), pool_change, undo);
        groups
            .entry(&c.app)
            .or_default()
            .add(level, kind, !changes.is_empty(), pool_change, undo);
        let mut row = json!({"id":c.id,"application":c.app,"status":level,"result":kind,"reason":reason,
            "request":{"source":c.q.src,"destination":c.q.dst,"route_domain":c.q.rd,"port":c.q.port,"protocol":c.q.protocol,"vlan":c.q.vlan,"hostname":c.q.hostname,"path":c.q.uri.split('?').next(),"query_supplied":c.q.uri.contains('?')},
            "expected":c.expected,"before":summary(&a),"after":b.as_ref().map(summary),"changed_fields":changes,"pool_changed":pool_change,
            "rollback":undo,"rollback_differences":rollback_diff,"restored":back});
        if let Some(method) = &c.q.method {
            row["request"]["method"] = json!(method);
        }
        if let Some(port) = c.q.source_port {
            row["request"]["source_port"] = json!(port);
        }
        if !c.q.sni.is_empty() {
            row["request"]["sni"] = json!(c.q.sni);
        }
        rows.push(row);
    }
    let mut affected = 0;
    let mut apps = vec![];
    for (name, g) in groups {
        let mut app = g.value();
        app["application"] = json!(name);
        let impacted = g.changed + g.fail + g.review > 0;
        app["affected"] = json!(impacted);
        affected += impacted as usize;
        apps.push(app);
    }
    let status = if totals.fail > 0 {
        "FAIL"
    } else if totals.review > 0 {
        "REVIEW"
    } else {
        "PASS"
    };
    let prior = report["status"].clone();
    report["suite"] = json!({"status":status,"total":cases.len(),"summary":totals.value(),"applications":apps,"affected_applications":affected,
        "cases":rows,"verification_status":prior,"baseline_only":audit,"rollback_traced":reverse.is_some(),
        "scope":"Configured routes only. Runtime decisions and live traffic remain unverified. Request query values omitted."});
    if status != "PASS" {
        if prior == "PASS" || prior == "REVIEW" && status == "FAIL" {
            report["status"] = json!(status)
        }
        let count = report["finding_count"].as_u64().unwrap_or(0);
        report["finding_count"] = json!(count + 1);
        let findings = report["findings"].as_array_mut().unwrap();
        let issue = json!({"source":"suite","level":status,"code":"TRAFFIC_REGRESSION","line":0,"object":"","message":format!("{} failed · {} for review · {} tested. See the regression results.",totals.fail,totals.review,cases.len())});
        if findings.len() < 500 {
            findings.push(issue)
        } else if status == "FAIL" {
            findings[499] = issue
        }
    }
}
