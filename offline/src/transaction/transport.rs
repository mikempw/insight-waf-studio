//! TMSH can hide an invalid profile set by overwriting it or deleting the
//! listener. Standalone rollback commands must work one step at a time.
use super::*;

// Collection expansion normalizes a bare name to an empty block. Preserve
// both spellings independently of the modeled graph and its baseline.
#[derive(Clone, Copy, Default)]
pub(super) struct Syntax {
    tcp: bool,
    http: bool,
    client_ssl: bool,
    server_ssl: bool,
    partial: bool,
}

impl Syntax {
    pub(super) fn bare(self) -> bool {
        self.tcp || self.http || self.client_ssl || self.server_ssl
    }

    pub(super) fn update(&mut self, op: &str, prior: Option<&Field>, items: &[Tok]) {
        *self = match op {
            "replace-all-with" | "none" => Self::default(),
            _ => Self {
                partial: prior.and_then(Field::list).is_some_and(|v| !v.is_empty()),
                ..*self
            },
        };
        for (name, body) in checks::pairs(items) {
            let bare = op != "delete" && body.is_none();
            match name.word {
                "tcp" | "/Common/tcp" => self.tcp = bare,
                "http" | "/Common/http" => self.http = bare,
                "clientssl" | "/Common/clientssl" => self.client_ssl = bare,
                "serverssl" | "/Common/serverssl" => self.server_ssl = bare,
                _ => {}
            }
        }
    }
}

// Limit ordering rules to the stock listener fields exercised on the VEs.
fn stock_service(o: &Obj) -> bool {
    let list = |name: &str| o.fields.get(name).and_then(Field::list);
    if o.repeated
        || o.fields.get("ip-protocol").and_then(Field::val) != Some("tcp")
        || !o.fields.contains_key("destination")
        || !o
            .fields
            .get("pool")
            .and_then(Field::val)
            .is_some_and(checks::absolute)
        || o.fields.keys().any(|k| {
            !matches!(
                *k,
                "destination"
                    | "ip-protocol"
                    | "pool"
                    | "profiles"
                    | "source-address-translation"
                    | "persist"
            )
        })
        || !matches!(list("source-address-translation"),Some([a,b]) if a.word=="type"&&b.word=="automap")
    {
        return false;
    }
    if o.fields.contains_key("persist")
        && !matches!(list("persist"),Some([name,settings])
        if name.word=="/Common/cookie"&&matches!(settings.group.as_deref(),Some([a,b])if a.word=="default"&&b.word=="yes"))
    {
        return false;
    }
    true
}

fn directional_stack(items: &[Tok]) -> bool {
    let mut seen = Set::new();
    for (p, body) in checks::pairs(items) {
        let context = match body {
            Some([]) => "all",
            Some([k, v]) if k.word == "context" => v.word,
            _ => return false,
        };
        if !seen.insert(p.word)
            || !matches!(
                (p.word, context),
                ("/Common/tcp" | "/Common/http", "all")
                    | ("/Common/clientssl", "clientside")
                    | ("/Common/serverssl", "serverside")
            )
        {
            return false;
        }
    }
    seen.len() >= 3 && seen.contains("/Common/tcp") && seen.contains("/Common/http")
}

fn reference() -> Value {
    json!({"message_id":"01070734","target":"17.5.1.6","build":"0.0.25",
        "mode":"transaction","basis":"Observed on paired synthetic validate-only TMSH transactions."})
}

// In this separate trial TCP and HTTP both had explicit all-side settings.
// Only the SSL settings and their order varied. Keep opposite-side errors
// from the common validator, adding a reference only for this scope.
fn ssl_sides(
    out: &mut checks::Results,
    key: &str,
    field: &Field,
    spelling: Syntax,
    new: bool,
    known: bool,
) {
    let items = field.list().unwrap_or_default();
    let mut entries = checks::pairs(items);
    let mut measured = known && new && !spelling.partial;
    for name in ["/Common/tcp", "/Common/http"] {
        if !matches!(entries.next(),Some((p,Some([k,v]))) if p.word==name && k.word=="context" && v.word=="all")
        {
            measured = false;
        }
    }
    let mut seen = Set::new();
    for (p, body) in entries {
        let valid = matches!(body, Some([]))
            || matches!(body, Some([k,v]) if k.word == "context" && matches!(v.word, "clientside" | "serverside" | "all"));
        if !valid
            || !matches!(p.word, "/Common/clientssl" | "/Common/serverssl")
            || !seen.insert(p.word)
        {
            measured = false;
            break;
        }
    }
    // Hold adjacent opposite-side requests even if other profile positions
    // or omitted transport profiles fall outside the measured set.
    let conflict =
        checks::pairs(items)
            .zip(checks::pairs(items).skip(1))
            .any(|((previous, _), (_, next))| {
                matches!(next,Some([k,v]) if k.word=="context" && match (previous.word,v.word) {
                    ("/Common/clientssl","serverside")=>spelling.client_ssl,
                    ("/Common/serverssl","clientside")=>spelling.server_ssl,
                    _=>false,
                })
            });
    if conflict {
        out.issue(key,field.source,field.line,"SSL_CONTEXT",
            "A bare SSL name immediately precedes a profile with the opposite context. Set clientssl to context clientside and serverssl to context serverside.",measured);
    }
    if measured {
        for f in &mut out.issues {
            if f["object"] == key && f["code"] == "SSL_CONTEXT" && f["level"] == "FAIL" {
                f["f5_reference"] = reference();
            }
        }
    }
}

pub(super) fn context(out: &mut checks::Results, key: &str, o: &Obj, spelling: Syntax, new: bool) {
    if o.kind != "ltm virtual" {
        return;
    }
    let Some(field) = o.fields.get("profiles") else {
        return;
    };
    let items = field.list().unwrap_or_default();
    let attached = |name: &str| checks::pairs(items).any(|(p, _)| p.word == name);
    let client = attached("/Common/clientssl");
    let server = attached("/Common/serverssl");
    if !client && !server {
        return;
    }
    let stock = stock_service(o)
        && !out.evidence.get(key).is_some_and(|entry| {
            entry.causes.contains("HTTP_PROFILE_IDENTITY")
                || entry.causes.contains("SSL_PROFILE_IDENTITY")
        });
    ssl_sides(out, key, field, spelling, new, stock);
    if !(client && server) && !(attached("/Common/tcp") && attached("/Common/http")) {
        return;
    }
    let known = stock && directional_stack(items);
    let implicit = checks::pairs(items)
        .any(|(p, opts)| p.word == "/Common/tcp" && opts.is_none_or(|args| args.is_empty()));
    let bare = spelling.http || spelling.tcp;
    let message = if known && bare && !spelling.partial {
        // The VEs accepted bare transport names at the end of the list.
        // Inspect consecutive attachments, independent of which SSL side
        // comes first. A collection assembled across commands has no single
        // raw spelling and stays outside this rule.
        let mut tcp = false;
        let mut http = false;
        for ((prior, _), (next, _)) in checks::pairs(items).zip(checks::pairs(items).skip(1)) {
            if matches!(next.word, "/Common/clientssl" | "/Common/serverssl") {
                tcp |= spelling.tcp && prior.word == "/Common/tcp";
                http |= spelling.http && prior.word == "/Common/http";
            }
        }
        match (tcp,http) {
            (true,true)=>"Give both TCP and HTTP an explicit settings block before the directional SSL profiles. Use /Common/tcp { context all } and /Common/http { context all }.",
            (true,false)=>"Give TCP an explicit settings block before the directional SSL profile. Use /Common/tcp { context all } and verify again.",
            (false,true)=>"Give HTTP an explicit settings block before the directional SSL profile. Use /Common/http { context all } and verify again.",
            (false,false)=>return,
        }
    } else if bare && spelling.partial {
        "Profile order across separate collection edits needs review. Use one complete replacement with explicit settings blocks for TCP and HTTP."
    } else if !known && (bare || new && implicit && client && server) {
        "Check the implicit transport context on this TLS listener. Use explicit context all for TCP and HTTP and verify the remaining profiles."
    } else {
        return;
    };
    let failed = bare && known && new && !spelling.partial;
    let before = out.issues.len();
    out.issue(
        key,
        field.source,
        field.line,
        "TLS_TRANSPORT_CONTEXT",
        message,
        failed,
    );
    if failed {
        if let Some(f) = out.issues.get_mut(before) {
            f["f5_reference"] = reference();
        }
    }
}

fn relevant(code: &str) -> bool {
    if code.starts_with("SNI_") || code.starts_with("SSL_") {
        return true;
    }
    matches!(
        code,
        "PROFILE_CONTEXT"
            | "TLS_TRANSPORT_CONTEXT"
            | "PROFILE_OPTIONS"
            | "UDP_TCP_PROFILE"
            | "TCP_UDP_PROFILE"
            | "UDP_HTTP_PROFILE"
            | "UDP_HTTP_REVIEW"
            | "UDP_SERVERSSL_REVIEW"
            | "UDP_CLIENTSSL_REVIEW"
            | "TCP_PROFILE_OVERLAP"
            | "TCP_CONTEXT_INCOMPLETE"
            | "HTTP_CONTEXT_INCOMPLETE"
            | "HTTP_PROFILE_IDENTITY"
            | "HTTP_TRANSPORT_REVIEW"
            | "ONECONNECT_CONTEXT"
            | "ONECONNECT_UDP"
            | "FASTL4_CONFLICT"
            | "FASTL4_TLS_BRIDGE"
            | "FASTL4_HTTP_STACK"
            | "FASTL4_SPLIT_CONTEXT"
            | "HTTP2_UDP"
            | "HTTP2_CLIENT_SSL"
            | "HTTP2_HTTP_REQUIRED"
            | "HTTP2_SERVER_ONLY"
            | "HTTP2_TLS_COMPATIBILITY"
            | "HTTP_ROUTER_SCOPE"
            | "HTTP_ROUTER_ONECONNECT"
            | "HTTP_ROUTER_HTTP2"
            | "HTTP_ROUTER_CONTEXT"
    )
}

// Reuse the regular profile checks. Only copy profile inventory and the
// affected listener. Never infer an absent pool, route or policy from this view.
pub(super) fn check_step(
    state: &Db,
    key: &str,
    listener: &Obj,
    source: &'static str,
    spelling: Syntax,
    cost: &mut usize,
) -> Result<Option<Value>, &'static str> {
    if listener.kind != "ltm virtual"
        || !["profiles", "ip-protocol"]
            .iter()
            .any(|k| listener.fields.get(k).is_some_and(|f| f.source == source))
    {
        return Ok(None);
    }
    let Some(profiles) = listener.fields.get("profiles").and_then(Field::list) else {
        return Ok(None);
    };
    // A custom profile can be the sole attachment. Missing and cyclic
    // dependencies still need a hold when no built-in name occurs here.
    if profiles.is_empty() {
        return Ok(None);
    }
    let names: Set<_> = checks::pairs(profiles).map(|(p, _)| p.word).collect();
    let mut roots = Set::new();
    let mut scope = Db::from([(key.to_owned(), listener.clone())]);
    for prefix in ["ltm profile ", "apm profile access "] {
        for (name, profile) in state
            .range(prefix.to_owned()..)
            .take_while(|(k, _)| k.starts_with(prefix))
        {
            *cost += 1 + profile
                .fields
                .values()
                .map(|f| 1 + size(&f.args))
                .sum::<usize>();
            if *cost > 800_000 {
                return Err("Profile history exceeds the local safety limit.");
            }
            if names.contains(profile.name.as_str()) {
                roots.insert(name.clone());
            }
            scope.insert(name.clone(), profile.clone());
        }
    }
    let changed = Set::from([key.to_owned()]);
    let removed = Set::new();
    let release = Some([17, 5, 1, 6]);
    let mut r = checks::check(&scope, &changed, &removed, false, release);
    extended::check(
        &mut r, &scope, &scope, &changed, &removed, false, release, 0,
    );
    context(&mut r, key, listener, spelling, false);
    let issue = r
        .issues
        .into_iter()
        .filter(|f| {
            f["object"] == key
                && (f["code"].as_str().is_some_and(relevant)
                    || f["code"] == "UNRESOLVED"
                        && f["message"]
                            .as_str()
                            .is_some_and(|s| s.starts_with("Cannot resolve ltm profile ")))
        })
        .max_by_key(|f| f["level"] == "FAIL");
    if issue.is_some() || roots.is_empty() {
        return Ok(issue);
    }
    // Missing parents and unsupported inherited settings can be visible
    // only during a strict dependency audit. Scope that audit to the named
    // profiles, excluding unrelated users and their pools.
    scope.remove(key);
    let mut details = json!({"status":"PASS","findings":[]});
    coverage::attach(
        &mut details,
        &Db::new(),
        &scope,
        &roots,
        false,
        release,
        0,
        true,
    );
    Ok((details["status"]!="PASS").then(||json!({
        "level":"REVIEW","object":key,"code":"INTERMEDIATE_PROFILE",
        "message":"An intermediate rollback profile or parent is unresolved or outside strict coverage. Restore a fully modeled profile set at each step."
    })))
}
