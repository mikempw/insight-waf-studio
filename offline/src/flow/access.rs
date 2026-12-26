//! Static APM paths only. No expression evaluation, publication check,
//! directory lookup, session, identity or traffic result is implied.
use super::*;

const PROFILE: &str = "apm profile access";
const POLICY: &str = "apm policy access-policy";
const ITEM: &str = "apm policy policy-item";
const BAD_GRAPH:&str="Check the APM start item, fallback, agents, customization references and default ending. Only explicit, complete access paths are modeled.";

fn path(name: &str) -> bool {
    checks::absolute(name)
        && name
            .rsplit('/')
            .next()
            .is_some_and(|s| !s.contains([':', '%']))
}

// Avoid cloning an arbitrary opaque configuration in a repeated request trace.
fn bounded(tokens: &[Tok], depth: usize, budget: &mut usize) -> bool {
    if depth > 4 || tokens.len() > *budget {
        return false;
    }
    *budget -= tokens.len();
    tokens.iter().all(|t| {
        t.word.len() <= 512
            && t.group
                .as_ref()
                .is_none_or(|g| bounded(g, depth + 1, budget))
    })
}

fn object<'a>(db: &Db<'a>, kind: &str, name: &str) -> Option<Fields<'a>> {
    if !path(name) {
        return None;
    }
    let o = db.get(&format!("{kind} {name}"))?;
    let tokens = &o.fields.get("<body>")?.args;
    if o.repeated || !bounded(tokens, 0, &mut 128) {
        return None;
    }
    let (attrs, repeated) = fields(tokens, o.source);
    (!repeated).then_some(attrs)
}

fn attr<'a>(fields: &Fields<'a>, key: &str) -> Option<&'a str> {
    fields.get(key)?.val()
}

fn customization(db: &Db, name: &str, kind: &str) -> Option<()> {
    let ui = object(db, "apm policy customization-group", name)?;
    (ui.len() == 2 && attr(&ui, "source")? == "modern" && attr(&ui, "type")? == kind).then_some(())
}

fn profile_settings(db: &Db, p: &Fields) -> bool {
    if !matches!(p.get("log-settings").and_then(Field::list),Some([s]) if s.word=="/Common/default-log-setting")
    {
        return false;
    }
    if p.contains_key("default-language") != p.contains_key("accept-languages") {
        return false;
    }
    // The explicit profile customization set is one connected shape.
    // Do not infer absent groups or language settings from the ending UI.
    let groups = [
        "customization-group",
        "eps-group",
        "errormap-group",
        "framework-installation-group",
        "general-ui-group",
    ];
    if groups.iter().any(|k| p.contains_key(k))
        && (!groups.iter().all(|k| p.contains_key(k))
            || !p.contains_key("type")
            || !p.contains_key("default-language"))
    {
        return false;
    }
    p.iter().all(|(k, v)| match *k {
        "access-policy" | "log-settings" => true,
        "type" => v.val() == Some("ltm-apm"),
        "default-language" => v.val() == Some("en"),
        "accept-languages" => matches!(v.list(),Some([lang]) if lang.word=="en"),
        k => {
            let kind = match k {
                "customization-group" => "logout",
                "eps-group" => "eps",
                "errormap-group" => "errormap",
                "framework-installation-group" => "framework-installation",
                "general-ui-group" => "general-ui",
                _ => return false,
            };
            v.val()
                .is_some_and(|name| customization(db, name, kind).is_some())
        }
    })
}

fn agent<'a>(db: &Db<'a>, node: &Fields<'a>) -> Option<(&'a str, Fields<'a>)> {
    let [name, settings] = node.get("agents")?.list()? else {
        return None;
    };
    let [kind, value] = settings.group.as_deref()? else {
        return None;
    };
    if kind.word != "type"
        || !matches!(
            value.word,
            "ending-allow" | "ending-deny" | "aaa-http" | "logon-page"
        )
    {
        return None;
    }
    let options = object(db, &format!("apm policy agent {}", value.word), name.word)?;
    Some((value.word, options))
}

fn ending(db: &Db, node: &Fields, profile_logout: Option<&str>) -> Option<&'static str> {
    if node.len() != 3 || attr(node, "item-type")? != "ending" || attr(node, "caption")?.is_empty()
    {
        return None;
    }
    match agent(db, node)? {
        ("ending-allow", a) if a.is_empty() => Some("ALLOW"),
        ("ending-deny", a) if a.len() == 1 => {
            let name = attr(&a, "customization-group")?;
            let ui = object(db, "apm policy customization-group", name)?;
            // On both VEs a lone modern ending UI was rejected (010713cf).
            // Show it only with the complete, separate profile UI set.
            let source = match profile_logout {
                None => "standard",
                Some(other) if other != name => "modern",
                _ => return None,
            };
            if ui.len() != 2 || attr(&ui, "type")? != "logout" || attr(&ui, "source")? != source {
                return None;
            }
            Some("DENY")
        }
        _ => None,
    }
}

fn next<'a>(branch: &Tok<'a>, success: bool) -> Option<&'a str> {
    let (b, duplicate) = fields(branch.group.as_deref()?, "candidate");
    if duplicate {
        return None;
    }
    if success {
        // The recorded RC.29 control is a literal grammar marker only.
        if b.len() != 3
            || attr(&b, "caption")? != "Successful"
            || attr(&b, "expression")? != r#""expr {[mcget {session.http.last.result}] == 1}""#
        {
            return None;
        }
    } else if b.len() != 2 || attr(&b, "caption")? != "fallback" {
        return None;
    }
    attr(&b, "next-item")
}

// Recognize only a straight fallback or the bounded RC.29 logon and HTTP
// check with two configured exits. Never traverse arbitrary policy loops.
fn branches<'a>(
    db: &Db<'a>,
    p: &Fields<'a>,
    profile_logout: Option<&str>,
) -> Option<(&'a str, &'static str, Vec<&'static str>)> {
    if p.len() != 3 {
        return None;
    }
    let mut names = Set::new();
    for (name, options) in checks::pairs(p.get("items")?.list()?) {
        if !path(name.word) || !matches!(options, Some([])) || !names.insert(name.word) {
            return None;
        }
    }
    let start = attr(p, "start-item")?;
    let default = attr(p, "default-ending")?;
    if !names.remove(start) {
        return None;
    }
    let first = object(db, ITEM, start)?;
    if first.len() != 2 || attr(&first, "caption")?.is_empty() {
        return None;
    }
    let [rule] = first.get("rules")?.list()? else {
        return None;
    };
    let target = next(rule, false)?;
    if !names.remove(target) {
        return None;
    }
    let step = object(db, ITEM, target)?;
    if names.is_empty() && target == default {
        let kind = ending(db, &step, profile_logout)?;
        return Some((start, kind, vec![kind]));
    }
    if names.len() != 3
        || step.len() != 4
        || attr(&step, "item-type")? != "action"
        || attr(&step, "caption")?.is_empty()
    {
        return None;
    }
    let ("logon-page", login) = agent(db, &step)? else {
        return None;
    };
    if login.len() != 3
        || attr(&login, "type")? != "401"
        || attr(&login, "basic-auth-realm")?.is_empty()
    {
        return None;
    }
    customization(db, attr(&login, "customization-group")?, "logon")?;
    let [rule] = step.get("rules")?.list()? else {
        return None;
    };
    let check = next(rule, false)?;
    if !names.remove(check) {
        return None;
    }
    let action = object(db, ITEM, check)?;
    if action.len() != 4
        || attr(&action, "item-type")? != "action"
        || attr(&action, "caption")?.is_empty()
    {
        return None;
    }
    let ("aaa-http", auth) = agent(db, &action)? else {
        return None;
    };
    if auth.len() != 2 || attr(&auth, "max-logon-attempt")? != "1" {
        return None;
    }
    let server = object(db, "apm aaa http", attr(&auth, "server")?)?;
    if server.len() != 4
        || attr(&server, "auth-type")? != "basic-ntlm"
        || attr(&server, "success-match-type")? != "string"
        || attr(&server, "success-match-value")?.is_empty()
        || !attr(&server, "start-uri")?.starts_with("http://")
    {
        return None;
    }
    let [success, otherwise] = action.get("rules")?.list()? else {
        return None;
    };
    let allow = next(success, true)?;
    let deny = next(otherwise, false)?;
    if deny != default
        || !names.remove(allow)
        || !names.remove(deny)
        || ending(db, &object(db, ITEM, allow)?, profile_logout)? != "ALLOW"
        || ending(db, &object(db, ITEM, deny)?, profile_logout)? != "DENY"
    {
        return None;
    }
    Some((start, "DENY", vec!["ALLOW", "DENY"]))
}

fn evaluate(
    db: &Db,
    v: &Obj,
    profile: &str,
    result: &mut Value,
    conditional_waf: bool,
) -> Result<&'static str, &'static str> {
    let p = object(db, PROFILE, profile)
        .ok_or("Review the APM profile and remove duplicate settings.")?;
    let policy = attr(&p, "access-policy")
        .filter(|s| path(s))
        .ok_or("Attach a partition-qualified access policy to the APM profile.")?;
    result["policy"] = json!(policy);
    if !profile_settings(db, &p) {
        return Err("Review the APM profile's log settings, type and customization groups.");
    }
    if v.fields
        .get("rules")
        .is_some_and(|f| f.val() != Some("none") && !matches!(f.list(), Some([])))
    {
        return Err("An attached iRule can change access behavior. Studio did not execute Tcl or evaluate an access session.");
    }
    let mut seen = Set::new();
    let mut server_ssl = false;
    for (name, opts) in checks::pairs(list(v, "profiles")) {
        let valid = match (name.word, opts) {
            ("/Common/clientssl", Some([k, c]))
                if k.word == "context" && c.word == "clientside" =>
            {
                true
            }
            (name, Some([k, c]))
                if k.word == "context" && c.word == "serverside"
                    && !server_ssl && (name == "/Common/serverssl"
                        || conditional_waf && super::waf::simple_server_ssl(db, name)) =>
            {
                server_ssl = true;
                true
            }
            ("/Common/tcp" | "/Common/http" | "/Common/websecurity", Some([k, c]))
                if conditional_waf && k.word == "context" && c.word == "all" => true,
            (s, Some([]))
                if s == profile
                    || matches!(s, "/Common/tcp" | "/Common/http" | "/Common/websecurity") =>
            {
                true
            }
            _ => false,
        };
        if !valid || !seen.insert(name.word) {
            return Err("Check profile references and contexts on the APM listener.");
        }
    }
    if val(v, "ip-protocol") != Some("tcp")
        || !seen.contains("/Common/http")
        || !seen.contains("/Common/tcp")
    {
        return Err("Check the HTTP and TCP profiles for this APM listener.");
    }
    let profile_logout = attr(&p, "customization-group");
    let p = object(db, POLICY, policy)
        .ok_or("Include the attached access policy and check its partition and fields.")?;
    if p.is_empty()
        || (p.len() == 1
            && (attr(&p, "type") == Some("access-policy") || attr(&p, "caption").is_some()))
    {
        result["status"] = json!("EMPTY");
        return Ok("The access policy has no explicit start item or branches. Verify the published policy before relying on it.");
    }
    let (start, default, endings) = branches(db, &p, profile_logout).ok_or(BAD_GRAPH)?;
    result["start_item"] = json!(start);
    result["default_ending"] = json!(default);
    result["endings"] = json!(endings);
    result["status"] = json!("BRANCHES");
    Ok("Configured access branches only. No authentication or session was evaluated. The configured pool does not establish backend reachability.")
}

fn count(db: &Db, kind: &str) -> usize {
    let prefix = format!("{kind} ");
    db.range(prefix.clone()..)
        .take_while(|(k, _)| k.starts_with(&prefix))
        .take(2)
        .count()
}

fn ambiguous(db: &Db, profile: &str) -> bool {
    if checks::stock("ltm profile", profile) {
        return true;
    }
    // Access and traffic profiles share the attachment list. Bound the
    // namespace scan and withhold a selection if a collision is possible.
    db.range("ltm profile ".to_owned()..)
        .take_while(|(k, _)| k.starts_with("ltm profile "))
        .enumerate()
        .any(|(i, (_, o))| i >= 1024 || o.name == profile)
}

// An attached, empty access policy supplies no admission path. Its exact
// static shape can still be recognized when inspecting the WAF binding.
pub(super) fn empty_attachment(db: &Db, v: &Obj, profile: &str) -> bool {
    if v.repeated || list(v, "profiles").len() > 64 || ambiguous(db, profile)
        || !object(db, PROFILE, profile).is_some_and(|p| p.len() == 2)
    {
        return false;
    }
    // A local definition can shadow the stock semantics assumed by the
    // conditional trace. Do not guess which profile the listener resolves.
    let stock = |s: &str| matches!(s, "/Common/tcp" | "/Common/http" | "/Common/websecurity"
        | "/Common/clientssl" | "/Common/serverssl");
    if checks::pairs(list(v, "profiles")).any(|(p, _)| {
        p.word != profile && db.contains_key(&format!("{PROFILE} {}", p.word))
    }) || db.range("ltm profile ".to_owned()..)
        .take_while(|(k, _)| k.starts_with("ltm profile "))
        .enumerate().any(|(i, (_, o))| i >= 1024 || stock(&o.name))
    {
        return false;
    }
    let mut diagnostic = json!({});
    evaluate(db, v, profile, &mut diagnostic, true).is_ok() && diagnostic["status"] == "EMPTY"
}

pub(super) fn attach(db: &Db, v: &Obj, r: &mut Value) {
    let profile_count = count(db, PROFILE);
    if profile_count == 0 {
        return;
    }
    let mut targets = checks::pairs(list(v, "profiles")).filter_map(|(n, _)| {
        (path(n.word) && db.contains_key(&format!("{PROFILE} {}", n.word))).then_some(n.word)
    });
    let Some(profile) = targets.next() else {
        if profile_count == 1 && count(db, "ltm virtual") == 1 {
            warn(r,"The configured APM access profile is not attached to this listener. Check the intended access protection.");
        }
        return;
    };
    let mut result = json!({"status":"UNRESOLVED","profile":null,"policy":null,"start_item":null,"default_ending":null,"endings":[],"authentication_verified":false,"native_verified":false});
    let reason = if v.repeated
        || list(v, "profiles").len() > 64
        || targets.next().is_some()
        || ambiguous(db, profile)
    {
        "Check repeated attachment fields and select one unambiguous access profile."
    } else {
        result["profile"] = json!(profile);
        let conditional = r.get("waf").is_some_and(|w| w["conditional_on_access"] == true);
        evaluate(db, v, profile, &mut result, conditional).unwrap_or_else(|err| err)
    };
    result["reason"] = json!(reason);
    warn(r, reason);
    if r.get("waf").is_some() {
        warn(r,"APM and WAF are both attached. Their runtime interaction and enforcement have not been tested.");
    }
    r["access"] = result;
}
