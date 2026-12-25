//! Narrow dependency diagnostics for literal HTTP routing rules. This is
//! called after the inventory, release and candidate ownership checks. No Tcl,
//! custom policy strategies or unresolved traffic profiles are interpreted.
use super::dependencies::common;
use super::*;

type Issue = (&'static str, &'static str);
const NEED_HTTP: Issue=("POLICY_HTTP_PROFILE", "Attach an HTTP profile to the TCP listener using this request policy. A transport or SSL profile alone cannot inspect the HTTP request.");
const VALUES: Issue=("POLICY_VALUES", "Provide at least one value for this comparison, such as POST for a method or /shop for a path.");
const FIELD: Issue=("POLICY_SELECTOR","Use host for http-host, path for http-uri, and all for http-method. Separate different request fields into different conditions.");
const OPERATOR: Issue = (
    "POLICY_OPERATOR",
    "Use a single HTTP comparison operator such as equals, with at most one case sensitivity flag.",
);
const EMPTY: Issue=("POLICY_EMPTY","Remove the empty list or provide a complete rule with conditions and an action. For an unconditional rule, omit conditions.");
const CONTROL: Issue=("POLICY_FORWARD_CONTROL","Add forwarding to the policy controls before selecting a pool. Keep asm if the policy also controls WAF.");
const TARGET: Issue = (
    "POLICY_FORWARD_TARGET",
    "Specify a forwarding target such as forward select pool /Common/origin and include the pool.",
);

fn named<'a>(db: &'a Db, kind: &str, name: &str) -> Option<&'a Obj<'a>> {
    if !common(name) || db.contains_key(&format!("{kind} {}", name.trim_start_matches("/Common/")))
    {
        return None;
    }
    db.get(&format!("{kind} {name}"))
        .filter(|obj| obj.source == "candidate" && !obj.repeated)
}

fn transport_only(v: &Obj, db: &Db, policy: &str) -> bool {
    if v.kind != "ltm virtual"
        || v.repeated
        || !common(&v.name)
        || !matches!(v.fields.get("policies").and_then(Field::list),Some([p,b]) if p.word==policy && b.group.as_deref()==Some(&[]))
        || !v
            .fields
            .get("pool")
            .and_then(Field::val)
            .is_some_and(|n| named(db, "ltm pool", n).is_some())
    {
        return false;
    }
    let Some(list) = v.fields.get("profiles").and_then(Field::list) else {
        return false;
    };
    let [transport, b, tail @ ..] = list else {
        return false;
    };
    let protocol = v.fields.get("ip-protocol").and_then(Field::val);
    if !matches!(
        (protocol, transport.word),
        (Some("tcp"), "/Common/tcp") | (Some("udp"), "/Common/udp")
    ) || b.group.as_deref() != Some(&[])
    {
        return false;
    }
    let tls = matches!(tail,[ssl,opts] if protocol==Some("tcp") && ssl.word=="/Common/clientssl" &&
        matches!(opts.group.as_deref(),Some([k,s]) if k.word=="context" && s.word=="clientside"));
    if !tail.is_empty() && !tls {
        return false;
    }
    !db.values().any(|o| {
        (o.kind.starts_with("ltm profile ") || o.kind == "apm profile access")
            && checks::pairs(list)
                .any(|(t, _)| o.name == t.word || o.name == t.word.trim_start_matches("/Common/"))
    })
}

fn malformed(word: &str) -> bool {
    word == "invalid"
        || (word.contains('_') && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

// Return an issue only on an identified contradiction. Unrecognized fields,
// events, and optional operators are not failures by exclusion.
fn condition(items: &[Tok]) -> Option<Issue> {
    let head = match items {
        [head @ .., k, v] if k.word == "values" && v.group.is_some() => {
            if v.group.as_deref() == Some(&[]) {
                return matches!(head,[a,b,c] if
                matches!((a.word,b.word,c.word),("http-uri","path","starts-with")|("http-method","all","equals"))).then_some(VALUES);
            }
            head
        }
        [a, b, c]
            if matches!(
                (a.word, b.word, c.word),
                ("http-uri", "path", "starts-with") | ("http-method", "all", "equals")
            ) =>
        {
            return Some(("POLICY_VALUES_REQUIRED", VALUES.1))
        }
        _ => return None,
    };
    if head.len() > 5 || head.iter().any(|t| t.group.is_some()) {
        return None;
    }
    let parts: Vec<_> = head.iter().map(|t| t.word).collect();
    match parts.as_slice(){
        ["http-method","proxy-request","all","equals"]=>Some(("POLICY_METHOD_PROXY","Use the incoming request event on this HTTP policy. Verify explicit proxy requirements separately.")),
        ["http-method","response","all","equals"]=>Some(("POLICY_METHOD_EVENT","Match the request method before forwarding, not during the response event.")),
        ["http-method"|"http-host","path","equals"]|["path","equals"]|["http-host","http-uri","equals"]=>Some(FIELD),
        ["http-uri","path","equals","starts-with"]|["http-uri","path","case-sensitive","case-insensitive","equals"]=>Some(OPERATOR),
        ["http-method","all",o]|["http-host","host",o]|["http-uri","path"|"all",o] if malformed(o)=>Some(OPERATOR),
        _=>None,
    }
}

fn policy(o: &Obj, db: &Db) -> Option<Issue> {
    if o.kind != "ltm policy"
        || o.repeated
        || named(db, "ltm policy", &o.name).is_none()
        || o.fields
            .keys()
            .any(|k| !matches!(*k, "controls" | "requires" | "rules" | "strategy"))
    {
        return None;
    }
    let rules = o.fields.get("rules")?.list()?;
    if rules.is_empty() {
        return Some(("POLICY_RULES_EMPTY", EMPTY.1));
    }
    if !matches!(rules.len(), 2 | 4) {
        return None;
    }
    let controls = match o.fields.get("controls") {
        None => &[][..],
        Some(c) => c.list()?,
    };
    if controls.len() > 2
        || controls
            .iter()
            .any(|c| !matches!(c.word, "asm" | "forwarding"))
    {
        return None;
    }
    let mut asm = false;
    let mut forward = false;
    let mut conditional = false;
    let mut path_only = false;
    for (_, group) in checks::pairs(rules) {
        let group = group?;
        if group.len() > 6 {
            return None;
        }
        let (fields, repeat) = parser::fields(group, o.source);
        if repeat
            || fields
                .keys()
                .any(|k| !matches!(*k, "ordinal" | "conditions" | "actions"))
        {
            return None;
        }
        let ordinal = fields.get("ordinal")?.val()?;
        if ordinal.parse::<u32>().is_err() {
            return ordinal
                .parse::<i64>()
                .ok()
                .filter(|i| u32::try_from(*i).is_err())
                .map(|_| {
                    (
                        "POLICY_ORDINAL",
                        "Use a policy rule ordinal from 0 through 4294967295.",
                    )
                });
        }
        if let Some(c) = fields.get("conditions") {
            let list = c.list()?;
            if list.is_empty() {
                return Some(EMPTY);
            }
            if list.len() > 6 {
                return None;
            }
            for (_, entry) in checks::pairs(list) {
                let terms = entry?;
                if let Some(reason) = condition(terms) {
                    return Some(reason);
                }
                path_only = list.len() == 2 && crate::http_routing::simple_prefix(terms);
                let method = matches!(terms,[a,b,c,k,v] if a.word=="http-method" && b.word=="all" && c.word=="equals" && k.word=="values" && v.group.as_ref().is_some_and(|values| !values.is_empty()));
                if !method
                    && !path_only
                    && !crate::http_routing::simple_host(terms)
                    && !crate::flow::literal_condition(terms)
                {
                    return None;
                }
                conditional = true;
            }
        }
        let actions = fields.get("actions")?.list()?;
        if actions.is_empty() {
            return Some(EMPTY);
        }
        if actions.len() > 4 {
            return None;
        }
        for (_, entry) in checks::pairs(actions) {
            match entry? {
                [a, b] if a.word == "forward" && b.word == "select" => return Some(TARGET),
                [a, b, k, n] if a.word == "forward" && b.word == "select" => {
                    if malformed(k.word) {
                        return Some(TARGET);
                    }
                    if k.word != "pool" || named(db, "ltm pool", n.word).is_none() {
                        return None;
                    }
                    forward = true;
                }
                [a, b, k, n]
                    if a.word == "asm"
                        && b.word == "enable"
                        && k.word == "policy"
                        && named(db, "asm policy", n.word).is_some() =>
                {
                    asm = true
                }
                _ => return None,
            }
        }
    }
    if !conditional && !asm {
        return None;
    }
    if forward && !controls.iter().any(|c| c.word == "forwarding") {
        return Some(CONTROL);
    }
    if asm && !controls.iter().any(|c| c.word == "asm") {
        return None;
    }
    let req = match o.fields.get("requires") {
        Some(r) => r.list()?,
        None => &[][..],
    };
    if !matches!(req,[x] if x.word=="http") {
        return (req.is_empty()||matches!(req,[x] if x.word=="tcp")).then_some(("POLICY_HTTP_REQUIRED","Declare requires { http } for HTTP request conditions and ASM actions. TCP alone is insufficient."));
    }
    let Some(strategy) = o.fields.get("strategy") else {
        return Some((
            "POLICY_STRATEGY_REQUIRED",
            "Specify a policy strategy, such as /Common/first-match.",
        ));
    };
    let name = strategy.val()?;
    if !matches!(
        name,
        "/Common/first-match" | "/Common/all-match" | "/Common/best-match"
    ) {
        return (common(name) && !db.values().any(|other| other.name==name || other.name==name.trim_start_matches("/Common/")))
            .then_some(("POLICY_STRATEGY_REFERENCE","Supply the referenced policy strategy or choose a known strategy such as /Common/first-match."));
    }
    if asm && path_only && rules.len() == 2 {
        return Some(("WAF_MISSING_FALLBACK","Add an unconditional ASM action covering all other requests. Changing the strategy or detaching the policy does not supply a fallback."));
    }
    if forward && conditional && db.values().any(|v| transport_only(v, db, &o.name)) {
        return Some(NEED_HTTP);
    }
    None
}

pub(super) fn failure(o: &Obj, state: &Db, code: &str, _message: &str) -> Option<Issue> {
    if state.len() > 64 {
        return None;
    }
    match code {
        "FORWARD_POLICY_SCOPE" if o.kind == "ltm virtual" => {
            let [p, _] = o.fields.get("policies")?.list()? else {
                return None;
            };
            let target = named(state, "ltm policy", p.word)?;
            (transport_only(o, state, p.word) && policy(target, state) == Some(NEED_HTTP))
                .then_some(NEED_HTTP)
        }
        "LTM_POLICY_SCOPE"
        | "WAF_MISSING_FALLBACK"
        | "POLICY_VALUES"
        | "POLICY_EMPTY"
        | "POLICY_ORDINAL" => {
            let issue = policy(o, state)?;
            let specific = matches!(
                issue.0,
                "WAF_MISSING_FALLBACK" | "POLICY_VALUES" | "POLICY_EMPTY" | "POLICY_ORDINAL"
            );
            (issue.0 == code || code == "LTM_POLICY_SCOPE" && !specific).then_some(issue)
        }
        _ => None,
    }
}
