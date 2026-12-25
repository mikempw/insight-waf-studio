//! Creation and removal of one literal pool-selection rule in an isolated
//! lab service. This never evaluates Tcl, sends a request or selects a member.
use crate::{
    asm_recovery, dns::recovery::address, flow, isolated_recovery::partition, Db, Field, Obj, Set,
};

type Release = Option<[u32; 4]>;

fn lab(state: &Db) -> bool {
    // Six new declarations plus the three inventory stanzas. In particular
    // there can be no inherited pools, profile aliases or other consumers.
    state.len() == 9 && crate::dns::modeled_lab(state)
}

fn ipv4(value: &str) -> bool {
    address(value, true)
        && value
            .split('.')
            .next()
            .is_some_and(|n| n.parse::<u8>().is_ok_and(|v| v < 224))
}

fn endpoint(value: &str) -> Option<&str> {
    let (host, port) = value.split_once(':')?;
    let n = port.parse::<u16>().ok()?;
    (n > 0 && port == n.to_string()).then_some(host)
}

fn backend<'a>(pool: &Obj<'a>, state: &Db) -> Option<&'a str> {
    if pool.fields.len() != 2 || pool.fields.get("monitor")?.val()? != "/Common/http" {
        return None;
    }
    let [member, body] = pool.fields.get("members")?.list()? else {
        return None;
    };
    let [field, ip] = body.group.as_deref()? else {
        return None;
    };
    let node = state.get(&format!("ltm node {}", endpoint(member.word)?))?;
    (field.word == "address"
        && ipv4(ip.word)
        && node.fields.len() == 1
        && node.fields.get("address")?.val()? == ip.word)
        .then_some(ip.word)
}

// Only plain listeners with two monitored pools can use the additional
// inverse forms. Their service risks survive a clean declaration replay.
pub(crate) enum Route {
    Attached,
    Detached,
    MissingDefault,
    Transport,
    RepeatedRule,
    FastWithHttp,
}

// Only the two observed attachment shapes can use whole-listener removal
// instead of relying on the runtime profile stack or stored rule multiplicity.
pub(crate) fn hazard(state: &Db, release: Release) -> Option<(&'static str, &'static str)> {
    if state.len() != 9 {
        return None;
    }
    let rule = state.values().find(|o| o.kind == "ltm rule")?;
    match service(rule, state, release)? {
        Route::RepeatedRule => Some((
            "DUPLICATE_REF",
            "Keep one rule attachment and test event handling. Removing the listener does not establish how many times the rule would run.",
        )),
        Route::FastWithHttp => Some((
            "FASTL4_CONFLICT",
            "Check FastL4 with HTTP and this rule under traffic. Prefer an explicit TCP full proxy for HTTP processing. The inverse cannot establish event delivery or pool selection.",
        )),
        _ => None,
    }
}

fn listener(o: &Obj, state: &Db, rule: &Obj) -> Option<Route> {
    let vip = endpoint(o.fields.get("destination")?.val()?)?.strip_prefix("/Common/")?;
    let transport = o.fields.get("ip-protocol")?.val()?;
    if !ipv4(vip)
        || state.values().any(|obj| {
            obj.kind == "ltm node" && obj.fields.get("address").and_then(Field::val) == Some(vip)
        })
    {
        return None;
    }
    let (attached, repeated) = if let Some(rules) = o.fields.get("rules") {
        match rules.list()? {
            [one] if one.word == rule.name => (true, false),
            [one, two]
                if one.word == rule.name
                    && two.word == rule.name
                    && one.group.is_none()
                    && two.group.is_none() =>
            {
                (true, true)
            }
            _ => return None,
        }
    } else {
        (false, false)
    };
    let selected = flow::literal_irule_pool(rule)?;
    if !state.contains_key(&format!("ltm pool {selected}")) {
        return None;
    }
    let fallback = o.fields.get("pool").and_then(Field::val);
    if let Some(pool) = fallback {
        let first = state.get(&format!("ltm pool {pool}"))?;
        if state
            .values()
            .any(|p| p.kind == "ltm pool" && p.line < first.line)
        {
            return None;
        }
    }
    if o.fields.len() != 3 + usize::from(attached) + usize::from(fallback.is_some()) {
        return None;
    }
    let stanza = rule.rule_stanza?;
    let profiles = o.fields.get("profiles")?.list()?;
    let stock_http = |name| {
        matches!(profiles, [p, transport, h, http] if p.word == name
        && h.word == "/Common/http" && transport.group.as_deref() == Some(&[])
        && http.group.as_deref() == Some(&[]))
    };
    let fast_http = stock_http("/Common/fastL4");
    if repeated || fast_http {
        // Require a literal rule, two different pool targets and precisely
        // the clear HTTP topology from the paired merge checks. Do not
        // combine the repeated-attachment and FastL4 variants.
        if !attached
            || transport != "tcp"
            || repeated && !stock_http("/Common/tcp")
            || fallback? == selected
            || !o.fields.get("destination")?.val()?.ends_with(":80")
            || rule.line >= o.line
        {
            return None;
        }
        for pool in state.values().filter(|p| p.kind == "ltm pool") {
            let [member, _] = pool.fields.get("members")?.list()? else {
                return None;
            };
            let node = state.get(&format!("ltm node {}", endpoint(member.word)?))?;
            if !member.word.ends_with(":8080") || node.line >= pool.line || pool.line >= rule.line {
                return None;
            }
        }
        return Some(if repeated {
            Route::RepeatedRule
        } else {
            Route::FastWithHttp
        });
    }
    let bare = |name| matches!(profiles, [p, body] if p.word == name && body.group.as_deref() == Some(&[]));
    // CLIENT_ACCEPTED only. Neither this nor the inverse models UDP flows
    // or FastL4 event execution.
    if (transport == "udp" && bare("/Common/udp")) || (transport == "tcp" && bare("/Common/fastL4"))
    {
        return (attached
            && stanza.contains("when CLIENT_ACCEPTED ")
            && fallback.is_some_and(|pool| pool != selected))
        .then_some(Route::Transport);
    }
    if transport != "tcp" || !matches!(profiles.len(), 2 | 4 | 6) {
        return None;
    }
    let mut seen = Set::new();
    for pair in profiles.chunks_exact(2) {
        let profile = pair[0].word;
        if !seen.insert(profile) {
            return None;
        }
        match (profile, pair[1].group.as_deref()?) {
            ("/Common/tcp" | "/Common/http", []) => (),
            ("/Common/http", [k, v]) if k.word == "context" && v.word == "all" => (),
            ("/Common/clientssl", [k, v]) if k.word == "context" && v.word == "clientside" => (),
            _ => return None,
        }
    }
    if !seen.contains("/Common/tcp") {
        return None;
    }
    let plain_http = stock_http("/Common/tcp");
    if !attached {
        return ((bare("/Common/tcp") || plain_http)
            && fallback.is_some_and(|pool| pool != selected))
        .then_some(Route::Detached);
    }
    if stanza.contains("when HTTP_REQUEST ") && !seen.contains("/Common/http") {
        return None;
    }
    if fallback.is_none() && stanza.contains(" if { ") {
        return plain_http.then_some(Route::MissingDefault);
    }
    Some(Route::Attached)
}

pub(crate) fn service(rule: &Obj, state: &Db, release: Release) -> Option<Route> {
    if release != Some([17, 5, 1, 6]) || rule.kind != "ltm rule" || !lab(state) {
        return None;
    }
    let mut nodes = 0;
    let mut pools = Set::new();
    let mut route = None;
    let mut names = Set::new();
    for o in state.values().filter(|o| o.source != "baseline") {
        if !asm_recovery::declaration(o, release)
            || !partition(o.name.strip_prefix("/Common/")?)
            || !names.insert(o.name.to_ascii_lowercase())
        {
            return None;
        }
        match o.kind.as_str() {
            "ltm node" => nodes += 1,
            "ltm pool" => {
                pools.insert(backend(o, state)?);
            }
            "ltm rule" if o.name == rule.name => (),
            "ltm virtual" if route.is_none() => {
                route = Some(listener(o, state, rule)?);
            }
            _ => return None,
        }
    }
    (nodes == 2 && pools.len() == 2 && names.len() == 6).then_some(route?)
}

pub(crate) fn supported(rule: &Obj, state: &Db, release: Release) -> bool {
    service(rule, state, release).is_some()
}

// Capture eligibility before deleting the listener. The normal rollback
// reference checks still enforce listener -> rule -> pool -> node order.
pub(crate) fn removals(base: &Db, state: &Db, release: Release) -> Set<String> {
    if base.len() != 3
        || !lab(state)
        || base
            .keys()
            .any(|k| state.get(k).is_none_or(|o| o.source != "baseline"))
    {
        return Set::new();
    }
    state
        .iter()
        .filter(|(_, o)| supported(o, state, release))
        .map(|(k, _)| k.clone())
        .collect()
}
