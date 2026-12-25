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

fn listener(o: &Obj, state: &Db, rule: &Obj) -> Option<()> {
    let vip = endpoint(o.fields.get("destination")?.val()?)?.strip_prefix("/Common/")?;
    if o.fields.get("ip-protocol")?.val()? != "tcp"
        || !ipv4(vip)
        || state.values().any(|obj| {
            obj.kind == "ltm node" && obj.fields.get("address").and_then(Field::val) == Some(vip)
        })
    {
        return None;
    }
    let [attachment] = o.fields.get("rules")?.list()? else {
        return None;
    };
    if attachment.word != rule.name {
        return None;
    }
    let profiles = o.fields.get("profiles")?.list()?;
    if !matches!(profiles.len(), 2 | 4 | 6) {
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
    // Reuse the whole-stanza parser used for the flow diagnostic. Additional
    // commands, substitutions, unsupported expressions or events stay held.
    let selected = flow::literal_irule_pool(rule)?;
    if !seen.contains("/Common/tcp") || !state.contains_key(&format!("ltm pool {selected}")) {
        return None;
    }
    let stanza = rule.rule_stanza?;
    if stanza.contains("when HTTP_REQUEST ") && !seen.contains("/Common/http") {
        return None;
    }
    match o.fields.get("pool").and_then(Field::val) {
        Some(pool) if o.fields.len() == 5 => {
            // The qualified template declares its default pool first.
            let fallback = state.get(&format!("ltm pool {pool}"))?;
            state
                .values()
                .filter(|p| p.kind == "ltm pool" && p.name != pool)
                .all(|p| p.line > fallback.line)
                .then_some(())
        }
        None if o.fields.len() == 4 && !stanza.contains(" if { ") => Some(()),
        _ => None,
    }
}

fn service(rule: &Obj, state: &Db, release: Release) -> Option<()> {
    if release != Some([17, 5, 1, 6]) || rule.kind != "ltm rule" || !lab(state) {
        return None;
    }
    let mut nodes = 0;
    let mut pools = Set::new();
    let mut attached = false;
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
            "ltm virtual" if !attached => {
                listener(o, state, rule)?;
                attached = true;
            }
            _ => return None,
        }
    }
    (nodes == 2 && pools.len() == 2 && attached && names.len() == 6).then_some(())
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
