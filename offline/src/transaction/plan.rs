// Generate a net inverse, then feed the rendered text back through the normal
// command parser and validator. Do not serialize opaque fields or free text.
use super::*;
const UNSUPPORTED:&str="A required setting is outside the rollback generator's supported fields. Supply your own rollback commands.";
const DEFAULT:&str="A new field has no explicit baseline value. The generator cannot infer a device default. Supply your own rollback commands.";
const LIMIT_MSG: &str = "The generated commands would exceed the offline transaction limits.";
type ResultText<T> = Result<T, &'static str>;

fn literal(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.:%-".contains(&b))
}
fn token(t: &Tok, buf: &mut String) -> ResultText<()> {
    if let Some(group) = &t.group {
        buf.push_str(" {");
        for item in group {
            token(item, buf)?;
        }
        buf.push_str(" }");
    } else if literal(t.word) {
        buf.push(' ');
        buf.push_str(t.word);
    } else {
        return Err(UNSUPPORTED);
    }
    if buf.len() > SCRIPT_LIMIT {
        return Err(LIMIT_MSG);
    }
    Ok(())
}
fn collection(k: &str, items: &[Tok]) -> ResultText<()> {
    for (name, body) in checks::pairs(items) {
        if !checks::absolute(name.word) {
            return Err(UNSUPPORTED);
        }
        let body = body.unwrap_or_default();
        if k == "members" && monitor_readback(body) {
            return Err("A full member restore would replay monitor-owned session or state. Supply a targeted rollback using explicit user settings.");
        }
        if body.len() % 2 != 0 {
            return Err(UNSUPPORTED);
        }
        for pair in body.chunks_exact(2) {
            if !matches!(
                (k, pair[0].word),
                (
                    "members",
                    "address"
                        | "session"
                        | "state"
                        | "connection-limit"
                        | "ratio"
                        | "priority-group"
                ) | ("profiles", "context")
                    | ("persist", "default")
            ) || pair[1].group.is_some()
                || (k == "members" && pair[0].word != "address"
                    && !writable_member_scalar(pair[0].word, pair[1].word))
            {
                return Err(UNSUPPORTED);
            }
        }
    }
    Ok(())
}
fn field(buf: &mut String, k: &str, f: &Field, creating: bool, kind: &str) -> ResultText<()> {
    buf.push(' ');
    buf.push_str(k);
    match k {
        "members" if kind == "ltm snatpool" => {
            let list = f.list().ok_or(UNSUPPORTED)?;
            if list.is_empty() || list.iter().any(|t| !literal(t.word)) {
                return Err(UNSUPPORTED);
            }
            buf.push_str(if creating {
                " add"
            } else {
                " replace-all-with"
            });
        }
        "members" | "profiles" | "policies" | "rules" | "vlans" | "persist" => {
            if f.val() == Some("none") {
                buf.push_str(" none");
                return Ok(());
            }
            let list = f.list().ok_or(UNSUPPORTED)?;
            if list.is_empty() {
                return Err(UNSUPPORTED);
            }
            collection(k, list)?;
            if k != "rules" {
                buf.push_str(if creating && k != "persist" {
                    " add"
                } else {
                    " replace-all-with"
                })
            }
        }
        "monitor" => {
            if let [min, n, group] = f.args.as_slice() {
                if min.word == "min" {
                    token(min, buf)?;
                    token(n, buf)?;
                    buf.push_str(" of {");
                    // Minimum lists use adjacent names. The 17.5.1.6 VEs
                    // resolved an intervening "and" as a monitor reference.
                    for name in group
                        .group
                        .as_deref()
                        .ok_or(UNSUPPORTED)?
                    {
                        if !checks::absolute(name.word) {
                            return Err(UNSUPPORTED);
                        }
                        token(name, buf)?;
                    }
                    buf.push_str(" }");
                    return Ok(());
                }
            }
            if f.args
                .iter()
                .any(|t| !matches!(t.word, "and" | "none" | "default") && !checks::absolute(t.word))
            {
                return Err(UNSUPPORTED);
            }
        }
        "source-address-translation" => {
            let list = f.list().ok_or(UNSUPPORTED)?;
            if list.len() % 2 != 0
                || list
                    .chunks_exact(2)
                    .any(|p| !matches!(p[0].word, "type" | "pool") || p[1].group.is_some())
            {
                return Err(UNSUPPORTED);
            }
        }
        "enabled" | "disabled" | "vlans-enabled" | "vlans-disabled" | "ip-forward"
        | "l2-forward" | "reject" | "dhcp-relay"
            if f.args.is_empty() => {}
        // Only restore explicit, literal profile settings. Never serialize
        // cookie values, abbreviations or an inferred parent default.
        "cookie-name" if kind == "ltm persistence cookie"
            && f.val().is_some_and(checks::cookie_name) => {}
        "hash-offset" | "hash-length" if kind == "ltm persistence cookie"
            && f.val().and_then(checks::cookie_hash_number).is_some() => {}
        "accept-xff" | "response-chunking" if kind == "ltm profile http"
            && f.val().is_some_and(|n| crate::http_options::option(k, n)) => {}
        "translate-address" | "translate-port"
            if kind == "ltm virtual" && matches!(f.val(), Some("enabled" | "disabled")) => {}
        "address"
        | "pool"
        | "fallback-persistence"
        | "method"
        | "secure"
        | "httponly"
        | "timeout"
        | "match-across-pools"
        | "match-across-services"
        | "match-across-virtuals"
        | "mirror"
        | "override-connection-limit"
        | "arp"
        | "tcp-idle-timeout"
        | "udp-idle-timeout"
        | "ip-idle-timeout"
        | "last-hop-pool"
        | "destination"
        | "source"
        | "mask"
        | "serverssl-use-sni"
        | "defaults-from"
        | "idle-timeout"
        | "reset-on-timeout"
        | "nagle"
        | "delayed-acks"
        | "syn-cookie-enable"
        | "selective-acks"
        | "rexmt-thresh"
        | "insert-xforwarded-for"
        | "oneconnect-transformations"
        | "proxy-type"
        | "redirect-rewrite"
        | "request-chunking"
        | "ip-protocol"
        | "connection-limit"
        | "rate-limit"
        | "address-status"
        | "auto-lasthop"
        | "cmp-enabled"
        | "service-down-immediate-action"
        | "source-port"
        | "rate-limit-mode"
        | "rate-limit-src-mask"
        | "rate-limit-dst-mask"
        | "slow-ramp-time"
        | "queue-on-connection-limit"
        | "queue-depth-limit"
        | "queue-time-limit"
        | "min-active-members"
        | "reselect-tries"
        | "service-down-action"
        | "load-balancing-mode"
        | "tag"
        | "customer-tag"
        | "mtu"
            if f.val().is_some() => {}
        _ => return Err(UNSUPPORTED),
    }
    for t in &f.args {
        token(t, buf)?
    }
    Ok(())
}
// Patch only explicit scalar differences. Replacing the collection would
// also replay unrelated members and transient monitor state.
fn member_inverse(old: &Field, new: &Field) -> Option<String> {
    let (before, after) = (old.list()?, new.list()?);
    if before.len() != after.len() {
        // When the retained prefix contains monitor readback, replacing all
        // members would be unsafe. Append or remove just the changed suffix.
        if checks::pairs(before).any(|(_, b)| b.is_some_and(monitor_readback)) {
            if let Some(extra) = after.strip_prefix(before) {
                let mut out = String::from(" members delete {");
                for (name, _) in checks::pairs(extra) {
                    if !checks::absolute(name.word) {
                        return None;
                    }
                    token(name, &mut out).ok()?;
                }
                out.push_str(" }");
                return Some(out);
            }
            if let Some(missing) = before.strip_prefix(after) {
                collection("members", missing).ok()?;
                let mut out = String::from(" members add {");
                for t in missing {
                    token(t, &mut out).ok()?;
                }
                out.push_str(" }");
                return Some(out);
            }
        }
        return None;
    }
    let mut inverse = String::new();
    for ((name, left), (other, right)) in checks::pairs(before).zip(checks::pairs(after)) {
        if name != other || !literal(name.word) || !checks::absolute(name.word) {
            return None;
        }
        if left == right {
            continue;
        }
        let (a, b) = (left?, right?);
        if a.len() != b.len() || a.len() % 2 != 0 {
            return None;
        }
        inverse.push_str(&format!(" {} {{", name.word));
        for (x, y) in a.chunks_exact(2).zip(b.chunks_exact(2)) {
            if x == y {
                continue;
            }
            if x[0] != y[0]
                || x.iter().chain(y).any(|t| t.group.is_some())
                || !writable_member_scalar(x[0].word, x[1].word)
                || !writable_member_scalar(y[0].word, y[1].word)
            {
                return None;
            }
            token(&x[0], &mut inverse).ok()?;
            token(&x[1], &mut inverse).ok()?;
        }
        inverse.push_str(" }");
    }
    (!inverse.is_empty()).then(|| format!(" members modify {{{inverse} }}"))
}
fn can_reset(k: &str, before: &Obj) -> bool {
    let opposite = match k {
        "enabled" => "disabled",
        "disabled" => "enabled",
        "vlans-enabled" => "vlans-disabled",
        "vlans-disabled" => "vlans-enabled",
        _ => return false,
    };
    before.fields.contains_key(opposite)
}
pub(crate) fn return_only_rule(obj: &Obj, release: Option<[u32; 4]>) -> bool {
    crate::asm_recovery::declaration(obj, release)
        && obj.source == "candidate"
        && obj.kind == "ltm rule"
        && obj.return_only_rule
}

// A single unconditional action has no conditions, evaluation order or
// alternate destinations to infer. Require an explicit, present pool.
pub(crate) fn forwarding_policy(obj: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    let Some([forward, select, pool, target]) =
        crate::asm_recovery::single_action(obj, "forwarding", release)
    else {
        return crate::http_routing::supported(obj, state, release);
    };
    [forward, select, pool, target].iter().all(|t| t.group.is_none())
        && (forward.word, select.word, pool.word) == ("forward", "select", "pool")
        && checks::absolute(target.word)
        && state.contains_key(&format!("ltm pool {}", target.word))
}

// Remove derived persistence profiles before their newly created parents.
// Keep the traversal bounded even for cyclic or untrusted input.
fn inheritance_depth(obj: &Obj, state: &Db, base: &Db) -> ResultText<usize> {
    let mut parent = obj.fields.get("defaults-from").and_then(Field::val);
    let mut depth = 0;
    while let Some(name) = parent {
        let key = format!("{} {name}", obj.kind);
        let Some(next) = state.get(&key) else { break };
        if base.contains_key(&key) {
            break;
        }
        if depth >= 64 {
            return Err("Check inheritance for a cycle or a chain deeper than 64 parents.");
        }
        depth += 1;
        parent = next.fields.get("defaults-from").and_then(Field::val);
    }
    Ok(depth)
}

// Never generate a delete for a stock monitor or infer a parent type from
// a name alone. Follow only the small, typed monitor grammar we can check.
fn removable_monitor<'a>(
    mut obj: &'a Obj<'a>,
    state: &'a Db<'a>,
    release: Option<[u32; 4]>,
) -> bool {
    let known = release == Some([17, 5, 1, 6]);
    let stock = match obj.kind.as_str() {
        "ltm monitor http" if known => "/Common/http",
        "ltm monitor tcp" if known => "/Common/tcp",
        "ltm monitor https" => "/Common/https",
        _ => return false,
    };
    for _ in 0..=64 {
        if obj.repeated
            || checks::stock("ltm monitor", &obj.name)
            || !obj.fields.keys().all(|k| {
                matches!(*k, "defaults-from" | "interval" | "timeout")
                    || known
                        && matches!(
                            *k,
                            "up-interval"
                                | "time-until-up"
                                | "send"
                                | "recv"
                                | "recv-disable"
                                | "destination"
                                | "transparent"
                                | "manual-resume"
                                | "reverse"
                        )
            })
        {
            return false;
        }
        let Some(parent) = obj.fields.get("defaults-from").and_then(Field::val) else {
            return false;
        };
        if parent == stock {
            return true;
        }
        if !known || !checks::absolute(parent) {
            return false;
        }
        let Some(next) = state.get(&format!("{} {parent}", obj.kind)) else {
            return false;
        };
        obj = next;
    }
    false
}

// New HTTP aliases are removable only when attached to a changed virtual.
// Accept one optional new intermediate alias. Keep all pre-existing profiles,
// edited fields, built-in names and non-literal chains outside this rule.
fn http_aliases<'a>(
    base: &Db,
    state: &'a Db,
    keys: &[String],
    release: Option<[u32; 4]>,
) -> Set<&'a str> {
    let mut result = Set::new();
    if release != Some([17, 5, 1, 6]) || !keys.iter().any(|k| k.starts_with("ltm profile http ")) {
        return result;
    }
    let alias = |name: &str| {
        if name.len() > 512 {
            return None;
        }
        let (key, profile) = state.get_key_value(&format!("ltm profile http {name}"))?;
        if base.contains_key(key)
            || !crate::asm_recovery::declaration(profile, release)
            || profile.fields.len() != 1
            || checks::stock("ltm profile", name)
            || matches!(name, "/Common/httprouter" | "/Common/fasthttp" | "/Common/dns")
            || [
                "ltm profile tcp", "ltm profile http2", "ltm profile client-ssl",
                "ltm profile server-ssl", "apm profile access",
            ].iter().any(|kind| state.contains_key(&format!("{kind} {name}")))
        {
            return None;
        }
        Some((key.as_str(), profile.fields.get("defaults-from")?.val()?))
    };
    for key in keys {
        let Some(listener) = state.get(key).filter(|o| o.kind == "ltm virtual") else {
            continue;
        };
        // A newly attached profile with explicit options may be removed
        // only after its listener. The alias-only rule below stays separate.
        if let Some(profile) = crate::http_options::removable(state, listener, release) {
            if !base.contains_key(profile) {
                result.insert(profile);
            }
        }
        let Some(list) = listener.fields.get("profiles").and_then(Field::list) else {
            continue;
        };
        for (entry, _) in checks::pairs(list) {
            let Some((child, parent)) = alias(entry.word) else {continue};
            if parent == "/Common/http" {
                result.insert(child);
            } else if let Some((intermediate, "/Common/http")) = alias(parent) {
                result.insert(child);
                result.insert(intermediate);
            }
        }
    }
    result
}

pub(super) fn render(base: &Db, state: &Db, keys: &[String], release: Option<[u32;4]>) -> ResultText<String> {
    let mut commands = vec![];
    let mut length = 0;
    let queued = release == Some([17,5,1,6]) && state.values().any(checks::queue_enabled);
    let sni = crate::sni::removable(base,state,keys,release);
    let aliases = http_aliases(base,state,keys,release);
    for key in keys {
        let old = base.get(key);
        let new = state.get(key);
        let obj = old.or(new).ok_or(UNSUPPORTED)?;
        if let Some(change) = new.and_then(|o| o.platform_change) {
            if keys.len() != 1 || old.is_none() || release != Some([17,5,1,6]) {
                return Err(UNSUPPORTED);
            }
            return Ok(change.inverse().to_owned());
        }
        let rank=if let Some(tier) = old.is_none()
            .then(|| crate::apm_recovery::deny_rank(obj,state,release)).flatten() {
            tier
        } else { match obj.kind.as_str(){
            _ if old.is_none() && (crate::extra_recovery::supported(obj,state,release)
                || crate::isolated_recovery::supported(obj,state,release))=>1,
            _ if old.is_none() && crate::apm_recovery::supported(obj, state, release) =>
                if obj.kind == "apm profile access" { 2 } else { 1 },
            _ if old.is_none() && crate::firewall::supported(obj, state, release) =>
                match obj.kind.as_str() {
                    "security firewall policy" => 2,
                    "security firewall address-list" => 0,
                    _ => 1,
                },
            kind if old.is_none() && (kind == "gtm server" || crate::dns::supported(kind, release)) =>
                crate::dns::site_rank(obj, state, release)
                    .or_else(|| crate::dns::recovery_rank(obj, release)).ok_or(UNSUPPORTED)?,
            "ltm rule" if old.is_none() && (return_only_rule(obj,release)
                || crate::irule_selection::supported(obj,state,release))=>2,
            "asm policy" if old.is_none() && crate::asm_recovery::policy(obj,release)=>1,
            "ltm policy" if old.is_none() && (crate::asm_recovery::binding(obj,state,release)
                || crate::asm_recovery::held_binding(obj,state,release)
                || forwarding_policy(obj,state,release))=>2,
            "ltm snatpool"=>2,"ltm snat-translation"=>1,
            "ltm persistence source-addr"|"ltm persistence cookie" if new.is_some()=>1,
            "ltm snat" if old.is_none()=>3,
            // Delete a newly created monitor after its referring pools and nodes.
            // Do not infer how to recreate or edit an existing monitor.
            "ltm monitor https" | "ltm monitor http" | "ltm monitor tcp" if old.is_none()
                && removable_monitor(obj,state,release)=>0,
            // The listener must be removed before its dedicated TLS profile.
            "ltm profile client-ssl" | "ltm profile server-ssl" if old.is_none()
                && sni.contains(key.as_str())=>1,
            "ltm profile client-ssl" if old.is_none() && release==Some([17,5,1,6])
                && !matches!(obj.name.as_str(),"/Common/clientssl"|"/Common/clientssl-insecure-compatible")
                && obj.fields.get("defaults-from").and_then(Field::val)==Some("/Common/clientssl")
                && obj.fields.keys().all(|k| matches!(*k,"defaults-from"|"renegotiation"))=>1,
            // Newly added server profiles may inherit the built-in only.
            // Never generate edits, recreations or certificate/key operations.
            "ltm profile server-ssl" if old.is_none() && release==Some([17,5,1,6])
                && !matches!(obj.name.as_str(),"/Common/serverssl"|"/Common/serverssl-insecure-compatible")
                && obj.fields.len()==1
                && obj.fields.get("defaults-from").and_then(Field::val)==Some("/Common/serverssl")=>1,
            // The profile references existing built-ins. Only the profile is new.
            "ltm profile client-ssl" if old.is_none() && release==Some([17,5,1,6])
                && !matches!(obj.name.as_str(),"/Common/clientssl"|"/Common/clientssl-insecure-compatible")
                && (obj.fields.len()==2 || (obj.fields.len()==3
                    && obj.fields.get("defaults-from").and_then(Field::val)==Some("/Common/clientssl")))
                && obj.fields.get("cert").and_then(Field::val)==Some("/Common/default.crt")
                && obj.fields.get("key").and_then(Field::val)==Some("/Common/default.key")=>1,
            // Only newly created, ID-only non-default domains and simple IP
            // routes. Remove routes before their self IPs, and domains last.
            "net route-domain" if old.is_none() && release==Some([17,5,1,6])
                && obj.name!="/Common/0" && obj.fields.len()==1
                && obj.fields.get("id").and_then(Field::val)
                    .and_then(|s|s.parse::<u16>().ok()).is_some_and(|id|id!=0)=>0,
            "net route" if old.is_none() && release==Some([17,5,1,6])
                && crate::extended::routes::fields_supported(obj)=>2,
            "net self" if old.is_none() && release==Some([17,5,1,6])
                && (obj.fields.get("allow-service").and_then(Field::val)==Some("none")
                    || !obj.fields.contains_key("allow-service") && crate::gateway_recovery::implicit(state))
                && obj.fields.keys().all(|k|matches!(*k,"address"|"vlan"|"allow-service"))=>1,
            "net vlan"=>0,"ltm node"=>1,"ltm pool"=>2,"ltm virtual"=>3,
            "net dns-resolver" if old.is_none() && base.len() == 3
                && crate::http_options::explicit_resolver(state, release) == Some(key.as_str()) => 0,
            "ltm profile http" if old.is_none() && aliases.contains(key.as_str())=>1,
            "ltm profile http" if old.is_none() && crate::asm_recovery::declaration(obj,release)
                && obj.name != "/Common/http"
                && obj.fields.len()==2
                && obj.fields.get("defaults-from").and_then(Field::val)==Some("/Common/http")
                && obj.fields.get("insert-xforwarded-for").and_then(Field::val)==Some("enabled")=>1,
            "ltm profile http"|"ltm profile tcp" if old.is_some()&&new.is_some()=>1,
            _=>return Err("Rollback generation is unavailable for one or more changed object types. Supply your own rollback commands.")
        }};
        if !(checks::absolute(&obj.name) || obj.kind == "auth partition"
            && crate::isolated_recovery::supported(obj,state,release)) || obj.repeated {
            return Err(UNSUPPORTED);
        }
        let (order, action) = match (old, new) {
            (Some(_), None) => (rank, "create"),
            (Some(a), Some(b)) => {
                if a.kind == "ltm virtual" && ["translate-address", "translate-port"].iter()
                    .any(|key| b.fields.contains_key(*key) && !a.fields.contains_key(*key))
                {
                    return Err("Load a baseline with explicit original values for each destination translation flag being edited. A guessed default cannot restore an omitted setting.");
                }
                if b.fields
                    .keys()
                    .any(|k| !a.fields.contains_key(k) && !can_reset(k, a))
                {
                    return Err(DEFAULT);
                }
                // Restore positive node limits before the pools. Clear a
                // temporary limit only after restoring or removing queues.
                let order = if queued && checks::removing_node_limit(b, a) { 10 } else { 4 + rank };
                (order, "modify")
            }
            // Match the ACL recovery sequence. Remove new virtuals, pools
            // and nodes before their firewall policy, rules and addresses.
            (None, Some(_)) if obj.afm_created => (13 - rank, "delete"),
            (None, Some(_)) => (11 - rank, "delete"),
            _ => return Err(UNSUPPORTED),
        };
        let mut text = format!("{action} {key}");
        if let Some(a) = old {
            for (&k, f) in &a.fields {
                if new.and_then(|b| b.fields.get(k)) != Some(f) {
                    // Restore only explicit user configuration on a static
                    // node. Session or state readback is never an inverse.
                    if obj.kind == "ltm node" && matches!(k, "session" | "state") {
                        if new.is_none() || release != Some([17, 5, 1, 6])
                            || !f.val().is_some_and(|v| writable_member_scalar(k, v))
                        {
                            return Err(UNSUPPORTED);
                        }
                        text.push(' ');
                        text.push_str(k);
                        token(&f.args[0], &mut text)?;
                        continue;
                    }
                    if matches!(k, "queue-on-connection-limit" | "queue-depth-limit" | "queue-time-limit")
                        && release != Some([17, 5, 1, 6])
                    {
                        return Err(UNSUPPORTED);
                    }
                    if (checks::pool_control(k) || k == "service-down-immediate-action")
                        && !f.val().is_some_and(|v| checks::control_value(&obj.kind,k,v))
                    {
                        return Err(UNSUPPORTED);
                    }
                    if k == "members" && obj.kind == "ltm pool" && release == Some([17, 5, 1, 6]) {
                        if let Some(patch) = new.and_then(|b| b.fields.get(k))
                            .and_then(|after| member_inverse(f, after))
                        {
                            text.push_str(&patch);
                            continue;
                        }
                    }
                    // Pool maintenance labels are metadata only. Never render
                    // user-supplied free text or infer a missing description.
                    if k == "description" && obj.kind == "ltm pool" && release == Some([17, 5, 1, 6]) {
                        let after = new.and_then(|b| b.fields.get(k)).and_then(Field::val);
                        match (f.val(), after) {
                            (Some("maintenance_off"), Some("maintenance_on")) =>
                                text.push_str(" description maintenance_off"),
                            (Some("maintenance_on"), Some("maintenance_off")) =>
                                text.push_str(" description maintenance_on"),
                            _ => return Err(UNSUPPORTED),
                        }
                    } else {
                        field(&mut text, k, f, new.is_none(), &obj.kind)?;
                    }
                }
            }
        }
        length += text.len() + 1;
        if length > SCRIPT_LIMIT || commands.len() >= COMMAND_LIMIT {
            return Err(LIMIT_MSG);
        }
        // In the pool tier, remove newly created policies before their pools.
        let depth = if action == "delete" && matches!(obj.kind.as_str(),
            "ltm persistence cookie" | "ltm persistence source-addr" |
            "ltm profile client-ssl" | "ltm profile server-ssl" | "ltm profile http" |
            "ltm monitor http" | "ltm monitor https" | "ltm monitor tcp") {
            inheritance_depth(obj, state, base)?
        } else { 0 };
        // A literal pool selector must disappear before its target.
        // Keep independent return-only rules in their existing lexical order.
        let selects_pool = obj.kind == "ltm policy"
            || (obj.kind == "ltm rule" && !obj.return_only_rule);
        commands.push((order, !selects_pool, std::cmp::Reverse(depth), text))
    }
    // Recreate dependencies, restore references, then delete temporary objects.
    commands.sort();
    let mut script = String::with_capacity(length);
    for (_, _, _, line) in commands {
        script.push_str(&line);
        script.push('\n')
    }
    Ok(script)
}
pub(super) fn generate(
    base: &Db,
    state: &Db,
    release: Option<[u32; 4]>,
    now: u64,
    strict: bool,
    verified: impl FnOnce(&Db),
) -> Value {
    let keys = differences(base, state);
    if keys.is_empty() {
        return json!({"status":"NO_CHANGES","reason":"The batch leaves no modeled differences to reverse."});
    }
    let text = match render(base, state, &keys, release) {
        Ok(v) => v,
        Err(reason) => return json!({"status":"UNAVAILABLE","reason":reason}),
    };
    let Ok(mut script) = Script::new(&text) else {
        return json!({"status":"UNAVAILABLE","reason":LIMIT_MSG});
    };
    script.rule_undo = crate::irule_selection::removals(base, state, release);
    script.service_scope(base, state, release);
    script.deny_undo = crate::apm_recovery::deny_removals(base, state, release);
    script.access_undo = script.deny_undo.clone();
    if release == Some([17, 5, 1, 6]) {
        script.site_undo = crate::dns::SiteUndo::inspect(base, state);
    }
    let mut check = state.clone();
    let replay = Batch::play(&mut check, &script, "rollback", release);
    let mut verdict = replay.validate(state, &check, json!({}), release, now);
    if strict {
        let roots = replay.journal.iter().map(|u| u.key.clone()).collect();
        coverage::attach(
            &mut verdict,
            state,
            &check,
            &roots,
            false,
            release,
            now,
            true,
        );
    }
    let residual = differences(base, &check);
    if verdict["status"] != "PASS" || replay.stopped || replay.cancelled || !residual.is_empty() {
        return json!({"status":"UNAVAILABLE","reason":"Replaying the generated commands did not produce a clean, exact restoration. Supply your own rollback commands.","replay_status":verdict["status"],"residual_objects":residual});
    }
    verified(&check);
    json!({"status":"PASS","matches_baseline":true,"command_count":replay.journal.len(),"script":text,"native_verified":false})
}

#[test]
fn pool_labels_require_explicit_recognized_markers_and_version() {
    let check = |before: &str, after: &str, target: &str| {
        crate::verify_config(
            "transaction",
            &format!("ltm pool /Common/p {{ description {before} }}"),
            &format!("modify ltm pool /Common/p description {after}"),
            "", target, 0, None, true,
        )
    };
    for (old, new) in [("maintenance_off", "maintenance_on"), ("maintenance_on", "maintenance_off")] {
        let r = check(old, new, "17.5.1.6");
        assert_eq!(r["rollback_gate"]["verified"], true);
        assert_eq!(r["generated_rollback"]["script"],
            format!("modify ltm pool /Common/p description {old}\n"));
        for denied in [check(old, new, ""), check("private", new, "17.5.1.6"),
                       check(old, "other", "17.5.1.6")] {
            assert_eq!(denied["generated_rollback"]["status"], "UNAVAILABLE");
            assert_ne!(denied["rollback_gate"]["verified"], true);
        }
    }
}

#[test]
fn inverse_restores_only_the_changed_priority() {
    let base = "ltm node /Common/qa_backend_a { address 198.18.78.4 }
ltm node /Common/qa_backend_b { address 198.18.78.5 }
ltm pool /Common/qa_origin { members { /Common/qa_backend_a:8443 { address 198.18.78.4 priority-group 10 session monitor-enabled state up } /Common/qa_backend_b:8443 { address 198.18.78.5 priority-group 5 session monitor-enabled state up } } min-active-members 1 monitor /Common/http }";
    let change = "modify ltm pool /Common/qa_origin members modify { /Common/qa_backend_b:8443 { priority-group 15 } }";
    for network in ["198.18.78.", "2001:db8:78::"] {
        for original in [1, 5, 7, 20] {
            let baseline = base.replace("198.18.78.", network)
                .replace("priority-group 5 ", &format!("priority-group {original} "));
            let result = crate::verify_config("transaction", &baseline, change, "", "17.5.1.6", 0, None, true);
            assert_eq!(result["rollback_gate"]["verified"], true);
            assert_eq!(result["generated_rollback"]["matches_baseline"], true);
            let inverse = change.replace("priority-group 15", &format!("priority-group {original}"));
            assert_eq!(result["generated_rollback"]["script"], format!("{inverse}\n"));
            // Independently replay the inverse against a populated post-change export.
            let changed = baseline.replace(&format!("priority-group {original} "), "priority-group 15 ");
            let restored = crate::verify_config("transaction", &changed, &inverse, "", "17.5.1.6", 0, None, true);
            assert_eq!(restored["rollback_gate"]["verified"], true);
            assert_eq!(restored["generated_rollback"]["script"], format!("{change}\n"));
        }
    }
}
