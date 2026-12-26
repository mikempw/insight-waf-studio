// All commands operate on an isolated database. There is no command interpreter.
mod afm;
mod monitor;
pub(crate) use monitor::monitor_removal;
mod plan;
mod transport;
pub(crate) use plan::{forwarding_policy, return_only_rule};
pub(crate) mod recovery;
use super::*;
use std::ops::Range;
type Names = Map<String, String>;
const COMMAND_LIMIT: usize = 2000;
const SCRIPT_LIMIT: usize = 2 * 1024 * 1024;
struct Script {
    text: String,
    parts: Vec<(usize, Range<usize>)>,
    names: Names,
    site_undo: crate::dns::SiteUndo,
    access_undo: Set<String>,
    deny_undo: Set<String>,
    rule_undo: Set<String>,
    port_undo: Set<String>,
    resolver_undo: Set<String>,
    modeled_resolver: Option<String>,
    isolated_access: bool,
    supplemental_firewall: bool,
    platform_key: Option<&'static str>,
}
impl Script {
    fn new(input: &str) -> Result<Self, Error> {
        if input.len() > SCRIPT_LIMIT || input.contains('\0') {
            return Err((1, "Expected text commands up to 2 MiB per batch."));
        }
        let mut s = input.trim_start_matches('\u{feff}').replace("\r\n", "\n");
        if let Some(inside) = s
            .trim()
            .strip_prefix("tmsh -c '")
            .and_then(|v| v.strip_suffix('\''))
        {
            if !inside.contains('\'') {
                s = inside.to_owned()
            }
        }
        let mut parts = vec![];
        let mut buf = s.into_bytes();
        let (mut start, mut line, mut first, mut depth) = (0, 1, 1, 0usize);
        let (mut quoted, mut comment, mut escape) = (false, false, false);
        for i in 0..buf.len() {
            let c = buf[i];
            let mut split = false;
            if comment && c != b'\n' {
                buf[i] = b' ';
                continue;
            }
            comment = false;
            if escape {
                escape = false;
                if c == b'\n' && !quoted {
                    buf[i - 1] = b' ';
                }
            } else if c == b'\\' {
                escape = true
            } else if c == b'"' {
                quoted = !quoted
            } else if !quoted {
                match c {
                    b'#' if i == start || buf[i - 1].is_ascii_whitespace() => {
                        comment = true;
                        buf[i] = b' '
                    }
                    b'{' => depth += 1,
                    b'}' => depth = depth.saturating_sub(1),
                    b'\n' | b';' if depth == 0 => split = true,
                    _ => {}
                }
            }
            if split {
                if buf[start..i].iter().any(|c| !c.is_ascii_whitespace()) {
                    parts.push((first, start..i))
                }
                start = i + 1;
                first = line + usize::from(c == b'\n');
            }
            if c == b'\n' {
                line += 1
            }
            if parts.len() > COMMAND_LIMIT {
                return Err((line, "Maximum 2,000 statements per batch."));
            }
        }
        let text = String::from_utf8(buf).map_err(|_| (line, "Expected UTF-8 commands."))?;
        if !text[start..].trim().is_empty() {
            parts.push((first, start..text.len()))
        }
        if parts.len() > COMMAND_LIMIT {
            return Err((line, "Maximum 2,000 statements per batch."));
        }
        if parts.is_empty() {
            return Err((1, "Paste one or more tmsh commands."));
        }
        // Intern possible short paths once so borrowed tokens outlive both replays.
        let mut names = Names::new();
        for w in text.split(|c: char| c.is_ascii_whitespace() || "{};".contains(c)) {
            if !w.is_empty() && w.len() < 504 && !w.contains('/') && !names.contains_key(w) {
                names.insert(w.to_owned(), format!("/Common/{w}"));
            }
        }
        Ok(Self { text, parts, names, platform_key: None, site_undo: Default::default(), access_undo: Set::new(), deny_undo: Set::new(), rule_undo: Set::new(), port_undo: Set::new(), resolver_undo: Set::new(), modeled_resolver: None, isolated_access: false, supplemental_firewall: false })
    }
    // Retain proof of the original attachment after its consumer is gone.
    // The larger diagnostic set alone must never qualify a removal.
    fn service_scope(&mut self, base: &Db, state: &Db, release: Option<[u32; 4]>) {
        self.supplemental_firewall = crate::firewall::service_merge(base, state, release);
        self.isolated_access = checks::combined_access(base, state, release);
        if base.len() == 3 && crate::dns::modeled_lab(base) {
            // Check the complete graph once. Later steps may have removed
            // the listener, leaving no way to reconstruct its attachments.
            self.isolated_access = crate::apm_listener::risk(state, release)
                || crate::persistence_recovery::access_hazard(state, release).is_some()
                || crate::apm_recovery::deny_graph(state, release)
                || state.values().any(|o| o.kind == "ltm virtual"
                    && crate::snat_recovery::access_risk(o, state, release).is_some());
            if let Some(key) = crate::http_options::explicit_resolver(state, release) {
                self.modeled_resolver = Some(key.to_owned());
                self.resolver_undo.insert(key.to_owned());
            }
        }
    }
}
fn path<'a>(s: &'a str, names: &'a Names) -> Result<&'a str, &'static str> {
    let v = names.get(s).map_or(s, String::as_str);
    if !checks::absolute(v) || matches!(s, "all" | "recursive" | "glob" | "regex" | "none") {
        Err("Expected one literal object name. Use /Partition/name outside /Common.")
    } else {
        Ok(v)
    }
}
fn qualify<'a>(t: &mut Tok<'a>, names: &'a Names) -> Result<(), &'static str> {
    t.word = path(t.word, names)?;
    Ok(())
}
fn size(items: &[Tok]) -> usize {
    items
        .iter()
        .map(|t| 1 + t.group.as_deref().map_or(0, size))
        .sum()
}
// Monitor readback describes transient availability. It is safe to retain on
// an untouched member, but never to submit as a configured session or state.
fn monitor_readback(body: &[Tok]) -> bool {
    body.windows(2).any(|pair| match pair[0].word {
        "session" => pair[1].word.starts_with("monitor-"),
        "state" => matches!(pair[1].word, "up" | "down" | "checking" | "unchecked"),
        _ => false,
    })
}

fn writable_member_scalar(key: &str, value: &str) -> bool {
    match key {
        "session" => matches!(value, "user-enabled" | "user-disabled"),
        "state" => matches!(value, "user-up" | "user-down"),
        "connection-limit" | "priority-group" | "ratio" => {
            value.bytes().all(|c| c.is_ascii_digit()) && value.parse::<u32>().is_ok()
        }
        _ => false,
    }
}

// Inspect only the member settings supplied in this command. Rechecking
// the whole staged pool would also flag unrelated inherited readback.
fn invalid_step_ratio(args: &[Tok], source: &'static str) -> bool {
    let Some(index) = args.windows(2).position(|p| p[0].word == "members"
        && (p[1].group.is_some() || matches!(p[1].word, "add" | "modify" | "replace-all-with"))) else {
        return false;
    };
    let group = match &args[index + 1..] {
        [op, values, ..] if matches!(op.word, "add" | "modify" | "replace-all-with") => values,
        [values, ..] => values,
        [] => return false,
    };
    checks::pairs(group.group.as_deref().unwrap_or_default()).any(|(_, body)| {
        let (attrs, _) = fields(body.unwrap_or_default(), source);
        attrs.get("ratio").and_then(Field::val)
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|n| !(1..=65535).contains(&n))
    })
}

// Patch only scalar member settings whose boundaries are unambiguous.
// Leave untouched pairs in their original order for restoration comparisons.
fn modify_member<'a>(before: &[Tok<'a>], patch: &[Tok<'a>]) -> Result<Vec<Tok<'a>>, &'static str> {
    if patch.is_empty() || patch.len() % 2 != 0 || before.len() % 2 != 0 {
        return Err("Expected member setting and value pairs.");
    }
    let mut positions = Map::new();
    for (n, pair) in before.chunks_exact(2).enumerate() {
        if !matches!(
            pair[0].word,
            "address"
                | "session"
                | "state"
                | "connection-limit"
                | "priority-group"
                | "ratio"
                | "description"
                | "dynamic-ratio"
                | "rate-limit"
        ) || pair[1].group.is_some()
            || positions.insert(pair[0].word, 2 * n + 1).is_some()
        {
            return Err("Cannot safely patch complex or repeated member settings.");
        }
    }
    let mut out = before.to_vec();
    let mut edited = Set::new();
    for pair in patch.chunks_exact(2) {
        let k = pair[0].word;
        let v = pair[1].word;
        if !edited.insert(k)
            || pair[1].group.is_some()
            || !(writable_member_scalar(k, v) || (k == "description" && !v.is_empty()))
        {
            return Err("Unsupported or invalid member edit. Check session, state, description, ratio, priority-group or connection-limit.");
        }
        if let Some(index) = positions.get(k) {
            out[*index - 1] = pair[0].clone();
            out[*index] = pair[1].clone()
        } else {
            out.extend_from_slice(pair)
        }
    }
    Ok(out)
}
// SNAT members and origins are address lists. Their values are not node:port pairs.
fn address_list<'a>(
    old: Option<&Field<'a>>,
    op: &str,
    key: &str,
    group: &mut Tok<'a>,
) -> Result<(), &'static str> {
    if op == "modify" {
        return Err("Use add, delete or replace-all-with for address lists.");
    }
    let mut result = vec![];
    let mut seen = Set::new();
    let mut edits = Set::new();
    let mut added = vec![];
    let items = group.group.as_deref().ok_or("Expected an address list.")?;
    if items.is_empty() {
        return Err("Supply at least one address or use none.");
    }
    if op != "replace-all-with" {
        if let Some(f) = old.filter(|f| f.val() != Some("none")) {
            for (t, sub) in checks::pairs(f.list().ok_or("Cannot edit a malformed address list.")?)
            {
                let id = t.word.strip_prefix("/Common/").unwrap_or(t.word);
                if id.is_empty() || !seen.insert(id) {
                    return Err("Ambiguous existing address list.");
                }
                result.push((id, t, sub))
            }
        }
    }
    for (t, sub) in checks::pairs(items) {
        let id = t.word.strip_prefix("/Common/").unwrap_or(t.word);
        if id.is_empty() || !edits.insert(id) {
            return Err("Duplicate address in command.");
        }
        if op == "delete" {
            if !seen.contains(id) || sub.is_some_and(|a| !a.is_empty()) {
                return Err("Delete requires an existing address.");
            }
        } else {
            if seen.contains(id) {
                return Err("Address already exists.");
            }
            if key == "members" && sub.is_some() {
                return Err("SNAT pool members are a flat address list.");
            }
            added.push(t.clone());
            if let Some(body) = sub {
                added.push(Tok {
                    word: "",
                    line: t.line,
                    group: Some(body.to_vec()),
                })
            }
        }
    }
    let mut out = vec![];
    for (id, t, sub) in result {
        if op == "delete" && edits.contains(id) {
            continue;
        }
        out.push(t.clone());
        if let Some(body) = sub {
            out.push(Tok {
                word: "",
                line: t.line,
                group: Some(body.to_vec()),
            })
        }
    }
    out.extend(added);
    group.group = Some(out);
    Ok(())
}
fn collection<'a>(
    old: Option<&Field<'a>>,
    op: &str,
    key: &str,
    group: &mut Tok<'a>,
    names: &'a Names,
) -> Result<(), &'static str> {
    let items = group.group.as_deref().ok_or("Expected a braced list.")?;
    if items.is_empty() && op != "replace-all-with" {
        return Err("Empty collection operation.");
    }
    let mut existing = Vec::new();
    let mut seen = Set::new();
    if op != "replace-all-with" {
        if let Some(f) = old.filter(|f| f.val() != Some("none")) {
            for (t, sub) in
                checks::pairs(f.list().ok_or("Cannot edit an unrecognized collection.")?)
            {
                if !checks::absolute(t.word) || !seen.insert(t.word) {
                    return Err("Ambiguous baseline collection.");
                }
                existing.push((t, sub));
            }
        }
    }
    let mut edits = Set::new();
    let mut additions = vec![];
    let mut patches = Map::new();
    for (t, sub) in checks::pairs(items) {
        let mut t = t.clone();
        qualify(&mut t, names)?;
        if !edits.insert(t.word) {
            return Err("Duplicate entry in collection operation.");
        }
        if key == "members" && sub.is_some_and(monitor_readback) {
            return Err("Do not replay monitor-owned member session or state. Supply explicit user settings.");
        }
        if op == "modify" {
            if key != "members" || !seen.contains(t.word) {
                return Err("Member modify requires an existing pool member.");
            }
            patches.insert(t.word, sub.ok_or("Missing member settings.")?);
        } else if op == "delete" {
            if sub.is_some_and(|g| !g.is_empty()) || !seen.contains(t.word) {
                return Err("Delete requires an existing collection entry by name.");
            }
        } else {
            if seen.contains(t.word) {
                return Err("Collection entry already exists.");
            }
            let line = t.line;
            additions.push(t);
            if sub.is_some() || matches!(key, "profiles" | "members" | "policies") {
                additions.push(Tok {
                    word: "",
                    line,
                    group: Some(sub.unwrap_or_default().to_vec()),
                })
            }
        }
    }
    let mut out = vec![];
    for (t, sub) in existing {
        if op == "delete" && edits.contains(t.word) {
            continue;
        }
        out.push(t.clone());
        if let Some(patch) = patches.get(t.word) {
            out.push(Tok {
                word: "",
                line: t.line,
                group: Some(modify_member(sub.unwrap_or_default(), patch)?),
            });
        } else if let Some(sub) = sub {
            out.push(Tok {
                word: "",
                line: t.line,
                group: Some(sub.to_vec()),
            })
        }
    }
    out.extend(additions);
    group.group = Some(out);
    Ok(())
}
fn edit<'a>(
    o: &mut Obj<'a>,
    tokens: &[Tok<'a>],
    names: &'a Names,
    create: bool,
    release: Option<[u32; 4]>,
    spelling: &mut transport::Syntax,
) -> Result<(), &'static str> {
    if tokens.is_empty() && !create {
        return Err("Modify requires at least one field.");
    }
    let mut written = Set::new();
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        i += 1;
        let k = t.word;
        if k.is_empty()
            || !k
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c == b'-' || c.is_ascii_digit())
            || !written.insert(k)
        {
            return Err("Unexpected or repeated field in command.");
        }
        let inverse = match k {
            "enabled" => "disabled",
            "disabled" => "enabled",
            "vlans-enabled" => "vlans-disabled",
            "vlans-disabled" => "vlans-enabled",
            "active" => "inactive",
            "inactive" => "active",
            _ => "",
        };
        if written.contains(inverse) {
            return Err("Conflicting flags in one command.");
        }
        if !inverse.is_empty() {
            o.fields.remove(inverse);
        }
        let mut args = vec![];
        let mut monitor_syntax = None;
        if !flag(k) {
            let mut v = tokens.get(i).ok_or("Field requires a value.")?.clone();
            i += 1;
            // Validate only the flags submitted here. A separate edit must
            // neither replay nor reclassify monitor-owned readback.
            if o.kind == "ltm node" && release == Some([17, 5, 1, 6]) && matches!(k, "session" | "state")
                && !writable_member_scalar(k, v.word)
            {
                return Err("Use session user-enabled or user-disabled and state user-up or user-down. Do not replay monitor-owned status.");
            }
            if k == "interfaces" && o.kind == "net vlan" && v.word == "add" {
                if !create || release != Some([17, 5, 1, 6]) {
                    return Err("Only new VLAN attachments on TMOS 17.5.1.6 are modeled.");
                }
                v = tokens.get(i).ok_or("Missing VLAN interface list.")?.clone();
                i += 1;
                let items = v.group.as_deref().ok_or("Expected one untagged interface.")?;
                let valid = items.len() == 2
                    && items[0].group.is_none()
                    && matches!(items[0].word, "1.1" | "1.2")
                    && items[1].group.as_ref().is_some_and(|opts| {
                        opts.len() == 1 && opts[0].word == "untagged" && opts[0].group.is_none()
                    });
                if !valid {
                    return Err("Only a single untagged lab interface (1.1 or 1.2) is modeled.");
                }
            } else if (k == "members" && matches!(o.kind.as_str(), "ltm pool" | "ltm snatpool"))
                || (o.kind == "ltm snat" && matches!(k, "origins" | "vlans"))
                || (matches!(k, "profiles" | "rules" | "policies" | "vlans" | "persist")
                    && o.kind == "ltm virtual")
            {
                if v.word != "none" {
                    let op =
                        match v.word {
                            "add" | "delete" | "modify" | "replace-all-with" => {
                                let op = v.word;
                                v = tokens.get(i).ok_or("Missing collection body.")?.clone();
                                i += 1;
                                op
                            }
                            "" if create || matches!(k, "rules" | "persist") => "replace-all-with",
                            _ => return Err(
                                "Use add, delete, replace-all-with, or none for this collection.",
                            ),
                        };
                    if create && matches!(op, "delete" | "modify") {
                        return Err("Cannot delete or modify entries during creation.");
                    }
                    if k == "persist" && op != "replace-all-with" {
                        return Err("Use persist replace-all-with or persist none.");
                    }
                    if k == "profiles" {
                        spelling.update(op, o.fields.get(k), v.group.as_deref().unwrap_or_default());
                    }
                    if k == "origins" || o.kind == "ltm snatpool" {
                        address_list(o.fields.get(k), op, k, &mut v)?;
                    } else {
                        collection(o.fields.get(k), op, k, &mut v, names)?;
                    }
                } else if k == "profiles" {
                    *spelling = transport::Syntax::default();
                }
            } else if k == "source-address-translation" && o.kind == "ltm virtual" {
                if let Some(body) = v.group.as_mut() {
                    for pair in body.chunks_exact_mut(2) {
                        if pair[0].word == "pool" && pair[1].word != "none" {
                            qualify(&mut pair[1], names)?;
                        }
                    }
                }
            } else if k == "rules" && o.kind == "ltm policy" && v.word == "replace-all-with" {
                v = tokens.get(i).ok_or("Missing policy rules.")?.clone();
                i += 1;
                if v.group.is_none() {
                    return Err("Expected a policy rule block.");
                }
            } else if k == "monitor" && matches!(o.kind.as_str(), "ltm pool" | "ltm node") {
                if v.word == "min" {
                    args.push(v);
                    args.push(tokens.get(i).ok_or("Missing monitor quorum.")?.clone());
                    if tokens.get(i + 1).is_some_and(|t| t.word == "of") {
                        i += 1
                    } else {
                        monitor_syntax = Some(MonitorSyntax::Bare);
                    }
                    v = tokens.get(i + 1).ok_or("Missing monitor list.")?.clone();
                    i += 2;
                    let list = v.group.as_mut().ok_or("Expected monitor list.")?;
                    if list.iter().any(|a| a.word == "and") {
                        if list.len() % 2 == 0
                            || list
                                .iter()
                                .enumerate()
                                .any(|(j, a)| (j % 2 == 1) != (a.word == "and"))
                        {
                            return Err("Malformed monitor list.");
                        }
                        monitor_syntax.get_or_insert(MonitorSyntax::Conjunction);
                        list.retain(|a| a.word != "and");
                    }
                    for a in list {
                        qualify(a, names)?
                    }
                } else {
                    while tokens.get(i).is_some_and(|t| t.word == "and") {
                        qualify(&mut v, names)?;
                        args.push(v);
                        args.push(tokens[i].clone());
                        v = tokens
                            .get(i + 1)
                            .ok_or("Missing monitor after and.")?
                            .clone();
                        i += 2;
                    }
                    if !matches!(v.word, "none" | "default") {
                        qualify(&mut v, names)?
                    }
                }
            } else if matches!(
                k,
                "pool"
                    | "snatpool"
                    | "translation"
                    | "fallback-persistence"
                    | "last-hop-pool"
                    | "destination"
                    | "defaults-from"
                    | "vlan"
                    | "cipher-group"
            ) && v.word != "none"
                && (k != "destination" || o.kind == "ltm virtual")
            {
                qualify(&mut v, names)?
            } else if k == "connection-limit" && v.word.parse::<u32>().is_err() {
                return Err("Expected an unsigned connection limit.");
            }
            args.push(v);
        }
        o.fields.insert(
            k,
            Field {
                args,
                source: o.source,
                line: t.line,
                monitor_syntax,
            },
        );
    }
    Ok(())
}

struct Undo<'a> {
    key: String,
    old: Option<Obj<'a>>,
    step: usize,
}
struct Batch<'a> {
    journal: Vec<Undo<'a>>,
    // First command leaving each enabled queue without a usable limit.
    uncapped: Map<String, usize>,
    profile_syntax: Map<String, transport::Syntax>,
    trace: Vec<Value>,
    issues: Vec<Value>,
    open: bool,
    cancelled: bool,
    stopped: bool,
    cost: usize,
    source: &'static str,
}
fn safe_words(items: &[Tok]) -> bool {
    items.iter().all(|t| {
        if let Some(g) = &t.group {
            safe_words(g)
        } else {
            t.word.starts_with('"')
                || !t
                    .word
                    .bytes()
                    .any(|b| b"|;&<>$[]\\'".contains(&b) || b == 96)
        }
    })
}
// RC.52 on 17.5.1.6 build 0.0.25. A missing stanza may also mean
// an incomplete export. Never infer that restoring defaults deletes it.
const FIRST_USE: [(&str, &str); 2] = [
    ("analytics global-settings", "Analytics settings are absent from the baseline. On TMOS 17.5.1.6, restoring off-box defaults after first use left an empty global settings entry."),
    ("sys provision sslo", "SSLO provisioning is absent from the baseline. On TMOS 17.5.1.6, provisioning interrupted service and returning to none left an empty entry."),
];

// A standalone rollback command must release each attachment before the
// referenced object disappears. Only inspect modeled links, not strings
// elsewhere in an object. An explicit CLI transaction stages these edits
// together and still has to pass validation at submission and exact replay.
fn check_linked_delete(
    state: &Db,
    kind: &str,
    name: &str,
    cost: &mut usize,
) -> Result<(), &'static str> {
    let links: &[(&str, &str)] = match kind {
        "ltm node" => &[("ltm pool", "members")],
        // Direct pool and policy attachments are checked separately. A
        // virtual can also retain a pool only for its last-hop decision.
        "ltm pool" => &[("ltm virtual", "last-hop-pool")],
        "ltm monitor tcp" | "ltm monitor http" | "ltm monitor https" => &[
            ("ltm pool", "monitor"),
            ("ltm pool", "members"),
            ("ltm node", "monitor"),
            (kind, "defaults-from"),
        ],
        "ltm snatpool" => &[
            ("ltm virtual", "source-address-translation"),
            ("ltm snat", "snatpool"),
        ],
        "ltm snat-translation" => &[
            ("ltm snatpool", "members"),
            ("ltm snat", "translation"),
        ],
        "ltm persistence cookie" | "ltm persistence source-addr" => &[
            ("ltm virtual", "persist"),
            ("ltm virtual", "fallback-persistence"),
            (kind, "defaults-from"),
        ],
        "ltm profile server-ssl" => &[
            ("ltm virtual", "profiles"),
            ("ltm monitor https", "ssl-profile"),
            (kind, "defaults-from"),
        ],
        "ltm profile client-ssl" => {
            &[("ltm virtual", "profiles"), (kind, "defaults-from")]
        }
        "net dns-resolver" => &[("ltm profile http", "explicit-proxy")],
        "ltm profile dns" => &[("ltm virtual", "profiles"), (kind, "<body>")],
        "net vlan" => &[
            ("ltm virtual", "vlans"),
            ("ltm snat", "vlans"),
            ("net route-domain", "vlans"),
            ("net self", "vlan"),
        ],
        _ => return Ok(()),
    };
    let matches = |value: &str| {
        value == name || !value.contains('/') && name.strip_prefix("/Common/") == Some(value)
    };
    let monitor = |f: &Field| {
        let tokens = match f.args.as_slice() {
            [m, _, group] if m.word == "min" => group.group.as_deref().unwrap_or_default(),
            list => list,
        };
        tokens.iter().any(|t| matches(t.word.trim_matches('"')))
    };
    // A pool member can reference a translation by path or by the same
    // effective IP and route domain, including an explicit %0.
    let address = if kind == "ltm snat-translation" {
        let explicit = state.get(&format!("{kind} {name}"))
            .and_then(|o| o.fields.get("address")).and_then(Field::val);
        extended::snat_address(explicit.unwrap_or(name))
    } else { None };
    let translation = |value: &str| {
        let value = value.trim_matches('"');
        matches(value) || address.is_some_and(|a| extended::snat_address(value) == Some(a))
    };
    for &(owner, key) in links {
        let prefix = format!("{owner} ");
        for (_, obj) in state.range(prefix.clone()..).take_while(|(k, _)| k.starts_with(&prefix)) {
            let field = obj.fields.get(key);
            let list = field.and_then(Field::list).unwrap_or_default();
            *cost += 1 + list.len();
            if key == "<body>" {
                *cost += field.map_or(0, |f| f.args.len());
            }
            if kind.starts_with("ltm monitor ") {
                *cost += field.map_or(0, |f| size(&f.args));
            }
            if *cost > 800_000 {
                return Err("Rollback reference checks exceed the local safety limit.");
            }
            let linked = match key {
                "monitor" => field.is_some_and(monitor),
                "last-hop-pool" => field.and_then(Field::val)
                    .is_some_and(|value| value != "none" && matches(value.trim_matches('"'))),
                "defaults-from" if kind.starts_with("ltm monitor ") => field.is_some_and(monitor),
                "ssl-profile" | "defaults-from" if kind.starts_with("ltm profile ") =>
                    field.and_then(Field::val).is_some_and(|v| matches(v.trim_matches('"'))),
                "members" if kind.starts_with("ltm monitor ") =>
                    checks::pairs(list).any(|(_, body)| body.is_some_and(|items| {
                        let (options, repeated) = fields(items, obj.source);
                        options.get("monitor").is_some_and(|f| repeated || monitor(f))
                    })),
                // DNS profiles are parsed as opaque stanzas. Inspect only
                // their top-level parent, never arbitrary nested strings.
                "<body>" => field.is_some_and(|f| f.args.windows(2).any(|pair|
                    pair[0].word == "defaults-from" && matches(pair[1].word.trim_matches('"')))),
                "explicit-proxy" => list.windows(2).any(|pair|
                    pair[0].word == "dns-resolver" && matches(pair[1].word.trim_matches('"'))),
                "source-address-translation" => list.windows(2).any(|pair|
                    pair[0].word == "pool" && matches(pair[1].word.trim_matches('"'))),
                "translation" => field.and_then(Field::val).is_some_and(translation),
                "members" if owner == "ltm snatpool" =>
                    checks::pairs(list).any(|(member, _)| translation(member.word)),
                "members" => checks::pairs(list).any(|(member, _)| {
                    checks::endpoint(member.word).is_ok_and(|(node, _)| matches(node))
                }),
                "profiles" if kind.starts_with("ltm profile ") =>
                    checks::pairs(list).any(|(t, _)| matches(t.word.trim_matches('"'))),
                "profiles" | "vlans" | "persist" => checks::pairs(list).any(|(t, _)| matches(t.word)),
                _ => field.and_then(Field::val).is_some_and(matches),
            };
            if linked {
                return Err(match kind {
                    "ltm node" => "Remove pool members before deleting their node in a standalone rollback.",
                    "ltm pool" => "Clear the last-hop pool or restore its virtual server before deleting that pool in a standalone rollback.",
                    "ltm monitor tcp" | "ltm monitor http" | "ltm monitor https" =>
                        "Detach pool, member and node checks and remove child monitors before deleting their monitor in a standalone rollback.",
                    "net dns-resolver" => "Detach the explicit proxy or remove its HTTP profile before deleting the DNS resolver.",
                    "ltm profile dns" => "Remove DNS listener attachments and derived profiles before deleting their DNS profile in a standalone rollback.",
                    "ltm snatpool" => "Remove listener and standalone SNAT bindings before deleting their SNAT pool.",
                    "ltm snat-translation" => "Remove SNAT pool members and standalone SNAT bindings before deleting their translation.",
                    "net vlan" => "Remove VLAN assignments before deleting the VLAN in a standalone rollback.",
                    "ltm persistence cookie" | "ltm persistence source-addr" =>
                        "Remove primary, fallback and derived persistence profiles before deleting their parent in a standalone rollback.",
                    _ => "Remove TLS listener and HTTPS monitor attachments and child profiles before deleting the profile in a standalone rollback.",
                });
            }
        }
    }
    Ok(())
}

impl<'a> Batch<'a> {
    fn stage(
        &mut self,
        state: &mut Db<'a>,
        words: &[Tok<'a>],
        script: &'a Script,
        step: usize,
        row: &mut Value,
        release: Option<[u32;4]>,
    ) -> Result<(), &'static str> {
        let names = &script.names;
        let action = words[0].word;
        if !matches!(action, "create" | "modify" | "delete") {
            return Err("Only create, modify and delete are supported in a batch.");
        }
        row["action"] = json!(action);
        if let Some(key) = script.platform_key {
            row["object"] = json!(key);
            let old = crate::platform_recovery::stage(state, key, words).ok_or(
                "This setting needs an explicit, supported prior value and a matching module inventory. Check the original stanza. Do not infer a default."
            )?;
            self.journal.push(Undo { key: key.to_owned(), old: Some(old), step });
            return Ok(());
        }
        if self.source == "rollback" && step == 1 && release == Some([17,5,1,6]) {
            if let Some((key, old)) = crate::platform_recovery::restore(state, words) {
                row["object"] = json!(key);
                self.journal.push(Undo { key, old: Some(old), step });
                return Ok(());
            }
        }
        let prefix = words.get(1).ok_or("Missing object type.")?.word;
        let module = prefix.strip_prefix('/').unwrap_or(prefix);
        let mut kind = String::from(module);
        let mut i = 2;
        while i < words.len() && i < 4 && !extended::structured(&kind) && kind != "auth partition"
            && !words[i].word.starts_with('/') {
            kind.push(' ');
            kind.push_str(words[i].word);
            i += 1;
        }
        if kind == "apm policy agent" && words.get(i).is_some_and(|w| w.word == "ending-deny") {
            kind.push_str(" ending-deny");
            i += 1;
        }
        let graph = crate::apm_recovery::graph_kind(&kind);
        // The AFM create grammar is separate from diagnostic removal of
        // opaque declarations. Only objects created by this grammar may be
        // removed in a forward batch, never a pre-existing policy.
        let afm = self.source == "candidate" && release == Some([17,5,1,6])
            && crate::firewall::command_kind(&kind) && matches!(action, "create" | "delete");
        let diagnostic = !extended::structured(&kind);
        if diagnostic && !afm && !(self.source == "rollback"
            && action == "delete"
            && release == Some([17, 5, 1, 6])
            && (graph || kind == "gtm server" || kind == "net dns-resolver" || crate::dns::supported(&kind, release)
                || crate::isolated_recovery::kind(&kind)
                || matches!(kind.as_str(), "security firewall policy" | "security firewall rule-list"
                    | "security firewall address-list" | crate::firewall::PORTS | "apm policy access-policy"
                    | "apm profile access" | "ltm rule" | "apm resource webtop"
                    | "apm aaa ldap" | "apm url-filter" | "ltm lsn-pool"
                    | "ltm profile analytics" | "pem policy" | "security anti-fraud profile"
                    | "security dos profile" | "sys url-db url-category"
                    | "security log profile"))) {
            if release == Some([17, 5, 1, 6]) && action == "modify" {
                let suffix = |i: usize| words.get(i).map(|token| token.word);
                let index = match (module, suffix(2), suffix(3)) {
                    ("analytics", Some("global-settings"), _) => Some(0),
                    ("sys", Some("provision"), Some("sslo")) => Some(1),
                    _ => None,
                };
                if let Some((key, warning)) = index.map(|i| FIRST_USE[i]) {
                    if !state.contains_key(key) {
                        return Err(warning);
                    }
                }
            }
            return Err("Unsupported object type. No command was executed.");
        }
        let raw_name = words.get(i).ok_or("Missing object name.")?.word;
        let name = if kind == "auth partition" {
            if !crate::isolated_recovery::partition(raw_name) {
                return Err("Expected a new, unqualified partition name.");
            }
            raw_name
        } else {
            path(raw_name, names)?
        };
        let key = format!("{kind} {name}");
        row["object"] = json!(key);
        if graph && (name != raw_name || !script.access_undo.contains(&key)) {
            return Err("Only new, explicitly named APM fallback-to-Deny objects can be removed in this structural check.");
        }
        if action == "create" && kind == "net vlan" && name == "/Common/vlan" {
            return Err("MCPD 01070088 rejected /Common/vlan. Choose another VLAN name such as /Common/qa_client and update its references.");
        }
        let old = state.get(&key);
        let scoped_delete = script.modeled_resolver.is_some() || script.isolated_access
            || script.site_undo.supplemental || script.supplemental_firewall;
        if scoped_delete {
            if action != "delete" || raw_name != name || !old.is_some_and(|o| o.source == "candidate") {
                return Err("Remove only newly created service objects using their full /Common paths.");
            }
            if matches!(kind.as_str(), "ltm profile http" | "ltm pool")
                && state.values().any(|o| o.kind == "ltm virtual")
            {
                return Err("Remove the listener before its HTTP profile or pool.");
            }
        }
        if matches!(kind.as_str(), "ltm persistence cookie" | "ltm persistence source-addr")
            && matches!(action, "create" | "delete") && checks::reserved_persistence(name)
        {
            return Err("Cannot establish creation or removal of a built-in persistence profile. Use a new custom path.");
        }
        if afm && action == "delete" && (name != raw_name || !old.is_some_and(|o| o.afm_created)) {
            return Err("AFM cleanup may remove only a new firewall object from this batch.");
        }
        if action == "create" && old.is_some() {
            return Err("Object already exists at this step.");
        }
        if action != "create" && old.is_none() {
            return Err("Object does not exist at this step.");
        }
        if old.is_some_and(|o| o.repeated) {
            return Err("Ambiguous existing fields prevent reliable rollback.");
        }
        if kind == "net route" {
            if release != Some([17, 5, 1, 6]) || !(action == "create"
                || (action == "delete" && old.is_some_and(|o| o.source == "candidate")))
            {
                return Err("Only new simple IPv4 and global IPv6 routes and their cleanup are modeled on TMOS 17.5.1.6.");
            }
        }
        if kind == "net route-domain" && action == "create" && name == "/Common/0" {
            return Err("The default route domain cannot be created.");
        }
        let line = words[0].line;
        self.cost += size(words)
            + old.map_or(0, |o| {
                o.fields.values().map(|f| 1 + size(&f.args)).sum::<usize>()
            });
        if self.cost > 800_000 {
            return Err("Transaction history exceeds the local safety limit.");
        }
        let before = if action == "delete" {
            if words.len() != i + 1 {
                return Err("Delete expects exactly one object name.");
            }
            if self.source == "rollback" && (!self.open || kind == "net dns-resolver" || scoped_delete) {
                check_linked_delete(state, &kind, name, &mut self.cost)?;
            }
            if self.source == "rollback" && release == Some([17, 5, 1, 6]) && kind == "net self" {
                self.cost += state.len();
                if self.cost > 800_000 {
                    return Err("Route rollback checks exceed the local safety limit.");
                }
                if old.is_some_and(|o| extended::routes::gateway_depends_on(state, o)) {
                    let message = "Remove the dependent gateway route before deleting its connected self IP. Recheck both the route and VLAN order.";
                    self.issues.push(json!({"level":"FAIL","code":"ROUTE_DELETE_ORDER",
                        "source":self.source,"object":key,"line":line,"message":message}));
                    return Err(message);
                }
            }
            if afm || self.source == "rollback" && (graph || crate::dns::supported(&kind, release) || matches!(kind.as_str(),
                "apm profile access" | "apm policy access-policy" | "apm resource webtop"
                | "asm policy" | "ltm policy" | "ltm rule" | "ltm pool" | "ltm profile http" | "security firewall policy" | "security firewall rule-list" | "security firewall address-list" | crate::firewall::PORTS)) {
                self.cost += state.len();
                if self.cost > 800_000 {
                    return Err("Transaction history exceeds the local safety limit.");
                }
                if script.isolated_access && kind == "gtm pool a"
                    && old.is_some_and(|pool| state.values().any(|o| crate::dns::recovery::references(o, pool))) {
                    let message = "Remove the Wide IP before its DNS fallback pool.";
                    self.issues.push(json!({"level":"FAIL","code":"DNS_POOL_DELETE_ORDER",
                        "source":self.source,"object":key,"line":line,"message":message}));
                    return Err(message);
                }
                let firewall_reference = crate::firewall::still_referenced(&kind, name, state);
                if firewall_reference {
                    let message = "Remove the virtual attachment, policy and rule list before their AFM dependencies.";
                    self.issues.push(json!({"level":"FAIL","code":"AFM_DELETE_ORDER",
                        "source":self.source,"object":key,"line":line,"message":message}));
                    return Err(message);
                }
                if crate::asm_recovery::still_referenced(&kind, name, state, release)
                    || crate::apm_recovery::still_referenced(&kind, name, state) {
                    return Err("Remove policy attachments before deleting their policy, or split a large recovery batch.");
                }
            }
            if diagnostic {
                if !old.is_some_and(|o| o.source == "candidate") {
                    return Err("Diagnostic undo requires a declaration in the candidate.");
                }
                if matches!(kind.as_str(), "sys url-db url-category" | "apm url-filter") && raw_name != name {
                    return Err("Use the fully qualified URL object path from the merge when removing it.");
                }
                if kind == "net dns-resolver"
                    && (raw_name != name || !script.resolver_undo.contains(&key)) {
                    return Err("Only a newly declared empty /Common DNS resolver linked to an explicit proxy can be removed in this structural check.");
                }
                if raw_name != name
                    && matches!(kind.as_str(), "security firewall policy" | "security firewall rule-list")
                    && crate::firewall::detached(state, release) {
                    return Err("Use the full /Common path to remove a detached AFM declaration.");
                }
                if kind == crate::firewall::PORTS
                    && (raw_name != name || !script.port_undo.contains(&key)) {
                    return Err("A structural port-list removal requires a newly declared /Common list with literal numeric ports or ascending ranges.");
                }
                if kind == "gtm server" && (raw_name != name || !script.site_undo.allowed(&key)) {
                    return Err("Only a new GTM server with one modeled service or a BIG-IP prober can be removed in this structural check.");
                }
                if script.site_undo.referenced(&key, state) {
                    let message = "Remove the Wide IP before its pool, then the GTM servers before their monitors and datacenters.";
                    self.issues.push(json!({"level":"FAIL","code":"DNS_SITE_DELETE_ORDER",
                        "source":self.source,"object":key,"line":line,"message":message}));
                    return Err(message);
                }
                if !old.is_some_and(|o| return_only_rule(o, release)
                    || script.modeled_resolver.as_deref() == Some(key.as_str())
                    || (kind == "ltm rule" && raw_name == name && script.rule_undo.contains(&key))
                    || script.supplemental_firewall && raw_name == name
                        && matches!(kind.as_str(), "security firewall policy" | "security firewall rule-list")
                    || crate::firewall::removable(
                        o, state, release, self.journal.iter().filter_map(|u| u.old.as_ref()),
                    )
                    || crate::extra_recovery::supported(o, state, release)
                    || crate::isolated_recovery::supported(o, state, release)
                    || crate::apm_recovery::deletable(
                        o, release, state, self.journal.iter().filter_map(|u| u.old.as_ref()),
                    )
                    || raw_name == name && script.deny_undo.contains(&key)
                    || raw_name == name && script.site_undo.modeled(&key, state, release)
                    || crate::dns::deletable(
                    o, release, state, self.journal.iter().filter_map(|u| u.old.as_ref()),
                )) {
                    self.issues.push(json!({
                        "level":"REVIEW","code":"UNDO_STRUCTURE_ONLY","object":key,
                        "source":self.source,"line":line,
                        "message":"Only the removal of the declaration is modeled. Validate native lifecycle and dependency order separately."
                    }));
                }
            }
            self.profile_syntax.remove(&key);
            state.remove(&key)
        } else {
            let mut o = Obj {
                kind,
                name: name.to_owned(),
                line,
                source: self.source,
                fields: old.map(|o| o.fields.clone()).unwrap_or_default(),
                repeated: false,
                duplicate_scalar: None,
                return_only_rule: false,
                rule_stanza: None,
                afm_created: false,
                platform_change: None,
            };
            if afm {
                if let Err((code,message)) = crate::firewall::create(&mut o,state,raw_name,&words[i+1..]) {
                    self.issues.push(json!({"level":"FAIL","code":code,"source":self.source,
                        "object":key,"line":line,"message":message}));
                    return Err(message);
                }
                if !crate::firewall::provisioned(state) && self.issues.len() < 500 {
                    self.issues.push(json!({"level":"REVIEW","code":"AFM_PROVISIONING",
                        "source":self.source,"object":key,"line":line,
                        "message":"The baseline does not establish nominal AFM provisioning. Confirm the namespace and read back the new objects before relying on recovery."}));
                }
                let old = state.insert(key.clone(), o);
                self.journal.push(Undo { key, old, step });
                return Ok(());
            }
            let mut spelling = self.profile_syntax.get(&key).copied().unwrap_or_default();
            edit(&mut o, &words[i + 1..], names, action == "create", release, &mut spelling)?;
            if o.kind == "net route" {
                // A later deletion can hide an invalid intermediate route.
                // Bound the total cost of looking up its staged next hop.
                self.cost += state.len();
                if self.cost > 800_000 {
                    return Err("Transaction history exceeds the local safety limit.");
                }
                extended::routes::validate_create(&o, state)?;
            }
            if o.kind == "net route-domain" && action == "create" && release == Some([17, 5, 1, 6]) {
                let text = o.fields.get("id").and_then(Field::val).unwrap_or_default();
                let id = text.parse::<u16>().map_err(|_| "Use a route domain ID from 1 through 65535.")?;
                if id == 0 || text != id.to_string() {
                    return Err("Use a nonzero route domain ID in canonical decimal form.");
                }
                self.cost += state.len();
                if self.cost > 800_000 {
                    return Err("Transaction history exceeds the local safety limit.");
                }
                if state.values().any(|other| other.kind == "net route-domain" &&
                    other.fields.get("id").and_then(Field::val).and_then(|n| n.parse::<u16>().ok()) == Some(id)) {
                    return Err("This route domain ID is already in use.");
                }
            }
            // Keep local errors even when a subsequent command overwrites the field.
            // Reference and listener checks require the whole proposed graph.
            let single = Db::from([(key.clone(), o)]);
            let mut local = checks::check_with_attachments(
                &single, &Set::from([key.clone()]), &Set::new(), false, release, Some(state),
            );
            // Standalone inverses take effect separately. Do not hide a bad
            // attachment or an uncapped queue behind a later command.
            if release == Some([17, 5, 1, 6]) {
                let standalone = self.source == "rollback" && !self.open;
                let next = &single[&key];
                if standalone && step < script.parts.len() && next.kind == "ltm virtual"
                    && (spelling.bare() || ["profiles", "ip-protocol"].iter().any(|k|
                        next.fields.get(k) != old.and_then(|o| o.fields.get(k))))
                {
                    if let Some(mut finding) = transport::check_step(state, &key, next, self.source, spelling, &mut self.cost)? {
                        finding["source"] = json!(self.source);
                        finding["line"] = json!(line);
                        let invalid = finding["level"] == "FAIL";
                        self.issues.push(finding);
                        if invalid {
                            return Err("Correct the listener profiles before running the next standalone rollback command.");
                        }
                    }
                }
                if checks::queue_enabled(next) && !checks::queue_has_limit(next,state) {
                    if standalone {
                        local.issue(&key, self.source, line, "POOL_QUEUE_MEMBERS", checks::QUEUE_LIMIT_MESSAGE, true);
                    } else {
                        self.uncapped.entry(key.clone()).or_insert(line);
                    }
                }
                if old.is_some_and(|prior| checks::removing_node_limit(prior, next)) {
                    for (pool_key,pool) in state.range("ltm pool ".to_owned()..)
                        .take_while(|(k,_)| k.starts_with("ltm pool "))
                    {
                        self.cost += 1 + pool.fields.get("members").map_or(0,|f| size(&f.args));
                        if self.cost > 800_000 {
                            return Err("Rollback reference checks exceed the local safety limit.");
                        }
                        if checks::queue_enabled(pool)
                            && !checks::queue_has_limit_except(pool,state,name)
                            && checks::queue_has_limit(pool,state)
                        {
                            if standalone {
                                local.issue(pool_key, self.source, line, "POOL_QUEUE_MEMBERS",
                                    "Disable queuing or restore another member or node limit before removing the last connection limit.", true);
                                break;
                            }
                            self.uncapped.entry(pool_key.clone()).or_insert(line);
                        }
                    }
                }
            }
            // A later correction can hide an invalid ratio from the final
            // graph. Both VEs rejected a zero even when restored in-batch.
            // The final step is checked by extended::pool_limits as before.
            if step < script.parts.len() && release == Some([17, 5, 1, 6])
                && single[&key].kind == "ltm pool"
                && invalid_step_ratio(&words[i + 1..], self.source)
            {
                local.issue(&key, self.source, line, "MEMBER_RATIO",
                    "Set the pool member ratio between 1 and 65535 at each step. A later correction cannot repair the invalid command.", true);
            }
            if !matches!(
                single[&key].kind.as_str(),
                "ltm node" | "ltm pool" | "ltm virtual"
            ) {
                extended::check(
                    &mut local,
                    &single,
                    &single,
                    &Set::from([key.clone()]),
                    &Set::new(),
                    false,
                    release,
                    0,
                );
            }
            if local.fail {
                if let Some(f) = local.issues.iter().find(|f| f["level"] == "FAIL") {
                    self.issues.push(f.clone());
                }
                return Err("Invalid settings at this step.");
            }
            for f in local.issues.drain(..).filter(|f| {
                f["source"] == self.source
                    && f["code"] != "UNRESOLVED"
                    && f["code"] != "ADDRESS_CONFLICT"
                    && f["code"] != "UNKNOWN_RD"
                    && f["code"] != "VERSION_UNKNOWN"
                    && f["code"] != "CERT_TIME"
            }) {
                if self.issues.len() < 500 {
                    self.issues.push(f)
                }
            }
            if spelling.bare() {
                self.profile_syntax.insert(key.clone(), spelling);
            } else {
                self.profile_syntax.remove(&key);
            }
            state.insert(key.clone(), single.into_values().next().unwrap())
        };
        self.journal.push(Undo {
            key,
            old: before,
            step,
        });
        Ok(())
    }
    fn stop(&mut self, line: usize, object: &str, msg: &str) {
        self.stopped = true;
        self.issues.push(json!({"level":"FAIL","code":"TRANSACTION","object":object,"message":msg,"source":self.source,"line":line}));
    }
    fn play(state: &mut Db<'a>, script: &'a Script, source: &'static str, release: Option<[u32;4]>) -> Self {
        let mut b = Self {
            journal: vec![],
            uncapped: Map::new(),
            profile_syntax: Map::new(),
            trace: vec![],
            issues: vec![],
            open: false,
            stopped: false,
            cancelled: false,
            cost: 0,
            source,
        };
        if source == "rollback" && script.parts.len() != 1 && state.values().any(|o| o.platform_change.is_some()) {
            b.stop(1, "", "A platform setting requires its single exact inverse.");
            return b;
        }
        let mut closed = false;
        for (index, (line, span)) in script.parts.iter().enumerate() {
            let n = index + 1;
            let mut row =
                json!({"step":n,"line":line,"action":"command","object":"","status":"SKIPPED"});
            if !b.stopped {
                let mut wrong_member_port = false;
                let result = (|| -> Result<&str, Error> {
                    if closed {
                        return Err((
                            *line,
                            "Only one transaction may be submitted or cancelled per batch.",
                        ));
                    }
                    let toks = command_tokens(&script.text[span.clone()], *line)?;
                    let words = if toks.first().is_some_and(|t| t.word == "tmsh") {
                        &toks[1..]
                    } else {
                        &toks[..]
                    };
                    if words.is_empty() || !safe_words(words) {
                        return Err((
                            *line,
                            "Expected tmsh syntax. Shell operators and scripts are unsupported.",
                        ));
                    }
                    if words
                        .get(1)
                        .is_some_and(|t| matches!(t.word, "cli" | "/cli"))
                        && words.get(2).is_some_and(|t| t.word == "transaction")
                    {
                        row["object"] = json!("cli transaction");
                        let op = words[0].word;
                        match op {
                            "create" if n == 1 && words.len() == 3 => b.open = true,
                            "list" if b.open && words.len() == 3 => {}
                            "submit"
                                if source == "rollback"
                                    && words.len() == 4
                                    && words[3].word == "validate-only" =>
                            {
                                return Err((*line,"A validate-only submission cannot restore configuration. Supply rollback commands without validate-only."));
                            }
                            "submit"
                                if b.open
                                    && (words.len() == 3
                                        || (words.len() == 4
                                            && words[3].word == "validate-only")) =>
                            {
                                closed = true;
                                b.open = false
                            }
                            "delete" if b.open && words.len() == 3 => {
                                closed = true;
                                b.open = false;
                                b.cancelled = true
                            }
                            _ => {
                                return Err((
                                    *line,
                                    "Unexpected transaction control or unsupported options.",
                                ))
                            }
                        }
                        row["action"] = json!(if words.len() == 4 {
                            "validate-only"
                        } else {
                            op
                        });
                        return Ok("CONTROL");
                    }
                    b.stage(state, words, script, n, &mut row, release)
                        .map_err(|m| {
                            if source == "candidate" && release == Some([17, 5, 1, 6])
                                && m == "Member modify requires an existing pool member."
                            {
                                wrong_member_port = unavailable_member_port(state, words);
                            }
                            (*line, m)
                        })?;
                    Ok("STAGED")
                })();
                match result {
                    Ok(status) => row["status"] = json!(status),
                    Err((l, msg)) => {
                        row["status"] = json!("FAILED");
                        b.stop(l, row["object"].as_str().unwrap_or(""), msg);
                        if wrong_member_port {
                            b.issues.last_mut().unwrap()["f5_reference"] = json!({
                                "message_id":"01020036","document":"TMOS 17.5.1.6 validation-only trials",
                                "basis":"same node with a different member service port"
                            });
                        }
                    }
                }
            }
            b.trace.push(row)
        }
        if !b.stopped {
            let line = script.parts.last().unwrap().0;
            if b.open {
                b.stop(
                    line,
                    "cli transaction",
                    "Missing submit cli transaction or delete cli transaction.",
                )
            } else if b.journal.is_empty() {
                b.stop(line, "", "No configuration commands in this batch.")
            } else if b.cancelled {
                b.issues.push(json!({"level":"REVIEW","code":"CANCELLED","object":"cli transaction","source":source,"line":line,"message":"Transaction cancelled. The staged prefix was discarded."}))
            }
        }
        b
    }
}

// Bind the observed diagnostic only to a disable edit targeting a
// different port on an existing node. Other collection errors stay generic.
fn unavailable_member_port(state: &Db, words: &[Tok]) -> bool {
    let [verb, module, kind, pool, key, op, entries] = words else { return false };
    if (verb.word, module.word, kind.word, key.word, op.word) != ("modify", "ltm", "pool", "members", "modify") {
        return false;
    }
    let Some([target, options]) = entries.group.as_deref() else { return false };
    let Some([flag, value]) = options.group.as_deref() else { return false };
    if (flag.word, value.word) != ("session", "user-disabled") {
        return false;
    }
    let Ok((node, port)) = checks::endpoint(target.word) else { return false };
    let Some(current) = state.get(&format!("ltm pool {}", pool.word)) else { return false };
    port > 0 && checks::pairs(current.fields.get("members").and_then(Field::list).unwrap_or_default()).any(|(t, _)|
        checks::endpoint(t.word).is_ok_and(|(name, old)| name == node && old > 0 && old != port))
}

fn same(a: &Obj, b: &Obj) -> bool {
    a.kind == b.kind && a.name == b.name && a.repeated == b.repeated && a.return_only_rule == b.return_only_rule && a.rule_stanza == b.rule_stanza && a.fields == b.fields
}
fn differences(base: &Db, state: &Db) -> Vec<String> {
    base.iter()
        .filter(|(k, a)| !state.get(*k).is_some_and(|b| same(a, b)))
        .map(|(k, _)| k.clone())
        .chain(state.keys().filter(|k| !base.contains_key(*k)).cloned())
        .collect()
}
fn change(key: &str, old: Option<&Obj>, new: Option<&Obj>, line: usize) -> Option<Value> {
    let action = match (old, new) {
        (None, None) => return None,
        (Some(a), Some(b)) if same(a, b) => return None,
        (None, _) => "create",
        (_, None) => "delete",
        _ => "update",
    };
    let mut fields = Set::new();
    let mut routing = Map::new();
    for o in [old, new].into_iter().flatten() {
        for k in o.fields.keys() {
            if k.len() > 64 || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                continue;
            }
            if old.and_then(|o| o.fields.get(k)) != new.and_then(|o| o.fields.get(k)) {
                fields.insert(k);
                if matches!(
                    *k,
                    "pool"
                        | "address"
                        | "destination"
                        | "ip-protocol"
                        | "load-balancing-mode"
                        | "monitor"
                        | "connection-limit"
                        | "rate-limit"
                        | "address-status"
                        | "auto-lasthop"
                        | "cmp-enabled"
                        | "service-down-immediate-action"
                        | "source-port"
                        | "translate-address"
                        | "translate-port"
                        | "rate-limit-mode"
                        | "rate-limit-src-mask"
                        | "rate-limit-dst-mask"
                ) || checks::pool_control(k) {
                    routing.insert(
                        k,
                        json!({"before":routing_value(old,k),"after":routing_value(new,k)}),
                    );
                }
            }
        }
    }
    Some(json!({"action":action,"object":key,"fields":fields,"routing":routing,"line":line}))
}
impl<'a> Batch<'a> {
    // The submitted graph can be empty in either order. The VE rejected
    // VLAN-first cleanup when a newly created virtual still used that VLAN.
    // A journal entry's old object describes the interval since its previous
    // edit. Only consider a deletion inside that interval, never a later
    // attachment or an object that already existed before the forward change.
    fn vlan_delete_order(&self, original: &Db, result: &mut checks::Results) {
        let mut deleted = Map::new();
        let mut previous = Map::new();
        for entry in &self.journal {
            if original.contains_key(&entry.key) {
                continue;
            }
            if let Some(name) = entry.key.strip_prefix("net vlan ") {
                if self.trace[entry.step - 1]["action"] == "delete" {
                    deleted.insert(name, entry.step);
                }
                continue;
            }
            if !entry.key.starts_with("ltm virtual ") {
                continue;
            }
            let since = previous.insert(&entry.key, entry.step).unwrap_or(0);
            let Some(virtual_) = &entry.old else { continue };
            let Some(vlans) = virtual_.fields.get("vlans").and_then(Field::list) else {
                continue;
            };
            for (vlan, _) in checks::pairs(vlans) {
                let Some(&step) = deleted.get(vlan.word) else { continue };
                if step <= since {
                    continue;
                }
                let line = self.trace[step - 1]["line"].as_u64().unwrap_or_default() as usize;
                result.issue(
                    &format!("net vlan {}", vlan.word), self.source, line, "VLAN_DELETE_ORDER",
                    "MCPD rejected VLAN-first cleanup on both 17.5.1.6 lab VEs (01070623:3). Delete the referencing virtual server before its VLAN.",
                    true,
                );
                return;
            }
        }
    }

    fn validate(
        &self,
        base: &Db,
        state: &Db,
        report: Value,
        release: Option<[u32; 4]>,
        now: u64,
    ) -> Value {
        self.validate_from((base, base), state, report, release, now)
    }

    fn validate_from(
        &self,
        (original, base): (&Db, &Db),
        state: &Db,
        mut report: Value,
        release: Option<[u32; 4]>,
        now: u64,
    ) -> Value {
        let mut changed = Set::new();
        let mut removed = Set::new();
        let mut touched = Map::new();
        let mut changes = vec![];
        for undo in &self.journal {
            touched.insert(
                &undo.key,
                self.trace[undo.step - 1]["line"]
                    .as_u64()
                    .unwrap_or_default() as usize,
            );
        }
        for (k, line) in touched {
            if let Some(v) = change(k, base.get(k), state.get(k), line) {
                changes.push(v)
            }
            if state.contains_key(k) {
                changed.insert(k.clone());
            } else {
                removed.insert(k.clone());
            }
        }
        let mut r = checks::check(state, &changed, &removed, false, release);
        if !self.cancelled && !self.stopped {
            crate::provisioning::history(state, self.journal.iter().filter_map(|step| {
                let previous = step.old.as_ref()?;
                let line = self.trace[step.step - 1]["line"].as_u64().unwrap_or_default() as usize;
                Some((step.key.as_str(), previous, line))
            }), self.source, &mut r);
        }
        if release == Some([17, 5, 1, 6]) && !self.cancelled && !self.stopped {
            for (key, &line) in &self.uncapped {
                if state.get(key).is_none_or(|pool|
                    !checks::queue_enabled(pool) || checks::queue_has_limit(pool,state))
                {
                    r.issue(key, self.source, line, "INTERMEDIATE_QUEUE",
                        "An earlier step enabled queuing without a positive member or node limit. A later step changed that state. Restore capacity first or disable queuing before clearing the last limit.", false);
                }
            }
            self.vlan_delete_order(original, &mut r);
        }
        // Both 17.5.1.6 VEs rejected even an isolated HTTPS monitor pair.
        // Scope this to one parsed batch. A separately submitted inverse
        // starts with a fresh journal and must still be checked normally.
        if release == Some([17, 5, 1, 6]) {
            let linked = self.removed_service_monitors();
            let mut created = Set::new();
            for u in &self.journal {
                if linked.contains(&u.step) {
                    let step = &self.trace[u.step - 1];
                    r.issue(
                        &u.key, self.source, step["line"].as_u64().unwrap_or_default() as usize,
                        "MONITOR_BATCH_RECOVERY",
                        "Both lab VEs rejected linked HTTP and TCP monitor creation and removal in one transaction (01020036:3). Check the forward service and rollback separately.",
                        true,
                    );
                    continue;
                }
                if !u.key.starts_with("ltm monitor https ") {
                    continue;
                }
                let step = &self.trace[u.step - 1];
                if step["action"] == "create" {
                    created.insert(&u.key);
                } else if step["action"] == "delete" && created.remove(&u.key) {
                    r.issue(
                        &u.key, self.source, step["line"].as_u64().unwrap_or_default() as usize,
                        "HTTPS_MONITOR_BATCH_RECOVERY",
                        "MCPD rejected creation and deletion of the same HTTPS monitor in one transaction (01020036:3). Verify removal separately against the resulting configuration.",
                        true,
                    );
                }
            }
        }
        // The final graph loses create/delete pairs. On the qualified VE
        // a tagged VLAN pair failed even with no dependent objects.
        if release == Some([17, 5, 1, 6]) && self.source == "candidate" {
            for u in &self.journal {
                if let Some(profile) = u.old.as_ref().filter(|o| {
                    o.kind == "ltm profile client-ssl" && !o.fields.contains_key("defaults-from")
                        && o.fields.contains_key("cert") && o.fields.contains_key("key")
                }) {
                    if !base.contains_key(&u.key) && self.trace[u.step - 1]["action"] == "delete" {
                        r.issue(
                            &u.key, self.source, profile.line, "CLIENT_SSL_BATCH_RECOVERY",
                            "MCPD rejected deletion of a parentless client SSL profile in the same transaction (01070295). Set defaults-from /Common/clientssl and verify the inverse again.",
                            false,
                        );
                    }
                }
                if let Some(vlan) = u.old.as_ref().filter(|o| {
                    o.kind == "net vlan" && o.fields.contains_key("tag")
                }) {
                    if !base.contains_key(&u.key) && self.trace[u.step - 1]["action"] == "delete" {
                        r.issue(
                            &u.key, self.source, vlan.line, "VLAN_BATCH_RECOVERY",
                            "Native validation rejected creation and deletion of a tagged VLAN in one transaction (01070061). Validate setup alone and supply deletion as separate rollback.",
                            false,
                        );
                    }
                }
            }
        }
        // An overwritten reference is no longer visible in the final graph.
        // Keep evidence of targets absent from both the baseline and the batch.
        let known: Set<_> = base
            .keys()
            .map(String::as_str)
            .chain(self.journal.iter().map(|u| u.key.as_str()))
            .map(|key| {
                if key.starts_with("ltm persistence ") {
                    format!("ltm persistence {}", key.rsplit_once(' ').unwrap().1)
                } else if key.starts_with("ltm monitor ") {
                    format!("ltm monitor {}", key.rsplit_once(' ').unwrap().1)
                } else {
                    key.to_owned()
                }
            })
            .collect();
        let mut reported = Set::new();
        for u in &self.journal {
            let Some(o) = u.old.as_ref() else {
                continue;
            };
            let keys: &[&str] = match o.kind.as_str() {
                "ltm pool" | "ltm node" if release == Some([17, 5, 1, 6]) => &["monitor"],
                "ltm virtual" => &[
                "pool",
                "last-hop-pool",
                "fallback-persistence",
                "persist",
                "source-address-translation",
                ],
                _ => continue,
            };
            for &k in keys {
                let Some(f) = o.fields.get(k).filter(|f| f.source == self.source) else {
                    continue;
                };
                if state
                    .get(&u.key)
                    .is_some_and(|v| v.fields.get(k) == Some(f))
                {
                    continue;
                }
                let mut record = |kind: &str, name: &str| {
                    if name == "none" || checks::stock(kind, name) {
                        return;
                    }
                    let dep = format!("{kind} {name}");
                    if known.contains(&dep) || !reported.insert((&u.key, f.line, dep.clone())) {
                        return;
                    }
                    let code = if kind == "ltm pool" {
                        "INTERMEDIATE_POOL"
                    } else {
                        "INTERMEDIATE_REFERENCE"
                    };
                    r.issue(&u.key,self.source,f.line,code,&format!("An earlier command referenced {dep}, which is absent from this batch and the loaded configuration."),false)
                };
                match k {
                    "monitor" => {
                        // MCPD resolves minimum-list names on submission. A later
                        // edit can hide the invalid reference, so preserve a hold.
                        if f.monitor_syntax == Some(MonitorSyntax::Conjunction) {
                            record("ltm monitor", "and");
                        }
                        if let [min, _, group] = f.args.as_slice() {
                            if min.word == "min" {
                                for item in group.group.as_deref().unwrap_or_default() {
                                    record("ltm monitor", item.word);
                                }
                                continue;
                            }
                        }
                        for item in f.args.iter().step_by(2).filter(|item| item.word != "default") {
                            record("ltm monitor", item.word);
                        }
                    }
                    "source-address-translation" => {
                        for p in f.list().unwrap_or_default().chunks_exact(2) {
                            if p[0].word == "pool" {
                                record("ltm snatpool", p[1].word)
                            }
                        }
                    }
                    "persist" => {
                        for (t, _) in checks::pairs(f.list().unwrap_or_default()) {
                            record("ltm persistence", t.word)
                        }
                    }
                    "fallback-persistence" => {
                        if let Some(name) = f.val() {
                            record("ltm persistence", name)
                        }
                    }
                    _ => {
                        if let Some(name) = f.val() {
                            record("ltm pool", name)
                        }
                    }
                }
            }
        }
        extended::check(&mut r, base, state, &changed, &removed, false, release, now);
        // Apply TMSH-only grammar after building the net submitted graph.
        if release == Some([17, 5, 1, 6]) {
            if self.source == "candidate" {
                extended::transaction_ids(&mut r, state, base);
            }
            for key in &changed {
                let spelling = self.profile_syntax.get(key).copied().unwrap_or_default();
                transport::context(&mut r, key, &state[key], spelling, !base.contains_key(key));
            }
        }
        for f in &mut r.issues {
            if f["code"] == "VLAN_DELETE_ORDER" {
                f["f5_reference"] = json!({"message_id":"01070623","source":"17.5.1.6 VE"});
                f["remediation"] = json!("Delete the new virtual server before removing its VLAN, then repeat the full rollback check.");
            }
            if f["code"] == "REMOVED_DEPENDENCY"
                || (f["code"] == "UNRESOLVED"
                    && f["message"]
                        .as_str()
                        .is_some_and(|s| s.starts_with("Cannot resolve ltm pool ")))
            {
                f["level"] = json!("FAIL");
                r.fail = true;
            }
        }
        for f in &self.issues {
            if !r.issues.contains(f) {
                r.total += 1;
                if r.issues.len() < 500 {
                    r.issues.push(f.clone())
                } else if f["level"] == "FAIL" {
                    r.issues[499] = f.clone()
                }
            }
        }
        r.fail |= self.stopped;
        if self.source == "candidate" {
            report["virtual_impact"] = impact::calculate(base, state, &r.edges, &changes);
        }
        finish(report, r, &changed, &removed, changes, state.len())
    }
    fn unwind(&mut self, state: &mut Db<'a>, base: &Db) -> Value {
        let mut steps = vec![];
        for u in self.journal.drain(..).rev() {
            let op = if u.old.is_none() {
                "delete"
            } else if state.contains_key(&u.key) {
                "restore"
            } else {
                "recreate"
            };
            steps.push(json!({"undo_step":u.step,"action":op,"object":u.key}));
            if let Some(before) = u.old {
                state.insert(u.key, before);
            } else {
                state.remove(&u.key);
            }
        }
        let residual = differences(base, state);
        json!({"status":if !residual.is_empty(){"FAIL"}else if steps.is_empty(){"NOT_RUN"}else{"PASS"},
            "steps":steps,"matches_baseline":residual.is_empty(),"residual_objects":residual})
    }
}
fn add_finding(report: &mut Value, issue: Value) {
    report["finding_count"] = json!(report["finding_count"].as_u64().unwrap_or(0) + 1);
    let findings = report["findings"].as_array_mut().unwrap();
    if findings.len() < 500 {
        findings.push(issue)
    } else if issue["level"] == "FAIL" {
        findings[499] = issue
    }
}
pub(super) fn run(
    base: &Db,
    inputs: (&str, &str),
    input: &str,
    rollback: Option<&str>,
    report: Value,
    release: Option<[u32; 4]>,
    now: u64,
    strict: bool,
    flow: Option<&flow::Probe>,
) -> Value {
    let mut script = match Script::new(input) {
        Ok(v) => v,
        Err((l, m)) => return error("candidate", l, m),
    };
    if report["target_version"] == "17.5.1.6" && script.parts.len() == 1 {
        if let Some(key) = crate::platform_recovery::command_key(input) {
            for (source, text) in [("baseline", inputs.0), ("network", inputs.1),
                ("rollback", rollback.unwrap_or_default())] {
                if let Some(line) = conflicting_platform_header(text, "17.5.1.6") {
                    return error(source, line, "Platform rollback requires matching TMOS 17.5.1.6 headers.");
                }
            }
            script.platform_key = Some(key);
        }
    }
    if let Some(issue) = script.afm_inventory(
        base, inputs.0, inputs.1, input, rollback.unwrap_or_default(),
        report["target_version"].as_str().unwrap_or_default(),
    ) {
        return issue;
    }
    let mut state = base.clone();
    let mut forward = Batch::play(&mut state, &script, "candidate", release);
    let mut out = forward.validate(base, &state, report, release, now);
    let roots = forward.journal.iter().map(|u| u.key.clone()).collect();
    coverage::attach(&mut out, base, &state, &roots, false, release, now, strict);
    if forward.stopped || forward.cancelled {
        out["dependency_map"] = json!({"status":"NOT_RUN","reason":"Transaction stopped or cancelled. No partial transaction is presented as a proposed map."});
    }
    out["scope"] = json!(script.platform_key.and_then(|key| state.get(key))
        .and_then(|o| o.platform_change).map(|t| t.scope())
        .unwrap_or("Offline tmsh transaction simulation. Changes show staged state before undo."));
    out["forward_status"] = out["status"].clone();
    out["staged_count"] = json!(forward.journal.len());
    out["steps"] = json!(forward.trace);
    out["cancelled"] = json!(forward.cancelled);
    out["applied"] = json!(false);
    review(
        &mut out,
        base,
        &state,
        rollback,
        release,
        now,
        strict,
        flow,
        !forward.cancelled && !forward.stopped,
    );
    out["rollback"] = forward.unwind(&mut state, base);
    if out["rollback"]["status"] == "FAIL" {
        out["generated_rollback"] = json!({"status":"NOT_RUN","reason":"Automatic undo failed."});
        out["status"] = json!("FAIL");
        add_finding(
            &mut out,
            json!({"source":"transaction","level":"FAIL","line":0,"code":"UNDO_FAILED","object":"","message":"Automatic undo differs from the original model."}),
        );
    }
    out
}

// Replay is independent of transaction journal undo. File modes also have
// a fully staged database, so they use the same inverse and replay rules.
pub(super) fn review(
    out: &mut Value,
    base: &Db,
    state: &Db,
    rollback: Option<&str>,
    release: Option<[u32; 4]>,
    now: u64,
    strict: bool,
    flow: Option<&flow::Probe>,
    complete: bool,
) {
    out["forward_status"] = out["status"].clone();
    let mut traced = false;
    out["generated_rollback"] = if out["forward_status"] == "PASS" && complete {
        plan::generate(base, state, release, now, strict, |restored| {
            if let Some(q) = flow.filter(|_| rollback.is_none()) {
                q.attach(out, base, state, true, Some(restored));
                traced = true;
            }
        })
    } else {
        json!({"status":"NOT_RUN","reason":"Generation requires a passing forward transaction."})
    };
    out["manual_rollback"] =
        json!({"status":if rollback.is_some(){"NOT_RUN"}else{"NOT_REQUESTED"}});

    let valid = complete && out["forward_status"] != "FAIL";
    if let Some(text) = rollback.filter(|_| complete && out["status"] != "FAIL") {
        // A wrapper, comment or second statement must not acquire the
        // single-command evidence through the normal script parser.
        let parsed = if out["mode"] == "transaction"
            && state.values().any(|o| o.platform_change.is_some())
            && crate::platform_recovery::command_key(text).is_none()
        {
            Err((1, "Use one exact unwrapped platform inverse."))
        } else {
            Script::new(text)
        };
        match parsed {
            Err((l, m)) => {
                out["manual_rollback"]["status"] = json!("ERROR");
                out["status"] = json!("ERROR");
                add_finding(out, error("rollback", l, m)["findings"][0].clone());
            }
            Ok(mut undo) => {
                if release == Some([17, 5, 1, 6]) {
                    undo.site_undo = crate::dns::SiteUndo::inspect(base, state);
                    undo.rule_undo = crate::irule_selection::removals(base, state, release);
                    undo.access_undo = crate::apm_recovery::graph_removals(base, state, release);
                    undo.deny_undo = crate::apm_recovery::deny_removals(base, state, release);
                    // Other proxy shapes retain diagnostic-only resolver removal.
                    undo.resolver_undo = crate::http_options::resolver_removals(base, state);
                    undo.service_scope(base, state, release);
                    undo.port_undo = state.iter().filter(|(key, o)| {
                        crate::firewall::diagnostic_ports(o) && !base.contains_key(*key)
                    }).map(|(key, _)| key.clone()).collect();
                }
                let mut copy = state.clone();
                let reverse = Batch::play(&mut copy, &undo, "rollback", release);
                // Distinguish newly created objects from edits to the original baseline.
                let mut result = reverse.validate_from((base, state), &copy, json!({}), release, now);
                let roots = reverse.journal.iter().map(|u| u.key.clone()).collect();
                coverage::attach(
                    &mut result,
                    state,
                    &copy,
                    &roots,
                    false,
                    release,
                    now,
                    strict,
                );
                let rollback_valid =
                    !reverse.cancelled && !reverse.stopped && result["status"] != "FAIL";
                let left = differences(base, &copy);
                let matches = left.is_empty() && !reverse.cancelled && !reverse.stopped;
                if !matches {
                    result["status"] = json!("FAIL");
                    add_finding(
                        out,
                        json!({"source":"rollback","level":"FAIL","line":0,"code":"ROLLBACK_INCOMPLETE","object":"","message":"Rollback did not complete and restore the modeled baseline."}),
                    );
                }
                for f in result["findings"].as_array().unwrap() {
                    let mut f = f.clone();
                    f["phase"] = json!("rollback");
                    add_finding(out, f)
                }
                if result["status"] != "PASS" {
                    out["status"] = result["status"].clone()
                }
                out["manual_rollback"] = json!({"coverage":result["coverage"],"status":result["status"],"steps":reverse.trace,"matches_baseline":matches,"residual_objects":left});
                if let Some(q) = flow.filter(|_| rollback_valid) {
                    q.attach(out, base, state, valid, Some(&copy));
                    traced = true;
                }
            }
        }
    }
    if let Some(q) = flow.filter(|_| !traced) {
        q.attach(out, base, state, valid, None);
    }
    if strict && out["status"] != "PASS" {
        out["generated_rollback"] =
            json!({"status":"NOT_RUN","reason":"Strict mode requires a passing combined verdict."});
    }

    let required = !differences(base, state).is_empty();
    let supplied = rollback.is_some();
    let plan = if supplied {
        &out["manual_rollback"]
    } else {
        &out["generated_rollback"]
    };
    // An inverse can restore the parsed objects even when the original
    // proposal depends on an unresolved object. Keep that structural result
    // on the manual replay, but never certify it under strict review.
    let restored = plan["status"] == "PASS" && plan["matches_baseline"] == true;
    let review_hold = (strict || out["module_hold"] == true)
        && restored && out["forward_status"] != "PASS";
    let mut proven = restored && !review_hold;
    if complete && release == Some([17, 5, 1, 6]) {
        for (key, warning) in FIRST_USE {
            if let Some(obj) = state.get(key).filter(|_| !base.contains_key(key)) {
                proven = false;
                if out["status"] == "PASS" {
                    out["status"] = json!("REVIEW");
                }
                out["generated_rollback"] = json!({"status":"NOT_RUN","reason":warning});
                add_finding(out, json!({"level":"REVIEW","code":"FIRST_USE_RESIDUE",
                    "source":"candidate","object":key,"line":obj.line,"message":warning}));
            }
        }
    }
    let gate = if !complete {
        "NOT_RUN"
    } else if !required && !supplied {
        "NO_CHANGE"
    } else if proven {
        "VERIFIED"
    } else {
        "BLOCKED"
    };
    out["rollback_gate"] = json!({"status":gate,"required":required,"source":if supplied{"supplied"}else if required{"generated"}else{"none"},"verified":proven && complete});
    if gate == "BLOCKED" {
        if out["status"] == "PASS" {
            out["status"] = json!("FAIL");
        }
        add_finding(
            out,
            json!({"code":"ROLLBACK_REQUIRED","level":if out["status"]=="REVIEW"{"REVIEW"}else{"FAIL"},"object":"","source":"rollback","line":0,"message":if review_hold {"The inverse restored the modeled objects, but the forward change still requires review. Resolve its findings and repeat both checks."} else {"Change blocked. A clean rollback replay must restore the modeled baseline. Supply or correct the rollback commands and rerun verification."}}),
        );
    }
    if complete && out["_capture"] == true {
        out["_snapshot"] = lifecycle::snapshot(state);
    }
    if complete {
        risk::inspect(out, base, state);
    }
}

#[test]
fn first_use_requires_recovery_beyond_default_values() {
    let base = "sys global-settings { hostname lab.example.invalid }";
    for (key, body) in [
        (FIRST_USE[0].0, "offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514"),
        (FIRST_USE[1].0, "level nominal"),
    ] {
        for strict in [false, true] {
            let candidate = format!("{key} {{ {body} }}");
            for mode in ["merge", "compare"] {
                let r = verify_config(mode, base, &candidate, "", "17.5.1.6", 0, None, strict);
                assert_eq!(r["rollback_gate"]["status"], "BLOCKED");
                assert_eq!(r["rollback_gate"]["verified"], false);
                assert_eq!(r["change_report"]["decision"], "BLOCK");
                assert!(r["findings"].as_array().unwrap().iter().any(|f| {
                    f["code"] == "FIRST_USE_RESIDUE" && f["remediation"].is_string()
                }));
            }
            let existing = format!("{base}\n{key} {{ }}");
            let r = verify_config("merge", &existing, &candidate, "", "17.5.1.6", 0, None, strict);
            assert!(!r["findings"].as_array().unwrap().iter().any(|f| f["code"] == "FIRST_USE_RESIDUE"));
            let command = format!("modify /{key} {body}");
            let r = verify_config("transaction", base, &command, "", "17.5.1.6", 0, None, strict);
            assert_eq!(r["change_report"]["decision"], "BLOCK");
            assert!(r["findings"][0]["message"].as_str().unwrap().contains("absent"));
        }
    }
}

#[test]
fn https_monitor_pair_is_checked_per_batch_in_both_directions() {
    let base = "sys global-settings { hostname lab.example.invalid }";
    let create = "create ltm monitor https /Common/qa_health defaults-from /Common/https interval 5 timeout 16";
    let delete = "delete ltm monitor https /Common/qa_health";
    let pair = format!("{create}; modify ltm monitor https /Common/qa_health interval 4; {delete}");
    let code = "HTTPS_MONITOR_BATCH_RECOVERY";
    for strict in [false, true] {
        let run = |batch: &str, undo: Option<&str>| {
            verify_config("transaction", base, batch, "", "17.5.1.6", 0, undo, strict)
        };
        let combined = run(&pair, None);
        assert_eq!(combined["status"], "FAIL");
        assert_eq!(combined["rollback_gate"]["verified"], false);
        assert!(combined["findings"].as_array().unwrap().iter().any(|f| {
            f["code"] == code && f["object"] == "ltm monitor https /Common/qa_health"
        }));
        let separate = run(create, Some(delete));
        assert_eq!(separate["status"], "PASS");
        assert_eq!(separate["rollback_gate"]["verified"], true);
        let invalid = format!("{delete}; {create}; {delete}");
        let reverse = run(create, Some(&invalid));
        assert_eq!(reverse["status"], "FAIL");
        assert_eq!(reverse["rollback_gate"]["verified"], false);
        assert!(reverse["findings"].as_array().unwrap().iter().any(|f| {
            f["code"] == code && f["phase"] == "rollback"
        }));
    }
}
