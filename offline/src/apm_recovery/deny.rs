//! Exact, newly declared, single-path Deny policy. This models deletion
//! order only. A successful inverse must retain a separate service block.
use super::*;
use crate::{asm_recovery, dns, isolated_recovery, parser::command_tokens, transaction};

fn singleton<'a, 'b>(state: &'b Db<'a>, kind: &str) -> Option<&'b Obj<'a>> {
    let mut matches = state.values().filter(|o| o.kind == kind);
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}
fn tokens(items: &[Tok], expected: &str) -> bool {
    command_tokens(expected, 1).is_ok_and(|v| items == v.as_slice())
}
fn customization(state: &Db, name: &str, style: &str, kind: &str) -> Option<()> {
    let group = state.get(&format!("{CUSTOMIZATION} {name}"))?;
    tokens(body(group), &format!("source {style} type {kind}")).then_some(())
}

// An empty ending agent has no declared customization to remove. Never
// invent a default group or delete an unbound or missing customization.
fn bindings(state: &Db, profile: &Obj, policy: &Obj, agent: &Obj) -> Option<bool> {
    let count = state.values().filter(|o| o.kind == CUSTOMIZATION).count();
    let log = format!("log-settings {{ {LOG} }}");
    let language = "accept-languages { en } default-language en";
    let access = format!("access-policy {}", policy.name);
    if count <= 1 {
        match (count, body(agent)) {
            (0, []) => (),
            (1, [key, group]) if key.word == "customization-group" && group.group.is_none() => {
                customization(state, group.word, "standard", "logout")?;
            }
            _ => return None,
        }
        if tokens(body(profile), &format!("{access} {log}")) {
            return Some(false);
        }
        return tokens(body(profile), &format!("{access} {language} {log}")).then_some(true);
    }
    let [key, group] = body(agent) else {
        return None;
    };
    if key.word != "customization-group" || group.group.is_some() {
        return None;
    }
    if count != 6 {
        return None;
    }
    customization(state, group.word, "modern", "logout")?;
    let mut expected = format!("type ltm-apm {access} {language}");
    let mut names = Set::from([group.word]);
    for (i, kind) in [
        "logout",
        "eps",
        "errormap",
        "framework-installation",
        "general-ui",
    ]
    .iter()
    .enumerate()
    {
        let name = body(profile).get(9 + 2 * i)?.word;
        if !names.insert(name) {
            return None;
        }
        customization(state, name, "modern", kind)?;
        let field = if i == 0 {
            "customization-group".to_owned()
        } else {
            format!("{kind}-group")
        };
        expected.push_str(&format!(" {field} {name}"));
    }
    tokens(body(profile), &format!("{expected} {log}")).then_some(true)
}
fn val<'a>(o: &Obj<'a>, key: &str) -> Option<&'a str> {
    o.fields.get(key)?.val()
}
fn list<'a, 'b>(o: &'b Obj<'a>, key: &str) -> Option<&'b [Tok<'a>]> {
    o.fields.get(key)?.list()
}

fn service(state: &Db, profile: &Obj, extra_ui: bool, tls: usize) -> Option<()> {
    let v = singleton(state, "ltm virtual")?;
    let pool = singleton(state, "ltm pool")?;
    let node = singleton(state, "ltm node")?;
    let (vip, port) = val(v, "destination")?
        .strip_prefix("/Common/")?
        .split_once(':')?;
    let service = match port {
        "443" => "8443",
        "9443" if tls == 0 => "443",
        "8443" if !extra_ui && tls == 0 => "9443",
        _ => return None,
    };
    let host = val(node, "address")?;
    if node.fields.len() != 1
        || pool.fields.len() != 2
        || host == vip
        || ![host, vip].iter().all(|ip| {
            dns::recovery::address(ip, true)
                && ip
                    .parse::<std::net::Ipv4Addr>()
                    .is_ok_and(|a| a.octets()[0] < 224)
        })
        || val(pool, "monitor")? != "/Common/https"
        || !tokens(
            list(pool, "members")?,
            &format!("{}:{service} {{ address {host} }}", node.name),
        )
        || val(v, "pool")? != pool.name
        || val(v, "ip-protocol")? != "tcp"
        || !tokens(list(v, "source-address-translation")?, "type automap")
    {
        return None;
    }
    let profiles = list(v, "profiles")?;
    if tls != 0 {
        if extra_ui || state.values().any(|o| o.kind == "ltm rule") {
            return None;
        }
        return bridge(state, v, &profile.name, profiles, tls);
    }
    if !tokens(profiles,&format!("/Common/tcp {{ }} /Common/http {{ }} /Common/clientssl {{ context clientside }} /Common/serverssl {{ context serverside }} {} {{ }}",profile.name))
        || !tokens(list(v,"persist")?,"/Common/cookie { default yes }") {return None}
    if !state.values().any(|o| o.kind == "ltm rule") {
        return (v.fields.len() == 6).then_some(());
    }
    let rule = singleton(state, "ltm rule")?;
    (v.fields.len() == 8
        && transaction::return_only_rule(rule, Some([17, 5, 1, 6]))
        && rule
            .rule_stanza?
            .ends_with(" {\n    when HTTP_REQUEST { return }\n}")
        && tokens(list(v, "rules")?, &rule.name)
        && source(v))
    .then_some(())
}
fn source(v: &Obj) -> bool {
    val(v, "source")
        .and_then(|raw| raw.strip_suffix("/24"))
        .is_some_and(|ip| dns::recovery::address(ip, true) && ip.ends_with(".0"))
}
fn inspect(state: &Db, release: Release) -> Option<()> {
    if release != Some([17, 5, 1, 6])
        || !(11..=18).contains(&state.len())
        || !available(state)
        || !dns::modeled_lab(state)
    {
        return None;
    }
    let mut names = Set::new();
    let mut tls = 0;
    let mut items = 0;
    for o in state.values().filter(|o| o.source != "baseline") {
        if !asm_recovery::declaration(o, release)
            || !isolated_recovery::partition(o.name.strip_prefix("/Common/")?)
            || !names.insert(o.name.to_ascii_lowercase())
            || checks::stock("ltm profile", &o.name)
            || matches!(
                o.name.as_str(),
                LOG | "/Common/access"
                    | "/Common/dns"
                    | "/Common/fasthttp"
                    | "/Common/cookie"
                    | "/Common/https"
            )
        {
            return None;
        }
        match o.kind.as_str() {
            "ltm node" | "ltm pool" | "ltm virtual" | "ltm rule" | CUSTOMIZATION | POLICY
            | PROFILE | DENY => (),
            ITEM => items += 1,
            "ltm profile client-ssl" | "ltm profile server-ssl" => tls += 1,
            _ => return None,
        }
    }
    if items != 2 {
        return None;
    }
    let profile = singleton(state, PROFILE)?;
    let policy = singleton(state, POLICY)?;
    let agent = singleton(state, DENY)?;
    let [_, end, _, _, _, start] = body(policy) else {
        return None;
    };
    let (start, end) = (start.word, end.word);
    if start == end
        || !tokens(
            body(policy),
            &format!(
                "default-ending {end} items {{ {start} {{ }} {end} {{ }} }} start-item {start}"
            ),
        )
    {
        return None;
    }
    let first = state.get(&format!("{ITEM} {start}"))?;
    let last = state.get(&format!("{ITEM} {end}"))?;
    if !tokens(
        body(first),
        &format!("caption Start rules {{ {{ caption fallback next-item {end} }} }}"),
    ) || !tokens(
        body(last),
        &format!(
            "agents {{ {} {{ type ending-deny }} }} caption Deny item-type ending",
            agent.name
        ),
    ) {
        return None;
    }
    let extra_ui = bindings(state, profile, policy, agent)?;
    // The paired default-ending controls used only stock TLS on these two
    // listener shapes. Keep derived SSL and other port combinations held.
    if body(agent).is_empty() {
        let (_, port) = val(singleton(state, "ltm virtual")?, "destination")?.split_once(':')?;
        if tls != 0 || !(port == "443" || port == "9443" && !extra_ui) {
            return None;
        }
    }
    service(state, profile, extra_ui, tls)
}

pub(crate) fn deny_graph(state: &Db, release: Release) -> bool {
    inspect(state, release).is_some()
}
pub(crate) fn deny_rank(o: &Obj, state: &Db, release: Release) -> Option<u8> {
    let rank = match o.kind.as_str() {
        "ltm virtual" => 6,
        PROFILE => 5,
        POLICY => 4,
        ITEM => {
            if matches!(graph_part(o), Some(GraphPart::Start(_))) {
                3
            } else {
                2
            }
        }
        DENY => 1,
        CUSTOMIZATION => 0,
        _ => return None,
    };
    (o.source == "candidate"
        && (deny_graph(state, release) || combined_deny(state, release)))
        .then_some(rank)
}

pub(crate) fn combined_deny(state: &Db, release: Release) -> bool {
    state.len() <= 21
        && state.values().any(|o| o.kind == DENY)
        && crate::apm_listener::combined(state, release)
}
pub(crate) fn deny_removals(base: &Db, state: &Db, release: Release) -> Set<String> {
    if !(base.len() == 3 && deny_graph(state, release)
        || base.len() == 4
            && state.values().any(|o| o.kind == DENY)
            && checks::combined_access(base, state, release))
    {
        return Set::new();
    }
    state
        .iter()
        .filter(|(k, o)| o.kind.starts_with("apm ") && !base.contains_key(*k))
        .map(|(k, _)| k.clone())
        .collect()
}

fn bridge(state: &Db, v: &Obj, name: &str, profiles: &[Tok], tls: usize) -> Option<()> {
    use asm_recovery::attachment::sni_names;
    let derived = tls == 6;
    if !matches!(tls, 4 | 6)
        || profiles.len() != 14
        || !tokens(
            &profiles[..6],
            &format!("{name} {{ }} /Common/tcp {{ }} /Common/http {{ }}"),
        )
    {
        return None;
    }
    match v.fields.len() {
        5 => (),
        6 if !derived && (source(v) || val(v, "serverssl-use-sni") == Some("enabled")) => (),
        _ => return None,
    }
    let client = sni_names(
        state,
        &profiles[6..10],
        "clientside",
        "ltm profile client-ssl",
        "/Common/clientssl",
        derived,
    )?;
    let server = sni_names(
        state,
        &profiles[10..],
        "serverside",
        "ltm profile server-ssl",
        "/Common/serverssl",
        derived,
    )?;
    (client == server).then_some(())
}
