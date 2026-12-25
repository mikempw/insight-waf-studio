//! The paired loaders accepted these declarations. Deleting the entire new
//! service can restore the model even when TLS selection is unsafe to rely on.
use super::{ambiguous, literal_profile, required_default, CLIENT, SERVER};
use crate::{
    asm_recovery::declaration,
    dns::{modeled_lab, recovery::address},
    Db, Obj, Set,
};

fn val<'a>(o: &Obj<'a>, key: &str) -> Option<&'a str> {
    o.fields.get(key)?.val()
}

fn bindings<'a>(v: &'a Obj) -> Option<Vec<(&'a str, &'a str)>> {
    let mut result = Vec::new();
    let mut raw = v.fields.get("profiles")?.list()?;
    while let [name, options, rest @ ..] = raw {
        if name.group.is_some() {
            return None;
        }
        let context = match options.group.as_deref()? {
            [] => "",
            [k, v] if k.word == "context" && v.group.is_none() => v.word,
            _ => return None,
        };
        result.push((name.word, context));
        raw = rest;
    }
    raw.is_empty().then_some(result)
}

pub(crate) fn hazard(state: &Db, release: Option<[u32; 4]>) -> Option<&'static str> {
    if !(7..=9).contains(&state.len()) || !modeled_lab(state) {
        return None;
    }
    let (mut listener, mut pool, mut node) = (None, None, None);
    let mut profiles = Vec::new();
    let mut names = Set::new();
    for o in state.values().filter(|o| o.source == "candidate") {
        if !declaration(o, release)
            || !names.insert(&o.name)
            || o.fields.values().any(|f| f.source != "candidate")
        {
            return None;
        }
        match o.kind.as_str() {
            "ltm virtual" if listener.is_none() => listener = Some(o),
            "ltm pool" if pool.is_none() => pool = Some(o),
            "ltm node" if node.is_none() => node = Some(o),
            CLIENT | SERVER if literal_profile(o) && !ambiguous(state, &o.name) => profiles.push(o),
            _ => return None,
        }
    }
    let (v, p, n) = (listener?, pool?, node?);
    let [member, body] = p.fields.get("members")?.list()? else {
        return None;
    };
    let [mode, auto] = v.fields.get("source-address-translation")?.list()? else {
        return None;
    };
    let ip = val(v, "destination")?
        .strip_prefix("/Common/")?
        .strip_suffix(":443")?;
    if !address(ip, true)
        || n.fields.len() != 1
        || !address(val(n, "address")?, true)
        || n.line >= p.line
        || p.line >= v.line
        || profiles.iter().any(|o| o.line >= v.line)
        || p.fields.len() != 2
        || val(p, "monitor")? != "/Common/tcp"
        || member.word.strip_suffix(":8443")? != n.name
        || !body.group.as_deref()?.is_empty()
        || val(v, "pool")? != p.name
        || val(v, "ip-protocol")? != "tcp"
        || [mode.word, auto.word] != ["type", "automap"]
    {
        return None;
    }
    let items = bindings(v)?;
    if v.fields.len() == 6 && val(v, "serverssl-use-sni")? == "enabled" {
        let [client] = profiles.as_slice() else {
            return None;
        };
        if client.kind != CLIENT || val(client, "renegotiation")? != "disabled" {
            return None;
        }
        let (router, stack) = match items.as_slice() {
            [("/Common/httprouter", "all"), rest @ ..] => (true, rest),
            other => (false, other),
        };
        let [("/Common/tcp", ""), ("/Common/http", "all"), ("/Common/http2", ctx), (tls, "clientside"), back @ ..] =
            stack
        else {
            return None;
        };
        let server = matches!(back, [("/Common/serverssl", "serverside")]);
        return (*tls == client.name
            && match *ctx {
                "clientside" => server || back.is_empty(),
                "all" | "" => server && !router,
                _ => false,
            })
        .then_some("VERSION_SNI_GATEWAY");
    }
    if v.fields.len() != 5 {
        return None;
    }
    let [("/Common/tcp", ""), ("/Common/http", ""), rest @ ..] = items.as_slice() else {
        return None;
    };
    if let [o] = profiles.as_slice() {
        return (required_default(o)
            && match o.kind.as_str() {
                CLIENT => rest.is_empty(),
                SERVER => matches!(rest, [("/Common/clientssl", "clientside")]),
                _ => false,
            })
        .then_some("SNI_DETACHED");
    }
    let [("/Common/clientssl", "clientside"), (first, "serverside"), (second, "serverside")] = rest
    else {
        return None;
    };
    if first == second || profiles.iter().any(|o| o.kind != SERVER) {
        return None;
    }
    let a = state.get(&format!("{SERVER} {first}"))?;
    let b = state.get(&format!("{SERVER} {second}"))?;
    let parent = val(a, "defaults-from")?;
    if val(b, "defaults-from")? != parent
        || val(a, "sni-default")? != "true"
        || val(b, "sni-default")? != "false"
    {
        return None;
    }
    let host = if profiles.len() == 2 && parent == "/Common/serverssl" {
        let h = val(a, "server-name")?;
        if a.fields.len() != 3
            || b.fields.len() != 3
            || !h.eq_ignore_ascii_case(val(b, "server-name")?)
        {
            return None;
        }
        h
    } else if profiles.len() == 3 {
        let root = state.get(&format!("{SERVER} {parent}"))?;
        if root.line >= a.line.min(b.line)
            || val(root, "defaults-from")? != "/Common/serverssl"
            || [a, b, root].iter().any(|o| o.fields.len() != 2)
        {
            return None;
        }
        val(root, "server-name")?
    } else {
        return None;
    };
    (host != "none" && host.contains('.')).then_some("SNI_DUPLICATE_NAME")
}
