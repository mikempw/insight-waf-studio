//! The declarative loader accepted these reported values for a new HTTP
//! priority service. Its inverse deletes the service. Never emit these
//! values in a modify command or infer the health of the target.
use crate::{
    dns::{modeled_lab, recovery::address},
    isolated_recovery::partition,
    parser::{fields, Db, Fields},
};

fn reported(flags: &Fields, required: &str) -> Option<bool> {
    if flags.len() == 1 && flags.contains_key(required) {
        return Some(false);
    }
    if flags.len() != 2 || !flags.contains_key(required) {
        return None;
    }
    let (&key, field) = flags.iter().find(|(key, _)| **key != required)?;
    match (key, field.val()?) {
        ("session", "monitor-enabled" | "monitor-disabled")
        | ("state", "up" | "down" | "disabled" | "checking" | "unchecked") => Some(true),
        _ => None,
    }
}

fn service(state: &Db) -> Option<()> {
    if state.len() != 7 || !modeled_lab(state) {
        return None;
    }
    let mut names = std::collections::BTreeSet::new();
    let (mut pool, mut listener) = (None, None);
    for obj in state.values().filter(|o| o.source == "candidate") {
        if !partition(obj.name.strip_prefix("/Common/")?)
            || !names.insert(&obj.name)
            || obj.fields.values().any(|f| f.source != "candidate")
        {
            return None;
        }
        match obj.kind.as_str() {
            "ltm virtual" if listener.is_none() => listener = Some(obj),
            "ltm pool" if pool.is_none() => pool = Some(obj),
            "ltm node" => (),
            _ => return None,
        }
    }
    let (p, v) = (pool?, listener?);
    let destination = v
        .fields
        .get("destination")?
        .val()?
        .strip_prefix("/Common/")?;
    let (vip, v4) = if let Some(ip) = destination.strip_suffix(":80") {
        (ip, true)
    } else {
        (destination.strip_suffix(".80")?, false)
    };
    if !address(vip, v4)
        || v.fields.len() != 4
        || v.fields.get("ip-protocol")?.val()? != "tcp"
        || v.fields.get("pool")?.val()? != p.name
        || p.fields.len() != 3
        || p.fields.get("min-active-members")?.val()? != "1"
        || p.fields.get("monitor")?.val()? != "/Common/http"
    {
        return None;
    }
    let [http, h, tcp, t] = v.fields.get("profiles")?.list()? else {
        return None;
    };
    if [http.word, tcp.word] != ["/Common/http", "/Common/tcp"]
        || !h.group.as_deref()?.is_empty()
        || !t.group.as_deref()?.is_empty()
    {
        return None;
    }
    let [a, first, b, second] = p.fields.get("members")?.list()? else {
        return None;
    };
    let mut endpoints = std::collections::BTreeSet::from([vip]);
    let mut port = None;
    let mut count = 0;
    for (member, body, group) in [(a, first, "10"), (b, second, "5")] {
        let (name, service) = member.word.rsplit_once(':')?;
        let number = service.parse::<u16>().ok()?;
        if number == 0
            || number.to_string() != service
            || port.replace(number).is_some_and(|other| other != number)
        {
            return None;
        }
        let node = state.get(&format!("ltm node {name}"))?;
        let ip = node.fields.get("address")?.val()?;
        if !address(ip, v4) || !endpoints.insert(ip) {
            return None;
        }
        let (options, repeated) = fields(body.group.as_deref()?, "candidate");
        if repeated || options.get("priority-group")?.val()? != group {
            return None;
        }
        count += usize::from(reported(&node.fields, "address")?);
        count += usize::from(reported(&options, "priority-group")?);
    }
    (count == 1).then_some(())
}

pub(crate) fn modeled_admin_flag(state: &Db) -> bool {
    service(state).is_some()
}
