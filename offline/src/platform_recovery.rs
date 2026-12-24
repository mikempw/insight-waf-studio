//! RC.46/47 singleton changes are edits. The first listing must be explicit.
//! Absence of an object does not imply its default value.
use crate::parser::{Db, Obj, Tok};

#[derive(Clone, Copy, Debug)]
pub(crate) enum Transition {
    Ntp,
    Schedule,
    Analytics,
}

const ANALYTICS: &str = "analytics global-settings";
const NTP: &str = "sys ntp";
const SCHEDULE: &str = "sys url-db download-schedule urldb";

fn body<'a>(o: &'a Obj) -> Option<&'a [Tok<'a>]> {
    if o.repeated || o.fields.len() != 1 {
        return None;
    }
    Some(&o.fields.get("<body>")?.args)
}

fn server(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
        && s.rsplit('.')
            .next()
            .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|c| c.is_ascii_lowercase()))
}

pub(crate) fn identify(key: &str, next: &Obj, base: &Db) -> Option<Transition> {
    let old = base.get(key)?;
    if old.source != "baseline" || next.source != "candidate" {
        return None;
    }
    let apm = base.contains_key("sys provision apm");
    let transition = match (key, body(old)?, body(next)?) {
        (NTP, [k, v], [field, list])
            if k.word == "servers"
                && v.word == "none"
                && field.word == "servers"
                && matches!(list.group.as_deref(),Some([host]) if server(host.word) && (!apm || host.word == "time.example.invalid")) =>
        {
            Transition::Ntp
        }
        (SCHEDULE, [k, v], [field, value])
            if k.word == "status"
                && v.word == "true"
                && field.word == "status"
                && value.word == "false" =>
        {
            Transition::Schedule
        }
        // RC.47 tested this single documentation-address destination and
        // exact reverse modify command after confirming BOTH an existing
        // stanza and these effective fields. Neither omission nor an empty
        // stanza by itself establishes the previous values.
        (ANALYTICS, before, [protocol, tcp, addresses, list, port, number])
            if before.iter().map(|t| t.word).eq([
                "offbox-protocol",
                "none",
                "offbox-tcp-addresses",
                "none",
                "offbox-tcp-port",
                "0",
            ]) && protocol.word == "offbox-protocol"
                && tcp.word == "tcp"
                && addresses.word == "offbox-tcp-addresses"
                && matches!(list.group.as_deref(), Some([host]) if host.word == "192.0.2.18")
                && port.word == "offbox-tcp-port"
                && number.word == "514" =>
        {
            Transition::Analytics
        }
        _ => return None,
    };
    // Match the isolated lab context. Never infer another provisioning set or
    // allow a change to establish its own prerequisites.
    if apm == base.contains_key("sys provision asm") || !base.contains_key("sys provision ltm") {
        return None;
    }
    for (name, obj) in base {
        if obj.source != "baseline" {
            return None;
        }
        match name.as_str() {
            s if s == key => (),
            "sys global-settings" => (),
            "sys provision asm"
            | "sys provision apm"
            | "sys provision ltm"
            | "sys provision urldb" => {
                if (name == "sys provision urldb"
                    && (apm || !matches!(transition, Transition::Schedule)))
                    || !matches!(body(obj)?,[level,nominal] if level.word=="level" && nominal.word=="nominal")
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(transition)
}

impl Transition {
    pub(crate) fn inverse(self) -> &'static str {
        match self {
            Self::Analytics => "modify analytics global-settings offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0\n",
            Self::Ntp => "modify sys ntp servers none\n",
            Self::Schedule => "modify sys url-db download-schedule urldb status true\n",
        }
    }

    pub(crate) fn scope(self) -> &'static str {
        match self {
            Self::Analytics=>"Offline rehearsal of explicit analytics fields only. Confirm the stanza already exists and read back all three effective settings. Log delivery and first use are unverified.",
            Self::Ntp=>"Offline NTP setting and restoration only. Verify server reachability and time synchronization separately.",
            Self::Schedule=>"Offline URL database schedule and restoration only. A VE reported ModuleNotLicensed. Confirm licensing and actual downloads separately.",
        }
    }
}

// Only the rollback parser can call this. Take the restored fields from the
// supplied command, then let the usual independent model comparison decide.
pub(crate) fn restore<'a>(state: &mut Db<'a>, words: &[Tok<'a>]) -> Option<(String, Obj<'a>)> {
    for key in [NTP, SCHEDULE, ANALYTICS] {
        let Some(current) = state.get(key) else {
            continue;
        };
        let Some(transition) = current.platform_change else {
            continue;
        };
        if current.source != "candidate"
            || !words
                .iter()
                .map(|t| t.word)
                .eq(transition.inverse().split_whitespace())
        {
            return None;
        }
        let mut restored = current.clone();
        restored.source = "rollback";
        let f = restored.fields.get_mut("<body>")?;
        f.source = "rollback";
        let fields = match transition {
            Transition::Analytics => 6,
            Transition::Ntp | Transition::Schedule => 2,
        };
        f.args = words[words.len() - fields..].to_vec();
        let before = state.insert(key.to_owned(), restored)?;
        return Some((key.to_owned(), before));
    }
    None
}
