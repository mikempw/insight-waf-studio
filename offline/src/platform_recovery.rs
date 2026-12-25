//! RC.46/47 singleton changes are edits. The first listing must be explicit.
//! Absence of an object does not imply its default value.
use crate::parser::{Db, Obj, Tok};

#[derive(Clone, Copy, Debug)]
pub(crate) enum Transition {
    Ntp,
    Schedule,
    ClearNtp,
    EnableSchedule,
    ClearAnalytics,
    // Positions in the fixed reverse command, in the order seen in the
    // supplied baseline. Store no inferred values from the original object.
    Analytics([u8; 3]),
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

// RC.47 confirmed a pre-existing analytics stanza and read back all three
// settings. RC.52 showed that the same effective values with no stanza are
// insufficient. Accept equivalent listing order, never a partial readback.
fn analytics_prior(fields: &[Tok]) -> Option<[u8; 3]> {
    if fields.len() != 6 || fields.iter().any(|t| t.group.is_some()) {
        return None;
    }
    let mut order = [0; 3];
    for (i, pair) in fields.chunks_exact(2).enumerate() {
        let slot = match (pair[0].word, pair[1].word) {
            ("offbox-protocol", "none") => 0,
            ("offbox-tcp-addresses", "none") => 1,
            ("offbox-tcp-port", "0") => 2,
            _ => return None,
        };
        if order[..i].contains(&slot) {
            return None;
        }
        order[i] = slot;
    }
    Some(order)
}

// A supplied snapshot can contain the other readbacks too. Preserve them
// unchanged, without authorizing a second edit or filling in omitted fields.
fn companion(key: &str, o: &Obj) -> bool {
    match (key, body(o)) {
        (NTP, Some([k, v])) => k.word == "servers" && v.word == "none",
        (SCHEDULE, Some([k, v])) => k.word == "status" && v.word == "true",
        (ANALYTICS, Some(fields)) => analytics_prior(fields).is_some(),
        _ => false,
    }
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
        // The recorded forward modify commands also serve as inverses
        // when the populated state is directly present in the input.
        // Limit the reverse direction to the exact values in those commands.
        (NTP, [k, list], [field, value])
            if k.word == "servers"
                && matches!(list.group.as_deref(), Some([host]) if host.word == "time.example.invalid")
                && field.word == "servers"
                && value.word == "none" =>
        {
            Transition::ClearNtp
        }
        (SCHEDULE, [k, v], [field, value])
            if k.word == "status"
                && v.word == "false"
                && field.word == "status"
                && value.word == "true" =>
        {
            Transition::EnableSchedule
        }
        (ANALYTICS, [protocol, tcp, addresses, list, port, number], after)
            if protocol.word == "offbox-protocol"
                && tcp.word == "tcp"
                && addresses.word == "offbox-tcp-addresses"
                && matches!(list.group.as_deref(), Some([host]) if host.word == "192.0.2.18")
                && port.word == "offbox-tcp-port"
                && number.word == "514"
                && analytics_prior(after) == Some([0, 1, 2]) =>
        {
            Transition::ClearAnalytics
        }
        // RC.47 tested this single documentation-address destination and
        // exact reverse modify command after confirming BOTH an existing
        // stanza and these effective fields. Neither omission nor an empty
        // stanza by itself establishes the previous values.
        (ANALYTICS, before, [protocol, tcp, addresses, list, port, number])
            if protocol.word == "offbox-protocol"
                && tcp.word == "tcp"
                && addresses.word == "offbox-tcp-addresses"
                && matches!(list.group.as_deref(), Some([host]) if host.word == "192.0.2.18")
                && port.word == "offbox-tcp-port"
                && number.word == "514" =>
        {
            Transition::Analytics(analytics_prior(before)?)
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
            NTP | SCHEDULE | ANALYTICS if companion(name, obj) => (),
            "sys provision asm"
            | "sys provision apm"
            | "sys provision ltm"
            | "sys provision urldb" => {
                if (name == "sys provision urldb"
                    && (apm
                        || !matches!(
                            transition,
                            Transition::Schedule | Transition::EnableSchedule
                        )))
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

// Recognize only the six individual commands exercised in the paired
// prior-discard trial. Check the original input before shell-style wrappers,
// comments and transaction controls are normalized by the script parser.
pub(crate) fn command_key(input: &str) -> Option<&'static str> {
    let line = input
        .strip_suffix("\r\n")
        .or_else(|| input.strip_suffix('\n'))
        .unwrap_or(input);
    use Transition::*;
    [
        (NTP, Ntp),
        (NTP, ClearNtp),
        (SCHEDULE, Schedule),
        (SCHEDULE, EnableSchedule),
        (ANALYTICS, Analytics([0, 1, 2])),
        (ANALYTICS, ClearAnalytics),
    ]
    .into_iter()
    .find_map(|(key, command)| (line == command.inverse().trim_end()).then_some(key))
}

// Apply the command's tokens, never a value inferred from an absent stanza.
// The same explicit before/after checks as a file merge determine the inverse.
pub(crate) fn stage<'a>(state: &mut Db<'a>, key: &str, words: &[Tok<'a>]) -> Option<Obj<'a>> {
    if state.contains_key("sys provision urldb") {
        return None;
    }
    if let Some(global) = state.get("sys global-settings") {
        if !matches!(body(global)?, [k, v] if k.word == "hostname" && server(v.word)) {
            return None;
        }
    }
    let mut candidate = state.get(key)?.clone();
    let fields = words.get(1 + key.split_ascii_whitespace().count()..)?;
    let f = candidate.fields.get_mut("<body>")?;
    f.args = fields
        .iter()
        .filter(|t| t.word != "replace-all-with")
        .cloned()
        .collect();
    f.source = "candidate";
    f.line = words.first()?.line;
    candidate.source = "candidate";
    candidate.line = f.line;
    candidate.platform_change = Some(identify(key, &candidate, state)?);
    state.insert(key.to_owned(), candidate)
}

impl Transition {
    pub(crate) fn inverse(self) -> &'static str {
        match self {
            Self::ClearNtp => "modify sys ntp servers replace-all-with { time.example.invalid }\n",
            Self::EnableSchedule => "modify sys url-db download-schedule urldb status false\n",
            Self::ClearAnalytics => "modify analytics global-settings offbox-protocol tcp offbox-tcp-addresses replace-all-with { 192.0.2.18 } offbox-tcp-port 514\n",
            Self::Analytics(_) => "modify analytics global-settings offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0\n",
            Self::Ntp => "modify sys ntp servers none\n",
            Self::Schedule => "modify sys url-db download-schedule urldb status true\n",
        }
    }

    pub(crate) fn scope(self) -> &'static str {
        match self {
            Self::Analytics(_) | Self::ClearAnalytics=>"Offline rehearsal of explicit analytics fields only. Confirm the stanza already exists and read back all three effective settings. Log delivery and first use are unverified.",
            Self::Ntp | Self::ClearNtp=>"Offline NTP setting and restoration only. Verify server reachability and time synchronization separately.",
            Self::Schedule | Self::EnableSchedule=>"Offline URL database schedule and restoration only. A VE reported ModuleNotLicensed. Confirm licensing and actual downloads separately.",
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
            // Compare list members and nesting as well as scalar tokens.
            || words != crate::parser::command_tokens(transition.inverse(), 1).ok()?
        {
            return None;
        }
        let mut restored = current.clone();
        restored.source = "rollback";
        let f = restored.fields.get_mut("<body>")?;
        f.source = "rollback";
        f.args = match transition {
            Transition::Analytics(order) => {
                // Only the canonical TMSH inverse is accepted above. Reorder
                // its own key/value pairs for the exact object comparison.
                let args = &words[words.len() - 6..];
                let mut reordered = Vec::with_capacity(6);
                for slot in order {
                    let i = usize::from(slot) * 2;
                    reordered.extend_from_slice(args.get(i..i + 2)?);
                }
                reordered
            }
            Transition::ClearNtp | Transition::ClearAnalytics => {
                // Derive the restored stanza from the supplied modify command.
                // Only the TMSH list operator is absent from stanza syntax.
                words[3..]
                    .iter()
                    .filter(|t| t.word != "replace-all-with")
                    .cloned()
                    .collect()
            }
            Transition::Ntp | Transition::Schedule | Transition::EnableSchedule => {
                words[words.len() - 2..].to_vec()
            }
        };
        let before = state.insert(key.to_owned(), restored)?;
        return Some((key.to_owned(), before));
    }
    None
}
