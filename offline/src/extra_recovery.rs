//! Standalone merge declarations with a recorded RC.46 one-object live inverse.
//! The only supported inverse removes the new declaration. No policy attachment,
//! translation behavior, entitlement or module provisioning is simulated.
use crate::{asm_recovery, checks, Db, Obj, Tok};
use std::net::Ipv4Addr;

const ANALYTICS: &str = "ltm profile analytics";
const LSN: &str = "ltm lsn-pool";
const PEM: &str = "pem policy";
const AFM: &str = "security firewall policy";
const FPS: &str = "security anti-fraud profile";
const DOS: &str = "security dos profile";
const LOG: &str = "security log profile";
const CATEGORY: &str = "sys url-db url-category";
const FILTER: &str = "apm url-filter";

pub(crate) fn kind(s: &str) -> bool {
    matches!(s, ANALYTICS | LSN | PEM | AFM | FPS | DOS | LOG | CATEGORY | FILTER)
}

fn nominal(o: &Obj) -> bool {
    o.source=="baseline" && o.fields.get("<body>").is_some_and(|f|
        matches!(f.args.as_slice(),[level,value] if level.word=="level" && value.word=="nominal"))
}

fn provisioned(state: &Db, kind: &str) -> bool {
    // A malformed header can otherwise be indexed as a distinct kind,
    // leaving a conflicting nominal declaration apparently unambiguous.
    if state.values().any(|s| {
        s.kind.starts_with("sys provision ")
            || (s.kind == "sys provision"
                && (s.source != "baseline"
                    || !s.name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                    || !s.name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')))
    }) {
        return false;
    }
    let key = match kind {
        ANALYTICS => "sys provision avr",
        LSN => "sys provision cgnat",
        PEM => "sys provision pem",
        AFM => "sys provision afm",
        FPS => "sys provision fps",
        DOS => "sys provision dos",
        LOG => "sys provision asm",
        CATEGORY => "sys provision urldb",
        // RC.46 could not list this family with ASM/LTM or ASM/LTM/SWG.
        // Only the separate four-module control completed live restoration.
        FILTER => {
            let modules = ["apm", "asm", "ltm", "swg"];
            return modules.iter().all(|m| {
                state.get(&format!("sys provision {m}")).is_some_and(nominal)
            }) && state.values().filter(|s| s.kind == "sys provision").all(|s| {
                modules.contains(&s.name.as_str()) || s.fields.get("<body>").is_some_and(|f| {
                    matches!(f.args.as_slice(), [k, v] if k.word == "level" && v.word == "none")
                })
            });
        }
        _ => return false,
    };
    // Both the ASM-only and specifically provisioned captures recovered these
    // two shared namespaces. An explicit disabled marker still takes priority.
    if let Some(level) = state.get(key) {
        return nominal(level);
    }
    matches!(kind, DOS | CATEGORY) && state.get("sys provision asm").is_some_and(nominal)
}

fn label(s: &str) -> bool {
    s.len() <= 63
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn subnet(members: &Tok) -> bool {
    let Some([prefix]) = members.group.as_deref() else {
        return false;
    };
    let Some(address) = prefix.word.strip_suffix("/28") else {
        return false;
    };
    let Ok(ip) = address.parse::<Ipv4Addr>() else {
        return false;
    };
    let [a, _, _, last] = ip.octets();
    (1..224).contains(&a) && !ip.is_loopback() && !ip.is_link_local() && last & 15 == 0
}

fn shape(kind: &str, body: &[Tok]) -> bool {
    match (kind, body) {
        (ANALYTICS, [k, v]) => k.word == "defaults-from" && v.word == "/Common/analytics",
        (LSN, [k, m]) => k.word == "members" && subnet(m),
        (LSN, [mode, napt, k, m, range, ports, limit, n]) => {
            mode.word == "mode"
                && napt.word == "napt"
                && k.word == "members"
                && subnet(m)
                && range.word == "translation-port-range"
                && ports.word == "4000-5000"
                && limit.word == "client-connection-limit"
                && n.word == "100"
        }
        (PEM, [status, enabled, rules, list]) => {
            let Some([rule, settings]) = list.group.as_deref() else {
                return false;
            };
            status.word == "status"
                && enabled.word == "enabled"
                && rules.word == "rules"
                && label(rule.word)
                && matches!(settings.group.as_deref(),Some([order,n,gate,on])
                    if order.word=="precedence" && n.word=="10" && gate.word=="gate-status" && on.word=="enabled")
        }
        (PEM | AFM | FPS | DOS | LOG | FILTER, [k, v]) => k.word == "description" && label(v.word),
        (CATEGORY, [k, v]) => k.word == "display-name" && label(v.word),
        _ => false,
    }
}

fn alias(token: &str, name: &str) -> bool {
    let s = token.trim_matches('"');
    s == name || name.strip_prefix("/Common/") == Some(s)
}

pub(super) fn references(items: &[Tok], name: &str) -> bool {
    items.iter().any(|t| match &t.group {
        Some(nested) => references(nested, name),
        None => alias(t.word, name),
    })
}

// RC.91 validated and discarded the category on both VEs. Only APM + LTM
// accepted the filter. Require the exact local inventory and the detached
// forms. The separate RC.46 four-module control above is unchanged.
fn apm_visible(o: &Obj, state: &Db) -> bool {
    let field = match (o.kind.as_str(), o.name.as_str()) {
        (CATEGORY, "/Common/qa_category" | "/Common/rc91_category") => "display-name",
        (FILTER, "/Common/qa_filter" | "/Common/rc91_filter") => "description",
        _ => return false,
    };
    o.source == "candidate" && !o.repeated
        && o.fields.get("<body>").is_some_and(|f| {
            matches!(f.args.as_slice(), [key, value] if key.word == field
                && value.word == "qa" && key.group.is_none() && value.group.is_none())
        })
        && state.get("sys provision apm").is_some_and(nominal)
        && state.get("sys global-settings").is_some_and(|g| {
            g.source == "baseline" && g.fields.get("<body>").is_some_and(|f| {
                matches!(f.args.as_slice(), [key, host] if key.word == "hostname"
                    && host.word == "lab.example.invalid")
            })
        })
        && (crate::dns::modeled_lab(state) || crate::sslo::detached_lab(state))
        // The APM VE did not expose the ASM namespace. Even an empty
        // neighboring policy has no matching readback on this inventory.
        && !state.values().any(|other| other.kind == "asm policy")
}

// Check the shape of a neighboring filter without recursively validating
// the graph. Its own coverage and rollback must still pass independently.
pub(crate) fn visible_filter(o: &Obj, state: &Db) -> bool {
    o.kind == FILTER && apm_visible(o, state)
}

pub(crate) fn apm_detached(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    asm_recovery::declaration(o, release) && apm_visible(o, state)
        && crate::isolated_recovery::detached(o, state)
}

pub(crate) fn supported(o: &Obj, state: &Db, release: Option<[u32; 4]>) -> bool {
    if !kind(&o.kind)
        || !asm_recovery::declaration(o, release)
        || !(provisioned(state, &o.kind) || apm_detached(o, state, release))
        || (o.kind == FILTER && !o.name.strip_prefix("/Common/").is_some_and(crate::isolated_recovery::partition))
        || state
            .get("sys provision ltm")
            .is_some_and(|level| !nominal(level))
        || !o
            .fields
            .get("<body>")
            .is_some_and(|f| shape(&o.kind, &f.args))
        || matches!(
            o.name.as_str(),
            "/Common/analytics" | "/Common/dns" | "/Common/dos"
        )
        || checks::stock("ltm profile", &o.name)
    {
        return false;
    }
    // Reject multiple declarations of the same kind up front, including
    // existing pools whose address ranges might overlap the proposed range.
    let prefix = format!("{} ", o.kind);
    if state
        .range(prefix.clone()..)
        .take_while(|(k, _)| k.starts_with(&prefix))
        .nth(1)
        .is_some()
    {
        return false;
    }
    // Detached combinations still require the individual provisioning and
    // shape checks above. No policy attachment or shared pool is inferred.
    if matches!(o.kind.as_str(), DOS | CATEGORY | ANALYTICS | LSN | PEM | FPS | FILTER)
        && crate::isolated_recovery::detached(o, state)
    {
        return true;
    }
    state.values().all(|other| {
        std::ptr::eq(other, o)
            || (other.source != "candidate"
                && !alias(&other.name, &o.name)
                && !(o.kind == ANALYTICS && other.name == "/Common/analytics")
                && !other.fields.values().any(|f| references(&f.args, &o.name)))
    })
}
