//! A redundant nominal SSLO request can be left out of a new draft.
//! Never derive an inverse for a provisioning transition.
use crate::{conflicting_platform_header, risk, Db, Obj};
use serde_json::{json, Value};

const KEY: &str = "sys provision sslo";

fn nominal(o: &Obj, source: &str) -> bool {
    o.source == source
        && !o.repeated
        && o.fields.get("<body>").is_some_and(|f| {
            matches!(f.args.as_slice(), [k,v] if k.word == "level" && v.word == "nominal"
            && k.group.is_none() && v.group.is_none())
        })
}

// An unchanged fourth provisioning context is relevant only to independent
// create/delete checks. Do not expand the generic modeled lab or infer any
// additional visible modules. SSLO must never be a proposed operation here.
pub(super) fn detached_lab(state: &Db) -> bool {
    (5..=7).contains(&state.len())
        && state.get(KEY).is_some_and(|o| nominal(o, "baseline"))
        && state.get("sys provision ltm").is_some_and(|o| nominal(o, "baseline"))
        && ["sys provision asm","sys provision apm"].iter()
            .any(|k| state.get(*k).is_some_and(|o| nominal(o, "baseline")))
        && state.get("sys global-settings").is_some_and(|o| {
            o.source == "baseline" && o.fields.get("<body>").is_some_and(|f| {
                matches!(f.args.as_slice(),[k,v] if k.word=="hostname" && v.word=="lab.example.invalid"
                    && k.group.is_none() && v.group.is_none())
            })
        })
        && state.values().filter(|o| o.source=="baseline").count()==4
        && state.values().all(|o| !o.repeated && (o.source=="baseline"
            || o.source=="candidate" && !matches!(o.kind.as_str(),"sys provision"|"sys global-settings")))
}

pub(super) fn omission(base: &Db, state: &Db, original: &str, proposal: &str) -> Option<Value> {
    let request = state.get(KEY)?;
    if !nominal(base.get(KEY)?, "baseline")
        || !nominal(request, "candidate")
        || state.len() <= base.len()
        || state.iter().any(|(k, o)| {
            o.source == "candidate"
                && k != KEY
                && (o.kind == "sys provision" || base.contains_key(k) || o.repeated)
        })
        || [original, proposal]
            .iter()
            .any(|s| conflicting_platform_header(s, "17.5.1.6").is_some())
    {
        return None;
    }

    // The parser locates the top-level header. Remove only complete lines,
    // with no Tcl, comments, neighboring declarations or unmatched tokens.
    let line = request.line;
    let start = proposal
        .split_inclusive('\n')
        .take(line - 1)
        .map(str::len)
        .sum::<usize>();
    let tail = proposal.get(start..)?;
    let close = tail.find('}')?;
    let end = tail[close..]
        .find('\n')
        .map_or(tail.len(), |n| close + n + 1);
    let stanza = &tail[..end];
    if !stanza.split_ascii_whitespace().eq([
        "sys",
        "provision",
        "sslo",
        "{",
        "level",
        "nominal",
        "}",
    ]) {
        return None;
    }
    let remainder = [&proposal[..start], &tail[end..]].concat();
    Some(json!({"line":line,"end_line":line+stanza.lines().count()-1,
        "proposal_sha256":risk::sha(&remainder)}))
}
