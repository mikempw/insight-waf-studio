//! Administrative eligibility for new connections. Runtime monitor flags
//! are never turned into configuration changes or health assertions.
use super::*;

#[derive(Default)]
pub(super) struct Availability<'a> {
    rows: Vec<Row<'a>>,
    explicit: bool,
}
struct Row<'a> {
    member: &'a str,
    node: Flags<'a>,
    local: Flags<'a>,
}
#[derive(Default)]
struct Flags<'a> {
    session: Option<&'a str>,
    state: Option<&'a str>,
}
impl<'a> Flags<'a> {
    fn read(f: &Fields<'a>, ambiguous: bool) -> Self {
        let get = |key: &str| {
            let raw = f.get(key)?;
            Some(match (key, raw.val()) {
                (
                    "session",
                    Some(
                        word @ ("user-disabled" | "user-enabled" | "monitor-enabled"
                        | "monitor-disabled"),
                    ),
                ) if !ambiguous => word,
                (
                    "state",
                    Some(
                        word @ ("user-down" | "user-up" | "up" | "down" | "checking" | "unchecked"),
                    ),
                ) if !ambiguous => word,
                _ => "UNKNOWN",
            })
        };
        Self {
            session: get("session"),
            state: get("state"),
        }
    }
    fn present(&self) -> bool {
        self.session.is_some() || self.state.is_some()
    }
    fn off(&self) -> bool {
        self.session == Some("user-disabled") || self.state == Some("user-down")
    }
    fn runtime(&self) -> bool {
        matches!(self.session, Some("monitor-enabled" | "monitor-disabled"))
            || matches!(self.state, Some("up" | "down" | "checking" | "unchecked"))
    }
}

impl<'a> Availability<'a> {
    pub(super) fn add(
        &mut self,
        member: &'a str,
        opts: &Fields<'a>,
        dup: bool,
        parent: Option<&Obj<'a>>,
    ) {
        let node = parent
            .map(|o| Flags::read(&o.fields, o.repeated))
            .unwrap_or_default();
        let local = Flags::read(opts, dup);
        self.explicit |= node.present() || local.present();
        self.rows.push(Row {
            member,
            node,
            local,
        });
    }
    pub(super) fn attach(self, r: &mut Value) {
        if !self.explicit {
            return;
        }
        let complete = r["member_count"] == self.rows.len() && self.rows.len() <= 128;
        let known = complete
            && matches!(
                r["priority"]["status"].as_str(),
                Some("MODELED" | "DISABLED")
            );
        let mut runtime = false;
        let mut rows = vec![];
        if complete {
            for Row {
                member,
                node,
                local,
            } in self.rows
            {
                runtime |= node.runtime() || local.runtime();
                let disabled_by = match (node.off(), local.off()) {
                    (true, true) => Some("BOTH"),
                    (true, false) => Some("NODE"),
                    (false, true) => Some("MEMBER"),
                    (false, false) => None,
                };
                let candidate = if disabled_by.is_some() {
                    Some(false)
                } else {
                    known.then_some(true)
                };
                rows.push(
                    json!({"member":member,"node_session":node.session,"node_state":node.state,
                        "member_session":local.session,"member_state":local.state,
                        "candidate":candidate,"disabled_by":disabled_by}),
                );
            }
        }
        let reason = if !known {
            "Review incomplete, ambiguous or monitor-controlled settings. Candidate eligibility cannot be established for the entire pool."
        } else if runtime {
            "Monitor readback is not a live health check. Confirm current availability and never replay monitor-owned flags as an undo."
        } else {
            "An administrative disable or user-down on either the node or member excludes the member from new candidates. Existing connections, persistence and live health require separate checks."
        };
        r["availability"] = json!({"status":if known{"CONFIGURED"}else{"UNRESOLVED"},"members":rows,"reason":reason,
      "health_verified":false,"traffic_verified":false,"native_verified":false});
    }
}
