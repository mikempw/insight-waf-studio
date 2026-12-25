use super::*;
impl Scan<'_, '_> {
    pub(super) fn asm(&mut self, i: &Item) {
        let o = i.o;
        self.supported(
            i,
            &[
                "active",
                "inactive",
                "blocking-mode",
                "encoding",
                "policy-builder",
                "policy-template",
                "policy-type",
                "parent-policy",
            ],
        );
        self.enums(i, &["policy-type"], &["security", "parent"]);
        self.enums(
            i,
            &["blocking-mode", "policy-builder"],
            &["enabled", "disabled"],
        );
        if o.fields.contains_key("active") && o.fields.contains_key("inactive") {
            self.note(
                i,
                "",
                "ASM_STATE",
                "Policy cannot be both active and inactive.",
                true,
            )
        }
        for name in ["encoding", "policy-template"] {
            if o.fields.contains_key(name) && val(o, name).is_none() {
                self.note(
                    i,
                    name,
                    "ASM_VALUE",
                    "Expected one configuration value.",
                    true,
                )
            }
        }
        if present(val(o, "parent-policy")) {
            self.reference(i, "parent-policy", "asm policy");
            if val(o, "policy-type") == Some("parent") {
                self.note(
                    i,
                    "parent-policy",
                    "ASM_PARENT",
                    "A parent policy cannot itself have a parent.",
                    true,
                )
            }
            let key = format!("asm policy {}", val(o, "parent-policy").unwrap());
            if let Some(parent) = self.state.get(&key) {
                if val(parent, "policy-type") != Some("parent")
                    && (i.active || self.changed.contains(&key))
                {
                    self.emit(
                        i,
                        "parent-policy",
                        "ASM_PARENT_TYPE",
                        "Referenced policy does not declare policy-type parent.",
                        val(parent, "policy-type") == Some("security"),
                    )
                }
            }
        }
        if let Some(before) = self.base.get(i.key) {
            for name in [
                "policy-type",
                "parent-policy",
                "encoding",
                "policy-template",
            ] {
                if o.fields.get(name) != before.fields.get(name) {
                    if matches!(name, "policy-type" | "parent-policy") {
                        self.note(i,name,"ASM_CREATE_ONLY","Policy type and parent assignment are creation-time settings. Check the original policy.",before.fields.contains_key(name)||name=="parent-policy")
                    } else {
                        self.note(i,name,"ASM_RESET","Changing encoding or template on an existing policy can clear its policy data. Review before deployment.",false)
                    }
                }
            }
        }
        if val(o, "blocking-mode") == Some("disabled")
            && self.base.get(i.key).and_then(|o| val(o, "blocking-mode")) == Some("enabled")
        {
            self.note(
                i,
                "blocking-mode",
                "ASM_BLOCKING",
                "Proposed change disables blocking for this policy.",
                false,
            )
        }
    }
    pub(super) fn policy(&mut self, i: &Item) {
        self.shadow(i);
        let o = i.o;

        let mut names = Set::new();
        let mut ordinals = Set::new();
        let check_fallback = self.release == Some([17, 5, 1, 6])
            && list(o, "controls").iter().any(|t| t.word == "asm");
        // Require a complete, newly attached first-match policy. In a partial
        // edit an unobserved default rule may already provide ASM coverage.
        let mut complete_asm = check_fallback
            && o.source == "candidate"
            && !o.repeated
            && !self.base.contains_key(i.key)
            && self.new_attachments.contains(&o.name)
            && val(o, "strategy") == Some("/Common/first-match")
            && list(o, "requires").iter().any(|v| v.word == "http")
            && !o.fields.contains_key("status");
        let mut asm_action = false;
        let held = self.out.modeled_merge
            && crate::asm_recovery::held_binding(o, self.state, self.release);
        let mut has_condition = false;
        let mut fallback = None;
        for (name, rule) in pairs(list(o, "rules")) {
            if self.release == Some([17, 5, 1, 6]) && name.word == "all" {
                self.policy_line(i,name.line,"POLICY_RULE_NAME","The name all is reserved for a set operation. Give the policy rule a specific name.",true);
            }
            if !names.insert(name.word) || name.word.is_empty() || rule.is_none() {
                self.policy_line(
                    i,
                    name.line,
                    "POLICY_RULE",
                    "Expected a unique rule name with a body.",
                    true,
                );
            }
            let (fields, repeated) = fields(rule.unwrap_or_default(), o.source);
            if repeated {
                self.policy_line(
                    i,
                    name.line,
                    "POLICY_REPEAT",
                    "Repeated rule setting. Verify the rule definition.",
                    false,
                );
            }
            if let Some(f) = fields.get("ordinal") {
                if !f
                    .val()
                    .and_then(|v| v.parse::<u32>().ok())
                    .is_some_and(|n| ordinals.insert(n))
                    && !(self.out.modeled_merge
                        && (crate::http_routing::route_hazard(self.state, self.release) == Some("POLICY_ORDINAL")
                            || crate::asm_recovery::guard_risk(self.state, self.release)
                                .is_some_and(|r| r.0 == "POLICY_ORDINAL")))
                {
                    self.policy_line(
                        i,
                        f.line,
                        "POLICY_ORDINAL",
                        "Check nonnumeric or repeated rule ordinals.",
                        false,
                    );
                }
            }
            if check_fallback && fields.contains_key("ordinal") {
                let actions = fields.get("actions").and_then(Field::list).unwrap_or_default();
                complete_asm &= !repeated && !actions.is_empty() && pairs(actions).all(|(_, b)| b.is_some());
                if fields.contains_key("conditions") {
                    let conditions = fields.get("conditions").and_then(Field::list).unwrap_or_default();
                    complete_asm &= !conditions.is_empty() && pairs(conditions).all(|(_, b)| {
                        b.is_some_and(|body| {
                            let Some((field, terms)) = body.split_first() else { return false };
                            let Some((values, flags)) = terms.split_last() else { return false };
                            matches!(field.word, "http-uri" | "http-host" | "http-method")
                                && flags.last().is_some_and(|v| v.word == "values")
                                && values.group.as_ref().is_some_and(|items| !items.is_empty())
                                && flags.iter().all(|v| matches!(v.word, "all" | "request"
                                    | "equals" | "starts-with" | "case-sensitive" | "case-insensitive"
                                    | "not" | "values") || matches!((field.word, v.word),
                                        ("http-uri", "path") | ("http-host", "host")))
                        })
                    });
                    has_condition = true;
                } else {
                    let actions = fields.get("actions").and_then(Field::list).unwrap_or_default();
                    let selects_asm = pairs(actions).any(|(_, b)| {
                        b.is_some_and(|action| action.iter().any(|a| a.word == "asm"))
                    });
                    fallback = Some(fallback == Some(true) || selects_asm);
                }
            }
            for field in ["actions", "conditions"] {
                let entries = fields.get(field).and_then(Field::list).unwrap_or_default();
                if entries.is_empty() && (field == "actions" || fields.contains_key(field)) {
                    self.policy_line(
                        i,
                        name.line,
                        "POLICY_EMPTY",
                        "Check the missing or empty action or condition list.",
                        false,
                    );
                }
                let mut ids = Set::new();
                for (id, entry) in pairs(entries) {
                    let invalid_index = !id.word.parse::<u32>().is_ok_and(|v| ids.insert(v));
                    if entry.is_none_or(|b| b.is_empty())
                        || (invalid_index && !(self.out.modeled_merge && matches!(
                            (field, crate::http_routing::route_hazard(self.state, self.release)),
                            ("actions", Some("POLICY_ACTION_INDEX")) |
                            ("conditions", Some("POLICY_CONDITION_INDEX"))
                        )))
                    {
                        self.policy_line(
                            i,
                            id.line,
                            "POLICY_ENTRY",
                            "Expected a unique numeric entry and nonempty body within this list.",
                            false,
                        );
                    }
                    let entry = entry.unwrap_or_default();
                    if field == "conditions"
                        && entry.iter().enumerate().any(|(j, t)| {
                            t.word == "values"
                                && entry
                                    .get(j + 1)
                                    .and_then(|t| t.group.as_ref())
                                    .is_none_or(|v| v.is_empty())
                        })
                    {
                        self.policy_line(
                            i,
                            id.line,
                            "POLICY_VALUES",
                            "The condition has no explicit value list.",
                            false,
                        );
                    }
                }
            }
            if let Some(actions) = fields.get("actions").and_then(Field::list) {
                for (_, b) in pairs(actions) {
                    let action = b.unwrap_or_default();
                    if action.iter().any(|a| a.word == "asm") {
                        asm_action |= action.first().is_some_and(|t| t.word == "asm")
                            && action.get(1).is_some_and(|t| matches!(t.word, "enable" | "disable"));
                        if self.release == Some([17, 5, 1, 6])
                            && !list(o, "controls").iter().any(|v| v.word == "asm")
                        {
                            self.note(
                                i,
                                "controls",
                                "ASM_CONTROL_REQUIRED",
                                "Include asm in the policy controls for a rule with an ASM action.",
                                false,
                            );
                        }
                        let disabled = action.iter().any(|a| a.word == "disable");
                        if disabled {
                            if held {
                                continue;
                            }
                            self.note(
                                i,
                                "rules",
                                "ASM_DISABLED",
                                "This action disables web security. To protect matching traffic, use asm enable policy with an active security policy.",
                                false,
                            );
                            continue;
                        }
                        if let Some(p) = action.windows(2).find(|w| w[0].word == "policy") {
                            let n = p[1].word.trim_matches('"');
                            self.link(i, "rules", "asm policy", n, p[1].line);
                            let k = format!("asm policy {n}");
                            if let Some(policy) = self.state.get(&k) {
                                if !held && (i.active || self.changed.contains(&k))
                                    && (!policy.fields.contains_key("active")
                                        || val(policy, "policy-type") == Some("parent"))
                                {
                                    self.emit(i,"rules","ASM_ASSOCIATION","This action cannot establish protection with an inactive, unspecified or parent policy. Reference an explicitly active security policy or remove the attachment.",false)
                                }
                            }
                        } else {
                            self.note(
                                i,
                                "rules",
                                "ASM_ACTION",
                                "ASM enable action lacks an explicit policy.",
                                false,
                            )
                        }
                    }
                    if action.iter().any(|a| a.word == "forward") {
                        self.forward_action(i, action);
                    }
                }
            }
        }
        if has_condition && names.len() == ordinals.len() {
            let missing = complete_asm && asm_action;
            match fallback {
                None => self.note(i, "rules", "WAF_MISSING_FALLBACK", "Every ASM rule is conditional. Add an unconditional ASM action for other requests. Both lab VEs rejected conditional-only examples with 0107172c.", missing),
                Some(false) => self.note(i, "rules", "WAF_FALLBACK_ACTION", "The unconditional rule needs an explicit ASM action. A pool action alone was rejected by both lab VEs with 0107172b.", missing),
                Some(true) => (),
            }
        }
        if crate::asm_recovery::routed_binding(o, self.state, self.release)
            && !self.new_attachments.contains(&o.name)
            && !(self.out.modeled_merge && crate::asm_recovery::guard_risk(self.state, self.release)
                .is_some_and(|r| r.0 == "WAF_COVERAGE"))
        {
            self.note(i, "rules", "WAF_COVERAGE", "No new virtual server uses this WAF rule. Verify the policy attachment before relying on protection.", false);
        }
        if (self.changed.contains(i.key) && self.base.contains_key(i.key))
            || (!self.out.modeled_merge
                && crate::http_routing::route_hazard(self.state, self.release).is_some())
            || !(held || crate::asm_recovery::binding(o, self.state, self.release)
                || crate::transaction::forwarding_policy(o, self.state, self.release))
        {
            self.note(i,"rules","LTM_POLICY_SCOPE","Selected action references checked. Conditions, evaluation order and publishing require review.",false)
        }
    }
    fn policy_line(&mut self, i: &Item, line: usize, code: &str, msg: &str, bad: bool) {
        if i.active {
            let src = i.o.fields.get("rules").map_or(i.o.source, |f| f.source);
            self.out.issue(i.key, src, line, code, msg, bad);
        }
    }
    fn forward_action(&mut self, i: &Item, action: &[Tok]) {
        let has = |flag: &str| action.iter().any(|t| t.word == flag);
        if has("nexthop") && !has("vlan") && !has("vlan-id") {
            self.policy_line(
                i,
                action[0].line,
                "POLICY_NEXTHOP",
                "Specify a VLAN or VLAN ID for the next hop.",
                true,
            );
        }
        for (j, t) in action.iter().enumerate() {
            let kind = match t.word {
                "pool" | "fallback-pool" | "clone-pool" => "ltm pool",
                "snatpool" => "ltm snatpool",
                "virtual" => "ltm virtual",
                "vlan" => "net vlan",
                "node" => "ltm node",
                _ => continue,
            };
            let Some(n) = action.get(j + 1).filter(|n| !n.word.is_empty()) else {
                self.policy_line(
                    i,
                    t.line,
                    "POLICY_TARGET",
                    "Missing forwarding target.",
                    true,
                );
                continue;
            };
            if t.word == "node" && traffic::address(n.word).is_some() {
                continue;
            }
            if n.word.contains(['$', '[']) || n.word.starts_with("tcl:") {
                self.policy_line(
                    i,
                    n.line,
                    "POLICY_DYNAMIC",
                    "Check the computed forwarding target.",
                    false,
                );
            } else {
                self.link(i, "rules", kind, n.word, n.line)
            }
        }
    }
    fn rule_line(&mut self, i: &Item, line: usize, code: &str, msg: &str, bad: bool) {
        if i.active {
            self.out.issue(i.key, i.o.source, line, code, msg, bad)
        }
    }
    pub(super) fn irule(&mut self, i: &Item) {
        let body = &i.o.fields["<body>"].args;
        let mut seen = Set::new();
        let mut pos = 0;
        let mut default_priority = 500;
        while pos < body.len() {
            if body[pos].word == "priority" {
                default_priority = body
                    .get(pos + 1)
                    .and_then(|t| t.word.parse::<u32>().ok())
                    .unwrap_or(0);
                if !(1..=1000).contains(&default_priority) {
                    self.rule_line(
                        i,
                        body[pos].line,
                        "IRULE_PRIORITY",
                        "Priority must be between 1 and 1000.",
                        true,
                    )
                }
                pos += 2;
                continue;
            }
            if body[pos].word != "when" {
                pos += 1;
                continue;
            }
            let Some(event) = body.get(pos + 1).filter(|t| t.group.is_none()) else {
                self.rule_line(
                    i,
                    body[pos].line,
                    "IRULE_EVENT",
                    "Missing event name after when.",
                    true,
                );
                break;
            };
            pos += 2;
            let mut priority = default_priority;
            if body.get(pos).is_some_and(|t| t.word == "priority") {
                priority = body
                    .get(pos + 1)
                    .and_then(|t| t.word.parse::<u32>().ok())
                    .unwrap_or(u32::MAX);
                if !(1..=1000).contains(&priority) {
                    self.rule_line(
                        i,
                        body[pos].line,
                        "IRULE_PRIORITY",
                        "Event priority must be an integer from 1 to 1000.",
                        true,
                    )
                }
                pos += 2;
            }
            if !seen.insert((event.word, priority)) {
                self.rule_line(
                    i,
                    event.line,
                    "IRULE_DUPLICATE",
                    "Repeated event with the same priority.",
                    false,
                )
            }
            if body.get(pos).and_then(|t| t.group.as_ref()).is_none() {
                self.rule_line(
                    i,
                    event.line,
                    "IRULE_BODY",
                    "Expected an event body after the event header.",
                    false,
                )
            }
        }
        self.scan_commands(i, body);
        if (self.changed.contains(i.key) && self.base.contains_key(i.key))
            || !(crate::transaction::return_only_rule(i.o, self.release)
                || crate::irule_selection::supported(i.o, self.state, self.release))
        {
            self.note(
                i,
                "",
                "IRULE_STATIC",
                "Static event and literal reference checks only. Tcl was not executed or compiled.",
                false,
            )
        }
    }
    // Profile checks are advisory. Other filters and dynamically selected profiles can change the outcome.
    pub(super) fn rule_profiles(&mut self, i: &Item) {
        let profiles = list(i.o, "profiles");
        for rule in list(i.o, "rules") {
            let key = format!("ltm rule {}", rule.word);
            if !i.active && !self.changed.contains(&key) {
                continue;
            }
            let Some(r) = self.state.get(&key) else {
                continue;
            };
            let mut reported = Set::new();
            for event in r.fields["<body>"]
                .args
                .windows(2)
                .filter(|w| w[0].word == "when")
            {
                let (profile, stock, code) = match event[1].word {
                    "HTTP_REQUEST" | "HTTP_RESPONSE" | "HTTP_REQUEST_DATA"
                    | "HTTP_RESPONSE_DATA" => ("http", "http", "IRULE_HTTP_PROFILE"),
                    "CLIENTSSL_HANDSHAKE" | "CLIENTSSL_CLIENTCERT" | "CLIENTSSL_CLIENTHELLO" => {
                        ("client-ssl", "clientssl", "IRULE_CLIENTSSL_PROFILE")
                    }
                    "SERVERSSL_HANDSHAKE" | "SERVERSSL_SERVERHELLO" => {
                        ("server-ssl", "serverssl", "IRULE_SERVERSSL_PROFILE")
                    }
                    _ => continue,
                };
                if reported.insert(profile)
                    && !pairs(profiles).any(|(p, _)| {
                        p.word == format!("/Common/{stock}")
                            || self
                                .state
                                .contains_key(&format!("ltm profile {profile} {}", p.word))
                    })
                {
                    self.emit(
                        i,
                        "rules",
                        code,
                        &format!(
                            "{key} uses a {} event. No matching {profile} profile was resolved.",
                            event[1].word
                        ),
                        false,
                    );
                }
            }
        }
    }
    fn brackets(&mut self, i: &Item, body: &[Tok]) {
        let mut open = vec![];
        for t in body {
            if t.group.is_some() {
                continue;
            }
            let mut escaped = false;
            for b in t.word.bytes() {
                if escaped {
                    escaped = false;
                    continue;
                }
                match b {
                    92 => escaped = true,
                    b'[' => open.push(t.line),
                    b']' if open.pop().is_none() => {
                        self.out.issue(
                            i.key,
                            i.o.source,
                            t.line,
                            "IRULE_BRACKETS",
                            "Unexpected closing bracket. Review Tcl command substitution.",
                            false,
                        );
                        return;
                    }
                    _ => {}
                }
            }
        }
        if let Some(line) = open.first() {
            self.out.issue(
                i.key,
                i.o.source,
                *line,
                "IRULE_BRACKETS",
                "Possible unclosed command substitution. Check square brackets.",
                false,
            )
        }
    }
    fn scan_commands(&mut self, i: &Item, body: &[Tok]) {
        if i.active {
            self.brackets(i, body)
        }
        // Handle unquoted adjacent commands without interpreting Tcl.
        let split;
        let body = if body
            .iter()
            .any(|t| t.word.trim_end_matches(';').contains(';'))
        {
            let mut tokens = Vec::new();
            for t in body {
                if t.group.is_some() || t.word.contains(['"', '\\']) {
                    tokens.push(t.clone());
                } else {
                    for word in t.word.split_inclusive(';') {
                        tokens.push(Tok {
                            word,
                            line: t.line,
                            group: None,
                        });
                    }
                }
            }
            split = tokens;
            &split[..]
        } else {
            body
        };
        self.http_commands(i, body);
        for (ix, t) in body.iter().enumerate() {
            if let Some(b) = &t.group {
                self.scan_commands(i, b);
                continue;
            }
            let cmd = t.word.trim_start_matches(['[', ';']);
            let literal = |n: &Tok<'_>| -> String {
                let raw = match n.group.as_deref() {
                    Some([v]) => v.word,
                    _ => n.word,
                };
                raw.trim_end_matches([']', ';']).trim_matches('"').into()
            };
            if i.active {
                let word = cmd.trim_end_matches([']', ';']);
                let arg = |n: usize| {
                    body.get(ix + n)
                        .filter(|a| a.line == t.line)
                        .map(|a| a.word.trim_end_matches([']', ';']))
                        .unwrap_or("")
                };
                let limit = match word {
                    "HTTP::has_responded" => Some((
                        [14, 0, 0, 0],
                        "HTTP::has_responded requires TMOS 14.0 or later.",
                    )),
                    "HTTP::uri" | "HTTP::query" if arg(1) == "-normalized" => Some((
                        [12, 1, 0, 0],
                        "Normalized URI and query forms require TMOS 12.1 or later.",
                    )),
                    "HTTP::respond" if arg(2) == "-version" && arg(3) == "auto" => Some((
                        [11, 4, 0, 0],
                        "HTTP::respond -version auto requires TMOS 11.4 or later.",
                    )),
                    "HTTP::respond" if arg(2) == "-version" => Some((
                        [11, 2, 0, 0],
                        "HTTP::respond -version requires TMOS 11.2 or later.",
                    )),
                    _ => None,
                };
                if let Some((min, reason)) = limit {
                    if self.release.is_none_or(|v| v < min) {
                        self.rule_line(
                            i,
                            t.line,
                            if self.release.is_none() {
                                "VERSION_UNKNOWN"
                            } else {
                                "VERSION_IRULE"
                            },
                            reason,
                            false,
                        )
                    }
                }
            }
            if cmd == "class" {
                let args = &body[ix + 1..];
                let name = match args.first().map(|t| t.word) {
                    Some("exists") => args.get(1),
                    Some("lookup") => {
                        // A substituted lookup key may contain whitespace, as in [string tolower $key].
                        let start = if args.get(1).is_some_and(|t| t.word == "-nocase") {
                            2
                        } else {
                            1
                        };
                        let mut nesting = 0i32;
                        args.iter()
                            .enumerate()
                            .skip(start)
                            .take(24)
                            .find_map(|(j, t)| {
                                nesting += t.word.matches('[').count() as i32
                                    - t.word.matches(']').count() as i32;
                                (nesting <= 0).then_some(j)
                            })
                            .and_then(|j| args.get(j + 1))
                    }
                    Some("match") => args
                        .iter()
                        .take(12)
                        .position(|t| {
                            matches!(t.word, "equals" | "starts_with" | "ends_with" | "contains")
                        })
                        .and_then(|j| args.get(j + 1)),
                    _ => None,
                };
                if let Some(n) = name {
                    let name = literal(n);
                    if absolute(&name) && !name.contains(['$', '[']) {
                        let key = format!("ltm data-group external {name}");
                        let kind = if self.state.contains_key(&key) || self.removed.contains(&key) {
                            "ltm data-group external"
                        } else {
                            "ltm data-group internal"
                        };
                        self.link(i, "<body>", kind, &name, n.line)
                    } else {
                        self.rule_line(i,n.line,"IRULE_CLASS","Data group path is relative or computed. Confirm the referenced group.",false)
                    }
                }
                continue;
            }
            // In LB::status pool and LB::reselect pool the next token
            // already supplies the pool command. Record each edge once.
            let mut kind = match cmd {
                "pool" | "active_members" | "members" => "ltm pool",
                "virtual" => "ltm virtual",
                "snatpool" => "ltm snatpool",
                "ASM::enable" => "asm policy",
                "SSL::profile" => "ltm profile client-ssl",
                _ => continue,
            };
            let offset = if matches!(cmd, "active_members" | "members")
                && body.get(ix + 1).is_some_and(|t| t.word == "-list")
            {
                2
            } else {
                1
            };
            let Some(name) = body.get(ix + offset).filter(|n| n.line == t.line) else {
                continue;
            };
            let value = literal(name);
            let n = value.as_str();
            if cmd == "SSL::profile" {
                let server = "ltm profile server-ssl";
                let key = format!("{server} {n}");
                if self.state.contains_key(&key)
                    || self.removed.contains(&key)
                    || builtin(server, n)
                {
                    kind = server
                }
            }
            if n.contains(['$', '[']) {
                self.note(
                    i,
                    "",
                    "IRULE_DYNAMIC",
                    "A computed object reference cannot be resolved offline.",
                    false,
                )
            } else if absolute(n) {
                self.link(i, "<body>", kind, n, name.line)
            } else if i.active && cmd == "pool" {
                self.out.issue(
                    i.key,
                    i.o.source,
                    name.line,
                    "IRULE_RELATIVE",
                    "A relative pool path requires partition context.",
                    false,
                )
            }
        }
    }
}
