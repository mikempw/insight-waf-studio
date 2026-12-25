use super::*;
// Only recognize single, literal HTTP path predicates in first-match rules.
// Ambiguous predicates and Tcl substitutions must never prove shadowing.
fn path_predicate(t: &[Tok]) -> Option<(&'static str, String, bool)> {
    let mut iter = pairs(t);
    let body = iter.next()?.1?;
    if iter.next().is_some() {
        return None;
    }
    let mut flags = Set::new();
    let mut value = None;
    for t in body {
        if let Some(xs) = &t.group {
            if xs.len() != 1 || value.is_some() {
                return None;
            }
            let s = xs[0].word.trim_matches('"');
            if !s.starts_with('/') || s.len() > 512 || s.contains(['$', '[', '\\']) {
                return None;
            }
            value = Some(s.to_owned())
        } else if !matches!(
            t.word,
            "http-uri"
                | "path"
                | "request"
                | "starts-with"
                | "equals"
                | "case-sensitive"
                | "case-insensitive"
                | "values"
        ) || !flags.insert(t.word)
        {
            return None;
        }
    }
    let sensitive = flags.contains("case-sensitive");
    if !flags.contains("values")
        || !flags.contains("path")
        || !flags.contains("http-uri")
        || flags.contains("starts-with") == flags.contains("equals")
        || sensitive && flags.contains("case-insensitive")
    {
        return None;
    }
    let v = value?;
    Some((
        if flags.contains("starts-with") {
            "prefix"
        } else {
            "equal"
        },
        if sensitive { v } else { v.to_ascii_lowercase() },
        sensitive,
    ))
}
impl Scan<'_, '_> {
    pub(super) fn shadow(&mut self, i: &Item) {
        if !i.active {
            return;
        }
        let first = matches!(
            val(i.o, "strategy"),
            Some("first-match" | "/Common/first-match")
        );
        let mut order = Map::new();
        let mut certain = true;
        for (n, b) in pairs(list(i.o, "rules")) {
            let (r, dup) = fields(b.unwrap_or_default(), i.o.source);
            if let Some(a) = r.get("actions").and_then(Field::list) {
                let count = pairs(a)
                    .filter(|(_, entry)| {
                        entry.is_some_and(|x| {
                            x.iter().any(|t| t.word == "forward")
                                && x.iter().any(|t| {
                                    matches!(t.word, "select" | "reset" | "reject" | "drop")
                                })
                        })
                    })
                    .count();
                if count > 1 && !(self.out.modeled_merge && matches!(
                    crate::http_routing::route_hazard(self.state, self.release),
                    Some("POLICY_MULTIPLE_FORWARD" | "POLICY_ACTION_INDEX")
                )) {
                    self.policy_warning(
                        i,
                        n.line,
                        "POLICY_MULTIPLE_FORWARD",
                        "Multiple forwarding decisions in one rule. Check the intended action.",
                    )
                }
            }
            if !first {
                continue;
            }
            let Some(id) = r
                .get("ordinal")
                .and_then(Field::val)
                .and_then(|v| v.parse::<u32>().ok())
            else {
                certain = false;
                continue;
            };
            if dup || order.insert(id, (n.line, r)).is_some() {
                certain = false
            }
        }
        if !certain || !first {
            return;
        }
        let mut all = None;
        let mut prefix = Map::new();
        let mut exact = Map::new();
        for (id, (line, r)) in order {
            let predicate = r
                .get("conditions")
                .and_then(Field::list)
                .and_then(path_predicate);
            let mut prior = all;
            if let Some((op, s, case)) = predicate {
                let group = prefix.entry(case).or_insert_with(Map::<String, u32>::new);
                let keys = exact.entry(case).or_insert_with(Map::<String, u32>::new);
                if prior.is_none() {
                    prior = s
                        .char_indices()
                        .map(|(j, _)| j)
                        .chain([s.len()])
                        .find_map(|j| group.get(&s[..j]).copied())
                }
                if op == "prefix" {
                    group.entry(s).or_insert(id);
                } else {
                    if prior.is_none() {
                        prior = keys.get(&s).copied()
                    }
                    keys.entry(s).or_insert(id);
                }
            } else if !r.contains_key("conditions")
                && r.get("actions")
                    .and_then(Field::list)
                    .is_some_and(|v| !v.is_empty())
            {
                all.get_or_insert(id);
            }
            if let Some(old) = prior {
                if self.out.modeled_merge
                    && (crate::http_routing::route_hazard(self.state, self.release) == Some("POLICY_SHADOW")
                        || crate::asm_recovery::guard_risk(self.state, self.release)
                            .is_some_and(|r| r.0 == "POLICY_SHADOW"))
                {
                    continue;
                }
                self.policy_warning(i,line,"POLICY_SHADOW",&format!("First-match rule at ordinal {id} appears covered by earlier ordinal {old}. Review order and conditions."))
            }
        }
    }
    fn policy_warning(&mut self, i: &Item, line: usize, code: &str, msg: &str) {
        self.out.issue(
            i.key,
            i.o.fields.get("rules").map_or(i.o.source, |f| f.source),
            line,
            code,
            msg,
            false,
        )
    }
    // Inspect a straight-line segment at a time. Treat nested blocks independently.
    pub(super) fn http_commands(&mut self, i: &Item, body: &[Tok]) {
        if !i.active {
            return;
        }
        let mut sent = false;
        let mut collect = false;
        let mut start = true;
        let mut line = 0;
        for t in body {
            let w = t.word.trim_end_matches(';');
            if start || t.line != line {
                let issue = match w {
                    "HTTP::respond" | "HTTP::redirect" if sent => Some((
                        "IRULE_SECOND_RESPONSE",
                        "A second response may execute after an earlier response in this block.",
                    )),
                    "HTTP::respond" | "HTTP::redirect" => {
                        sent = true;
                        None
                    }
                    "HTTP::collect" if sent => Some((
                        "IRULE_LATE_COLLECT",
                        "Collection follows a response in the same block.",
                    )),
                    "HTTP::collect" if collect => Some((
                        "IRULE_REPEAT_COLLECT",
                        "Repeated collection in one block can supersede an earlier request.",
                    )),
                    "HTTP::collect" => {
                        collect = true;
                        None
                    }
                    "HTTP::release" => {
                        collect = false;
                        None
                    }
                    "HTTP::header" if sent => Some((
                        "IRULE_LATE_HEADER",
                        "A header command follows a response in the same block.",
                    )),
                    "return" | "exit" | "break" | "continue" => {
                        sent = false;
                        collect = false;
                        None
                    }
                    "eval" | "uplevel" => Some((
                        "IRULE_INDIRECT",
                        "Dynamic Tcl evaluation prevents static control-flow analysis.",
                    )),
                    _ => None,
                };
                if let Some((code, msg)) = issue {
                    self.out.issue(i.key, i.o.source, t.line, code, msg, false)
                }
            }
            line = t.line;
            start = t.word.ends_with(';');
        }
    }
}
