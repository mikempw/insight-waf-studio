// Read stanza boundaries without interpreting Tcl or evaluating values.
use std::collections::BTreeMap;
#[derive(Clone, Debug)]
pub struct Tok<'a> {
    pub word: &'a str,
    pub line: usize,
    pub group: Option<Vec<Tok<'a>>>,
}
impl PartialEq for Tok<'_> {
    fn eq(&self, o: &Self) -> bool {
        self.word == o.word && self.group == o.group
    }
}
pub type Fields<'a> = BTreeMap<&'a str, Field<'a>>;
// Keep raw quorum spelling for syntax validation, even though comparison
// and replay normalize the list of monitor references.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MonitorSyntax {
    Bare,
    Conjunction,
}
#[derive(Clone, Debug)]
pub struct Field<'a> {
    pub line: usize,
    pub source: &'static str,
    pub args: Vec<Tok<'a>>,
    pub(crate) monitor_syntax: Option<MonitorSyntax>,
}
impl PartialEq for Field<'_> {
    fn eq(&self, o: &Self) -> bool {
        self.args == o.args && self.monitor_syntax == o.monitor_syntax
    }
}
impl<'a> Field<'a> {
    pub fn val(&self) -> Option<&'a str> {
        match self.args.as_slice() {
            [v] if v.group.is_none() => Some(v.word),
            _ => None,
        }
    }
    pub fn list(&self) -> Option<&[Tok<'a>]> {
        match self.args.as_slice() {
            [v] => v.group.as_deref(),
            _ => None,
        }
    }
}
#[derive(Clone, Debug)]
pub struct Obj<'a> {
    pub kind: String,
    pub name: String,
    pub line: usize,
    pub source: &'static str,
    pub fields: Fields<'a>,
    pub repeated: bool,
    // Exact duplicate simple keys only. General parser ambiguity stays on hold.
    pub(crate) duplicate_scalar: Option<&'a str>,
    pub return_only_rule: bool,
    // Whole declaration for literal route recognition. Parsed tokens alone
    // cannot distinguish Tcl comments or command-delimiting newlines.
    pub(crate) rule_stanza: Option<&'a str>,
    // Set only by the bounded AFM create grammar. A similar-looking raw
    // merge or pre-existing declaration does not inherit command evidence.
    pub(crate) afm_created: bool,
    pub(crate) platform_change: Option<crate::platform_recovery::Transition>,
}
pub type Db<'a> = BTreeMap<String, Obj<'a>>;
pub type Error = (usize, &'static str);
struct Lexer<'a> {
    s: &'a str,
    pos: usize,
    line: usize,
    count: usize,
    stanzas: bool,
}
impl<'a> Lexer<'a> {
    fn step(&mut self) {
        if self.s.as_bytes()[self.pos] == b'\n' {
            self.line += 1
        }
        self.pos += 1
    }
    fn read(&mut self, depth: usize) -> Result<Vec<Tok<'a>>, Error> {
        if depth > 96 {
            return Err((self.line, "Nesting limit exceeded."));
        }
        let b = self.s.as_bytes();
        let mut out = vec![];
        let mut header_start = None;
        while self.pos < b.len() {
            let start = self.pos;
            let line = self.line;
            let mut group = None;
            match b[start] {
                c if c.is_ascii_whitespace() => {
                    self.step();
                    continue;
                }
                b'#' if start == 0 || b[start - 1].is_ascii_whitespace() => {
                    while self.pos < b.len() && b[self.pos] != b'\n' {
                        self.step()
                    }
                    continue;
                }
                b'}' => {
                    if depth == 0 {
                        return Err((line, "Unexpected closing brace."));
                    }
                    self.step();
                    return Ok(out);
                }
                b'{' => {
                    self.step();
                    group = Some(self.read(depth + 1)?)
                }
                b'"' => {
                    self.step();
                    loop {
                        if self.pos == b.len() {
                            return Err((line, "Unclosed double quote."));
                        }
                        let ch = b[self.pos];
                        self.step();
                        if ch == b'"' {
                            break;
                        }
                        if ch == b'\\' && self.pos < b.len() {
                            self.step()
                        }
                    }
                }
                _ => {
                    while self.pos < b.len()
                        && !b[self.pos].is_ascii_whitespace()
                        && !matches!(b[self.pos], b'{' | b'}' | b'"')
                    {
                        if b[self.pos] == b'\\' && self.pos + 1 < b.len() {
                            self.step()
                        }
                        self.step()
                    }
                }
            }
            self.count += 1;
            if self.count > 1_500_000 {
                return Err((line, "Token limit exceeded."));
            }
            // Preserve only the outer stanza slice until parse() can inspect it.
            // Nested and TMSH groups retain their usual empty word.
            let word = if group.is_none() {
                if depth == 0 && self.stanzas {
                    header_start.get_or_insert(start);
                }
                &self.s[start..self.pos]
            } else if depth == 0 && self.stanzas {
                let header = header_start.take().unwrap_or(start);
                if (header == 0 || b[header - 1] == b'\n')
                    && (self.pos == b.len() || b[self.pos] == b'\n')
                {
                    &self.s[header..self.pos]
                } else {
                    ""
                }
            } else {
                ""
            };
            out.push(Tok { word, line, group });
        }
        if depth != 0 {
            return Err((self.line, "Missing closing brace."));
        }
        Ok(out)
    }
}
pub fn flag(s: &str) -> bool {
    matches!(
        s,
        "enabled"
            | "disabled"
            | "active"
            | "inactive"
            | "automap"
            | "ip-forward"
            | "l2-forward"
            | "reject"
            | "dhcp-relay"
            | "internal"
            | "vlans-enabled"
            | "vlans-disabled"
    )
}
pub fn fields<'a>(tokens: &[Tok<'a>], source: &'static str) -> (Fields<'a>, bool) {
    let mut f = Fields::new();
    let mut repeated = false;
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        i += 1;
        let start = i;
        if !flag(t.word) && i < tokens.len() {
            if t.word == "monitor" {
                i += 1;
                while i < tokens.len()
                    && (matches!(tokens[i].word, "and" | "or")
                        || matches!(tokens[i - 1].word, "and" | "or")
                        || (tokens[start].word == "min" && i - start < 3))
                {
                    i += 1
                }
            } else if tokens[i].line == t.line || tokens[i].group.is_some() {
                i += 1
            }
        }
        let mut args = tokens[start..i].to_vec();
        let mut monitor_syntax = (t.word == "monitor" && args.len() == 3
            && args[0].word == "min" && args[2].group.is_some())
            .then_some(MonitorSyntax::Bare);
        if t.word == "monitor"
            && args.len() == 3
            && args[0].word == "min"
            && args[2].word == "of"
            && tokens.get(i).is_some_and(|t| t.group.is_some())
        {
            args[2] = tokens[i].clone();
            i += 1;
            if let Some(group) = &mut args[2].group {
                if group.len() > 1 && group.len() % 2 == 1
                    && group
                        .iter()
                        .enumerate()
                        .all(|(j, t)| (j % 2 == 1) == (t.word == "and"))
                {
                    monitor_syntax = Some(MonitorSyntax::Conjunction);
                    group.retain(|t| t.word != "and")
                }
            }
        }
        let field = Field {
            line: t.line,
            source,
            args,
            monitor_syntax,
        };
        if f.insert(t.word, field).is_some() || t.group.is_some() {
            repeated = true
        }
    }
    (f, repeated)
}
pub fn parse<'a>(s: &'a str, source: &'static str) -> Result<Db<'a>, Error> {
    let s = s.trim_start_matches('\u{feff}');
    if s.contains('\0') {
        return Err((
            1,
            "Binary input is unsupported. Select a text configuration.",
        ));
    }
    let tokens = Lexer {
        s,
        pos: 0,
        line: 1,
        count: 0,
        stanzas: true,
    }
    .read(0)?;
    let mut db = Db::new();
    let mut i = 0;
    while i < tokens.len() {
        let line = tokens[i].line;
        let start = i;
        while i < tokens.len() && tokens[i].group.is_none() {
            if tokens[i].line != line || i - start >= 12 {
                return Err((line,"Expected a stanza header followed by a brace. Use configuration text, not shell commands."));
            }
            i += 1
        }
        if i == tokens.len() || i - start < 2 {
            return Err((line, "Expected a named configuration stanza."));
        }
        let h = &tokens[start..i];
        let body = tokens[i].group.as_deref().unwrap();
        i += 1;
        if matches!(
            h[0].word,
            "create" | "modify" | "delete" | "tmsh" | "load" | "save" | "list"
        ) {
            return Err((line, "Use configuration stanzas instead of tmsh commands."));
        }
        let named = h.len() >= 3;
        let n = h.len() - usize::from(named);
        let kind = h[..n].iter().map(|t| t.word).collect::<Vec<_>>().join(" ");
        let name = if named {
            h[n].word.to_owned()
        } else {
            String::new()
        };
        let key = format!("{kind} {name}").trim_end().to_owned();
        if key.len() > 1024 {
            return Err((line, "Object header exceeds 1024 bytes."));
        }
        let (fields, repeated) = if !crate::extended::structured(&kind) {
            (
                BTreeMap::from([(
                    "<body>",
                    Field {
                        line,
                        source,
                        args: body.to_vec(),
                        monitor_syntax: None,
                    },
                )]),
                false,
            )
        } else {
            fields(body, source)
        };
        // Comparing parsed Tcl tokens loses comments, newlines and command
        // boundaries. Check the complete stanza, including header separators.
        let return_only_rule = kind == "ltm rule"
            && matches!(
                tokens[i - 1].word.strip_prefix("ltm rule ")
                    .and_then(|tail| tail.strip_prefix(name.as_str())),
                Some(" {\n    when HTTP_REQUEST { return }\n}"
                    | " {\n    when HTTP_RESPONSE { return }\n}"
                    | " {\n    when CLIENT_ACCEPTED { return }\n}")
            );
        let obj = Obj {
            duplicate_scalar: if repeated && body.len() <= 48 && body.len() % 2 == 0
                && body.iter().all(|t|t.group.is_none())
                && fields.values().all(|f|f.val().is_some())
                && fields.len()+1==body.len()/2 {
                let mut seen = std::collections::BTreeSet::new();
                body.chunks_exact(2).map(|pair|pair[0].word)
                    .find(|&name|fields.contains_key(name)&&!seen.insert(name))
            } else {None},
            return_only_rule,
            rule_stanza: (kind == "ltm rule").then_some(tokens[i - 1].word),
            afm_created: false,
            platform_change: None,
            kind,
            name,
            line,
            source,
            fields,
            repeated,
        };
        if db.insert(key, obj).is_some() {
            return Err((
                line,
                "Repeated object header in one file. Consolidate the definitions.",
            ));
        }
    }
    Ok(db)
}

pub fn command_tokens(s: &str, line: usize) -> Result<Vec<Tok<'_>>, Error> {
    Lexer {
        s,
        pos: 0,
        line,
        count: 0,
        stanzas: false,
    }
    .read(0)
}
