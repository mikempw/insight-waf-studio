use super::*;
const COLUMNS: &[&str] = &[
    "source",
    "source_port",
    "destination",
    "protocol",
    "port",
    "hostname",
    "method",
    "sni",
    "uri",
    "vlan",
    "application",
    "id",
    "expected_pool",
    "expected_virtual",
    "expected_outcome",
];
const MAX_ROWS: usize = 5000;
fn bad(row: usize, msg: &str) -> Value {
    error("suite", row, msg)
}

// Preserve quoted commas, doubled quotes and CRLF. Never skip an invalid case.
fn csv(text: &str) -> Result<Vec<Value>, Value> {
    let mut header = Vec::<String>::new();
    let mut rows = vec![];
    let mut chars = text.chars().peekable();
    let mut field = String::new();
    let mut cells = vec![];
    let (mut quoted, mut closed) = (false, false);
    while let Some(c) = chars.next() {
        let line = if header.is_empty() { 1 } else { rows.len() + 2 };
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"')
                } else {
                    quoted = false;
                    closed = true;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        if closed && !matches!(c, ',' | '\r' | '\n') {
            return Err(bad(line, "Unexpected text after closing CSV quote."));
        }
        match c {
            '"' if field.is_empty() => quoted = true,
            '"' => return Err(bad(line, "Unexpected CSV quote.")),
            ',' | '\r' | '\n' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                let blank = c != ',' && field.is_empty() && cells.is_empty() && !closed;
                closed = false;
                if blank {
                    continue;
                }
                cells.push(field.trim().to_owned());
                field.clear();
                if cells.len() > COLUMNS.len() {
                    return Err(bad(line, "Too many CSV columns."));
                }
                if c == ',' {
                    continue;
                }
                if header.is_empty() {
                    let mut seen = Set::new();
                    for name in &cells {
                        if !COLUMNS.contains(&name.as_str()) || !seen.insert(name) {
                            return Err(bad(1, "Unknown or duplicate CSV column."));
                        }
                    }
                    if !["source", "destination", "port", "protocol"]
                        .iter()
                        .all(|&key| cells.iter().any(|s| s == key))
                    {
                        return Err(bad(
                            1,
                            "CSV needs source, destination, port and protocol columns.",
                        ));
                    }
                    header = std::mem::take(&mut cells);
                    continue;
                }
                if rows.len() >= MAX_ROWS {
                    return Err(bad(
                        line,
                        "A regression suite can contain up to 5000 cases.",
                    ));
                }
                if cells.len() != header.len() {
                    return Err(bad(line, "CSV row length does not match the header."));
                }
                let mut obj = json!({});
                for (key, v) in header.iter().zip(cells.drain(..)) {
                    if v.is_empty() {
                        continue;
                    }
                    obj[key] = if key == "port" || key == "source_port" {
                        if !v.bytes().all(|c| c.is_ascii_digit()) {
                            return Err(bad(line, "Expected a numeric port."));
                        }
                        json!(v.parse::<u16>().map_err(|_| bad(line, "Invalid port."))?)
                    } else {
                        Value::String(v)
                    };
                }
                rows.push(obj);
            }
            _ => field.push(c),
        }
    }
    if quoted {
        return Err(bad(rows.len() + 2, "Unclosed CSV quote."));
    }
    Ok(rows)
}
fn item(doc: &mut Value, key: &str, row: usize) -> Result<String, Value> {
    match doc.as_object_mut().and_then(|d| d.remove(key)) {
        Some(Value::String(s)) if !s.chars().any(char::is_control) => Ok(s.trim().to_owned()),
        None => Ok(String::new()),
        _ => Err(bad(
            row,
            "Case labels and expectations must be plain strings.",
        )),
    }
}
pub(in crate::flow) fn parse(raw: &str) -> Result<Suite, Value> {
    if raw.len() > SUITE_LIMIT || raw.contains('\0') {
        return Err(bad(
            0,
            "Supply UTF-8 CSV or JSON up to 8 MiB without NUL characters.",
        ));
    }
    let raw = raw.trim_start_matches('\u{feff}').trim();
    let json = raw.starts_with(['[', '{']);
    let docs = if json {
        match serde_json::from_str::<unique::Unique>(raw)
            .map_err(|e| {
                bad(
                    e.line(),
                    "Invalid suite JSON. Check syntax and duplicate keys.",
                )
            })?
            .0
        {
            Value::Array(v) => v,
            _ => return Err(bad(0, "Supply a JSON array of request objects.")),
        }
    } else {
        csv(&format!("{raw}\n"))?
    };
    if docs.is_empty() || docs.len() > MAX_ROWS {
        return Err(bad(0, "Expected between 1 and 5000 test cases."));
    }
    let mut suite = Vec::with_capacity(docs.len());
    let mut ids = Set::new();
    for (i, mut doc) in docs.into_iter().enumerate() {
        let row = i + if json { 1 } else { 2 };
        if !doc.is_object() {
            return Err(bad(row, "Each test must be an object."));
        }
        let mut id = item(&mut doc, "id", row)?;
        if id.is_empty() {
            id = format!("case-{}", i + 1)
        }
        let mut app = item(&mut doc, "application", row)?;
        if id.len() > 128 || app.len() > 256 || !ids.insert(id.clone()) {
            return Err(bad(
                row,
                "Use unique IDs up to 128 bytes and application labels up to 256 bytes.",
            ));
        }
        let mut expected = json!({});
        for (field, key) in [
            ("expected_pool", "pool"),
            ("expected_virtual", "virtual"),
            ("expected_outcome", "outcome"),
        ] {
            let name = item(&mut doc, field, row)?;
            if name.is_empty() {
                continue;
            }
            if key == "outcome" {
                if !matches!(
                    name.as_str(),
                    "POOL"
                        | "AFM_DROP"
                        | "AFM_REJECT"
                        | "REJECT"
                        | "NO_MATCH"
                        | "DISABLED"
                        | "EMPTY_POOL"
                        | "NO_CANDIDATES"
                        | "NO_POOL"
                ) {
                    return Err(bad(
                        row,
                        "Unsupported expected_outcome. Check the example or README.",
                    ));
                }
            } else if !checks::absolute(&name) {
                return Err(bad(
                    row,
                    "Expected object names must use /Partition/name paths.",
                ));
            }
            expected[key] = json!(name);
        }
        if expected["outcome"] == "NO_MATCH" && expected["virtual"].is_string()
            || expected["pool"].is_string()
                && !matches!(
                    expected["outcome"].as_str(),
                    None | Some("POOL" | "EMPTY_POOL" | "NO_CANDIDATES")
                )
        {
            return Err(bad(
                row,
                "Expected outcome conflicts with the expected pool or virtual.",
            ));
        }
        let q = Request::parse(&doc.to_string()).map_err(|msg| bad(row, msg))?;
        if app.is_empty() {
            app = if !q.hostname.is_empty() {
                q.hostname.to_ascii_lowercase()
            } else {
                format!("{}%{} / {} {}", q.dst, q.rd, q.protocol, q.port)
            };
        }
        suite.push(Case {
            id,
            app,
            q,
            expected,
        });
    }
    Ok(Suite(suite))
}
