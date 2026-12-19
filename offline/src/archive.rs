// Only selected text is copied. No archive path is used for a filesystem write.
use super::*;
pub const MAX: usize = 128 * 1024 * 1024;
type ResultOf<T> = Result<T, &'static str>;
fn text(b: &[u8]) -> ResultOf<&str> {
    let n = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    std::str::from_utf8(&b[..n]).map_err(|_| "Non-UTF-8 tar header.")
}
fn number(b: &[u8]) -> ResultOf<usize> {
    usize::from_str_radix(text(b)?.trim(), 8).map_err(|_| "Unsupported tar number.")
}
fn selected(name: &str) -> Option<(&str, &str)> {
    let p = name.split('/').collect::<Vec<_>>();
    match p.as_slice() {
        ["config", f @ ("bigip.conf" | "bigip_base.conf")] => Some(("Common", *f)),
        ["config", "partitions", part, f @ ("bigip.conf" | "bigip_base.conf")] => Some((*part, *f)),
        _ => None,
    }
}
pub fn import(data: &[u8]) -> ResultOf<Value> {
    if data.len() > MAX || data.len() % 512 != 0 {
        return Err("Expected a complete TAR up to 128 MiB after decompression.");
    }
    let mut offset = 0;
    let mut count = 0;
    let mut files = Map::new();
    let mut total = 0;
    let mut pending = None;
    loop {
        let h = data
            .get(offset..offset + 512)
            .ok_or("Missing end of archive.")?;
        if h.iter().all(|x| *x == 0) {
            if data.len() - offset < 1024
                || data[offset..].iter().any(|x| *x != 0)
                || pending.is_some()
            {
                return Err("Ambiguous end of archive.");
            }
            break;
        }
        count += 1;
        if count > 50000 {
            return Err("Too many archive entries.");
        }
        let sum = h
            .iter()
            .enumerate()
            .map(|(i, c)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    *c as usize
                }
            })
            .sum::<usize>();
        if number(&h[148..156])? != sum {
            return Err("Invalid tar header checksum.");
        }
        let len = number(&h[124..136])?;
        offset += 512;
        if len > data.len() - offset {
            return Err("Truncated archive entry.");
        }
        let content = &data[offset..offset + len];
        offset += len.div_ceil(512) * 512;
        let kind = h[156];
        if kind == b'L' || kind == b'x' {
            if pending.is_some() || len > 16384 {
                return Err("Ambiguous extended header.");
            }
            let mut path = String::new();
            if kind == b'L' {
                path = text(content)?.to_string()
            } else {
                let mut rest = content;
                while !rest.is_empty() {
                    let split = rest
                        .iter()
                        .position(|c| *c == b' ')
                        .ok_or("Invalid PAX entry.")?;
                    let n = text(&rest[..split])?
                        .parse::<usize>()
                        .map_err(|_| "Invalid PAX length.")?;
                    if n <= split + 2 || n > rest.len() || rest[n - 1] != b'\n' {
                        return Err("Invalid PAX header.");
                    }
                    let item = std::str::from_utf8(&rest[split + 1..n - 1])
                        .map_err(|_| "Invalid PAX value.")?;
                    let (k, v) = item.split_once('=').ok_or("Invalid PAX key.")?;
                    match k {
                        "path" if path.is_empty() && !v.is_empty() => path = v.to_owned(),
                        "mtime" | "ctime" | "atime" | "uid" | "gid" | "uname" | "gname"
                        | "linkpath" => {}
                        _ => return Err("Unsupported PAX attribute."),
                    }
                    rest = &rest[n..]
                }
            }
            pending = Some(path);
            continue;
        }
        if !matches!(kind, 0 | b'0' | b'1' | b'2' | b'5') {
            return Err("Unsupported tar entry type.");
        }
        let short = text(&h[..100])?;
        let prefix = if &h[257..263] == b"ustar\0" {
            text(&h[345..500])?
        } else {
            ""
        };
        let full = pending.take().filter(|s| !s.is_empty()).unwrap_or_else(|| {
            if prefix.is_empty() {
                short.to_owned()
            } else {
                format!("{prefix}/{short}")
            }
        });
        let path = full.strip_prefix("./").unwrap_or(&full);
        if kind == b'5' && matches!(path, "" | ".") {
            continue;
        }
        let path = path.trim_end_matches('/');
        if path.len() > 4096
            || path.chars().any(|c| c.is_control() || c == '\\')
            || path.split('/').any(|p| matches!(p, "" | "." | ".."))
        {
            return Err("Unsafe or ambiguous archive path.");
        }
        let Some((partition, file)) = selected(path) else {
            continue;
        };
        if !matches!(kind, 0 | b'0')
            || full.ends_with('/')
            || !checks::absolute(&format!("/{partition}/object"))
        {
            return Err("A selected configuration must be a regular file in a named partition.");
        }
        total += len;
        if total > LIMIT - 4096 || files.len() >= 512 {
            return Err("Selected configuration exceeds the offline limit.");
        }
        let s = std::str::from_utf8(content)
            .map_err(|_| "Expected UTF-8 configuration text.")?
            .trim_start_matches('\u{feff}');
        if s.contains('\0')
            || files
                .insert(path.to_owned(), (partition.to_owned(), file.to_owned(), s))
                .is_some()
        {
            return Err("Duplicate or binary configuration file.");
        }
    }
    if !files.contains_key("config/bigip.conf") {
        return Err("Missing config/bigip.conf. Use a supported unencrypted UCS or tar export.");
    }
    let mut base = String::new();
    let mut net = String::new();
    let mut parts = Set::new();
    let mut inventory = vec![];
    let mut releases = Set::new();
    let mut names = Set::new();
    for (path, (partition, file, s)) in &files {
        let objects =
            parse(s, "baseline").map_err(|_| "A selected configuration could not be parsed.")?;
        for (name, obj) in &objects {
            if !names.insert(name.to_owned()) {
                return Err("Duplicate object across configuration files.");
            }
            if obj.name.starts_with('/')
                && path.starts_with("config/partitions/")
                && !obj.name.starts_with(&format!("/{partition}/"))
            {
                return Err("Object path conflicts with its partition folder.");
            }
        }
        for line in s.lines().take(20) {
            if let Some(v) = line.trim().strip_prefix("#TMSH-VERSION:") {
                releases.insert(v.trim());
            }
        }
        parts.insert(partition);
        inventory.push(
            json!({"path":path,"partition":partition,"objects":objects.len(),"bytes":s.len()}),
        );
        if !objects.is_empty() {
            let dest = if file == "bigip.conf" {
                &mut base
            } else {
                &mut net
            };
            dest.push_str(s);
            dest.push('\n')
        }
    }
    if releases.len() > 1 {
        return Err("Conflicting TMOS headers across exports.");
    }
    if base.is_empty() {
        return Err("No baseline objects found.");
    }
    let r = analyze("inventory", &base, "", &net, "", 0);
    if r["status"] != "LOADED" || r["baseline_objects"].as_u64() != Some(names.len() as u64) {
        return Err("Combined inventory failed validation.");
    }
    Ok(
        json!({"status":"LOADED","files":inventory,"partitions":parts,"objects":names.len(),"base":base,"network":net,"ignored_entries":count-files.len(),"native_verified":false}),
    )
}
