use crate::{secure::Secret, util::*};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
fn headers(raw: &[u8]) -> Result<Value> {
    ensure!(
        raw.len() <= 16384 && !raw.windows(3).any(|x| x == b"\n\t "),
        "Header limit"
    );
    let text = std::str::from_utf8(raw)?;
    let mut out = vec![];
    for line in text.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        ensure!(!line.starts_with([' ', '\t']), "Folded headers unsupported");
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("Bad header"))?;
        ensure!(
            !k.is_empty()
                && k.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                && !k.to_ascii_lowercase().starts_with("x-insight-")
                && !v.contains(['\r', '\n']),
            "Invalid header"
        );
        out.push(json!([k, v.trim_matches([' ', '\t'])]));
    }
    Ok(json!(out))
}
pub fn parse(r: &Value, mapping: &Value) -> Result<Secret> {
    let raw = dec(s(r, "request_b64")?)?;
    let raw = std::str::from_utf8(&raw)?;
    let (line, rest) = raw
        .split_once("\r\n")
        .ok_or_else(|| anyhow::anyhow!("Request line absent"))?;
    let parts: Vec<_> = line.split(' ').collect();
    ensure!(
        parts.len() == 3
            && ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].contains(&parts[0])
            && ["HTTP/1.0", "HTTP/1.1"].contains(&parts[2]),
        "Unsupported method/version"
    );
    let path = parts[1];
    ensure!(
        path.starts_with('/')
            && !path.starts_with("//")
            && path.bytes().all(|b| (33..127).contains(&b)),
        "Invalid target"
    );
    ensure!(
        crate::uri_filter::matches(mapping, path)?,
        "URI outside capture filter"
    );
    let hs = Secret(headers(rest.as_bytes())?);
    let h = hs.as_array().unwrap();
    let hosts: Vec<_> = h
        .iter()
        .filter(|v| v[0].as_str().unwrap().eq_ignore_ascii_case("host"))
        .collect();
    ensure!(hosts.len() == 1, "Ambiguous host");
    let route = format!(
        "{}|{}",
        hosts[0][1].as_str().unwrap().to_lowercase(),
        path.split('?').next().unwrap()
    );
    ensure!(
        mapping["allow"]
            .as_array()
            .is_some_and(|a| a.contains(&json!(route))),
        "Route not allowed"
    );
    let body = dec(s(r, "body_b64")?)?;
    let resp = dec(s(r, "response_b64")?)?;
    ensure!(body.len() <= 65536 && resp.len() <= 65536, "Body limit");
    let lengths: Vec<_> = h
        .iter()
        .filter(|v| {
            v[0].as_str()
                .unwrap()
                .eq_ignore_ascii_case("content-length")
        })
        .collect();
    ensure!(lengths.len() <= 1, "Duplicate length");
    if let Some(l) = lengths.first() {
        ensure!(
            l[1].as_str().unwrap().parse::<usize>()? == body.len(),
            "Length mismatch"
        );
    } else {
        ensure!(body.is_empty(), "Unframed body");
    }
    ensure!(
        !h.iter().any(|v| ["transfer-encoding", "expect", "upgrade"]
            .contains(&v[0].as_str().unwrap().to_lowercase().as_str())),
        "Unsupported framing"
    );
    let rh = headers(&dec(s(r, "response_headers_b64")?)?)?;
    let pool = dec(r["pool_b64"].as_str().unwrap_or(""))?;
    let pool = std::str::from_utf8(&pool)?;
    let backend = mapping["pools"][pool].as_str();
    ensure!(
        ["allow", "block", "unknown"].contains(&s(r, "decision")?),
        "Unknown decision"
    );
    ensure!(
        backend.is_some() || r["decision"] == "block",
        "Unmapped pool"
    );
    ensure!(
        r["status"]
            .as_u64()
            .is_some_and(|s| (200..=599).contains(&s)),
        "Invalid status"
    );
    Ok(Secret(
        json!({"method":parts[0],"path":path,"headers":hs.0,"body":enc(&body),"response":{"status":r["status"],"headers":rh,"body":enc(&resp)},"expect":if r["decision"]=="block"{"block"}else{"allow"},"backend":backend.unwrap_or("app"),"tags":mapping["route_tags"][path.split('?').next().unwrap()].as_array().cloned().unwrap_or_default()}),
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn record() -> Value {
        json!({"request_b64":enc(b"POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 2\r\n\r\n"),"body_b64":enc(b"{}"),"response_b64":enc(b"ok"),"response_headers_b64":enc(b"Content-Type: text/plain\r\n"),"pool_b64":enc(b"/Common/app"),"decision":"allow","status":200})
    }
    fn map() -> Value {
        json!({"allow":["a.test|/x"],"pools":{"/Common/app":"app"}})
    }
    #[test]
    fn valid_capture() {
        assert_eq!(parse(&record(), &map()).unwrap()["body"], "e30=");
    }
    #[test]
    fn reject_framing() {
        let mut r = record();
        r["body_b64"] = json!(enc(b"more"));
        assert!(parse(&r, &map()).is_err());
    }
    #[test]
    fn reject_route() {
        assert!(parse(&record(), &json!({"allow":[]})).is_err());
    }
    #[test]
    fn receiver_enforces_uri_filter() {
        let mut m = map();
        m["uri_filter"] = json!({"mode":"uri","value":"/x?a=1"});
        assert!(parse(&record(), &m).is_err());
        let mut r = record();
        r["request_b64"] = json!(enc(
            b"POST /x?a=1 HTTP/1.1\r\nHost: a.test\r\nContent-Length: 2\r\n\r\n"
        ));
        assert!(parse(&r, &m).is_ok());
    }
    #[test]
    fn reject_reserved() {
        assert!(headers(b"X-Insight-Key: bad\r\n").is_err());
    }
}
