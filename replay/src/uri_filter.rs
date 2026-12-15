//! Optional additional restriction; never broadens the host/path allowlist.
use anyhow::{ensure, Result};
use serde_json::Value;
pub fn settings(capture: &Value) -> Result<(&str, &str)> {
    let f = &capture["uri_filter"];
    if f.is_null() {
        return Ok(("off", ""));
    }
    let mode = f["mode"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("URI match mode required"))?;
    let value = f["value"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("URI value required"))?;
    ensure!(
        ["off", "path", "uri"].contains(&mode),
        "Invalid URI match mode"
    );
    if mode == "off" {
        ensure!(value.is_empty(), "Disabled URI filter must be empty");
        return Ok((mode, value));
    }
    ensure!(
        value.len() <= 2048
            && value.starts_with('/')
            && !value.starts_with("//")
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/?:@!$&'()*+,;=-._~%[]".contains(&b)),
        "Use an origin-relative URI without spaces or fragments"
    );
    ensure!(
        mode != "path" || !value.contains('?'),
        "Exact path must not contain a query string"
    );
    let path = value.split('?').next().unwrap();
    ensure!(
        capture["allow"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v
                .as_str()
                .and_then(|v| v.split_once('|'))
                .is_some_and(|(_, p)| p == path))),
        "URI path must already be in the host/path allowlist"
    );
    Ok((mode, value))
}
pub fn matches(capture: &Value, uri: &str) -> Result<bool> {
    let (mode, value) = settings(capture)?;
    Ok(match mode {
        "off" => true,
        "path" => uri.split('?').next().unwrap() == value,
        _ => uri == value,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn c(mode: &str, value: &str) -> Value {
        json!({"allow":["a.test|/api/pay"],"uri_filter":{"mode":mode,"value":value}})
    }
    #[test]
    fn exact_path_ignores_query() {
        assert!(matches(&c("path", "/api/pay"), "/api/pay?id=1").unwrap());
        assert!(!matches(&c("path", "/api/pay"), "/api/payment").unwrap());
        assert!(!matches(&c("path", "/api/pay"), "/API/pay").unwrap());
    }
    #[test]
    fn exact_uri_includes_query() {
        let c = c("uri", "/api/pay?id=1&mode=a");
        assert!(matches(&c, "/api/pay?id=1&mode=a").unwrap());
        assert!(!matches(&c, "/api/pay?mode=a&id=1").unwrap());
        assert!(!matches(&c, "/api/pay").unwrap());
    }
    #[test]
    fn invalid_filter_rejected() {
        for (mode, value) in [
            ("path", "/api/pay?id=1"),
            ("uri", "https://a.test/api/pay"),
            ("uri", "/api/pay#x"),
            ("uri", "/api/pay\n"),
            ("uri", "/other"),
            ("glob", "/api/pay"),
            ("off", "/api/pay"),
        ] {
            assert!(settings(&c(mode, value)).is_err());
        }
    }
    #[test]
    fn absent_filter_backwards_compatible() {
        assert!(matches(&json!({}), "/anything").unwrap());
    }
}
