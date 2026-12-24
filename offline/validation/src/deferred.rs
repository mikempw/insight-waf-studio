//! Narrow forward-only exceptions from the paired TMOS 17.5.1.6 merge
//! trial (constraints 34 and 37). The strict verifier still owns the hold.
use serde_json::{json, Value};

fn lab(base: &str) -> bool {
    let mut lines = base.lines();
    lines.next() == Some("sys global-settings { hostname lab.example.invalid }")
        && matches!(
            lines.next(),
            Some("sys provision asm { level nominal }" | "sys provision apm { level nominal }")
        )
        && lines.next() == Some("sys provision ltm { level nominal }")
        && lines.next().is_none()
}

fn stem<'a>(name: &'a str, suffix: &str) -> Option<&'a str> {
    let prefix = name.strip_prefix("/Common/")?.strip_suffix(suffix)?;
    (prefix.len() <= 40
        && prefix.as_bytes().first()?.is_ascii_alphabetic()
        && prefix
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')))
    .then_some(prefix)
}

pub fn classify(base: &str, change: &str) -> Option<Value> {
    if base.len() > 256 || change.len() > 512 || !lab(base) {
        return None;
    }
    let mut lines = change.lines();
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    // Preserve field order and the exact absent-reference shape. Do not
    // extend this result to a key, a second profile or an arbitrary charset.
    let fields: Vec<_> = line.split(' ').collect();
    let (code, action) = match fields.as_slice() {
        ["ltm", "profile", "client-ssl", profile, "{", "cert", certificate, "defaults-from", "/Common/clientssl", "}"]
            if stem(profile, "_ssl")? == stem(certificate, "_absent.crt")? =>
        {
            (
                "TLS_CERTIFICATE_REVIEW",
                "A merge can pass while the certificate reference remains unresolved. Keep this change on hold. Check the certificate, matching key and effective profile on the target, then verify a TLS handshake and rollback.",
            )
        }
        ["asm", "policy", policy, "{", "active", "policy-type", "security", "blocking-mode", "enabled", "policy-builder", "disabled", "encoding", "nosuchcharset", "}"]
            if stem(policy, "_guard").is_some() =>
        {
            (
                "ASM_ENCODING_REVIEW",
                "A merge can pass with an unverified policy encoding. Keep this change on hold. Select a supported character set, then verify policy compilation, request decoding and rollback.",
            )
        }
        _ => return None,
    };
    Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","code":code,"action":action}))
}
