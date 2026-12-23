// Offline server authentication only. No sockets, private keys, system roots or AIA.
use base64::{engine::general_purpose::STANDARD, Engine};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{json, Value};
use std::time::Duration;
use webpki::{anchor_from_trusted_cert, EndEntityCert, Error, KeyUsage, ALL_VERIFICATION_ALGS};

fn pem(s: &str, label: &str, limit: usize) -> Result<Vec<Vec<u8>>, &'static str> {
    if s.len() > 4 * 1024 * 1024 {
        return Err("PEM size exceeds 4 MiB.");
    }
    if s.contains("PRIVATE KEY") {
        return Err("Private keys are not accepted. Supply public PEM data only.");
    }
    let mut blocks = Vec::new();
    let mut text = String::new();
    let mut inside = false;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    for l in s
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if l == begin && !inside {
            inside = true;
            continue;
        }
        if l == end && inside && !text.is_empty() {
            if blocks.len() >= limit {
                return Err("Too many PEM blocks.");
            }
            blocks.push(
                STANDARD
                    .decode(&text)
                    .map_err(|_| "Invalid base64 in PEM block.")?,
            );
            inside = false;
            text.clear();
            continue;
        }
        if !inside || l.starts_with("-----") {
            return Err("Unexpected PEM type or text outside PEM blocks.");
        }
        text.push_str(l)
    }
    if inside || blocks.is_empty() {
        return Err("Missing or incomplete PEM block.");
    }
    Ok(blocks)
}
fn certs(s: &str, limit: usize) -> Result<Vec<CertificateDer<'static>>, &'static str> {
    Ok(pem(s, "CERTIFICATE", limit)?
        .into_iter()
        .map(CertificateDer::from)
        .collect())
}
fn message(e: Error) -> (&'static str, &'static str) {
    match e{
 Error::CertExpired{..}=>("CERT_EXPIRED","The leaf or an intermediate certificate has expired."),
 Error::CertNotValidYet{..}=>("NOT_YET_VALID","The leaf or an intermediate is not yet valid. Check the local clock."),
 Error::UnknownIssuer=>("UNTRUSTED","No path to a supplied trust anchor. Check intermediates and the trusted CA bundle."),
 Error::CaUsedAsEndEntity=>("LEAF_IS_CA","The first certificate must be the server certificate, not a CA."),
 Error::InvalidSignatureForPublicKey=>("SIGNATURE","Certificate signature verification failed."),
 Error::RequiredEkuNotFoundContext(_)=>("SERVER_AUTH","The certificate does not allow TLS server authentication."),
 _=>("CERT_PATH","The supplied chain failed WebPKI validation. Check usage, signatures, algorithms and constraints.")
 }
}
pub fn check(host: &str, chain: &str, roots: &str, public: &str, now: u64) -> Value {
    match verify(host, chain, roots, public, now) {
        Ok(v) => v,
        Err((field, msg)) => {
            let mut v = crate::error(field, 0, msg);
            v["mode"] = json!("certificate");
            v
        }
    }
}
fn verify(
    host: &str,
    chain: &str,
    roots: &str,
    public: &str,
    now: u64,
) -> Result<Value, (&'static str, &'static str)> {
    if now == 0 {
        return Err(("clock", "A valid local clock is required."));
    }
    let name = ServerName::try_from(host).map_err(|_| {
        (
            "hostname",
            "Use a DNS name or IP address without a scheme or port.",
        )
    })?;
    let certs = certs(chain, 16).map_err(|m| ("chain", m))?;
    let ca = self::certs(roots, 512).map_err(|m| ("trust", m))?;
    if ca.iter().any(|c| *c == certs[0]) {
        return Err(("trust", "The leaf must not be supplied as a trust anchor."));
    }
    let anchors = ca
        .iter()
        .map(anchor_from_trusted_cert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ("trust", "Unable to parse a supplied trust anchor."))?;
    let leaf = EndEntityCert::try_from(&certs[0]).map_err(|_| {
        (
            "chain",
            "Expected a DER-encoded server certificate inside the first PEM block.",
        )
    })?;
    // Reject malformed unused intermediates rather than silently ignoring bad input.
    for c in &certs[1..] {
        anchor_from_trusted_cert(c)
            .map_err(|_| ("chain", "Malformed intermediate certificate."))?;
    }
    let key = if public.is_empty() {
        None
    } else {
        let keys = pem(public, "PUBLIC KEY", 1).map_err(|m| ("public_key", m))?;
        Some(leaf.subject_public_key_info().as_ref() == keys[0].as_slice())
    };
    let valid_name = leaf.verify_is_valid_for_subject_name(&name).is_ok();
    let path = |at| {
        leaf.verify_for_usage(
            ALL_VERIFICATION_ALGS,
            &anchors,
            &certs[1..],
            UnixTime::since_unix_epoch(Duration::from_secs(at)),
            KeyUsage::server_auth(),
            None,
            None,
        )
    };
    let verified = path(now);
    let mut findings = vec![];
    let mut push = |level: &str, what: &str, code: &str, msg: &str| {
        findings.push(
            json!({"level":level,"code":code,"message":msg,"source":what,"line":0,"object":""}),
        )
    };
    if !valid_name {
        push(
            "FAIL",
            "hostname",
            "HOSTNAME",
            "The server name does not match a certificate subject alternative name.",
        )
    }
    if key == Some(false) {
        push(
            "FAIL",
            "public_key",
            "PUBLIC_KEY",
            "The supplied public key encoding differs from the leaf certificate SPKI.",
        )
    }
    let trusted = verified.is_ok();
    let horizon = if let Err(e) = verified {
        let (code, msg) = message(e);
        push("FAIL", "chain", code, msg);
        None
    } else {
        let ok = path(now.saturating_add(30 * 86400)).is_ok();
        if !ok {
            push(
                "REVIEW",
                "chain",
                "PATH_30_DAYS",
                "No valid server path in 30 days. Check leaf and intermediate renewal dates.",
            )
        }
        Some(ok)
    };
    let status = if !trusted || !valid_name || key == Some(false) {
        "FAIL"
    } else if findings.is_empty() {
        "PASS"
    } else {
        "REVIEW"
    };
    Ok(
        json!({"mode":"certificate","native_verified":false,"scope":"TLS server authentication using supplied trust anchors","status":status,
 "hostname":host,"chain_blocks":certs.len(),"trust_anchors":anchors.len(),"trusted_path":trusted,"hostname_match":valid_name,"public_key_match":key,
 "path_in_30_days":horizon,"revocation_checked":false,"findings":findings,"finding_count":findings.len(),"changes":[],"affected":[]}),
    )
}
