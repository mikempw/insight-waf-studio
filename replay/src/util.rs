use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
pub fn id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}
pub fn hash(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}
pub fn digest(v: &Value) -> String {
    hash(&serde_json::to_vec(v).unwrap())
}
pub fn enc(b: &[u8]) -> String {
    STANDARD.encode(b)
}
pub fn dec(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(STANDARD.decode(s)?))
}
pub fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .ok_or_else(|| anyhow::anyhow!("Missing string field: {k}"))
}
pub fn object_ref(v: &str) -> Result<String> {
    let p: Vec<_> = v.split('/').collect();
    ensure!(
        p.len() == 3
            && p[0].is_empty()
            && p[1..].iter().all(|p| !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))),
        "Invalid BIG-IP object reference"
    );
    Ok(format!("~{}~{}", p[1], p[2]))
}
pub fn uuid_ok(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
pub fn save_config(path: &std::path::Path, cfg: &Value) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let temp = path.with_extension(format!("{}.tmp", id()));
    let result = (|| {
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        f.write_all(&serde_json::to_vec_pretty(cfg)?)?;
        f.sync_all()?;
        std::fs::rename(&temp, path)?;
        std::fs::File::open(path.parent().unwrap_or(std::path::Path::new(".")))?.sync_all()?;
        Ok(())
    })();
    let _ = std::fs::remove_file(temp);
    result
}
pub fn marker(path: &str, metadata: &Value) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(&serde_json::to_vec(metadata)?)?;
    f.sync_all()?;
    std::fs::File::open(
        std::path::Path::new(path)
            .parent()
            .unwrap_or(std::path::Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}
pub fn no_body_error() -> Value {
    json!({"error":"Operation failed; inspect metadata status. Upstream content is never returned."})
}

// Read manager-mounted credentials without persisting them in configuration or logs.
pub fn credential(name: &str) -> Result<String> {
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "Invalid credential variable"
    );
    let file = std::env::var_os(format!("{name}_FILE"));
    let plain = std::env::var_os(name);
    let mut value = match (file, plain) {
        (Some(path), None) => {
            use std::io::Read;
            let path = std::path::PathBuf::from(path);
            ensure!(path.is_absolute(), "Use an absolute credential file path");
            let mut value = String::new();
            std::fs::File::open(path)?
                .take(4098)
                .read_to_string(&mut value)?;
            value
        }
        (None, Some(secret)) => secret
            .into_string()
            .map_err(|_| anyhow::anyhow!("Invalid credential encoding"))?,
        _ => anyhow::bail!("Configure exactly one credential source"),
    };
    let len = value.trim_end_matches(['\n', '\r']).len();
    value.truncate(len);
    ensure!(
        !value.is_empty() && value.len() <= 4096 && value.bytes().all(|b| b.is_ascii_graphic()),
        "Invalid token file or value"
    );
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credential_rotation_and_conflict() {
        let path = std::env::temp_dir().join(id());
        let key = "INSIGHT_TEST_FILE_CREDENTIAL";
        let file = format!("{key}_FILE");
        std::env::set_var(&file, &path);
        assert!(credential(key).is_err());
        std::fs::write(&path, "first\n").unwrap();
        assert_eq!(credential(key).unwrap(), "first");
        std::fs::write(&path, "next\r\n").unwrap();
        assert_eq!(credential(key).unwrap(), "next");
        std::env::set_var(key, "ambiguous");
        assert!(credential(key).is_err());
        std::env::remove_var(key);
        std::fs::write(&path, "bad\nvalue").unwrap();
        assert!(credential(key).is_err());
        std::env::remove_var(&file);
        std::fs::remove_file(path).unwrap();
    }
}
