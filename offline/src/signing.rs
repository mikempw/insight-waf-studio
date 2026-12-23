use super::*;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use std::fs::OpenOptions;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
fn bad(s: &str) -> Value {
    error("approval", 0, s)
}
pub fn create(path: &str) -> Result<Value, Value> {
    let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| bad("Key generation failed."))?;
    let key = Ed25519KeyPair::from_pkcs8(pk.as_ref()).map_err(|_| bad("Key validation failed."))?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| bad("Choose a new private key file."))?;
    file.write_all(pk.as_ref())
        .and_then(|_| file.sync_all())
        .map_err(|_| bad("Key storage failed. Discard the incomplete file."))?;
    Ok(
        json!({"status":"PASS","algorithm":"Ed25519","public_key":B64.encode(key.public_key().as_ref())}),
    )
}
pub fn review(job: &str, trust: &str, args: &[String], now: u64) -> Result<Value, Value> {
    let doc = |p: &str| -> Result<Value, Value> {
        bigip_offline::document(read(p)?.as_bytes())
            .ok_or_else(|| bad("Expected JSON with unique fields."))
    };
    let mut q = doc(job)?;
    if q["operation"] != "approval" || q.get("trust").is_some() {
        return Err(bad("Use an approval job without embedded trust."));
    }
    q["trust"] = doc(trust)?;
    if let [action, key, flag, out] = args {
        if flag != "--out" {
            return Err(bad("Expected --out and a new receipt path."));
        }
        let result = decide(&q, &[action.clone(), key.clone()], now)?;
        if result["receipt"]["events"].is_array() {
            let mut f = OpenOptions::new()
                .create_new(true)
                .mode(0o600)
                .write(true)
                .open(out)
                .map_err(|_| bad("Choose a new output file for the receipt."))?;
            f.write_all(result["receipt"].to_string().as_bytes())
                .and_then(|_| f.sync_all())
                .map_err(|_| bad("Unable to write receipt. Discard the incomplete file."))?;
        }
        return Ok(result);
    }
    decide(&q, args, now)
}
fn decide(q: &Value, args: &[String], now: u64) -> Result<Value, Value> {
    match args {
        [] => Ok(bigip_offline::dispatch(&q, now)),
        [action, path] => {
            let key = File::open(path).map_err(|_| bad("Cannot open key."))?;
            if !key
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() < 4096 && m.permissions().mode() & 0o077 == 0)
            {
                return Err(bad(
                    "Use a private regular key file with owner-only permissions.",
                ));
            }
            let mut bytes = Vec::new();
            key.take(4096)
                .read_to_end(&mut bytes)
                .map_err(|_| bad("Cannot read key."))?;
            let pair = Ed25519KeyPair::from_pkcs8(&bytes)
                .map_err(|_| bad("Expected an Ed25519 PKCS#8 file."))?;
            Ok(bigip_offline::approval::sign(&q, now, action, &pair))
        }
        _ => Err(bad(
            "Supply the job, trust file and optionally action and private key.",
        )),
    }
}
