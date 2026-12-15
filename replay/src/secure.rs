use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{bail, ensure, Result};
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;
use std::{collections::HashMap, ptr::NonNull};
use zeroize::{Zeroize, Zeroizing};

pub fn guard() -> Result<()> {
    ensure!(cfg!(target_os = "linux"), "Linux required");
    ensure!(
        std::env::var_os("SSLKEYLOGFILE").is_none(),
        "TLS key logging must be disabled"
    );
    ensure!(
        std::fs::read_to_string("/proc/swaps")?.lines().count() <= 1,
        "Disable host swap before starting (including WSL swap)"
    );
    unsafe {
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        ensure!(
            libc::setrlimit(libc::RLIMIT_CORE, &lim) == 0,
            "Cannot disable core dumps"
        );
        ensure!(
            libc::prctl(libc::PR_SET_DUMPABLE, 0) == 0,
            "Cannot disable process dumps"
        );
    }
    Ok(())
}
// Dedicated mmap prevents movement/reallocation of the long-lived key.
struct Key {
    ptr: NonNull<u8>,
    len: usize,
}
unsafe impl Send for Key {} // Access only under the owning session mutex.
impl Key {
    fn new() -> Result<Self> {
        let len = 4096;
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        ensure!(p != libc::MAP_FAILED, "Key allocation failed");
        let key = Self {
            ptr: NonNull::new(p.cast()).unwrap(),
            len,
        };
        unsafe {
            ensure!(libc::mlock(p, len) == 0, "Cannot lock key memory");
            ensure!(
                libc::madvise(p, len, libc::MADV_DONTDUMP) == 0,
                "Cannot exclude key from dumps"
            );
            OsRng.fill_bytes(std::slice::from_raw_parts_mut(key.ptr.as_ptr(), 32));
        }
        Ok(key)
    }
    fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), 32) }
    }
}
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len).zeroize();
            libc::munlock(self.ptr.as_ptr().cast(), self.len);
            libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}
// Explicitly wipe owned strings in parsed payloads. Libraries/allocators may retain other copies.
pub struct Secret(pub Value);
impl std::ops::Deref for Secret {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}
fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(o) => {
            for (_, mut v) in std::mem::take(o) {
                wipe(&mut v);
            }
        }
        _ => {}
    }
}
impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}
pub struct Vault {
    key: Option<Key>,
    records: HashMap<String, Vec<u8>>,
    bytes: usize,
    limit: usize,
}
impl Vault {
    pub fn new(limit: usize) -> Result<Self> {
        Ok(Self {
            key: Some(Key::new()?),
            records: HashMap::new(),
            bytes: 0,
            limit,
        })
    }
    pub fn put(&mut self, name: &str, value: &Value) -> Result<()> {
        let key = self
            .key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Session purged"))?;
        let plain = Zeroizing::new(serde_json::to_vec(value)?);
        let cipher =
            Aes256Gcm::new_from_slice(key.bytes()).map_err(|_| anyhow::anyhow!("Cipher init"))?;
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let encrypted = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: name.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("Encryption failed"))?;
        let old = self.records.get(name).map_or(0, Vec::len);
        let size = encrypted.len() + 12;
        ensure!(
            self.bytes - old + size <= self.limit,
            "Encrypted memory limit reached"
        );
        let mut stored = nonce.to_vec();
        stored.extend(encrypted);
        self.records.insert(name.to_string(), stored);
        self.bytes = self.bytes - old + size;
        Ok(())
    }
    pub fn get(&self, name: &str) -> Result<Secret> {
        let key = self
            .key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Session purged"))?;
        let c = self
            .records
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("Record absent"))?;
        if c.len() < 28 {
            bail!("Invalid ciphertext");
        }
        let cipher =
            Aes256Gcm::new_from_slice(key.bytes()).map_err(|_| anyhow::anyhow!("Cipher init"))?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&c[..12]),
                    Payload {
                        msg: &c[12..],
                        aad: name.as_bytes(),
                    },
                )
                .map_err(|_| anyhow::anyhow!("Authentication failed"))?,
        );
        Ok(Secret(serde_json::from_slice(&plain)?))
    }
    pub fn purge(&mut self) {
        self.key.take();
        self.records.clear();
        self.bytes = 0;
    }
    pub fn closed(&self) -> bool {
        self.key.is_none()
    }
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}
impl Drop for Vault {
    fn drop(&mut self) {
        self.purge();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vault_roundtrip_and_purge() {
        let mut v = Vault::new(4096).unwrap();
        v.put("a", &serde_json::json!({"secret":"password"}))
            .unwrap();
        assert_eq!(v.get("a").unwrap()["secret"], "password");
        assert!(!v.records["a"].windows(8).any(|w| w == b"password"));
        v.purge();
        assert!(v.get("a").is_err());
        assert!(v.put("a", &Value::Null).is_err());
    }
    #[test]
    fn tamper_rejected() {
        let mut v = Vault::new(4096).unwrap();
        v.put("a", &Value::Null).unwrap();
        v.records.get_mut("a").unwrap()[15] ^= 1;
        assert!(v.get("a").is_err());
    }
    #[test]
    fn aad_binding() {
        let mut v = Vault::new(4096).unwrap();
        v.put("a", &Value::Null).unwrap();
        v.records.insert("b".into(), v.records["a"].clone());
        assert!(v.get("b").is_err());
    }
    #[test]
    fn limit_is_atomic() {
        let mut v = Vault::new(60).unwrap();
        v.put("a", &Value::Null).unwrap();
        assert!(v.put("a", &Value::String("x".repeat(100))).is_err());
        assert_eq!(v.get("a").unwrap().0, Value::Null);
    }
}
