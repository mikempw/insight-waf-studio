use super::*;
use bigip_offline::archive;
use std::fs::{DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
pub(super) fn load(src: &str, out: &str) -> Result<Value, Value> {
    let err = |s| error("ucs", 0, s);
    let mut f = File::open(src).map_err(|_| err("Cannot open archive."))?;
    if !f
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= archive::MAX as u64)
    {
        return Err(err("Expected a regular archive up to 128 MiB."));
    }
    let mut buf = Vec::new();
    let mut magic = [0; 2];
    f.read_exact(&mut magic)
        .map_err(|_| err("Empty archive."))?;
    use std::io::Seek;
    f.rewind().map_err(|_| err("Cannot read archive."))?;
    let max = archive::MAX as u64 + 1;
    if magic == [31, 139] {
        let mut gz = Command::new("/usr/bin/gzip")
            .env_clear()
            .arg("-dc")
            .stdin(f)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| err("Install gzip to read compressed archives."))?;
        let result = gz.stdout.take().unwrap().take(max).read_to_end(&mut buf);
        if !gz.wait().is_ok_and(|s| s.success()) || result.is_err() {
            return Err(err("Invalid gzip stream or decompression limit reached."));
        }
    } else {
        f.take(max)
            .read_to_end(&mut buf)
            .map_err(|_| err("Cannot read archive."))?;
    }
    let mut r = archive::import(&buf).map_err(err)?;
    let dir = Path::new(out);
    DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|_| err("Choose a new private output directory."))?;
    for (k, file) in [("base", "bigip.conf"), ("network", "bigip_base.conf")] {
        let text = r[k].take();
        let s = text.as_str().unwrap();
        if !s.is_empty() {
            OpenOptions::new()
                .mode(0o600)
                .write(true)
                .create_new(true)
                .open(dir.join(file))
                .and_then(|mut f| f.write_all(s.as_bytes()))
                .map_err(|_| err("Incomplete output. Discard this new directory."))?;
        }
    }
    Ok(r)
}
