use crate::util::*;
use anyhow::Result;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use serde_json::{json, Value};
use std::{
    io::Write,
    os::fd::{AsRawFd, FromRawFd},
};
fn memory_file(data: &[u8], files: &mut Vec<std::fs::File>) -> Result<String> {
    let name = std::ffi::CString::new("insight-demo-tls")?;
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    anyhow::ensure!(fd >= 0, "memfd unavailable");
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    f.write_all(data)?;
    let p = format!("/proc/self/fd/{}", f.as_raw_fd());
    files.push(f);
    Ok(p)
}
pub fn config(base_port: u16) -> Result<(Value, Vec<std::fs::File>)> {
    let mut files = vec![];
    let mut ca_params = CertificateParams::new(vec!["Insight demo CA".into()])?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate()?;
    let ca = ca_params.self_signed(&ca_key)?;
    let ca_path = memory_file(ca.pem().as_bytes(), &mut files)?;
    let mut identities = vec![];
    for name in ["server", "sandbox", "worker", "capture"] {
        let mut params = CertificateParams::new(vec![
            "localhost".into(),
            "shop.example.test".into(),
            "127.0.0.1".into(),
        ])?;
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &ca, &ca_key)?;
        let key_pem = zeroize::Zeroizing::new(key.serialize_pem());
        identities.push((
            name,
            memory_file(cert.pem().as_bytes(), &mut files)?,
            memory_file(key_pem.as_bytes(), &mut files)?,
            hash(cert.der().as_ref()),
        ));
    }
    let server = &identities[0];
    let sandbox = &identities[1];
    let worker = &identities[2];
    let capture = &identities[3];
    let target = |port: u16, identity: &(&str, String, String, String)| json!({"scheme":"https","ip":"127.0.0.1","port":port,"tls_name":"shop.example.test","ca_file":ca_path,"cert_file":identity.1,"key_file":identity.2});
    let mut cfg: Value = serde_json::from_str(include_str!("../examples/live.config.json"))?;
    cfg["mode"] = json!("demo");
    cfg["ui_bind"] = json!("127.0.0.1");
    cfg["bind_ip"] = json!("127.0.0.1");
    cfg["ui_port"] = json!(base_port);
    cfg["collector_port"] = json!(base_port + 1);
    cfg["ui_tls"] = json!({"cert_file":server.1,"key_file":server.2});
    cfg["receiver_tls"] = json!({"cert_file":server.1,"key_file":server.2,"client_ca":ca_path});
    cfg["certificate_peers"] = json!({sandbox.3.clone():{"role":"sandbox"},worker.3.clone():{"role":"worker"},capture.3.clone():{"role":"capture"}});
    cfg["production"]["collector_port"] = json!(base_port + 1);
    cfg["production"]["topology_reviewed"] = json!(true);
    cfg["sandbox"]["target"] = target(base_port + 4, worker);
    cfg["sandbox"]["recovery_marker"] = json!(format!("/tmp/insight-demo-never-created-{}", id()));
    cfg["simulators"] =
        json!([{"backend":"app","port":base_port+2},{"backend":"alternate","port":base_port+3}]);
    cfg["demo_capture_target"] = target(base_port + 1, capture);
    cfg["demo_collector_target"] = target(base_port + 1, sandbox);
    cfg["demo_backend_target"] = target(base_port + 2, sandbox);
    cfg["demo_alternate_target"] = target(base_port + 3, sandbox);
    cfg["demo_gateway_port"] = json!(base_port + 4);
    Ok((cfg, files))
}
