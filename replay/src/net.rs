use crate::{secure::Secret, util::*};
use anyhow::{ensure, Result};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::{json, Value};
use std::{
    io::{BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;
pub fn certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    Ok(
        rustls_pemfile::certs(&mut BufReader::new(std::fs::File::open(path)?))
            .collect::<std::io::Result<Vec<_>>>()?,
    )
}
pub fn key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let raw = Zeroizing::new(std::fs::read(path)?);
    rustls_pemfile::private_key(&mut &raw[..])?.ok_or_else(|| anyhow::anyhow!("No TLS key"))
}
pub fn roots(path: &str) -> Result<RootCertStore> {
    let mut r = RootCertStore::empty();
    for c in certs(path)? {
        r.add(c)?;
    }
    ensure!(!r.is_empty(), "Empty CA store");
    Ok(r)
}
pub fn server(cfg: &Value, mtls: bool) -> Result<Arc<ServerConfig>> {
    let b = ServerConfig::builder();
    let b = if mtls {
        b.with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder(Arc::new(roots(s(cfg, "client_ca")?)?))
                .build()?,
        )
    } else {
        b.with_no_client_auth()
    };
    Ok(Arc::new(b.with_single_cert(
        certs(s(cfg, "cert_file")?)?,
        key(s(cfg, "key_file")?)?,
    )?))
}
pub type ServerStream = StreamOwned<ServerConnection, TcpStream>;
pub fn accept(sock: TcpStream, tls: Arc<ServerConfig>) -> Result<ServerStream> {
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    sock.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut c = ServerConnection::new(tls)?;
    let mut sock = sock;
    while c.is_handshaking() {
        c.complete_io(&mut sock)?;
    }
    Ok(StreamOwned::new(c, sock))
}
pub fn peer(stream: &ServerStream) -> Result<String> {
    Ok(hash(
        stream
            .conn
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or_else(|| anyhow::anyhow!("Client certificate required"))?
            .as_ref(),
    ))
}
pub fn connect(target: &Value) -> Result<StreamOwned<ClientConnection, TcpStream>> {
    ensure!(target["scheme"] == "https", "HTTPS required");
    let ip: std::net::IpAddr = s(target, "ip")?.parse()?;
    let port = target["port"].as_u64().unwrap_or(443);
    ensure!(port > 0 && port <= 65535, "Invalid port");
    let b = ClientConfig::builder().with_root_certificates(roots(s(target, "ca_file")?)?);
    let cfg = if target["cert_file"].is_string() {
        b.with_client_auth_cert(
            certs(s(target, "cert_file")?)?,
            key(s(target, "key_file")?)?,
        )?
    } else {
        b.with_no_client_auth()
    };
    let conn = ClientConnection::new(
        Arc::new(cfg),
        ServerName::try_from(s(target, "tls_name")?.to_owned())?,
    )?;
    let sock =
        TcpStream::connect_timeout(&SocketAddr::new(ip, port as u16), Duration::from_secs(5))?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    sock.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(StreamOwned::new(conn, sock))
}
pub fn hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "transfer-encoding"
            | "content-length"
            | "upgrade"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "trailer"
            | "te"
            | "expect"
    )
}
pub fn selected(h: &Value) -> Value {
    Value::Array(
        h.as_array()
            .unwrap_or(&vec![])
            .iter()
            .filter(|h| {
                !hop(h[0].as_str().unwrap_or(""))
                    && !h[0]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .starts_with("x-insight-")
            })
            .map(|h| json!([h[0].as_str().unwrap().to_ascii_lowercase(), h[1]]))
            .collect(),
    )
}
pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Value,
    pub body: Zeroizing<Vec<u8>>,
}
impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .as_array()?
            .iter()
            .find(|h| h[0].as_str().is_some_and(|n| n.eq_ignore_ascii_case(name)))
            .and_then(|h| h[1].as_str())
    }
}
impl Drop for Request {
    fn drop(&mut self) {
        let _ = Secret(std::mem::take(&mut self.headers));
        use zeroize::Zeroize;
        self.path.zeroize();
    }
}
pub fn read_request(r: &mut impl Read) -> Result<Request> {
    let mut raw = Zeroizing::new(Vec::with_capacity(16384));
    loop {
        ensure!(raw.len() < 16384, "Headers too large");
        let mut b = [0u8];
        r.read_exact(&mut b)?;
        raw.push(b[0]);
        if raw.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    ensure!(req.parse(&raw)?.is_complete(), "Incomplete request");
    let method = req.method.unwrap().to_owned();
    let path = req.path.unwrap().to_owned();
    let pairs: Vec<Value> = req
        .headers
        .iter()
        .map(|h| Ok(json!([h.name, std::str::from_utf8(h.value)?])))
        .collect::<Result<_>>()?;
    let lengths: Vec<_> = pairs
        .iter()
        .filter(|h| {
            h[0].as_str()
                .unwrap()
                .eq_ignore_ascii_case("content-length")
        })
        .collect();
    ensure!(lengths.len() <= 1, "Duplicate length");
    ensure!(
        !pairs.iter().any(|h| h[0]
            .as_str()
            .unwrap()
            .eq_ignore_ascii_case("transfer-encoding")),
        "Chunking unsupported"
    );
    let len = if let Some(h) = lengths.first() {
        h[1].as_str().unwrap().parse::<usize>()?
    } else {
        0
    };
    ensure!(
        len <= if path == "/api/guided-run"
            || (cfg!(test) && path.starts_with("/mgmt/tm/asm/file-transfer/uploads/"))
        {
            9 * 1024 * 1024
        } else {
            262144
        },
        "Request too large"
    );
    let mut body = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut body)?;
    Ok(Request {
        method,
        path,
        headers: Value::Array(pairs),
        body,
    })
}
pub fn reply(
    w: &mut impl Write,
    status: u16,
    headers: &Value,
    body: &[u8],
    head: bool,
) -> Result<()> {
    write!(w, "HTTP/1.1 {status} Response\r\n")?;
    if let Some(h) = headers.as_array() {
        for p in h {
            let k = p[0].as_str().unwrap_or("");
            let v = p[1].as_str().unwrap_or("");
            ensure!(
                !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']),
                "Invalid response headers"
            );
            if !hop(k) {
                write!(w, "{k}: {v}\r\n")?;
            }
        }
    }
    write!(
        w,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    if !head {
        w.write_all(body)?;
    }
    w.flush()?;
    Ok(())
}
pub fn exchange(
    target: &Value,
    method: &str,
    path: &str,
    headers: &Value,
    body: &[u8],
) -> Result<Secret> {
    ensure!(
        path.starts_with('/')
            && !path.contains(['\r', '\n', ' '])
            && !method.contains(['\r', '\n', ' ']),
        "Invalid request target"
    );
    let mut stream = connect(target)?;
    write!(stream, "{method} {path} HTTP/1.1\r\n")?;
    for h in headers
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Headers absent"))?
    {
        let k = h[0].as_str().unwrap_or("");
        let v = h[1].as_str().unwrap_or("");
        ensure!(
            !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']),
            "Header injection"
        );
        if !hop(k) {
            write!(stream, "{k}: {v}\r\n")?;
        }
    }
    write!(
        stream,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()?;
    let mut raw = Zeroizing::new(Vec::with_capacity(16384));
    loop {
        ensure!(raw.len() < 16384, "Response header limit");
        let mut b = [0u8];
        stream.read_exact(&mut b)?;
        raw.push(b[0]);
        if raw.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let mut hs = [httparse::EMPTY_HEADER; 128];
    let mut res = httparse::Response::new(&mut hs);
    ensure!(res.parse(&raw)?.is_complete(), "Incomplete response");
    let status = res.code.unwrap();
    ensure!(status >= 200, "Interim responses unsupported");
    let headers: Vec<Value> = res
        .headers
        .iter()
        .map(|h| Ok(json!([h.name, std::str::from_utf8(h.value)?])))
        .collect::<Result<_>>()?;
    ensure!(
        !headers.iter().any(|h| h[0]
            .as_str()
            .unwrap()
            .eq_ignore_ascii_case("transfer-encoding")),
        "Chunked response unsupported"
    );
    let sizes: Vec<_> = headers
        .iter()
        .filter(|h| {
            h[0].as_str()
                .unwrap()
                .eq_ignore_ascii_case("content-length")
        })
        .collect();
    ensure!(sizes.len() <= 1, "Ambiguous response length");
    let len = if method == "HEAD" || status == 204 || status == 304 {
        0
    } else {
        sizes
            .first()
            .ok_or_else(|| anyhow::anyhow!("Response length required"))?[1]
            .as_str()
            .unwrap()
            .parse::<usize>()?
    };
    ensure!(len <= 65536, "Response limit");
    let mut b = Zeroizing::new(vec![0u8; len]);
    stream.read_exact(&mut b)?;
    Ok(Secret(
        json!({"status":status,"headers":headers,"body":enc(&b)}),
    ))
}
#[derive(Clone)]
pub struct Management {
    client: reqwest::blocking::Client,
    origin: String,
    token: Arc<Zeroizing<String>>,
}
impl Management {
    pub fn new(cfg: &Value) -> Result<Self> {
        let t = &cfg["target"];
        ensure!(t["scheme"] == "https", "Management HTTPS required");
        let ip: std::net::IpAddr = s(t, "ip")?.parse()?;
        let port = t["port"].as_u64().unwrap_or(443);
        ensure!(port > 0 && port <= 65535, "Invalid port");
        let name = s(t, "tls_name")?;
        ensure!(
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)),
            "Invalid TLS name"
        );
        let ca = std::fs::read(s(t, "ca_file")?)?;
        let mut builder = reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .tls_built_in_root_certs(false)
            .resolve(name, SocketAddr::new(ip, port as u16));
        for cert in reqwest::Certificate::from_pem_bundle(&ca)? {
            builder = builder.add_root_certificate(cert);
        }
        let token = Zeroizing::new(credential(s(cfg, "token_env")?)?);
        ensure!(!token.is_empty(), "Empty management token");
        Ok(Self {
            client: builder.build()?,
            origin: format!("https://{name}:{port}"),
            token: Arc::new(token),
        })
    }
    // Bounded sequential ASM upload. The caller cannot supply a URL or filename.
    pub(crate) fn upload_policy(&self, doc: &Value) -> Result<String> {
        let filename = format!("studio-{}.json", crate::util::id());
        let data = serde_json::to_vec(doc)?;
        ensure!(
            (1..=4 * 1024 * 1024).contains(&data.len()),
            "Policy size outside transfer budget"
        );
        let data = Zeroizing::new(data);
        let size = 512 * 1024;
        for (index, chunk) in data.chunks(size).enumerate() {
            let start = index * size;
            let response = self
                .client
                .post(format!(
                    "{}/mgmt/tm/asm/file-transfer/uploads/{filename}",
                    self.origin
                ))
                .header("X-F5-Auth-Token", self.token.as_str())
                .header("Content-Type", "application/octet-stream")
                .header(
                    "Content-Range",
                    format!("{}-{}/{}", start, start + chunk.len() - 1, data.len()),
                )
                .body(chunk.to_vec())
                .send()?;
            ensure!(response.status().is_success(), "Sandbox upload failed");
        }
        Ok(filename)
    }
    pub fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Secret> {
        self.request(method, path, body, None)
    }
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        offset: Option<usize>,
    ) -> Result<Secret> {
        ensure!(
            path.starts_with("/mgmt/tm/")
                && !path.contains(['?', '#', '\r', '\n'])
                && !path.contains(".."),
            "Invalid management path"
        );
        let mut req = self
            .client
            .request(method.parse()?, format!("{}{path}", self.origin))
            .header("X-F5-Auth-Token", self.token.as_str());
        if let Some(offset) = offset {
            req = req.query(&[("$top", 250), ("$skip", offset)]);
        }
        let encoded = if let Some(b) = body {
            Some(Zeroizing::new(serde_json::to_vec(b)?))
        } else {
            None
        };
        // reqwest owns a transient copy for the HTTP body. It is not retained by this application.
        if let Some(b) = encoded.as_ref() {
            req = req
                .header("Content-Type", "application/json")
                .body(b.to_vec());
        }
        let response = req.send()?;
        let status = response.status();
        if status.as_u16() == 404 && method == "GET" {
            return Ok(Secret(Value::Null));
        }
        ensure!(status.is_success(), "Management HTTP {}", status.as_u16());
        let mut raw = Zeroizing::new(Vec::new());
        response.take(8 * 1024 * 1024 + 1).read_to_end(&mut raw)?;
        ensure!(raw.len() <= 8 * 1024 * 1024, "Management response limit");
        Ok(Secret(if raw.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&raw)?
        }))
    }
    pub fn get(&self, path: &str) -> Result<Secret> {
        self.call("GET", path, None)
    }
    pub fn list(&self, path: &str) -> Result<Secret> {
        if matches!(path, "/mgmt/tm/asm/policies" | "/mgmt/tm/asm/signatures") {
            return self.asm_inventory(path);
        }
        let v = self.get(path)?;
        let a = v["items"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("Inventory missing"))?;
        ensure!(
            v["nextLink"].is_null()
                && v["totalItems"].as_u64().unwrap_or(a.len() as u64) == a.len() as u64,
            "Paginated inventory unsupported"
        );
        Ok(v)
    }
    // Reconstruct offsets against the pinned origin. Never follow a device link.
    fn asm_inventory(&self, path: &str) -> Result<Secret> {
        let mut all = Secret(json!({"items":[]}));
        let items = all.0["items"].as_array_mut().unwrap();
        let mut seen = std::collections::HashSet::new();
        let mut total = None;
        let mut bytes = 0;
        let key = if path.ends_with("signatures") {
            "signatureId"
        } else {
            "id"
        };
        for _ in 0..256 {
            let mut page = self.request("GET", path, None, Some(items.len()))?;
            bytes += serde_json::to_vec(&page.0)?.len();
            ensure!(bytes <= 64 * 1024 * 1024, "Inventory byte limit");
            let count = page["totalItems"].as_u64();
            ensure!(
                page["totalItems"].is_null() || count.is_some(),
                "Invalid inventory total"
            );
            if items.is_empty() {
                total = count;
            }
            ensure!(
                count == total && count.unwrap_or_default() <= 64000,
                "Inventory changed or too large"
            );
            let more = !page["nextLink"].is_null();
            let rows = page.0["items"]
                .as_array_mut()
                .ok_or_else(|| anyhow::anyhow!("Inventory missing"))?;
            let len = rows.len();
            for row in rows.drain(..) {
                let id = &row[key];
                ensure!(
                    (id.is_string() || id.is_u64()) && seen.insert(id.to_string()),
                    "Missing or repeated inventory id"
                );
                items.push(row);
            }
            if !more && total.is_none_or(|n| items.len() as u64 == n) {
                ensure!(
                    total.is_some() || len < 250,
                    "Unverifiable final inventory page"
                );
                return Ok(all);
            }
            ensure!(
                len > 0 && total.is_some_and(|n| (items.len() as u64) < n),
                "Incomplete inventory"
            );
        }
        anyhow::bail!("Too many inventory pages")
    }
    pub fn task(&self, kind: &str, body: &Value) -> Result<Secret> {
        let path = format!("/mgmt/tm/asm/tasks/{kind}");
        let mut t = self.call("POST", &path, Some(body))?;
        let id = s(&t, "id")?.to_owned();
        ensure!(
            id.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
            "Invalid task id"
        );
        let end = std::time::Instant::now() + Duration::from_secs(120);
        while t["status"] != "COMPLETED" {
            ensure!(
                !matches!(t["status"].as_str(), Some("FAILED" | "FAILURE" | "ERROR"))
                    && std::time::Instant::now() < end,
                "Policy task failed or timed out"
            );
            std::thread::sleep(Duration::from_millis(200));
            t = self.get(&format!("{path}/{id}"))?;
        }
        ensure!(
            [&t["warnings"], &t["result"]["warnings"]]
                .iter()
                .all(|v| v.is_null() || v.as_array().is_some_and(Vec::is_empty))
                && t["error"].is_null()
                && t["result"]["error"].is_null(),
            "Policy task warnings require review"
        );
        Ok(t)
    }
    pub fn apply(&self, path: &str) -> Result<()> {
        self.task(
            "apply-policy",
            &json!({"policyReference":{"link":format!("https://localhost{path}")}}),
        )?;
        Ok(())
    }
}
