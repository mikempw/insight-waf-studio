// Opt-in transports. No input can invoke a subprocess, resolve an input path,
// write an output file, or dispatch to the native-device command from here.
use super::*;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::time::{SystemTime, UNIX_EPOCH};
const OPS:[(&str,&str);11]=[
 ("verify","Check a local baseline and proposed change. Supply text, not paths. Net changes require verified rollback."),
 ("package","Build an offline package with a replayed rollback. Output contains commands. Keep its pin independently."),
 ("preflight","Compare original and current exports against a pinned plan before implementation."),
 ("postchange","Check the observed post-change model and simulate protected rollback."),
 ("compatibility","Compare checks across up to eight comma-separated TMOS releases."),
 ("ha","Compare device groups, floating assignments and selected shared declarations in exported peer configurations."),
 ("recovery","Simulate atomic or sequential transaction interruption. Provide optional fail_before as a 1-based statement number."),
 ("resilience","Trace a flow with optional comma-separated unavailable member names or one pool."),
 ("approval","Verify signed review history with trusted public keys, a fresh export and a pinned change package. No signing or deployment."),
 ("playback","Rescore an offline device recording against its original manifest. No device access."),
 ("parity","Score paired native observations separately from synthetic fixtures. Does not contact a device.")];
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn json_doc(s: &[u8]) -> Option<Value> {
    bigip_offline::document(s)
}
fn call(op: &str, mut q: Value) -> Value {
    if !q.is_object() || q.get("operation").is_some() {
        return error("operation", 0, "Supply the arguments object only.");
    }
    q["operation"] = json!(op);
    bigip_offline::dispatch(&q, now())
}
fn tool(op: &str, desc: &str) -> Value {
    let mut props = json!({});
    let mut required = vec!["base"];
    let keys = match op {
        "ha" => "base network peer peer_network",
        "recovery" => {
            required.extend(["execution", "change"]);
            "base network target strict change execution fail_before"
        }
        "resilience" => {
            required.push("flow");
            "base network flow down"
        }
        "approval" => {
            required.extend(["ticket", "trust", "current", "package", "pin"]);
            "ticket trust receipt base network current current_network package pin"
        }
        "preflight" | "postchange" => {
            required.extend(["current", "pin", "package"]);
            "base network current current_network pin package"
        }
        "playback" => {
            required = vec!["manifest", "report"];
            "manifest report"
        }
        "parity" => {
            required = vec!["cases"];
            "cases"
        }
        "compatibility" => {
            required.push("targets");
            "base network mode change targets strict rollback suite flow"
        }
        _ => {
            required.push("mode");
            if op == "package" {
                required.push("change")
            };
            "mode base network change rollback strict target suite flow"
        }
    };
    for key in keys.split_whitespace() {
        props[key] = match key {
            "fail_before" => json!({"type":"integer","minimum":1,"maximum":256}),
            "execution" => json!({"type":"string","enum":["atomic","sequential"]}),
            "report" | "manifest" | "trust" | "receipt" => json!({"type":"object"}),
            "strict" => json!({"type":"boolean"}),
            "package" => {
                json!({"type":"object","description":"The inner package from the package operation."})
            }
            "cases" => {
                json!({"type":"array","items":{"type":"object"},"minItems":1,"maxItems":200})
            }
            "mode" => {
                json!({"type":"string","enum":if op=="package"{vec!["transaction","merge","compare"]}else{vec!["inventory","audit","transaction","merge","compare"]}})
            }
            _ => {
                json!({"type":"string","description":match key{"base"=>"Original bigip.conf text","current"=>"Fresh configuration export text","suite"=>"CSV or JSON suite as text","flow"=>"JSON request as text","change"=>"Forward commands or configuration text","rollback"=>"Explicit inverse TMSH text. Otherwise generated.","pin"=>"Separately retained SHA-256 of the protected package",_=>"Inline text"}})
            }
        }
    }
    json!({"name":format!("bigip_{op}"),"description":desc,"inputSchema":{"type":"object","properties":props,"required":required,"additionalProperties":false},
 "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}})
}
fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
fn rpc(req: &Value, stage: &mut u8) -> Option<Value> {
    let id = &req["id"];
    if req["jsonrpc"] != "2.0"
        || !req["method"].is_string()
        || req
            .get("id")
            .is_some_and(|v| !v.is_string() && !v.is_i64() && !v.is_u64())
    {
        return Some(rpc_error(&Value::Null, -32600, "Invalid request"));
    }
    let method = req["method"].as_str()?;
    if req.get("id").is_none() {
        if method == "notifications/initialized" && *stage == 1 {
            *stage = 2
        }
        return None;
    }
    let p = &req["params"];
    let result = match method {
        "ping" => json!({}),
        "initialize" if *stage == 0 => {
            let Some(version) = p["protocolVersion"].as_str() else {
                return Some(rpc_error(id, -32602, "Expected protocolVersion"));
            };
            *stage = 1;
            json!({"protocolVersion":match version{"2025-03-26"|"2025-06-18"=>version,_=>"2025-11-25"},"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"bigip-offline","version":env!("CARGO_PKG_VERSION")}})
        }
        _ if *stage != 2 => {
            return Some(rpc_error(
                id,
                -32002,
                "Initialize and send notifications/initialized first",
            ))
        }
        "tools/list" => json!({"tools":OPS.iter().map(|(n,d)|tool(n,d)).collect::<Vec<_>>()}),
        "tools/call" => {
            let Some(op) = p["name"]
                .as_str()
                .and_then(|s| s.strip_prefix("bigip_"))
                .filter(|n| OPS.iter().any(|(k, _)| k == n))
            else {
                return Some(rpc_error(id, -32602, "Unknown offline tool"));
            };
            let r = call(op, p["arguments"].clone());
            let bad = r["status"] == "ERROR" || r["status"] == "FAIL";
            let mut text = r.to_string();
            if text.len() > 4 * 1024 * 1024 {
                return Some(rpc_error(
                    id,
                    -32001,
                    "Result exceeds 4 MiB. Use the local CLI.",
                ));
            }
            if text.len() > 65536 {
                text = json!({"status":r["status"],"message":"Full result in structuredContent."})
                    .to_string()
            }
            json!({"isError":bad,"structuredContent":r,"content":[{"type":"text","text":text}]})
        }
        _ => return Some(rpc_error(id, -32601, "Method not found")),
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}
pub fn mcp() -> std::io::Result<()> {
    let mut stage = 0;
    let mut input = std::io::stdin().lock();
    let mut out = std::io::stdout().lock();
    loop {
        let mut data = Vec::new();
        if input
            .by_ref()
            .take(LIMIT as u64 + 1)
            .read_until(b'\n', &mut data)?
            == 0
        {
            break;
        }
        if data.len() > LIMIT {
            writeln!(
                out,
                "{}",
                rpc_error(&Value::Null, -32600, "Message too large")
            )?;
            break;
        }
        let reply = match json_doc(&data) {
            Some(v) => rpc(&v, &mut stage),
            None => Some(rpc_error(&Value::Null, -32700, "Parse error")),
        };
        if let Some(v) = reply {
            writeln!(out, "{v}")?;
            out.flush()?
        }
    }
    Ok(())
}
fn respond(w: &mut TcpStream, status: &str, v: Value) -> std::io::Result<()> {
    let data = v.to_string();
    write!(w,"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",data.len(),data)
}
fn handle(mut s: TcpStream, auth: &str, port: u16) -> std::io::Result<()> {
    let timeout = Duration::from_secs(8);
    s.set_write_timeout(Some(timeout))?;
    s.set_read_timeout(Some(timeout))?;
    let mut reader = BufReader::new(s.try_clone()?);
    let mut headers = std::collections::BTreeMap::new();
    let mut budget = 16384;
    let mut line = String::new();
    let t = Instant::now();
    macro_rules! stop{($code:expr)=>{{
  respond(&mut s,$code,json!({"status":"ERROR","message":$code}))?;
  s.shutdown(std::net::Shutdown::Write)?;
  s.set_read_timeout(Some(Duration::from_millis(75)))?;
  let mut drain=[0;8192];
  for _ in 0..8{if !matches!(reader.read(&mut drain),Ok(n) if n>0){break}}
  return Ok(());
 }}}
    let mut route = String::new();
    loop {
        line.clear();
        if t.elapsed() > timeout || budget == 0 {
            stop!("400 Bad Request")
        }
        let n = reader.by_ref().take(budget).read_line(&mut line)?;
        budget -= n as u64;
        if !line.ends_with("\r\n") || !line.is_ascii() {
            stop!("400 Bad Request")
        }
        if route.is_empty() {
            route = line.trim_end().into();
            if route.is_empty() {
                stop!("400 Bad Request")
            }
            continue;
        }
        if line == "\r\n" {
            break;
        }
        let Some((key, v)) = line.split_once(':') else {
            stop!("400 Bad Request")
        };
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || headers
                .insert(key.to_ascii_lowercase(), v.trim().to_string())
                .is_some()
        {
            stop!("400 Bad Request")
        }
    }
    let field = |k: &str| headers.get(k).map_or("", String::as_str);
    if field("host") != format!("127.0.0.1:{port}")
        || headers.contains_key("origin")
        || headers.contains_key("transfer-encoding")
        || headers.contains_key("expect")
    {
        stop!("400 Bad Request")
    }
    if field("authorization") != auth {
        stop!("401 Unauthorized")
    }
    if route == "GET /healthz HTTP/1.1" {
        return respond(
            &mut s,
            "200 OK",
            json!({"status":"OK","version":env!("CARGO_PKG_VERSION")}),
        );
    }
    let Some(op) = route
        .strip_prefix("POST /v1/")
        .and_then(|v| v.strip_suffix(" HTTP/1.1"))
        .filter(|n| OPS.iter().any(|(k, _)| k == n))
    else {
        stop!("404 Not Found")
    };
    if field("content-type").split(';').next() != Some("application/json") {
        stop!("415 Unsupported Media Type")
    }
    let Ok(n) = field("content-length").parse::<usize>() else {
        stop!("411 Length Required")
    };
    if n > LIMIT {
        stop!("413 Content Too Large")
    }
    let mut body = vec![0; n];
    let mut offset = 0;
    while offset < n {
        if t.elapsed() > timeout {
            stop!("408 Request Timeout")
        }
        let bytes = reader.read(&mut body[offset..])?;
        if bytes == 0 {
            stop!("400 Bad Request")
        }
        offset += bytes;
    }
    let Some(q) = json_doc(&body) else {
        stop!("400 Bad Request")
    };
    let v = call(op, q);
    respond(
        &mut s,
        if v["status"] == "ERROR" {
            "400 Bad Request"
        } else {
            "200 OK"
        },
        v,
    )
}
pub fn serve(port: &str) -> std::io::Result<()> {
    let token = env::var("BIGIP_OFFLINE_TOKEN").unwrap_or_default();
    if !(32..=256).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(std::io::Error::other(
            "Set BIGIP_OFFLINE_TOKEN to 32–256 non-space ASCII characters.",
        ));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| std::io::Error::other("Specify a local port."))?;
    let socket = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))?;
    let actual = socket.local_addr()?.port();
    eprintln!("Listening on 127.0.0.1:{actual}");
    let auth = format!("Bearer {token}");
    for s in socket.incoming() {
        let _ = handle(s?, &auth, actual);
    }
    Ok(())
}
