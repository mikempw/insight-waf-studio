use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    process::{Command, Stdio},
};
const CLI: &str = env!("CARGO_BIN_EXE_bigip-offline");
const AUTH: &str = "local-test-token-only-0123456789abcdef";
#[test]
fn mcp() {
    let mut child = Command::new(CLI)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut s = child.stdin.take().unwrap();
    for r in [
        json!({"jsonrpc":"2.0","id":0,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"bigip_verify","arguments":{"mode":"transaction","base":include_str!("../examples/risk.conf"),"change":include_str!("../examples/risk.tmsh")}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"bigip_verify-on-trusted-device"}}),
    ] {
        writeln!(s, "{r}").unwrap()
    }
    drop(s);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let rows: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0]["error"]["code"], -32002);
    assert_eq!(rows[2]["result"]["tools"].as_array().unwrap().len(), 11);
    assert_eq!(
        rows[3]["result"]["structuredContent"]["rollback_gate"]["verified"],
        true
    );
    assert_eq!(rows[4]["error"]["code"], -32602);
}
#[test]
fn authenticated_local_api() {
    let mut child = Command::new(CLI)
        .args(["serve", "0"])
        .env("BIGIP_OFFLINE_TOKEN", AUTH)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let host = line.split_whitespace().last().unwrap();
    let call = |path: &str, extra: &str, body: &str| {
        let mut s = TcpStream::connect(host).unwrap();
        s.write_all(format!("POST /v1/{path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n{body}",body.len()).as_bytes()).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut buf = String::new();
        s.read_to_string(&mut buf).unwrap();
        buf
    };
    let header = format!("Authorization: Bearer {AUTH}\r\n");
    let bad = call("verify", "", "{}");
    let origin = call(
        "verify",
        &format!("{header}Origin: https://example.invalid\r\n"),
        "{}",
    );
    let ok=call("verify",&header,&json!({"mode":"transaction","base":include_str!("../examples/risk.conf"),"change":"modify ltm virtual orders-api disabled"}).to_string());
    let path = call("apply", &header, "{}");
    let dup = call("verify", &header, r#"{"base":"a","base":"b"}"#);
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(bad.starts_with("HTTP/1.1 401"));
    assert!(origin.starts_with("HTTP/1.1 400"));
    assert!(dup.starts_with("HTTP/1.1 400"));
    assert!(path.starts_with("HTTP/1.1 404"));
    let v: Value = serde_json::from_str(ok.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(v["rollback_gate"]["status"], "BLOCKED");
}
#[test]
fn no_public_listener() {
    assert!(!Command::new(CLI)
        .args(["serve", "0"])
        .env_remove("BIGIP_OFFLINE_TOKEN")
        .output()
        .unwrap()
        .status
        .success())
}
#[test]
fn reject_unknown() {
    assert_eq!(
        bigip_offline::job(
            r#"{"operation":"verify","base":"ltm pool /Common/p {}","mode":"audit","apply":true}"#,
            0
        )["status"],
        "ERROR"
    )
}
#[test]
fn no_duplicate() {
    assert_eq!(
        bigip_offline::job(r#"{"operation":"verify","operation":"package"}"#, 0)["status"],
        "ERROR"
    )
}
