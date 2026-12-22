// No device access is exposed through web, REST, MCP or the generic review route.
use super::*;
use bigip_offline::messages;
use ring::digest::{digest, SHA256};
const PROBE: &str = include_str!("probe.sh");
pub fn sha(b: &[u8]) -> String {
    digest(&SHA256, b)
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}
fn hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) && s != sha(b"")
}
fn numeric(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
}
pub struct Device {
    target: String,
    hosts: String,
    identity: String,
    account: String,
}
impl Device {
    pub fn new(target: &str, hosts: &str, key: &str) -> Result<Self, Value> {
        if !target_ok(target) {
            return Err(trusted_error("Expected a username and literal lab IP."));
        }
        let path = |s: &str| -> Result<String, Value> {
            let p = Path::new(s)
                .canonicalize()
                .map_err(|_| trusted_error("Missing SSH key or pinned host file."))?;
            if !p.is_file()
                || !p
                    .as_os_str()
                    .as_encoded_bytes()
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(b))
            {
                return Err(trusted_error(
                    "Choose regular SSH files at simple absolute paths.",
                ));
            }
            Ok(p.to_string_lossy().into_owned())
        };
        let hosts = path(hosts)?;
        let identity = path(key)?;
        let pins = read(&hosts)?;
        if pins.trim().is_empty()
            || pins
                .lines()
                .filter(|l| !l.trim_start().starts_with('#'))
                .any(|s| {
                    s.split_whitespace()
                        .next()
                        .is_some_and(|p| p.contains(['*', '?']) || p.starts_with('@'))
                })
        {
            return Err(trusted_error(
                "Use a dedicated known_hosts file with exact host pins.",
            ));
        }
        let account = sha(format!("{target}\n{pins}").as_bytes());
        Ok(Self {
            target: target.into(),
            hosts,
            identity,
            account,
        })
    }
    fn ssh(&self, script: &str) -> Command {
        let mut cmd = Command::new("/usr/bin/ssh");
        cmd.args([
            "-F",
            "/dev/null",
            "-T",
            "-oBatchMode=yes",
            "-oStrictHostKeyChecking=yes",
            "-oGlobalKnownHostsFile=/dev/null",
            "-oUpdateHostKeys=no",
            "-oIdentitiesOnly=yes",
            "-oIdentityAgent=none",
            "-oForwardAgent=no",
            "-oClearAllForwardings=yes",
            "-oConnectTimeout=10",
            "-oServerAliveInterval=10",
            "-oServerAliveCountMax=2",
            "-oPreferredAuthentications=publickey",
        ])
        .arg(format!("-oUserKnownHostsFile={}", self.hosts))
        .args(["-i", &self.identity, "--", &self.target])
        .arg(format!(
            "/bin/bash -c '{}'",
            script.replace('\'', "'\"'\"'")
        ));
        cmd
    }
    pub fn probe(&self) -> Result<Value, Value> {
        let s = format!("{PROBE}\n{}\n{}", include_str!("interactive.sh"), include_str!("transport-probe.sh"));
        let raw = exchange(self.ssh(&s), String::new())?;
        if raw == "INTERACTIVE_ONLY" {
            return Err(trusted_error("This lab requires interactive TMSH. Noninteractive validation is unsupported. No candidate sent."));
        }
        if raw == "UNCONFIRMED" {
            return Err(trusted_error("Transaction transport unconfirmed. No candidate sent. Inspect the lab."));
        }
        if let Some(line) = raw.strip_prefix("PTY ") {
            let mut profile = parse_profile(line, &self.account)?;
            if profile["target"] != "17.5.1.6" || profile["build"] != "0.0.25" {
                return Err(trusted_error("Unqualified interactive transport build."));
            }
            profile["transport"] = json!("interactive");
            return Ok(profile);
        }
        parse_profile(&raw, &self.account)
    }
    // The scoped running listing is confidential. Never trim it or accept
    // any difference from the hash established by the two probe snapshots.
    pub fn export_ltm(&self, profile: &Value) -> Result<String, Value> {
        let cmd = self.ssh(&format!("{PROBE}\nscoped_ltm"));
        let text = exchange_bounded(cmd, String::new(), 8 * 1024 * 1024)?;
        if text.trim().is_empty() {
            return Err(trusted_error("The lab has no visible LTM objects. Use a lab baseline with an existing test pool and member."));
        }
        align(profile, &text, "", profile["target"].as_str().unwrap_or(""))?;
        Ok(text)
    }
    pub fn verify(&self, profile: &Value, mode: &str, raw: &str) -> Result<Value, Value> {
        self.verify_payload(profile, mode, prepare(mode, raw)?)
    }
    // Only the strictly verified, generated inverse may use the extra delete forms.
    pub fn rehearse(&self, profile: &Value, forward: &str, inverse: &str) -> Result<Value, Value> {
        self.verify_payload(profile, "transaction", recovery_payload(forward, inverse)?)
    }
    fn verify_payload(&self, profile: &Value, mode: &str, payload: String) -> Result<Value, Value> {
        let observed = self.probe()?;
        if observed != *profile {
            return Err(trusted_error("Lab identity, build, HA, provisioning or running configuration differs. Candidate withheld."));
        }
        let script = remote_script(&payload, mode, &observed);
        let marker = exchange(self.ssh(&script), payload)?;
        let mut v = classify(&marker)?;
        v["unchanged"] = json!(true);
        v["profile_sha256"] = json!(sha(observed.to_string().as_bytes()));
        v["mode"] = json!(mode);
        Ok(v)
    }
}
fn parse_profile(raw: &str, account: &str) -> Result<Value, Value> {
    if raw.split_whitespace().nth(5) == Some(sha(b"").as_str()) {
        return Err(trusted_error("Empty scoped LTM export. A nonempty test baseline is required. No candidate sent."));
    }
    let parts = raw.split_whitespace().collect::<Vec<_>>();
    if let [target, build, level, "Standalone", all, ltm, net] = parts.as_slice() {
        if numeric(target)
            && target.contains('.')
            && numeric(build)
            && matches!(*level, "nominal" | "minimum" | "dedicated")
            && hash(all)
            && hash(ltm)
            && net.len() == 64
            && net.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Ok(
                json!({"schema":"bigip-offline/lab-v1","account_sha256":account,"target":target,"build":build,"ltm_level":level,"ha":"Standalone","running_sha256":all,"ltm_sha256":ltm,"network_sha256":net,"permission_probe":"read-and-discard"}),
            );
        }
    }
    Err(trusted_error(
        "Cannot establish standalone LTM profile from the probe. No candidate sent.",
    ))
}
pub fn align(p: &Value, base: &str, net: &str, target: &str) -> Result<(), Value> {
    let field = |k: &str| p[k].as_str().unwrap_or("");
    if !hash(field("account_sha256"))
        || !hash(field("running_sha256"))
        || !numeric(field("build"))
        || !matches!(field("ltm_level"), "minimum" | "nominal" | "dedicated")
        || p["permission_probe"] != "read-and-discard"
        || p["schema"] != "bigip-offline/lab-v1"
        || p["ha"] != "Standalone"
        || p["target"] != target
        || target.is_empty()
        || p["ltm_sha256"] != sha(base.as_bytes())
        || (!net.is_empty() && p["network_sha256"] != sha(net.as_bytes()))
    {
        return Err(trusted_error("Local running export, network companion or release does not match the pinned lab profile."));
    }
    Ok(())
}
fn remote_script(payload: &str, mode: &str, observed: &Value) -> String {
    // Only locally computed hashes, trusted constants and byte counts enter this script.
    let line = [
        "target",
        "build",
        "ltm_level",
        "ha",
        "running_sha256",
        "ltm_sha256",
        "network_sha256",
    ]
    .map(|k| observed[k].as_str().unwrap())
    .join(" ");
    let interactive = mode == "transaction" && observed["transport"] == "interactive";
    let invocation = if interactive {
        r#"validate_interactive "$tmp""#
    } else if mode == "transaction" {
        r#"tmsh -q -c "$(cat "$tmp")""#
    } else {
        r#"tmsh load sys config verify merge file "$tmp""#
    };
    let mut body = String::from(PROBE);
    if interactive {
        body.push_str(include_str!("interactive.sh"));
        body.push_str(r#"
validate_interactive() {
    local wrapped inner result
    local -a commands
    wrapped=$(cat "$1") || return 1
    inner=${wrapped#create cli transaction; }
    inner=${inner%; submit cli transaction validate-only}
    IFS=';' read -r -a commands <<< "$inner" || return 1
    for i in "${!commands[@]}"; do commands[$i]=${commands[$i]# }; done
    (( ${#commands[@]} > 0 )) || return 1
    result=$(interactive_check "${commands[@]}") && [ "$result" = CLEAN ]
}
"#);
    }
    body.push_str(&r#"
tmp=$(mktemp /var/tmp/bigip-offline.XXXXXXXX) || exit 72
trap 'rm -f -- "$tmp"' EXIT
trap 'exit 73' HUP INT TERM
cat > "$tmp" || exit 74
[ "$(wc -c < "$tmp")" -eq @LEN@ ] && [ "$(digest < "$tmp")" = @PAYLOAD@ ] || exit 75
before=$(snapshot) || exit 76
[ "$(printf %s "$before" | digest)" = @STATE@ ] || exit 77
reply=$(@COMMAND@ 2>&1)
rc=$?
rm -f -- "$tmp" || exit 78
trap - EXIT
after=$(snapshot) || exit 79
[ "$after" = "$before" ] || { echo CHANGED; exit 0; }
ids=$(printf '%s\n' "$reply" | grep -Eio '(^|[^[:alnum:]])[0-9a-f]{8}:3:' | grep -Eio '[0-9a-f]{8}' | tr 'A-F' 'a-f' | sort -u)
if [ "$rc" -eq 0 ] && [ -z "$ids" ]; then
 case "${reply,,}" in
  *error*|*fail*|*denied*|*warning*|*invalid*|*unknown*|*not\ found*) echo UNKNOWN ;;
  "") echo VERIFIED ;;
  *) echo UNKNOWN ;;
 esac
elif [ "$rc" -ne 0 ] && [[ "$ids" =~ ^[0-9a-f]{8}$ ]]; then printf 'REJECT %s\n' "$ids"
else echo UNKNOWN; fi
"#.replace("@LEN@",&payload.len().to_string()).replace("@PAYLOAD@",&sha(payload.as_bytes())).replace("@STATE@",&sha(line.as_bytes())).replace("@COMMAND@",invocation));
    body
}
fn classify(msg: &str) -> Result<Value, Value> {
    let (status,code)=match msg{
 "VERIFIED"=>("NATIVE_PASS",None),
 "CHANGED"=>return Err(trusted_error("Running configuration changed during validation. Stop and inspect the sandbox. No score.")),
 "UNKNOWN"=>("NATIVE_INCONCLUSIVE",None),
 s if s.strip_prefix("REJECT ").is_some_and(|c|c.len()==8&&c.bytes().all(|b|b.is_ascii_hexdigit()))=>("NATIVE_NONZERO",Some(&s[7..])),
 _=>return Err(trusted_error("Unexpected device response. No score."))
 };
    Ok(
        json!({"status":status,"observed_message_id":code,"native_verified":status=="NATIVE_PASS","category":code.and_then(messages::lookup)}),
    )
}
fn exchange(cmd: Command, input: String) -> Result<String, Value> {
    exchange_bounded(cmd, input, 4096).map(|v| v.trim().to_owned())
}
fn exchange_bounded(mut cmd: Command, input: String, limit: usize) -> Result<String, Value> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| trusted_error("Cannot start SSH."))?;
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap().take(limit as u64 + 1);
    let sender = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let reader = std::thread::spawn(move || {
        let mut buf = String::new();
        stdout.read_to_string(&mut buf).map(|_| buf)
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => break,
            Ok(Some(s)) if s.code()==Some(255)=> return Err(trusted_error("SSH failed. Check WSL routing, the independently trusted host key and the account identity. Inspect the lab before retrying.")),
            Ok(Some(s)) if s.code()==Some(70)=> return Err(trusted_error("Lab snapshot unavailable. Check standalone status, LTM provisioning, Bash and tmsh read permissions.")),
            Ok(Some(s)) if s.code()==Some(74)=> return Err(trusted_error("Lab state changed or transfer was incomplete. Stop and inspect the VE.")),
            Ok(None) if start.elapsed() < Duration::from_secs(90) => {
                std::thread::sleep(Duration::from_millis(20))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(trusted_error("SSH, permissions, preflight, timeout or cleanup failure. Result unknown. Inspect the VE before retrying."));
            }
        }
    }
    if !matches!(sender.join(), Ok(Ok(()))) {
        return Err(trusted_error("Incomplete delivery."));
    }
    match reader.join() {
        Ok(Ok(s)) if s.len() <= limit => Ok(s),
        _ => Err(trusted_error("Unexpected or oversized SSH reply.")),
    }
}
fn path(s: &str) -> bool {
    s.len() <= 180
        && s.starts_with('/')
        && s[1..].contains('/')
        && s[1..].split('/').all(|p| {
            !matches!(p, "" | "." | "..")
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
}
fn allowed(kind: &str, field: &str, value: &str) -> bool {
    match (kind, field) {
        ("pool", "monitor") | ("virtual", "pool") => path(value),
        ("node", "connection-limit") | ("pool", "min-active-members") => {
            value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<u32>().is_ok()
        }
        ("pool", "load-balancing-mode") => matches!(
            value,
            "round-robin" | "ratio-member" | "least-connections-member"
        ),
        ("virtual", "destination") => value.rsplit_once(':').is_some_and(|(a, p)| {
            path(a)
                && a.rsplit('/')
                    .next()
                    .unwrap_or("")
                    .parse::<std::net::Ipv4Addr>()
                    .is_ok()
                && p.parse::<u16>().is_ok()
        }),
        _ => false,
    }
}
pub fn prepare(mode: &str, raw: &str) -> Result<String, Value> {
    prepare_scoped(mode, raw, false)
}
fn recovery_payload(forward: &str, inverse: &str) -> Result<String, Value> {
    prepare("transaction", forward)?;
    if inverse.trim().is_empty() {
        return Err(trusted_error("Missing generated inverse."));
    }
    prepare_scoped("transaction", &format!("{forward}\n{inverse}"), true)
}
fn prepare_scoped(mode: &str, raw: &str, recovery: bool) -> Result<String, Value> {
    let denied = || {
        trusted_error("Withheld. Use supported non-sensitive LTM fields with fully qualified paths. No scripts, wrappers or shell syntax.")
    };
    if raw.is_empty()
        || raw.len() > 32768
        || raw
            .bytes()
            .any(|c| !c.is_ascii_alphanumeric() && !b" \t\r\n/_.-:{}".contains(&c))
    {
        return Err(denied());
    }
    let low = raw.to_ascii_lowercase();
    if [
        "password",
        "passwd",
        "passphrase",
        "private",
        "secret",
        "credential",
        "bearer",
        "token",
        "api-key",
        "apikey",
        "authorization",
        "session-key",
        "community",
    ]
    .iter()
    .any(|w| low.contains(w))
    {
        return Err(denied());
    }
    if mode == "merge" {
        let tokens = raw.split_whitespace().collect::<Vec<_>>();
        if tokens.len() % 7 != 0 || tokens.len() > 7 * 50 || tokens.is_empty() {
            return Err(denied());
        }
        for stmt in tokens.chunks_exact(7) {
            match stmt {
                ["ltm", kind, n, "{", k, v, "}"] if path(n) && allowed(kind, k, v) => {}
                _ => return Err(denied()),
            }
        }
        if run("inventory", raw, "")["status"] != "LOADED" {
            return Err(denied());
        }
        return Ok(raw.to_owned());
    }
    if mode != "transaction" {
        return Err(denied());
    }
    let mut cmds = vec![];
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let mut t = line.split_whitespace().collect::<Vec<_>>();
        if t.first() == Some(&"tmsh") {
            t.remove(0);
        }
        match t.as_slice() {
            ["modify", "ltm", kind, n, k, v] if path(n) && allowed(kind, k, v) => {}
            ["create", "ltm", "virtual", n, "destination", dest, "ip-protocol", "tcp",
             "pool", pool, "profiles", "add", "{", "/Common/tcp", "{", "}", rest @ ..]
                if path(n) && path(pool) && allowed("virtual", "destination", dest)
                    && (rest == ["}"] || matches!(rest, [client, "{", "context", "clientside", "}", "}"] if path(client))) => {}
            ["create", "ltm", "node", n, "address", ip]
                if path(n) && ip.parse::<std::net::Ipv4Addr>().is_ok() => {}
            ["create", "ltm", "pool", n, "members", "add", "{", member, "{", "}", "}"]
                if path(n) && member.rsplit_once(':').is_some_and(|(node,port)|
                    path(node) && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|p| p>0)) => {}
            ["create", "ltm", "pool", n, "monitor", v] if path(n) && path(v) => {}
            ["delete", "ltm", "pool", n] if path(n) => {}
            ["delete", "ltm", "node" | "virtual", n] if recovery && path(n) => {}
            _ => return Err(denied()),
        }
        cmds.push(t.join(" "));
    }
    if cmds.is_empty() || cmds.len() > 50 {
        return Err(denied());
    }
    Ok(format!(
        "create cli transaction; {}; submit cli transaction validate-only",
        cmds.join("; ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    fn line() -> String {
        format!(
            "17.5.1.6 0.0.5 nominal Standalone {} {} {}",
            sha(b"all\n"),
            sha(b"ltm\n"),
            sha(b"net\n")
        )
    }
    fn profile() -> Value {
        parse_profile(&line(), &sha(b"account")).unwrap()
    }
    #[test]
    fn rejects_ha_drift_and_ambiguous_output() {
        for raw in [
            line().replace("Standalone", "In-Sync"),
            line().replace("nominal", "none"),
            line().replace("0.0.5", "other"),
            line().replace(&sha(b"all\n"), &sha(b"")),
            format!("extra {}", line()),
            String::new(),
        ] {
            assert!(parse_profile(&raw, "account").is_err())
        }
        assert!(align(&profile(), "ltm\n", "net\n", "17.5.1.6").is_ok());
        for (b, n, t) in [
            ("ltm", "net\n", "17.5.1.6"),
            ("ltm\n", "other", "17.5.1.6"),
            ("ltm\n", "net\n", "17.5.1"),
        ] {
            assert!(align(&profile(), b, n, t).is_err())
        }
    }
    #[test]
    fn remote_is_verify_only() {
        let s = remote_script("x", "merge", &profile());
        assert!(s.contains("tmsh load sys config verify merge file"));
        assert_eq!(s.matches("tmsh load").count(), 1);
        assert!(!s.contains("save sys"));
        let s=prepare("transaction","modify ltm pool /Common/p monitor /Common/http\ntmsh modify ltm virtual /Common/v pool /Common/p").unwrap();
        assert!(s.starts_with("create cli transaction; "));
        assert!(s.ends_with("; submit cli transaction validate-only"));
        assert_eq!(s.matches("submit").count(), 1);
    }
    #[test]
    fn bounded_listener() {
        let text = "create ltm virtual /Common/v destination /Common/198.51.100.20:443 ip-protocol tcp pool /Common/p profiles add { /Common/tcp { } /Common/clientssl { context clientside } }";
        assert!(prepare("transaction", text).is_ok());
        for (old, new) in [("443","65536"), ("clientside","serverside"), ("tcp pool","udp pool"), ("/Common/clientssl","../secret"), ("add","replace-all-with")] {
            assert!(prepare("transaction", &text.replace(old,new)).is_err());
        }
    }
    #[test]
    fn bounded_recovery() {
        let create = "create ltm node /Common/n address 192.0.2.81";
        let undo = "delete ltm node /Common/n";
        assert!(prepare("transaction", undo).is_err());
        assert!(recovery_payload(undo, create).is_err());
        assert!(recovery_payload(create, "").is_err());
        assert!(recovery_payload(create, "save sys config").is_err());
        assert!(recovery_payload(create, undo).unwrap().ends_with(
            "delete ltm node /Common/n; submit cli transaction validate-only"));
    }
    #[test]
    fn denied_syntax() {
        for s in [
            "list ltm pool /Common/a",
            "submit cli transaction",
            "save sys config",
            "run util bash",
            "modify sys global-settings hostname lab",
            "modify ltm pool /Common/a monitor /Common/http; list",
            "modify ltm pool /Common/p monitor /Common/*",
            "modify ltm pool /Common/p monitor /Common/../foo",
            "modify ltm pool /Common/p monitor /Common/http\ndelete cli transaction",
            "modify ltm pool /Common/a monitor /Common/api-token",
            "modify ltm node /Common/n connection-limit 0\rsubmit cli transaction",
            "modify ltm pool /Common/p description test",
            "modify ltm pool /Common/p monitor /Common/ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©",
            "ltm pool /Common/p { description bearer }",
            "ltm rule /Common/x { }",
            "ltm pool /Common/p { monitor /Common/mySecret }",
            "ltm pool /Common/p { monitor /Common/$value }",
            "ltm pool /Common/p { monitor /Common/http } # hidden",
        ] {
            assert!(
                prepare("transaction", s).is_err() && prepare("merge", s).is_err(),
                "{s}"
            )
        }
        assert!(prepare("transaction", &"delete ltm pool /Common/p\n".repeat(51)).is_err());
    }
    #[test]
    fn bounded_export_preserves_bytes() {
        let mk = || {
            let mut c = Command::new("printf");
            c.arg("abc\n");
            c
        };
        assert_eq!(exchange_bounded(mk(), String::new(), 4).unwrap(), "abc\n");
        assert!(exchange_bounded(mk(), String::new(), 3).is_err());
    }
    #[test]
    fn transport_limits() {
        for (code, msg, ok) in [
            (0, "UNKNOWN", true),
            (1, "VERIFIED", false),
            (0, "VERIFIED", true),
        ] {
            let mut c = Command::new("/bin/sh");
            c.args([
                "-c",
                "cat >/dev/null; echo \"$1\";exit \"$2\"",
                "stub",
                msg,
                &code.to_string(),
            ]);
            assert_eq!(exchange(c, String::from("x")).is_ok(), ok)
        }
        assert!(classify("VERIFIED\nwarning").is_err());
        assert!(classify("CHANGED").is_err());
        assert!(classify("REJECT 01070301").unwrap()["category"].is_string());
        assert!(classify("REJECT 99999999").unwrap()["category"].is_null());
    }
    #[test]
    fn verify_script_offline() {
        let dir = std::env::temp_dir().join(format!("offline-26-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let stub = dir.join("tmsh");
        fs::write(&stub,r#"#!/bin/bash
case "$*" in
 "-q show sys version") printf 'Version 17.5.1.6\nBuild 0.0.5\n';;
 "-q list sys provision ltm level") echo '    level nominal';;
 "-q show cm sync-status") echo "Status  $SYNC";;
 "-q -c cd /; list recursive") if [ -f drift ]; then echo changed; else echo all; fi;;
 "-q -c cd /; list ltm node recursive;"*) echo ltm;;
 "-q -c cd /; list net vlan recursive;"*) echo net;;
 "-q -c create cli transaction; delete cli transaction")
  case "$RESULT" in
    interactive) echo 'Batch mode transactions are only available in interactive mode' >&2; exit 1;;
    warning) echo WARNING;;
  esac
  exit 0;;
 *)
 if [[ "$1" == "load" ]];then
   [ "$#" -eq 7 ] && [ "$1 $2 $3 $4 $5 $6" = "load sys config verify merge file" ] && [ "$(cat "$7")" = "$EXPECTED" ] || exit 8
 else
   [ "$#" -eq 3 ] && [ "$3" = "$EXPECTED" ] && [[ "$3" == "create cli transaction;"*"submit cli transaction validate-only" ]] || exit 9
 fi
 touch checked
 case "$RESULT" in
 drift) touch drift;;
 unknown) echo '01070000:3: sensitive'; exit 1;;
 reject) echo '01070301:3: sensitive'; exit 1;;
 multi) echo '01070301:3: sensitive 01020036:3: more'; exit 1;;
 warning) echo WARNING;;
 ambiguous) echo "unexpected output";;
 esac;;
esac
"#).unwrap();
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
        let run = |s: &str, payload: &str, sync: &str, result: &str, actual: &str| {
            let mut cmd = Command::new("/bin/sh");
            cmd.current_dir(&dir)
                .env("PATH", ".:/usr/bin:/bin")
                .env("SYNC", sync)
                .env("RESULT", result)
                .env("EXPECTED", payload)
                .arg("-c")
                .arg(format!(
                    "/bin/bash -c '{}'",
                    s.replace("/var/tmp/", "./").replace('\'', "'\"'\"'")
                ));
            exchange(cmd, actual.to_string())
        };
        let transport = format!("{PROBE}\n{}", include_str!("transport-probe.sh"));
        for (result, expected) in [("interactive", "INTERACTIVE_ONLY"), ("warning", "UNCONFIRMED")] {
            assert_eq!(run(&transport, "", "Standalone", result, "").unwrap(), expected);
        }
        let pty = dir.join("pty");
        fs::write(&pty, include_str!("interactive-fixture.sh")).unwrap();
        let input = "create ltm node /Common/n address 192.0.2.7\ncreate ltm pool /Common/p members add { /Common/n:8080 { } }";
        let payload = prepare("transaction", input).unwrap();
        let mut interactive = profile();
        interactive["transport"] = json!("interactive");
        let script = remote_script(&payload, "transaction", &interactive)
            .replace("/bin/script", "/bin/bash ./pty");
        for scenario in ["pass", "no-batch", "partial", "invalid", "wrong-confirmation", "trailing"] {
            let result = run(&script, &payload, "Standalone", scenario, &payload).unwrap();
            assert_eq!(result, if scenario == "pass" { "VERIFIED" } else { "UNKNOWN" }, "{scenario}");
            let commands = fs::read_to_string(dir.join("commands")).unwrap();
            if scenario == "pass" {
                assert_eq!(commands, format!("create cli transaction\n{input}\nsubmit cli transaction validate-only\ndelete cli transaction\nquit\n"));
            }
            if scenario == "no-batch" {
                assert_eq!(commands, "create cli transaction\n");
            }
            if scenario == "partial" {
                assert!(!commands.contains("create ltm pool"));
            }
            fs::remove_file(dir.join("commands")).unwrap();
        }
        fs::remove_file(pty).unwrap();
        let sampled = run(&format!("{PROBE}\nsnapshot"), "", "Standalone", "", "").unwrap();
        assert_eq!(
            parse_profile(&sampled, &sha(b"account")).unwrap(),
            profile()
        );
        for (mode, input) in [
            (
                "transaction",
                "modify ltm pool /Common/p monitor /Common/http",
            ),
            ("merge", "ltm pool /Common/p { monitor /Common/http }"),
        ] {
            let payload = prepare(mode, input).unwrap();
            let s = remote_script(&payload, mode, &profile());
            assert!(run(&s, &payload, "In-Sync", "", &payload).is_err());
            assert!(run(&s, &payload, "Standalone", "", "incomplete").is_err());
            let mut mismatch = profile();
            mismatch["build"] = json!("0.0.6");
            assert!(run(
                &remote_script(&payload, mode, &mismatch),
                &payload,
                "Standalone",
                "",
                &payload
            )
            .is_err());
            assert!(!dir.join("checked").exists());
            for (result, want) in [
                ("pass", "VERIFIED"),
                ("reject", "REJECT 01070301"),
                ("warning", "UNKNOWN"),
                ("ambiguous", "UNKNOWN"),
                ("multi", "UNKNOWN"),
                ("unknown", "REJECT 01070000"),
                ("drift", "CHANGED"),
            ] {
                let marker = run(&s, &payload, "Standalone", result, &payload).unwrap();
                assert_eq!(marker, want);
                assert!(dir.join("checked").exists());
                fs::remove_file(dir.join("checked")).unwrap();
                if result == "drift" {
                    fs::remove_file(dir.join("drift")).unwrap()
                }
                assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
            }
        }
        fs::remove_file(stub).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
