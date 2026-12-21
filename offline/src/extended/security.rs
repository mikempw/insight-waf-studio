use super::*;
const CLIENT: &str = "ltm profile client-ssl";
const SERVER: &str = "ltm profile server-ssl";
const CERT: &str = "sys file ssl-cert";
const KEY: &str = "sys file ssl-key";
fn expiry(o: &Obj, now: u64) -> Option<(&'static str, &'static str)> {
    let until = val(o, "expiration-date")?.parse::<u64>().ok()?;
    if now == 0 || until == 0 {
        return Some((
            "CERT_TIME",
            "Certificate validity cannot be determined from this timestamp.",
        ));
    }
    if until <= now {
        return Some((
            "CERT_EXPIRED",
            "Certificate metadata indicates expiration. Check the certificate inventory.",
        ));
    }
    if until - now <= 30 * 86400 {
        return Some((
            "CERT_EXPIRING",
            "Certificate metadata indicates expiration within 30 days.",
        ));
    }
    None
}
impl Scan<'_, '_> {
    pub(super) fn file(&mut self, i: &Item) {
        let o = i.o;
        if o.kind == CERT {
            if let Some((code, msg)) = expiry(o, self.now) {
                self.note(i, "expiration-date", code, msg, false)
            }
            if o.fields.contains_key("expiration-date")
                && val(o, "expiration-date")
                    .and_then(|t| t.parse::<u64>().ok())
                    .is_none()
            {
                self.note(
                    i,
                    "expiration-date",
                    "CERT_TIME",
                    "Expected certificate expiration in POSIX seconds.",
                    false,
                )
            }
            self.reference(i, "issuer-cert", CERT)
        }
        self.note(i,"","FILE_CONTENT","File metadata only. Certificate contents, chain trust and key matching were not verified.",false)
    }
    fn file_link(&mut self, i: &Item, field: &str, kind: &str, name: &str, line: usize) {
        if !present(Some(name)) {
            return;
        }
        self.link(i, field, kind, name, line);
        if kind == CERT && i.active {
            let key = format!("{kind} {}", name.trim_matches('"'));
            if let Some(o) = self.state.get(&key) {
                if let Some((code, msg)) = expiry(o, self.now) {
                    if !self.audit && !self.changed.contains(&key) {
                        self.note(i, field, code, &format!("{key}. {msg}"), false)
                    }
                } else if val(o, "expiration-date")
                    .and_then(|v| v.parse::<u64>().ok())
                    .is_none()
                {
                    self.note(
                        i,
                        field,
                        "CERT_NO_DATE",
                        "No usable expiration metadata for the referenced certificate.",
                        false,
                    );
                }
            }
        }
    }
    pub(super) fn ssl_context(&mut self, i: &Item) {
        for (t, sub) in pairs(list(i.o, "profiles")) {
            let context = sub
                .unwrap_or_default()
                .windows(2)
                .find(|p| p[0].word == "context")
                .map(|p| p[1].word);
            for (kind, wrong) in [(CLIENT, "serverside"), (SERVER, "clientside")] {
                let k = format!("{kind} {}", t.word);
                if context == Some(wrong)
                    && (self.state.contains_key(&k) || builtin(kind, t.word))
                    && (i.active || self.changed.contains(&k))
                {
                    self.emit(
                        i,
                        "profiles",
                        "SSL_CONTEXT",
                        "Client or server SSL profile is explicitly attached on the opposite side.",
                        true,
                    )
                }
            }
        }
    }
    pub(super) fn ssl(&mut self, i: &Item) {
        let o = i.o;
        let client = o.kind == CLIENT;
        if o.fields.contains_key("renegotiation") {
            if client && self.release==Some([17,5,1,6]) && val(o,"defaults-from")==Some("/Common/clientssl") {
                self.enums(i,&["renegotiation"],&["enabled","disabled"]);
            } else {
                self.note(i,"renegotiation","RENEGOTIATION_SCOPE","Review this TLS setting against the parent profile and target version.",false);
            }
        }
        self.supported(
            i,
            &[
                "defaults-from",
                "cert",
                "key",
                "chain",
                "ca-file",
                "client-cert-ca",
                "cert-key-chain",
                "cipher-group",
                "ciphers",
                "options",
                "mode",
                "sni-default",
                "sni-require",
                "server-name",
                "peer-cert-mode",
                "proxy-ssl",
                "proxy-ssl-passthrough",
                "proxy-ca-cert",
                "proxy-ca-key",
                "renegotiation",
            ],
        );
        self.reference(i, "defaults-from", &o.kind);
        self.reference(i, "cipher-group", "ltm cipher group");
        self.enums(
            i,
            &["mode", "proxy-ssl", "proxy-ssl-passthrough"],
            &["enabled", "disabled"],
        );
        for (field, kind) in [("proxy-ca-cert", CERT), ("proxy-ca-key", KEY)] {
            if o.fields.contains_key(field) {
                self.reference(i, field, kind);
                if client && self.release.is_some_and(|v| v >= [14, 0, 0, 0]) {
                    self.note(i,field,"VERSION_PROXY_CA","TMOS 14.0 deprecated this proxy CA setting. Review cert-key-chain with CA usage.",false)
                } else if !client {
                    self.note(
                        i,
                        field,
                        "SSL_PROXY_CA",
                        "Review this setting on server SSL profiles.",
                        false,
                    )
                }
            }
        }
        self.enums(i, &["sni-default", "sni-require"], &["true", "false"]);
        self.enums(i, &["peer-cert-mode"], &["ignore", "request", "require"]);
        for (field, kind) in [
            ("cert", CERT),
            ("chain", CERT),
            ("key", KEY),
            ("ca-file", CERT),
            ("client-cert-ca", CERT),
        ] {
            if let Some(f) = o.fields.get(field) {
                if let Some(name) = f.val() {
                    self.file_link(i, field, kind, name, f.line)
                } else {
                    self.note(i, field, "SSL_FILE", "Expected one file reference.", true)
                }
            }
        }
        if present(val(o, "cert")) != present(val(o, "key")) {
            self.note(
                i,
                "",
                "SSL_PAIR",
                "Only one side of the certificate/key pair is explicit. Check inheritance.",
                false,
            )
        }
        if let Some(f) = o.fields.get("cert-key-chain") {
            let entries = list(o, "cert-key-chain");
            if entries.is_empty() || !client {
                self.note(
                    i,
                    "cert-key-chain",
                    "CHAIN_FORMAT",
                    "Review empty or unsupported cert-key-chain structure.",
                    false,
                )
            }
            let mut seen = Set::new();
            for (label, b) in pairs(entries) {
                let (params, dup) = fields(b.unwrap_or_default(), f.source);
                if !seen.insert(label.word) || dup {
                    self.note(
                        i,
                        "cert-key-chain",
                        "CHAIN_DUPLICATE",
                        "Duplicate certificate chain label or setting.",
                        true,
                    )
                }
                if !["cert", "key"]
                    .iter()
                    .all(|p| present(params.get(p).and_then(Field::val)))
                {
                    self.note(
                        i,
                        "cert-key-chain",
                        "CHAIN_PAIR",
                        "Each explicit chain entry needs both a certificate and a key.",
                        true,
                    )
                }
                for (p, a) in params {
                    match p {
                        "key" | "cert" | "chain" => {
                            if let Some(name) = a.val() {
                                self.file_link(
                                    i,
                                    "cert-key-chain",
                                    if p == "key" { KEY } else { CERT },
                                    name,
                                    a.line,
                                )
                            } else {
                                self.note(
                                    i,
                                    "cert-key-chain",
                                    "SSL_FILE",
                                    "Malformed file reference.",
                                    true,
                                )
                            }
                        }
                        "passphrase" => {}
                        "usage" if matches!(a.val(), Some("SERVER" | "CA" | "server" | "ca")) => {}
                        _ => self.note(
                            i,
                            "cert-key-chain",
                            "CHAIN_OPTIONS",
                            "Review additional certificate chain options.",
                            false,
                        ),
                    }
                }
            }
        } else if client && !present(val(o, "cert")) && !present(val(o, "defaults-from")) {
            self.note(
                i,
                "",
                "SSL_IDENTITY",
                "Client SSL profile has no explicit identity or parent to inspect.",
                false,
            )
        }
        if present(val(o, "ciphers")) && present(val(o, "cipher-group")) {
            self.note(
                i,
                "ciphers",
                "CIPHER_SELECTION",
                "Both cipher string and cipher group are set. Confirm effective selection.",
                false,
            )
        }
        if o.fields.contains_key("options") {
            let opts = list(o, "options");
            if opts.iter().any(|t| t.word == "no-tlsv1.3")
                && self.release.is_some_and(|r| r < [14, 0, 0, 0])
            {
                self.note(
                    i,
                    "options",
                    "VERSION_TLS13",
                    "TLS 1.3 settings require review on targets before 14.0.",
                    false,
                )
            }
            if val(o, "options") != Some("none")
                && (opts.is_empty()
                    || opts.iter().any(|t| {
                        !matches!(
                            t.word,
                            "no-tlsv1.3"
                                | "no-tlsv1.2"
                                | "no-tlsv1.1"
                                | "no-tlsv1"
                                | "no-sslv3"
                                | "no-ssl"
                                | "no-tls"
                                | "dont-insert-empty-fragments"
                                | "no-session-resumption-on-renegotiation"
                        )
                    }))
            {
                self.note(
                    i,
                    "options",
                    "SSL_OPTIONS",
                    "Review additional SSL options.",
                    false,
                )
            }
        }
    }
    pub(super) fn cipher(&mut self, i: &Item) {
        let o = i.o;
        if o.kind == "ltm cipher group" {
            for f in ["allow", "require", "exclude"] {
                for (t, _) in pairs(list(o, f)) {
                    self.link(i, f, "ltm cipher rule", t.word, t.line)
                }
            }
            self.note(i,"","CIPHER_GROUP","Rule references inspected. Effective cipher selection requires separate validation.",false);
            return;
        }
        let raw = val(o, "dh-groups").unwrap_or("").trim_matches('"');
        let mut checked = false;
        for part in raw.split([':', ',', ' ']) {
            let (minimum, label) = match part.to_ascii_lowercase().as_str() {
                "x25519mlkem768" => ([17, 5, 1, 0], "17.5.1"),
                "secp384r1mlkem1024" | "secp256r1mlkem768" => ([21, 1, 0, 0], "21.1.0"),
                "x25519_kyber768" => ([17, 5, 0, 0], "17.5.0"),
                _ => continue,
            };
            checked = true;
            match self.release{
    None=>self.emit(i,"dh-groups","VERSION_UNKNOWN","Set the target TMOS release to check named hybrid group availability.",false),
    Some(v) if v<minimum=>self.emit(i,"dh-groups","VERSION_GROUP",&format!("This named group has a documented release threshold of {label}. Check the requested target."),false),
    _=>{}
   }
        }
        if !checked
            || o.fields
                .keys()
                .any(|p| !matches!(*p, "dh-groups" | "description"))
        {
            self.note(
                i,
                "",
                "CIPHER_RULE",
                "Only selected named group release thresholds are checked.",
                false,
            )
        } else if raw.split(':').count() > 1 || raw.contains([',', ' ']) {
            self.note(
                i,
                "dh-groups",
                "CIPHER_LIST",
                "Only recognized group version thresholds were checked for this list.",
                false,
            )
        }
    }
    pub(super) fn monitor(&mut self, i: &Item) {
        let o = i.o;
        self.supported(
            i,
            &[
                "defaults-from",
                "interval",
                "up-interval",
                "timeout",
                "time-until-up",
                "destination",
                "send",
                "recv",
                "recv-disable",
                "reverse",
                "manual-resume",
                "transparent",
                "ssl-profile",
                "ip-dscp",
            ],
        );
        self.reference(i, "defaults-from", &o.kind);
        self.enums(
            i,
            &["manual-resume", "reverse", "transparent"],
            &["enabled", "disabled"],
        );
        for n in [
            "interval",
            "up-interval",
            "timeout",
            "time-until-up",
            "ip-dscp",
        ] {
            if o.fields.contains_key(n) {
                let x = val(o, n).and_then(|x| x.parse::<u32>().ok());
                if x.is_none() || n == "ip-dscp" && x.unwrap() > 63 {
                    self.note(
                        i,
                        n,
                        "MONITOR_NUMBER",
                        "Invalid unsigned monitor value or DSCP outside 0 through 63.",
                        true,
                    )
                } else if x == Some(0) && matches!(n, "interval" | "timeout") {
                    self.note(
                        i,
                        n,
                        "MONITOR_ZERO",
                        "Confirm zero monitor timing on this target.",
                        false,
                    )
                }
            }
        }
        let interval = val(o, "interval").and_then(|v| v.parse::<u32>().ok());
        let timeout = val(o, "timeout").and_then(|v| v.parse::<u32>().ok());
        if let (Some(a), Some(b)) = (
            interval,
            val(o, "up-interval").and_then(|n| n.parse::<u32>().ok()),
        ) {
            if a > 0 && b > 0 && a.max(b) % a.min(b) != 0 {
                self.note(i,"up-interval","MONITOR_CADENCE","Consider making the longer interval a multiple of the shorter interval for even distribution.",false);
            }
        }
        if matches!((interval,timeout),(Some(a),Some(b))if b<=a) {
            self.note(
                i,
                "timeout",
                "MONITOR_TIMING",
                "Timeout does not exceed the check interval. Confirm intended timing.",
                false,
            )
        }
        if let Some(d) = val(o, "destination") {
            let sep = if d.matches(':').count() > 1 { '.' } else { ':' };
            let valid = d.rsplit_once(sep).is_some_and(|(h, p)| {
                (p == "*" || p.parse::<u16>().is_ok())
                    && (h == "*"
                        || h.split('%')
                            .next()
                            .unwrap_or("")
                            .parse::<std::net::IpAddr>()
                            .is_ok())
            });
            if !valid {
                self.note(
                    i,
                    "destination",
                    "MONITOR_DESTINATION",
                    "Expected *:*, *:port, or a literal endpoint.",
                    false,
                )
            }
        }
        for n in ["send", "recv", "recv-disable", "destination"] {
            if o.fields.contains_key(n) && val(o, n).is_none() {
                self.note(i, n, "MONITOR_SETTING", "Malformed monitor setting.", false)
            }
        }
        if o.kind != "ltm monitor tcp" {
            let reverse = val(o, "reverse") == Some("enabled");
            let disabled = present(val(o, "recv-disable"));
            if reverse && disabled {
                self.note(
                    i,
                    "recv-disable",
                    "MONITOR_REVERSE",
                    "Reverse mode cannot be combined with recv-disable.",
                    true,
                )
            }
            if (reverse || disabled) && !present(val(o, "recv")) {
                self.note(
                    i,
                    "recv",
                    "MONITOR_RECV",
                    "A receive string is required. Confirm any inherited value.",
                    o.fields.contains_key("recv"),
                )
            }
            if reverse && !present(val(o, "send")) {
                self.note(
                    i,
                    "send",
                    "MONITOR_SEND",
                    "Reverse mode requires send and recv. Confirm inherited settings.",
                    o.fields.contains_key("send"),
                )
            }
        }
        if o.fields.contains_key("ssl-profile") {
            if o.kind != "ltm monitor https" {
                self.note(
                    i,
                    "ssl-profile",
                    "MONITOR_PROFILE",
                    "Only HTTPS monitor SSL references are modeled.",
                    false,
                )
            } else {
                self.reference(i, "ssl-profile", SERVER)
            }
        }
        if o.kind == "ltm monitor https" && self.release.is_some_and(|v| v >= [13, 1, 0, 0]) {
            for key in ["cert", "key", "cipherlist", "compatibility"] {
                if o.fields.contains_key(key) {
                    self.emit(
                        i,
                        key,
                        "VERSION_MONITOR",
                        "Legacy HTTPS monitor setting deprecated since 13.1. Check ssl-profile.",
                        false,
                    )
                }
            }
        }
    }
}
