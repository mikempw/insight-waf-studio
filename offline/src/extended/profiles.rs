use super::*;
use serde_json::json;
use std::collections::VecDeque;
const CLIENT: &str = "ltm profile client-ssl";
const SERVER: &str = "ltm profile server-ssl";
const FLAGS: [&str; 4] = [
    "sni-default",
    "sni-require",
    "proxy-ssl",
    "proxy-ssl-passthrough",
];

#[derive(Default)]
struct Effective {
    flags: [bool; 4],
    origin: [Option<String>; 4],
    name: Option<String>,
    uncertain_sni: bool,
    unknown: bool,
    touched: bool,
    inherited_cipher_conflict: bool,
}
fn resolve(state: &Db, kind: &str, name: &str, affected: &Set<String>) -> Effective {
    let mut e = Effective::default();
    let mut n = name;
    let mut seen = Set::new();
    let (mut cipher, mut group, mut server_name) = (None, None, false);
    loop {
        let key = format!("{kind} {n}");
        e.touched |= affected.contains(&key);
        if !seen.insert(key.clone()) || seen.len() > 64 {
            e.unknown = true;
            break;
        }
        let Some(p) = state.get(&key) else {
            e.unknown = !builtin(kind, n);
            break;
        };
        e.uncertain_sni |= p.repeated;
        for (idx, field) in FLAGS.iter().enumerate() {
            if e.origin[idx].is_some() || !p.fields.contains_key(field) {
                continue;
            }
            e.flags[idx] = matches!(val(p, field), Some("true" | "enabled"));
            if idx < 2 && !matches!(val(p, field), Some("true" | "false")) {
                e.uncertain_sni = true;
            }
            e.origin[idx] = Some(n.to_string());
        }
        if !server_name && p.fields.contains_key("server-name") {
            server_name = true;
            e.uncertain_sni |= !val(p, "server-name").is_some_and(crate::sni::name_supported);
            if let Some(v) = val(p, "server-name").filter(|s| present(Some(s)) && s.len() <= 255) {
                e.name = Some(
                    v.trim_matches('"')
                        .trim_end_matches('.')
                        .to_ascii_lowercase(),
                );
            }
        }
        if cipher.is_none() && p.fields.contains_key("ciphers") {
            cipher = Some(present(val(p, "ciphers")))
        }
        if group.is_none() && p.fields.contains_key("cipher-group") {
            group = Some(present(val(p, "cipher-group")))
        }
        match val(p, "defaults-from") {
            Some(parent) if present(Some(parent)) && parent.len() < 512 => n = parent,
            _ => break,
        }
    }
    e.inherited_cipher_conflict = cipher == Some(true) && group == Some(true);
    e
}
fn affected_profiles(r: &Results, changed: &Set<String>, removed: &Set<String>) -> Set<String> {
    let mut seen: Set<_> = changed.union(removed).cloned().collect();
    let mut todo: VecDeque<_> = seen.iter().cloned().collect();
    while let Some(k) = todo.pop_front() {
        if let Some(next) = r.edges.get(&k) {
            for key in next {
                if seen.insert(key.clone()) {
                    todo.push_back(key.clone())
                }
            }
        }
    }
    seen
}
// F5 Bug ID 2199469. Match only explicitly listed affected builds.
fn gateway_affected(r: Version) -> bool {
    matches!(
        r,
        [17, 1, 0, 0..=3]
            | [17, 1, 1, 0..=4]
            | [17, 1, 2, 0..=2]
            | [17, 1, 3, 0..=2 | 4 | 5]
            | [17, 5, 0, 0]
            | [17, 5, 1, 0 | 2..=6 | 8 | 9]
            | [21, 0, 0, 0..=3]
    )
}
impl Scan<'_, '_> {
    pub(super) fn transport_profile(&mut self, i: &Item) {
        self.reference(i, "defaults-from", &i.o.kind);
        if i.o.kind == "ltm profile http" {
            self.supported(
                i,
                &[
                    "defaults-from",
                    "insert-xforwarded-for",
                    "oneconnect-transformations",
                    "proxy-type",
                    "redirect-rewrite",
                    "request-chunking",
                ],
            );
            self.enums(
                i,
                &["insert-xforwarded-for", "oneconnect-transformations"],
                &["enabled", "disabled"],
            );
            self.enums(i, &["proxy-type"], &["reverse", "explicit", "transparent"]);
            self.enums(
                i,
                &["redirect-rewrite"],
                &["all", "matching", "nodes", "none"],
            );
            self.enums(i, &["request-chunking"], &["rechunk", "sustain"]);
        } else {
            let toggles = [
                "reset-on-timeout",
                "delayed-acks",
                "hardware-syn-cookie",
                "syn-cookie-enable",
                "selective-acks",
            ];
            let mut supported = toggles.to_vec();
            supported.extend(["idle-timeout", "defaults-from", "nagle", "rexmt-thresh"]);
            self.enums(i, &["nagle"], &["enabled", "disabled", "auto"]);
            if i.o.fields.contains_key("rexmt-thresh")
                && !val(i.o, "rexmt-thresh").is_some_and(|s| s.parse::<u8>().is_ok_and(|n| n >= 3))
            {
                self.note(
                    i,
                    "rexmt-thresh",
                    "TCP_REXMT",
                    "Use a retransmit threshold from 3 through 255.",
                    true,
                )
            }
            self.supported(i, &supported);
            self.enums(i, &toggles, &["enabled", "disabled"]);
            if i.o.fields.contains_key("idle-timeout")
                && !val(i.o, "idle-timeout")
                    .is_some_and(|s| s == "indefinite" || s.parse::<u32>().is_ok())
            {
                self.note(
                    i,
                    "idle-timeout",
                    "TCP_TIMEOUT",
                    "Expected an unsigned idle timeout or indefinite.",
                    true,
                )
            }
            if i.o.fields.contains_key("hardware-syn-cookie")
                && self.release.is_some_and(|r| r >= [13, 0, 0, 0])
            {
                self.note(i,"hardware-syn-cookie","VERSION_TCP_COOKIE","TMOS 13.0 deprecated hardware-syn-cookie. Review syn-cookie-enable on this target.",false)
            }
        }
    }
    pub(super) fn attachments(&mut self) {
        if !self.audit && self.changed.is_empty() && self.removed.is_empty() {
            return;
        }
        let affected = affected_profiles(self.out, self.changed, self.removed);
        let mut cache = Map::<String, Effective>::new();
        let measured = self.release == Some([17, 5, 1, 6]);
        let mut invalid = Set::new();
        if measured {
            let new_listener = self.changed.iter().any(|key| {
                key.starts_with("ltm virtual ")
                    && self.state.contains_key(key)
                    && !self.base.contains_key(key)
            });
            // The requirement is a constraint on the profile itself, even
            // when the listener has only one profile or none is attached.
            for (key, o) in self.state {
                if !matches!(o.kind.as_str(), CLIENT | SERVER)
                    || !(self.audit || affected.contains(key))
                {
                    continue;
                }
                let e = resolve(self.state, &o.kind, &o.name, &affected);
                if e.unknown || e.uncertain_sni || !e.flags[1] {
                    continue;
                }
                let item = &Item { key, o, active: true };
                if !e.flags[0] {
                    self.emit(
                        item, "sni-require", "SNI_REQUIRE_DEFAULT",
                        "Only a default SSL profile may require SNI. Check the sni-default and sni-require values inherited from its parents.",
                        true,
                    );
                    invalid.insert(key.as_str());
                } else if new_listener && self.changed.contains(key) && !self.base.contains_key(key)
                    && crate::sni::required_default(o)
                    && !self.out.edges.get(key).is_some_and(|refs| !refs.is_empty())
                {
                    self.emit(
                        item, "sni-require", "SNI_DETACHED",
                        "The new profile requires SNI but has no modeled consumer. Attach it to the intended listener or omit it and verify the reduced change.",
                        false,
                    );
                }
            }
        }
        for (key, o) in self.state {
            if o.kind != "ltm virtual" || !(self.audit || affected.contains(key)) {
                continue;
            }
            let i = &Item {
                key,
                o,
                active: true,
            };
            let mut names = [Set::new(), Set::new()];
            let mut tcp_sides = [0u32; 2];
            let mut http_sides = [0u32; 2];
            let mut http2 = false;
            for (token, body) in pairs(list(o, "profiles")) {
                let name = token.word;
                if !absolute(name) {
                    continue;
                }
                let context = body
                    .unwrap_or_default()
                    .windows(2)
                    .find(|p| p[0].word == "context")
                    .map(|p| p[1].word)
                    .unwrap_or("all");
                if builtin("ltm profile tcp", name)
                    || self.state.contains_key(&format!("ltm profile tcp {name}"))
                {
                    tcp_sides[0] += u32::from(context != "serverside");
                    tcp_sides[1] += u32::from(context != "clientside");
                }
                http2 |= context == "clientside"
                    && (name == "/Common/http2"
                        || self
                            .state
                            .contains_key(&format!("ltm profile http2 {name}")));
                if name == "/Common/http"
                    || self.state.contains_key(&format!("ltm profile http {name}"))
                {
                    http_sides[0] += u32::from(context != "serverside");
                    http_sides[1] += u32::from(context != "clientside");
                }
                if self.release == Some([17, 5, 1, 6]) && crate::sni::ambiguous(self.state, name) {
                    continue;
                }
                for (side, kind) in [CLIENT, SERVER].into_iter().enumerate() {
                    let profile = format!("{kind} {name}");
                    if self.state.contains_key(&profile) || builtin(kind, name) {
                        cache
                            .entry(profile.clone())
                            .or_insert_with(|| resolve(self.state, kind, name, &affected));
                        names[side].insert(profile);
                    }
                }
            }
            let http = http_sides[1] > 0;
            if self.release == Some([17, 5, 1, 6]) {
                let attached = |name: &str| pairs(list(o, "profiles")).any(|(t, _)| t.word == name);
                // Validate the resulting listener, including inherited fields in
                // partial merges and staged TMSH changes.
                if val(o, "ip-protocol") == Some("udp") && attached("/Common/tcp") {
                    self.emit(i, "ip-protocol", "UDP_TCP_PROFILE",
                        "A UDP virtual server cannot use /Common/tcp. Align the transport and attached profiles.", true);
                }
                let proto = val(o, "ip-protocol");
                if proto == Some("tcp") && attached("/Common/udp") {
                    self.emit(i, "ip-protocol", "TCP_UDP_PROFILE",
                        "A TCP virtual server cannot use /Common/udp. Align the transport and attached profiles.", true);
                }
                if proto == Some("udp") && attached("/Common/udp") && attached("/Common/http") {
                    self.emit(i, "profiles", "UDP_HTTP_PROFILE",
                        "The standard HTTP profile conflicts with this UDP listener. Use TCP for HTTP or remove the HTTP dependency.", true);
                }
                if proto == Some("tcp") {
                    // Evaluate both sides of the resulting attachment set. A
                    // second, differently named profile can cover the peer.
                    // Only the stock one-sided cases were rejected on the VEs.
                    let one_side = |s: [u32; 2]| matches!(s, [1, 0] | [0, 1]);
                    if one_side(tcp_sides) {
                        self.emit(i, "profiles", "TCP_CONTEXT_INCOMPLETE",
                            "TCP covers only one side. Use context all or configure a matching TCP profile on the other side.",
                            attached("/Common/tcp"));
                    }
                    // An HTTP/2 gateway can intentionally use HTTP on the
                    // server side only. Keep its separate compatibility checks.
                    if one_side(http_sides) && !http2 && !attached("/Common/http2") {
                        self.emit(i, "profiles", "HTTP_CONTEXT_INCOMPLETE",
                            "HTTP covers only one side. Use context all or configure a matching HTTP profile on the other side.",
                            attached("/Common/http"));
                    }
                    if attached("/Common/websecurity") && http_sides == [0, 0] {
                        // Preserve more specific existing dependency holds.
                        let held = self.out.evidence.get(key).is_some_and(|e| {
                            ["ASM_HTTP_REQUIRED", "ACCESS_HTTP_REQUIRED", "COOKIE_HTTP"]
                                .iter().any(|code| e.causes.contains(*code))
                        });
                        let original_pair = attached("/Common/tcp") && pairs(list(o, "profiles")).count() == 2;
                        if original_pair || !held {
                            self.emit(i, "profiles", "WEBSECURITY_HTTP_PROFILE",
                                "Web Security requires HTTP processing. Attach a compatible HTTP profile alongside Web Security.", true);
                        }
                    }
                }
                if proto == Some("udp") && attached("/Common/udp") && attached("/Common/serverssl")
                    && !attached("/Common/tcp") && !attached("/Common/http")
                {
                    self.emit(i, "profiles", "UDP_SERVERSSL_REVIEW",
                        "Check datagram TLS requirements and test the upstream handshake before relying on server SSL over UDP.", false);
                }
                if proto == Some("udp") && attached("/Common/udp") && attached("/Common/clientssl")
                    && !attached("/Common/tcp") && !attached("/Common/http")
                {
                    self.emit(i, "profiles", "UDP_CLIENTSSL_REVIEW",
                        "Check datagram TLS requirements and test the handshake. Parser acceptance alone cannot demonstrate TLS operation over UDP.", false);
                }
                if attached("/Common/fastL4") && (http || tcp_sides.iter().any(|n| *n > 0)) {
                    self.emit(i,"profiles","FASTL4_CONFLICT","FastL4 conflicts with full proxy processing. Review TCP and HTTP profile selection.",false);
                }
                let incompatible = names[0].iter().any(|key| {
                    self.state.get(key).is_some_and(|profile| {
                        val(profile,"defaults-from")==Some("/Common/clientssl")
                            && val(profile,"renegotiation")!=Some("disabled")
                    })
                });
                if http2 && (attached("/Common/clientssl") || incompatible) {
                    self.emit(i,"profiles","HTTP2_TLS_COMPATIBILITY","The built-in or inherited client SSL settings can conflict with HTTP/2. Use a dedicated client SSL profile with renegotiation disabled and verify TLS on the target.",false);
                }
            }
            if tcp_sides.iter().any(|n| *n > 1) {
                self.emit(i,"profiles","TCP_PROFILE_OVERLAP","More than one TCP profile covers the same side. Check clientside and serverside contexts.",false);
            }
            if http2 && http && val(o, "serverssl-use-sni") == Some("enabled") {
                if self.release.is_some_and(gateway_affected) {
                    self.emit(i,"serverssl-use-sni","VERSION_SNI_GATEWAY","This TMOS build is listed for F5 issue 2199469. An HTTP/2 to HTTP gateway may select the wrong server SSL profile. Check the target build.",false)
                } else if self.release.is_none() {
                    self.emit(
                        i,
                        "serverssl-use-sni",
                        "VERSION_UNKNOWN",
                        "Set a target release to check the HTTP/2 gateway SNI advisory.",
                        false,
                    )
                }
            }
            let mut proxy = [[false; 2]; 2];
            let mut unresolved = false;
            for (side, label) in ["client", "server"].into_iter().enumerate() {
                let mut defaults = 0;
                let mut require = 0;
                let mut hosts = Set::new();
                let mut unknown = false;
                let mut uncertain_sni = false;
                let mut requires_without_default = false;
                let mut duplicate_name = false;
                let mut unnamed = 0;
                let mut diagnosed_required = false;
                for profile in &names[side] {
                    let e = &cache[profile];
                    defaults += usize::from(e.flags[0]);
                    require += usize::from(e.flags[1]);
                    unknown |= e.unknown;
                    uncertain_sni |= measured && e.uncertain_sni;
                    requires_without_default |= e.flags[1] && !e.flags[0];
                    diagnosed_required |= invalid.contains(profile.as_str());
                    proxy[side][0] |= e.flags[2];
                    proxy[side][1] |= e.flags[3];
                    if let Some(name) = &e.name {
                        duplicate_name |= !hosts.insert(name);
                    } else {
                        unnamed += 1;
                    }
                }
                unresolved |= unknown;
                if unknown {
                    self.emit(i,"profiles","SSL_INHERITANCE","A profile parent is missing, cyclic or more than 64 levels deep. Check the complete profile chain.",false);
                }
                if uncertain_sni {
                    // Malformed fields on a directly affected profile already
                    // carry field diagnostics. Indirect edits may need a hold.
                    let diagnosed = names[side].iter().any(|key| {
                        self.out.evidence.get(key).is_some_and(|e| {
                            ["FIELD_REPEAT", "FIELD_VALUE", "SNI_NAME_REVIEW", "SNI_NAME_SYNTAX"]
                                .iter()
                                .any(|code| e.causes.contains(*code))
                        })
                    });
                    if !diagnosed {
                        self.emit(
                            i, "profiles", "SNI_INHERITANCE_REVIEW",
                            "Check repeated or unmodeled SNI fields in the attached profiles and their parent chains.",
                            false,
                        );
                    }
                    continue;
                }
                if measured && !unknown && requires_without_default && !diagnosed_required {
                    self.emit(
                        i, "profiles", "SNI_REQUIRE_DEFAULT",
                        &format!("Only a default {label} SSL profile may require SNI. Check inherited sni-require flags on the other profiles."),
                        true,
                    );
                }
                if names[side].len() > 1 {
                    // On 17.5.1.6 client names are case-insensitive and two
                    // unnamed profiles conflict. Server names can repeat.
                    let client_names = measured && side == 0 && !unknown;
                    if duplicate_name || (client_names && unnamed > 1) {
                        self.emit(
                            i, "profiles", "SNI_DUPLICATE_NAME",
                            &format!("Two {label} SSL profiles have the same effective server name. Check inherited and unset names."),
                            client_names,
                        );
                    }
                    if defaults > 1 {
                        self.emit(
                            i, "profiles", "SNI_MULTIPLE_DEFAULTS",
                            &format!("Multiple {label} SSL profiles are marked as SNI defaults. Select only one for this side."),
                            true,
                        );
                    } else if defaults == 0 && !unknown && !(measured && requires_without_default) {
                        if require == 0 {
                            let code = if side == 1 && measured {
                                "SNI_SERVER_MISSING_DEFAULT"
                            } else {
                                "SNI_MISSING_DEFAULT"
                            };
                            self.emit(
                                i, "profiles", code,
                                &format!("Multiple {label} SSL profiles have no SNI default. Choose one default for this side."),
                                true,
                            );
                        } else if require < names[side].len() {
                            self.emit(i,"profiles","SNI_REQUIRE_MIXED","The attached profiles disagree on requiring SNI and none is the default.",false)
                        }
                    }
                }
            }
            for (idx, flag) in ["proxy-ssl", "proxy-ssl-passthrough"]
                .into_iter()
                .enumerate()
            {
                if proxy[0][idx] != proxy[1][idx] {
                    self.emit(i,"profiles","SSL_PROXY_PAIR",&format!("The effective {flag} setting is enabled on only one side. Check the client and server SSL profiles."),!unresolved)
                }
            }
        }
        for (key, e) in cache {
            if e.inherited_cipher_conflict {
                if let Some(o) = self.state.get(&key) {
                    if !(present(val(o, "ciphers")) && present(val(o, "cipher-group"))) {
                        self.out.issue(&key,o.source,o.line,"SSL_INHERITED_CIPHERS","The parent chain supplies both a cipher string and a cipher group. Review the effective selection.",false)
                    }
                }
            }
            if self.out.ssl_profiles.len() < 500 {
                let resolved = !e.unknown && !(self.release == Some([17, 5, 1, 6]) && e.uncertain_sni);
                self.out.ssl_profiles.push(json!({"object":key,"resolved":resolved,"sni_default":e.flags[0],"sni_required":e.flags[1],"proxy_ssl":e.flags[2],"proxy_passthrough":e.flags[3],"origins":{"sni_default":e.origin[0],"sni_required":e.origin[1],"proxy_ssl":e.origin[2],"proxy_passthrough":e.origin[3]},"affected":e.touched}))
            }
        }
    }
}
