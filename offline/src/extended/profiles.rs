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
    // First explicit value wins, including an inherited override.
    renegotiation: Option<bool>,
    client_default: bool,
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
            e.client_default = kind == CLIENT && n == "/Common/clientssl";
            break;
        };
        if kind == CLIENT && e.renegotiation.is_none() && p.fields.contains_key("renegotiation") {
            e.renegotiation = Some(val(p, "renegotiation") != Some("disabled"));
        }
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
            let measured = self.release == Some([17, 5, 1, 6]);
            let fields = crate::http_options::FIELDS;
            if measured {
                // Only the complete, reversible graph permits this nested
                // field. Keep it out of the ordinary HTTP option grammar.
                if self.out.modeled_merge && i.o.fields.contains_key("explicit-proxy")
                    && crate::http_options::explicit_resolver(self.state, self.release).is_some() {
                    let mut allowed = fields.to_vec();
                    allowed.push("explicit-proxy");
                    self.supported(i, &allowed);
                } else {
                    self.supported(i, fields);
                }
                self.enums(i, &["accept-xff"], &["enabled", "disabled"]);
                self.enums(i, &["response-chunking"], crate::http_options::CHUNK_RESPONSE);
                self.enums(i, &["request-chunking"], crate::http_options::CHUNK_REQUEST);
                if crate::http_options::explicit(i.o) {
                    let held = self.out.modeled_merge && crate::http_options::risk(self.state, self.release).is_some();
                    if !crate::http_options::identity(self.state, i.o) {
                        self.note(i, "defaults-from", "HTTP_OPTIONS_IDENTITY",
                            "The HTTP profile or its parent shares a path with another profile. Confirm their identities before reuse or removal.", false);
                    }
                    if !held && !i.o.fields.contains_key("defaults-from") {
                        self.note(i, "defaults-from", "HTTP_OPTIONS_PARENT",
                            "Supply the parent profile before relying on inherited HTTP settings.", false);
                    }
                    if let Some(f) = i.o.fields.get("explicit-proxy") {
                        if let Some([key, name]) = f.list() {
                            if key.word == "dns-resolver" && name.group.is_none() {
                                self.link(i, "explicit-proxy", "net dns-resolver", name.word, name.line);
                            }
                        }
                    }
                    if matches!(val(i.o,"proxy-type"),Some("explicit"|"transparent")) {
                        // A resolver declaration alone is not an attachment.
                        // Leave proxy-specific blocks and inherited settings for review.
                        let missing = val(i.o, "proxy-type") == Some("explicit")
                            && val(i.o, "defaults-from") == Some("/Common/http")
                            && i.o.fields.keys().all(|k| fields.contains(k))
                            && !i.o.repeated && crate::http_options::identity(self.state, i.o);
                        let message = if missing {
                            "Configure a DNS resolver on this explicit proxy and recheck its dependencies, or select reverse mode for a reverse proxy."
                        } else {
                            "Verify the target proxy mode and its dependencies before relying on this HTTP service."
                        };
                        if missing || !held {
                            self.note(i, "proxy-type", "HTTP_OPTIONS_PROXY", message, missing);
                        }
                    }
                }
            } else {
                self.supported(i, &["defaults-from", "insert-xforwarded-for", "oneconnect-transformations",
                    "proxy-type", "redirect-rewrite", "request-chunking"]);
                self.enums(i, &["request-chunking"], &["rechunk", "sustain"]);
            }
            self.enums(i, &["insert-xforwarded-for", "oneconnect-transformations"], &["enabled", "disabled"]);
            self.enums(i, &["proxy-type"], &["reverse", "explicit", "transparent"]);
            self.enums(i, &["redirect-rewrite"], &["all", "matching", "nodes", "none"]);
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
        let shadowed = fastpath::shadowed(self.state);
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
                    && !(self.out.modeled_merge && crate::sni::hazard(self.state, self.release) == Some("SNI_DETACHED"))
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
            let mut h2_sides = [false; 2];
            let mut reuse = [false; 2];
            let mut h2_implicit = false;
            let mut router = None;
            let mut http_options = false;
            let mut measured_options = false;
            let mut http_alias = false;
            let mut reuse_all = false;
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
                if measured && shadowed.contains(name) {
                    self.emit(i, "profiles", "HTTP_PROFILE_IDENTITY",
                        "An inventory object uses a stock transport, HTTP or TLS profile path. Verify its type and give custom profiles unique names.", false);
                }
                if name == "/Common/http2" {
                    h2_sides[0] |= context != "serverside";
                    h2_sides[1] |= context != "clientside";
                    h2_implicit |= body.is_none_or(|s| s.is_empty());
                }
                if name == "/Common/httprouter" {
                    router = Some(if body.is_none_or(|s| s.is_empty()) { "implicit" } else { context });
                }
                if name == "/Common/oneconnect" {
                    reuse[0] |= context != "serverside";
                    reuse[1] |= context != "clientside";
                    reuse_all |= context == "all" && body.is_some_and(|b| !b.is_empty());
                }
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
                    if name != "/Common/http" {
                        if let Some(p) = self.state.get(&format!("ltm profile http {name}")) {
                            http_options |= crate::http_options::explicit(p);
                            measured_options |= measured && crate::http_options::supported(p)
                                && crate::http_options::identity(self.state, p);
                        }
                        let parent = |id: &str| {
                            self.state.get(&format!("ltm profile http {id}"))
                                .filter(|p| !p.repeated && p.fields.len() == 1)
                                .and_then(|p| val(p, "defaults-from"))
                        };
                        http_alias |= parent(name).is_some_and(|p| {
                            p == "/Common/http" || parent(p) == Some("/Common/http")
                        });
                    }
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
            // A different or unspecified target must not avoid the traffic
            // hold on a standalone UDP listener with stock Client SSL.
            if !measured && val(o, "ip-protocol") == Some("udp")
                && matches!(list(o, "profiles"), [p, _, ssl, _]
                    if p.word == "/Common/udp" && ssl.word == "/Common/clientssl")
            {
                self.emit(i, "profiles", "UDP_CLIENTSSL_REVIEW",
                    "The selected release lacks a modeled UDP Client SSL attachment. Verify datagram security and the handshake separately.", false);
            }
            if self.release == Some([17, 5, 1, 6]) {
                let attached = |name: &str| pairs(list(o, "profiles")).any(|(t, _)| t.word == name);
                if http_options {
                    measured_options &= attached("/Common/tcp") && val(o, "ip-protocol") == Some("tcp")
                        && !attached("/Common/http2") && !attached("/Common/httprouter");
                    if http_sides.iter().any(|n| *n > 1) {
                        self.emit(i, "profiles", "HTTP_OPTIONS_OVERLAP",
                            "Choose one HTTP profile for each side. Do not attach both the base profile and its custom child to the same context.",
                            measured_options && attached("/Common/http") && http_sides == [2, 2]);
                    }
                    if !attached("/Common/tcp") && tcp_sides == [0, 0]
                        && !(self.out.modeled_merge && crate::http_options::risk(self.state, self.release).is_some()) {
                        self.emit(i, "profiles", "HTTP_OPTIONS_TRANSPORT",
                            "Check the effective transport. The HTTP options trace requires an explicit TCP profile.", false);
                    }
                }
                // Validate the resulting listener, including inherited fields in
                // partial merges and staged TMSH changes.
                if val(o, "ip-protocol") == Some("udp") && attached("/Common/tcp") {
                    self.emit(i, "ip-protocol", "UDP_TCP_PROFILE",
                        "A UDP virtual server cannot use /Common/tcp. Align the transport and attached profiles.", true);
                }
                let proto = val(o, "ip-protocol");
                let stack = std::cell::LazyCell::new(|| fastpath::Stack::read(self.state, o, &shadowed));
                let udp_tls = proto == Some("udp") && stack.as_ref().is_some_and(fastpath::Stack::udp_tls);
                // For an isolated new service, the traffic warning moves to
                // the risk report only when every attachment and its target
                // are covered. Keep all refusal checks and non-merge holds.
                let removable = self.out.modeled_merge
                    && (udp_tls || attached("/Common/fastL4"))
                    && stack.is_some()
                    && crate::transport_recovery::risk(self.state, self.release).is_some();
                let udp_ssl = proto == Some("udp") && attached("/Common/udp") && !attached("/Common/tcp")
                    && (!names[0].is_empty() || !names[1].is_empty());
                if proto == Some("tcp") && attached("/Common/udp") {
                    self.emit(i, "ip-protocol", "TCP_UDP_PROFILE",
                        "A TCP virtual server cannot use /Common/udp. Align the transport and attached profiles.", true);
                }
                if !removable && proto == Some("udp") && attached("/Common/udp") && attached("/Common/http") {
                    if udp_tls {
                        self.emit(i, "profiles", "UDP_HTTP_REVIEW",
                            "The lab parsed HTTP and TLS over UDP. Check datagram security, application transport and endpoint behavior before relying on the service.", false);
                    } else if udp_ssl && !attached("/Common/http2") {
                        self.emit(i, "profiles", "UDP_HTTP_REVIEW",
                            "This UDP, HTTP and TLS combination differs from the tested cases. Verify the profiles and application transport on the target.", false);
                    } else {
                        self.emit(i, "profiles", "UDP_HTTP_PROFILE",
                            "The standard HTTP profile conflicts with this UDP listener. Use TCP for HTTP or remove the HTTP dependency.", true);
                    }
                }
                if proto == Some("tcp") {
                    // Evaluate both sides of the resulting attachment set. A
                    // second, differently named profile can cover the peer.
                    // Only the stock one-sided cases were rejected on the VEs.
                    let one_side = |s: [u32; 2]| matches!(s, [1, 0] | [0, 1]);
                    if one_side(tcp_sides) && stack.as_ref().is_some_and(fastpath::Stack::split_transport) {
                        self.emit(i, "profiles", "FASTL4_SPLIT_CONTEXT",
                            "The lab rejected client-side TCP with server-side FastL4 on HTTP. Use one TCP profile with context all.", true);
                    } else if one_side(tcp_sides) {
                        self.emit(i, "profiles", "TCP_CONTEXT_INCOMPLETE",
                            "TCP covers only one side. Use context all or configure a matching TCP profile on the other side.",
                            attached("/Common/tcp"));
                    }
                    // Stock HTTP/2 has additional context checks below.
                    if one_side(http_sides) && !http2 && !attached("/Common/http2") {
                        self.emit(i, "profiles", "HTTP_CONTEXT_INCOMPLETE",
                            "HTTP covers only one side. Use context all or configure a matching HTTP profile on the other side.",
                            attached("/Common/http") || measured_options);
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
                if !removable && proto == Some("udp") && attached("/Common/udp") && attached("/Common/serverssl")
                    && !attached("/Common/tcp") && !attached("/Common/http")
                {
                    self.emit(i, "profiles", "UDP_SERVERSSL_REVIEW",
                        "Check datagram TLS requirements and test the upstream handshake before relying on server SSL over UDP.", false);
                }
                if !removable && proto == Some("udp") && attached("/Common/udp")
                    && (attached("/Common/clientssl") || udp_ssl && !names[0].is_empty() && !attached("/Common/serverssl"))
                    && !attached("/Common/tcp") && !attached("/Common/http")
                    && !(self.out.modeled_merge && crate::standalone_listener::hazard(self.state, self.release)
                        .is_some_and(|(code, _)| code == "UDP_CLIENTSSL_REVIEW"))
                {
                    self.emit(i, "profiles", "UDP_CLIENTSSL_REVIEW",
                        "Check datagram TLS requirements and test the handshake. Parser acceptance alone cannot demonstrate TLS operation over UDP.", false);
                }
                let fast_conflict = || matches!(proto, Some("tcp" | "udp")) && stack.as_ref().is_some_and(|s| s.rejects_fast(proto == Some("udp")));
                if attached("/Common/fastL4") && (!removable || fast_conflict())
                    && (fast_conflict() || !self.out.modeled_merge
                        || !crate::irule_selection::hazard(self.state, self.release).is_some_and(|(code, _)| code == "FASTL4_CONFLICT"))
                    && (http || attached("/Common/udp") || tcp_sides.iter().any(|n| *n > 0)) {
                    let rejected = fast_conflict();
                    self.emit(i, "profiles", "FASTL4_CONFLICT",
                        if rejected {
                            "FastL4 conflicts with this profile set. Use a TCP full proxy for TLS or HTTP/2, or remove the incompatible profiles."
                        } else {
                            "Check the intended FastL4 and full proxy processing. A minimal HTTP pair parsed on the lab VEs, but adding TLS or HTTP/2 can change the outcome."
                        }, rejected);
                }
                let stock_h2 = h2_sides[0] || h2_sides[1];
                if let Some(side) = router {
                    // Router context is independent of the HTTP/2 or HTTP
                    // context. The virtual-server property is not equivalent.
                    if matches!(side, "clientside" | "serverside") {
                        self.emit(i, "profiles", "HTTP_ROUTER_CONTEXT",
                            "Use context all on the HTTP Router profile. The tested one-sided router attachments were rejected.", true);
                    } else if side != "all" || !attached("/Common/tcp") || proto != Some("tcp")
                        || http_sides != [1, 1] || h2_implicit
                    {
                        if !removable {
                            self.emit(i, "profiles", "HTTP_ROUTER_SCOPE",
                                "Check HTTP Router with explicit contexts, one HTTP profile covering both sides and TCP. This attachment is outside the tested combinations.", false);
                        }
                    } else if reuse.contains(&true) {
                        self.emit(i, "profiles", "HTTP_ROUTER_ONECONNECT",
                            "The tested HTTP Router and OneConnect profiles conflicted. Select one and recheck the listener.", true);
                    } else if h2_sides == [true,true] {
                        self.emit(i, "profiles", "HTTP_ROUTER_HTTP2",
                            "With HTTP Router, limit HTTP/2 to the client side and keep HTTP on both sides.", true);
                    }
                }
                if reuse[0] != reuse[1] {
                    self.emit(i, "profiles", "ONECONNECT_CONTEXT",
                        "Remove the one-sided context on OneConnect or detach it and verify again.",
                        attached("/Common/tcp") && proto == Some("tcp"));
                }
                if stock_h2 && proto == Some("tcp") && !attached("/Common/fastL4") {
                    if h2_sides == [false, true] {
                        self.emit(i, "profiles", "HTTP2_SERVER_ONLY",
                            "A server-only HTTP/2 attachment was rejected. Check the client-side HTTP/2 and TLS configuration.", true);
                    } else if http_sides.contains(&0) {
                        self.emit(i, "profiles", "HTTP2_HTTP_REQUIRED",
                            "Attach HTTP on both sides of this HTTP/2 listener. A missing or one-sided HTTP profile cannot cover the service.",
                            attached("/Common/http") || http_sides == [0,0]);
                    } else if names[0].is_empty() {
                        self.emit(i, "profiles", "HTTP2_CLIENT_SSL",
                            "The tested HTTP/2 listener requires a client SSL profile with renegotiation disabled. Server SSL alone is insufficient.",
                            attached("/Common/http") || (http_alias && !self.base.contains_key(key)));
                    }
                }
                let fast = attached("/Common/fastL4");
                let udp = attached("/Common/udp");
                if fast || udp || proto != Some("tcp") {
                    let held = self.out.evidence.get(key).is_some_and(|e| {
                        ["UDP_TCP_PROFILE", "TCP_UDP_PROFILE", "UDP_HTTP_PROFILE", "FASTL4_CONFLICT"]
                            .iter().any(|code| e.causes.contains(*code))
                    });
                    let clear = names[0].is_empty() && names[1].is_empty();
                    let bridge = names[0].len() == 1 && names[1].len() == 1
                        && attached("/Common/serverssl")
                        && names[0].iter().any(|k| self.state.get(k).is_some_and(|p| {
                            p.fields.len() == 2 && val(p,"defaults-from") == Some("/Common/clientssl")
                                && val(p,"renegotiation") == Some("disabled")
                        }));
                    let count = pairs(list(o,"profiles")).count();
                    let exact = (clear || bridge) && http_sides == [0,0] && !held
                        && count == 1 + 2 * usize::from(bridge)
                            + usize::from(stock_h2) + usize::from(reuse_all);
                    if exact && fast && proto == Some("tcp") && bridge {
                        self.emit(i, "profiles", "FASTL4_TLS_BRIDGE",
                            "FastL4 conflicted with the tested client and server SSL bridge. Use a TCP profile for full proxy TLS.", true);
                    } else if exact && fast && proto == Some("tcp") && (stock_h2 || reuse_all) {
                        self.emit(i, "profiles", "FASTL4_HTTP_STACK",
                            "FastL4 cannot provide the tested HTTP/2 or OneConnect stack. Use TCP and verify the required application profiles.", true);
                    } else if exact && udp && proto == Some("udp") && stock_h2 {
                        self.emit(i, "profiles", "HTTP2_UDP",
                            "The lab rejected this HTTP/2 attachment on UDP. Verify a full TCP, HTTP and client SSL stack.", true);
                    } else if exact && udp && proto == Some("udp") && clear && reuse_all {
                        self.emit(i, "profiles", "ONECONNECT_UDP",
                            "The lab rejected OneConnect on this clear UDP listener. Detach OneConnect or use a TCP service.", true);
                    } else if !held && fast && fast_conflict() {
                        self.emit(i, "profiles", if clear { "FASTL4_HTTP_STACK" } else { "FASTL4_CONFLICT" },
                            "FastL4 cannot supply this full proxy profile stack. Use a TCP listener and a TCP profile for TLS or connection reuse.", true);
                    } else if !held && !removable && (stock_h2 || reuse.contains(&true) || fast && !clear) {
                        self.emit(i,"profiles","HTTP_TRANSPORT_REVIEW",
                            "Check this transport separately. The modeled HTTP/2 and OneConnect services use a TCP listener without FastL4.",false);
                    }
                }
                if http2 || h2_sides[0] {
                    let mut incompatible = false;
                    let mut inherited = false;
                    let mut unknown = false;
                    for key in &names[0] {
                        let profile = &cache[key];
                        unknown |= !profile.client_default && !profile.unknown;
                        if profile.client_default && profile.renegotiation != Some(false) {
                            incompatible = true;
                            inherited |= self.state.get(key).is_some_and(|p| {
                                val(p,"defaults-from") != Some("/Common/clientssl")
                            });
                        }
                    }
                    if incompatible {
                        let rejected = (names[0].len() == 1 && (inherited || h2_sides[1])
                            && attached("/Common/tcp") && attached("/Common/http"))
                            || proto == Some("tcp") && stack.as_ref().is_some_and(fastpath::Stack::rejects_h2_tls);
                        self.emit(i,"profiles","HTTP2_TLS_COMPATIBILITY",
                            "The built-in or inherited client SSL settings can conflict with HTTP/2. Use a dedicated client SSL profile with renegotiation disabled and verify TLS on the target.",rejected);
                    } else if unknown {
                        self.emit(i,"profiles","HTTP2_CLIENT_TLS_REVIEW",
                            "Confirm the effective client SSL parent and renegotiation setting before using HTTP/2.",false);
                    }
                }
            }
            if tcp_sides.iter().any(|n| *n > 1) {
                self.emit(i,"profiles","TCP_PROFILE_OVERLAP","More than one TCP profile covers the same side. Check clientside and serverside contexts.",false);
            }
            if (http2 || measured && h2_sides[0]) && http && val(o, "serverssl-use-sni") == Some("enabled") {
                if self.release.is_some_and(gateway_affected)
                    && !(self.out.modeled_merge && crate::sni::hazard(self.state, self.release) == Some("VERSION_SNI_GATEWAY")) {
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
                    if (duplicate_name || (client_names && unnamed > 1))
                        && !(side == 1 && self.out.modeled_merge
                            && crate::sni::hazard(self.state, self.release) == Some("SNI_DUPLICATE_NAME")) {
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
