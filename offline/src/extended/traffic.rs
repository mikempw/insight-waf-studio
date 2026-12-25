use super::*;
use std::net::IpAddr;
pub(crate) fn address(s: &str) -> Option<(IpAddr, u16)> {
    let raw = if absolute(s) {
        s.rsplit('/').next()?
    } else {
        s
    };
    let (ip, rd) = raw.split_once('%').unwrap_or((raw, "0"));
    if !rd.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((ip.parse().ok()?, rd.parse().ok()?))
}
fn origin(s: &str) -> bool {
    let s = if let Some(rest) = s.strip_prefix('/') {
        if let Some((_, tail)) = rest.split_once('/').filter(|(p, _)| !p.is_empty()) {
            tail
        } else {
            return false;
        }
    } else {
        s
    };
    let (ip, n) = s.split_once('/').map_or((s, None), |(ip, n)| (ip, Some(n)));
    address(ip).is_some_and(|(a, _)| {
        n.is_none_or(|p| {
            p.parse::<u8>()
                .is_ok_and(|n| n <= if a.is_ipv4() { 32 } else { 128 })
        })
    })
}
impl Scan<'_, '_> {
    fn isolated_snat(&self, code: &str) -> bool {
        self.out.access_hazard == Some(code)
            || self.out.modeled_merge && crate::snat_recovery::modeled(self.state, self.release, code)
    }

    fn snat_member_state(&mut self, i: &Item, key: &str) {
        if (i.active || self.changed.contains(key))
            && self.state.get(key).is_some_and(|t| t.fields.contains_key("disabled"))
            && !self.isolated_snat("SNAT_DISABLED")
        {
            self.emit(i, "members", "SNAT_DISABLED",
                "The pool references a disabled SNAT translation. Verify an available translation and the return path before relying on this pool.", false);
        }
    }

    pub(super) fn snat(&mut self, i: &Item) {
        let o = i.o;
        self.address_domains(i);
        match o.kind.as_str() {
            "ltm snatpool" => {
                self.supported(i, &["members"]);
                let mut seen = Set::new();
                let mut names = Set::new();
                let mut named_addresses = Set::new();
                let mut member_changed = false;
                if list(o, "members").is_empty() {
                    self.note(
                        i,
                        "members",
                        "SNAT_EMPTY",
                        "No explicit translation addresses were found in this SNAT pool.",
                        false,
                    )
                }
                for (t, block) in pairs(list(o, "members")) {
                    if block.is_some_and(|b| !b.is_empty()) {
                        self.note(
                            i,
                            "members",
                            "SNAT_OPTIONS",
                            "Review nested translation settings.",
                            false,
                        )
                    }
                    if let Some(addr) = address(t.word) {
                        if !seen.insert(addr) {
                            let identical = self.release == Some([17,5,1,6])
                                && t.word.parse::<std::net::Ipv4Addr>().is_ok()
                                && matches!(list(o, "members"), [a,b] if a.word == b.word);
                            if identical && !self.isolated_snat("SNAT_DUPLICATE_REVIEW") {
                                self.note(i, "members", "SNAT_DUPLICATE_REVIEW",
                                    "Repeated literal addresses were accepted in a merge. Keep one copy and verify effective pool membership before relying on rollback.", false)
                            } else if !identical {
                                self.note(i, "members", "SNAT_DUPLICATE",
                                    "Repeated SNAT address in the same route domain. Check implicit and explicit route domain zero.", true)
                            }
                        }
                        let path = if absolute(t.word) {
                            t.word.into()
                        } else {
                            format!("/Common/{}", t.word)
                        };
                        let key = format!("ltm snat-translation {path}");
                        if self.state.contains_key(&key) || self.removed.contains(&key) {
                            self.link(i, "members", "ltm snat-translation", &path, t.line)
                        }
                        if let Some(k) = self.translations.get(&addr).cloned() {
                            self.snat_member_state(i, &k);
                            self.out.edges.entry(k).or_default().insert(i.key.into());
                        } else if let Some(prior) = self.prior_translations.get(&addr) {
                            if *prior != key || !self.removed.contains(&key) {
                                self.emit(i,"members","SNAT_TRANSLATION_CHANGED","A named translation for this member address was removed or changed. Verify the intended translation settings.",false);
                            }
                        }
                    } else if absolute(t.word)
                        && t.word
                            .rsplit('/')
                            .next()
                            .is_some_and(|s| s.bytes().any(|c| c.is_ascii_alphabetic()))
                    {
                        let key = format!("ltm snat-translation {}", t.word);
                        self.snat_member_state(i, &key);
                        if self.release == Some([17, 5, 1, 6]) {
                            if let Some(addr) = self.state.get(&key)
                                .and_then(|member| val(member, "address")).and_then(address)
                            {
                                member_changed |= self.changed.contains(&key);
                                if !names.insert(t.word) && !self.isolated_snat("SNAT_DUPLICATE_REVIEW") {
                                    self.note(i, "members", "SNAT_DUPLICATE_REVIEW",
                                        "The same translation name appears twice. Keep a single reference and verify effective pool membership before rollback.", false);
                                }
                                named_addresses.insert(addr);
                            }
                        }
                        self.link(i, "members", "ltm snat-translation", t.word, t.line)
                    } else {
                        self.note(i,"members","SNAT_ADDRESS","Use an IP address with an optional numeric route domain or a named translation.",true)
                    }
                }
                // Compare after resolution so both declaration and member
                // ordering are immaterial. Two distinct names for one IP
                // still use the separate translation-object collision check.
                if (i.active || member_changed) && !seen.is_disjoint(&named_addresses) {
                    self.emit(i, "members", "SNAT_DUPLICATE",
                        "The same translation is listed by name and literal address (01070710). Keep only the named reference or the literal address.", true);
                }
            }
            "ltm snat-translation" => {
                self.supported(
                    i,
                    &[
                        "address",
                        "arp",
                        "enabled",
                        "disabled",
                        "tcp-idle-timeout",
                        "udp-idle-timeout",
                        "ip-idle-timeout",
                    ],
                );
                self.enums(i, &["arp"], &["enabled", "disabled"]);
                if o.fields.contains_key("enabled") && o.fields.contains_key("disabled") {
                    self.note(
                        i,
                        "disabled",
                        "STATE",
                        "Translation cannot be both enabled and disabled.",
                        true,
                    );
                }
                if o.fields
                    .get("address")
                    .map_or_else(|| address(&o.name), |f| f.val().and_then(address))
                    .is_none()
                {
                    self.note(
                        i,
                        "address",
                        "SNAT_ADDRESS",
                        "Supply a literal translation address.",
                        true,
                    )
                }
                for k in ["tcp-idle-timeout", "udp-idle-timeout", "ip-idle-timeout"] {
                    if o.fields.contains_key(k)
                        && !val(o, k).is_some_and(|s| s == "indefinite" || s.parse::<u32>().is_ok())
                    {
                        self.note(
                            i,
                            k,
                            "SNAT_TIMEOUT",
                            "Expected an unsigned timeout or indefinite.",
                            true,
                        )
                    }
                }
            }
            _ => {
                self.supported(
                    i,
                    &[
                        "origins",
                        "snatpool",
                        "translation",
                        "automap",
                        "source-port",
                        "vlans",
                        "vlans-enabled",
                        "vlans-disabled",
                    ],
                );
                self.enums(
                    i,
                    &["source-port"],
                    &["change", "preserve", "preserve-strict"],
                );
                let count = usize::from(o.fields.contains_key("automap"))
                    + usize::from(present(val(o, "snatpool")))
                    + usize::from(present(val(o, "translation")));
                if count != 1 {
                    self.note(
                        i,
                        "",
                        "SNAT_SELECTION",
                        "Select a single SNAT pool, translation or automap.",
                        count > 1,
                    )
                }
                self.reference(i, "snatpool", "ltm snatpool");
                self.reference(i, "translation", "ltm snat-translation");
                if list(o, "origins").is_empty() {
                    self.note(
                        i,
                        "origins",
                        "SNAT_ORIGINS",
                        "A standalone SNAT needs origin addresses or networks.",
                        true,
                    )
                }
                let mut seen = Set::new();
                for (t, b) in pairs(list(o, "origins")) {
                    if !origin(t.word) || !seen.insert(t.word) {
                        self.note(
                            i,
                            "origins",
                            "SNAT_ORIGIN",
                            "Duplicate or invalid origin IP or prefix length.",
                            true,
                        )
                    }
                    if b.is_some_and(|v| !v.is_empty()) {
                        self.note(
                            i,
                            "origins",
                            "SNAT_OPTIONS",
                            "Nested origin options require review.",
                            false,
                        )
                    }
                }
                if o.fields.contains_key("vlans-enabled") && o.fields.contains_key("vlans-disabled")
                {
                    self.note(
                        i,
                        "vlans-disabled",
                        "SNAT_VLANS",
                        "Choose one VLAN filter mode.",
                        true,
                    );
                }
                if o.fields
                    .get("vlans")
                    .is_some_and(|f| f.list().is_none() && f.val() != Some("none"))
                {
                    self.note(
                        i,
                        "vlans",
                        "SNAT_VLANS",
                        "Expected a VLAN list or none.",
                        true,
                    );
                }
                for t in list(o, "vlans") {
                    self.link(i, "vlans", "net vlan", t.word, t.line)
                }
            }
        }
    }
    pub(super) fn persistence(&mut self, i: &Item) {
        // The impact report owns these exact setting holds only when
        // the complete file graph can be deleted in dependency order.
        let held = if self.out.modeled_merge {
            crate::persistence_recovery::risk(self.state, self.release).map(|(code, _)| code)
        } else {
            None
        };
        let o = i.o;
        if o.source == "candidate" && !self.base.contains_key(i.key)
            && crate::checks::reserved_persistence(&o.name)
        {
            self.note(i, "defaults-from", "PERSIST_BUILTIN",
                "This path names a built-in persistence profile. Choose a new custom name or supply the original profile before editing it. Deletion cannot prove restoration.", false);
        }
        let mut flags = vec![
            "match-across-pools",
            "match-across-services",
            "match-across-virtuals",
            "mirror",
            "override-connection-limit",
        ];
        let mut allowed = vec!["defaults-from"];
        self.reference(i, "defaults-from", &o.kind);
        if o.kind == "ltm persistence cookie" {
            flags.extend(["httponly", "secure"]);
            allowed.extend(["method", "hash-offset", "hash-length", "cookie-name"]);
            self.enums(i, &["method"], &["hash", "insert", "rewrite", "passive"]);
            let measured = self.release == Some([17, 5, 1, 6]);
            for k in ["hash-offset", "hash-length"] {
                let Some(f) = o.fields.get(k) else {continue};
                match f.val() {
                    Some(n) if crate::checks::cookie_hash_number(n).is_some() => {}
                    Some(n) if measured && n.parse::<u32>().is_ok_and(|v| v > u16::MAX as u32) =>
                        self.note(i, k, "COOKIE_HASH_NUMBER",
                            "Use a decimal hash offset or length from 0 through 65535 on the tested target.", true),
                    Some(n) if n.parse::<u32>().is_ok() => {
                        if held != Some("COOKIE_HASH_SCOPE") {
                            self.note(i, k, "COOKIE_HASH_SCOPE",
                                "Use canonical unsigned decimal cookie hash settings and review the effective value before deployment.", false);
                        }
                    }
                    _ => self.note(i, k, "COOKIE_HASH_NUMBER",
                        "Expected an unsigned cookie hash setting.", true),
                }
            }
            let method = val(o, "method");
            if val(o, "mirror") == Some("enabled") && method != Some("hash") {
                self.note(i, "mirror", "COOKIE_MIRROR",
                    "Cookie mirroring applies to the hash method. Disable mirroring or review the effective method.",
                    measured && matches!(method, Some("insert" | "rewrite" | "passive")));
            }
            // A child can inherit a configured name from a non-stock parent.
            // A partial export does not prove the effective name is absent.
            if measured && matches!(method, Some("hash" | "passive"))
                && (val(o,"cookie-name") == Some("none") || !o.fields.contains_key("cookie-name"))
            {
                let explicit_stock = val(o, "defaults-from") == Some("/Common/cookie")
                    && !self.state.contains_key("ltm persistence cookie /Common/cookie")
                    && !self.state.contains_key("ltm persistence source-addr /Common/cookie");
                self.note(i, "cookie-name", "COOKIE_NAME_REQUIRED",
                    "Hash and passive persistence require a cookie name. Confirm the effective parent or specify the application cookie name on this profile.",
                    explicit_stock);
            } else if let Some(f) = o.fields.get("cookie-name") {
                if !present(f.val()) {
                    if held != Some("COOKIE_NAME") {
                        self.note(i, "cookie-name", "COOKIE_NAME", "Check the configured cookie name.", false);
                    }
                } else if measured && method == Some("hash")
                    && val(o, "defaults-from") == Some("/Common/cookie")
                    && f.val().is_some_and(|n| {
                        n.split_once(['/', ':']).is_some_and(|(left, right)|
                            [left, right].iter().all(|part| !part.is_empty() &&
                                part.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))))
                    }) {
                    self.note(i, "cookie-name", "COOKIE_NAME_INVALID",
                        "Use a literal cookie name without slash or colon. Confirm that the application uses the same name.", true);
                } else if held != Some("COOKIE_NAME_SCOPE") && !f.val().is_some_and(crate::checks::cookie_name) {
                    self.note(i, "cookie-name", "COOKIE_NAME_SCOPE",
                        "Use a simple, literal cookie name. Review unusual characters, quoting and length before modeling cookie behavior.", false);
                }
            }
        } else {
            allowed.extend(["timeout", "mask", "hash-algorithm"]);
            self.enums(i, &["hash-algorithm"], &["carp", "default"]);
            let measured = self.release == Some([17, 5, 1, 6]);
            if let Some(field) = o.fields.get("timeout") {
                match field.val() {
                    Some(t) if crate::checks::source_timeout(t).is_some() => {}
                    Some("indefinite") if held == Some("PERSIST_TIMEOUT_SCOPE") => {}
                    Some("0") if measured => self.note(
                        i,
                        "timeout",
                        "PERSIST_TIMEOUT_ZERO",
                        "Zero is not a valid source-address timeout (01070695). Use a positive number of seconds.",
                        true,
                    ),
                    Some(t) if measured && (t == "indefinite" || t.parse::<u32>().is_ok()) => self.note(
                        i,
                        "timeout",
                        "PERSIST_TIMEOUT_SCOPE",
                        "Review this timeout on the target. Use an explicit positive number of seconds to model source grouping.",
                        false,
                    ),
                    Some(t) if !measured && t.parse::<u32>().is_ok() => {}
                    _ => self.note(
                        i,
                        "timeout",
                        "PERSIST_TIMEOUT",
                        "Expected an unsigned persistence timeout.",
                        true,
                    ),
                }
            }
            if let Some(field) = o.fields.get("mask") {
                match field.val() {
                    Some(mask) if crate::checks::source_mask(mask).is_some() => {}
                    Some(mask) if measured && mask.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| !ip.is_unspecified()) => {
                        // The nonzero contiguous case was handled above.
                        self.note(i, "mask", "PERSIST_MASK_NONCONTIGUOUS",
                            "IPv4 source masks must have contiguous leading ones (01071329). Choose the intended network prefix and enter its dotted mask.", true);
                    }
                    Some(mask) if mask == "none" || mask.parse::<IpAddr>().is_ok() => {
                        if held != Some("PERSIST_MASK_SCOPE") {
                            self.note(i, "mask", "PERSIST_MASK_SCOPE",
                                "Review the mask and address family on the target. Grouping requires a nonzero contiguous IPv4 mask.", false);
                        }
                    }
                    _ => self.note(
                        i,
                        "mask",
                        "PERSIST_MASK",
                        "Expected an IPv4 or IPv6 mask or none.",
                        false,
                    ),
                }
            }
        }
        self.enums(i, &flags, &["enabled", "disabled"]);
        allowed.extend(flags);
        self.supported(i, &allowed)
    }
    // Only classify fields measured on this release. Missing inherited values
    // in a partial export need review, even if a standalone create was rejected.
    pub(super) fn pool_limits(&mut self, i: &Item) {
        let mode = val(i.o, "load-balancing-mode");
        let queuing = crate::checks::queue_enabled(i.o);
        let mut affected = i.active;
        if matches!(mode,Some("weighted-least-connections-member"|"weighted-least-connections-node"))
            && list(i.o,"members").is_empty() {
            self.note(i,"members","WEIGHTED_MEMBERS","Include the members and their connection limits to verify this pool.",false);
        }
        for (member, body) in pairs(list(i.o, "members")) {
            let (attrs, _) = fields(body.unwrap_or_default(), i.o.source);
            if queuing && !affected {
                affected = crate::checks::endpoint(member.word).is_ok_and(|(name, _)|
                    self.changed.contains(&format!("ltm node {name}")));
            }
            if i.active
                && attrs
                    .get("ratio")
                    .and_then(Field::val)
                    .and_then(|v| v.parse::<u32>().ok())
                    .is_some_and(|n| !(1..=65535).contains(&n))
            {
                self.emit(
                    i,
                    "members",
                    "MEMBER_RATIO",
                    "Set the pool member ratio between 1 and 65535 inclusive.",
                    true,
                );
            }
            let missing = match mode {
                Some("weighted-least-connections-member") if i.active => {
                    attrs
                        .get("connection-limit")
                        .and_then(Field::val)
                        .and_then(|v| v.parse::<u32>().ok())
                        .unwrap_or(0)
                        == 0
                }
                Some("weighted-least-connections-node") => {
                    let Ok((name, _)) = crate::checks::endpoint(member.word) else {
                        continue;
                    };
                    let key = format!("ltm node {name}");
                    (i.active || self.changed.contains(&key))
                        && self
                            .state
                            .get(&key)
                            .and_then(|node| val(node, "connection-limit"))
                            .and_then(|v| v.parse::<u32>().ok())
                            .unwrap_or(0)
                            == 0
                }
                _ => false,
            };
            if missing {
                let (code, message) = if mode == Some("weighted-least-connections-member") {
                    ("WEIGHTED_MEMBER_LIMIT","Weighted least connections requires a positive connection limit on every pool member.")
                } else {
                    ("WEIGHTED_NODE_LIMIT","Weighted least connections requires a positive connection limit on every member node.")
                };
                self.emit(i, "members", code, message, false);
            }
        }
        if queuing && affected && !crate::checks::queue_has_limit(i.o, self.state) {
            self.emit(i,"members","POOL_QUEUE_MEMBERS",crate::checks::QUEUE_LIMIT_MESSAGE,true);
        }
    }
    pub(super) fn service_dependencies(&mut self, i: &Item) {
        if let Some(source) = val(i.o, "source") {
            // The listener owns family and route-domain consistency. Inspect
            // host bits on the IP itself, including an explicit %0 qualifier.
            let (host, prefix) = source.split_once('/').map_or((source, None), |(ip, n)| (ip, Some(n)));
            if prefix.is_some_and(|n| n.starts_with('+')) || host.contains("%+") {
                self.note(i, "source", "SOURCE_SYNTAX",
                    "Use ordinary unsigned decimal digits for the route domain and source prefix length.", false);
            } else if matches!(host.split('%').next(), Some("any" | "any6")) &&
                prefix.is_some_and(|n| n != "0") {
                self.note(i, "source", "SOURCE_SYNTAX",
                    "A wildcard source has a nonzero or ambiguous prefix. Specify the source network explicitly, or use 0.0.0.0/0 or ::/0.", false);
            } else if let Some((ip, _)) = address(host) {
                match prefix {
                    Some(n) => {
                        if let Ok(n) = n.parse::<u32>() {
                            let noncanonical = match ip {
                                IpAddr::V4(a) => u32::from(a).checked_shl(n).is_some_and(|v| v != 0),
                                IpAddr::V6(a) => u128::from(a).checked_shl(n).is_some_and(|v| v != 0),
                            };
                            if noncanonical {
                                self.note(i, "source", "SOURCE_HOST_BITS",
                                    "Set host bits to zero or use /32 for one IPv4 source and /128 for one IPv6 source.", true);
                            }
                        }
                    }
                    None => self.note(i, "source", "SOURCE_LENGTH",
                        "Include the source prefix length. Use /32 for a single IPv4 address or /128 for IPv6.", true),
                }
            }
        }
        for (policy, _) in pairs(list(i.o, "policies")) {
            let key = format!("ltm policy {}", policy.word);
            if !(i.active || self.changed.contains(&key)) {
                continue;
            }
            let Some(o) = self.state.get(&key) else {
                continue;
            };
            let asm = list(o, "controls").iter().any(|t| t.word == "asm");
            let held_guard = self.out.modeled_merge && crate::asm_recovery::guard_risk(self.state, self.release).is_some()
                || crate::dns::waf_site(self.state, self.release);
            if !held_guard && crate::transaction::forwarding_policy(o, self.state, self.release)
                && (!self.has_http_profile(i.o)
                    || val(i.o, "ip-protocol") != Some("tcp")
                    || pairs(list(i.o, "policies")).count() != 1
                    || (crate::http_routing::supported(o, self.state, self.release)
                        && !stock_http_attachment(i.o)
                        && !crate::http_routing::method_service(o, self.state, self.release)))
            {
                self.emit(
                    i,
                    "policies",
                    "FORWARD_POLICY_SCOPE",
                    "Use one forwarding policy on a TCP listener with an HTTP profile. Validate other combinations on a sandbox VE.",
                    false,
                );
            }
            if asm && crate::asm_recovery::routed_binding(o, self.state, self.release)
                // A candidate can shadow an earlier node in the merged map.
                // Forward checks require the original three-stanza inventory.
                // Coverage audits inspect the resulting state on both sides.
                && ((!self.audit && self.base.len() != 3)
                    || crate::asm_recovery::attachment::qualified(i.o, self.state, self.release).is_none())
                && !held_guard
                && !(if self.audit {
                    crate::apm_listener::combined(self.state, self.release)
                } else {
                    crate::checks::combined_access(self.base, self.state, self.release)
                })
                && (val(i.o, "ip-protocol") != Some("tcp")
                    || crate::bindings::stock_profiles(i.o) != Some((true, true))
                    || !matches!(list(i.o, "policies"), [_, opts] if opts.group.as_deref() == Some(&[]))
                    || list(i.o, "profiles").len() > 8
                    || pairs(list(i.o, "profiles")).any(|(n, _)| n.word == "/Common/serverssl"))
            {
                self.emit(i, "policies", "WAF_ATTACHMENT_SCOPE",
                    "Check one policy on a TCP, HTTP and Web Security listener. Recheck custom filters, other policy attachments or TLS context on a VE.", false);
            }
            if asm
                && list(o, "requires").iter().any(|t| t.word == "http")
                && !self.has_http_profile(i.o)
            {
                self.emit(
                    i,
                    "profiles",
                    "ASM_HTTP_REQUIRED",
                    "The attached ASM policy requires HTTP. Attach an HTTP profile alongside websecurity.",
                    false,
                );
            }
            if asm
                && !pairs(list(i.o, "profiles")).any(|(t, _)| {
                    t.word == "/Common/websecurity"
                        || self
                            .state
                            .contains_key(&format!("ltm profile web-security {}", t.word))
                })
            {
                self.emit(i,"profiles","ASM_WEBSECURITY","An ASM control policy needs a websecurity profile on the virtual server. Check the profile and its partition.",false);
                break;
            }
        }
        if !self.has_http_profile(i.o)
            && pairs(list(i.o, "profiles")).any(|(t, _)| {
                let key = format!("apm profile access {}", t.word);
                (i.active || self.changed.contains(&key)) && self.state.contains_key(&key)
            })
        {
            self.emit(
                i,
                "profiles",
                "ACCESS_HTTP_REQUIRED",
                "Check the access profile type. Attach HTTP for a web access policy.",
                false,
            );
        }
    }
    pub(super) fn forwarding(&mut self, i: &Item) {
        let o = i.o;
        if self.release == Some([17, 5, 1, 6])
            && (i.active || val(o, "pool").is_some_and(|p| self.changed.contains(&format!("ltm pool {p}"))))
            && self.cross_family_priority(o)
            && !(self.out.modeled_merge && crate::listeners::cross_family(self.state, self.release))
        {
            self.emit(i, "pool", "POOL_ADDRESS_FAMILY",
                "A priority pool member uses a different address family from the listener. Check translation and return routing for every priority group, including standby members. Test connectivity under failover.", false);
        }
        if self.release == Some([17,5,1,6]) && i.active && incompatible_snat(o, self.state)
            && !self.isolated_snat("SNAT_FAMILY") {
            self.emit(i, "source-address-translation", "SNAT_FAMILY",
                "No configured translation matches the address family of the explicit backend members. Verify the server-side route and translation before relying on this service.", false);
        }
        if o.fields.contains_key("ip-forward")
            || o.fields.contains_key("l2-forward")
            || o.fields.contains_key("reject")
        {
            if present(val(o, "pool")) {
                self.note(
                    i,
                    "pool",
                    "FORWARD_POOL",
                    "A forwarding or reject virtual has a default pool. Check its intended mode.",
                    false,
                )
            }
            if !list(o, "persist").is_empty() {
                self.note(
                    i,
                    "persist",
                    "FORWARD_PERSIST",
                    "Review persistence on a forwarding or reject virtual.",
                    false,
                )
            }
        }
        if o.fields.contains_key("ip-forward")
            && (val(o, "translate-address") == Some("enabled")
                || val(o, "translate-port") == Some("enabled"))
        {
            self.note(
                i,
                "ip-forward",
                "FORWARD_TRANSLATION",
                "Review explicit destination translation on an IP forwarding listener.",
                false,
            )
        }
        for (t, _) in pairs(list(o, "policies")) {
            let key = format!("ltm policy {}", t.word);
            if t.word.contains("/Drafts/")
                || self
                    .state
                    .get(&key)
                    .is_some_and(|p| val(p, "status") == Some("draft"))
            {
                if i.active || self.changed.contains(&key) {
                    // A literal HTTP policy with status draft in /Common was
                    // accepted by verify-merge. That does not publish the rule.
                    let review = !t.word.contains("/Drafts/")
                        && !self.base.contains_key(&key)
                        && !self.base.contains_key(i.key)
                        && val(i.o, "ip-protocol") == Some("tcp")
                        && self.state.get(&key).is_some_and(|policy| {
                            let mut candidate = policy.clone();
                            candidate.fields.remove("status");
                            (stock_http_attachment(i.o)
                                && crate::http_routing::supported(&candidate, self.state, self.release))
                                || (crate::bindings::stock_profiles(i.o) == Some((true, true))
                                    && crate::asm_recovery::literal_route(
                                        &candidate, self.state, self.release,
                                    ))
                        });
                    if self.out.modeled_merge && (crate::asm_recovery::guard_risk(self.state, self.release).is_some()
                        || (review || self.audit) && crate::http_routing::route_hazard(self.state, self.release) == Some("POLICY_DRAFT"))
                    {
                        continue;
                    }
                    self.emit(
                        i,
                        "policies",
                        "POLICY_DRAFT",
                        "Check publication before relying on a draft policy. Merge acceptance does not establish that its rules handle traffic.",
                        !review,
                    )
                }
            }
        }
        let paired = self.release == Some([17, 5, 1, 6]);
        let http = self.has_http_profile(o);
        let mut cookie = false;
        let mut primary_cookie = None;
        let mut primary_source = None;
        for (t, _) in pairs(list(o, "persist")) {
            let key = format!("ltm persistence cookie {}", t.word);
            let other = format!("ltm persistence source-addr {}", t.word);
            let is_cookie = t.word == "/Common/cookie" || self.state.contains_key(&key);
            let is_source = t.word == "/Common/source_addr" || self.state.contains_key(&other);
            let active = i.active || self.changed.contains(&key) || self.changed.contains(&other);
            if is_cookie && is_source {
                // The attachment could reference either type. Protect both
                // until the listener has been removed.
                for profile in [key, other] {
                    if self.state.contains_key(&profile) {
                        self.out.edges.entry(profile).or_default().insert(i.key.to_owned());
                    }
                }
                if active && !(self.out.modeled_merge
                    && crate::persistence_recovery::shared_path(self.state, self.release).is_some())
                {
                    self.emit(i, "persist", "PERSIST_AMBIGUOUS_TYPE",
                        "Cookie and source-address profiles share this path. Use distinct names and verify which profile is attached before relying on recovery.", false);
                }
                continue;
            }
            cookie |= is_cookie && active;
            // Repeating a path and attaching different profiles of the same
            // type are distinct cases. For TCP-only cookie profiles retain
            // the missing-HTTP diagnostic returned by both VEs.
            let repeated_type = if is_source {
                primary_source.replace(t.word)
            } else if is_cookie && http {
                primary_cookie.replace(t.word)
            } else { None };
            if paired && active && repeated_type.is_some_and(|name| name != t.word) {
                self.emit(i, "persist", "PERSIST_DUPLICATE_TYPE",
                    "Use only one primary persistence profile of each type (01070284). Remove the second attachment even if it is not the default.", true);
            }
        }
        if let Some(fallback) = val(o, "fallback-persistence").filter(|n| *n != "none") {
            let key = format!("ltm persistence cookie {fallback}");
            let other = format!("ltm persistence source-addr {fallback}");
            let is_cookie = fallback == "/Common/cookie" || self.state.contains_key(&key);
            let is_source = fallback == "/Common/source_addr" || self.state.contains_key(&other);
            if (paired || (is_cookie && is_source))
                && (i.active || self.changed.contains(&key) || self.changed.contains(&other))
            {
                if is_cookie && is_source {
                    self.emit(i, "fallback-persistence", "PERSIST_AMBIGUOUS_TYPE",
                        "The fallback path identifies multiple persistence types. Choose a unique, compatible fallback.", false);
                } else if list(o, "persist").is_empty() && !crate::checks::stock("ltm persistence",fallback)
                    && (is_cookie || is_source) {
                    self.emit(i, "fallback-persistence", "PERSIST_PRIMARY_REQUIRED",
                        "Configure a compatible primary persistence profile before attaching a fallback.", true);
                } else if is_cookie && fallback != "/Common/cookie" {
                    self.emit(i, "fallback-persistence", "PERSIST_COOKIE_FALLBACK",
                        "A derived cookie profile cannot be a fallback (01070397). Use source address as fallback or remove fallback persistence.", true);
                } else if is_source && primary_source.is_some_and(|name| name != fallback) {
                    self.emit(i, "fallback-persistence", "PERSIST_FALLBACK_TYPE",
                        "A source-address fallback cannot repeat the primary persistence type (01070398). Remove the fallback or select a different compatible primary.", true);
                }
            }
        }
        if cookie && !http && !(paired && crate::checks::fast_cookie(o)) {
            self.emit(
                i,
                "persist",
                "COOKIE_HTTP",
                "Cookie persistence needs HTTP processing. No HTTP profile was resolved.",
                false,
            )
        }
    }
    fn has_http_profile(&self, o: &Obj) -> bool {
        pairs(list(o, "profiles")).any(|(p, _)| {
            p.word == "/Common/http"
                || self.state.contains_key(&format!("ltm profile http {}", p.word))
        })
    }
    // Include standby tiers, not just the currently highest configured group.
    // Resolve shared pools once, even when many listeners attach the same pool.
    fn cross_family_priority(&mut self, listener: &Obj) -> bool {
        let Some((frontend, _)) = val(listener, "destination")
            .and_then(|d| crate::checks::endpoint(d).ok())
            .and_then(|(host, _)| address(host))
        else { return false };
        let Some(name) = val(listener, "pool") else { return false };
        let db = self.state;
        let Some(pool) = db.get(&format!("ltm pool {name}")) else { return false };
        if !val(pool, "min-active-members").and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| n > 0) {
            return false;
        }
        let families = self.priority_families.entry(name.to_owned()).or_insert_with(|| {
            pairs(list(pool, "members")).filter_map(|(member, opts)| {
                let (host, _) = crate::checks::endpoint(member.word).ok()?;
                let (settings, _) = fields(opts.unwrap_or_default(), pool.source);
                let (ip, _) = settings.get("address").and_then(Field::val).and_then(address)
                    .or_else(|| address(host))
                    .or_else(|| db.get(&format!("ltm node {host}")).and_then(|node| val(node, "address")).and_then(address))?;
                Some(ip.is_ipv4())
            }).collect()
        });
        families.iter().any(|v4| *v4 != frontend.is_ipv4())
    }
}

// Compare against the backend, not the client. Do not infer actual
// translation selection or reject a mixed pool that has a matching family.
fn incompatible_snat(listener: &Obj, db: &Db) -> bool {
    let (sat, repeated) = fields(
        list(listener, "source-address-translation"),
        listener.source,
    );
    if repeated || sat.get("type").and_then(Field::val) != Some("snat") {
        return false;
    }
    let Some(pool) = val(listener, "pool").and_then(|n| db.get(&format!("ltm pool {n}"))) else {
        return false;
    };
    let Some(egress) = sat
        .get("pool")
        .and_then(Field::val)
        .and_then(|n| db.get(&format!("ltm snatpool {n}")))
    else {
        return false;
    };
    let backends = list(pool, "members");
    let translations = list(egress, "members");
    if backends.is_empty()
        || backends.len() > 64
        || translations.is_empty()
        || translations.len() > 64
    {
        return false;
    }
    let mut families = Set::new();
    for (member, opts) in pairs(backends) {
        let opts = opts.unwrap_or_default();
        if opts.len() > 32 {
            return false;
        }
        let (settings, dup) = fields(opts, pool.source);
        let ip = settings
            .get("address")
            .and_then(Field::val)
            .and_then(address)
            .or_else(|| {
                crate::checks::endpoint(member.word)
                    .ok()
                    .and_then(|(host, _)| address(host))
            });
        let Some((ip, _)) = ip else { return false };
        if dup {
            return false;
        }
        families.insert(ip.is_ipv4());
    }
    pairs(translations).all(|(member, _)| {
        let ip = address(member.word).or_else(|| {
            db.get(&format!("ltm snat-translation {}", member.word))
                .and_then(|t| val(t, "address"))
                .and_then(address)
        });
        ip.is_some_and(|(addr, _)| !families.contains(&addr.is_ipv4()))
    })
}

// Do not extrapolate literal-policy routing to custom filters, conflicting
// sides, extra attachment settings, or additional protocol profiles.
fn stock_http_attachment(o: &Obj) -> bool {
    let [_, params] = list(o, "policies") else {
        return false;
    };
    if params.group.as_deref() != Some(&[]) {
        return false;
    }
    let mut tcp = false;
    let mut http = false;
    for (p, opts) in pairs(list(o, "profiles")) {
        match (p.word, opts) {
            ("/Common/tcp", Some([])) if !tcp => tcp = true,
            ("/Common/http", Some([])) if !http => http = true,
            ("/Common/http", Some([key, value]))
                if !http && key.word == "context" && value.word == "all"
                    && key.group.is_none() && value.group.is_none() =>
            {
                http = true
            }
            _ => return false,
        }
    }
    tcp && http
}
