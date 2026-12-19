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
    pub(super) fn snat(&mut self, i: &Item) {
        let o = i.o;
        self.address_domains(i);
        match o.kind.as_str() {
            "ltm snatpool" => {
                self.supported(i, &["members"]);
                let mut seen = Set::new();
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
                            self.note(
                                i,
                                "members",
                                "SNAT_DUPLICATE",
                                "Repeated SNAT address in the same route domain.",
                                true,
                            )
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
                        self.link(i, "members", "ltm snat-translation", t.word, t.line)
                    } else {
                        self.note(i,"members","SNAT_ADDRESS","Use an IP address with an optional numeric route domain or a named translation.",true)
                    }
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
        let o = i.o;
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
            for k in ["hash-offset", "hash-length"] {
                if o.fields.contains_key(k) && !val(o, k).is_some_and(|s| s.parse::<u32>().is_ok())
                {
                    self.note(
                        i,
                        k,
                        "COOKIE_HASH_NUMBER",
                        "Expected an unsigned cookie hash setting.",
                        true,
                    )
                }
            }
            if val(o, "mirror") == Some("enabled") && val(o, "method") != Some("hash") {
                self.note(
                    i,
                    "mirror",
                    "COOKIE_MIRROR",
                    "Cookie mirroring applies to the hash method. Check the effective method.",
                    false,
                )
            }
            if o.fields.contains_key("cookie-name") && !present(val(o, "cookie-name")) {
                self.note(
                    i,
                    "cookie-name",
                    "COOKIE_NAME",
                    "Check the configured cookie name.",
                    false,
                )
            }
        } else {
            allowed.extend(["timeout", "mask", "hash-algorithm"]);
            self.enums(i, &["hash-algorithm"], &["carp", "default"]);
            if o.fields.contains_key("timeout")
                && !val(o, "timeout").is_some_and(|s| s.parse::<u32>().is_ok())
            {
                self.note(
                    i,
                    "timeout",
                    "PERSIST_TIMEOUT",
                    "Expected an unsigned persistence timeout.",
                    true,
                )
            }
            if o.fields.contains_key("mask")
                && !val(o, "mask").is_some_and(|s| s == "none" || s.parse::<IpAddr>().is_ok())
            {
                self.note(
                    i,
                    "mask",
                    "PERSIST_MASK",
                    "Expected an IPv4 or IPv6 mask or none.",
                    false,
                )
            }
        }
        self.enums(i, &flags, &["enabled", "disabled"]);
        allowed.extend(flags);
        self.supported(i, &allowed)
    }
    pub(super) fn forwarding(&mut self, i: &Item) {
        let o = i.o;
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
                    self.emit(
                        i,
                        "policies",
                        "POLICY_DRAFT",
                        "Publish this draft policy before attaching it to a virtual server.",
                        true,
                    )
                }
            }
        }
        let mut cookie = false;
        for (t, _) in pairs(list(o, "persist")) {
            let key = format!("ltm persistence cookie {}", t.word);
            cookie |= (t.word == "/Common/cookie" || self.state.contains_key(&key))
                && (i.active || self.changed.contains(&key))
        }
        if cookie
            && !pairs(list(o, "profiles")).any(|(p, _)| {
                p.word == "/Common/http"
                    || self
                        .state
                        .contains_key(&format!("ltm profile http {}", p.word))
            })
        {
            self.emit(
                i,
                "persist",
                "COOKIE_HTTP",
                "Cookie persistence needs HTTP processing. No HTTP profile was resolved.",
                false,
            )
        }
    }
}
