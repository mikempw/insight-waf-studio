//! Small stock-profile grammar for paired 17.5.1.6 listener checks.
//! An unknown or shadowed profile is never evidence of a known combination.
use super::*;
use serde_json::json;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Client {
    Stock,
    Inherited,
    Enabled,
    Disabled,
    // Only used to explain a specific transaction error. These are never
    // considered functioning attachments by the ordinary profile parser.
    Missing,
    Reversed,
}

#[derive(Default)]
pub(super) struct Stack {
    tcp: bool,
    split: bool,
    udp: bool,
    fast: bool,
    http: bool,
    h2: bool,
    reuse: bool,
    router: bool,
    client: Option<Client>,
    server: bool,
}

pub(super) fn shadowed<'a>(state: &'a Db) -> Set<&'a str> {
    let mut blocked: Set<_> = state
        .values()
        .filter_map(|o| {
            let name = o.name.as_str();
            ((o.kind.starts_with("ltm profile ") || o.kind == "apm profile access")
                && matches!(
                    name,
                    "/Common/tcp"
                        | "/Common/udp"
                        | "/Common/fastL4"
                        | "/Common/http"
                        | "/Common/http2"
                        | "/Common/oneconnect"
                        | "/Common/httprouter"
                        | "/Common/clientssl"
                        | "/Common/serverssl"
                ))
            .then_some(name)
        })
        .collect();
    if !blocked.is_empty() {
        // The stock parent can also be reached through a named child.
        // Traverse the reverse inheritance graph once, including cycles.
        let mut children = Map::<&str, Vec<&str>>::new();
        for o in state
            .values()
            .filter(|o| o.kind.starts_with("ltm profile "))
        {
            if let Some(parent) = val(o, "defaults-from") {
                children.entry(parent).or_default().push(o.name.as_str());
            }
        }
        let mut todo: Vec<_> = blocked.iter().copied().collect();
        while let Some(parent) = todo.pop() {
            for child in children.remove(parent).unwrap_or_default() {
                if blocked.insert(child) {
                    todo.push(child);
                }
            }
        }
    }
    blocked
}

fn dedicated(state: &Db, name: &str) -> Option<Client> {
    if !absolute(name) || crate::sni::ambiguous(state, name) {
        return None;
    }
    let o = state.get(&format!("ltm profile client-ssl {name}"))?;
    if o.repeated || val(o, "defaults-from") != Some("/Common/clientssl") {
        return None;
    }
    match (o.fields.len(), val(o, "renegotiation")) {
        (1, None) => Some(Client::Inherited),
        (2, Some("enabled")) => Some(Client::Enabled),
        (2, Some("disabled")) => Some(Client::Disabled),
        _ => None,
    }
}

impl Stack {
    pub(super) fn read(state: &Db, listener: &Obj, shadowed: &Set<&str>) -> Option<Self> {
        Self::read_for(state, listener, shadowed, None)
    }

    fn read_for(
        state: &Db,
        listener: &Obj,
        shadowed: &Set<&str>,
        diagnostic: Option<&str>,
    ) -> Option<Self> {
        if listener.repeated {
            return None;
        }
        let mut stack = Self::default();
        let mut client_tcp = false;
        let mut server_fast = false;
        let mut seen = Set::new();
        for (name, body) in pairs(list(listener, "profiles")) {
            let name = name.word;
            if !seen.insert(name) || shadowed.contains(name) {
                return None;
            }
            let side = match body? {
                [] => "all",
                [k, v] if k.word == "context" && v.group.is_none() => v.word,
                _ => return None,
            };
            match (name, side) {
                ("/Common/tcp", "all") => stack.tcp = true,
                ("/Common/tcp", "clientside") => client_tcp = true,
                ("/Common/fastL4", "serverside") => server_fast = true,
                ("/Common/udp", "all") => stack.udp = true,
                ("/Common/fastL4", "all") => stack.fast = true,
                ("/Common/http", "all") => stack.http = true,
                ("/Common/http", "clientside" | "serverside")
                    if diagnostic == Some("HTTP_CONTEXT_INCOMPLETE") =>
                {
                    stack.http = true
                }
                ("/Common/http2", "clientside") => stack.h2 = true,
                ("/Common/oneconnect", "all") => stack.reuse = true,
                ("/Common/httprouter", "all") => stack.router = true,
                ("/Common/serverssl", "serverside") => stack.server = true,
                (_, "serverside")
                    if diagnostic == Some("SSL_CONTEXT")
                        && stack.client.is_none()
                        && !shadowed.contains("/Common/clientssl")
                        && dedicated(state, name) == Some(Client::Disabled) =>
                {
                    stack.client = Some(Client::Reversed);
                }
                (_, "clientside")
                    if stack.client.is_none() && !shadowed.contains("/Common/clientssl") =>
                {
                    stack.client = Some(if name == "/Common/clientssl" {
                        Client::Stock
                    } else if diagnostic == Some("UNRESOLVED")
                        && absolute(name)
                        && !state.contains_key(&format!("ltm profile client-ssl {name}"))
                    {
                        Client::Missing
                    } else {
                        dedicated(state, name)?
                    });
                }
                _ => return None,
            }
        }
        if client_tcp || server_fast {
            if !client_tcp
                || !server_fast
                || !stack.http
                || stack.h2
                || stack.reuse
                || stack.udp
                || stack.router
                || !matches!(stack.client, None | Some(Client::Disabled))
            {
                return None;
            }
            stack.split = true;
        }
        Some(stack)
    }

    pub(super) fn split_transport(&self) -> bool {
        self.split
    }

    pub(super) fn rejects_h2_tls(&self) -> bool {
        self.tcp
            && self.http
            && self.h2
            && !self.fast
            && !self.udp
            && !self.reuse
            && !self.router
            && matches!(
                self.client,
                Some(Client::Stock | Client::Inherited | Client::Enabled)
            )
    }

    // Test TLS separately from HTTP. The parser accepted several UDP
    // declarations with TLS that it rejected on a clear UDP listener. The
    // presence of SSL here says nothing about a working datagram handshake.
    pub(super) fn udp_tls(&self) -> bool {
        self.udp
            && !self.fast
            && !self.tcp
            && (self.server || self.client.is_some())
            && !self.h2
            && (!self.router || self.http && !self.reuse)
            && (matches!(self.client, None | Some(Client::Disabled))
                || self.client == Some(Client::Stock) && !self.http)
    }

    pub(super) fn rejects_fast(&self, udp: bool) -> bool {
        if !self.fast || !matches!(self.client, None | Some(Client::Disabled | Client::Stock)) {
            return false;
        }
        if self.tcp || self.udp {
            // A second transport is incompatible even for clear listeners.
            return self.udp == udp
                && self.tcp != udp
                && !self.h2
                && !self.reuse
                && !self.router
                && !(self.udp && self.http);
        }
        if (self.h2 || self.router) && !self.http
            || [self.h2, self.router, self.reuse]
                .into_iter()
                .filter(|x| *x)
                .count()
                > 1
        {
            return false;
        }
        if self.client == Some(Client::Stock) {
            return !udp && !self.reuse && !self.router && !self.h2;
        }
        self.server
            || self.client.is_some()
            || self.h2
            || self.router
            || self.reuse
            || udp && self.http
    }
}

// A valid TLS bridge's profile set can be replaced and restored in a
// transaction. Diagnose only the profile set left at submission.
impl Stack {
    fn bridge_failure(&self, code: &str, message: &str) -> Option<&'static str> {
        if !self.h2 || !self.server || self.router || self.reuse {
            return None;
        }
        let tcp = self.tcp && !self.udp && !self.fast;
        let dedicated = self.client == Some(Client::Disabled);
        match code {
            "UNRESOLVED"
                if tcp
                    && self.http
                    && self.client == Some(Client::Missing)
                    && message.starts_with("Cannot resolve ltm profile /") =>
            {
                Some("01020036")
            }
            "SSL_CONTEXT" if tcp && self.http && self.client == Some(Client::Reversed) => {
                Some("01070734")
            }
            "HTTP2_CLIENT_SSL" if tcp && self.http && self.client.is_none() => Some("01070734"),
            "HTTP2_HTTP_REQUIRED" if tcp && !self.http && dedicated => Some("01070734"),
            "TCP_UDP_PROFILE" if self.udp && !self.tcp && !self.fast && self.http && dedicated => {
                Some("01070734")
            }
            "FASTL4_CONFLICT" if self.fast && self.tcp && !self.udp && self.http && dedicated => {
                Some("01070734")
            }
            _ => None,
        }
    }
    fn transaction_failure(&self, code: &str, udp: bool) -> Option<&'static str> {
        if !matches!(self.client, None | Some(Client::Disabled | Client::Stock))
            || self.tcp && udp
            || self.udp && !udp
            || [self.h2, self.reuse, self.router]
                .into_iter()
                .filter(|b| *b)
                .count()
                > 1
        {
            return None;
        }
        let tls = self.client.is_some() || self.server;
        match code {
            "HTTP2_CLIENT_SSL"
                if self.tcp && self.h2 && self.http && !self.fast && self.client.is_none() =>
            {
                Some("01070734")
            }
            "HTTP2_TLS_COMPATIBILITY" if self.rejects_h2_tls() => Some("01070734"),
            "ONECONNECT_UDP" if self.udp && self.reuse && !tls => Some("01070096"),
            "UDP_HTTP_PROFILE" if self.udp && self.http && !self.fast && !tls => Some("01070096"),
            "UDP_HTTP_PROFILE"
                if self.udp
                    && self.http
                    && !self.fast
                    && self.h2
                    && self.client != Some(Client::Stock) =>
            {
                Some("01070734")
            }
            "HTTP_CONTEXT_INCOMPLETE"
                if !udp
                    && self.fast
                    && self.http
                    && !self.tcp
                    && !self.h2
                    && !self.reuse
                    && !self.router =>
            {
                Some("01070734")
            }
            "FASTL4_SPLIT_CONTEXT" if !udp && self.split => Some("01070288"),
            "FASTL4_CONFLICT" | "FASTL4_TLS_BRIDGE" | "FASTL4_HTTP_STACK"
                if self.rejects_fast(udp) =>
            {
                if tls {
                    Some("01070734")
                } else if udp && self.http && !self.h2 && !self.router && !self.reuse {
                    Some("01070096")
                } else {
                    Some("01070095")
                }
            }
            _ => None,
        }
    }
}

// The paired TMSH evidence is independent of file merge diagnostics. Keep
// ambiguous, unsupported or pre-existing objects outside this calibration.
pub(crate) fn transaction_ids(out: &mut Results, state: &Db, base: &Db) {
    let blocked = std::cell::LazyCell::new(|| shadowed(state));
    for f in &mut out.issues {
        let Some(code) = f["code"].as_str() else {
            continue;
        };
        if f["source"] != "candidate"
            || !f["f5_reference"].is_null()
            || (f["level"] != "FAIL" && !matches!(code, "FASTL4_CONFLICT" | "UNRESOLVED"))
        {
            continue;
        }
        let Some(key) = f["object"]
            .as_str()
            .filter(|k| k.starts_with("ltm virtual ") && !base.contains_key(*k))
        else {
            continue;
        };
        let Some(v) = state.get(key) else { continue };
        let udp = match val(v, "ip-protocol") {
            Some("tcp") => false,
            Some("udp") => true,
            _ => continue,
        };
        if v.fields.keys().any(|k| {
            !matches!(
                *k,
                "destination"
                    | "ip-protocol"
                    | "pool"
                    | "profiles"
                    | "source-address-translation"
                    | "persist"
            )
        }) || !v.fields.contains_key("destination")
        {
            continue;
        }
        let Some(stack) = Stack::read_for(state, v, &blocked, Some(code)) else {
            continue;
        };
        let id = if let Some(id) = (!udp)
            .then(|| stack.bridge_failure(code, f["message"].as_str().unwrap_or_default()))
            .flatten()
        {
            if code == "FASTL4_CONFLICT" {
                f["message"]=json!("Remove FastL4 from the TCP and HTTP/2 TLS bridge. Recheck the listener and its rollback.");
            }
            f["level"] = json!("FAIL");
            out.fail = true;
            id
        } else if f["level"] == "FAIL" {
            let Some(id) = stack.transaction_failure(code, udp) else {
                continue;
            };
            id
        } else {
            continue;
        };
        f["f5_reference"] = json!({"message_id":id, "target":"17.5.1.6", "build":"0.0.25",
            "mode":"transaction","basis":"Observed on paired synthetic validate-only transactions. No device request was made by this check."});
    }
}
