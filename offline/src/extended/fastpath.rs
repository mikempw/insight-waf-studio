//! Small stock-profile grammar for paired 17.5.1.6 listener checks.
//! An unknown or shadowed profile is never evidence of a known combination.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Client {
    Stock,
    Inherited,
    Enabled,
    Disabled,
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
                ("/Common/http2", "clientside") => stack.h2 = true,
                ("/Common/oneconnect", "all") => stack.reuse = true,
                ("/Common/httprouter", "all") => stack.router = true,
                ("/Common/serverssl", "serverside") => stack.server = true,
                (_, "clientside")
                    if stack.client.is_none() && !shadowed.contains("/Common/clientssl") =>
                {
                    stack.client = Some(if name == "/Common/clientssl" {
                        Client::Stock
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
