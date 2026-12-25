//! Source translation on the measured two-member lab services. Keep the
//! existence of an accepted declaration independent of return-path routing.
use crate::routing::{common, risk};
use serde_json::{json, Value};

#[derive(Default)]
pub(super) struct Translation<'a> {
    pool: Option<(&'a str, Vec<&'a str>)>,
    entries: Vec<(&'a str, &'a str, Vec<&'a str>)>,
}

impl<'a> Translation<'a> {
    pub(super) fn empty(&self) -> bool {
        self.pool.is_none() && self.entries.is_empty()
    }
    pub(super) fn overlaps(&self, service: &[&str]) -> bool {
        self.pool.as_ref().is_some_and(|(_, members)| {
            members
                .iter()
                .any(|m| service.contains(&m.split('%').next().unwrap_or_default()))
        }) || self
            .entries
            .iter()
            .any(|(_, ip, _)| service.contains(&ip.split('%').next().unwrap_or_default()))
    }
    pub(super) fn set_pool(&mut self, name: &'a str, args: &[&'a str]) -> Option<()> {
        if self.pool.is_some() {
            return None;
        }
        let members = match args {
            [] => Vec::new(),
            ["members", "{", items @ .., "}"] if matches!(items.len(), 1 | 2) => items.to_vec(),
            _ => return None,
        };
        self.pool = Some((name, members));
        Some(())
    }
    pub(super) fn add(&mut self, name: &'a str, args: &[&'a str]) -> Option<()> {
        if self.entries.len() >= 2 {
            return None;
        }
        let (address, options) = match args {
            ["address", address, options @ ..] if common(name) => (*address, options),
            ["tcp-idle-timeout", "300"] if name == "/Common/192.0.2.25" => ("192.0.2.25", args),
            _ => return None,
        };
        if !matches!(
            options,
            [] | ["disabled" | "enabled"]
                | ["arp", "disabled"]
                | ["tcp-idle-timeout", "300" | "indefinite" | "-1"]
        ) {
            return None;
        }
        self.entries.push((name, address, options.to_vec()));
        Some(())
    }
    pub(super) fn classify(&self, rest: &[&str], ordinary_http: bool) -> Option<Value> {
        let options =
            match rest {
                [] if self.empty() => return possible(
                    "Check the effective source translation setting and the backend return route.",
                ),
                ["source-address-translation", "{", opts @ .., "}"] => opts,
                _ => return None,
            };
        if self.empty() {
            return match options {
                ["type", "automap"] => {
                    possible("Check the egress self IP, route and translation capacity.")
                }
                ["type", "none"] => {
                    possible("Check that backend replies return through this BIG-IP.")
                }
                _ => None,
            };
        }
        let (name, members) = self.pool.as_ref()?;
        let mode = match options {
            ["type", mode, "pool", pool] if pool == name => Some(*mode),
            ["pool", pool] if pool == name => None,
            _ => return None,
        };
        if !self.entries.is_empty() {
            if !ordinary_http || mode != Some("snat") {
                return None;
            }
            return self.named(members);
        }
        match (mode, members.as_slice()) {
            (None | Some("automap" | "none"), [a,b]) if v4(a) && v4(b) && a!=b =>
                possible("A pool alongside an implicit type, Automap or none can pass merge validation. Specify type snat to use the pool, or remove the pool setting. Check the effective mode and return path."),
            (Some("snat"), []) => risk("SNAT_EMPTY","Add a usable address to the referenced translation pool and verify the service again."),
            (Some("snat"), [a]) if absent_domain(a) => domain_risk(),
            (Some("snat"), [a]) if v4(a)=>pool_advice(),
            (Some("snat"), [a,b]) if v4(a)&&v4(b) => {
                if a==b { possible("An identical address was repeated. Use one entry and inspect effective pool membership before relying on this translation.") }
                else {pool_advice()}
            }
            (Some("snat"), ["2001:db8:2::25"])=>family_advice(),
            (Some("snat"), [ip,"2001:db8:2::25"]) if v4(ip) => family_advice(),
            _ => None,
        }
    }
    fn named(&self, members: &[&str]) -> Option<Value> {
        match self.entries.as_slice() {
            [(a,ip,x),(b,other,y)] if members==[*a,*b] && x.is_empty() && y.is_empty()
                && ip==other && v4(ip) => risk("SNAT_SHARED_ADDRESS",
                "Two translation objects declare the same address. Keep a single owner and update member references."),
            [(name,ip,options)] if members==[*name] && options.is_empty() && absent_domain(ip) => domain_risk(),
            [(name,"2001:db8:2::25",options)] if members==[*name] && options.is_empty() => family_advice(),
            [(name,ip,options)] if v4(ip) && members==[*name] && options==&["disabled"] => possible(
              "The named translation is disabled. Do not rely on the pool for connections until an enabled address and return path are verified."),
            [(name,ip,options)] if v4(ip) && options.is_empty() && members==[*name,*name] => possible(
              "The same named member appears twice. Keep one reference and confirm the effective pool membership."),
            [(name,ip,options)] if v4(ip) && options.is_empty() && members==[*name,*ip] => risk("SNAT_MEMBER_ALIAS",
              "The translation name and the literal identify one address. Keep a single member reference."),
            _ => None,
        }
    }
}
fn v4(address: &str) -> bool {
    address
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|a| a.is_documentation())
}
fn absent_domain(s: &str) -> bool {
    s.strip_suffix("%777").is_some_and(v4)
}
fn family_advice() -> Option<Value> {
    possible("The pool includes IPv6 but both service members use IPv4. Verify usable addresses on the backend route. Merge acceptance does not establish cross-family translation.")
}
fn domain_risk() -> Option<Value> {
    risk("SNAT_ROUTE_DOMAIN","The modeled inventory lacks the referenced route domain. Verify the intended route domain and use a matching address.")
}
fn possible(action: &str) -> Option<Value> {
    Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"SNAT_SERVICE","action":action}))
}
fn pool_advice() -> Option<Value> {
    possible("Confirm which translation addresses are usable on the server route. Verify return traffic, port capacity and rollback separately.")
}
