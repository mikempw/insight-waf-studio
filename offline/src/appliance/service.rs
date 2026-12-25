//! Bounded syntax and service checks for the isolated 17.5.1.6 merge inventory.
use super::dependencies::{absent, body, common};
use super::*;
use crate::parser::Fields;

type Issue = (&'static str, &'static str);
fn invalid_state(fields: &Fields) -> bool {
    matches!(
        fields.get("state").and_then(Field::val),
        Some("enabled" | "invalid" | "dis" | "unknown")
    ) || matches!(
        fields.get("session").and_then(Field::val),
        Some("enabled" | "invalid")
    )
}
fn member_state(o: &Obj) -> bool {
    o.fields
        .get("members")
        .and_then(Field::list)
        .is_some_and(|members| {
            checks::pairs(members).any(|(name, attrs)| {
                let Some(attrs) = attrs else { return false };
                let (fields, repeat) = parser::fields(attrs, o.source);
                !repeat
                    && checks::endpoint(name.word)
                        .is_ok_and(|(path, port)| common(path) && port != 0)
                    && invalid_state(&fields)
            })
        })
}
fn attrs<'a>(o: &Obj<'a>) -> Option<Fields<'a>> {
    let (fields, repeat) = parser::fields(body(o)?, o.source);
    (!repeat).then_some(fields)
}
fn invalid_order(o: &Obj) -> Option<Issue> {
    let f = attrs(o)?;
    if f.get("load-balancing-mode")?.val()? != "global-availability" {
        return None;
    }
    for (_, child) in checks::pairs(f.get("members")?.list()?) {
        let [k, v] = child? else { continue };
        match k.word {
            "order" if v.word.parse::<u16>().is_ok() => return Some((
                "DNS_SITE_ORDER_FIELD",
                "Use member-order for GTM pool members. Reserve order for a Wide IP pool entry.",
            )),
            "member-order" if v.word.parse::<i32>().is_ok_and(|n| n < 0) => {
                return Some((
                    "DNS_SITE_ORDER_RANGE",
                    "Use a nonnegative member-order for each GTM pool member.",
                ))
            }
            _ => {}
        }
    }
    None
}
fn empty_device(o: &Obj) -> Option<bool> {
    let f = attrs(o)?;
    let [_, device] = f.get("devices")?.list()? else {
        return None;
    };
    let [key, values] = device.group.as_deref()? else {
        return None;
    };
    Some(key.word == "addresses" && values.group.as_deref() == Some(&[]))
}
fn invalid_mask(s: &str) -> bool {
    if matches!(s, "network" | "custom") {
        return true;
    }
    if s.strip_prefix('/')
        .unwrap_or(s)
        .parse::<u8>()
        .is_ok_and(|n| n <= 32)
    {
        return true;
    }
    let parts: Vec<_> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| part.parse::<u32>().is_ok())
        && parts.iter().any(|part| part.parse::<u8>().is_err())
}
fn analysis(o: &Obj) -> Option<Issue> {
    let fields = attrs(o)?;
    if fields.get("offbox-protocol")?.val()? != "tcp" {
        return None;
    }
    let [ip] = fields.get("offbox-tcp-addresses")?.list()? else {
        return None;
    };
    if ip.word.parse::<std::net::SocketAddrV4>().is_ok() {
        return Some((
            "ANALYTICS_TCP_ADDRESS",
            "Supply an IP address without the port, then set offbox-tcp-port separately.",
        ));
    }
    ip.word.parse::<std::net::Ipv4Addr>().ok()?;
    if fields.get("offbox-tcp-port").is_none_or(|v| {
        v.val()
            .is_some_and(|s| s.parse::<u32>().is_ok_and(|n| n > 65535))
    }) {
        return Some((
            "ANALYTICS_TCP_PORT",
            "Specify an explicit offbox TCP port in the valid service port range.",
        ));
    }
    None
}
pub(super) fn failure(o: &Obj, state: &Db, code: &str, _message: &str) -> Option<Issue> {
    if o.kind == "sys url-db download-schedule" {
        return extra(o, state, code);
    }
    if !o.name.is_empty() && !common(&o.name) {
        return None;
    }
    let val = |key: &str| o.fields.get(key).and_then(Field::val);
    match (o.kind.as_str(),code) {
        ("ltm node","UNMODELED_FIELD") if invalid_state(&o.fields)=>Some(("ADMIN_STATE_SYNTAX","Remove the invalid node state or session value. Use a supported administrative state.")),
        ("ltm pool","MEMBER_FIELDS") if member_state(o)=>Some(("ADMIN_STATE_SYNTAX","Use a supported member state and session, or omit the invalid setting.")),
        ("ltm pool","UNMODELED_FIELD") if matches!(val("load-balancing-mode"),Some("invalid-method"|"invalid"))=>Some(("POOL_BALANCE_MODE","Choose a valid pool load balancing mode such as round-robin.")),
        ("ltm node","NODE_MEMBER_MONITOR") if val("monitor").is_some_and(common)=>Some(("NODE_MEMBER_MONITOR","Attach the service check to a pool or member, or configure a fixed destination before using it on a node.")),
        ("ltm persistence source-addr","PERSIST_MASK") if val("mask").is_some_and(invalid_mask)=>Some(("PERSIST_MASK","Use an explicit numeric IP mask instead of a prefix length or an invalid address.")),
        ("ltm persistence cookie","COOKIE_NAME_REQUIRED") if o.fields.len()==1 && matches!(val("method"), Some("hash"|"passive")) && !state.contains_key("ltm persistence cookie /Common/cookie")=>Some(("COOKIE_NAME_REQUIRED","Supply the application cookie name for passive or hash persistence.")),
        ("ltm persistence cookie","COOKIE_HASH_SCOPE") if val("method")==Some("hash") && val("hash-length").is_some_and(|v|v.starts_with('0')&&v.contains(['8','9'])&&v.parse::<u16>().is_ok())=>Some(("COOKIE_HASH_LENGTH","Use decimal hash-length without a leading zero.")),
        ("ltm virtual","PERSIST_FALLBACK")=>{
            let name=val("fallback-persistence")?;
            if name=="/Common/cookie"{return Some(("PERSIST_FALLBACK","Remove cookie persistence from the fallback setting."))}
            (name=="/Common/source_addr" || (common(name) && state.contains_key(&format!("ltm persistence source-addr {name}")))).then_some(("PERSIST_FALLBACK","Remove the duplicate fallback or select a different supported profile."))
        }
        ("ltm profile client-ssl","RENEGOTIATION_SCOPE") if val("renegotiation")==Some("invalid")=>Some(("SSL_RENEGOTIATION","Set renegotiation to enabled or disabled.")),
        ("gtm pool a","DNS_SITE_MEMBER_ORDER")=>invalid_order(o),
        ("gtm server","DNS_SITE_DEVICE") if empty_device(o)==Some(true)=>Some(("DNS_SITE_DEVICE","Add a unicast address to the server device before using it for probing.")),
        ("gtm link","LINK_DATACENTER")=>Some(("LINK_DATACENTER","Include a datacenter when creating this GTM link.")),
        ("gtm link","LINK_ROUTER_ADDRESSES")=>Some(("LINK_ROUTER_ADDRESSES","Specify the router addresses as well as the datacenter.")),
        ("analytics global-settings","ANALYTICS_TCP_PORT")=>analysis(o),
        ("analytics global-settings","OPAQUE") if attrs(o)?.contains_key("offbox-tcp-port")=>analysis(o),
        ("ltm profile analytics","OPAQUE")=>{
            let name=attrs(o)?.get("defaults-from")?.val()?;
            (name!="/Common/analytics" && name.contains('_') && absent(state,"ltm profile analytics",name)).then_some(("ANALYTICS_PARENT","Include the specified Analytics parent or use an available base profile."))
        }
        ("security anti-fraud profile"|"security dos profile","OPAQUE") if absent(state,"sys application service",attrs(o)?.get("app-service")?.val()?)=>Some(("APP_SERVICE_REFERENCE","Define the referenced application service before attaching this profile.")),
        ("sys application service","OPAQUE") if absent(state,"sys application template",attrs(o)?.get("template")?.val()?)=>Some(("APP_TEMPLATE_REFERENCE","Include the named application template or select an available template.")),
        ("apm aaa ldap","LDAP_POOL_SELECTION") if attrs(o)?.get("address")?.val()?.parse::<std::net::Ipv4Addr>().is_ok()=>Some(("LDAP_POOL_SELECTION","Select a server pool or set use-pool disabled for one LDAP server. This check does not verify the bind credential.")),
        ("apm aaa ldap","LDAP_ADMIN_PASSWORD")=>Some(("LDAP_ADMIN_PASSWORD","The bind DN needs a credential. Use a protected credential source and keep passwords out of exports.")),
        ("sys url-db","URL_SCHEDULE_OBJECT")=>Some(("URL_SCHEDULE_OBJECT","Use the urldb download-schedule object to set download status.")),
        _ => extra(o,state,code),
    }
}
pub(super) fn duplicate(o: &Obj, code: &str) -> Option<Issue> {
    if code != "FIELD_REPEAT" || !common(&o.name) {
        return None;
    }
    let key = o.duplicate_scalar?;
    match (o.kind.as_str(), key) {
        ("ltm persistence source-addr", "timeout" | "mask") => Some((
            "PERSIST_REPEAT",
            "Specify the source address persistence timeout and mask just once.",
        )),
        ("ltm persistence cookie", "method") => Some((
            "COOKIE_METHOD_REPEAT",
            "Select one persistence cookie method.",
        )),
        ("ltm profile http", "insert-xforwarded-for") => Some((
            "HTTP_OPTIONS_REPEAT",
            "Set insert-xforwarded-for once on the HTTP profile.",
        )),
        _ => None,
    }
}
fn extra(o: &Obj, state: &Db, code: &str) -> Option<Issue> {
    match (o.kind.as_str(), code) {
        ("ltm profile client-ssl", "UNRESOLVED") if o.fields.len() == 2 => {
            let cert = o.fields.get("cert")?.val()?.strip_suffix(".crt")?;
            let key = o.fields.get("key")?.val()?.strip_suffix(".key")?;
            if key != cert
                || !common(cert)
                || matches!(cert, "/Common/default" | "/Common/ca-bundle")
                || cert.starts_with("/Common/f5-")
            {
                return None;
            }
            let files = [("sys file ssl-cert", "crt"), ("sys file ssl-key", "key")];
            files.iter().all(|(kind,suffix)|{
                let path=format!("{cert}.{suffix}");
                absent(state,kind,cert) && !state.contains_key(&format!("{kind} {path}"))
                    && !state.contains_key(&format!("{kind} {}",&path[8..]))
            }).then_some(("TLS_FILES_REQUIRED","Load the referenced certificate and private key through a protected device file workflow before selecting them."))
        }
        ("ltm rule", "IRULE_STATIC")
            if o.rule_stanza?
                .strip_prefix("ltm rule ")?
                .strip_prefix(&o.name)?
                == " {\n    when NO_SUCH_EVENT { return }\n}" =>
        {
            Some((
                "IRULE_EVENT",
                "Select a supported iRule event. NO_SUCH_EVENT was rejected in this lab.",
            ))
        }
        ("ltm profile web-security", "OPAQUE")
            if attrs(o)?.len() == 1
                && attrs(o)?.get("defaults-from")?.val()? == "/Common/websecurity"
                && o.name != "/Common/websecurity" =>
        {
            let attached=state.values().any(|v|v.kind=="ltm virtual" && !v.repeated &&
                v.fields.get("profiles").and_then(Field::list).is_some_and(|t|checks::pairs(t).any(|(name,_)|name.word==o.name)) &&
                v.fields.get("policies").and_then(Field::list).is_some_and(|t|checks::pairs(t).any(|(name,_)|state.get(&format!("ltm policy {}",name.word)).is_some_and(|policy|matches!(policy.fields.get("controls").and_then(Field::list),Some([c]) if c.word=="asm")))));
            attached.then_some(("ASM_CUSTOM_WEBSECURITY","Use the existing /Common/websecurity profile for the ASM listener and check the attachment again."))
        }
        ("ltm lsn-pool", "OPAQUE") if attrs(o)?.get("mode")?.val()? == "napt" => {
            let f = attrs(o)?;
            let (_, high) = f.get("translation-port-range")?.val()?.split_once('-')?;
            (high.parse::<u32>().ok()? > 65535).then_some((
                "CGNAT_PORT_LIMIT",
                "Choose a translation port range ending at or below 65535.",
            ))
        }
        ("pem policy", "OPAQUE") => {
            let f = attrs(o)?;
            let [_, rule] = f.get("rules")?.list()? else {
                return None;
            };
            let (fields, repeat) = parser::fields(rule.group.as_deref()?, o.source);
            if repeat {
                return None;
            }
            if fields.get("precedence")?.val()?.parse::<i32>().ok()? < 0 {
                return Some(("PEM_PRECEDENCE", "Use a nonnegative rule precedence."));
            }
            (fields.get("gate-status")?.val()? == "invalid").then_some((
                "PEM_GATE_STATUS",
                "Choose a supported gate status such as enabled or disabled.",
            ))
        }
        ("sys ntp", "OPAQUE") if attrs(o)?.contains_key("invalid-property") => Some((
            "SETTING_FIELD",
            "Remove invalid-property from the NTP stanza.",
        )),
        ("sys url-db download-schedule", "OPAQUE")
            if o.name == "urldb" && attrs(o)?.get("status")?.val()? == "invalid" =>
        {
            Some((
                "SETTING_FIELD",
                "Use a boolean status for the URL database download schedule.",
            ))
        }
        _ => None,
    }
}
