//! Configured destination translation only. No member is selected and
//! retaining a client destination never proves the backend can receive it.
use super::*;

fn setting(v: &Obj, key: &str) -> (&'static str, Option<bool>) {
    match v.fields.get(key) {
        None => ("IMPLICIT", Some(true)),
        Some(f) if !v.repeated => match f.val() {
            Some("enabled") => ("ENABLED", Some(true)),
            Some("disabled") => ("DISABLED", Some(false)),
            _ => ("UNKNOWN", None),
        },
        _ => ("UNKNOWN", None),
    }
}

pub(super) fn flags(v: &Obj, trace: &mut Value) {
    let (_, addr) = setting(v, "translate-address");
    let (_, port) = setting(v, "translate-port");
    trace["translate_address"] = json!(addr);
    trace["translate_port"] = json!(port);
    if addr.is_none() || port.is_none() {
        warn(trace,"Resolve repeated or unsupported destination translation settings before comparing endpoints.");
    }
}

pub(super) fn explicit(v: &Obj) -> bool {
    v.fields.contains_key("translate-address") || v.fields.contains_key("translate-port")
}
pub(super) fn attach(v: &Obj, q: &Request, trace: &mut Value, mut rows: Vec<Value>) {
    if !explicit(v) {
        return;
    }
    let (a, addr) = setting(v, "translate-address");
    let (p, port) = setting(v, "translate-port");
    let valid = !v.repeated
        && addr.is_some()
        && port.is_some()
        && !rows.is_empty()
        && trace["member_count"].as_u64() == Some(rows.len() as u64)
        && matches!(
            trace["priority"]["status"].as_str(),
            Some("MODELED" | "DISABLED")
        )
        && q.rd == 0
        && q.protocol == "tcp"
        && val(v, "ip-protocol") == Some("tcp")
        && list(v, "rules").is_empty()
        && list(v, "policies").is_empty()
        && rows.iter().all(|m| {
            m["configured_address"]
                .as_str()
                .and_then(listeners::ip)
                .is_some_and(|(ip, rd)| {
                    rd == 0
                        && ip.is_ipv4() == q.dst.is_ipv4()
                        && !ip.is_unspecified()
                        && !ip.is_multicast()
                })
                && m["configured_port"].as_u64().is_some_and(|n| n > 0)
        });
    let reason = if !valid {
        rows.clear();
        "Resolve the listener flags, member addresses and ports, routing scope and any request rules before relying on these destinations."
    } else {
        match (addr, port) {
            (Some(false), Some(false)) => "The client destination address and port are retained. Check that the backend accepts that address and service port and has a return path.",
            (Some(false), _) => "The client destination address is retained. Check that the backend accepts this address on its configured member port and can return traffic.",
            (_, Some(false)) => "The client destination port is retained. Check that each server listens on that port. The pool member service port may differ.",
            _ => "The configured member address and port are used. Check backend reachability and service availability separately.",
        }
    };
    // An implicit flag is a display assumption, never a baseline or inverse.
    let reason = if valid && (a == "IMPLICIT" || p == "IMPLICIT") {
        format!("{reason} This projection assumes an omitted flag is enabled. Verify its actual value before editing.")
    } else {
        reason.to_string()
    };
    trace["dnat"] = json!({
       "status":if valid {"CONFIGURED"}else{"UNRESOLVED"},
       "address_mode":a,"port_mode":p,"members":rows,
       "reason":reason,"traffic_verified":false,"native_verified":false
    });
}

pub(super) fn review(t: &Value) -> bool {
    t.get("dnat").is_some()
        && (t["dnat"]["status"] != "CONFIGURED"
            || t["dnat"]["address_mode"] != "ENABLED"
            || t["dnat"]["port_mode"] != "ENABLED")
}
