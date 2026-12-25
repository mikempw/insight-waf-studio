//! A file can contain monitor-owned state even though the same token
//! is not a writable TMSH edit. Never translate it to a user override.
use crate::{paired, positive};
use serde_json::{json, Value};
use std::{collections::BTreeSet, net::IpAddr};

fn common(path: &str) -> bool {
    path.strip_prefix("/Common/").is_some_and(|name| {
        name.len() <= 63
            && name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
}

fn member(endpoint: &str) -> Option<(&str, u16)> {
    let (node, raw) = endpoint.rsplit_once(':')?;
    let port = raw.parse::<u16>().ok()?;
    (port > 0 && port.to_string() == raw).then_some((node, port))
}

pub fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if !matches!(
        codes,
        ["UNMODELED_FIELD" | "MEMBER_FIELDS", "ROLLBACK_REQUIRED"]
    ) || !paired::lab(base)
        || change.len() > 1800
        || tx["rollback_gate"]["verified"] != false
    {
        return None;
    }
    let changes = tx["changes"].as_array()?;
    if changes.len() != 4 || changes.iter().any(|v| v["action"] != "create") {
        return None;
    }
    let objects: BTreeSet<_> = changes
        .iter()
        .map(|e| e["object"].as_str())
        .collect::<Option<_>>()?;
    let mut lines: Vec<Vec<_>> = change
        .lines()
        .map(|s| s.split_ascii_whitespace().collect())
        .collect();
    // Remove exactly one direct node/member setting. Its neighbors
    // are checked before parsing the complete reduced service below.
    let mut occurrences = lines.iter().enumerate().flat_map(|(i, line)| {
        line.iter()
            .enumerate()
            .filter(|(_, token)| matches!(**token, "state" | "session"))
            .map(move |(j, _)| (i, j))
    });
    let (i, offset) = occurrences.next()?;
    if occurrences.next().is_some() {
        return None;
    }
    let (attribute, opening) = match codes[0] {
        "MEMBER_FIELDS" if i == 2 => ("priority-group", "members"),
        "UNMODELED_FIELD" if i < 2 => ("address", "node"),
        _ => return None,
    };
    let row = &lines[i];
    let start = if row.get(offset.checked_sub(1)?) == Some(&"{") {
        offset
    } else {
        offset.checked_sub(2)?
    };
    let [left, inner, k1, _, k2, _, right] = row.get(start.checked_sub(2)?..start + 5)? else {
        return None;
    };
    if *inner != "{"
        || *right != "}"
        || ![*k1, *k2].contains(&attribute)
        || (opening == "members" && member(left).is_none())
        || (opening == "node" && !common(left))
    {
        return None;
    }
    let flag = lines.get_mut(i)?;
    let key = *flag.get(offset)?;
    let value = *flag.get(offset + 1)?;
    let refused = match (key, value) {
        ("session", "monitor-enabled" | "monitor-disabled")
        | ("state", "up" | "down" | "disabled" | "unchecked" | "checking") => false,
        ("state", "enabled" | "invalid" | "dis" | "unknown")
        | ("session", "enabled" | "invalid") => true,
        _ => return None,
    };
    flag.drain(offset..offset + 2);
    let [first, second, pool, vip] = lines.as_slice() else {
        return None;
    };
    let ["ltm", "node", a, "{", "address", first_ip, "}"] = first.as_slice() else {
        return None;
    };
    let ["ltm", "node", b, "{", "address", second_ip, "}"] = second.as_slice() else {
        return None;
    };
    let ["ltm", "pool", origin, "{", "min-active-members", "1", "monitor", "/Common/http", "members", "{", ma, "{", "priority-group", "10", "}", mb, "{", "priority-group", "5", "}", "}", "}"] =
        pool.as_slice()
    else {
        return None;
    };
    let ["ltm", "virtual", v, "{", "destination", dest, "ip-protocol", "tcp", "pool", bound, "profiles", "{", "/Common/http", "{", "}", "/Common/tcp", "{", "}", "}", "}"] =
        vip.as_slice()
    else {
        return None;
    };
    let (first_name, first_port) = member(ma)?;
    let (second_name, second_port) = member(mb)?;
    if ![a, b, origin, v].iter().all(|s| common(s))
        || origin != bound
        || a == b
        || first_port != second_port
        || !matches!((first_name,second_name),(x,y) if (x,y)==(*a,*b) || (x,y)==(*b,*a))
    {
        return None;
    }
    let addr = dest.strip_prefix("/Common/")?;
    let ip = addr
        .strip_suffix(":80")
        .or_else(|| addr.strip_suffix(".80"))?
        .parse::<IpAddr>()
        .ok()?;
    if [ip, first_ip.parse().ok()?, second_ip.parse().ok()?]
        .iter()
        .any(|v| {
            v.is_ipv4() != ip.is_ipv4() || v.is_loopback() || v.is_unspecified() || v.is_multicast()
        })
    {
        return None;
    }
    let sample = lines
        .iter()
        .map(|line| line.join(" "))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    positive::strict_example(base, &sample, &objects).then(|| {
        if refused {
            return json!({
                "prediction":"REJECTION_RISK","code":"ADMIN_STATE_SYNTAX",
                "action":"Check the session or state spelling. Use an explicit user setting and recheck the full declaration."
            });
        }
        json!({
            "prediction":"ACCEPTANCE_POSSIBLE","code":"ADMIN_STATE_REVIEW",
            "action":"Only the separate declaration without this flag passed strict replay. Confirm the effective node and member settings before changing traffic. Use explicit user settings for TMSH and rollback."
        })
    })
}
#[cfg(test)]
mod tests {
    use crate::predict;
    const BASE: &str = "sys global-settings { hostname standby.example.invalid }
sys provision ltm { level nominal }
sys provision asm { level nominal }
";
    const CHANGE:&str="ltm node /Common/green { address 192.0.2.31 state disabled }
ltm node /Common/blue { address 192.0.2.32 }
ltm pool /Common/web { min-active-members 1 monitor /Common/http members { /Common/green:8443 { priority-group 10 } /Common/blue:8443 { priority-group 5 } } }
ltm virtual /Common/web_vip { destination /Common/198.51.100.93:80 ip-protocol tcp pool /Common/web profiles { /Common/http { } /Common/tcp { } } }
";
    #[test]
    fn modeled_file_status_never_confers_native_verification_or_authority() {
        for base in [BASE.to_owned(), BASE.replace("asm", "apm")] {
            for text in [
                CHANGE.to_owned(),
                CHANGE.replace(":8443", ":8182").replace(
                    "address 192.0.2.31 state disabled",
                    "state disabled address 192.0.2.31",
                ),
                CHANGE
                    .replace(" state disabled", "")
                    .replace("priority-group 5", "state disabled priority-group 5"),
                {
                    let mut swapped = CHANGE.lines().collect::<Vec<_>>();
                    swapped.swap(0, 1);
                    swapped.join("\n").replace("green", "backend-green")
                },
                CHANGE
                    .replace(" state disabled", "")
                    .replace("priority-group 10", "priority-group 10 state disabled"),
                CHANGE.replace("state disabled", "session monitor-disabled"),
                CHANGE.replace("state disabled", "state checking"),
                CHANGE.replace("state disabled", "state unchecked"),
            ] {
                let r = predict(&base, &text).unwrap();
                assert_eq!(r["strict"], "PASS");
                assert_eq!(r["result"]["prediction"], "MODELED_PASS");
                assert_eq!(r["result"]["code"], "STRICT_PASS");
                for key in ["eligible", "nativeVerified", "deploymentEnabled"] {
                    assert_eq!(r[key], false);
                }
            }
            for bad in [
                "state enabled",
                "state dis",
                "state unknown",
                "state invalid",
                "session invalid",
                "session enabled",
            ] {
                let r = predict(&base, &CHANGE.replace("state disabled", bad)).unwrap();
                assert_eq!(r["result"]["prediction"], "REJECTION_RISK");
                assert_eq!(r["eligible"], false);
            }
            for text in [
                CHANGE.replace("state disabled", "session disabled"),
                CHANGE.replace("state disabled", "state custom"),
                CHANGE.replace("state disabled", "state disabled unexpected flag"),
                CHANGE.replace("/Common/green:8443", "/Common/green:8181"),
                CHANGE.replace("/Common/blue:8443", "/Common/red:8443"),
                CHANGE.replace("min-active-members 1", "min-active-members 3"),
                CHANGE.replace("/Common/http { }", "/Common/missing { }"),
                CHANGE.replace("192.0.2.31", "2001:db8::31"),
            ] {
                assert!(
                    !predict(&base, &text).is_some_and(|r|
                        r["strict"] == "PASS" || r["result"]["code"] == "ADMIN_STATE_REVIEW"),
                    "{text}"
                );
            }
        }
    }
}
