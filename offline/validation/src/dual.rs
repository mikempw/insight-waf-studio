//! A mixed priority pool can validate without a usable return path. Only
//! compare four independently declared objects in a minimal lab inventory.
use crate::{paired, positive, routing::common};
use serde_json::{json, Value};
use std::{collections::BTreeSet, net::IpAddr};

pub fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if !codes.contains(&"POOL_ADDRESS_FAMILY")
        || !codes
            .iter()
            .all(|c| matches!(*c, "POOL_ADDRESS_FAMILY" | "ROLLBACK_REQUIRED"))
        || change.len() > 1800
        || !paired::lab(base)
        || tx["rollback_gate"]["verified"] != false
    {
        return None;
    }
    let changes = tx["changes"].as_array()?;
    if changes.len() != 4 || changes.iter().any(|c| c["action"] != "create") {
        return None;
    }
    let objects: BTreeSet<_> = changes
        .iter()
        .map(|c| c["object"].as_str())
        .collect::<Option<_>>()?;
    let lines: Vec<_> = change
        .lines()
        .map(|s| s.split_ascii_whitespace().collect::<Vec<_>>())
        .collect();
    let [first, second, pool, listener] = lines.as_slice() else {
        return None;
    };
    let ["ltm", "node", a, "{", "address", ip_a, "}"] = first.as_slice() else {
        return None;
    };
    let ["ltm", "node", b, "{", "address", ip_b, "}"] = second.as_slice() else {
        return None;
    };
    let ["ltm", "pool", name, "{", "min-active-members", "1", "members", "{", ma, "{", "address", aa, "priority-group", "10", "}", mb, "{", "address", ab, "priority-group", "5", "}", "}", "monitor", "/Common/http", "}"] =
        pool.as_slice()
    else {
        return None;
    };
    let ["ltm", "virtual", vs, "{", "destination", dest, "source", src, "ip-protocol", "tcp", "pool", bound, "profiles", "{", "/Common/tcp", "{", "context", "all", "}", "/Common/http", "{", "context", "all", "}", "}", "source-address-translation", "{", "type", "automap", "}", "}"] =
        listener.as_slice()
    else {
        return None;
    };
    if ![a, b, name, vs].iter().all(|s| common(s))
        || name != bound
        || a == b
        || ma.strip_suffix(":8443")? != *a
        || mb.strip_suffix(":8443")? != *b
        || aa != ip_a
        || ab != ip_b
    {
        return None;
    }
    let front = dest.strip_prefix("/Common/")?;
    let (host, port) = front.rsplit_once(if front.matches(':').count() > 1 {
        '.'
    } else {
        ':'
    })?;
    let endpoint = host.parse::<IpAddr>().ok()?;
    let (source, length) = src.split_once('/')?;
    if !matches!(port, "80" | "8080")
        || source.parse::<IpAddr>().ok()?.is_ipv4() != endpoint.is_ipv4()
        || length != if endpoint.is_ipv4() { "29" } else { "64" }
    {
        return None;
    }
    let backends = [ip_a.parse::<IpAddr>().ok()?, ip_b.parse::<IpAddr>().ok()?];
    if backends[0] == backends[1]
        || backends
            .iter()
            .any(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_loopback())
        || backends.iter().all(|ip| ip.is_ipv4() == endpoint.is_ipv4())
    {
        return None;
    }
    // Rehearse a separate, same-family example. Replacement affects only
    // the two member addresses and their corresponding node declarations.
    let [left, right] = if endpoint.is_ipv4() {
        ["192.0.2.244", "192.0.2.245"]
    } else {
        ["2001:db8:ff::4", "2001:db8:ff::5"]
    };
    let mut replay = lines.clone();
    for row in replay.iter_mut().take(3) {
        for token in row {
            if *token == *ip_a {
                *token = left;
            } else if *token == *ip_b {
                *token = right;
            }
        }
    }
    let sample = replay
        .iter()
        .map(|row| row.join(" "))
        .collect::<Vec<_>>()
        .join("\n");
    positive::strict_example(base, &sample, &objects).then(||json!({
        "prediction":"ACCEPTANCE_POSSIBLE","code":"POOL_ADDRESS_FAMILY",
        "action":"A separate same-family example passed offline. Confirm translation, return routing and traffic to all priority groups. The original change and rollback still require review."
    }))
}

#[cfg(test)]
mod tests {
    use crate::predict;

    const CHANGE: &str = "ltm node /Common/test_a { address 192.0.2.41 }
ltm node /Common/test_b { address 2001:db8:2::52 }
ltm pool /Common/test_pool { min-active-members 1 members { /Common/test_a:8443 { address 192.0.2.41 priority-group 10 } /Common/test_b:8443 { address 2001:db8:2::52 priority-group 5 } } monitor /Common/http }
ltm virtual /Common/test_listener { destination /Common/198.51.100.42:80 source 192.0.2.0/29 ip-protocol tcp pool /Common/test_pool profiles { /Common/tcp { context all } /Common/http { context all } } source-address-translation { type automap } }
";

    #[test]
    fn comparison_never_promotes_the_original_mixed_service() {
        for module in ["asm", "apm"] {
            let base = format!("sys global-settings {{ hostname lab.example.invalid }}\nsys provision {module} {{ level nominal }}\nsys provision ltm {{ level nominal }}\n");
            let r = predict(&base, CHANGE).unwrap();
            assert_eq!(r["strict"], "REVIEW", "{r}");
            assert_eq!(r["result"]["prediction"], "ACCEPTANCE_POSSIBLE");
            assert_eq!(r["result"]["code"], "POOL_ADDRESS_FAMILY");
            for key in ["nativeVerified", "deploymentEnabled", "eligible"] {
                assert_eq!(r[key], false);
            }
            for outside in [
                CHANGE.replace("type automap", "type none"),
                CHANGE.replace("priority-group 5", "priority-group 9"),
                CHANGE.replace("monitor /Common/http", "monitor /Common/missing"),
                CHANGE.replace("2001:db8:2::52", "::1"),
            ] {
                let result = predict(&base, &outside).unwrap();
                assert_ne!(
                    result["result"]["prediction"], "ACCEPTANCE_POSSIBLE",
                    "{result}"
                );
                assert_ne!(result["strict"], "PASS");
            }
        }
    }
}
