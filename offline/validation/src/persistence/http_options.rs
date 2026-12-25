//! Only an isolated HTTP profile attached to the two-member service.
//! A static profile does not establish header trust, proxying or framing.
use crate::routing::risk;
use serde_json::{json, Value};

#[derive(Clone, Copy, PartialEq)]
enum Stack {
    Standard,
    Client,
    Server,
    MissingTcp,
}

const TRANSPARENT: &str = "Confirm the transparent proxy path, client addressing and return route before relying on this listener.";
const FORWARDED: &str = "Check which proxies supply X-Forwarded-For. Do not rely on an address supplied by an untrusted client.";

fn possible(code: &str, hint: &str) -> Option<Value> {
    Some(json!({"prediction":"ACCEPTANCE_POSSIBLE","code":code,
        "action":format!("{hint} Verify provisioning, policy behavior and rollback independently. Traffic and security enforcement remain unverified.")}))
}

fn stack(name: &str, profiles: &[&str]) -> Option<Stack> {
    let rows = match profiles {
        [rest @ .., "/Common/clientssl", "{", "context", "clientside", "}"] => rest,
        other => other,
    };
    let tcp = ["/Common/tcp", "{", "}"];
    let Some(rest) = rows.strip_prefix(&tcp) else {
        return (rows == [name, "{", "}"]).then_some(Stack::MissingTcp);
    };
    Some(match rest {
        [p, "{", "}"] if *p == name => Stack::Standard,
        [p, "{", "context", "clientside", "}"] if *p == name => Stack::Client,
        [p, "{", "context", "serverside", "}"] if *p == name => Stack::Server,
        _ => return None,
    })
}

// A fully specified profile is a separate observation from a single
// setting. Do not extrapolate to arbitrary mixes or hidden extra fields.
fn configured<'a>(fields: &[&'a str]) -> Option<&'a str> {
    let ["insert-xforwarded-for", "enabled", "accept-xff", "disabled", "oneconnect-transformations", "enabled", "proxy-type", mode, "redirect-rewrite", "matching", "request-chunking", "rechunk", "response-chunking", "rechunk"] =
        fields
    else {
        return None;
    };
    Some(mode)
}

pub(super) fn secured(
    codes: &[&str],
    settings: &[&str],
    waf: bool,
    access: bool,
    resolver: Option<&str>,
) -> Option<Value> {
    let ["defaults-from", "/Common/http", fields @ ..] = settings else {
        return None;
    };
    let mut expected = Vec::new();
    if access {
        if codes.contains(&"APM_BASELINE") {
            expected.extend(["APM_BASELINE", "APM_BASELINE", "OPAQUE", "OPAQUE"]);
        }
        expected.push("ACCESS_PROFILE_REVIEW");
    }
    if let Some(name) = resolver {
        return explicit(codes, fields, name, expected, waf, true);
    }
    if configured(fields) == Some("transparent") {
        expected.push("HTTP_OPTIONS_PROXY");
    }
    if waf {
        expected.push("WAF_ATTACHMENT_SCOPE");
    }
    expected.push("ROLLBACK_REQUIRED");
    if codes != expected || !(access || waf) {
        return None;
    }
    let hint = match fields {
        [] => "Check the settings inherited from the HTTP parent.",
        ["insert-xforwarded-for", "enabled"] => "Check what the backend receives when a client already sends a forwarded address.",
        ["accept-xff", "enabled"] | ["insert-xforwarded-for", "enabled", "accept-xff", "enabled"] => FORWARDED,
        ["response-chunking", "unchunk"] => "Check response framing with the origin and client before relying on unchunked traffic.",
        _ if configured(fields) == Some("reverse") => "Check header forwarding, redirects and message framing across the reverse proxy.",
        _ if configured(fields) == Some("transparent") =>
            return risk("HTTP_OPTIONS_SECURITY", "The transparent HTTP mode conflicts with the attached security profiles in this service. Preserve the security policies and recheck the listener in reverse proxy mode if that matches the intended design."),
        _ => return None,
    };
    possible("HTTP_OPTIONS_SERVICE", hint)
}

pub(super) fn classify(
    codes: &[&str],
    name: &str,
    settings: &[&str],
    attached: &[&str],
    resolver: Option<&str>,
) -> Option<Value> {
    let topology = stack(name, attached)?;
    if let Some(name) = resolver {
        let ["defaults-from", "/Common/http", fields @ ..] = settings else {
            return None;
        };
        if topology != Stack::Standard {
            return None;
        }
        return explicit(codes, fields, name, Vec::new(), false, false);
    }
    let [issue, "ROLLBACK_REQUIRED"] = codes else {
        return None;
    };
    if *issue == "HTTP_OPTIONS_PARENT"
        && topology == Stack::Standard
        && settings == ["insert-xforwarded-for", "enabled"]
    {
        return possible(issue, "Supply the intended HTTP parent and confirm inherited settings before relying on the forwarded address.");
    }
    let ["defaults-from", "/Common/http", fields @ ..] = settings else {
        return None;
    };
    match (*issue, topology, fields) {
        ("HTTP_OPTIONS_PROXY", Stack::Standard, ["proxy-type", "transparent"]) =>
            possible(issue, TRANSPARENT),
        ("HTTP_OPTIONS_PROXY", Stack::Standard, fields) if configured(fields) == Some("transparent") =>
            possible(issue, TRANSPARENT),
        ("HTTP_OPTIONS_TRANSPORT", Stack::MissingTcp, fields) if configured(fields) == Some("reverse") =>
            possible(issue, "The listener declares TCP without attaching its profile. Specify the intended transport profile and verify both sides."),
        ("HTTP_CONTEXT_INCOMPLETE", Stack::Client | Stack::Server, fields) if configured(fields) == Some("reverse") =>
            risk(issue, "The HTTP profile covers only one side. Attach it in both contexts and check both request and response processing."),
        ("FIELD_REPEAT", Stack::Standard, ["insert-xforwarded-for", first, "insert-xforwarded-for", second])
            if matches!((*first, *second), ("enabled", "disabled") | ("disabled", "enabled")) =>
            risk("HTTP_OPTIONS_REPEAT", "Set X-Forwarded-For insertion once. Check which intermediaries and backends should trust the header."),
        _ => None,
    }
}

fn explicit(
    codes: &[&str],
    fields: &[&str],
    resolver: &str,
    mut expected: Vec<&str>,
    waf: bool,
    secured: bool,
) -> Option<Value> {
    // Each extra finding must be accounted for by the exact empty resolver
    // and its single nested reference. Neither is an operational DNS check.
    expected.extend(["OPAQUE", "UNMODELED_FIELD", "HTTP_OPTIONS_PROXY"]);
    if waf {
        expected.push("WAF_ATTACHMENT_SCOPE");
    }
    expected.push("ROLLBACK_REQUIRED");
    if codes != expected {
        return None;
    }
    let bound = match fields {
        ["proxy-type", "explicit", "explicit-proxy", "{", "dns-resolver", name, "}"]
            if !secured =>
        {
            *name
        }
        ["insert-xforwarded-for", "enabled", "accept-xff", "disabled", "oneconnect-transformations", "enabled", "proxy-type", "explicit", "explicit-proxy", "{", "dns-resolver", name, "}", "redirect-rewrite", "matching", "request-chunking", "rechunk", "response-chunking", "rechunk"] => {
            *name
        }
        _ => return None,
    };
    if bound != resolver {
        return None;
    }
    possible("HTTP_OPTIONS_RESOLVER", "The explicit proxy references an empty DNS resolver. Configure and test name resolution, proxy access controls and routing before relying on this service.")
}
