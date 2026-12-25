//! Forward-only advisories for isolated HTTP and SSL services on the paired lab baseline.
//! No certificate, TLS negotiation, policy enforcement or recovery is inferred.
use crate::{paired, positive, routing::common};
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn literal(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.bytes().any(|b| b.is_ascii_alphabetic())
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn backend<'a>(node: &str, pool: &'a str) -> Option<&'a str> {
    let ["ltm", "node", node, "{", "address", _, "}"] =
        node.split_ascii_whitespace().collect::<Vec<_>>()[..]
    else {
        return None;
    };
    let ["ltm", "pool", pool, "{", "members", "{", member, "{", "}", "}", "monitor", "/Common/tcp", "}"] =
        pool.split_ascii_whitespace().collect::<Vec<_>>()[..]
    else {
        return None;
    };
    if !common(node) || !common(pool) || member.strip_suffix(":8443")? != node {
        return None;
    }
    Some(pool)
}

fn http_service(head: &str, pool: &str) -> Option<()> {
    let ["ltm", "virtual", vs, "{", "destination", endpoint, "ip-protocol", "tcp", "pool", target] =
        head.split_ascii_whitespace().collect::<Vec<_>>()[..]
    else {
        return None;
    };
    endpoint
        .strip_prefix("/Common/")?
        .strip_suffix(":443")?
        .parse::<std::net::Ipv4Addr>()
        .ok()?;
    (common(vs) && target == pool).then_some(())
}

fn transport_backend<'a>(node: &str, pool: &'a str) -> Option<&'a str> {
    let ["ltm", "node", node, "{", "address", ip, "}"] =
        node.split_ascii_whitespace().collect::<Vec<_>>()[..]
    else {
        return None;
    };
    let ["ltm", "pool", pool, "{", "members", "{", member, "{", "}", "}", "}"] =
        pool.split_ascii_whitespace().collect::<Vec<_>>()[..]
    else {
        return None;
    };
    (common(node)
        && common(pool)
        && ip.parse::<std::net::Ipv4Addr>().ok()?.is_documentation()
        && member.strip_suffix(":443")? == node)
        .then_some(pool)
}

// The stock FastL4 + HTTP pair was accepted without SSL, unlike the tested
// TLS combinations. Do not infer that L7 processing will be available.
fn clear_fast(change: &str, base: &str, objects: &BTreeSet<&str>) -> Option<Value> {
    let lines = change.lines().collect::<Vec<_>>();
    let [node, pool, vip] = lines.as_slice() else {
        return None;
    };
    let front = transport_backend(node, pool);
    let service = backend(node, pool).or(front)?;
    let head = vip.strip_suffix(
        " profiles { /Common/fastL4 { } /Common/http { context all } } source-address-translation { type automap } }"
    ).or_else(|| {
        front?;
        vip.strip_suffix(" profiles { /Common/fastL4 { } /Common/http { context all } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }")
    })?;
    http_service(head, service)?;
    let isolated = change.replace(" profiles { /Common/fastL4 ", " profiles { /Common/tcp ");
    positive::strict_example(base,&isolated,objects).then(||json!({
        "prediction":"ACCEPTANCE_POSSIBLE","code":"FASTL4_HTTP",
        "action":"FastL4 with the HTTP profile can pass a configuration check without establishing HTTP processing. Only a separate TCP comparison passed strict replay. Check proxy behavior and any cookie persistence with traffic."
    }))
}

// A stock UDP listener with an explicit SSL attachment differed from
// the clear datagram controls. Replay only its TCP counterpart. The
// original declaration stays held, including any HTTP or router settings.
fn datagram(change: &str, base: &str, objects: &BTreeSet<&str>, codes: &[&str]) -> Option<Value> {
    let [first, .., "ROLLBACK_REQUIRED"] = codes else {
        return None;
    };
    if codes.len() > 5
        || !codes[..codes.len() - 1].iter().all(|code| {
            matches!(
                *code,
                "UDP_SERVERSSL_REVIEW"
                    | "UDP_CLIENTSSL_REVIEW"
                    | "UDP_HTTP_REVIEW"
                    | "HTTP_TRANSPORT_REVIEW"
                    | "HTTP_ROUTER_SCOPE"
            )
        })
    {
        return None;
    }
    let lines = change.lines().collect::<Vec<_>>();
    let [node, pool, profiles @ .., vip] = lines.as_slice() else {
        return None;
    };
    let monitored = backend(node, pool);
    let service = monitored.or_else(|| transport_backend(node, pool))?;
    let (head, tail) = vip.split_once(" profiles { /Common/udp { } ")?;
    let tcp = head.replace(" ip-protocol udp ", " ip-protocol tcp ");
    if tcp == head {
        return None;
    }
    http_service(&tcp, service)?;
    let tail = tail.strip_suffix(" } source-address-translation { type automap } }")?;
    let upstream = tail.strip_suffix("/Common/serverssl { context serverside }");
    let rest = upstream.unwrap_or(tail);
    let stock = rest.strip_suffix(if upstream.is_some() {
        "/Common/clientssl { context clientside } "
    } else {
        "/Common/clientssl { context clientside }"
    });
    let prefix = match profiles {
        // The stock client controls covered optional OneConnect and server SSL only.
        [] if monitored.is_none() && stock.is_some() => match stock? {
            s @ ("" | "/Common/oneconnect { context all } ") => s,
            _ => return None,
        },
        [] if upstream.is_some() => rest,
        [line] => {
            let ["ltm", "profile", "client-ssl", name, "{", "defaults-from", "/Common/clientssl", "renegotiation", "disabled", "}"] =
                line.split_ascii_whitespace().collect::<Vec<_>>()[..]
            else {
                return None;
            };
            if !common(name) {
                return None;
            }
            rest.strip_suffix(&format!(
                "{name} {{ context clientside }}{}",
                if upstream.is_some() { " " } else { "" }
            ))?
        }
        _ => return None,
    };
    // The monitored :8443 controls covered only a two-sided TLS bridge,
    // with optional OneConnect. Do not extend the :443 cases to that pool.
    if monitored.is_some()
        && (profiles.len() != 1
            || upstream.is_none()
            || !matches!(prefix, "" | "/Common/oneconnect { context all } "))
    {
        return None;
    }
    if !matches!(
        prefix,
        "" | "/Common/http { context all } "
            | "/Common/oneconnect { context all } "
            | "/Common/http { context all } /Common/oneconnect { context all } "
            | "/Common/http { context all } /Common/httprouter { context all } "
    ) {
        return None;
    }
    let isolated = change
        .replace(" ip-protocol udp ", " ip-protocol tcp ")
        .replace(
            " profiles { /Common/udp { } ",
            " profiles { /Common/tcp { } ",
        );
    positive::strict_example(base,&isolated,objects).then(||json!({
        "prediction":"ACCEPTANCE_POSSIBLE","code":first,
        "action":"The tested UDP and SSL combinations can pass configuration validation. Only a separate TCP comparison passed strict replay. Check datagram handling and any HTTP processing, TLS handshakes or connection reuse with traffic."
    }))
}

// Isolate a version-specific HTTP/2 gateway warning.
fn gateway(change: &str, base: &str, objects: &BTreeSet<&str>) -> Option<Value> {
    let lines = change.lines().collect::<Vec<_>>();
    let [node, pool, tls, vip] = lines.as_slice() else {
        return None;
    };
    let service = backend(node, pool)?;
    let ["ltm", "profile", "client-ssl", name, "{", "defaults-from", "/Common/clientssl", "renegotiation", "disabled", "}"] =
        tls.split_ascii_whitespace().collect::<Vec<_>>()[..]
    else {
        return None;
    };
    if !common(name) {
        return None;
    }
    let (head, tail) = vip.split_once(" profiles { ")?;
    http_service(head, service)?;
    let router = tail.strip_prefix("/Common/httprouter { context all } ");
    let h2 = router
        .unwrap_or(tail)
        .strip_prefix("/Common/tcp { } /Common/http { context all } /Common/http2 { ")?;
    let (context, client) = h2.split_once("} ")?;
    let server = client
        .strip_prefix(&format!("{name} {{ context clientside }}"))?
        .strip_suffix(
            " } serverssl-use-sni enabled source-address-translation { type automap } }",
        )?;
    if !matches!(server, "" | " /Common/serverssl { context serverside }")
        || !(context == "context clientside "
            || (router.is_none() && !server.is_empty() && matches!(context, "context all " | "")))
    {
        return None;
    }
    let isolated = change.replace(" serverssl-use-sni enabled ", " ");
    positive::strict_example(base,&isolated,objects).then(||json!({
        "prediction":"ACCEPTANCE_POSSIBLE","code":"VERSION_SNI_GATEWAY",
        "action":"Only a comparison without server-side SNI selection passed strict replay. Verify the target build and test upstream TLS with the intended server names."
    }))
}

// A detached profile has no effect on the declared service. Replay the
// listener without it, then separately model an explicit attachment.
fn detached(change: &str, base: &str, objects: &BTreeSet<&str>) -> Option<Value> {
    let lines = change.lines().collect::<Vec<_>>();
    let [node, pool, profile, vip] = lines.as_slice() else {
        return None;
    };
    let service = backend(node, pool)?;
    let tokens = profile.split_ascii_whitespace().collect::<Vec<_>>();
    let ["ltm", "profile", kind, name, "{", "defaults-from", stock, settings @ .., "sni-default", "true", "sni-require", "true", "}"] =
        tokens.as_slice()
    else {
        return None;
    };
    let (context, client) = match (*kind, *stock, settings) {
        ("client-ssl", "/Common/clientssl", []) => ("clientside", ""),
        ("client-ssl", "/Common/clientssl", ["server-name", host]) if literal(host) => {
            ("clientside", "")
        }
        ("server-ssl", "/Common/serverssl", ["server-name", host]) if literal(host) => {
            ("serverside", " /Common/clientssl { context clientside }")
        }
        ("server-ssl", "/Common/serverssl", []) => {
            ("serverside", " /Common/clientssl { context clientside }")
        }
        _ => return None,
    };
    let head = vip.split_once(" profiles { ")?.0;
    let ["ltm", "virtual", vs, "{", "destination", address, "ip-protocol", "tcp", "pool", direct] =
        head.split_ascii_whitespace().collect::<Vec<_>>()[..]
    else {
        return None;
    };
    let start = format!("{head} profiles {{ /Common/tcp {{ }} /Common/http {{ }}{client}");
    let end = " } source-address-translation { type automap } }";
    if !common(name)
        || !common(vs)
        || service != direct
        || !address.ends_with(":443")
        || *vip != format!("{start}{end}")
    {
        return None;
    }
    let omit = format!("ltm profile {kind} {name}");
    let used = objects
        .iter()
        .copied()
        .filter(|&object| object != omit)
        .collect::<BTreeSet<_>>();
    let service_only = format!("{node}\n{pool}\n{vip}\n");
    let attached =
        format!("{node}\n{pool}\n{profile}\n{start} {name} {{ context {context} }}{end}\n");
    if used.len() != 3
        || !positive::strict_example(base, &service_only, &used)
        || !positive::strict_example(base, &attached, objects)
    {
        return None;
    }
    Some(json!({
        "prediction":"ACCEPTANCE_POSSIBLE","code":"SNI_DETACHED",
        "action":"The new SSL profile is not attached. Check the intended TLS termination and repeat validation with the correct binding or remove the unused profile. Only the separate comparisons passed strict replay."
    }))
}

// Paired merges accepted repeated names on two server SSL profiles with
// one default, but rejected the same shape on the client side. Check a
// separate, disambiguated service including its inverse. Neither that
// comparison nor the original syntax establishes upstream selection.
fn duplicate(change: &str, base: &str, objects: &BTreeSet<&str>) -> Option<Value> {
    let lines = change.lines().collect::<Vec<_>>();
    let [node, pool, profiles @ .., vip] = lines.as_slice() else {
        return None;
    };
    let [first, second] = profiles.last_chunk::<2>()?;
    let pool = backend(node, pool)?;
    let a = first.split_ascii_whitespace().collect::<Vec<_>>();
    let b = second.split_ascii_whitespace().collect::<Vec<_>>();
    let (name, other, host, second_host) = match (a.as_slice(), b.as_slice(), profiles) {
        (
            ["ltm", "profile", "server-ssl", name, "{", "defaults-from", "/Common/serverssl", "server-name", host, "sni-default", "true", "}"],
            ["ltm", "profile", "server-ssl", other, "{", "defaults-from", "/Common/serverssl", "server-name", second_host, "sni-default", "false", "}"],
            [_, _],
        ) if host.eq_ignore_ascii_case(second_host) => (*name, *other, *host, Some(*second_host)),
        (
            ["ltm", "profile", "server-ssl", name, "{", "defaults-from", parent, "sni-default", "true", "}"],
            ["ltm", "profile", "server-ssl", other, "{", "defaults-from", second_parent, "sni-default", "false", "}"],
            [top, _, _],
        ) if parent == second_parent && common(parent) => {
            let ["ltm", "profile", "server-ssl", ancestor, "{", "defaults-from", "/Common/serverssl", "server-name", host, "}"] =
                top.split_ascii_whitespace().collect::<Vec<_>>()[..]
            else {
                return None;
            };
            if ancestor != *parent {
                return None;
            }
            (*name, *other, host, None)
        }
        _ => return None,
    };
    let wildcard = host.strip_prefix("*.");
    if !common(name)
        || !common(other)
        || name == other
        || !literal(wildcard.unwrap_or(host))
        || (wildcard.is_some() && (second_host.is_none() || host.len() > 253))
        || change.matches('*').count() != if wildcard.is_some() { 2 } else { 0 }
    {
        return None;
    }
    let head = vip.split_once(" profiles { ")?.0;
    let ["ltm", "virtual", vs, "{", "destination", endpoint, "ip-protocol", "tcp", "pool", direct] =
        head.split_ascii_whitespace().collect::<Vec<_>>()[..]
    else {
        return None;
    };
    let expected = format!(
        "{head} profiles {{ /Common/tcp {{ }} /Common/http {{ }} /Common/clientssl {{ context clientside }} \
        {name} {{ context serverside }} {other} {{ context serverside }} }} source-address-translation {{ type automap }} }}"
    );
    if !common(vs) || direct != pool || !endpoint.ends_with(":443") || *vip != expected {
        return None;
    }
    let new = if host.eq_ignore_ascii_case("distinct.invalid") {
        "other.invalid"
    } else {
        "distinct.invalid"
    };
    let original = second_host.map_or(String::new(), |s| format!("server-name {s} "));
    let correction = second.replace(
        &format!("{original}sni-default false"),
        &format!("server-name {new} sni-default false"),
    );
    let isolated = change.replacen(second, &correction, 1);
    positive::strict_example(base, &isolated, objects).then(|| json!({
        "prediction":"ACCEPTANCE_POSSIBLE","code":"SNI_DUPLICATE_NAME",
        "action":"Two server SSL profiles declare the same name. Only a separate model with distinct names passed strict checks. Verify upstream TLS profile selection and certificate coverage."
    }))
}

// Two named, side-specific profiles per hop. The second explicitly clears
// the shared default if the pair inherits from one custom parent.
fn pair<'a>(lines: &mut &[&'a str], side: &str) -> Option<[&'a str; 2]> {
    let mut parent = None;
    let mut names = [""; 2];
    let mut hosts = [""; 2];
    let kind = format!("{side}-ssl");
    let stock = format!("/Common/{side}ssl");
    let mut i = 0;
    while i < 2 {
        let (line, rest) = lines.split_first()?;
        *lines = rest;
        let ["ltm", "profile", profile, name, "{", "defaults-from", from, ref fields @ .., "}"] =
            line.split_ascii_whitespace().collect::<Vec<_>>()[..]
        else {
            return None;
        };
        if profile != kind || !common(name) || from != parent.unwrap_or(stock.as_str()) {
            return None;
        }
        if i == 0 && parent.is_none() && fields == ["sni-default", "true"] {
            parent = Some(name);
            continue;
        }
        let ["server-name", host, settings @ ..] = fields else {
            return None;
        };
        if !literal(host)
            || !matches!(
                (parent, i, settings),
                (None, 0, ["sni-default", "true"])
                    | (Some(_), 0, [])
                    | (_, 1, ["sni-default", "false"])
            )
        {
            return None;
        }
        names[i] = name;
        hosts[i] = host;
        i += 1;
    }
    (!hosts[0].eq_ignore_ascii_case(hosts[1])).then_some(names)
}

fn stack(change: &str, base: &str, objects: &BTreeSet<&str>, codes: &[&str]) -> Option<Value> {
    if !codes.iter().all(|c| {
        matches!(
            *c,
            "APM_BASELINE"
                | "APM_PAIR"
                | "OPAQUE"
                | "ACCESS_PROFILE_REVIEW"
                | "WAF_ATTACHMENT_SCOPE"
                | "ROLLBACK_REQUIRED"
        )
    }) || !(codes.contains(&"ACCESS_PROFILE_REVIEW") || codes.contains(&"WAF_ATTACHMENT_SCOPE"))
    {
        return None;
    }
    let mut overlay = String::new();
    let mut plain = String::new();
    let mut defs = vec![];
    let mut vip = None;
    let mut names = BTreeSet::new();
    for line in change.lines() {
        let name = line.split_once(" {")?.0.split_ascii_whitespace().last()?;
        if !common(name) || !names.insert(name) {
            return None;
        }
        let ltm = line.starts_with("ltm node ") || line.starts_with("ltm pool ");
        if line.starts_with("ltm virtual ") {
            if vip.replace(line).is_some() {
                return None;
            }
            continue;
        }
        if line.starts_with("ltm profile ") {
            defs.push(line);
        } else if ltm
            || line.starts_with("apm ")
            || line.starts_with("asm policy ")
            || line.starts_with("ltm policy ")
        {
            overlay.push_str(line);
            overlay.push('\n');
        } else {
            return None;
        }
        if ltm || line.starts_with("ltm profile ") {
            plain.push_str(line);
            plain.push('\n');
        }
    }
    let mut defs = defs.as_slice();
    let [ca, cb] = pair(&mut defs, "client")?;
    let [sa, sb] = pair(&mut defs, "server")?;
    if !defs.is_empty() {
        return None;
    }
    let vip = vip?;
    let (head, rest) = vip.split_once(" profiles { ")?;
    let (main, front) = match head.split_once(" policies { ") {
        Some((body, p)) => (body, Some(p.strip_suffix(" }")?)),
        None => (head, None),
    };
    let tokens = main.split_ascii_whitespace().collect::<Vec<_>>();
    let ["ltm", "virtual", _, "{", "destination", endpoint, scope @ .., "ip-protocol", "tcp", "pool", pool] =
        tokens.as_slice()
    else {
        return None;
    };
    if !matches!(scope, [] | ["source", _]) {
        return None;
    }
    if let ["source", net] = scope {
        let ip = net
            .strip_suffix("/24")?
            .parse::<std::net::Ipv4Addr>()
            .ok()?;
        if ip.octets()[3] != 0 {
            return None;
        }
    }
    let addr = endpoint.strip_prefix("/Common/")?.strip_suffix(":443")?;
    let rest = if front.is_some() {
        rest.strip_prefix("/Common/websecurity { } ")?
    } else {
        rest
    };
    let (prefix, suffix) = rest.split_once("/Common/tcp { } /Common/http { } ")?;
    let access = if prefix.is_empty() {
        None
    } else {
        Some(prefix.strip_suffix(" { } ")?)
    };
    if front.is_some() != codes.contains(&"WAF_ATTACHMENT_SCOPE")
        || access.is_some() != codes.contains(&"ACCESS_PROFILE_REVIEW")
    {
        return None;
    }
    let guard = format!(
        "{ca} {{ context clientside }} {cb} {{ context clientside }} \
        {sa} {{ context serverside }} {sb} {{ context serverside }} }} "
    );
    let tail = suffix.strip_prefix(&guard)?;
    if tail
        .strip_prefix("serverssl-use-sni enabled ")
        .unwrap_or(tail)
        != "source-address-translation { type automap } }"
    {
        return None;
    }
    plain.push_str(&format!(
        "{main} profiles {{ /Common/tcp {{ }} /Common/http {{ }} {suffix}\n"
    ));
    let selected = objects
        .iter()
        .copied()
        .filter(|k| k.starts_with("ltm ") && !k.starts_with("ltm policy "))
        .collect::<BTreeSet<_>>();
    let advisory = crate::access::tls_overlay(&overlay, access, front, pool, addr)?;
    positive::strict_example(base, &plain, &selected).then_some(advisory)
}

pub(super) fn classify(tx: &Value, base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 4096
        || base.len() > 1024
        || !(codes == ["FASTL4_CONFLICT", "ROLLBACK_REQUIRED"]
            || change.contains(" ip-protocol udp ")
            || change.contains("ltm profile server-ssl ")
            || change.contains("ltm profile client-ssl "))
        || !paired::lab(base)
        || !change
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._:/{-}*\n\r\t".contains(&b))
    {
        return None;
    }
    let changes = tx["changes"].as_array()?;
    if changes.len() != change.lines().count()
        || changes.len() > 18
        || changes.iter().any(|c| c["action"] != "create")
    {
        return None;
    }
    let objects = changes
        .iter()
        .map(|c| c["object"].as_str())
        .collect::<Option<BTreeSet<_>>>()?;
    if objects.len() != changes.len() {
        return None;
    }
    if codes == ["SNI_DUPLICATE_NAME", "ROLLBACK_REQUIRED"] {
        return duplicate(change, base, &objects);
    }
    if change.contains('*') {
        return None;
    }
    if codes == ["FASTL4_CONFLICT", "ROLLBACK_REQUIRED"] {
        return clear_fast(change, base, &objects);
    }
    if codes == ["SNI_DETACHED", "ROLLBACK_REQUIRED"] {
        return detached(change, base, &objects);
    }
    if codes == ["VERSION_SNI_GATEWAY", "ROLLBACK_REQUIRED"] {
        return gateway(change, base, &objects);
    }
    if change.contains(" ip-protocol udp ") {
        return datagram(change, base, &objects, codes);
    }
    stack(change, base, &objects, codes)
}
