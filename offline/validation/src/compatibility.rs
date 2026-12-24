//! Extra rejection risks in a raw merge, independent of strict rollback results.
//! Absence of matching patterns supplies no evidence for acceptance.
use serde_json::{json, Value};

// Read only bare tokens and structural braces. Keep quoted and escaped text
// opaque so a description, comment or script cannot supply a declaration.
fn token<'a>(input: &mut &'a str) -> Option<&'a str> {
    let mut s = input.trim_ascii_start();
    while s.starts_with('#') {
        s = s.split_once('\n')?.1.trim_ascii_start();
    }
    let bytes = s.as_bytes();
    let first = *bytes.first()?;
    let mut end = 0;
    if matches!(first, b'{' | b'}') {
        end = 1;
    } else {
        let quoted = first == b'"';
        if quoted {
            end += 1;
        }
        while let Some(&b) = bytes.get(end) {
            if b == b'\\' {
                end += 2;
            } else if b == b'"' {
                end += usize::from(quoted);
                break;
            } else if !quoted && (b.is_ascii_whitespace() || matches!(b, b'{' | b'}')) {
                break;
            } else {
                end += 1;
            }
        }
    }
    let (word, rest) = s.split_at_checked(end)?;
    *input = rest;
    Some(word)
}

pub fn risk(mut change: &str) -> Option<Value> {
    let mut depth = 0usize;
    let mut header = [""; 3];
    let mut previous = "";
    let (mut listener, mut udp, mut profiles, mut tcp) = (false, false, false, false);
    while let Some(word) = token(&mut change) {
        match word {
            "{" => {
                match depth {
                    0 => {
                        if header == ["net", "vlan", "/Common/vlan"] {
                            return Some(
                                json!({"prediction":"REJECTION_RISK","code":"RESERVED_VLAN_NAME",
                                "action":"Rename /Common/vlan and update every reference to it. Verify the complete change again."}),
                            );
                        }
                        listener = matches!(header, ["ltm", "virtual", _]);
                        header = [""; 3];
                        udp = false;
                        tcp = false;
                    }
                    1 => profiles = previous == "profiles",
                    2 if profiles && previous == "/Common/tcp" => tcp = true,
                    _ => {}
                }
                depth += 1;
            }
            "}" => {
                depth = depth.checked_sub(1)?;
                if depth == 0 && listener && udp && tcp {
                    return Some(
                        json!({"prediction":"REJECTION_RISK","code":"UDP_TCP_PROFILE",
                        "action":"Use ip-protocol tcp for this TCP service or select UDP-compatible profiles for a UDP listener. Verify the complete change again."}),
                    );
                }
            }
            _ if depth == 0 => header = [header[1], header[2], word],
            "udp" if depth == 1 && previous == "ip-protocol" => udp = true,
            _ => {}
        }
        previous = word;
    }
    None
}

fn label(s: &str) -> bool {
    s.len() <= 63
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn name(s: &str) -> bool {
    s.strip_prefix("/Common/").is_some_and(label)
}

// Only model explicit custom references outside the standard defaults.
// A real baseline could contain the object and must never use this shortcut.
fn custom(s: &str) -> bool {
    name(s) && s.contains(['_', '-'])
}

fn rejection(code: &str, action: &str) -> Value {
    json!({"prediction":"REJECTION_RISK","code":code,"action":action})
}

fn number(s: &str) -> Option<u32> {
    let n = s.parse::<u32>().ok()?;
    (n.to_string() == s).then_some(n)
}

fn translation(member: &str, ports: &str, limit: &str) -> Option<Value> {
    let ip = member
        .strip_suffix("/28")?
        .parse::<std::net::Ipv4Addr>()
        .ok()?;
    if !ip.is_documentation() || ip.octets()[3] % 16 != 0 || !(1..=100).contains(&number(limit)?) {
        return None;
    }
    let (low, high) = ports.split_once('-')?;
    let (low, high) = (number(low)?, number(high)?);
    if low > u16::MAX.into() || high > u16::MAX.into() {
        return Some(rejection("CGNAT_PORT_LIMIT", "A translation port exceeds 65535. Set both endpoints within the usable port range and verify the translation pool again."));
    }
    // Inverted bounds passed the VE parser in the recorded example. This is
    // never permission to use a reversed range or a claim about NAT behavior.
    (low > high && high >= 1024).then(|| json!({
        "prediction":"ACCEPTANCE_POSSIBLE","code":"CGNAT_INVERTED_RANGE",
        "action":"The translation range is reversed. A lab example passed validation, but translation behavior and rollback remain unverified. Set the lower port first and retest before use."
    }))
}

fn placeholder_event(event: &str) -> bool {
    // Never infer rejection merely because a real event is unfamiliar.
    ["NO_SUCH_", "INVALID_", "UNKNOWN_"].iter().any(|prefix| {
        event
            .strip_prefix(prefix)
            .is_some_and(|s| label(s) && s.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'))
    })
}

// Only one explicit declaration in either minimal lab inventory. Extra
// objects, additional properties and quoted/scripted values stay unmodeled.
pub fn property(base: &str, change: &str) -> Option<Value> {
    if base.len() > 2048
        || change.len() > 4096
        || !crate::paired::lab(base)
        || !change
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" {}_./-\t\r\n".contains(&b))
    {
        return None;
    }
    let words: Vec<_> = change.split_ascii_whitespace().collect();
    match words.as_slice() {
        ["ltm", "profile", "analytics", object, "{", "defaults-from", parent, "}"]
            if name(object) && custom(parent) => Some(rejection(
                "ANALYTICS_PARENT", "The analytics parent is absent from this inventory. Include the parent or use /Common/analytics if appropriate and verify again.")),
        ["ltm", "lsn-pool", object, "{", "mode", "napt", "members", "{", member, "}", "translation-port-range", ports, "client-connection-limit", limit, "}"]
            if name(object) && change.lines().count() == 1 => translation(member, ports, limit),
        ["pem", "policy", object, "{", "status", "enabled", "rules", "{", rule, "{", "precedence", order, "gate-status", gate, "}", "}", "}"]
            if name(object) && label(rule) => {
                if *gate == "enabled" && order.strip_prefix('-').and_then(number).is_some_and(|n| (1..=65535).contains(&n)) {
                    return Some(rejection("PEM_PRECEDENCE", "Use a nonnegative rule precedence. Verify the rule order and resulting gate behavior."));
                }
                if number(order)? <= 65535 && matches!(*gate, "invalid" | "unknown") {
                    return Some(rejection("PEM_GATE_STATUS", "Replace the placeholder gate-status with the intended state, for example enabled. Verify the policy again."));
                }
                None
            }
        ["security", "dos" | "anti-fraud", "profile", object, "{", "description", text, "app-service", reference, "}"]
            if name(object) && label(text) && custom(reference) => Some(rejection(
                "APP_SERVICE_REFERENCE", "The referenced application service is absent from this inventory. Include it or correct the app-service reference and verify again.")),
        ["sys", "application", "service", object, "{", "template", reference, "}"]
            if name(object) && custom(reference) => Some(rejection(
                "APP_TEMPLATE_REFERENCE", "Include the referenced application template or use template none for a standalone application service. Verify the complete change again.")),
        ["ltm", "rule", object, "{", "when", event, "{", "return", "}", "}"]
            if name(object) && placeholder_event(event) => Some(rejection(
                "IRULE_EVENT", "Replace the placeholder with an event supported by the intended virtual server and profiles. Verify the iRule again.")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::risk;
    fn expect(change: &str, code: &str) {
        let result = risk(change).expect("missing compatibility risk");
        assert_eq!(result["prediction"], "REJECTION_RISK");
        assert_eq!(result["code"], code);
        assert!(result["action"].as_str().unwrap().contains("Verify"));
        assert_eq!(result.as_object().unwrap().len(), 3);
    }

    #[test]
    fn reserved_vlan_is_a_declaration_not_a_substring() {
        for other in [
            "asm policy /Common/filter { }",
            "gtm datacenter /Common/lab { description example }",
        ] {
            let change = format!("{other}\nnet vlan /Common/vlan {{ tag 301 }}\n");
            expect(&change, "RESERVED_VLAN_NAME");
            for name in ["/Common/vlan_client", "/Common/site/vlan", "/Other/vlan"] {
                assert!(risk(&change.replace("/Common/vlan", name)).is_none());
            }
        }
        for other in [
            "# net vlan /Common/vlan { tag 301 }\n",
            "net self /Common/self { vlan /Common/vlan }",
            "ltm rule /Common/r { when HTTP_REQUEST { net vlan /Common/vlan { } } }",
            r#"asm policy /Common/p { description "quoted \" } net vlan /Common/vlan { tag 301 }" }"#,
        ] {
            assert!(risk(other).is_none(), "{other}");
        }
    }

    #[test]
    fn udp_tcp_conflict_survives_renaming_field_order_and_whitespace() {
        let service = "ltm virtual /Common/front { destination /Common/198.51.100.91:443 ip-protocol udp pool /Common/demo profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } } persist { /Common/cookie { default yes } } }";
        for proposal in [
        service,
        "ltm virtual /Common/shop {\r\n profiles { /Common/tcp { context all } }\r\n # comment }\r\n ip-protocol udp\r\n}",
        "ltm virtual /Common/v{description \"café {\" ip-protocol udp profiles{/Common/tcp{}}}",
    ] {
        expect(proposal, "UDP_TCP_PROFILE");
        assert!(risk(&proposal.replace("ip-protocol udp", "ip-protocol tcp")).is_none());
        assert!(risk(&proposal.replace("/Common/tcp", "/Common/udp")).is_none());
    }
    }

    #[test]
    fn only_the_same_virtual_and_its_direct_profiles_count() {
        for proposal in [
        "ltm virtual /Common/a { ip-protocol udp }\nltm virtual /Common/b { profiles { /Common/tcp { } } }",
        "ltm virtual /Common/a { profiles { /Common/tcp { } } }\nltm virtual /Common/b { ip-protocol udp }",
        "ltm virtual /Common/a { ip-protocol udp persist { /Common/tcp { } } }",
        "ltm virtual /Common/a { ip-protocol udp profiles { /Common/tcp_extra { } } }",
        "ltm virtual /Common/a { ip-protocol udp profiles { /Common/udp { nested { /Common/tcp { } } } } }",
        "ltm virtual /Common/a { profiles { /Common/tcp { ip-protocol udp } } }",
        "ltm virtual /Common/a { description \"ip-protocol udp\" profiles { /Common/tcp { } } }",
        "ltm virtual /Common/a { ip-protocol udp # profiles { /Common/tcp { } }\n }",
        "ltm pool /Common/a { ip-protocol udp profiles { /Common/tcp { } } }",
    ] {
        assert!(risk(proposal).is_none(), "{proposal}");
    }
    }
}

// Limit the advisory to a single bare listener on a modeled lab baseline.
// Keep both the original review and its rollback hold.
pub fn listener(base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if !crate::paired::lab(base) || change.len() > 512 || change.contains(['#', '"', '\\']) {
        return None;
    }
    let mut input = change;
    let fields: Vec<_> = std::iter::from_fn(|| token(&mut input)).collect();
    let ["ltm", "virtual", object, "{", "destination", endpoint, "ip-protocol", proto, "profiles", "{", transport, "{", "}", profile, "{", tail @ ..] =
        &fields[..]
    else {
        return None;
    };
    let ip = endpoint
        .strip_prefix("/Common/")?
        .strip_suffix(":443")?
        .parse::<std::net::Ipv4Addr>()
        .ok()?;
    if !input.trim().is_empty()
        || !name(object)
        || !ip.is_documentation()
        || matches!(ip.octets()[3], 0 | 255)
    {
        return None;
    }
    let (code,action) = match (*proto,*transport,*profile,tail) {
        ("tcp","/Common/tcp","/Common/dns",["}","}","}"]) |
        ("udp","/Common/udp","/Common/dns",["}","}","}"]) =>
            ("DNS_SCOPE","Check DNS provisioning and exercise a DNS query. This listener shape passed syntax and dependency validation only."),
        ("udp","/Common/udp","/Common/clientssl",["context","clientside","}","}","}"]) =>
            ("UDP_CLIENTSSL_REVIEW","Confirm datagram TLS support and test a handshake before relying on UDP with a client SSL profile."),
        _ => return None,
    };
    (codes == [code, "ROLLBACK_REQUIRED"])
        .then(|| json!({"prediction":"ACCEPTANCE_POSSIBLE","code":code,"action":action}))
}

// Forward file validation only. A literal default is a proposed value, never
// evidence that this value (or even the stanza) exists in the baseline.
pub fn setting(base: &str, change: &str, codes: &[&str]) -> Option<Value> {
    if change.len() > 240 || !crate::paired::lab(base) || change.contains(['#', '"', '\\']) {
        return None;
    }
    let mut input = change;
    let fields: Vec<_> = std::iter::from_fn(|| token(&mut input)).collect();
    if !input.trim().is_empty() {
        return None;
    }
    let plain = codes == ["OPAQUE", "ROLLBACK_REQUIRED"];
    let analytics = codes == ["OPAQUE", "FIRST_USE_RESIDUE", "ROLLBACK_REQUIRED"];
    let prior = || json!({"prediction":"ACCEPTANCE_POSSIBLE","code":"SETTING_LITERAL","action":"Read back the previous fields and check for an existing stanza. This proposal alone cannot establish restoration."});
    let risk = |action: &str| json!({"prediction":"REJECTION_RISK","code":"SETTING_FIELD","action":action});
    Some(match fields.as_slice() {
        ["sys","ntp","{","servers","none","}"] |
        ["sys","url-db","download-schedule","urldb","{","status","true","}"] if plain => prior(),
        ["analytics","global-settings","{","offbox-protocol","none","offbox-tcp-addresses","none","offbox-tcp-port","0","}"] if analytics => prior(),
        ["sys","ntp","{","servers","{","time.example.invalid","}","invalid-property","true","}"] if plain => risk("Remove invalid-property from sys ntp and verify the full file again."),
        ["sys","url-db","download-schedule","urldb","{","status","invalid","}"] if plain => risk("Set the URL database schedule status to true or false, then verify again."),
        ["analytics","global-settings","{","offbox-protocol","tcp","offbox-tcp-addresses","{","192.0.2.18","}","offbox-tcp-port",port,"}"]
            if analytics && port.parse::<u32>().is_ok_and(|p| p>65535 && p.to_string()==*port) => risk("The analytics TCP port exceeds 65535. Use the port configured on your collector and verify again."),
        _ => return None,
    })
}
