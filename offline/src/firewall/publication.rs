//! AFM part of the three-listener publication rehearsal. This checks the
//! complete policy and every attachment, never a packet-filtering result.
use super::{bounded::identifier, POLICY};
use crate::parser::{Db, Obj, Tok};
use std::net::Ipv4Addr;

#[derive(PartialEq, Eq, Clone, Copy)]
enum Binding {
    Absent,
    Enforced,
    Staged,
}

fn binding(v: &Obj, policy: &Obj) -> Option<Binding> {
    if v.line <= policy.line
        || v.repeated
        || v.duplicate_scalar.is_some()
        || v.source != "candidate"
    {
        return None;
    }
    let mut mode = Binding::Absent;
    for (key, field) in &v.fields {
        if !key.starts_with("fw-") {
            continue;
        }
        if mode != Binding::Absent || field.val()? != policy.name {
            return None;
        }
        mode = match *key {
            "fw-enforced-policy" => Binding::Enforced,
            "fw-staged-policy" => Binding::Staged,
            _ => return None,
        };
    }
    Some(mode)
}

fn address(text: &str) -> Option<Ipv4Addr> {
    let ip = text.parse::<Ipv4Addr>().ok()?;
    ((1..224).contains(&ip.octets()[0]) && !ip.is_loopback() && !ip.is_link_local()).then_some(ip)
}

fn client(selector: &Tok) -> Option<(Ipv4Addr, u8)> {
    let [key, values] = selector.group.as_deref()? else {
        return None;
    };
    let [value] = values.group.as_deref()? else {
        return None;
    };
    if key.word != "addresses" || value.group.is_some() {
        return None;
    }
    let (host, bits) = match value.word.split_once('/') {
        None => (value.word, 32),
        Some(("0.0.0.0", "0")) => return Some((Ipv4Addr::UNSPECIFIED, 0)),
        Some((host, "32")) => (host, 32),
        Some((host, "31")) => (host, 31),
        Some((host, "24")) => (host, 24),
        _ => return None,
    };
    let ip = address(host)?;
    if bits != 32 && u32::from(ip) & (u32::MAX >> bits) != 0 {
        return None;
    }
    Some((ip, bits))
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Risk {
    Standard,
    DropFirst,
    Disabled,
    Dns,
    Web,
    Range,
    Reversed,
    Subnet,
    Any,
    UdpClient,
    UdpDrop,
}

fn pair(items: &[Tok], proto: &str) -> Option<((Ipv4Addr, u8), Risk)> {
    let [first, a, second, b] = items else {
        return None;
    };
    let (allow, deny, reversed) = match (proto, first.word, second.word) {
        ("tcp", "clients_tcp", "otherwise_tcp") | ("udp", "clients_udp", "otherwise_udp") => {
            (a, b, false)
        }
        ("tcp", "otherwise_tcp", "clients_tcp") | ("udp", "otherwise_udp", "clients_udp") => {
            (b, a, true)
        }
        _ => return None,
    };
    let [k, d, p, t] = deny.group.as_deref()? else {
        return None;
    };
    let [ak, accept, pk, protocol, options @ .., source, selector] = allow.group.as_deref()? else {
        return None;
    };
    if [k.word, d.word, p.word, t.word] != ["action", "drop", "ip-protocol", proto]
        || [ak.word, accept.word, pk.word, protocol.word, source.word]
            != ["action", "accept", "ip-protocol", proto, "source"]
    {
        return None;
    }
    let src = client(selector)?;
    let risk = match options {
        [] if reversed && src.1 == 32 => Risk::DropFirst,
        [] if !reversed => match src.1 {
            0 => Risk::Any,
            32 => Risk::Standard,
            _ => Risk::Subnet,
        },
        _ if reversed || src.1 != 32 || proto != "tcp" => return None,
        [s, v] if s.word == "status" && v.word == "disabled" => Risk::Disabled,
        [dest, ports] if dest.word == "destination" => {
            let [key, set] = ports.group.as_deref()? else {
                return None;
            };
            let [one] = set.group.as_deref()? else {
                return None;
            };
            if key.word != "ports" {
                return None;
            }
            match one.word {
                "53" => Risk::Dns,
                "443" => Risk::Web,
                "53-443" => Risk::Range,
                "443-53" => Risk::Reversed,
                _ => return None,
            }
        }
        _ => return None,
    };
    Some((src, risk))
}

fn selectors(policy: &Obj, shared: bool) -> Option<Risk> {
    let [key, body] = policy.fields.get("<body>")?.args.as_slice() else {
        return None;
    };
    let rules = body.group.as_deref()?;
    if key.word != "rules" || rules.len() != if shared { 8 } else { 4 } {
        return None;
    }
    let ((host, bits), risk) = pair(&rules[..4], "tcp")?;
    if !shared {
        return Some(risk);
    }
    let ((peer, width), udp) = pair(&rules[4..], "udp")?;
    if host == peer {
        match (bits, width, risk, udp) {
            (32, 32, Risk::Standard, Risk::DropFirst) => Some(Risk::UdpDrop),
            (32 | 31, 32, _, Risk::Standard) => Some(risk),
            (0, 0, Risk::Any, Risk::Any) | (24, 24, Risk::Subnet, Risk::Subnet) => Some(risk),
            _ => None,
        }
    } else if bits == 32
        && width == 32
        && risk == Risk::Standard
        && udp == Risk::Standard
        && (u32::from(host) ^ u32::from(peer)) == 1
    {
        Some(Risk::UdpClient)
    } else {
        None
    }
}

pub(crate) fn publication_policy(state: &Db) -> Option<&'static str> {
    use Binding::*;
    let mut policies = state
        .values()
        .filter(|o| o.kind.starts_with("security firewall "));
    let policy = policies.next()?;
    if policies.next().is_some()
        || policy.kind != POLICY
        || policy.source != "candidate"
        || policy.repeated
        || policy.duplicate_scalar.is_some()
        || !identifier(policy.name.strip_prefix("/Common/")?)
    {
        return None;
    }
    let (mut web, mut tcp, mut udp) = (None, None, None);
    for v in state.values().filter(|v| v.kind == "ltm virtual") {
        let mode = binding(v, policy)?;
        let (host, port) = v
            .fields
            .get("destination")?
            .val()?
            .strip_prefix("/Common/")?
            .split_once(':')?;
        let ip = address(host)?;
        let slot = match (
            v.fields.contains_key("pool"),
            v.fields.get("ip-protocol")?.val()?,
            port,
        ) {
            (true, "tcp", "443" | "8443") => &mut web,
            (false, "tcp", "53") => &mut tcp,
            (false, "udp", "53" | "5353") => &mut udp,
            _ => return None,
        };
        if slot.replace((ip, port, mode)).is_some() {
            return None;
        }
    }
    let (vip, www, w) = web?;
    let (dns, _, t) = tcp?;
    let (peer, port, u) = udp?;
    if vip == dns
        || vip == peer
        || (peer != dns && (port != "53" || u32::from(dns) + 1 != u32::from(peer)))
    {
        return None;
    }
    let shared = match (w, t, u) {
        (Enforced | Staged, Absent, Absent) => false,
        (Enforced, Enforced, Enforced | Staged) | (Staged, Staged, Staged) => true,
        _ => return None,
    };
    let risk = selectors(policy, shared)?;
    let unusual = usize::from(www != "443")
        + usize::from(port != "53")
        + usize::from(dns != peer)
        + usize::from(u == Staged)
        + usize::from(risk != Risk::Standard);
    if unusual > 1 || (dns != peer && !shared) {
        return None;
    }
    // A staged binding is not an enforced filter. Report the configured
    // scope together with the rule risk, even for a staged reversed range.
    macro_rules! warning {
        ($reason:literal) => {
            if w == Staged {
                concat!("The web firewall policy is staged only. ", $reason)
            } else if shared {
                concat!(
                    "A firewall policy is bound for enforcement on web and DNS. ",
                    $reason
                )
            } else {
                concat!(
                    "Only the web listener has an enforced firewall policy. ",
                    $reason
                )
            }
        };
    }
    Some(match risk {
        Risk::DropFirst => warning!("TCP drop precedes the client exception. Check for blocked connections."),
        Risk::Disabled => warning!("The TCP client exception is disabled. Verify the intended exceptions."),
        Risk::Dns => warning!("The TCP exception covers DNS port 53 only. Check for blocked web clients."),
        Risk::Web => warning!("The TCP exception covers port 443 only. Verify DNS access separately."),
        Risk::Range => warning!("The TCP exception spans ports 53 through 443. Check the full permitted range."),
        Risk::Reversed => warning!("The TCP port range is reversed from 443 to 53. Confirm its interpretation on the target."),
        Risk::Subnet => warning!("The client exception includes a subnet. Test neighboring addresses."),
        Risk::Any => warning!("The source exception spans every IPv4 address. Confirm the intended exposure."),
        Risk::UdpClient => warning!("UDP names a different client from TCP. Verify both DNS transports."),
        Risk::UdpDrop => warning!("UDP drop precedes the client exception. Check for blocked DNS requests."),
        Risk::Standard if w==Staged && shared => "The web and DNS firewall bindings are staged. Check enforcement separately on all three listeners.",
        Risk::Standard if u==Staged => "UDP DNS is staged while TCP is bound for enforcement. Verify both DNS transports and web access.",
        Risk::Standard if peer!=dns => warning!("DNS listeners use different addresses. Verify access to each address."),
        Risk::Standard if port!="53" => warning!("UDP DNS uses port 5353. Check both DNS transports and their firewall coverage."),
        Risk::Standard if www!="443" => warning!("The web listener uses port 8443. Check the published port and firewall exceptions."),
        Risk::Standard => warning!("Verify client exceptions and default drops on each intended traffic path."),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse;

    // Only the AFM slice. The caller independently validates the pool,
    // DNS and WAF declarations, profiles and inventory.
    const POLICY_TEXT: &str = "security firewall policy /Common/site { rules { clients_tcp { action accept ip-protocol tcp source { addresses { 192.0.2.8 } } } otherwise_tcp { action drop ip-protocol tcp }";
    const UDP_RULES: &str = " clients_udp { action accept ip-protocol udp source { addresses { 192.0.2.8 } } } otherwise_udp { action drop ip-protocol udp }";
    const WEB: &str = "ltm virtual /Common/web { destination /Common/198.51.100.77:443 ip-protocol tcp pool /Common/origin fw-enforced-policy /Common/site }";
    const UDP: &str = "ltm virtual /Common/udp_in { destination /Common/203.0.113.53:53 ip-protocol udp fw-enforced-policy /Common/site }";
    const TCP: &str = "ltm virtual /Common/tcp_in { destination /Common/203.0.113.53:53 ip-protocol tcp fw-enforced-policy /Common/site }";
    fn shared() -> String {
        [
            POLICY_TEXT,
            UDP_RULES,
            " } }\n",
            WEB,
            "\n",
            UDP,
            "\n",
            TCP,
            "\n",
        ]
        .concat()
    }
    fn inspect(text: &str) -> Option<&'static str> {
        publication_policy(&parse(text, "candidate").unwrap())
    }

    #[test]
    fn one_policy_and_three_consumers_must_match_exactly() {
        let text = shared();
        assert!(inspect(&text).unwrap().contains("web and DNS"));
        assert!(inspect(&text.replace("fw-enforced", "fw-staged"))
            .unwrap()
            .contains("staged"));
        for listener in [WEB, UDP, TCP] {
            let link = "fw-enforced-policy /Common/site";
            for other in [
                "",
                "fw-enforced-policy site",
                "fw-enforced-policy /Common/absent",
                "fw-enforced-policy /Common/site fw-staged-policy /Common/site",
                "fw-enforced-policy /Common/site fw-enforced-policy /Common/site",
            ] {
                assert_eq!(
                    inspect(&text.replace(listener, &listener.replace(link, other))),
                    None,
                    "{listener} {other}"
                );
            }
            assert_eq!(inspect(&text.replace(listener, "")), None);
        }
        let duplicate = UDP.replace("udp_in", "other");
        assert_eq!(inspect(&format!("{text}{duplicate}")), None);
        let late = format!("{WEB}\n{}", text.replace(WEB, ""));
        assert_eq!(inspect(&late), None);
        let mut state = parse(&text, "candidate").unwrap();
        state
            .get_mut("security firewall policy /Common/site")
            .unwrap()
            .source = "baseline";
        assert_eq!(publication_policy(&state), None);
    }

    #[test]
    fn reject_unbound_ports_addresses_and_ambiguous_rules() {
        let text = shared();
        for (before, after) in [
            ("clients_tcp", "clients_udp"),
            ("otherwise_udp", "otherwise_tcp"),
            ("action accept", "action accept-decisive"),
            ("action drop", "action accept"),
            ("action accept", "action drop action accept"),
            ("ip-protocol udp source", "ip-protocol tcp source"),
            ("192.0.2.8", "192.0.2.8/24"),
            ("192.0.2.8", "192.0.2.8/33"),
            ("192.0.2.8", "192.0.2.8 192.0.2.9"),
            ("192.0.2.8", "2001:db8::1"),
            ("192.0.2.8", "192.0.2.12"),
            ("192.0.2.8", "0.0.0.0/0"),
            (
                "ip-protocol tcp source",
                "ip-protocol tcp destination { ports { 53 443 } } source",
            ),
            (
                "ip-protocol tcp source",
                "ip-protocol tcp destination { ports { 65536 } } source",
            ),
            (
                "ip-protocol tcp source",
                "ip-protocol tcp destination { ports { 443 } } status disabled source",
            ),
            ("203.0.113.53:53", "203.0.113.57:53"),
            ("203.0.113.53:53", "203.0.113.54:5353"),
            ("203.0.113.53:53", "203.0.113.53:443"),
            ("198.51.100.77", "203.0.113.53"),
            ("ip-protocol udp fw-", "ip-protocol tcp fw-"),
            ("fw-enforced-policy", "fw-staged-policy"),
        ] {
            let altered = text.replacen(before, after, 1);
            assert_ne!(altered, text);
            assert_eq!(inspect(&altered), None, "{before} -> {after}");
        }
    }

    #[test]
    fn preserve_risk_even_when_the_configuration_is_reversible() {
        let text = shared();
        let staged = text
            .replace(UDP_RULES, "")
            .replace(UDP, &UDP.replace(" fw-enforced-policy /Common/site", ""))
            .replace(TCP, &TCP.replace(" fw-enforced-policy /Common/site", ""))
            .replace("fw-enforced", "fw-staged");
        let reversed = staged.replace(
            "ip-protocol tcp source",
            "ip-protocol tcp destination { ports { 443-53 } } source",
        );
        let reason = inspect(&reversed).unwrap();
        assert!(reason.contains("staged") && reason.contains("reversed"));
        assert!(inspect(&text.replace("192.0.2.8", "0.0.0.0/0"))
            .unwrap()
            .contains("every IPv4"));
        assert!(inspect(&text.replace("udp fw-enforced", "udp fw-staged"))
            .unwrap()
            .contains("UDP DNS is staged"));
        assert!(
            inspect(&text.replacen("203.0.113.53:53", "203.0.113.53:5353", 1))
                .unwrap()
                .contains("5353")
        );
    }
}
