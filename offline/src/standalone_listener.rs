//! The paired merge checks accepted these standalone listeners. Removing
//! one new object is independent of DNS service or TLS handshake behavior.
use crate::{asm_recovery, dns, isolated_recovery::partition, Db};

pub(crate) fn hazard(
    state: &Db,
    release: Option<[u32; 4]>,
) -> Option<(&'static str, &'static str)> {
    if state.len() != 4 || !dns::modeled_lab(state) {
        return None;
    }
    let v = state.values().find(|o| o.source == "candidate")?;
    if v.kind != "ltm virtual"
        || !asm_recovery::declaration(v, release)
        || !partition(v.name.strip_prefix("/Common/")?)
        || v.fields.len() != 3
        || v.fields.values().any(|f| f.source != "candidate")
    {
        return None;
    }
    let host = v
        .fields
        .get("destination")?
        .val()?
        .strip_prefix("/Common/")?
        .strip_suffix(":443")?;
    if !dns::recovery::address(host, true)
        || host.parse::<std::net::Ipv4Addr>().ok()?.octets()[0] >= 224
    {
        return None;
    }
    let [transport, empty, profile, opts] = v.fields.get("profiles")?.list()? else {
        return None;
    };
    let proto = v.fields.get("ip-protocol")?.val()?;
    if !empty.group.as_deref()?.is_empty()
        || !matches!(
            (proto, transport.word),
            ("udp", "/Common/udp") | ("tcp", "/Common/tcp")
        )
    {
        return None;
    }
    match (profile.word,opts.group.as_deref()?) {
        ("/Common/dns", []) => Some((
            "DNS_SCOPE",
            "Check the intended DNS transport and port. A DNS profile on port 443 does not establish encrypted DNS or a working resolver. Verify queries before deployment.",
        )),
        ("/Common/clientssl", [key, side])
            if proto=="udp" && key.word=="context" && side.word=="clientside" => Some((
            "UDP_CLIENTSSL_REVIEW",
            "Confirm whether the service requires stream TLS or datagram security. A Client SSL profile on UDP cannot establish a working DTLS handshake. Verify traffic before deployment.",
        )),
        _ => None,
    }
}
