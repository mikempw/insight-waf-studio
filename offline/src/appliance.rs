//! Diagnostic evidence from merge verification on the recorded standalone lab.
//! A local prediction is never a current-device validation.
use super::*;
mod dependencies;
mod http_required;
mod limits;
mod linked;
mod references;
mod network;
mod rules;
mod security;
mod service;

fn reference(code: &str) -> Value {
    json!({"message_id":code, "basis":"Observed on a synthetic verify-merge case, not a live verdict",
           "target":"17.5.1.6", "build":"0.0.25", "mode":"merge"})
}

pub(crate) fn calibrate(
    result: &mut checks::Results,
    base: &Db,
    state: &Db,
    changed: &Set<String>,
) {
    for finding in &mut result.issues {
        let Some(obj) = finding["object"].as_str().and_then(|key| state.get(key)) else {
            continue;
        };
        let message = finding["message"].as_str().unwrap_or_default();
        let id = match (finding["code"].as_str(), obj.kind.as_str()) {
            (Some("SOURCE_HOST_BITS"), "ltm virtual") => "0107166e",
            (Some("SOURCE_LENGTH"), "ltm virtual") => "0107028a",
            (Some("ASM_BINDING_HTTP"), "ltm virtual") if message.contains("01070309") => "01070309",
            (Some("ASM_WEBSECURITY" | "ASM_BINDING_PROFILE"), "ltm virtual") => "010716d9",
            (Some("ASM_CONTROL_REQUIRED"), "ltm policy") => "010716f2",
            (Some("MEMBER_RATIO"), "ltm pool") => "01070712",
            (Some("WEIGHTED_MEMBER_LIMIT"), "ltm pool") => "0107007a",
            (Some("WEIGHTED_NODE_LIMIT"), "ltm pool") => "0107007b",
            (Some("HTTP2_TLS_COMPATIBILITY" | "WEBSECURITY_HTTP_PROFILE"), "ltm virtual") => "01070734",
            (Some("HTTP2_CLIENT_SSL" | "HTTP2_HTTP_REQUIRED" | "HTTP2_SERVER_ONLY"
                | "HTTP_ROUTER_HTTP2" | "HTTP_ROUTER_ONECONNECT"
                | "HTTP2_UDP" | "FASTL4_TLS_BRIDGE"), "ltm virtual")
                if finding["level"] == "FAIL" => "01070734",
            (Some("HTTP_OPTIONS_OVERLAP"), "ltm virtual") if finding["level"] == "FAIL" => "01070097",
            (Some("HTTP_OPTIONS_PROXY"), "ltm profile http") if finding["level"] == "FAIL" => "010717e8",
            (Some("FIELD_VALUE"), "ltm profile http")
                if ["request-chunking", "response-chunking"].iter().any(|key|
                    message.ends_with(&format!("for {key}."))
                    && matches!(obj.fields.get(key).and_then(Field::val), Some("selective" | "preserve"))
                ) => "01070281",
            (Some("FASTL4_HTTP_STACK"), "ltm virtual") => "01070095",
            (Some("ONECONNECT_UDP"), "ltm virtual") => "01070096",
            (Some("ONECONNECT_CONTEXT" | "HTTP_ROUTER_CONTEXT" | "FASTL4_SPLIT_CONTEXT"), "ltm virtual")
                if finding["level"] == "FAIL" => "01070288",
            (Some("FASTL4_CONFLICT" | "UDP_HTTP_PROFILE"), "ltm virtual") if finding["level"] == "FAIL" => {
                let profiles = obj.fields.get("profiles").and_then(Field::list).unwrap_or_default();
                let has = |name: &str| checks::pairs(profiles).any(|(p,_)| p.word == name);
                let tls = has("/Common/clientssl") || has("/Common/serverssl")
                    || checks::pairs(profiles).any(|(p, _)| state.contains_key(&format!("ltm profile client-ssl {}", p.word)));
                if tls {
                    "01070734"
                } else if !has("/Common/fastL4")
                    || has("/Common/http") && checks::pairs(profiles).count() == 2
                {
                    "01070096"
                } else {
                    "01070095"
                }
            }
            (Some("TCP_CONTEXT_INCOMPLETE" | "HTTP_CONTEXT_INCOMPLETE"), "ltm virtual")
                if finding["level"] == "FAIL" => "01070734",
            (Some("UDP_TCP_PROFILE" | "TCP_UDP_PROFILE"), "ltm virtual") => {
                // Dependency ordering can produce more than one diagnostic for
                // a compound listener. Omit the reference on other combinations.
                let profiles = obj.fields.get("profiles").and_then(Field::list).unwrap_or_default();
                let has = |name: &str| checks::pairs(profiles).any(|(p,_)| p.word == name);
                if has("/Common/tcp") && (has("/Common/udp") || has("/Common/clientssl") || has("/Common/serverssl")) {
                    "01070734"
                } else if checks::pairs(profiles).count() == 1 {
                    "01070096"
                } else {
                    continue;
                }
            }
            (Some("VLAN_TAG"), "net vlan")
                if obj.fields.get("tag").and_then(Field::val) == Some("4095") =>
            {
                "01071bf1"
            }
            (Some("UNRESOLVED"), "ltm virtual")
                if message.starts_with("Cannot resolve ltm pool ") =>
            {
                "01020056"
            }
            (Some("UNRESOLVED"), "ltm virtual")
                if message.starts_with("Cannot resolve ltm rule ") =>
            {
                "01070341"
            }
            (Some("UNRESOLVED"), "ltm profile client-ssl")
                if message.starts_with("Cannot resolve ltm profile client-ssl ") =>
            {
                "01020036"
            }
            _ => continue,
        };
        finding["f5_reference"] = reference(id);
    }
    let attached_policies = std::cell::LazyCell::new(|| {
        state.values().filter_map(|profile| {
            if profile.kind != "apm profile access" {
                return None;
            }
            let body = profile.fields.get("<body>")?;
            let (fields, _) = parser::fields(&body.args, profile.source);
            Some(fields.get("access-policy")?.val()?.to_owned())
        }).collect::<Set<String>>()
    });
    for key in changed {
        let Some(obj) = state.get(key) else { continue };
        if base.contains_key(key) && (crate::extra_recovery::kind(&obj.kind)
            || crate::isolated_recovery::kind(&obj.kind)
            || (obj.kind == "security firewall rule-list"
                && crate::firewall::detached(state, Some([17, 5, 1, 6])))) {
            result.issue(key, obj.source, obj.line, "EXISTING_DECLARATION",
                "Only new declarations are covered here. Omit unchanged objects and verify edits against a complete prior state.", false);
        }
        if base.contains_key(key) && crate::apm_recovery::modeled_kind(&obj.kind) {
            result.issue(key, obj.source, obj.line, "APM_EXISTING",
                "Existing access objects need separate recovery checks. Omit unchanged objects from the proposal and retain them in the original configuration.", false);
        }
        if obj.repeated || base.contains_key(key) {
            continue;
        }
        if obj.kind == "net vlan" && obj.name == "/Common/vlan" {
            let pos = result.issues.len();
            result.issue(key, obj.source, obj.line, "RESERVED_VLAN_NAME",
                "Rename /Common/vlan and update every reference. The name is reserved on this release.", true);
            if let Some(f) = result.issues.get_mut(pos) {
                f["f5_reference"] = reference("01070088");
            }
        }
        if obj.kind == "asm policy"
            && obj.fields.contains_key("active")
            && obj.fields.contains_key("false")
        {
            result.issue(
                key, obj.source, obj.line, "ASM_INACTIVE_FLAG",
                "Use the standalone inactive flag. TMOS rejects active false in a merge file.",
                true,
            );
        }
        let Some(body) = obj.fields.get("<body>") else {
            continue;
        };
        let (attrs, repeated) = parser::fields(&body.args, obj.source);
        if repeated {
            continue;
        }
        let mut report = |code: &str, reason: &str, id: &str, fail: bool| {
            let pos = result.issues.len();
            result.issue(key, obj.source, obj.line, code, reason, fail);
            if let Some(f) = result.issues.get_mut(pos) {
                f["f5_reference"] = reference(id);
            }
        };
        match obj.kind.as_str() {
            "apm aaa ldap"
                if attrs.len() == 1
                    && attrs
                        .get("address")
                        .and_then(Field::val)
                        .is_some_and(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok()) =>
            {
                report("LDAP_ADMIN_DN","An address-only LDAP server needs an administrator DN. Review the bind configuration.","01071175",true);
            }
            "apm aaa ldap"
                if attrs.len() == 2
                    && attrs
                        .get("address")
                        .and_then(Field::val)
                        .is_some_and(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
                    && attrs.get("admin-dn").and_then(Field::val).is_some() =>
            {
                report("LDAP_ADMIN_PASSWORD","A bind DN without a password requires credential configuration on the target. Keep credentials out of exports.","01071176",false);
            }
            "apm aaa ldap"
                if attrs.len() == 3
                    && attrs.contains_key("address")
                    && attrs.contains_key("admin-dn")
                    && attrs.contains_key("admin-encrypted-password") =>
            {
                report("LDAP_POOL_SELECTION","Specify a server pool or set use-pool disabled for a single LDAP server.","01071381",false);
            }
            "apm resource webtop" if attrs.is_empty() => {
                report("WEBTOP_TYPE","Specify a webtop-type such as full.","01071341",false);
            }
            "apm resource webtop" if attrs.contains_key("type") && !attrs.contains_key("webtop-type") => {
                result.issue(
                    key, obj.source, obj.line, "WEBTOP_PROPERTY",
                    "Use webtop-type instead of type on an APM webtop.",
                    false,
                );
            }
            "sys url-db url-category" if attrs.is_empty() => {
                report(
                    "URL_CATEGORY_DISPLAY_NAME",
                    "An empty URL category needs a display-name on creation.",
                    "01070734",
                    false,
                );
            }
            "gtm link" => {
                if attrs.len() == 1 && attrs.contains_key("description") {
                    result.issue(key,obj.source,obj.line,"LINK_DATACENTER",
                        "Creating a link requires a datacenter. Check the device for the referenced object.", false);
                } else if attrs.len() == 1 && attrs.get("datacenter").and_then(Field::val).is_some()
                {
                    result.issue(
                        key,
                        obj.source,
                        obj.line,
                        "LINK_ROUTER_ADDRESSES",
                        "Creating a link requires router-addresses in addition to the datacenter.",
                        false,
                    );
                } else if attrs.get("router-addresses").and_then(Field::list).is_some()
                    && attrs.get("datacenter").and_then(Field::val).is_some_and(|dc| {
                        checks::absolute(dc) && !state.contains_key(&format!("gtm datacenter {dc}"))
                    })
                {
                    report(
                        "LINK_DATACENTER_REFERENCE",
                        "The referenced GTM datacenter is absent from this export. Include it or check the partition.",
                        "01070178",
                        false,
                    );
                }
            }
            "ltm lsn-pool" => {
                if attrs.get("translation-port-range").and_then(Field::val)
                    .and_then(|v| v.split_once(':'))
                    .is_some_and(|(lo, hi)| lo.parse::<u16>().is_ok() && hi.parse::<u16>().is_ok())
                {
                    result.issue(
                        key, obj.source, obj.line, "LSN_PORT_RANGE",
                        "In a merge file, separate numeric translation ports with a hyphen, for example 4000-5000.",
                        true,
                    );
                }
                if let Some([prefix, block]) = attrs.get("members").and_then(Field::list) {
                    if prefix.word.split_once('/').is_some_and(|(ip, mask)| {
                        ip.parse::<std::net::Ipv4Addr>().is_ok()
                            && mask.parse::<u8>().is_ok_and(|n| n <= 32)
                    }) && block.group.as_ref().is_some_and(Vec::is_empty)
                    {
                        result.issue(key,obj.source,obj.line,"LSN_MEMBER_BLOCK",
                            "The lab parser rejected an empty block after an IPv4 member. Use a plain CIDR inside members.", true);
                    }
                }
            }
            "security firewall policy" => {
                if let Some(entries) = attrs.get("rules").and_then(Field::list) {
                    for pair in entries.chunks_exact(2) {
                        let Some(rule) = &pair[1].group else { continue };
                        let (fields, duplicate) = parser::fields(rule, obj.source);
                        if duplicate {
                            continue;
                        }
                        if fields.get("rule-list").and_then(Field::val).is_some_and(|name| {
                            checks::absolute(name)
                                && !state.contains_key(&format!("security firewall rule-list {name}"))
                        }) {
                            report(
                                "AFM_RULE_LIST_REFERENCE",
                                "The firewall policy references a rule list absent from this export. Include the list or correct the partition.",
                                "01020036",
                                false,
                            );
                            break;
                        }
                    }
                }
            }
            "security firewall rule-list" => {
                if let Some(rules) = attrs.get("rules").and_then(Field::list) {
                    for pair in rules.chunks_exact(2) {
                        let Some(rule) = &pair[1].group else { continue };
                        let (fields, duplicate) = parser::fields(rule, obj.source);
                        if duplicate {
                            continue;
                        }
                        let Some(source) = fields.get("source").and_then(Field::list) else {
                            continue;
                        };
                        let (source, duplicate) = parser::fields(source, obj.source);
                        if duplicate {
                            continue;
                        }
                        if source
                            .get("address-lists")
                            .and_then(Field::list)
                            .is_some_and(|items| {
                                items.iter().any(|t| {
                                    checks::absolute(t.word)
                                        && !state.contains_key(&format!(
                                            "security firewall address-list {}",
                                            t.word
                                        ))
                                })
                            })
                        {
                            report("AFM_SOURCE_LIST","Source address list missing from the export. Check the partition and include the list before the rule.","01020036",false);
                            break;
                        }
                    }
                }
            }
            "apm policy access-policy"
                if attrs.len() == 1
                    && attrs.contains_key("caption")
                    && !attached_policies.contains(&obj.name) =>
            {
                report("ACCESS_PROFILE_BINDING","Attach this access policy to an APM access profile using access-policy. Check the full configuration for existing associations.","01071c08",false);
            }
            "apm policy agent logon-page"
                if attrs.get("type").and_then(Field::val) == Some("401")
                    && !attrs.contains_key("customization-group") =>
            {
                report("APM_LOGIN_GROUP","Assign a dedicated logon customization group to the 401 agent.","01071199",false);
            }
            "apm profile access" => {
                if let Some(policy) = attrs.get("access-policy").and_then(Field::val) {
                    if checks::absolute(policy)
                        && !state.contains_key(&format!("apm policy access-policy {policy}"))
                    {
                        report("ACCESS_POLICY_REFERENCE","Access policy absent from the supplied configuration. Check the full export.","01020036",false);
                    }
                }
                if let Some(logs) = attrs.get("log-settings").and_then(Field::list) {
                    if logs.iter().any(|t| {
                        checks::absolute(t.word)
                            && t.word != "/Common/default-log-setting"
                            && !state.contains_key(&format!("apm log-setting {}", t.word))
                    }) {
                        report("ACCESS_LOG_REFERENCE","Check the referenced APM log setting against the target partition or use the default log setting.","01070734",false);
                    }
                } else if attrs.contains_key("access-policy") && !attrs.contains_key("log-settings") {
                    result.issue(
                        key, obj.source, obj.line, "ACCESS_LOG_DEFAULT",
                        "BIG-IP may attach /Common/default-log-setting. Specify the intended APM log setting explicitly.",
                        false,
                    );
                }
            }
            "analytics global-settings"
                if attrs.len() == 1
                    && attrs.get("offbox-protocol").and_then(Field::val) == Some("tcp") =>
            {
                report("AVR_OFFBOX_TARGET","TCP off-box reporting requires a configured destination. Check existing global settings.","01071af9",false);
            }
            "cm device-group" => {
                if let Some(devices) = attrs.get("devices").and_then(Field::list) {
                    if devices.chunks_exact(2).any(|pair| {
                        checks::absolute(pair[0].word)
                            && pair[1].group.is_some()
                            && !state.contains_key(&format!("cm device {}", pair[0].word))
                    }) {
                        report("DEVICE_GROUP_MEMBER","A device group member is absent from the supplied configuration. Check the trust domain.","01020036",false);
                    }
                }
            }
            "ltm profile dns" => {
                if let Some(parent) = attrs.get("defaults-from").and_then(Field::val) {
                    if checks::absolute(parent)
                        && parent != "/Common/dns"
                        && !state.contains_key(&format!("ltm profile dns {parent}"))
                    {
                        report("DNS_PARENT","DNS profile parent absent from the supplied configuration. Check the inherited profile.","01020036",false);
                    }
                }
            }
            "ilx workspace" | "ilx plugin" => {
                result.issue(
                    key, obj.source, obj.line, "ILX_VALIDATION_UNSAFE",
                    "Keep iRules LX offline. This build rejected workspace file imports and persisted a workspace despite transaction validation and discard.",
                    true,
                );
            }
            "security firewall address-list" => {
                result.issue(
                    key, obj.source, obj.line, "AFM_LIST_FORMAT",
                    "Use a provisioned AFM transaction for the address list. Include explicit placement for added rules that reference it.",
                    false,
                );
            }
            "analytics global-settings"
                if attrs.get("offbox-protocol").and_then(Field::val) == Some("tcp")
                    && attrs.contains_key("offbox-tcp-addresses")
                    && !attrs.contains_key("offbox-tcp-port") =>
            {
                result.issue(
                    key, obj.source, obj.line, "ANALYTICS_TCP_PORT",
                    "Specify bare IP addresses and provide offbox-tcp-port separately.",
                    false,
                );
            }
            _ if key == "sys url-db"
                && attrs.get("download-schedule").and_then(Field::val) == Some("never") =>
            {
                result.issue(
                    key, obj.source, obj.line, "URL_SCHEDULE_OBJECT",
                    "Use the urldb download-schedule object with status false to disable scheduled downloads.",
                    false,
                );
            }
            "gtm listener" => {
                result.issue(
                    key, obj.source, obj.line, "GTM_LISTENER_FORMAT",
                    "TMOS 17.5.1.6 rejects gtm listener in a merge file. Validate the listener using a TMSH transaction on a DNS-provisioned device.",
                    true,
                );
            }
            "gtm wideip a" | "gtm wideip aaaa" | "gtm wideip cname"
            | "gtm wideip mx" | "gtm wideip naptr" | "gtm wideip srv" => {
                let rr_type = obj.kind.trim_start_matches("gtm wideip ");
                if let Some(entries) = attrs.get("pools").and_then(Field::list) {
                    if entries.chunks_exact(2).any(|pair| {
                        checks::absolute(pair[0].word)
                            && pair[1].group.is_some()
                            && !state.contains_key(&format!("gtm pool {rr_type} {}", pair[0].word))
                    }) {
                        report("WIDEIP_POOL_REFERENCE","The Wide IP references a pool absent from this export. Include a pool of the same record type and partition.","01070233",false);
                    }
                }
            }
            _ => {}
        }
    }
    dependencies::refine(result, base, state, changed);
}
