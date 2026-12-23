// Detached, domain-separated, signed decisions. Signing keys never enter JSON jobs.
use super::*;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use lab::get;
use ring::signature::{self, Ed25519KeyPair, KeyPair};
fn deny(s: &str) -> Value {
    json!({"operation":"approval","status":"FAIL","decision":"BLOCK","reason":s,"native_verified":false})
}
fn digest(v: &Value) -> String {
    B64.encode(ring::digest::digest(&ring::digest::SHA256, v.to_string().as_bytes()).as_ref())
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_@.".contains(&b))
}
pub(crate) fn run(q: &Value, now: u64, sign: Option<(&str, &Ed25519KeyPair)>) -> Value {
    let ticket = get(q, "ticket");
    let trust = &q["trust"];
    let roles: &[&str] = if trust.get("second_reviewer").is_some() {
        &["author", "reviewer", "second_reviewer"]
    } else {
        &["author", "reviewer"]
    };
    if !identifier(ticket) || trust.as_object().is_none_or(|o| o.len() != roles.len()) {
        return deny("Use a ticket ID and a separately trusted author and reviewers.");
    }
    let mut names = Set::new();
    let mut keys = Set::new();
    for &role in roles {
        let user = &trust[role];
        let name = get(user, "id");
        let key = get(user, "public_key");
        if user.as_object().is_none_or(|o| o.len() != 2)
            || !identifier(name)
            || !names.insert(name.to_ascii_lowercase())
            || B64
                .decode(key)
                .map_or(true, |k| k.len() != 32 || !keys.insert(k))
        {
            return deny("Use distinct identities and distinct Ed25519 public keys.");
        }
    }
    let log = &q["receipt"];
    let mut events = if q.get("receipt").is_none() {
        Vec::new()
    } else if let Some(a) = log["events"]
        .as_array()
        .filter(|a| (1..=roles.len()).contains(&a.len()))
    {
        a.clone()
    } else {
        return deny("Invalid review receipt.");
    };
    let count = events.len();
    if let Some((action, _)) = sign {
        if count >= roles.len() || events.iter().any(|e| e["action"] == "reject") {
            return deny("A final decision already exists.");
        }
        events.push(json!({"action":action,"time":now}))
    }
    let mut head = digest(&json!(["bigip-review-v1", ticket, q["pin"], trust]));
    let mut previous = 0;
    let event_count = events.len();
    for (i, event) in events.iter_mut().enumerate() {
        let role = roles[i];
        let who = &trust[role];
        let key = B64.decode(get(who, "public_key")).unwrap();
        let at = event["time"].as_u64().unwrap_or(0);
        let action = get(event, "action");
        if at == 0
            || at > now
            || at < previous
            || now - at > 7 * 86400
            || !(i == 0 && action == "submit" || i > 0 && matches!(action, "approve" | "reject"))
            || (action == "reject" && i + 1 != event_count)
        {
            return deny("Expired, out-of-order or invalid decision. Submit first and decide within seven days.");
        }
        let record = json!({"domain":"bigip-review-v1","ticket":ticket,"pin":q["pin"],"previous":head,"action":action,"actor":who["id"],"time":at});
        let payload = record.to_string();
        if i == count {
            let (_, pair) = sign.unwrap();
            if pair.public_key().as_ref() != key.as_slice() {
                return deny("Signing key does not match the expected role.");
            }
            *event = record;
            event["signature"] = json!(B64.encode(pair.sign(payload.as_bytes()).as_ref()))
        } else {
            let mut existing = event.clone();
            existing.as_object_mut().unwrap().remove("signature");
            if existing != record {
                return deny("Signed event, order, trust list, ticket or pin changed.");
            }
        }
        let Ok(sig) = B64.decode(get(event, "signature")) else {
            return deny("Invalid signature encoding.");
        };
        if signature::UnparsedPublicKey::new(&signature::ED25519, key)
            .verify(payload.as_bytes(), &sig)
            .is_err()
        {
            return deny("Review signature verification failed.");
        }
        head = digest(event);
        previous = at;
        if i + 1 == count && (log["head"] != head || log.as_object().is_none_or(|o| o.len() != 2)) {
            return deny("Receipt head mismatch or unexpected fields.");
        }
    }
    let pre = lifecycle::check(q, now);
    if pre["rollback_verified"] != true
        || pre["drift_count"] != 0
        || pre["matches_original"] != true
    {
        return deny(
            "Rebuild the package. Preflight, rollback, pin or zero-drift requirement failed.",
        );
    }
    // Reconstruct the original package, including the risk assessment and selected inverse.
    let mut proposal = q["package"]["plan"].clone();
    proposal["operation"] = json!("package");
    proposal["base"] = q["base"].clone();
    if q.get("network").is_some() {
        proposal["network"] = q["network"].clone();
    }
    if q["package"]["rollback_source"] == "generated" {
        proposal.as_object_mut().unwrap().remove("rollback");
    }
    let rebuilt = lab::dispatch(&proposal, now);
    if rebuilt["package"] != q["package"] || rebuilt["pin"] != q["pin"] {
        return deny("The original change review cannot be reproduced.");
    }
    let state = match events.last().and_then(|x| x["action"].as_str()) {
        Some("approve") if events.len() == roles.len() => "APPROVED",
        Some("approve") => "PENDING_SECOND_REVIEW",
        Some("reject") => "REJECTED",
        Some("submit") => "SUBMITTED",
        _ => "DRAFT",
    };
    let status = match state {
        "REJECTED" => "FAIL",
        "APPROVED" if pre["status"] == "PASS" => "PASS",
        _ => "REVIEW",
    };
    json!({"operation":"approval","status":status,"state":state,"decision":match status{"PASS"=>"APPROVED","FAIL"=>"BLOCK",_=>"REVIEW"},"receipt":{"events":events,"head":head},"ticket":ticket,"rollback_verified":true,"risk":q["package"]["review"]["band"],"pin":q["pin"],"mode":q["package"]["plan"]["mode"],"target":q["package"]["review"]["target"],"author":trust["author"]["id"],"reviewer":trust["reviewer"]["id"],"preflight":pre["status"],"native_verified":false,
 "notice":"Retain the signed receipt and latest head independently. A human approval preserves technical review flags. No changes are deployed."})
}
#[cfg(not(target_arch = "wasm32"))]
pub fn sign(q: &Value, now: u64, action: &str, pair: &Ed25519KeyPair) -> Value {
    let r = dispatch(q, now);
    if q["operation"] != "approval" || r["state"].is_null() {
        return deny("A valid approval job and clean preflight are required.");
    }
    run(q, now, Some((action, pair)))
}
