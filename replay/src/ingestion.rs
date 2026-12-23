use crate::{
    net::Management,
    secure::{Secret, Vault},
    util::*,
};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
const BASE: &str = "/mgmt/tm/asm/policies";
pub fn policy_path(id: &str) -> Result<String> {
    ensure!(
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
        "Invalid policy id"
    );
    Ok(format!("{BASE}/{id}"))
}
pub(crate) fn full(p: &Value) -> String {
    p["fullPath"].as_str().map(String::from).unwrap_or_else(|| {
        format!(
            "/{}/{}",
            p["partition"].as_str().unwrap_or("Common"),
            p["name"].as_str().unwrap_or("")
        )
    })
}
pub(crate) fn attached(p: &Value, target: &str) -> bool {
    ["virtualServers", "manualVirtualServers"]
        .iter()
        .any(|k| p[k].as_array().is_some_and(|a| a.contains(&json!(target))))
}
pub(crate) fn version(api: &Management) -> Result<Value> {
    fn walk(v: &Value, o: &mut Value) {
        match v {
            Value::Object(m) => {
                for (k, v) in m {
                    if ["version", "build"].contains(&k.to_lowercase().as_str())
                        && v["description"].is_string()
                    {
                        let key = k.to_lowercase();
                        if o.get(&key).is_some() {
                            o[key] = Value::Null;
                        } else {
                            o[key] = v["description"].clone();
                        }
                    }
                    walk(v, o)
                }
            }
            Value::Array(a) => {
                for v in a {
                    walk(v, o)
                }
            }
            _ => {}
        }
    }
    let mut o = json!({});
    walk(&*api.get("/mgmt/tm/sys/version")?, &mut o);
    ensure!(
        o["version"].is_string() && o["build"].is_string(),
        "Software version unavailable"
    );
    Ok(o)
}
pub(crate) fn signatures(api: &Management) -> Result<String> {
    let data = api.list("/mgmt/tm/asm/signatures")?;
    let mut out = json!({});
    for item in data["items"].as_array().unwrap() {
        let id = item["signatureId"]
            .as_u64()
            .map(|n| n.to_string())
            .or_else(|| item["signatureId"].as_str().map(String::from))
            .ok_or_else(|| anyhow::anyhow!("Signature id absent"))?;
        ensure!(
            id.bytes().all(|b| b.is_ascii_digit())
                && out[&id].is_null()
                && !item["name"].is_null()
                && !item["revision"].is_null(),
            "Signature identity/revision invalid"
        );
        out[&id] = Value::Object(
            item.as_object()
                .unwrap()
                .iter()
                .filter(|(k, _)| {
                    !k.ends_with("Reference")
                        && !["id", "kind", "selfLink", "generation", "lastUpdateMicros"]
                            .contains(&k.as_str())
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        );
    }
    ensure!(!out.as_object().unwrap().is_empty(), "Empty signatures");
    Ok(digest(&out))
}
pub fn xml_digest(xml: &str, name: &str) -> Result<String> {
    ensure!(
        !xml.is_empty()
            && xml.len() <= 4 * 1024 * 1024
            && !xml.to_ascii_uppercase().contains("<!DOCTYPE")
            && !xml.to_ascii_uppercase().contains("<!ENTITY"),
        "Unsupported XML"
    );
    let doc = roxmltree::Document::parse(xml)?;
    fn walk(n: roxmltree::Node, name: &str, root: bool) -> Value {
        let norm = |s: &str| {
            if s == name || s == name.rsplit('/').next().unwrap() {
                "POLICY_NAME".to_owned()
            } else {
                s.to_owned()
            }
        };
        let mut attrs = std::collections::BTreeMap::new();
        for a in n.attributes() {
            attrs.insert(
                format!("{}:{}", a.namespace().unwrap_or(""), a.name()),
                if root && a.name() == "name" {
                    norm(a.value())
                } else {
                    a.value().to_string()
                },
            );
        }
        let content: Vec<_> = n
            .children()
            .filter_map(|c| {
                if c.is_element() {
                    Some(walk(c, name, false))
                } else if c.is_text() {
                    let t = c.text().unwrap_or("");
                    if t.trim().is_empty() {
                        None
                    } else {
                        Some(json!(
                            if ["name", "policy_name"].contains(&n.tag_name().name()) {
                                norm(t)
                            } else {
                                t.to_string()
                            }
                        ))
                    }
                } else {
                    None
                }
            })
            .collect();
        json!([
            n.tag_name().namespace(),
            n.tag_name().name(),
            attrs,
            content
        ])
    }
    let canonical = Secret(walk(doc.root_element(), name, true));
    Ok(digest(&canonical))
}
pub(crate) fn export(api: &Management, path: &str) -> Result<Secret> {
    export_format(api, path, "xml")
}
pub(crate) fn export_format(api: &Management, path: &str, format: &str) -> Result<Secret> {
    let t=api.task("export-policy",&json!({"policyReference":{"link":format!("https://localhost{path}")},"inline":true,"format":format,"minimal":false}))?;
    let raw = s(&t["result"], "file")?;
    let content = if t["isBase64"] == true || t["result"]["isBase64"] == true {
        String::from_utf8(dec(raw)?.to_vec())?
    } else {
        raw.to_string()
    };
    ensure!(content.len() <= 4 * 1024 * 1024, "Inline policy limit");
    Ok(Secret(json!(content)))
}
// Marker remains on any failure after import starts. No blind rollback of ambiguous API results.
pub fn ingest(cfg: &Value, path: &std::path::Path) -> Result<Value> {
    ingest_checked(cfg, path, None)
}
pub(crate) fn ingest_checked(
    cfg: &Value,
    path: &std::path::Path,
    expected: Option<(&str, &str)>,
) -> Result<Value> {
    let prod = Management::new(&cfg["production"]["management"])?;
    let dest = Management::new(&cfg["sandbox"]["management"])?;
    ensure!(
        cfg["production"]["management"]["target"]["ip"]
            != cfg["sandbox"]["management"]["target"]["ip"],
        "Separate sandbox required"
    );
    let target = s(&cfg["ingestion"], "sandbox_virtual")?;
    let sourcevs = s(&cfg["production"], "virtual")?;
    object_ref(target)?;
    let list = prod.list(BASE)?;
    let matched: Vec<_> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| attached(p, sourcevs))
        .collect();
    ensure!(matched.len() == 1, "Exactly one direct policy required");
    let source = policy_path(s(matched[0], "id")?)?;
    if let Some((expected_path, expected_hash)) = expected {
        ensure!(
            source == expected_path,
            "Selected policy is not attached to capture virtual"
        );
        crate::guided::check_export(&prod, &source, expected_hash)?;
    }
    let policy = prod.get(&source)?;
    ensure!(
        policy["virtualServers"]
            .as_array()
            .is_some_and(|a| a.contains(&json!(sourcevs)))
            && policy["manualVirtualServers"]
                .as_array()
                .is_none_or(|a| a.is_empty())
            && policy["active"] == true
            && policy["isModified"] == false
            && policy["parentPolicyReference"].is_null()
            && policy["type"] != "parent",
        "Source policy is not a stable direct baseline"
    );
    let ver = version(&prod)?;
    ensure!(ver == version(&dest)?, "Software mismatch");
    let sig = signatures(&prod)?;
    ensure!(sig == signatures(&dest)?, "Signature mismatch");
    ensure!(
        !dest
            .get(&format!("/mgmt/tm/ltm/virtual/{}", object_ref(target)?))?
            .is_null(),
        "Sandbox virtual absent"
    );
    let destlist = dest.list(BASE)?;
    let attached_before: Vec<_> = destlist["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| attached(p, target))
        .collect();
    let old = cfg["ingestion"]["baseline"]["policy_path"].as_str();
    if !attached_before.is_empty() {
        ensure!(
            attached_before.len() == 1
                && Some(policy_path(s(attached_before[0], "id")?)?.as_str()) == old
                && attached_before[0]["virtualServers"] == json!([target]),
            "Unmanaged/shared sandbox policy"
        );
    }
    let fields = cfg["ingestion"]["snapshot_fields"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Fields required"))?;
    let edits = cfg["ingestion"]["editable_fields"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Edit scope required"))?;
    ensure!(
        !fields.is_empty()
            && edits.iter().all(|v| fields.contains(v))
            && fields
                .iter()
                .all(|k| k.as_str().is_some_and(|k| !policy[k].is_null())),
        "Invalid scope"
    );
    let xml = export(&prod, &source)?;
    let digest_xml = xml_digest(xml.as_str().unwrap(), &full(&policy))?;
    let mut vault = Vault::new(8 * 1024 * 1024)?;
    vault.put("xml", &xml)?;
    drop(xml);
    ensure!(prod.get(&source)?.0 == policy.0, "Source drift");
    let name = format!(
        "/Common/ir_ingest_{}_{}",
        &s(&cfg["production"], "owner_id")?[..8],
        id()
    );
    let marker_path = s(&cfg["sandbox"], "recovery_marker")?;
    marker(
        marker_path,
        &json!({"operation":"policy-ingestion","policy_name":name,"sandbox_virtual":target,"prior_policy":old}),
    )?;
    let xml = vault.get("xml")?;
    let body = Secret(json!({"fullPath":name,"file":xml.0}));
    dest.task("import-policy", &body)?;
    drop(body);
    drop(xml);
    vault.purge();
    let all = dest.list(BASE)?;
    let found: Vec<_> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| full(p) == name)
        .collect();
    ensure!(found.len() == 1, "Imported identity ambiguous");
    let newpath = policy_path(s(found[0], "id")?)?;
    let new = dest.get(&newpath)?;
    ensure!(
        ["virtualServers", "manualVirtualServers"]
            .iter()
            .all(|k| new[k].as_array().is_none_or(|a| a.is_empty())),
        "Unexpected policy association"
    );
    for k in fields {
        let k = k.as_str().unwrap();
        ensure!(new[k] == policy[k], "Imported fields differ");
    }
    let roundtrip = export(&dest, &newpath)?;
    ensure!(
        xml_digest(roundtrip.as_str().unwrap(), &name)? == digest_xml,
        "XML roundtrip differs"
    );
    drop(roundtrip);
    ensure!(
        signatures(&dest)? == sig && signatures(&prod)? == sig && prod.get(&source)?.0 == policy.0,
        "Dependency drift"
    );
    let now = dest.list(BASE)?;
    let nowids: Vec<_> = now["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| attached(p, target))
        .map(|p| p["id"].clone())
        .collect();
    ensure!(
        nowids
            == attached_before
                .iter()
                .map(|p| p["id"].clone())
                .collect::<Vec<_>>(),
        "Association drift"
    );
    if let Some(old) = old.filter(|_| !attached_before.is_empty()) {
        dest.call("PATCH", old, Some(&json!({"virtualServers":[]})))?;
    }
    dest.call("PATCH", &newpath, Some(&json!({"virtualServers":[target]})))?;
    dest.apply(&newpath)?;
    let got = dest.get(&newpath)?;
    ensure!(
        got["active"] == true && got["virtualServers"] == json!([target]),
        "Policy activation readback failed"
    );
    for k in fields {
        let k = k.as_str().unwrap();
        ensure!(got[k] == policy[k], "Applied field mismatch");
    }
    let mut cfg = cfg.clone();
    cfg["sandbox"]["management"]["snapshot_fields"] = json!({newpath.clone():fields});
    cfg["sandbox"]["management"]["editable_fields"] = json!({newpath.clone():edits});
    cfg["sandbox"]["management"]["apply_policy_paths"] = json!([newpath]);
    cfg["ingestion"]["baseline"] = json!({"policy_path":newpath,"policy_name":name,"source_policy":source,"source_virtual":sourcevs,"source_revision":digest(&policy),"sandbox_virtual":target,"export_digest":digest_xml,"signature_digest":sig,"software":ver});
    save_config(path, &cfg)?;
    std::fs::remove_file(marker_path)?;
    Ok(cfg)
}
pub fn verify(cfg: &Value) -> Result<()> {
    let b = &cfg["ingestion"]["baseline"];
    let prod = Management::new(&cfg["production"]["management"])?;
    let dest = Management::new(&cfg["sandbox"]["management"])?;
    ensure!(
        digest(&*prod.get(s(b, "source_policy")?)?) == s(b, "source_revision")?,
        "Production policy changed; ingest again"
    );
    let got = dest.get(s(b, "policy_path")?)?;
    ensure!(
        got["active"] == true && got["virtualServers"] == json!([b["sandbox_virtual"]]),
        "Sandbox baseline association changed"
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn xml_name_only() {
        assert_eq!(
            xml_digest("<policy name=\"a\"><name>a</name><x>yes</x></policy>", "a").unwrap(),
            xml_digest(
                "<policy name=\"b\">\n<name>b</name><x>yes</x></policy>",
                "b"
            )
            .unwrap()
        );
    }
    #[test]
    fn xml_security_difference() {
        assert_ne!(
            xml_digest("<policy><x>yes</x></policy>", "a").unwrap(),
            xml_digest("<policy><x>no</x></policy>", "a").unwrap()
        );
    }
    #[test]
    fn xml_entities_rejected() {
        assert!(xml_digest("<!DOCTYPE x><policy/>", "a").is_err());
    }
}
