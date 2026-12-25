//! Rehearse the complete access graph on a supplemental module inventory.
//! The paired VE receipts cover merge acceptance. They cannot establish
//! enforcement or recovery on this inventory.
use super::{combined, empty_policy_service, list, new_name, stock_web_bridge, val, Service};
use crate::{dns, firewall, Db, Obj, Set, Tok};

type Release = Option<[u32; 4]>;

fn nominal(o: &Obj) -> bool {
    matches!(o.fields.get("<body>").map(|f| f.args.as_slice()),Some([k,v])
        if k.word=="level" && v.word=="nominal" && k.group.is_none() && v.group.is_none())
}

fn enforced(v: &Obj, policy: &Obj, state: &Db, release: Release) -> Option<()> {
    if val(v, "fw-enforced-policy")? != policy.name
        || !firewall::attachment(v, &policy.name, state, release)
        || policy.line >= v.line
    {
        return None;
    }
    let [rules, body] = policy.fields.get("<body>")?.args.as_slice() else {
        return None;
    };
    let [allow, tcp, drop, udp] = body.group.as_deref()? else {
        return None;
    };
    let rule = |t: &Tok, action: &str, protocol: &str| {
        matches!(t.group.as_deref(), Some([a,b,c,d])
            if [a.word,b.word,c.word,d.word]==["action",action,"ip-protocol",protocol]
            && [a,b,c,d].iter().all(|x| x.group.is_none()))
    };
    (rules.word == "rules"
        && allow.word == "qa_allow"
        && drop.word == "qa_drop"
        && rule(tcp, "accept", "tcp")
        && rule(udp, "drop", "udp"))
    .then_some(())
}

fn publication(v: &Obj, pool: &Obj, wide: &Obj, release: Release) -> Option<()> {
    let vip = val(v, "destination")?
        .strip_prefix("/Common/")?
        .strip_suffix(":443")?;
    let [ttl, seconds, mode, method, key, ip] = pool.fields.get("<body>")?.args.as_slice() else {
        return None;
    };
    let [pools, entries] = wide.fields.get("<body>")?.args.as_slice() else {
        return None;
    };
    let [target, options] = entries.group.as_deref()? else {
        return None;
    };
    (dns::recovery_rank(pool, release) == Some(1)
        && dns::recovery_rank(wide, release) == Some(2)
        && pool.line < wide.line
        && wide.line < v.line
        && [
            ttl.word,
            seconds.word,
            mode.word,
            method.word,
            key.word,
            ip.word,
        ] == [
            "ttl",
            "30",
            "load-balancing-mode",
            "fallback-ip",
            "fallback-ip",
            vip,
        ]
        && pools.word == "pools"
        && target.word == pool.name
        && options.group.as_deref() == Some(&[]))
    .then_some(())
}

pub(crate) fn supplemental(base: &Db, state: &Db, release: Release) -> Option<Service> {
    if release != Some([17, 5, 1, 6])
        || !(4..=6).contains(&base.len())
        || !(12..=19).contains(&state.len())
    {
        return None;
    }
    let afm = base.contains_key("sys provision afm");
    let gtm = base.contains_key("sys provision gtm");
    let asm = base.contains_key("sys provision asm");
    if !(afm || gtm)
        || base.len() != 3 + usize::from(afm) + usize::from(gtm) + usize::from(asm)
        || !base.contains_key("sys provision ltm")
        || !base.contains_key("sys provision apm")
    {
        return None;
    }
    for (key, o) in base {
        if o.source != "baseline"
            || o.repeated
            || state.get(key)?.source != "baseline"
            || (key != "sys global-settings" && !nominal(o))
        {
            return None;
        }
    }
    let [host, value] = base
        .get("sys global-settings")?
        .fields
        .get("<body>")?
        .args
        .as_slice()
    else {
        return None;
    };
    if host.word != "hostname"
        || value.word != "lab.example.invalid"
        || host.group.is_some()
        || value.group.is_some()
    {
        return None;
    }
    let mut budget = 512;
    let mut names = Set::new();
    let mut kinds = Set::new();
    for o in state.values() {
        for field in o.fields.values() {
            combined::bounded(&field.args, &mut budget)?;
        }
        if o.source == "baseline" {
            continue;
        }
        if o.source != "candidate"
            || o.repeated
            || o.duplicate_scalar.is_some()
            || (!kinds.insert(o.kind.as_str()) && o.kind != "ltm node")
        {
            return None;
        }
        match o.kind.as_str() {
            "gtm wideip a" => {
                if !gtm {
                    return None;
                }
            }
            "gtm pool a" if !gtm => return None,
            "security firewall policy" if !afm => return None,
            "gtm pool a"
            | "security firewall policy"
            | "ltm virtual"
            | "ltm pool"
            | "ltm node"
            | "net vlan"
            | "ltm profile server-ssl"
            | "apm policy access-policy"
            | "apm profile access"
            | "asm policy"
            | "ltm policy" => {
                if !names.insert(new_name(o, release)?) {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let find = |kind: &str| state.iter().find(|(_, o)| o.kind == kind);
    let (listener, v) = find("ltm virtual")?;
    let profiles = list(v, "profiles")?;
    let web = profiles.iter().any(|t| t.word == "/Common/websecurity");
    let waf = kinds.contains("asm policy");
    if web && !asm
        || waf && !web
        || waf != kinds.contains("ltm policy")
        || !kinds.contains("ltm profile server-ssl")
        || (!web && !v.fields.contains_key("persist"))
        || (web && !waf && v.fields.contains_key("persist"))
    {
        return None;
    }
    let mut view = state.clone();
    if afm {
        let (key, policy) = find("security firewall policy")?;
        enforced(v, policy, state, release)?;
        view.remove(key)?;
        view.remove("sys provision afm")?;
        view.get_mut(listener)?
            .fields
            .remove("fw-enforced-policy")?;
    } else if v.fields.contains_key("fw-enforced-policy") {
        return None;
    }
    if gtm {
        let (pk, pool) = find("gtm pool a")?;
        let (wk, wide) = find("gtm wideip a")?;
        publication(v, pool, wide, release)?;
        view.remove(pk)?;
        view.remove(wk)?;
        view.remove("sys provision gtm")?;
    }
    // This view is for checking the established, smaller access service.
    // Every original object remains in the dependency map and undo journal.
    if waf {
        if combined::service(&view, release)?.hazard.is_some() {
            return None;
        }
    } else {
        if asm {
            view.remove("sys provision asm")?;
        }
        if web {
            stock_web_bridge(&view, release)?;
        } else {
            empty_policy_service(&view, release, false)?;
        }
    }
    let reason=match (afm,gtm) {
        (true,true)=>"Check firewall enforcement and DNS fallback to the listener under traffic. Modeled removal does not verify DNS answers or availability.",
        (true,false)=>"Verify the firewall attachment and packet handling under traffic. Modeled removal does not verify enforcement or availability.",
        _=>"Verify Wide IP answers and fallback to the listener under traffic. Modeled removal does not verify DNS behavior or availability.",
    };
    Some(Service {
        hazard: Some(("ACCESS_DEPENDENCIES", reason)),
    })
}
