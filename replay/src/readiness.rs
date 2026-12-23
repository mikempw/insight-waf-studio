//! Device checks, including a fresh policy export. No URLs, thresholds, rule pins or exemptions from Studio.
use crate::{
    device::Device, engine::App, guided, ingestion, net::Management, secure::Vault, util::*,
};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{
    fs,
    time::{Duration, Instant},
};

const MIB: u64 = 1024 * 1024;
const CASE: u64 = 256 * 1024;
const BASE: &str = "/mgmt/tm/asm/policies";
fn number(v: &Value, k: &str, min: u64, max: u64) -> Result<u64> {
    v[k].as_u64()
        .filter(|n| (min..=max).contains(n))
        .context("Missing or invalid limit")
}
fn stat(v: &Value, k: &str) -> Result<u64> {
    number(&v[k], "value", 0, u64::MAX)
}
pub(crate) fn rows<'a>(data: &'a Value, key: &str) -> Result<Vec<&'a Value>> {
    fn walk<'a>(v: &'a Value, key: &str, found: &mut Vec<&'a Value>) {
        if let Some(entries) = v["entries"].as_object() {
            if entries.contains_key(key) {
                found.push(&v["entries"])
            }
            for entry in entries.values() {
                if !entry["nestedStats"].is_null() {
                    walk(&entry["nestedStats"], key, found)
                }
            }
        }
    }
    let mut found = vec![];
    walk(data, key, &mut found);
    ensure!(
        !found.is_empty() && data["nextLink"].is_null(),
        "Missing statistics"
    );
    Ok(found)
}
pub(crate) fn status(api: &Management, path: &str) -> Result<Value> {
    let data = api.get(path)?;
    let entries = rows(&data, "status")?;
    ensure!(entries.len() == 1, "Ambiguous status");
    Ok(entries[0].clone())
}
pub(crate) fn ha(api: &Management) -> Result<()> {
    let fail = status(api, "/mgmt/tm/cm/failover-status")?;
    let sync = status(api, "/mgmt/tm/cm/sync-status")?;
    // No writes on a clustered device until peer ownership and propagation can be proved.
    ensure!(
        fail["status"]["description"] == "ACTIVE"
            && fail["color"]["description"] == "green"
            && sync["status"]["description"] == "Standalone"
            && sync["mode"]["description"] == "standalone",
        "Standalone active device required"
    );
    let groups = api.list("/mgmt/tm/cm/device-group")?;
    for group in groups["items"].as_array().unwrap() {
        ensure!(
            group["type"] == "sync-only"
                && matches!(group["autoSync"].as_str(), Some("disabled" | "none")),
            "Sync risk"
        );
    }
    Ok(())
}
pub(crate) fn load(api: &Management) -> Result<(u64, u64)> {
    let mut cpu = 0;
    for r in rows(&*api.get("/mgmt/tm/sys/host-info")?, "oneMinAvgSystem")? {
        cpu = cpu.max(
            stat(r, "oneMinAvgSystem")?
                .checked_add(stat(r, "oneMinAvgUser")?)
                .context("CPU")?,
        );
    }
    for r in rows(&*api.get("/mgmt/tm/sys/tmm-info")?, "oneMinAvgUsageRatio")? {
        cpu = cpu.max(stat(r, "oneMinAvgUsageRatio")?);
        if r.get("fiveSecAvgUsageRatio").is_some() {
            cpu = cpu.max(stat(r, "fiveSecAvgUsageRatio")?);
        }
    }
    let mut memory = 0;
    for r in rows(&*api.get("/mgmt/tm/sys/memory")?, "memoryTotal")? {
        for (a, b) in [
            ("memoryUsed", "memoryTotal"),
            ("tmmMemoryUsed", "tmmMemoryTotal"),
        ] {
            let (used, total) = (stat(r, a)?, stat(r, b)?);
            ensure!(total > 0 && used <= total, "Invalid memory");
            memory = memory.max((used as u128 * 100).div_ceil(total as u128) as u64);
        }
    }
    ensure!(cpu <= 100, "Invalid CPU");
    Ok((cpu, memory))
}
pub(crate) fn below(c: &Value, (cpu, mem): (u64, u64)) -> bool {
    let a = &c["safety"];
    number(a, "max_cpu_pct", 1, 95).is_ok_and(|cap| cpu < cap)
        && number(a, "max_memory_pct", 1, 95).is_ok_and(|cap| mem < cap)
}
fn controller(c: &Value) -> Result<()> {
    let limit = number(c, "max_bytes", 65536, 64 * MIB)?;
    ensure!(
        fs::read_to_string("/proc/swaps")?.lines().count() == 1,
        "Swap"
    );
    let mem = fs::read_to_string("/proc/meminfo")?;
    let mut free = mem
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))
        .and_then(|l| l.split_whitespace().next())
        .context("Memory")?
        .parse::<u64>()?
        .saturating_mul(1024);
    if std::path::Path::new("/sys/fs/cgroup/memory.max").try_exists()? {
        let max = fs::read_to_string("/sys/fs/cgroup/memory.max")?;
        if max.trim() != "max" {
            free = free.min(
                max.trim().parse::<u64>()?.saturating_sub(
                    fs::read_to_string("/sys/fs/cgroup/memory.current")?
                        .trim()
                        .parse()?,
                ),
            );
        }
    }
    ensure!(free >= 2 * limit + 128 * MIB, "Insufficient headroom");
    Vault::new(limit as usize)?.purge();
    Ok(())
}
fn rule_names(v: &Value) -> Result<&[Value]> {
    match v.get("rules") {
        None => Ok(&[]),
        Some(list) => Ok(list.as_array().context("Invalid rules")?),
    }
}
fn pins(api: &Management, vs: &Value, pinned: &Value, source: bool) -> Result<()> {
    let map = pinned.as_object().context("Rule pins")?;
    let rules = rule_names(vs)?;
    ensure!(
        rules.len() == map.len() && (source || !rules.is_empty()),
        "Unreviewed rule list"
    );
    let mut seen = std::collections::HashSet::new();
    for name in rules {
        let name = name.as_str().context("Rule name")?;
        let obj = api.get(&format!("/mgmt/tm/ltm/rule/{}", object_ref(name)?))?;
        let code = s(&obj, "apiAnonymous")?;
        ensure!(
            !code.is_empty() && seen.insert(name) && pinned[name] == hash(code.as_bytes()),
            "Rule drift"
        );
        if source {
            let lower = code.to_ascii_lowercase();
            ensure!(
                ![
                    "http::collect",
                    "http::release",
                    "tcp::collect",
                    "tcp::release",
                    "http::payload"
                ]
                .iter()
                .any(|cmd| lower.contains(cmd)),
                "Incompatible collector"
            );
        }
    }
    Ok(())
}
pub fn source_rules(src: &Device, c: &Value) -> Result<String> {
    let vs = src.api.get(&src.vpath()?)?;
    ensure!(vs.is_object() && vs["disabled"] != true, "Missing virtual");
    pins(&src.api, &vs, &c["safety"]["source_rules"], true)?;
    Ok(digest(&json!([
        vs["destination"],
        vs["pool"],
        vs["rules"],
        vs["generation"]
    ])))
}
fn privacy(c: &Value, route: &str) -> Result<()> {
    ensure!(
        c["safety"]["public_routes"]
            .as_array()
            .is_some_and(|a| a.contains(&json!(route))),
        "Not privacy reviewed"
    );
    let (_, path) = route.split_once('|').context("Route")?;
    let lower = path.to_ascii_lowercase();
    ensure!(
        !lower.contains(['%', '?', '#', '\\'])
            && !lower.contains("//")
            && !lower.split('/').any(|p| matches!(p, "." | ".."))
            && ![
                "auth",
                "login",
                "logout",
                "password",
                "passwd",
                "session",
                "token",
                "credential",
                "payment",
                "checkout",
                "secret",
                "account",
                "private",
                "admin",
                "billing",
                "card",
                "reset",
                "signin",
                "signup",
                "sso",
                "oauth",
                "mfa"
            ]
            .iter()
            .any(|p| lower.contains(p)),
        "Sensitive route"
    );
    Ok(())
}
pub(crate) fn reviewed(c: &Value) -> bool {
    let a = &c["safety"];
    a["egress_reviewed"] == true
        && a["cleanup_rehearsed"] == true
        && a["review_until_epoch"]
            .as_u64()
            .is_some_and(|t| t > epoch() + 900 && t <= epoch() + 30 * 86400)
}
fn source_policy(api: &Management, c: &Value, b: &Value) -> Result<String> {
    let vs = s(&c["production"], "virtual")?;
    let all = api.list(BASE)?;
    let matches: Vec<_> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| ingestion::attached(p, vs))
        .collect();
    ensure!(
        matches.len() == 1 && matches[0]["id"] == b["source_id"],
        "Policy attachment changed"
    );
    let path = ingestion::policy_path(s(b, "source_id")?)?;
    let p = api.get(&path)?;
    ensure!(
        p["active"] == true
            && p["isModified"] == false
            && p["type"] != "parent"
            && p["parentPolicyReference"].is_null()
            && p["virtualServers"]
                .as_array()
                .is_some_and(|a| a.contains(&json!(vs)))
            && (p["manualVirtualServers"].is_null() || p["manualVirtualServers"] == json!([])),
        "Policy not stable"
    );
    Ok(digest(&p))
}
pub(crate) fn inventory(api: &Management, c: &Value) -> Result<()> {
    let name = s(&c["ingestion"], "sandbox_virtual")?;
    let list = api.list(BASE)?;
    let mut found = false;
    for p in list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| ingestion::attached(p, name))
    {
        ensure!(
            !found
                && p["virtualServers"] == json!([name])
                && p["active"] == true
                && p["isModified"] == false
                && ingestion::policy_path(s(p, "id")?)?
                    == c["ingestion"]["baseline"]["policy_path"]
                && ingestion::full(p) == c["ingestion"]["baseline"]["policy_name"],
            "Unmanaged VE association"
        );
        found = true;
    }
    ensure!(
        found == c["ingestion"]["baseline"].is_object(),
        "Missing baseline"
    );
    Ok(())
}
pub fn isolation(c: &Value, api: &Management) -> Result<()> {
    if crate::provision::enabled(c) {
        crate::provision::verify(c, api)?;
    }
    isolation_checks(c, api)
}
pub(crate) fn isolation_checks(c: &Value, api: &Management) -> Result<()> {
    let a = &c["safety"];
    let name = object_ref(s(&c["ingestion"], "sandbox_virtual")?)?;
    let path = format!("/mgmt/tm/ltm/virtual/{name}");
    let v = api.get(&path)?;
    let target = &c["sandbox"]["target"];
    let ip = s(target, "ip")?;
    let port = number(target, "port", 1, 65535)?;
    let pool = s(a, "sandbox_pool")?;
    let addr = format!("{ip}:{port}");
    ensure!(
        v["disabled"] != true
            && v["pool"] == pool
            && s(&v, "destination")?.rsplit('/').next() == Some(addr.as_str())
            && ip != c["production"]["management"]["target"]["ip"]
            && c["production"]["management"]["target"]["ip"]
                != c["sandbox"]["management"]["target"]["ip"],
        "VE destination mismatch"
    );
    ensure!(
        target["scheme"] == "https"
            && !s(target, "cert_file")?.is_empty()
            && !s(target, "key_file")?.is_empty(),
        "Worker mTLS"
    );
    let source = Management::new(&c["production"]["management"])?;
    let source_vs = source.get(&format!(
        "/mgmt/tm/ltm/virtual/{}",
        object_ref(s(&c["production"], "virtual")?)?
    ))?;
    ensure!(
        s(&source_vs, "destination")?.rsplit('/').next() != Some(addr.as_str()),
        "Source destination"
    );
    if crate::provision::enabled(c) {
        pins(api, &v, &crate::provision::rule_pins(c)?, false)?;
    } else {
        pins(api, &v, &a["sandbox_rules"], false)?;
    }
    // Reject alternate LTM forwarding paths. Only ASM-only policies may accompany
    // the explicitly pinned evidence rules and default simulator pool.
    let policies = api.list(&format!("{path}/policies"))?;
    for p in policies["items"].as_array().unwrap() {
        let id = object_ref(s(p, "fullPath")?)?;
        let policy = api.get(&format!("/mgmt/tm/ltm/policy/{id}"))?;
        ensure!(
            policy["controls"] == json!(["asm"]),
            "Unexpected LTM policy"
        );
    }
    let profiles = api.list(&format!("{path}/profiles"))?;
    for (key, side, kind, field, want) in [
        (
            "client_ssl",
            "clientside",
            "client-ssl",
            "peerCertMode",
            "require",
        ),
        (
            "server_ssl",
            "serverside",
            "server-ssl",
            "peerCertMode",
            "require",
        ),
    ] {
        let profile = s(a, key)?;
        ensure!(
            profiles["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["fullPath"] == profile && p["context"] == side),
            "Missing TLS profile"
        );
        let tls = api.get(&format!(
            "/mgmt/tm/ltm/profile/{kind}/{}",
            object_ref(profile)?
        ))?;
        ensure!(
            tls[field] == want && !matches!(s(&tls, "caFile")?, "" | "none"),
            "TLS verification required"
        );
    }
    let members = api.list(&format!("/mgmt/tm/ltm/pool/{}/members", object_ref(pool)?))?;
    let backend = s(a, "sandbox_backend")?;
    let port = c["simulators"]
        .as_array()
        .context("Simulator")?
        .iter()
        .find(|v| v["backend"] == backend)
        .context("Unknown simulator")?;
    let simulator = s(c, "bind_ip")?;
    ensure!(
        simulator
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| !ip.is_unspecified())
            && c["production"]["collector_ip"] == simulator
            && c["production"]["collector_port"] == c["collector_port"],
        "Collector target"
    );
    let expected = number(port, "port", 1, 65535)?.to_string();
    let items = members["items"].as_array().unwrap();
    ensure!(
        !items.is_empty()
            && items.iter().all(|m| m["address"] == simulator
                && m["name"]
                    .as_str()
                    .and_then(|n| n.rsplit_once(':'))
                    .is_some_and(|(_, p)| p == expected)),
        "Non-simulator pool member"
    );
    Ok(())
}
fn counter(src: &Device) -> Result<(String, u64)> {
    let data = src.api.get(&format!("{}/stats", src.vpath()?))?;
    for key in ["totRequests", "clientside.totConns"] {
        if let Ok(values) = rows(&data, key) {
            ensure!(values.len() == 1, "Ambiguous rate");
            return Ok((key.into(), stat(values[0], key)?));
        }
    }
    anyhow::bail!("Missing throughput counter")
}
// Thousandths of a percent avoid rounding a safe low rate up to 1% on busy VIPs.
pub(crate) fn sample_units(value: &Value, ceiling: u64) -> Result<u64> {
    let rate = value.as_f64().context("Sample rate")?;
    let units = rate * 1000.0;
    ensure!(
        (0.001..=ceiling as f64).contains(&rate) && (units - units.round()).abs() < 1e-7,
        "Invalid sample precision"
    );
    Ok(units.round() as u64)
}
fn budget(c: &Value, b: &Value, rps: u64, connections: bool) -> Result<Value> {
    let a = &c["safety"];
    let peak = number(a, "peak_rps", 1, 100_000_000)?.max(rps);
    let mbps = number(a, "max_export_mbps", 1, 10000)?;
    // Allow 256 KiB per bounded HSL frame including encoding and transport margin.
    let cap = (mbps * 1_000_000 / (8 * CASE)).min(20);
    let records = (number(c, "max_bytes", 65536, 64 * MIB)? * 3 / 4).saturating_sub(65536) / CASE;
    let sample = sample_units(
        &b["sample_percent"],
        number(&c["production"], "sample_percent", 1, 100)?,
    )?;
    let seconds = number(b, "capture_seconds", 5, 300)?;
    let count = number(b, "max_records", 1, 2000)?;
    let rate = (peak * sample).div_ceil(100000);
    let recommended = (cap * 100000 / peak).min(sample);
    let target = (peak * recommended).div_ceil(100000).max(1);
    let duration = count.min(records).div_ceil(target).clamp(5, seconds);
    Ok(
        json!({"rps":rps,"connections":connections,"peak":peak,"kbps":rate*CASE*8/1000,
        "cap":cap,"mbps":mbps,"records":records,"seconds":duration,"sample":recommended as f64/1000.0,
        "limit":count.min(records).min(target*duration),"safe":cap>0&&rate<=cap&&count<=records}),
    )
}

fn measured(src: &Device, c: &Value, b: &Value) -> Result<Value> {
    let (key, first) = counter(src)?;
    let t = Instant::now();
    std::thread::sleep(Duration::from_secs(1));
    let (next, last) = counter(src)?;
    let ms = t.elapsed().as_millis() as u64;
    ensure!(
        key == next && last >= first && ms <= 5000,
        "Unreliable throughput"
    );
    let rate = (last - first)
        .checked_mul(1000)
        .context("Rate overflow")?
        .div_ceil(ms);
    ensure!(rate <= 100_000_000, "Invalid rate");
    budget(c, b, rate, key == "clientside.totConns")
}
pub fn journal(c: &Value) -> Result<String> {
    Ok(format!("{}.source", s(&c["sandbox"], "recovery_marker")?))
}
pub(crate) fn writable(c: &Value) -> Result<()> {
    let path = journal(c)?;
    ensure!(
        !std::path::Path::new(&path).try_exists()?
            && !std::path::Path::new(s(&c["sandbox"], "recovery_marker")?).try_exists()?,
        "Unresolved recovery"
    );
    let probe = format!("{path}.{}", id());
    marker(&probe, &json!({"probe":true}))?;
    fs::remove_file(probe)?;
    Ok(())
}
fn journal_scope(c: &Value) -> String {
    let p = &c["production"];
    if !p["pair"].is_null() {
        return digest(&json!([
            p["owner_id"],
            p["management"]["target"],
            p["virtual"],
            p["pair"]
        ]));
    }
    digest(&json!([
        p["owner_id"],
        p["management"]["target"],
        p["virtual"]
    ]))
}
pub fn record(c: &Value, plan: &Value) -> Result<()> {
    marker(
        &journal(c)?,
        &json!({"scope":journal_scope(c),"sid":plan["sid"],"deadline":plan["deadline"]}),
    )
}
pub fn finish(c: &Value, sid: &str) -> Result<()> {
    let path = journal(c)?;
    let v: Value = serde_json::from_slice(&fs::read(&path)?)?;
    ensure!(
        v["scope"] == journal_scope(c) && v["sid"] == sid,
        "Journal mismatch"
    );
    fs::remove_file(&path)?;
    fs::File::open(
        std::path::Path::new(&path)
            .parent()
            .context("Missing directory")?,
    )?
    .sync_all()?;
    Ok(())
}
pub fn recover(c: &Value) -> Result<()> {
    let path = journal(c)?;
    if !std::path::Path::new(&path).try_exists()? {
        return Ok(());
    }
    let v: Value = serde_json::from_slice(&fs::read(&path)?)?;
    ensure!(v["scope"] == journal_scope(c), "Recovery scope changed");
    let sid = s(&v, "sid")?;
    let deadline = v["deadline"].as_u64().context("Deadline")?;
    let plan = crate::device::plan(&c["production"], sid, deadline)?;
    let src = Device::new(&c["production"])?;
    crate::pair::check(&src, false, Some(&plan))?;
    src.cleanup(&plan)?;
    finish(c, sid)
}
pub fn inspect(c: &Value, b: &Value) -> Result<Value> {
    let scope = guided::scope(c);
    ensure!(
        !scope.is_null()
            && scope["scope"] == b["scope"]
            && scope["routes"]
                .as_array()
                .context("Routes")?
                .contains(&b["route"]),
        "Scope"
    );
    let src = Device::new(&c["production"])?;
    let ve = Management::new(&c["sandbox"]["management"])?;
    let mut checks = json!({});
    checks["privacy"] = json!(privacy(c, s(b, "route")?).is_ok());
    checks["review"] = json!(reviewed(c));
    checks["controller"] = json!(controller(c).is_ok());
    checks["recovery"] =
        json!(writable(c).is_ok() && src.inspect_owned().is_ok_and(|o| o.is_empty()));
    checks["network"] = json!(src.network().is_ok());
    let rules = source_rules(&src, c).ok();
    checks["rules"] = json!(rules.is_some());
    let topology = crate::pair::check(&src, true, None).ok();
    checks["ha"] = json!(topology.is_some() && ha(&ve).is_ok());
    let policy = source_policy(&src.api, c, b).ok();
    let matches_export = (|| -> Result<()> {
        let path = ingestion::policy_path(s(b, "source_id")?)?;
        guided::check_export(&src.api, &path, s(b, "original")?)
    })();
    checks["policy"] =
        json!(policy.is_some() && matches_export.is_ok() && inventory(&ve, c).is_ok());
    checks["isolation"] = json!(isolation(c, &ve).is_ok());
    let version = ingestion::version(&src.api).ok();
    let signatures = ingestion::signatures(&src.api).ok();
    checks["parity"] = json!(
        version.is_some()
            && version == ingestion::version(&ve).ok()
            && signatures.is_some()
            && signatures == ingestion::signatures(&ve).ok()
    );
    let source = load(&src.api).ok();
    let sandbox = load(&ve).ok();
    checks["load"] =
        json!(source.is_some_and(|l| below(c, l)) && sandbox.is_some_and(|l| below(c, l)));
    let estimate = measured(&src, c, b).ok();
    checks["capacity"] = json!(estimate.as_ref().is_some_and(|e| e["safe"] == true));
    let ok = checks.as_object().unwrap().values().all(|v| v == true);
    let fingerprint = digest(&json!([
        scope["scope"],
        rules,
        topology,
        policy,
        version,
        signatures,
        b["original"],
        b["candidate_hash"],
        b["route"],
        b["capture_seconds"],
        b["max_records"],
        b["sample_percent"]
    ]));
    Ok(
        json!({"ok":ok,"software":version,"topology":topology,"checks":checks,"fingerprint":fingerprint,"rules":rules,"policy":policy,
        "estimate":estimate,"source":source,"sandbox":sandbox,"cpu":c["safety"]["max_cpu_pct"],"memory":c["safety"]["max_memory_pct"]}),
    )
}
pub fn before_attach(c: &Value, meta: &Value) -> Result<()> {
    let src = Device::new(&c["production"])?;
    ensure!(
        reviewed(c)
            && source_rules(&src, c)? == meta["rules"]
            && source_policy(&src.api, c, meta)? == meta["policy"],
        "Source drift"
    );
    if src.cfg["pair"].is_null() {
        ha(&src.api)?;
    }
    ensure!(below(c, load(&src.api)?), "Source overloaded");
    controller(c)?;
    before_replay(c)
}
pub fn before_replay(c: &Value) -> Result<()> {
    let ve = Management::new(&c["sandbox"]["management"])?;
    ensure!(reviewed(c) && below(c, load(&ve)?), "Sandbox overloaded");
    ha(&ve)?;
    isolation(c, &ve)
}
impl App {
    // Separate from the expiry watchdog so stalled management reads cannot delay stop.
    pub fn monitor(self: std::sync::Arc<Self>) {
        use std::sync::atomic::Ordering;
        while !self.shutting.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(2));
            let active = self
                .session
                .lock()
                .unwrap()
                .as_ref()
                .filter(|x| {
                    x.guided.is_object()
                        && !x.cancelled
                        && matches!(x.state.as_str(), "capturing" | "testing")
                })
                .map(|x| (x.id.clone(), x.state.clone(), x.plan.clone()));
            let Some((sid, state, plan)) = active else {
                continue;
            };
            let cfg = self.cfg.lock().unwrap().clone();
            let ok = if state == "testing" {
                before_replay(&cfg).is_ok()
            } else {
                monitor_source(&cfg, &plan).is_ok()
            };
            if !ok {
                let mut lock = self.session.lock().unwrap();
                if let Some(x) = lock.as_mut().filter(|x| x.id == sid && x.state == state) {
                    x.stop_reason = Some("safety_limit".into());
                    x.cancelled = true;
                    x.capture_until = Instant::now();
                }
            }
        }
    }
}
fn monitor_source(c: &Value, plan: &Value) -> Result<()> {
    controller(c)?;
    let src = Device::new(&c["production"])?;
    ensure!(
        below(c, load(&src.api)?) && reviewed(c),
        "Source safety limit"
    );
    crate::pair::check(&src, false, Some(plan)).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        demo, device,
        device_tests::{readiness_fixture, Fake},
        net, server,
    };
    use std::sync::{atomic::Ordering, Arc};
    fn fixture() -> (Value, Fake, Fake, Vec<fs::File>) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (mut c, files) = demo::config(34000).unwrap();
        let tls = net::server(&c["ui_tls"], false).unwrap();
        let src = Fake::new(tls.clone(), c["demo_backend_target"].clone(), true);
        let ve = Fake::new(tls, c["demo_backend_target"].clone(), false);
        c["mode"] = json!("live");
        c["guided_replay"] = json!(true);
        c["production"]["management"] = src.management("INSIGHT_READINESS_TEST_SOURCE");
        c["production"]["management"]["target"]["ip"] = json!("127.0.0.3");
        c["sandbox"]["management"] = ve.management("INSIGHT_READINESS_TEST_VE");
        c["sandbox"]["stateless_reviewed"] = json!(true);
        readiness_fixture(&mut c, &src, &ve);
        (c, src, ve, files)
    }
    fn blank_ve() -> (Value, Fake, Fake, Vec<fs::File>) {
        let (mut c, src, ve, files) = fixture();
        c["sandbox"]["provisioning"]["enabled"] = json!(true);
        c["sandbox"]["target"]["ip"] = json!("127.0.0.4");
        for (fake, ip, name) in [
            (&src, "127.0.0.3", "prod.example.test"),
            (&ve, "127.0.0.2", "sandbox.example.test"),
        ] {
            fake.objects.lock().unwrap().insert("/mgmt/tm/cm/device".into(),json!({"items":[{"selfDevice":"true","hostname":name,"managementIp":ip,"marketingName":"BIG-IP Virtual Edition"}]}));
        }
        {
            let mut o = ve.objects.lock().unwrap();
            o.retain(|path, _| !path.starts_with("/mgmt/tm/ltm/") || path.ends_with("/policies"));
            o.insert(
                "/mgmt/tm/sys/provision/asm".into(),
                json!({"level":"nominal"}),
            );
            o.insert(
                "/mgmt/tm/net/vlan/~Common~replay".into(),
                json!({"fullPath":"/Common/replay"}),
            );
            o.insert(
                "/mgmt/tm/ltm/virtual/~Common~ir6_0123456789ab_encrypt/policies".into(),
                json!({"items":[]}),
            );
            for key in [
                "worker_ca",
                "vip_cert",
                "vip_key",
                "controller_ca",
                "sandbox_cert",
                "sandbox_key",
            ] {
                let kind = if key.ends_with("_key") {
                    "ssl-key"
                } else {
                    "ssl-cert"
                };
                let name = s(&c["sandbox"]["provisioning"], key).unwrap();
                o.insert(
                    format!("/mgmt/tm/sys/file/{kind}/{}", object_ref(name).unwrap()),
                    json!({"fullPath":name}),
                );
            }
        }
        (c, src, ve, files)
    }
    #[test]
    fn managed_ve_creation_and_drift() {
        use crate::provision::*;
        let (c, src, ve, _files) = blank_ve();
        let before = src.objects.lock().unwrap().clone();
        let mut request = preview(&c);
        assert_eq!(request["state"], "create", "{request}");
        assert_eq!(request["objects"].as_array().unwrap().len(), 12);
        request["confirm"] = request["hostname"].clone();
        apply(&c, &request).unwrap();
        assert_eq!(preview(&c)["state"], "ready");
        let snapshot = ve.objects.lock().unwrap().clone();
        assert!(apply(&c, &request).is_err());
        assert_eq!(snapshot, *ve.objects.lock().unwrap());
        let api = Management::new(&c["sandbox"]["management"]).unwrap();
        isolation(&c, &api).unwrap();
        ve.objects
            .lock()
            .unwrap()
            .get_mut("/mgmt/tm/ltm/pool/~Common~isolated_simulator")
            .unwrap()["members"][0]["address"] = json!("192.0.2.90");
        assert!(isolation(&c, &api).is_err());
        assert_eq!(preview(&c)["code"], "conflict");
        assert_eq!(before, *src.objects.lock().unwrap());
        fs::remove_file(format!(
            "{}.ve",
            s(&c["sandbox"], "recovery_marker").unwrap()
        ))
        .unwrap();
    }
    #[test]
    fn managed_ve_rollback_and_collision() {
        use crate::provision::*;
        let (mut c, _src, ve, _files) = blank_ve();
        let before = ve.objects.lock().unwrap().clone();
        let mut request = preview(&c);
        request["confirm"] = request["hostname"].clone();
        ve.fail_restore
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(apply(&c, &request).is_err());
        assert_eq!(before, *ve.objects.lock().unwrap());
        assert_eq!(preview(&c)["state"], "create");
        c["sandbox"]["provisioning"]["hostname"] = json!("foreign.test");
        assert_eq!(preview(&c)["code"], "device");
        c["sandbox"]["provisioning"]["hostname"] = request["hostname"].clone();
        let path = "/mgmt/tm/ltm/pool/~Common~isolated_simulator";
        ve.objects
            .lock()
            .unwrap()
            .insert(path.into(), json!({"description":"foreign"}));
        assert!(apply(&c, &request).is_err());
        assert_eq!(ve.objects.lock().unwrap()[path]["description"], "foreign");
        assert_eq!(preview(&c)["code"], "conflict");
    }
    #[test]
    fn managed_ve_interrupted_setup_and_authenticated_routes() {
        use crate::server::route;
        use std::sync::{atomic::Ordering, Arc};
        let (c, _src, ve, _files) = blank_ve();
        let before = ve.objects.lock().unwrap().clone();
        let app = Arc::new(App::new(c.clone(), Default::default(), "fixture".into()));
        let mut req = net::Request {
            method: "POST".into(),
            path: "/api/ve-preview".into(),
            headers: json!([["Content-Type", "application/json"]]),
            body: zeroize::Zeroizing::new(b"{}".to_vec()),
        };
        assert!(route(&app, &req).is_err());
        req.headers
            .as_array_mut()
            .unwrap()
            .push(json!(["Authorization", "Bearer fixture"]));
        app.busy.store(true, Ordering::SeqCst);
        assert!(route(&app, &req).is_err());
        app.busy.store(false, Ordering::SeqCst);
        let (code, _, bytes) = route(&app, &req).unwrap();
        assert_eq!(code, 200);
        let mut plan: Value = serde_json::from_slice(&bytes).unwrap();
        plan["confirm"] = plan["hostname"].clone();
        req.path = "/api/ve-apply".into();
        req.body = zeroize::Zeroizing::new(serde_json::to_vec(&plan).unwrap());
        assert!(route(&app, &req)
            .unwrap_err()
            .to_string()
            .contains("requires verified rollback"));
        assert!(!app.busy.load(Ordering::SeqCst));
        assert!(app.action("ve-apply", &plan).is_err());
        assert_eq!(before, *ve.objects.lock().unwrap());
        // A forged recovery state cannot use the creation review.
        let mut forged = plan.clone();
        forged["state"] = json!("recover");
        assert!(app.action("ve-apply", &forged).is_err());
        assert_eq!(before, *ve.objects.lock().unwrap());
        // Exercise the provisioning primitive directly against the HTTPS fixture.
        let mut create = crate::provision::preview(&c);
        create["confirm"] = create["hostname"].clone();
        crate::provision::apply(&c, &create).unwrap();
        // Simulate a crash after the final POST, before the atomic ready transition.
        let path = format!("{}.ve", s(&c["sandbox"], "recovery_marker").unwrap());
        let mut log: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        log["ready"] = json!(false);
        save_config(std::path::Path::new(&path), &log).unwrap();
        let mut recovery = app.ve_preview(&c);
        assert_eq!(recovery["state"], "recover");
        recovery["confirm"] = recovery["hostname"].clone();
        let node = "/mgmt/tm/ltm/node/~Common~ir6_0123456789ab_controller";
        let owner = ve.objects.lock().unwrap()[node]["description"].clone();
        ve.objects.lock().unwrap().get_mut(node).unwrap()["description"] = json!("other");
        let foreign = ve.objects.lock().unwrap().clone();
        assert!(app.action("ve-apply", &recovery).is_err());
        assert_eq!(foreign, *ve.objects.lock().unwrap());
        ve.objects.lock().unwrap().get_mut(node).unwrap()["description"] = owner;
        let mut recovery = app.ve_preview(&c);
        recovery["confirm"] = recovery["hostname"].clone();
        app.action("ve-apply", &recovery).unwrap();
        assert_eq!(before, *ve.objects.lock().unwrap());
        assert!(!std::path::Path::new(&path).exists());
    }
    fn request(c: &Value) -> Value {
        json!({"job":id(),"source_id":"source","original":hash(br#"{"policy":{"name":"application_waf","enforcementMode":"blocking"}}"#),"candidate_hash":"a".repeat(64),"route":"shop.example.test|/catalog","max_records":8,"capture_seconds":30,"sample_percent":1,"scope":guided::scope(c)["scope"]})
    }
    #[test]
    fn rates_and_sensitive_paths() {
        let mut c: Value =
            serde_json::from_str(include_str!("../examples/live.config.json")).unwrap();
        let b = json!({"max_records":10,"sample_percent":1,"capture_seconds":30});
        assert!(budget(&c, &b, 10, false).is_err());
        c["safety"]["peak_rps"] = json!(100);
        assert_eq!(budget(&c, &b, 10, false).unwrap()["safe"], true);
        let high = budget(&c, &b, 10500, false).unwrap();
        assert_eq!(high["safe"], false);
        assert_eq!(high["sample"], 0.038);
        let mut small = b.clone();
        small["sample_percent"] = high["sample"].clone();
        assert_eq!(budget(&c, &small, 10500, false).unwrap()["safe"], true);
        small["sample_percent"] = json!(0.0001);
        assert!(budget(&c, &small, 1, false).is_err());
        c["max_bytes"] = json!(65536);
        assert_eq!(budget(&c, &b, 1, true).unwrap()["safe"], false);
        for route in [
            "a.test|/login",
            "a.test|/v1/token",
            "a.test|/a/../b",
            "a.test|/%61dmin",
        ] {
            c["safety"]["public_routes"] = json!([route]);
            assert!(privacy(&c, route).is_err());
        }
        assert!(privacy(&c, "a.test|/catalog").is_err());
    }
    #[test]
    fn blockers_do_not_write_devices() {
        let (mut c, src, ve, _files) = fixture();
        let code = "when HTTP_REQUEST { HTTP::collect 100 }";
        c["safety"]["source_rules"]["/Common/existing"] = json!(hash(code.as_bytes()));
        c["safety"]["cleanup_rehearsed"] = json!(false);
        {
            let mut o = src.objects.lock().unwrap();
            o.get_mut("/mgmt/tm/ltm/rule/~Common~existing").unwrap()["apiAnonymous"] = json!(code);
            o.remove("/mgmt/tm/sys/memory");
            o.insert(
                "/mgmt/tm/cm/device-group".into(),
                json!({"items":[{"autoSync":"enabled","type":"sync-failover"}]}),
            );
        }
        ve.objects
            .lock()
            .unwrap()
            .get_mut("/mgmt/tm/ltm/pool/~Common~isolated_simulator/members")
            .unwrap()["items"][0]["address"] = json!("192.0.2.1");
        let before = src.objects.lock().unwrap().clone();
        let prior = ve.objects.lock().unwrap().clone();
        let mut b = request(&c);
        b["original"] = json!("f".repeat(64));
        let report = inspect(&c, &b).unwrap();
        assert_eq!(report["ok"], false);
        for key in ["rules", "ha", "load", "isolation", "policy", "review"] {
            assert_eq!(report["checks"][key], false, "{report}");
        }
        assert_eq!(*src.objects.lock().unwrap(), before);
        assert_eq!(*ve.objects.lock().unwrap(), prior);
    }
    #[test]
    fn interrupted_capture_requires_original_scope_and_ownership() {
        let (mut c, src, _ve, _files) = fixture();
        let p = device::plan(&c["production"], &id(), epoch() + 30).unwrap();
        let d = Device::new(&c["production"]).unwrap();
        record(&c, &p).unwrap();
        d.setup(&p).unwrap();
        c["production"]["virtual"] = json!("/Common/other");
        assert!(recover(&c).is_err());
        c["production"]["virtual"] = json!("/Common/application");
        let path = format!(
            "/mgmt/tm/ltm/rule/{}",
            object_ref(s(&p, "rule").unwrap()).unwrap()
        );
        src.objects.lock().unwrap().get_mut(&path).unwrap()["description"] = json!("foreign");
        assert!(recover(&c).is_err());
        assert!(std::path::Path::new(&journal(&c).unwrap()).exists());
        src.objects.lock().unwrap().get_mut(&path).unwrap()["description"] = p["marker"].clone();
        recover(&c).unwrap();
        assert!(!std::path::Path::new(&journal(&c).unwrap()).exists());
        assert!(d.inspect_owned().unwrap().is_empty());
        assert_eq!(
            src.objects.lock().unwrap()["/mgmt/tm/ltm/virtual/~Common~application"]["rules"],
            json!(["/Common/existing"])
        );
    }
    #[test]
    fn manual_pair_requires_both_peers_and_never_follows_failover() {
        let (mut c, src, _ve, _files) = fixture();
        let peer = Fake::new(
            net::server(&c["ui_tls"], false).unwrap(),
            c["demo_backend_target"].clone(),
            true,
        );
        let mut reader = peer.management("INSIGHT_TEST_PEER_TOKEN");
        reader["target"]["tls_name"] = json!("localhost");
        let pc = &mut c["production"];
        pc["pair"] = json!({"active":"east","standby":"west","group":"/Common/lab","traffic_group":"/Common/tg",
           "address":"192.0.2.80","exclusive_window":true,"peer":reader});
        pc["guided"] = json!(true);
        pc["guided_rate"] = json!(1);
        let group = "/mgmt/tm/cm/device-group";
        let sync = "/mgmt/tm/cm/sync-status";
        let fail = "/mgmt/tm/cm/failover-status";
        let stats = |state: &str, color: &str| json!({"entries":{"status":{"description":state},"color":{"description":color}}});
        let vs = "/mgmt/tm/ltm/virtual/~Common~application";
        for (d, primary) in [(&src, true), (&peer, false)] {
            let mut o = d.objects.lock().unwrap();
            o.get_mut(vs).unwrap()["destination"] = json!("/Common/192.0.2.80:443");
            o.insert(group.into(),json!({"items":[{"fullPath":"/Common/lab","type":"sync-failover","autoSync":"disabled","networkFailover":"enabled"}]}));
            o.insert(
                format!("{group}/~Common~lab/devices"),
                json!({"items":[{"name":"east"},{"name":"west"}]}),
            );
            o.insert("/mgmt/tm/cm/device".into(),json!({"items":[{"name":"east","selfDevice":primary,"managementIp":"127.0.0.3","failoverState":"active"},
                {"name":"west","selfDevice":!primary,"managementIp":"127.0.0.1","failoverState":"standby"}]}));
            o.insert(
                "/mgmt/tm/ltm/virtual-address/~Common~192.0.2.80".into(),
                json!({"address":"192.0.2.80","trafficGroup":"/Common/tg"}),
            );
            o.insert("/mgmt/tm/cm/traffic-group/stats".into(),json!({"entries":{
               "left":{"nestedStats":{"entries":{"deviceName":{"description":"/Common/east"},"trafficGroup":{"description":"/Common/tg"},"failoverState":{"description":"active"}}}},
               "right":{"nestedStats":{"entries":{"deviceName":{"description":"/Common/west"},"trafficGroup":{"description":"/Common/tg"},"failoverState":{"description":"standby"}}}}
            }}));
            o.insert(sync.into(), stats("In Sync", "green"));
            o.insert(
                fail.into(),
                stats(if primary { "ACTIVE" } else { "STANDBY" }, "green"),
            );
        }
        let device = Device::new(pc).unwrap();
        let plan = device::plan(pc, &id(), epoch() + 90).unwrap();
        let check = |clean| crate::pair::check(&device, clean, Some(&plan));
        assert!(check(true).is_ok());
        peer.objects.lock().unwrap().get_mut(group).unwrap()["items"][0]["autoSync"] =
            json!("enabled");
        assert!(device.setup(&plan).is_err());
        assert!(device.inspect_owned().unwrap().is_empty());
        peer.objects.lock().unwrap().get_mut(group).unwrap()["items"][0]["autoSync"] =
            json!("disabled");
        let snapshot = peer.objects.lock().unwrap().clone();
        let tg = "/mgmt/tm/cm/traffic-group/stats";
        peer.objects.lock().unwrap().get_mut(tg).unwrap()["entries"]["left"]["nestedStats"]
            ["entries"]["failoverState"]["description"] = json!("standby");
        assert!(check(true).is_err());
        peer.objects
            .lock()
            .unwrap()
            .insert(tg.into(), snapshot[tg].clone());
        record(&c, &plan).unwrap();
        device.setup(&plan).unwrap();
        src.objects
            .lock()
            .unwrap()
            .insert(sync.into(), stats("Changes Pending", "yellow"));
        assert!(check(true).is_err());
        check(false).unwrap();
        let path = plan["resources"][0]["path"].as_str().unwrap().to_string();
        peer.objects
            .lock()
            .unwrap()
            .insert(path.clone(), json!({"description":"foreign"}));
        assert!(check(false).is_err());
        peer.objects.lock().unwrap().remove(&path);
        peer.objects
            .lock()
            .unwrap()
            .insert(fail.into(), stats("ACTIVE", "green"));
        let before = src.objects.lock().unwrap().clone();
        assert!(recover(&c).is_err());
        assert_eq!(*src.objects.lock().unwrap(), before);
        assert!(std::path::Path::new(&journal(&c).unwrap()).exists());
        peer.objects
            .lock()
            .unwrap()
            .insert(fail.into(), stats("STANDBY", "green"));
        recover(&c).unwrap();
        assert_eq!(*peer.objects.lock().unwrap(), snapshot);
        assert!(device.inspect_owned().unwrap().is_empty());
        assert_eq!(
            src.objects.lock().unwrap()[vs]["rules"],
            json!(["/Common/existing"])
        );
        assert!(check(true).is_err());
    }
    #[test]
    fn large_policy_upload_reassembles_bounded_ranges() {
        let (c, _src, ve, _files) = fixture();
        let api = Management::new(&c["sandbox"]["management"]).unwrap();
        let doc = json!({"policy":{"name":"test","description":"λ".repeat(630000)}});
        let file = api.upload_policy(&doc).unwrap();
        assert_eq!(
            ve.objects.lock().unwrap()[&format!("/mgmt/tm/asm/file-transfer/uploads/{file}")],
            doc
        );
        assert!(api
            .upload_policy(&json!({"data":"x".repeat(4*1024*1024)}))
            .is_err());
    }
    #[test]
    fn overload_aborts_and_purges_with_verified_cleanup() {
        let (c, src, ve, _files) = fixture();
        let mut b = request(&c);
        let path = std::env::temp_dir().join(id());
        let app = Arc::new(App::new(c.clone(), path.clone(), "x".repeat(48)));
        let req = |op: &str, v: &Value| net::Request {
            method: "POST".into(),
            path: format!("/api/guided-{op}"),
            headers: json!([
                ["Authorization", format!("Bearer {}", "x".repeat(48))],
                ["Content-Type", "application/json"]
            ]),
            body: zeroize::Zeroizing::new(serde_json::to_vec(v).unwrap()),
        };
        let (_, _, bytes) = server::route(&app, &req("preflight", &b)).unwrap();
        let report: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(report["ok"], true, "{report}");
        b["fingerprint"] = report["fingerprint"].clone();
        let vs = "/mgmt/tm/ltm/virtual/~Common~application";
        src.objects.lock().unwrap().get_mut(vs).unwrap()["generation"] = json!(7);
        assert!(app.guided_action("guided-start", &b).is_err());
        assert!(!ve
            .objects
            .lock()
            .unwrap()
            .contains_key("/mgmt/tm/asm/policies/imported"));
        src.objects
            .lock()
            .unwrap()
            .get_mut(vs)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("generation");
        app.guided_action("guided-start", &b).unwrap();
        assert!(server::route(&app, &req("emergency", &json!({"job":id()}))).is_err());
        src.objects
            .lock()
            .unwrap()
            .get_mut("/mgmt/tm/sys/tmm-info")
            .unwrap()["entries"]["local"]["nestedStats"]["entries"]["oneMinAvgUsageRatio"]
            ["value"] = json!(98);
        let a = app.clone();
        let monitor = std::thread::spawn(move || a.monitor());
        let a = app.clone();
        let watchdog = std::thread::spawn(move || a.watchdog());
        let end = Instant::now() + Duration::from_secs(12);
        while app.summary()["session"]["state"] != "purged" {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(100));
        }
        app.shutting.store(true, Ordering::SeqCst);
        monitor.join().unwrap();
        watchdog.join().unwrap();
        let s = app.summary();
        assert_eq!(s["session"]["stop_reason"], "safety_limit");
        assert_eq!(s["session"]["cleanup_verified"], true);
        assert_eq!(s["source_journal"], false);
        assert_eq!(
            src.objects.lock().unwrap()[vs]["rules"],
            json!(["/Common/existing"])
        );
        let pending = id();
        *app.pending_job.lock().unwrap() = Some(pending.clone());
        let response = server::route(&app, &req("emergency", &json!({"job":pending}))).unwrap();
        assert_eq!(response.0, 202);
        assert!(app.emergency.load(Ordering::SeqCst));
        fs::remove_file(path).unwrap();
    }
}
