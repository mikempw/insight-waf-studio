//! Synthetic HTTPS BIG-IP API fixture; not a substitute for a TMOS integration lab.
use super::*;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
pub(crate) struct Fake {
    target: Value,
    pub(crate) objects: Arc<Mutex<BTreeMap<String, Value>>>,
    pub(crate) fail_restore: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Fake {
    pub(crate) fn new(tls: Arc<rustls::ServerConfig>, target: Value, source: bool) -> Self {
        let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let mut target = target;
        target["port"] = json!(port);
        target["ip"] = json!(if source { "127.0.0.1" } else { "127.0.0.2" });
        let objects = Arc::new(Mutex::new(BTreeMap::<String, Value>::new()));
        {
            let mut o = objects.lock().unwrap();
            o.insert(
                "/mgmt/tm/ltm/virtual/~Common~application".into(),
                json!({"name":"application","rules":["/Common/existing"]}),
            );
            o.insert(
                "/mgmt/tm/net/vlan/~Common~insight_internal/interfaces".into(),
                json!({"items":[]}),
            );
            o.insert("/mgmt/tm/net/self/~Common~insight_internal_self".into(),json!({"vlan":"/Common/insight_internal","trafficGroup":"/Common/traffic-group-local-only","address":"198.18.255.1/29"}));
            o.insert(
                "/mgmt/tm/ltm/virtual-address/~Common~198.18.255.2".into(),
                json!({"address":"198.18.255.2","trafficGroup":"/Common/traffic-group-local-only"}),
            );
            if source {
                o.insert("/mgmt/tm/asm/policies/source".into(),json!({"id":"source","name":"application_waf","fullPath":"/Common/application_waf","partition":"Common","active":true,"isModified":false,"virtualServers":["/Common/application"],"enforcementMode":"blocking"}));
            }
        }
        let stop = Arc::new(AtomicBool::new(false));
        let quit = stop.clone();
        let data = objects.clone();
        let fail_restore = Arc::new(AtomicBool::new(false));
        let fail = fail_restore.clone();
        let thread = std::thread::spawn(move || {
            let mut uploads = BTreeMap::<String, Vec<u8>>::new();
            while !quit.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        let mut stream = net::accept(sock, tls.clone()).unwrap();
                        let r = net::read_request(&mut stream).unwrap();
                        let body: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
                        let mut o = data.lock().unwrap();
                        let mut status = 200;
                        let mut p = &r.path;
                        let skip;
                        let clean;
                        if let Some((path, q)) = r.path.split_once('?') {
                            clean = path.to_owned();
                            p = &clean;
                            skip = q
                                .strip_prefix("%24top=250&%24skip=")
                                .unwrap()
                                .parse::<usize>()
                                .unwrap();
                        } else {
                            skip = 0;
                        }
                        let v = if r.method == "GET" && p == "/mgmt/tm/sys/version" {
                            json!({"entries":{"Version":{"description":"17.1.0"},"Build":{"description":"1"}}})
                        } else if r.method == "GET" && p == "/mgmt/tm/asm/signatures" {
                            if skip == 0 {
                                json!({"totalItems":2,"nextLink":"https://external.invalid/never-follow","items":[{"signatureId":2001,"name":"test","revision":"1"}]})
                            } else {
                                assert_eq!(skip, 1);
                                json!({"totalItems":2,"items":[{"signatureId":2002,"name":"test2","revision":"2"}]})
                            }
                        } else if r.method == "GET" && p.ends_with("/profiles") {
                            let base = p.strip_suffix("/profiles").unwrap();
                            let mut profiles = o[base]["profiles"].clone();
                            for row in profiles.as_array_mut().unwrap() {
                                if row["fullPath"].is_null() {
                                    row["fullPath"] = row["name"].clone();
                                }
                            }
                            json!({"items":profiles})
                        } else if r.method == "GET"
                            && p.ends_with("/members")
                            && o.contains_key(p.strip_suffix("/members").unwrap())
                        {
                            let mut members =
                                o[p.strip_suffix("/members").unwrap()]["members"].clone();
                            for row in members.as_array_mut().unwrap() {
                                row["fullPath"] = row["name"].clone();
                                row["name"] = json!(row["name"]
                                    .as_str()
                                    .unwrap()
                                    .rsplit('/')
                                    .next()
                                    .unwrap());
                            }
                            json!({"items":members})
                        } else if r.method == "GET" && o.contains_key(p) {
                            o[p].clone()
                        } else if r.method == "GET"
                            && [
                                "/mgmt/tm/asm/policies",
                                "/mgmt/tm/ltm/node",
                                "/mgmt/tm/ltm/virtual-address",
                                "/mgmt/tm/ltm/pool",
                                "/mgmt/tm/ltm/profile/server-ssl",
                                "/mgmt/tm/ltm/virtual",
                                "/mgmt/tm/ltm/data-group/internal",
                                "/mgmt/tm/ltm/rule",
                            ]
                            .contains(&p.as_str())
                        {
                            json!({"items":o.iter().filter(|(k,_)|k.rsplit_once('/').is_some_and(|(parent,_)|parent==p)).map(|(_,v)|v.clone()).collect::<Vec<_>>()})
                        } else if r.method == "GET" {
                            status = 404;
                            json!({})
                        } else if r.method == "POST" && p.ends_with("/export-policy") {
                            let link = body["policyReference"]["link"].as_str().unwrap();
                            let policy = &o[link.strip_prefix("https://localhost").unwrap()];
                            let name = policy["fullPath"].as_str().unwrap();
                            if body["format"] == "json" {
                                json!({"id":"export","status":"COMPLETED","result":{"file":policy["document"].as_str().unwrap_or(r#"{"policy":{"name":"application_waf","enforcementMode":"blocking"}}"#)}})
                            } else {
                                json!({"id":"export","status":"COMPLETED","result":{"file":format!("<policy name=\"{name}\"><name>{name}</name><enforcement>blocking</enforcement></policy>")}})
                            }
                        } else if r.method == "POST"
                            && p.starts_with("/mgmt/tm/asm/file-transfer/uploads/")
                        {
                            let range = r.header("Content-Range").unwrap();
                            let total = range.split_once('/').unwrap().1.parse::<usize>().unwrap();
                            let parts = uploads.entry(p.clone()).or_default();
                            let start = parts.len();
                            assert!(r.body.len() <= 512 * 1024);
                            assert_eq!(
                                range,
                                format!("{}-{}/{}", start, start + r.body.len() - 1, total)
                            );
                            parts.extend_from_slice(&r.body);
                            if parts.len() == total {
                                o.insert(p.clone(), serde_json::from_slice(parts).unwrap());
                                uploads.remove(p);
                            }
                            json!({})
                        } else if r.method == "POST" && p.ends_with("/import-policy") {
                            if let Some(filename) = body["filename"].as_str() {
                                let name = body["policy"]["fullPath"].as_str().unwrap();
                                let document = o
                                    .remove(&format!(
                                        "/mgmt/tm/asm/file-transfer/uploads/{filename}"
                                    ))
                                    .unwrap();
                                assert_eq!(
                                    document["policy"]["name"],
                                    name.rsplit('/').next().unwrap()
                                );
                                assert_eq!(document["policy"]["urls"][0]["name"], "/catalog");
                                o.insert("/mgmt/tm/asm/policies/candidate".into(),json!({"id":"candidate","name":name.rsplit('/').next().unwrap(),"fullPath":name,"partition":"Common","active":false,"isModified":false,"virtualServers":[],"document":document.to_string()}));
                            } else {
                                let name = body["fullPath"].as_str().unwrap();
                                o.insert("/mgmt/tm/asm/policies/imported".into(),json!({"id":"imported","name":name.rsplit('/').next().unwrap(),"fullPath":name,"partition":"Common","active":false,"isModified":false,"virtualServers":[],"enforcementMode":"blocking"}));
                            }
                            json!({"id":"import","status":"COMPLETED"})
                        } else if r.method == "POST" && p.ends_with("/apply-policy") {
                            let link = body["policyReference"]["link"].as_str().unwrap();
                            o.get_mut(link.strip_prefix("https://localhost").unwrap())
                                .unwrap()["active"] = json!(true);
                            json!({"id":"apply","status":"COMPLETED"})
                        } else if r.method == "POST"
                            && p == "/mgmt/tm/ltm/profile/client-ssl"
                            && fail.load(Ordering::SeqCst)
                        {
                            status = 500;
                            json!({})
                        } else if r.method == "POST" {
                            let name = body["name"].as_str().unwrap();
                            let path = format!("{p}/{}", util::object_ref(name).unwrap());
                            let mut b = body.clone();
                            b["fullPath"] = json!(name);
                            o.insert(path, b.clone());
                            b
                        } else if r.method == "PATCH"
                            && fail.load(Ordering::SeqCst)
                            && body["enforcementMode"] == "blocking"
                        {
                            status = 500;
                            json!({})
                        } else if r.method == "PATCH" {
                            let v = o.get_mut(p).unwrap();
                            for (k, b) in body.as_object().unwrap() {
                                v[k] = b.clone();
                            }
                            v.clone()
                        } else if r.method == "DELETE" {
                            o.remove(p);
                            json!({})
                        } else {
                            status = 400;
                            json!({})
                        };
                        drop(o);
                        net::reply(
                            &mut stream,
                            status,
                            &json!([["Content-Type", "application/json"]]),
                            &serde_json::to_vec(&v).unwrap(),
                            false,
                        )
                        .unwrap();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            target,
            objects,
            fail_restore,
            stop,
            thread: Some(thread),
        }
    }
    pub(crate) fn management(&self, name: &str) -> Value {
        std::env::set_var(name, "synthetic-management-token");
        json!({"target":self.target,"token_env":name})
    }
}
impl Drop for Fake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
    }
}
#[test]
fn capture_api_setup_readback_and_cleanup() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (cfg, _files) = demo::config(32000).unwrap();
    let fake = Fake::new(
        net::server(&cfg["ui_tls"], false).unwrap(),
        cfg["demo_backend_target"].clone(),
        true,
    );
    let mut c = cfg["production"].clone();
    c["management"] = fake.management("INSIGHT_TEST_CAPTURE_TOKEN");
    let d = device::Device::new(&c).unwrap();
    let p = device::plan(&c, &util::id(), util::epoch() + 300).unwrap();
    d.setup(&p).unwrap();
    assert_eq!(
        fake.objects.lock().unwrap()["/mgmt/tm/ltm/virtual/~Common~application"]["rules"],
        json!(["/Common/existing", p["rule"]])
    );
    d.cleanup(&p).unwrap();
    assert_eq!(
        fake.objects.lock().unwrap()["/mgmt/tm/ltm/virtual/~Common~application"]["rules"],
        json!(["/Common/existing"])
    );
    for r in p["resources"].as_array().unwrap() {
        assert!(!fake
            .objects
            .lock()
            .unwrap()
            .contains_key(r["path"].as_str().unwrap()));
    }
    // Partial setup and foreign ownership are handled without deleting someone else's object.
    let resource = &p["resources"][0];
    let mut foreign = resource["body"].clone();
    foreign["description"] = json!("someone-else");
    fake.objects
        .lock()
        .unwrap()
        .insert(resource["path"].as_str().unwrap().into(), foreign);
    assert!(d.cleanup(&p).is_err());
    assert!(fake
        .objects
        .lock()
        .unwrap()
        .contains_key(resource["path"].as_str().unwrap()));
}
#[test]
fn policy_ingestion_https_roundtrip() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (mut cfg, _files) = demo::config(33000).unwrap();
    let tls = net::server(&cfg["ui_tls"], false).unwrap();
    let prod = Fake::new(tls.clone(), cfg["demo_backend_target"].clone(), true);
    let sandbox = Fake::new(tls, cfg["demo_backend_target"].clone(), false);
    cfg["mode"] = json!("live");
    cfg["production"]["management"] = prod.management("INSIGHT_TEST_IMPORT_PROD_TOKEN");
    cfg["sandbox"]["management"] = sandbox.management("INSIGHT_TEST_IMPORT_SANDBOX_TOKEN");
    let dir = std::env::temp_dir().join(format!("insight-ingestion-test-{}", util::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("config.json");
    cfg["sandbox"]["recovery_marker"] = json!(dir.join("recovery").to_str().unwrap());
    let result = ingestion::ingest(&cfg, &path).unwrap();
    assert_eq!(
        result["ingestion"]["baseline"]["policy_path"],
        "/mgmt/tm/asm/policies/imported"
    );
    assert!(!dir.join("recovery").exists());
    assert!(path.exists());
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(!saved.contains("<policy"));
    ingestion::verify(&result).unwrap();
    assert_eq!(
        sandbox.objects.lock().unwrap()["/mgmt/tm/asm/policies/imported"]["virtualServers"],
        json!(["/Common/application"])
    );
    // A changed production revision is rejected before capture can start.
    prod.objects
        .lock()
        .unwrap()
        .get_mut("/mgmt/tm/asm/policies/source")
        .unwrap()["enforcementMode"] = json!("transparent");
    assert!(ingestion::verify(&result).is_err());
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

pub(crate) fn readiness_fixture(c: &mut Value, src: &Fake, ve: &Fake) {
    let code = "when HTTP_REQUEST { return }";
    let evidence = "when ASM_REQUEST_DONE { return }";
    let a = &mut c["safety"];
    a["source_rules"] = json!({"/Common/existing":util::hash(code.as_bytes())});
    a["sandbox_rules"] = json!({"/Common/evidence":util::hash(evidence.as_bytes())});
    a["cleanup_rehearsed"] = json!(true);
    a["egress_reviewed"] = json!(true);
    a["public_routes"] = json!(["shop.example.test|/catalog"]);
    a["peak_rps"] = json!(100);
    a["review_until_epoch"] = json!(util::epoch() + 3600);
    c["production"]["collector_ip"] = c["bind_ip"].clone();
    for fake in [src, ve] {
        let mut o = fake.objects.lock().unwrap();
        for (path, values) in [
            (
                "cm/failover-status",
                json!({"status":{"description":"ACTIVE"},"color":{"description":"green"}}),
            ),
            (
                "cm/sync-status",
                json!({"status":{"description":"Standalone"},"mode":{"description":"standalone"}}),
            ),
            (
                "sys/host-info",
                json!({"oneMinAvgSystem":{"value":9},"oneMinAvgUser":{"value":5}}),
            ),
            ("sys/tmm-info", json!({"oneMinAvgUsageRatio":{"value":15}})),
            (
                "sys/memory",
                json!({"memoryTotal":{"value":100},"memoryUsed":{"value":42},"tmmMemoryTotal":{"value":100},"tmmMemoryUsed":{"value":30}}),
            ),
            (
                "ltm/virtual/~Common~application/stats",
                json!({"totRequests":{"value":1250}}),
            ),
        ] {
            o.insert(
                format!("/mgmt/tm/{path}"),
                json!({"entries":{"local":{"nestedStats":{"entries":values}}}}),
            );
        }
        o.insert("/mgmt/tm/cm/device-group".into(), json!({"items":[]}));
    }
    let vs = "/mgmt/tm/ltm/virtual/~Common~application";
    let mut o = src.objects.lock().unwrap();
    o.get_mut(vs).unwrap()["destination"] = json!("/Common/192.0.2.80:443");
    o.insert(
        "/mgmt/tm/ltm/rule/~Common~existing".into(),
        json!({"apiAnonymous":code}),
    );
    let mut o = ve.objects.lock().unwrap();
    o.insert(format!("{vs}/policies"), json!({"items":[]}));
    let v = o.get_mut(vs).unwrap();
    v["rules"] = json!(["/Common/evidence"]);
    v["destination"] = json!(format!(
        "/Common/127.0.0.1:{}",
        c["sandbox"]["target"]["port"]
    ));
    v["pool"] = c["safety"]["sandbox_pool"].clone();
    v["profiles"] = json!([{"context":"clientside","fullPath":"/Common/replay_client"},{"context":"serverside","fullPath":"/Common/replay_server"}]);
    o.insert(
        "/mgmt/tm/ltm/rule/~Common~evidence".into(),
        json!({"apiAnonymous":evidence}),
    );
    for p in [
        "client-ssl/~Common~replay_client",
        "server-ssl/~Common~replay_server",
    ] {
        o.insert(
            format!("/mgmt/tm/ltm/profile/{p}"),
            json!({"peerCertMode":"require","caFile":"/Common/ca"}),
        );
    }
    o.insert("/mgmt/tm/ltm/pool/~Common~isolated_simulator/members".into(),json!({"items":[{"address":"127.0.0.1","name":format!("127.0.0.1:{}",c["simulators"][0]["port"])}]}));
}
