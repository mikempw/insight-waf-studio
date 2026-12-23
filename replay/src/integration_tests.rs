use super::*;
use serde_json::json;
use std::{
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};
struct Harness {
    app: Arc<engine::App>,
    _files: Vec<std::fs::File>,
    threads: Vec<std::thread::JoinHandle<()>>,
}
impl Harness {
    fn new() -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let base = 21000 + (std::process::id() % 2000) as u16 * 5;
        let (cfg, files) = demo::config(base).unwrap();
        let app = Arc::new(engine::App::new(
            cfg.clone(),
            std::env::temp_dir().join(util::id()),
            "a".repeat(48),
        ));
        let tls = net::server(&cfg["receiver_tls"], true).unwrap();
        let mut threads = vec![];
        for (port, role) in [
            (base + 1, server::Role::Collector),
            (base + 2, server::Role::Simulator("app".into())),
            (base + 3, server::Role::Simulator("alternate".into())),
            (base + 4, server::Role::DemoGateway),
        ] {
            threads.push(
                server::listen(app.clone(), &format!("127.0.0.1:{port}"), tls.clone(), role)
                    .unwrap(),
            );
        }
        threads.push(
            server::listen(
                app.clone(),
                &format!("127.0.0.1:{base}"),
                net::server(&cfg["ui_tls"], false).unwrap(),
                server::Role::Ui,
            )
            .unwrap(),
        );
        Self {
            app,
            _files: files,
            threads,
        }
    }
    fn captured(&self) {
        self.app.action("create",&json!({"capture_seconds":30,"ttl_seconds":120,"proposal":{"demo_behavior":"baseline","required_tags":["critical","security"],"required_context":["request_http"]}})).unwrap();
        self.app.action("start", &json!({})).unwrap();
        self.app.action("seed", &json!({})).unwrap();
        let end = Instant::now() + Duration::from_secs(3);
        while self.app.summary()["session"]["records"] != 3 {
            assert!(Instant::now() < end, "mTLS capture did not arrive");
            std::thread::sleep(Duration::from_millis(20));
        }
        self.app.action("stop", &json!({})).unwrap();
    }
    fn reset(&self) {
        if let Some(s) = self.app.session.lock().unwrap().as_mut() {
            s.purge();
        }
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.app.config_path);
        self.app.shutting.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            t.join().unwrap();
        }
    }
}
#[test]
fn full_mtls_lifecycle() {
    let h = Harness::new();
    h.captured();
    assert!(h.app.summary()["session"]["cleanup_verified"] == true);
    h.app.action("test", &json!({})).unwrap();
    let report = h.app.summary();
    assert_eq!(report["session"]["report"]["verdict"], "PASS", "{report}");
    assert_eq!(
        report["session"]["report"]["cases"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    for behavior in ["block-upload", "weaken", "wrong-pool"] {
        h.app
            .action("test", &json!({"proposal":{"demo_behavior":behavior}}))
            .unwrap();
        let report = h.app.summary();
        assert_eq!(
            report["session"]["report"]["verdict"], "FAIL",
            "{behavior}: {report}"
        );
        let expected_signal = if behavior == "wrong-pool" {
            "backend"
        } else {
            "decision"
        };
        assert!(
            report["session"]["report"]["cases"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["lanes"]["candidate"]["signals"]
                    .as_array()
                    .is_some_and(|v| v.contains(&json!(expected_signal)))),
            "{behavior}: {report}"
        );
        assert_eq!(*h.app.behavior.lock().unwrap(), "baseline");
    }
    h.app
        .action(
            "finalize",
            &json!({"proposal":{"demo_behavior":"baseline"}}),
        )
        .unwrap();
    assert_eq!(h.app.summary()["session"]["state"], "purged");
    assert_eq!(h.app.summary()["session"]["encrypted_bytes"], 0);
    assert_eq!(h.app.summary()["session"]["report"]["verdict"], "PASS");
    assert!(h.app.action("test", &json!({})).is_err());
    h.captured();
    h.app.cancel();
    assert!(h.app.action("test", &json!({})).is_err());
    h.reset();
    h.captured();
    {
        let mut l = h.app.session.lock().unwrap();
        l.as_mut().unwrap().expires = Instant::now() - Duration::from_secs(1);
    }
    assert!(h.app.action("test", &json!({})).is_err());
    h.reset();
    h.captured();
    h.app.session.lock().unwrap().as_mut().unwrap().gaps = 1;
    h.app.action("test", &json!({})).unwrap();
    assert_eq!(
        h.app.summary()["session"]["report"]["verdict"],
        "INCONCLUSIVE"
    );
    // An authenticated sandbox still cannot fetch an uncorrelated fixture.
    let cfg = h.app.cfg.lock().unwrap().clone();
    let denied = net::exchange(
        &cfg["demo_backend_target"],
        "GET",
        "/",
        &json!([["Host", "shop.example.test"]]),
        &[],
    )
    .unwrap();
    assert_eq!(denied["status"], 403);
    // UI API does not accept an unauthenticated call.
    let mut target = cfg["demo_backend_target"].clone();
    target["port"] = cfg["ui_port"].clone();
    let response = net::exchange(
        &target,
        "GET",
        "/api/status",
        &json!([["Host", "shop.example.test"]]),
        &[],
    )
    .unwrap();
    assert_eq!(response["status"], 400);
    // A missing client certificate cannot read a fixture over mTLS.
    let mut no_cert = cfg["demo_backend_target"].clone();
    no_cert.as_object_mut().unwrap().remove("cert_file");
    no_cert.as_object_mut().unwrap().remove("key_file");
    assert!(net::exchange(
        &no_cert,
        "GET",
        "/",
        &json!([["Host", "shop.example.test"]]),
        &[]
    )
    .is_err());
    // An untrusted server CA is rejected even when the IP/hostname match.
    let (other, _files) = demo::config(31000).unwrap();
    let mut untrusted = cfg["demo_backend_target"].clone();
    untrusted["ca_file"] = other["demo_backend_target"]["ca_file"].clone();
    assert!(net::exchange(
        &untrusted,
        "GET",
        "/",
        &json!([["Host", "shop.example.test"]]),
        &[]
    )
    .is_err());
    // Exercise actual candidate PATCH/apply/restore against the HTTPS management fixture.
    h.reset();
    h.captured();
    let fake = crate::device_tests::Fake::new(
        net::server(&cfg["ui_tls"], false).unwrap(),
        cfg["demo_backend_target"].clone(),
        true,
    );
    let marker = std::env::temp_dir().join(format!("insight-restore-test-{}", util::id()));
    let policy = "/mgmt/tm/asm/policies/source";
    {
        let mut live = h.app.cfg.lock().unwrap();
        live["mode"] = json!("live");
        live["sandbox"]["stateless_reviewed"] = json!(true);
        live["sandbox"]["recovery_marker"] = json!(marker.to_str().unwrap());
        live["sandbox"]["management"] = fake.management("INSIGHT_TEST_RESTORE_TOKEN");
        live["sandbox"]["management"]["snapshot_fields"] = json!({policy:["enforcementMode"]});
        live["sandbox"]["management"]["editable_fields"] = json!({policy:["enforcementMode"]});
        live["sandbox"]["management"]["apply_policy_paths"] = json!([policy]);
    }
    let baseline = h.app.snapshot().unwrap();
    h.app
        .session
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .vault
        .put("baseline", &baseline)
        .unwrap();
    let patch = json!({"proposal":{"operations":[{"op":"patch","path":policy,"expected_hash":baseline[policy]["hash"],"body":{"enforcementMode":"transparent"}}]}});
    h.app.test(&patch).unwrap();
    assert_eq!(h.app.summary()["session"]["report"]["verdict"], "PASS");
    assert_eq!(
        fake.objects.lock().unwrap()[policy]["enforcementMode"],
        "blocking"
    );
    assert!(!marker.exists());
    fake.fail_restore.store(true, Ordering::SeqCst);
    h.app.test(&patch).unwrap();
    assert!(marker.exists());
    assert_eq!(
        h.app.summary()["session"]["report"]["verdict"],
        "INCONCLUSIVE"
    );
    assert_eq!(h.app.summary()["session"]["state"], "purged");
    assert!(h.app.summary()["recovery_required"] == true);
    std::fs::remove_file(marker).unwrap();

    // Drive the guided API across two distinct HTTPS management fixtures and
    // the mTLS sandbox gateway, including negative authorization and drift cases.
    let fake = crate::device_tests::Fake::new(
        net::server(&cfg["ui_tls"], false).unwrap(),
        cfg["demo_backend_target"].clone(),
        true,
    );
    let dest = crate::device_tests::Fake::new(
        net::server(&cfg["ui_tls"], false).unwrap(),
        cfg["demo_backend_target"].clone(),
        false,
    );
    {
        let mut live = h.app.cfg.lock().unwrap();
        *live = cfg.clone();
        live["mode"] = json!("live");
        live["guided_replay"] = json!(true);
        crate::device_tests::readiness_fixture(&mut live, &fake, &dest);
        live["production"]["management"] = fake.management("INSIGHT_TEST_GUIDED_PROD");
        live["production"]["management"]["target"]["ip"] = json!("127.0.0.3");
        live["sandbox"]["management"] = dest.management("INSIGHT_TEST_GUIDED_VE");
        live["sandbox"]["stateless_reviewed"] = json!(true);
    }
    let job = util::id();
    let candidate = r#"{"policy":{"name":"working","enforcementMode":"transparent","urls":[{"name":"/catalog"}]}}"#;
    let mut start = json!({"job":job,"scope":h.app.summary()["guided"]["scope"],"route":"shop.example.test|/other","max_records":1,"capture_seconds":30,"sample_percent":1,"source_id":"source","original":"a".repeat(64),"candidate_hash":util::hash(candidate.as_bytes())});
    assert!(h.app.guided_action("guided-start", &start).is_err());
    start["route"] = json!("shop.example.test|/catalog");
    assert!(h.app.guided_action("guided-start", &start).is_err());
    assert!(!dest
        .objects
        .lock()
        .unwrap()
        .contains_key("/mgmt/tm/asm/policies/imported"));
    start["original"] = json!(util::hash(
        br#"{"policy":{"name":"application_waf","enforcementMode":"blocking"}}"#
    ));
    let ready = crate::readiness::inspect(&h.app.cfg.lock().unwrap(), &start).unwrap();
    assert_eq!(ready["ok"], true, "{ready}");
    start["fingerprint"] = ready["fingerprint"].clone();
    h.app.guided_action("guided-start", &start).unwrap();
    let sid = h.app.summary()["session"]["id"].clone();
    let mut control = json!({"job":job,"session":sid,"candidate":"wrong"});
    assert!(h.app.guided_action("guided-run", &control).is_err());
    let mut event = json!({"v":3,"kind":"capture","session":sid,"event":util::id(),"request_b64":util::enc(b"GET /catalog HTTP/1.1\r\nHost: shop.example.test\r\nCookie: private\r\n\r\n"),"body_b64":"","response_b64":util::enc(b"catalog"),"response_headers_b64":util::enc(b"Content-Type: text/plain\r\n"),"pool_b64":util::enc(b"/Common/application_pool"),"decision":"allow","status":200});
    assert!(h.app.ingest(&event, "capture").is_err());
    event["request_b64"] = json!(util::enc(
        b"GET /catalog HTTP/1.1\r\nHost: shop.example.test\r\n\r\n"
    ));
    h.app.ingest(&event, "capture").unwrap();
    assert_eq!(h.app.summary()["session"]["stop_reason"], "case_limit");
    h.app.action("guided-stop", &control).unwrap();
    assert_eq!(
        fake.objects.lock().unwrap()["/mgmt/tm/ltm/virtual/~Common~application"]["rules"],
        json!(["/Common/existing"])
    );
    assert!(h.app.guided_action("guided-run", &control).is_err());
    control["candidate"] = json!(candidate);
    h.app.guided_action("guided-run", &control).unwrap();
    let result = h.app.summary();
    let report = &result["session"]["report"];
    assert_eq!(report["sandbox_restored"], true, "{report}");
    assert_eq!(report["verdict"], "INCONCLUSIVE"); // no block coverage
    for lane in ["baseline", "candidate"] {
        assert_eq!(report["cases"][0]["lanes"][lane]["valid"], true, "{report}");
    }
    assert_eq!(
        dest.objects.lock().unwrap()["/mgmt/tm/asm/policies/imported"]["virtualServers"],
        json!(["/Common/application"])
    );
    assert!(!dest
        .objects
        .lock()
        .unwrap()
        .contains_key("/mgmt/tm/asm/policies/candidate"));
    assert!(h.app.guided_action("guided-run", &control).is_err());
    h.app.action("guided-purge", &control).unwrap();
    assert_eq!(h.app.summary()["session"]["records"], 0);

    // A foreign attachment during a switch must never be overwritten.
    let cfg = h.app.cfg.lock().unwrap().clone();
    let mut change = crate::guided::Swap::new(cfg.clone(), candidate, &util::id()).unwrap();
    change.activate().unwrap();
    let recovery = std::path::Path::new(cfg["sandbox"]["recovery_marker"].as_str().unwrap());
    let foreign = "/mgmt/tm/asm/policies/foreign";
    dest.objects.lock().unwrap().insert(
        foreign.into(),
        json!({"id":"foreign","virtualServers":["/Common/application"]}),
    );
    assert!(change.restore().is_err());
    assert!(recovery.exists());
    assert_eq!(
        dest.objects.lock().unwrap()[foreign]["virtualServers"],
        json!(["/Common/application"])
    );
    dest.objects.lock().unwrap().remove(foreign);
    change.restore().unwrap();
    assert!(!recovery.exists());

    // A payload that exceeds the encrypted budget requests early cleanup instead of silently filling memory.
    {
        let mut cfg = h.app.cfg.lock().unwrap();
        cfg["mode"] = json!("demo");
        cfg["max_bytes"] = json!(65536);
    }
    h.app
        .action(
            "create",
            &json!({"capture_seconds":60,"ttl_seconds":120,"proposal":{}}),
        )
        .unwrap();
    h.app.action("start", &json!({})).unwrap();
    let sid = h.app.summary()["session"]["id"].clone();
    let large = json!({"v":3,"kind":"capture","session":sid,"event":util::id(),"request_b64":util::enc(b"POST /upload HTTP/1.1\r\nHost: shop.example.test\r\nContent-Length: 64000\r\n\r\n"),"body_b64":util::enc(&vec![b'x';64000]),"response_b64":"","response_headers_b64":"","pool_b64":util::enc(b"/Common/application_pool"),"decision":"allow","status":200});
    assert!(h.app.ingest(&large, "capture").is_err());
    assert_eq!(h.app.summary()["session"]["stop_reason"], "memory_limit");
    let app = h.app.clone();
    let watchdog = std::thread::spawn(move || app.watchdog());
    let end = Instant::now() + Duration::from_secs(3);
    while h.app.summary()["session"]["cleanup_verified"] != true {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(20));
    }
    h.app.shutting.store(true, Ordering::SeqCst);
    watchdog.join().unwrap();
}
#[test]
fn request_smuggling_rejected() {
    let mut raw =
        &b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"[..];
    assert!(net::read_request(&mut raw).is_err());
    let mut raw = &b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"[..];
    assert!(net::read_request(&mut raw).is_err());
}
#[test]
fn marker_exclusive() {
    let path = std::env::temp_dir().join(format!("insight-marker-test-{}", util::id()));
    util::marker(path.to_str().unwrap(), &json!({"operation":"test"})).unwrap();
    assert!(util::marker(path.to_str().unwrap(), &json!({"operation":"overwrite"})).is_err());
    std::fs::remove_file(path).unwrap();
}
