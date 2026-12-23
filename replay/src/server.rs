use crate::{engine::App, net, secure::Secret, util::*};
use anyhow::{ensure, Result};
use serde_json::json;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
#[derive(Clone)]
pub enum Role {
    Ui,
    Collector,
    Simulator(String),
    DemoGateway,
}
pub fn listen(
    app: Arc<App>,
    addr: &str,
    tls: Arc<rustls::ServerConfig>,
    role: Role,
) -> Result<std::thread::JoinHandle<()>> {
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let slots = Arc::new(AtomicUsize::new(0));
    Ok(std::thread::spawn(move || {
        while !app.shutting.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((sock, _)) => {
                    if slots.fetch_add(1, Ordering::SeqCst) >= 32 {
                        slots.fetch_sub(1, Ordering::SeqCst);
                        continue;
                    }
                    let (a, t, r, n) = (app.clone(), tls.clone(), role.clone(), slots.clone());
                    std::thread::spawn(move || {
                        struct Slot(Arc<AtomicUsize>);
                        impl Drop for Slot {
                            fn drop(&mut self) {
                                self.0.fetch_sub(1, Ordering::SeqCst);
                            }
                        }
                        let _slot = Slot(n);
                        let _ = handle(a, sock, t, r);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(_) => break,
            }
        }
    }))
}
// Meter all authenticated bytes, including incomplete frames. Keep plaintext
// in reusable, bounded buffers and wipe them even on read or budget errors.
const FRAME_LIMIT: usize = 240_000;
fn collect_frames(
    reader: &mut impl Read,
    end: Instant,
    mut meter: impl FnMut(usize) -> Result<()>,
    mut emit: impl FnMut(&[u8]),
) -> Result<()> {
    use zeroize::{Zeroize, Zeroizing};
    let mut chunk = Zeroizing::new([0u8; 8192]);
    let mut frame = Zeroizing::new(Vec::with_capacity(FRAME_LIMIT));
    let mut count = 0;
    loop {
        ensure!(Instant::now() < end, "Collector deadline");
        let n = match reader.read(&mut chunk[..]) {
            Ok(n) => n,
            // Some HSL clients close without a TLS close_notify after a full line.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && frame.is_empty() => {
                return Ok(())
            }
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            ensure!(frame.is_empty(), "Incomplete collector frame");
            return Ok(());
        }
        meter(n)?;
        let mut remaining = n;
        for part in chunk[..n].split_inclusive(|b| *b == b'\n') {
            ensure!(Instant::now() < end, "Collector deadline");
            remaining -= part.len();
            let size = frame.len() + part.len();
            let complete = part.ends_with(b"\n");
            ensure!(
                size < FRAME_LIMIT || (size == FRAME_LIMIT && complete),
                "Collector frame limit"
            );
            frame.extend_from_slice(part);
            if complete {
                emit(&frame);
                frame.as_mut_slice().zeroize();
                frame.clear();
                count += 1;
                if count == 2000 {
                    ensure!(remaining == 0, "Collector count limit");
                    return Ok(());
                }
            }
        }
    }
}
fn handle(
    app: Arc<App>,
    sock: TcpStream,
    tls: Arc<rustls::ServerConfig>,
    role: Role,
) -> Result<()> {
    let mut stream = net::accept(sock, tls)?;
    if matches!(role, Role::Collector) {
        let fingerprint = net::peer(&stream)?;
        let role = app.cfg.lock().unwrap()["certificate_peers"][&fingerprint]["role"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        ensure!(
            ["capture", "sandbox"].contains(&role.as_str()),
            "Unregistered peer"
        );
        let capture = role == "capture";
        let result = collect_frames(
            &mut stream,
            Instant::now() + Duration::from_secs(30),
            |bytes| {
                if capture {
                    app.meter_capture(bytes)
                } else {
                    Ok(())
                }
            },
            |raw| {
                let result = (|| {
                    let v = Secret(serde_json::from_slice(raw)?);
                    app.ingest(&v, &role)
                })();
                if result.is_err() {
                    app.reject();
                }
            },
        );
        if capture && result.is_err() {
            app.reject();
        }
        return result;
    }
    let req = net::read_request(&mut stream)?;
    match role {
        Role::Ui => {
            let response = route(&app, &req);
            match response {
                Ok((status, kind, body)) => {
                    net::reply(&mut stream,status,&json!([["Content-Type",kind],["Cache-Control","no-store"],["X-Content-Type-Options","nosniff"],["Referrer-Policy","no-referrer"],["Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"]]),&body,false)?;
                }
                Err(_) => {
                    net::reply(
                        &mut stream,
                        400,
                        &json!([
                            ["Content-Type", "application/json"],
                            ["Cache-Control", "no-store"]
                        ]),
                        &serde_json::to_vec(&no_body_error())?,
                        false,
                    )?;
                }
            }
        }
        Role::Simulator(backend) => {
            let pin = net::peer(&stream)?;
            ensure!(
                app.cfg.lock().unwrap()["certificate_peers"][&pin]["role"] == "sandbox",
                "Unregistered sandbox"
            );
            let result = app.fixture(&req, &backend);
            match result {
                Ok(r) => net::reply(
                    &mut stream,
                    r["status"].as_u64().unwrap() as u16,
                    &r["headers"],
                    &dec(s(&r, "body")?)?,
                    req.method == "HEAD",
                )?,
                Err(_) => net::reply(&mut stream, 403, &json!([]), b"replay unavailable", false)?,
            }
        }
        Role::DemoGateway => {
            let pin = net::peer(&stream)?;
            ensure!(
                app.cfg.lock().unwrap()["certificate_peers"][&pin]["role"] == "worker",
                "Demo worker required"
            );
            let behavior = app.behavior.lock().unwrap().clone();
            let blocked = (req.path == "/attack" && behavior != "weaken")
                || (req.path == "/upload" && behavior == "block-upload");
            let evidence = json!({"v":3,"kind":"waf","session":req.header("X-Insight-Session"),"run":req.header("X-Insight-Run"),"case_id":req.header("X-Insight-Case"),"lane":req.header("X-Insight-Phase"),"decision":if blocked{"block"}else{"allow"},"support_b64":enc(b"synthetic-support-id"),"violations":if blocked {"VIOL_ATTACK_SIGNATURE"}else{""}});
            let cfg = app.cfg.lock().unwrap().clone();
            let mut hs = net::connect(&cfg["demo_collector_target"])?;
            hs.write_all(&serde_json::to_vec(&evidence)?)?;
            hs.write_all(b"\n")?;
            hs.conn.send_close_notify();
            hs.flush()?;
            let mut end = [0u8; 1];
            let _ = hs.read(&mut end);
            if blocked {
                net::reply(&mut stream, 403, &json!([]), b"blocked", false)?;
            } else {
                let target = if behavior == "wrong-pool" {
                    &cfg["demo_alternate_target"]
                } else {
                    &cfg["demo_backend_target"]
                };
                let r = net::exchange(target, &req.method, &req.path, &req.headers, &req.body)?;
                net::reply(
                    &mut stream,
                    r["status"].as_u64().unwrap() as u16,
                    &r["headers"],
                    &dec(s(&r, "body")?)?,
                    req.method == "HEAD",
                )?;
            }
        }
        Role::Collector => unreachable!(),
    }
    Ok(())
}
pub(crate) fn route(app: &Arc<App>, req: &net::Request) -> Result<(u16, &'static str, Vec<u8>)> {
    if req.method == "GET" {
        let asset = match req.path.as_str() {
            "/" => Some((
                "text/html; charset=utf-8",
                include_str!("../web/index.html"),
            )),
            "/app.js" => Some((
                "text/javascript; charset=utf-8",
                include_str!("../web/app.js"),
            )),
            "/style.css" => Some(("text/css; charset=utf-8", include_str!("../web/style.css"))),
            _ => None,
        };
        if let Some((kind, body)) = asset {
            return Ok((200, kind, body.as_bytes().to_vec()));
        }
    }
    use subtle::ConstantTimeEq;
    let token = req
        .header("Authorization")
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    ensure!(
        bool::from(token.as_bytes().ct_eq(app.token.as_bytes())),
        "Unauthorized"
    );
    if let Some(origin) = req.header("Origin") {
        ensure!(
            Some(origin.strip_prefix("https://").unwrap_or("")) == req.header("Host"),
            "Cross-origin request rejected"
        );
    }
    let output = if req.method == "GET" {
        match req.path.as_str() {
            "/api/status" => app.summary(),
            "/api/setup" => app.cfg.lock().unwrap()["production"].clone(),
            "/api/snapshots" => {
                ensure!(!app.busy.load(Ordering::SeqCst), "Busy");
                let snapshot = Secret(app.snapshot()?);
                let mut hashes = json!({});
                for (k, v) in snapshot.as_object().unwrap() {
                    hashes[k] = v["hash"].clone();
                }
                hashes
            }
            _ => anyhow::bail!("Unknown route"),
        }
    } else {
        ensure!(
            req.method == "POST"
                && req
                    .header("Content-Type")
                    .is_some_and(|s| s.starts_with("application/json")),
            "JSON POST required"
        );
        let body = Secret(serde_json::from_slice(&req.body)?);
        let action = req
            .path
            .strip_prefix("/api/")
            .ok_or_else(|| anyhow::anyhow!("Unknown route"))?;
        // Reject before claiming busy, queuing work or resetting emergency stop.
        app.check_operation(action, &body)?;
        if matches!(action, "guided-preflight" | "ve-preview") {
            ensure!(!app.busy.swap(true, Ordering::SeqCst), "Operation pending");
            struct Guard<'a>(&'a App);
            impl Drop for Guard<'_> {
                fn drop(&mut self) {
                    self.0.busy.store(false, Ordering::SeqCst)
                }
            }
            let _guard = Guard(app);
            app.idle_session()?;
            let config = app.cfg.lock().unwrap().clone();
            if action == "ve-preview" {
                app.ve_preview(&config)
            } else {
                crate::readiness::inspect(&config, &body)?
            }
        } else if action == "guided-emergency" {
            let job = s(&body, "job")?;
            ensure!(uuid_ok(job), "Unknown job");
            let pending = app.pending_job.lock().unwrap();
            let mut session = app.session.lock().unwrap();
            let current = session
                .as_mut()
                .filter(|x| x.guided["job"] == job && x.state != "purged");
            ensure!(
                pending.as_deref() == Some(job) || current.is_some(),
                "Stale stop"
            );
            app.emergency.store(true, Ordering::SeqCst);
            if let Some(x) = current {
                x.stop_reason = Some("emergency".into());
                x.cancelled = true;
                x.capture_until = Instant::now();
            }
            return Ok((
                202,
                "application/json",
                serde_json::to_vec(&json!({"queued":true}))?,
            ));
        } else if action == "guided-cancel" {
            // The worker holds busy while replaying. Cancellation only signals
            // that exact session, leaving the worker responsible for restoration.
            let mut lock = app.session.lock().unwrap();
            let x = lock.as_mut().ok_or_else(|| anyhow::anyhow!("No session"))?;
            ensure!(
                x.state == "testing"
                    && x.guided["job"].is_string()
                    && body["job"] == x.guided["job"]
                    && body["session"] == x.id,
                "Session changed"
            );
            x.cancelled = true;
            return Ok((
                202,
                "application/json",
                serde_json::to_vec(&json!({"queued":true}))?,
            ));
        } else if action == "cancel" {
            app.cancel();
            json!({"cancellation_requested":true})
        } else if action == "preview" {
            let mut c = body.0.clone();
            let cfg = app.cfg.lock().unwrap();
            for k in ["management", "owner_id"] {
                c[k] = cfg["production"][k].clone();
            }
            crate::device::plan(&c, &id(), epoch() + 300)?
        } else {
            ensure!(
                [
                    "ve-apply",
                    "guided-recover",
                    "guided-start",
                    "guided-stop",
                    "guided-run",
                    "guided-purge",
                    "setup",
                    "ingest",
                    "create",
                    "start",
                    "stop",
                    "seed",
                    "test",
                    "finalize",
                    "recover"
                ]
                .contains(&action),
                "Unknown action"
            );
            ensure!(
                !app.busy.swap(true, Ordering::SeqCst),
                "Operation already running"
            );
            if action == "guided-start" {
                app.emergency.store(false, Ordering::SeqCst);
                *app.pending_job.lock().unwrap() = body["job"]
                    .as_str()
                    .filter(|s| uuid_ok(s))
                    .map(String::from);
            }
            let a = app.clone();
            let action = action.to_string();
            app.update("running");
            std::thread::spawn(move || {
                struct Busy(Arc<App>);
                impl Drop for Busy {
                    fn drop(&mut self) {
                        *self.0.pending_job.lock().unwrap() = None;
                        self.0.busy.store(false, Ordering::SeqCst);
                    }
                }
                let _busy = Busy(a.clone());
                let result = a.action(&action, &body);
                a.update(if result.is_ok() {
                    "complete"
                } else {
                    "failed_review_configuration_or_recovery_status"
                });
            });
            return Ok((
                202,
                "application/json",
                serde_json::to_vec(&json!({"queued":true}))?,
            ));
        }
    };
    Ok((200, "application/json", serde_json::to_vec(&output)?))
}

#[test]
fn hold_live_writes_before_queuing_and_at_dispatch() {
    for mode in ["live", "demo", "unknown"] {
        let app = Arc::new(App::new(
            json!({"mode":mode,"guided_replay":true}),
            Default::default(),
            "fixture".into(),
        ));
        app.emergency.store(true, Ordering::SeqCst);
        assert!(app
            .check_operation("ve-apply", &json!({"state":"recover"}))
            .is_ok());
        if mode != "demo" {
            assert!(app.check_operation("future-operation", &json!({})).is_err());
        }
        // A busy sentinel lets us check dispatch eligibility without actually
        // starting a worker, including for cleanup and recovery.
        for op in [
            "setup",
            "ingest",
            "create",
            "test",
            "finalize",
            "guided-run",
            "ve-apply",
            "guided-purge",
            "start",
            "guided-start",
            "stop",
            "guided-stop",
            "recover",
            "guided-recover",
        ] {
            let request = net::Request {
                method: "POST".into(),
                path: format!("/api/{op}"),
                headers: json!([
                    ["Content-Type", "application/json"],
                    ["Authorization", "Bearer fixture"]
                ]),
                body: zeroize::Zeroizing::new(br#"{"mode":"demo","verified":true}"#.to_vec()),
            };
            let held = mode != "demo"
                && !matches!(
                    op,
                    "stop" | "guided-stop" | "guided-purge" | "recover" | "guided-recover"
                );
            if held {
                let payload = json!({"mode":"demo","verified":true,"state":"create"});
                let rejected = app.action(op, &payload).unwrap_err();
                assert!(rejected.to_string().contains("requires verified rollback"));
            }
            app.busy.store(!held, Ordering::SeqCst);
            let error = route(&app, &request).unwrap_err();
            if held {
                assert!(error.to_string().contains("requires verified rollback"));
            } else {
                assert_eq!(error.to_string(), "Operation already running");
            }
            assert_eq!(app.busy.load(Ordering::SeqCst), !held);
            assert!(app.pending_job.lock().unwrap().is_none());
            assert!(app.emergency.load(Ordering::SeqCst));
            assert_eq!(app.status.lock().unwrap()["state"], "idle");
        }
    }
}

#[cfg(test)]
mod collector_tests {
    use super::*;

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(3)
    }

    #[test]
    fn fragmented_and_coalesced_frames_are_metered_once() {
        let mut bytes = vec![b'x'; FRAME_LIMIT - 1];
        bytes.extend_from_slice(b"\nsecond\nthird\n");
        let mut sizes = Vec::new();
        let mut metered = 0;
        collect_frames(
            &mut bytes.as_slice(),
            deadline(),
            |n| {
                metered += n;
                Ok(())
            },
            |frame| {
                assert!(frame.ends_with(b"\n"));
                sizes.push(frame.len());
            },
        )
        .unwrap();
        assert_eq!(sizes, [FRAME_LIMIT, 7, 6]);
        assert_eq!(metered, bytes.len());
    }

    #[test]
    fn incomplete_or_oversize_frames_never_emit() {
        for bytes in [b"partial".to_vec(), vec![b'x'; FRAME_LIMIT]] {
            let mut metered = 0;
            assert!(collect_frames(
                &mut bytes.as_slice(),
                deadline(),
                |n| {
                    metered += n;
                    Ok(())
                },
                |_| panic!()
            )
            .is_err());
            assert_eq!(metered, bytes.len());
        }
    }

    #[test]
    fn connection_and_budget_limits_stop_delivery() {
        let mut count = 0;
        let data = b"a\n".repeat(2001);
        assert!(
            collect_frames(&mut data.as_slice(), deadline(), |_| Ok(()), |_| count += 1).is_err()
        );
        assert_eq!(count, 2000);
        assert!(collect_frames(
            &mut data.as_slice(),
            Instant::now(),
            |_| Ok(()),
            |_| panic!()
        )
        .is_err());
        assert!(collect_frames(
            &mut data.as_slice(),
            deadline(),
            |_| anyhow::bail!("limit"),
            |_| panic!()
        )
        .is_err());
    }
}
