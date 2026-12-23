mod capture;
mod demo;
mod device;
mod engine;
mod guided;
mod ingestion;
mod net;
mod pair;
mod provision;
mod readiness;
mod replay;
mod secure;
mod server;
mod uri_filter;
mod util;
use anyhow::{ensure, Result};
use serde_json::Value;
use std::sync::{atomic::Ordering, Arc};
fn run() -> Result<()> {
    secure::guard()?;
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("TLS provider initialization failed"))?;
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).map(String::as_str).unwrap_or("help");
    if command == "help" || command == "--help" {
        println!("Insight Replay Rust 0.15\n  insight-replay demo [base-port]\n  insight-replay serve CONFIG.json\nLinux required. Live operator token: INSIGHT_OPERATOR_TOKEN_FILE or INSIGHT_OPERATOR_TOKEN.");
        return Ok(());
    }
    let (cfg, files, path) = if command == "demo" {
        let port = args
            .get(2)
            .map(|s| s.parse::<u16>())
            .transpose()?
            .unwrap_or(8443);
        ensure!((1024..=65000).contains(&port), "Invalid base port");
        let (c, f) = demo::config(port)?;
        (c, f, std::path::PathBuf::new())
    } else {
        ensure!(command == "serve", "Unknown command");
        let p = std::path::PathBuf::from(
            args.get(2)
                .ok_or_else(|| anyhow::anyhow!("Configuration path required"))?,
        )
        .canonicalize()?;
        let c: Value = serde_json::from_slice(&std::fs::read(&p)?)?;
        ensure!(c["mode"] == "live", "serve requires mode live");
        if !c["production"]["pair"].is_null() {
            let peer = &c["production"]["pair"]["peer"]["target"];
            ensure!(
                c["guided_replay"] == true
                    && peer["ip"] != c["sandbox"]["management"]["target"]["ip"]
                    && peer["ip"] != c["sandbox"]["target"]["ip"],
                "Pair requires guided replay with a separate VE"
            );
        }
        (c, vec![], p)
    };
    let _cert_files = files;
    let temporary = command == "demo" && std::env::var_os("INSIGHT_OPERATOR_TOKEN").is_none();
    let token = if temporary {
        format!("{}{}", util::id(), util::id())
    } else {
        util::credential("INSIGHT_OPERATOR_TOKEN")?
    };
    ensure!(
        token.len() >= 32,
        "Operator token must contain at least 32 characters"
    );
    if command == "serve" {
        // A live operator token may come from a mounted file or an environment variable.
        ensure!(
            cfg["production"]["management"]["target"]["ip"]
                != cfg["sandbox"]["management"]["target"]["ip"],
            "Separate sandbox management endpoint required"
        );
    }
    let ui = net::server(&cfg["ui_tls"], false)?;
    let mtls = net::server(&cfg["receiver_tls"], true)?;
    let ui_addr = format!("{}:{}", util::s(&cfg, "ui_bind")?, cfg["ui_port"]);
    // The service address advertised to appliances may be routed to a pod.
    let bind = match cfg.get("listen_ip") {
        Some(_) => util::s(&cfg, "listen_ip")?,
        None => util::s(&cfg, "bind_ip")?,
    }
    .parse::<std::net::Ipv4Addr>()?;
    if command == "serve" && cfg.get("listen_ip").is_some() {
        ensure!(
            cfg["sandbox"]["provisioning"]["enabled"] == true && cfg.get("worker_ip").is_some(),
            "Routed listeners require a managed VE and pinned worker address"
        );
    }
    let app = Arc::new(engine::App::new(cfg.clone(), path, token));
    if command == "serve" && readiness::recover(&cfg).is_err() {
        eprintln!("Source journal unresolved. Inspect recovery in Studio.");
    }
    let mut threads = vec![
        server::listen(app.clone(), &ui_addr, ui, server::Role::Ui)?,
        server::listen(
            app.clone(),
            &format!("{bind}:{}", cfg["collector_port"]),
            mtls.clone(),
            server::Role::Collector,
        )?,
    ];
    for sim in cfg["simulators"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Simulator listeners required"))?
    {
        threads.push(server::listen(
            app.clone(),
            &format!("{bind}:{}", sim["port"]),
            mtls.clone(),
            server::Role::Simulator(util::s(sim, "backend")?.to_string()),
        )?);
    }
    if command == "demo" {
        threads.push(server::listen(
            app.clone(),
            &format!("{bind}:{}", cfg["demo_gateway_port"]),
            mtls,
            server::Role::DemoGateway,
        )?);
        println!("Synthetic demo only; no BIG-IP is contacted.\nOpen https://{ui_addr}\nTemporary demo certificate is self-signed.");
        if temporary {
            println!("Operator token: {}", app.token.as_str());
        }
    } else {
        println!("Insight Replay listening at https://{ui_addr}; live policy deployment disabled.");
    }
    let a = app.clone();
    threads.push(std::thread::spawn(move || a.watchdog()));
    if command == "serve" {
        let monitor = app.clone();
        std::thread::spawn(move || monitor.monitor());
    }
    let a = app.clone();
    ctrlc::set_handler(move || {
        a.cancel();
        a.shutting.store(true, Ordering::SeqCst);
    })?;
    while !app.shutting.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    app.cancel();
    while app.busy.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let cleanup = app.stop();
    if let Some(s) = app.session.lock().unwrap().as_mut() {
        s.purge();
    }
    if cleanup.is_err() && app.session.lock().unwrap().is_some() {
        eprintln!("Capture cleanup not verified; expired owned objects require recovery.");
    }
    for t in threads {
        let _ = t.join();
    }
    Ok(())
}
fn main() {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("Internal failure; inspect recovery status. No request contents logged.")
    }));
    if let Err(e) = run() {
        eprintln!("Startup/shutdown failed: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod integration_tests;

#[cfg(test)]
mod device_tests;
