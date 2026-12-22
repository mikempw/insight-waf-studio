mod benchmark;
mod device;
mod interfaces;
mod signing;
mod synthetic;
mod ucs;
use bigip_offline::{error, run, LIMIT};
use serde_json::{json, Value};
use std::{
    env,
    fs::File,
    io::{Read, Write},
    net::IpAddr,
    path::Path,
    process::{Command, ExitCode, Stdio},
    time::{Duration, Instant},
};

const USAGE: &str = "BIG-IP Offline 0.26.0-rc.26 · Rust
  bigip-offline serve PORT  (explicit loopback HTTP, BIGIP_OFFLINE_TOKEN required)\n  bigip-offline mcp  (stdio only)\n  bigip-offline review JOB.JSON  (use - for stdin)\n  bigip-offline inventory BIGIP.CONF
  bigip-offline benchmark MANIFEST --dry-run [--profile PROFILE]
  bigip-offline lab-probe USER@IP KNOWN_HOSTS IDENTITY --inspect-standalone [--export-ltm]
  bigip-offline benchmark MANIFEST USER@IP KNOWN_HOSTS IDENTITY --profile PROFILE --send-candidates --confirm-alignment
  bigip-offline benchmark MANIFEST --replay REPORT
  bigip-offline synthetic COUNT [--case INDEX]
  bigip-offline new-review-key NEW_PRIVATE_KEY
  bigip-offline review-signatures JOB TRUST [submit|approve|reject PRIVATE_KEY [--out NEW_RECEIPT]]
  bigip-offline ucs ARCHIVE NEW_DIRECTORY
  bigip-offline audit BIGIP.CONF
  bigip-offline merge BIGIP.CONF CHANGE.CONF
  bigip-offline transaction BIGIP.CONF CHANGE.TMSH [--rollback UNDO.TMSH] [--write-rollback NEW.TMSH]
  bigip-offline compare BIGIP.CONF REVISED.CONF
  bigip-offline certificate HOST CHAIN.PEM ROOTS.PEM [--public-key EXPECTED.PUB]
  bigip-offline waf PROPOSED.JSON [--previous BASELINE.JSON]
  bigip-offline irule BODY.TCL [--config BIGIP.CONF]
  bigip-offline compare-on-trusted-device BIGIP.CONF CHANGE.CONF USER@IP KNOWN_HOSTS IDENTITY --send-candidate --profile PROFILE [--network FILE] [--target VERSION] [--transaction]
  bigip-offline verify-on-trusted-device CHANGE.CONF USER@IP KNOWN_HOSTS IDENTITY --send-candidate --profile PROFILE --base RUNNING_EXPORT

Use --rollback FILE and --write-rollback NEW.FILE with transaction, merge or compare. Every net change requires a verified inverse. Use --change-report for review evidence and decision exits (1 blocked, 2 review).\nUse --suite CASES.CSV or --suite CASES.JSON for offline regression testing instead of --flow.\nUse --flow REQUEST.JSON with audit, merge, compare or transaction for an offline routing trace.\nUse --strict on audit, merge, compare or transaction to require clean coverage of relevant objects.\nOptions for inventory, audit, merge, compare and transaction: --network BIGIP_BASE.CONF --target 17.5.1.6\nUse - as CHANGE.TMSH to read commands from stdin.
Use --write-rollback to save a replayed script to a new file. Existing files are never overwritten.\nSSH is limited to explicit lab probes, trusted commands and live benchmarks. Use only an isolated lab VE.
Exit codes: 0 local pass or inventory, 1 local failure, 2 review, 3 input or transport error,
4 native verification returned nonzero. Native success is reported separately (exit 0).";
fn read(path: &str) -> Result<String, Value> {
    let mut s = String::new();
    let file = File::open(path).map_err(|_| error("input", 0, "Cannot open input file."))?;
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= LIMIT as u64)
    {
        return Err(error(
            "input",
            0,
            "Expected a regular text file up to 32 MiB.",
        ));
    }
    file.take(LIMIT as u64 + 1)
        .read_to_string(&mut s)
        .map_err(|_| error("input", 0, "Unable to read UTF-8 input."))?;
    if s.len() > LIMIT {
        return Err(error("input", 0, "File too large."));
    }
    Ok(s)
}
fn trusted_error(msg: &str) -> Value {
    json!({"mode":"trusted-device","status":"ERROR","native_verified":false,"message":msg})
}
fn target_ok(target: &str) -> bool {
    let Some((user, host)) = target.split_once('@') else {
        return false;
    };
    !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        && host.parse::<IpAddr>().is_ok()
}
fn compare_result(offline: Value, device: Value) -> Value {
    let observed = device["observed_message_id"]
        .as_str()
        .filter(|s| bigip_offline::messages::lookup(s).is_some());
    let same_code = observed.is_some()
        && offline["findings"].as_array().is_some_and(|findings| {
            findings
                .iter()
                .any(|f| f["f5_reference"]["message_id"].as_str() == observed)
        });
    // The device checks only the forward proposal. Keep rollback enforcement in the
    // combined exit status without calling a local rollback failure a disagreement.
    let predicted = offline["forward_status"]
        .as_str()
        .or_else(|| offline["status"].as_str());
    let (agreement, native_comparison) = match (predicted, device["status"].as_str()) {
        (Some("PASS"), Some("NATIVE_PASS")) => ("BOTH_PASS", "PASS"),
        (Some("FAIL"), Some("NATIVE_PASS")) => ("DISAGREE", "FAIL"),
        (Some("FAIL"), Some("NATIVE_NONZERO")) if same_code => ("MATCHING_MESSAGE", "FAIL"),
        (Some("PASS"), Some("NATIVE_NONZERO")) if observed.is_some() => ("DISAGREE", "FAIL"),
        (_, Some("NATIVE_NONZERO")) if observed.is_none() => ("INCONCLUSIVE", "NATIVE_NONZERO"),
        (Some("FAIL"), _) => ("INCONCLUSIVE", "FAIL"),
        _ => ("INCONCLUSIVE", "REVIEW"),
    };
    let status = match offline["status"].as_str() {
        Some("FAIL") => "FAIL",
        Some("ERROR") => "ERROR",
        Some("REVIEW") if native_comparison == "PASS" => "REVIEW",
        _ if native_comparison == "PASS" && offline["change_report"]["decision"] == "REVIEW" => {
            "REVIEW"
        }
        _ => native_comparison,
    };
    json!({"mode":"trusted-comparison","status":status,"forward_comparison_status":native_comparison,"agreement":agreement,"offline":offline,"device":device,"same_baseline_verified":device["unchanged"]==true,"native_verified":device["native_verified"],"basis":"Forward check only. Selected running exports must match the pinned snapshot."})
}
fn write_plan(report: &mut Value, path: &str, supplied: Option<&str>) -> Result<(), Value> {
    report["rollback_written"] = json!(false);
    if report["status"] != "PASS" {
        return Ok(());
    }
    let Some(script) = supplied
        .filter(|_| report["manual_rollback"]["status"] == "PASS")
        .or_else(|| {
            report["generated_rollback"]["script"]
                .as_str()
                .filter(|_| report["generated_rollback"]["status"] == "PASS")
        })
    else {
        report["status"] = json!("REVIEW");
        report["finding_count"] = json!(report["finding_count"].as_u64().unwrap_or(0) + 1);
        report["findings"].as_array_mut().unwrap().push(json!({"code":"ROLLBACK_UNAVAILABLE","source":"rollback","line":0,"level":"REVIEW","object":"","message":"Requested rollback file was not created. See generated_rollback for the reason."}));
        return Ok(());
    };
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(path).map_err(|_| {
        error(
            "rollback",
            0,
            "Cannot create rollback file. Choose a new, writable path.",
        )
    })?;
    if f.write_all(script.as_bytes())
        .and_then(|_| f.sync_all())
        .is_err()
    {
        return Err(error(
            "rollback",
            0,
            "Rollback write failed. Discard any incomplete output file.",
        ));
    }
    report["rollback_written"] = json!(true);
    Ok(())
}
fn load_json(path: &str) -> Result<Value, Value> {
    bigip_offline::document(read(path)?.as_bytes()).ok_or_else(|| {
        error(
            "json",
            0,
            "Expected a bounded JSON document with unique fields.",
        )
    })
}
fn execute(args: &[String]) -> Result<Value, Value> {
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    };
    match args {
        [m, count, rest @ ..] if m == "synthetic" => return synthetic::execute(count, rest),
        [m, t, h, i, flag, export]
            if m == "lab-probe" && flag == "--inspect-standalone" && export == "--export-ltm" =>
        {
            let device = device::Device::new(t, h, i)?;
            let profile = device.probe()?;
            let base = device.export_ltm(&profile)?;
            return Ok(
                json!({"status":"REVIEW","profile":profile,"base":base,"sent":0,"native_verified":false}),
            );
        }
        [m, t, h, i, flag] if m == "lab-probe" && flag == "--inspect-standalone" => {
            let profile = device::Device::new(t, h, i)?.probe()?;
            return Ok(
                json!({"status":"REVIEW","profile":profile,"sent":0,"native_verified":false,"notice":"Confirm build and sandbox identity independently. Store this profile separately."}),
            );
        }
        [m, path, flags @ ..] if m == "benchmark" => {
            let manifest = load_json(path)?;
            return match flags {
                [d] if d == "--dry-run" => {
                    benchmark::batch(&manifest, now(), None, |_, _| unreachable!())
                }
                [d, flag, file] if d == "--dry-run" && flag == "--profile" => {
                    let p = load_json(file)?;
                    let field = |key: &str| manifest[key].as_str().unwrap_or("");
                    device::align(
                        &p["profile"],
                        field("base"),
                        field("network"),
                        field("target"),
                    )?;
                    let mut result =
                        benchmark::batch(&manifest, now(), None, |_, _| unreachable!())?;
                    result["local_exports_match_profile"] = json!(true);
                    result["device_contacted"] = json!(false);
                    Ok(result)
                }
                [d, p] if d == "--replay" => Ok(bigip_offline::replay(
                    &manifest,
                    &load_json(p)?["recording"],
                    now(),
                )),
                [t, h, i, p, file, a, b]
                    if p == "--profile"
                        && a == "--send-candidates"
                        && b == "--confirm-alignment" =>
                {
                    let profile = load_json(file)?["profile"].clone();
                    let lab = device::Device::new(t, h, i)?;
                    benchmark::batch(&manifest, now(), Some(&profile), |mode, s| {
                        lab.verify(&profile, mode, s)
                    })
                }
                _ => Err(error("usage", 0, USAGE)),
            };
        }
        [m, path] if m == "new-review-key" => return signing::create(path),
        [m, job, trust, rest @ ..] if m == "review-signatures" => {
            return signing::review(job, trust, rest, now())
        }
        [m, path, out] if m == "ucs" => return ucs::load(path, out),
        [m, path] if m == "review" => {
            let text = if path == "-" {
                let mut s = String::new();
                std::io::stdin()
                    .take(LIMIT as u64 + 1)
                    .read_to_string(&mut s)
                    .map_err(|_| error("input", 0, "Expected a UTF-8 job."))?;
                s
            } else {
                read(path)?
            };
            return Ok(bigip_offline::job(&text, now()));
        }
        [m, host, chain, roots, rest @ ..] if m == "certificate" => {
            let key = match rest {
                [] => String::new(),
                [flag, path] if flag == "--public-key" => {
                    let k = read(path)?;
                    if k.trim().is_empty() {
                        return Err(error("public_key", 0, "Empty public key file."));
                    }
                    k
                }
                _ => return Err(error("usage", 0, USAGE)),
            };
            return Ok(bigip_offline::certificate::check(
                host,
                &read(chain)?,
                &read(roots)?,
                &key,
                now(),
            ));
        }
        [m, file] if m == "waf" => return Ok(bigip_offline::waf::check(&read(file)?, None)),
        [m, file, flag, old] if m == "waf" && flag == "--previous" => {
            return Ok(bigip_offline::waf::check(&read(file)?, Some(&read(old)?)))
        }
        [m, file] if m == "irule" => return Ok(bigip_offline::irule(&read(file)?, "")),
        [m, file, flag, base] if m == "irule" && flag == "--config" => {
            return Ok(bigip_offline::irule(&read(file)?, &read(base)?))
        }
        _ => {}
    }
    let usage = || error("usage", 0, USAGE);
    if let Some(m) = args.first().filter(|x| {
        matches!(
            x.as_str(),
            "inventory" | "audit" | "merge" | "compare" | "transaction"
        )
    }) {
        let n = if matches!(m.as_str(), "inventory" | "audit") {
            2
        } else {
            3
        };
        if args.len() < n {
            return Err(usage());
        }
        let strict = args[n..].iter().filter(|o| *o == "--strict").count();
        if strict > 1 || strict == 1 && m == "inventory" {
            return Err(usage());
        }
        let compact = args[n..].iter().filter(|o| *o == "--change-report").count();
        if compact > 1 || (compact == 1 && n != 3) {
            return Err(usage());
        }
        let opts = args[n..]
            .iter()
            .filter(|o| *o != "--strict" && *o != "--change-report")
            .collect::<Vec<_>>();
        if opts.len() % 2 != 0 {
            return Err(usage());
        }
        let mut target = None;
        let mut flow = None;
        let mut suite = None;
        let mut rollback = None;
        let mut output = None;
        let mut network = None;
        for opt in opts.chunks_exact(2) {
            match opt[0].as_str() {
                "--target" if target.is_none() && !opt[1].is_empty() => {
                    target = Some(opt[1].as_str())
                }
                "--write-rollback" if n == 3 && output.is_none() && !opt[1].is_empty() => {
                    output = Some(opt[1].as_str())
                }
                "--suite" if suite.is_none() && flow.is_none() && m != "inventory" => {
                    suite = Some(read(&opt[1])?)
                }
                "--flow" if suite.is_none() && flow.is_none() && m != "inventory" => {
                    flow = Some(read(&opt[1])?)
                }
                "--rollback" if n == 3 && rollback.is_none() => rollback = Some(read(&opt[1])?),
                "--network" if network.is_none() => network = Some(read(&opt[1])?),
                _ => return Err(usage()),
            }
        }
        let base = read(&args[1])?;
        let change = if m == "transaction" && args[2] == "-" {
            let mut text = String::new();
            std::io::stdin()
                .take(LIMIT as u64 + 1)
                .read_to_string(&mut text)
                .map_err(|_| error("candidate", 0, "Expected UTF-8 commands on stdin."))?;
            text
        } else if n == 3 {
            read(&args[2])?
        } else {
            String::new()
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut report = bigip_offline::verify_requests(
            m,
            &base,
            &change,
            network.as_deref().unwrap_or(""),
            target.unwrap_or(""),
            now,
            rollback.as_deref(),
            strict == 1,
            flow.as_deref(),
            suite.as_deref(),
        );
        if let Some(path) = output {
            write_plan(&mut report, path, rollback.as_deref())?
        }
        if compact == 1 && report["change_report"].is_object() {
            // A requested export can still fail on a no-op with no script.
            if report["status"] != report["change_report"]["status"] {
                report["change_report"]["status"] = report["status"].clone();
                report["change_report"]["decision"] = json!("REVIEW");
                report["change_report"]["finding_count"] = report["finding_count"].clone();
                report["change_report"]["finding_codes"]["ROLLBACK_UNAVAILABLE"] = json!(1);
            }
            return Ok(report["change_report"].take());
        }
        return Ok(report);
    }
    match args {
        [m, c, t, h, i, y, p, profile, b, base]
            if m == "verify-on-trusted-device"
                && y == "--send-candidate"
                && p == "--profile"
                && b == "--base" =>
        {
            execute(&[
                "compare-on-trusted-device".to_string(),
                base.clone(),
                c.clone(),
                t.clone(),
                h.clone(),
                i.clone(),
                y.clone(),
                p.clone(),
                profile.clone(),
            ])
        }
        [m, b, c, t, h, i, y, opts @ ..]
            if m == "compare-on-trusted-device" && y == "--send-candidate" =>
        {
            let mut mode = "merge";
            let mut net = None;
            let mut profile = None;
            let mut target = None;
            let mut it = opts.iter();
            while let Some(k) = it.next() {
                match k.as_str() {
                    "--transaction" if mode == "merge" => mode = "transaction",
                    "--target" if target.is_none() => {
                        target = Some(it.next().ok_or_else(usage)?.as_str())
                    }
                    "--network" if net.is_none() => net = Some(read(it.next().ok_or_else(usage)?)?),
                    "--profile" if profile.is_none() => {
                        profile = Some(load_json(it.next().ok_or_else(usage)?)?["profile"].clone())
                    }
                    _ => return Err(usage()),
                }
            }
            let p = profile.ok_or_else(usage)?;
            let target = target.or_else(|| p["target"].as_str()).ok_or_else(usage)?;
            let base = read(b)?;
            let raw = read(c)?;
            let network = net.unwrap_or_default();
            device::prepare(mode, &raw)?;
            device::align(&p, &base, &network, target)?;
            let offline = bigip_offline::verify_requests(
                mode,
                &base,
                &raw,
                &network,
                target,
                now(),
                None,
                true,
                None,
                None,
            );
            if offline["status"] != "PASS"
                || offline["rollback_gate"]["verified"] != true
                || offline["change_report"]["decision"] == "BLOCK"
            {
                return Err(trusted_error(
                    "Send blocked. Require a passing local proposal and verified rollback.",
                ));
            }
            let lab = device::Device::new(t, h, i)?;
            let native = lab.verify(&p, mode, &raw)?;
            let rehearsal = if mode == "transaction" && native["native_verified"] == true {
                let inverse = offline["generated_rollback"]["script"].as_str()
                    .filter(|_| offline["generated_rollback"]["matches_baseline"] == true)
                    .ok_or_else(|| trusted_error("No matching generated inverse."))?;
                Some(lab.rehearse(&p, &raw, inverse)?)
            } else {
                None
            };
            let observation = benchmark::observation(&offline, &native, target, mode);
            let mut result = compare_result(offline, native);
            if let Some(check) = rehearsal {
                if check["native_verified"] != true || check["unchanged"] != true {
                    result["status"] = json!("REVIEW");
                }
                result["basis"] = json!("Forward and combined forward/inverse validation only. No changes applied or live restoration proven.");
                result["rehearsal"] = check;
            }
            result["observation"] = observation;
            Ok(result)
        }
        _ => Err(error("usage", 0, USAGE)),
    }
}
fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let service = match args.as_slice() {
        [m] if m == "mcp" => Some(interfaces::mcp()),
        [m, port] if m == "serve" => Some(interfaces::serve(port)),
        _ => None,
    };
    if let Some(result) = service {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(3)
            }
        };
    }
    if args.is_empty() || args == ["--help"] {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let r = execute(&args).unwrap_or_else(|e| e);
    if writeln!(std::io::stdout().lock(), "{r:#}").is_err() {
        return ExitCode::from(3);
    }
    if args.first().is_some_and(|s| s == "synthetic") && r["operation"] == "verify" {
        return ExitCode::SUCCESS;
    }
    if r["status"] != "ERROR" {
        match r["decision"].as_str() {
            Some("BLOCK") => return ExitCode::from(1),
            Some("REVIEW") => return ExitCode::from(2),
            _ => {}
        }
    }
    ExitCode::from(match r["status"].as_str() {
        Some("PASS" | "LOADED" | "NATIVE_PASS") => 0,
        Some("FAIL") => 1,
        Some("REVIEW") => 2,
        Some("NATIVE_NONZERO") => 4,
        _ => 3,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn agreement_does_not_bypass_rollback() {
        let v = compare_result(
            json!({"status":"FAIL","forward_status":"PASS","findings":[]}),
            json!({"status":"NATIVE_PASS","native_verified":true}),
        );
        assert_eq!(v["status"], "FAIL");
        assert_eq!(v["forward_comparison_status"], "PASS");
        assert_eq!(v["agreement"], "BOTH_PASS");
    }
    #[test]
    fn compare_requires_explicit_opt_in() {
        assert!(
            execute(&["compare-on-trusted-device", "a", "b", "c", "d", "e"].map(String::from))
                .is_err()
        );
    }
    #[test]
    fn compare_agreement() {
        let pass = json!({"status":"PASS","findings":[]});
        let fail = json!({"status":"FAIL","findings":[{"f5_reference":{"message_id":"01070333"}}]});
        let good = json!({"status":"NATIVE_PASS","native_verified":true});
        let bad = json!({"status":"NATIVE_NONZERO","native_verified":false,"observed_message_id":"01070333"});
        assert_eq!(
            compare_result(pass.clone(), good.clone())["agreement"],
            "BOTH_PASS"
        );
        assert_eq!(
            compare_result(fail.clone(), good.clone())["agreement"],
            "DISAGREE"
        );
        assert_eq!(
            compare_result(fail, bad.clone())["agreement"],
            "MATCHING_MESSAGE"
        );
        assert_eq!(compare_result(pass.clone(), bad)["agreement"], "DISAGREE");
        assert_eq!(
            compare_result(pass, json!({"status":"NATIVE_NONZERO"}))["agreement"],
            "INCONCLUSIVE"
        );
        assert_eq!(
            compare_result(json!({"status":"REVIEW"}), good)["status"],
            "REVIEW"
        );
    }
    #[test]
    fn device_is_literal() {
        assert!(target_ok("lab@192.0.2.1"));
        assert!(!target_ok("lab@host"));
        assert!(!target_ok("-x@192.0.2.1"));
        assert!(!target_ok("lab@192.0.2.1;id"));
    }
    #[test]
    fn explicit_opt_in() {
        assert!(
            execute(&["verify-on-trusted-device", "a", "b", "c", "d"].map(String::from)).is_err()
        )
    }
    #[test]
    fn profile_required() {
        assert!(execute(
            &[
                "verify-on-trusted-device",
                "a",
                "lab@192.0.2.1",
                "hosts",
                "key",
                "--send-candidate"
            ]
            .map(String::from)
        )
        .is_err());
    }
}
