# Studio 1.0.0-rc.9 and Replay 0.13.0

**Decision on December 17, 2026** — Local qualification passed. Keep deployment in an isolated lab until the appliance, deployment and operational checks below pass. The GitHub update contains source only. Rebuild both components.

## Repeat the checks

Use a disposable Linux host with swap disabled, a local writable filesystem and free loopback ports 8080 and 8011. Install Node 24, the Rust toolchain in `replay/rust-toolchain.toml` with Clippy and rustfmt, a C build toolchain, OpenSSL, Tcl, Python 3 for the XML tests, and Playwright with Chromium. Use `CHROMIUM_PATH` if Chromium is installed outside Playwright. Build dependencies must be available to Cargo.

```sh
bash test/qualify.sh
```

The script clears device, authentication and controller settings for the test processes. It uses temporary data directories and local fixtures. It stops on failed assertions, missing dependencies or unavailable test services. To run just the Node benchmark, use `node test/performance.mjs`.

## Local performance

Linux x86-64, Node 24.24.0, Rust 1.99.1. Both revisions used the same benchmark on the same host. Each row uses one warm-up and 20 timed runs. Values are milliseconds, with nearest-rank percentiles. Host scheduling affects these results.

| Operation | RC.8 median | RC.8 p95 | RC.9 median | RC.9 p95 |
| --- | ---: | ---: | ---: | ---: |
| 100 requests | 50.20 | 110.69 | 19.57 | 23.21 |
| 1,000 requests | 331.77 | 424.42 | 33.99 | 37.60 |
| 2,000 requests | 618.60 | 683.25 | 49.11 | 55.21 |
| Report on 1,000 events | 5.97 | 8.17 | 5.34 | 6.77 |
| Report on 5,000 events | 27.69 | 39.51 | 26.94 | 45.53 |

The local comparison parses both JSON policies and the entire capture, evaluates both policies and builds the result. Each policy has 1,000 explicit URLs. The draft lowers an array length limit. The benchmark checks that exactly half the requests gain a block flag, none lose one and no request needs manual review. A p95 at or above the wizard’s 20-second timeout fails the test. Indexes are built once per policy. Duplicate names, case ambiguity and wildcard rules still require explicit handling. NDJSON blank lines no longer hide late requests or bypass the 2,000-request limit.

At 5,000 events, the report median was similar and the measured p95 increased from 39.51 to 45.53 ms. Repeat on the deployment host before attributing tail latency to a specific change. Report times include full chain verification, counts and selection of the newest 250 events. The verification cost grows with the entire history and occupies the Node event loop. Test your intended retention period and concurrent use before choosing capacity. These timings exclude UI rendering, device latency and signature inspection. They cannot predict BIG-IP throughput or safe capture rates.

## Failure and security review

| Control | Local evidence |
| --- | --- |
| Saved revisions | Twelve simultaneous saves survived restart. A second RC.9 process could not share the directory. Forced termination released the writer lock, preserved a completed save and invalidated its session. A changed revision digest prevented startup. |
| Storage | A forced rename failure removed the temporary file, left the revision list unchanged, disabled ordinary changes and returned HTTP 503 on the health check. Successful writes flush the file and parent directory. A failure after rename requires checking the committed state before retrying. |
| Audit continuity | Tested a missing database, missing sealed head, external changes, altered events and truncation. An RC.8 chain of 260 synthetic events retained its head and latest page on upgrade. Event 261 verified after restart. |
| Identity | Tested named and proxy sessions, origin, cookie binding, role denials, logout, token rotation and blank secret paths. Repeated sign-ins now replace only the same account’s sessions. The application rechecks credentials after receiving the request body. |
| Emergency stop | A loopback controller received one stop during an audit outage. A normal change failed and the signed-out session could not repeat the stop. Chromium displayed the storage warning. |
| Collector | Replaced single-byte reads with bounded chunks. Tested split frames, several frames per read, 240,000-byte frames including newline, incomplete lines, count and time limits, and meter failure. Capture metering includes partial bytes. Rejected capture framing marks a gap. |
| Replay | The release binary passed the unchanged case and detected a blocked upload, weakened protection and incorrect routing. All four runs verified cleanup and purge in 1.26–1.52 seconds each. These were synthetic three-record runs over loopback with mutual TLS. |

See [release checks](RELEASE-CHECKS.md) for the full test scope. This review covered application controls and local failure behavior. Independent security assessment, dependency and image scanning, and sustained appliance testing remain open.

## Upgrade and incident response

1. Complete or stop outstanding jobs. Verify source cleanup, sandbox restoration and traffic purge. Stop Studio and back up the entire data volume, including hidden files. Escrow the audit key separately. Keep the matching image and configuration.
2. Start one RC.9 instance on the restored local volume. Keep earlier builds stopped. The writer lock uses `writer.sqlite`. Leave it in place. After successful initialization, `.audit-initialized` guards against silent replacement of a missing audit database. Existing RC.8 data needs no manual schema conversion.
3. Check health, sign in, compare the audit head against the prior trusted record and verify saved revisions. Check the controller for outstanding recovery work before starting another capture.
4. On a storage warning, pause changes. For an active capture, the signed-in operator can use **Emergency stop and purge**. Existing role, session and job checks remain in effect. If audit logging fails, emergency stop and logout emit limited metadata to standard error. Preserve those logs separately. A queued response requires follow-up verification. If the session or service is unavailable, use the [controller recovery procedure](READINESS.md).
5. Preserve the affected data for investigation. Check free space, filesystem health, key mounts and device state. Restore a verified backup while stopped if necessary. Do not delete the marker, lock, audit history or key to force startup. Reconcile any interrupted changes before reopening access.

A local chain cannot establish whether an entire volume was rolled back to an earlier valid copy. Keep independent checkpoints. A forced process exit tests process recovery only. Rehearse power loss, full disks, restore from backup and controller loss on the intended platform.

## Remaining release gates

- Build and exercise the Docker image and Compose overlays on the intended host. Verify resource limits, startup, restart, volume persistence and monitoring.
- Qualify the target TMOS and hotfix combinations on a licensed source lab and isolated sandbox VE. Verify effective policy round trips, traffic fidelity, safety cutoffs, cleanup and restoration under realistic load. HA remains blocked.
- Validate the actual identity provider, gateway, access revocation, external audit retention and incident process. Complete independent review, SBOM, provenance and signed distribution before GA.
