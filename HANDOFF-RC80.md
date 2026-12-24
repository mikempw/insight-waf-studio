# Insight BIG-IP Studio RC.80 handoff

## Local installation

On 2026-12-23 the branch rc80-appliance-parity in C:\Users\mikew\Projects\insight-rc28 was installed at http://localhost:8080/ under WSL. Work is local. The running container insight-studio-rc80 uses image sha256:4daaf6583501826aca43688c232ded00b1b8564f8d4582bfaa7f304a1d4d41a9 and volume insight-studio-rc80-data. The previous container insight-studio-rc79-studio is stopped with its original volume intact. The local switch script is /home/mike/insight-rc80-ui/update.sh. Its rollback argument switches back to the prior volume and leaves subsequent RC.80 edits in the new volume. This restores the app only. Device writes remain disabled.

The health check passed. The seven changed public assets matched the container files. The server serves index.html at / with lab and local summary attributes injected. The rendered response matched those substitutions. The disposable QA service on port 8011 was stopped.

## Results and reproduction

Read [RC80.md](RC80.md) for paired MCPD observations and [HANDOFF-RC79.md](HANDOFF-RC79.md) for journal history, test prerequisites and machine layout. Do not republish expired receipts. Keep raw observations, pins and device exports outside Git.

* Node 24.18 passed 641 tests with six privileged skips. Running the RC.75 through RC.77 suites as root passed all 52 including those six. The RC.79 upgrade, container recovery and network-isolated smoke checks passed. Expected blocked inputs stayed blocked.
* Rust 1.92 passed 417 offline and 41 replay tests. A second clean target directory produced byte-identical WebAssembly. Regenerate public/offline-worker.js with scripts/worker.py after a locked WASM build, then run node test/qualification.mjs to refresh the corpus fingerprint. An old fingerprint failed the regression suite until refreshed.
* Chrome passed all five guided workflows at 1280 and 375 pixels on the installed service. The rules test covered 19 exact batch matches, nine models and six invalid or unsupported inputs. The module walkthrough found 70 held tasks, nine modeled tasks and one policy handoff. Navigation coverage does not qualify those 70 operations.
* The browser suites also covered recovery, policy creation and comparison, import and export, replay, role and approval flows, mobile preview, readiness, the qualification viewer and historical LTM cases. Mock and historical results carry no fresh device authority.

Run these in WSL with the original environment. Use a disposable service for the mutating browser fixtures described in RC80.md.

~~~bash
node --test test/*.test.mjs
node test/rc61-upgrade.mjs --rc79
cargo test --locked --offline --manifest-path offline/Cargo.toml
cargo test --locked --offline --manifest-path replay/Cargo.toml
node scripts/disposition-check.mjs --local-summary
node scripts/release-readiness.mjs
~~~

## Before production

The diagnostics return a hold with two quarantines, two pending and zero dispositions. The release report had no evidence errors and no qualified production operation. Preserve the original journal and investigate the lost-key incidents through the existing recovery process. Follow the outstanding gates in scripts/release-readiness.mjs, including current inventory, historical update drift, signed recovery, adapter review, live rollback, HA continuity, fleet recovery, identity, Git, operations and security review. A successful validation-only transaction cannot establish those outcomes. Only the two reserved VEs are in scope. Keep all other VMs untouched.

The next offline priority is to add paired cases for held tasks, one dependency set at a time. Retain any rejection and its corrected case, verify the inverse separately and distinguish a setup-dependent command from a standalone appliance observation.
