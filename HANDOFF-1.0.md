# Insight BIG-IP Studio 1.0

## Changes after the 1.0.0 tag

[Application workspace](APPLICATIONS.md) adds application planning, local inventory comparison, multiple backends, request simulation and rollback review to both packages. It preserves the original live operator boundary.

The connected wizard runs on Windows x64, Linux x86-64 and Linux amd64 Docker. Use `studio.mjs` or the bundled Windows launcher. The connected operator now checks typed wizard transactions against the enrolled target. See [Studio deployment](STUDIO-DEPLOYMENT.md) for the setup, supported forms, evidence and limitations. The published tag and its original archive have not changed.

## Original operating boundary

Studio 1.0.0 ships the offline generator and validator, WAF builder and comparison tools, the connected Studio application and a separate Linux x86-64 operator. Use the [operator guide](OPERATOR-1.0.md) for enrollment, exact prerequisites, commands and recovery. The supported write is the running-only priority shift on the specific standalone HTTP service described there. This release does not support arbitrary production TMSH, HA writes or WAF policy deployment.

The browser shows **Release readiness**. An exact modeled priority transaction with a verified inverse points to the local operator. Simulation, Git review, an offline PASS and a sandbox validation-only result cannot dispatch it. The operator uses private, typed MCP requests without an HTTP endpoint. Each application requires a fresh target review and explicit acceptance of the traffic shift. Preserve the journal and receipt. No separate approval host is needed.

## Evidence

The paired observation file [live-1.0.json](evidence/live-1.0.json) contains only the service profile digest, build and module labels, synthetic response strings and outcomes. The devices were two real VEs on TMOS 17.5.1.6 build 0.0.25, one with ASM + LTM and one with APM + LTM. Each observed sequence covers a clean retained commit, a separate inverse, refusal of replay and automatic recovery when the changed health result is withheld. A failed compatibility repeat exposed the volatile VIP creation time, last modified time and assigned index. The compatibility fingerprint now generalizes those fields. The deployment receipt still binds full live state.

The original RC.94 records remain available in [deployment qualification](RC94-QUALIFICATION.md). Treat a client reconnect without mirroring as a warning on successful recovery. The measured planned handoff with healthy mirroring passed. The automatic takeover test experienced timeouts and ambiguous role reads. This release excludes automatic HA writes. Two historic interrupted operations remain recorded in the previous controller journal. Never reinterpret current tests as restoration of those past operations.

## Reproduce checks

Use Node 24.18.0 on Linux x86-64. Follow the build instructions in [README](README.md) for the two pinned Rust executables. The source checkout does not store the native binaries. The operator release archive contains the tested native engine and browser worker.

- Run `node scripts/release-readiness.mjs` for the scoped release. A missing engine, altered implementation or incomplete paired evidence prevents readiness.
- Run `node scripts/release-readiness.mjs --general` to inspect wider deployment requirements. The historical diagnostic deliberately exits with a hold.
- Run `node scripts/rc91-regression.mjs`, the integration tests and the Rust offline and replay tests. The privileged Linux checks require a disposable test directory.
- Build the offline editor with `node scripts/rc88-offline-build.mjs Studio-Offline-1.0.mjs` and compare [its digest](STUDIO-OFFLINE.md).
- Run `bash scripts/package-operator.sh Studio-Operator-1.0-linux-x86_64.tar.gz` in a clean Linux checkout. Check the published SHA256SUMS before using release files.

The 1,999 recorded comparisons, old review counts, prior Git observations and HA measurements are historical evidence. No claim of catalogue-wide live deployment, exhaustive MCPD emulation, hardware validation or hosted customer Git certification follows from this release.
