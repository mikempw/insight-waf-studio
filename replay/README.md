# Insight Replay — Rust 0.15.0

For mounted operator and management token files, see [RC.12.1 secret rotation](../ENTERPRISE.md#secret-rotation). For a dedicated registered VE, use [sandbox provisioning](../PROVISIONING.md). For the Studio workflow, follow [Guided capture and replay](../GUIDED-REPLAY.md). These instructions also cover the standalone controller.

A native Rust controller and browser UI for temporary BIG-IP traffic capture and sequential WAF change testing on **one sandbox VE**. No Python runtime is used. This is a tested lab build, not a production-certified release.

## Start the demo on Ubuntu 24.04 / WSL2 (x86-64)

Extract this ZIP, open **Ubuntu** in Windows Terminal, and enter the extracted `insight-replay-rust` directory. Do not use Docker Desktop's internal Linux distribution or native PowerShell to run the Linux binary.

```bash
chmod +x bin/insight-replay-linux-x86_64
./bin/insight-replay-linux-x86_64 demo
```

Open **https://localhost:8443** in your browser. The demo generates its temporary certificates in anonymous memory, so the browser shows a certificate warning. Accept that warning **only for this local synthetic demo**. Copy the operator token printed in the terminal into the UI. Production requires trusted certificates.

The supplied executable was built on Ubuntu 24.04 x86-64 (glibc 2.39). On another Linux architecture/distribution, compile the source with Rust using the instructions below. No virtual environment or pip installation is needed.

If startup reports enabled swap, disable it on the Linux host before retrying. For WSL2, set `swap=0` in the `[wsl2]` section of `%UserProfile%\.wslconfig` (preserve other settings), then run `wsl --shutdown` in PowerShell and reopen Ubuntu. This restarts all WSL distributions. Verify with `cat /proc/swaps`: only the heading should remain. Do not bypass this check with a flag.

Demo flow:

1. Connect using the terminal token. The capture parameters are prefilled.
2. Click **Ingest baseline**. This is synthetic; no BIG-IP is contacted.
3. Click **Queue proposal**, **Start capture**, then **Add synthetic traffic**. Wait for three cases.
4. Click **Stop & verify cleanup**, then **Run baseline → candidate**. The default candidate should PASS.
5. Select **Block legitimate upload**, **Allow expected attack**, or **Route to wrong backend**, and run again. Each should FAIL.
6. **Final test & purge** runs the comparison and removes cases, keys and detailed results after restoration. Only the final verdict remains. **Cancel & purge** cancels work and cleans up before purging.

The demo runs real HTTPS/mTLS sockets for capture, WAF evidence, replay, and backend fixtures. The WAF decisions and BIG-IP management operations are simulated. It does not evaluate actual F5 signatures.

## Included

| Component | Behavior |
|---|---|
| Rust service and UI | Same-origin HTTPS UI; bearer-authenticated control API; token kept in tab memory |
| Capture configuration | UI fields generate full session-specific iRule, allowlist, pools, Server SSL profile and internal encryptor virtual |
| Production deployment | API create/readback/attach; owned-object cleanup; preserves unrelated attached iRules |
| Automated policy ingestion | Discover direct policy, compare software/signatures, inline XML export/import, verify roundtrip, attach/apply on sandbox |
| Retained traffic | AES-256-GCM ciphertext in RAM; dedicated locked key page; explicit purge |
| Collector and fixtures | Required client certificates plus SHA-256 certificate role registration |
| One-VE replay | Baseline first, candidate patch/apply second, then restore original reviewed fields |
| Verdict | Deterministic response/backend receipt/WAF evidence checks; missing evidence yields INCONCLUSIVE |
| Crash protection | Persistent metadata-only recovery marker before sandbox mutations; blocks further tests on unresolved recovery |
| Production WAF deployment | **Disabled**; no approve-and-apply endpoint |

## Build from source

Install Rust using your organization's approved toolchain provisioning method. `rust-toolchain.toml` pins the compiler used for this build. A C compiler/linker is also needed (`build-essential` on Ubuntu).

```bash
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
./target/release/insight-replay demo
```

The UI and iRule templates are embedded in the executable. `Cargo.lock` is included. Runtime does not require internet access. There is no external AI or telemetry integration.

## Live operation

Read [LIVE_SETUP.md](docs/LIVE_SETUP.md) before connecting a device. Use a separate isolated licensed sandbox VE. Use the example configuration as a template; do not overwrite an existing controller configuration without preserving its stable owner ID and recovery metadata.

```bash
cp examples/live.config.json live.config.json
# Edit addresses, certificate paths, environment-variable names, and sandbox scope.
# Ensure the configured recovery-marker directory exists and is writable.
read -rsp 'Operator token (32+ characters): ' INSIGHT_OPERATOR_TOKEN; echo
export INSIGHT_OPERATOR_TOKEN
read -rsp 'Production API token: ' INSIGHT_PROD_TOKEN; echo
export INSIGHT_PROD_TOKEN
read -rsp 'Sandbox API token: ' INSIGHT_SANDBOX_TOKEN; echo
export INSIGHT_SANDBOX_TOKEN
./bin/insight-replay-linux-x86_64 serve live.config.json
```

The configuration file and its directory must be writable by the controller for atomic setup/baseline updates. Tokens are referenced by environment variable name and are not written to config. Run one controller against a given application and use an exclusive maintenance/testing window. Rule-list read/patch/read verification is not an atomic BIG-IP compare-and-swap transaction.

## Scope and limits

- Linux only. The WSL quick start uses Ubuntu, not native Windows.
- One active session per controller; capture 1–600 seconds; total retention up to 3600 seconds; default ciphertext cap 16 MiB; up to 2000 cases.
- Bounded HTTP/1.x requests/responses with known lengths, bodies up to 64 KiB. HTTP/2, chunked/streaming bodies, malformed wire-level traffic and WebSockets are unsupported.
- Reaching the case/ciphertext limit requests early capture stop and cleanup. The UI shows the limit reason, and the comparison cannot report PASS with a capacity gap. Network export can continue briefly until the controller detaches the iRule; this is not a device-wide bandwidth limiter. A quarter of the vault is reserved for replay/undo metadata, so capture admission stops near 12 MiB under the default 16 MiB vault cap. The byte cap covers the encrypted vault, not total process RSS.
- The capture iRule samples the first eligible request per client connection, with a per-TMM rate cap. A five-minute sample is not proof of complete workload coverage.
- Default editable policy field is **enforcementMode**. Individual signature subresources, arbitrary WAF edits and arbitrary LTM changes are not automatically unlocked. Additional fields/resources need explicit reviewed snapshot/edit scopes and lab validation.
- Replays do not preserve original client IP, TLS handshake, session history, application state, bot behavior or behavioral-learning state. Instrumentation headers are added.
- Backend fixtures return captured responses; they do not execute application business logic. Inaccessible real backends are therefore supported only within this fixture-based scope.
- A separate per-session worker process is **not implemented** in this release. Session ownership and cleanup are in one Rust process. See the memory guarantees and limitations in [SECURITY.md](docs/SECURITY.md).
- Real BIG-IP/TMOS testing, browser visual testing, independent security review, load/HA testing and production certification remain outstanding.

See [VALIDATION.md](docs/VALIDATION.md), [API.md](docs/API.md), and [SECURITY.md](docs/SECURITY.md).

## URI filter (0.7.1)

In **Capture setup**, choose **Exact path** (e.g. `/upload`, including any query string) or **Exact URI** (e.g. `/catalog?category=books`, matching the query literally). The selected path must already be present in the host/path allowlist. Click **Preview objects**, then **Validate & save**, before creating a new session. Existing configurations without a URI filter behave as before.

Matching is case-sensitive, with no URL decoding, wildcard, regex or query-parameter reordering. Filtering runs before HSL opening/body collection and is checked again by the receiver. It does not alter WAF evaluation or backend routing. The existing first-request-per-connection limit still applies: a matching URI later on an already-used keep-alive connection is not captured. Filter configuration persists; do not enter credentials or sensitive query values.
