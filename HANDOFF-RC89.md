# Insight BIG-IP Studio RC.89

RC.89 packages the scoped LTM pool MCP client from [the RC.88 development branch](https://github.com/mikempw/insight-waf-studio/pull/36). The connected app, standalone editor, Node package, Helm chart, and Compose image identify this candidate as 1.0.0-rc.89. Existing script names and recorded evidence retain their original identifiers.

## Run and check

Use [Start here](START-HERE.md) for the connected app and [Studio Offline](STUDIO-OFFLINE.md) for the standalone package. The browser tab, verifier and release readiness panel show RC.89. On Node 24.18.0, run the following checks from the repository root.

~~~sh
node --test test/release-version.test.mjs test/rc73-readiness.test.mjs test/rc88-offline-distribution.test.mjs test/rc88-deployment*.test.mjs
~~~

The version test compares the package and lockfiles with deployment metadata, both UIs and the documented offline artifact digest. Rebuild the offline package and update its digest whenever bundled assets change.

## Installation and results

The connected app at [port 8080](http://localhost:8080/) runs commit a5d1724. A copy-based upgrade preserved the RC.88 container and volume. The Docker health check passed. Installed assets matched the commit after accounting for the server's two HTML attributes for authentication and local summary mode.

The focused run passed 66 Node tests, including native forecast replay and unseen offline cases, and eight Rust tests. Windows and WSL produced identical standalone packages. Chrome checked both editions at desktop and phone widths, including generation, correction, downloads and five guided workflows. The standalone tests also covered WAF import, export, diff and undo. Among 80 wizard entries, 17 had modeled checks, 62 remained on hold and one opened the policy editor.

The local Windows session blocked the standalone restart. The previous service on port 8081 still serves RC.88. The RC.89 package passed browser tests on temporary port 8082. The test server exited. Use [the offline instructions](STUDIO-OFFLINE.md) when switching versions. Browser drafts are specific to the origin.

## Verify the pinned Rust worker

The validation crate stays at 1.0.0-rc.88 because changing Cargo package metadata changes the WebAssembly binary tied to the recorded forecasts. Run `bash scripts/check-validation-worker.sh` with Rust 1.92.0, wasm32-unknown-unknown, Clang 18 and the original cached dependencies. The historical build used a temporary Cargo workspace rooted at offline and a WSL Cargo cache under /tmp/insight28-cargo. Build paths can affect the embedded diagnostics. The expected worker SHA-256 after LF normalization is `ca578cb7f3b00e2596c60977ee492ac4da533ed22bccf860048f36b16140925f`.

## Live deployment

Live writes remain disabled. [The deployment controller](RC88-LIVE-DEPLOYMENT.md) has been tested with a separate simulated MCP process. The production service, atomic device write path and independent authorization still require integration and qualification. Both original appliances remain quarantined and all 73 recovery reviews remain open.

[RC.88 results](HANDOFF-RC88.md) describe the previous validation-only trials on two TMOS 17.5.1.6 VEs. RC.89 adds no new device observations or live rollback evidence.
