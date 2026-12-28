# Insight BIG-IP Studio 1.06

Studio displays **1.06**. Node, Compose and Helm use **1.0.6**. Both JavaScript dependency locks retain the 1.0 dependency tree. The Rust validation engine and historical appliance observations keep their own versions.

## Additional wizard coverage

The [coverage table](TASK-LIMITS-106.md) describes the 36 typed previews, 24 local comparisons and two hardware exclusions. Eighteen of those previews support a single live operation on a matching target. See the [five-module trial results](MCP-QUALIFICATION.md#five-module-ve-trials) for the eight most recent additions, failed runs and disk restoration records. The [backlog](VE-BACKLOG-106.md) covers 41 remaining VE changes and one read-only measurement. The [extended trials](MCP-QUALIFICATION.md#additional-106-operations) and [paired transcript](evidence/extended-106-live.json) document the exact scope and the earlier interrupted trials. The previous seven proposals retain their own release evidence. The [second campaign](evidence/additional-106-live.json) also requires [paired idle controls](evidence/idle-106-http.json). Test source 9490c2e includes the strict HTTP deadline and the APM partition fix. See [the incident and retest notes](MCP-QUALIFICATION.md#partition-and-settings-retests).

```sh
node --test --test-concurrency=1 test/extended*.test.mjs test/*-task-review.test.mjs test/*-operations.test.mjs test/operation-exercise.test.mjs test/fixture106-recovery.test.mjs
```

Use the isolated package walkthrough in `test/qa-ui106.py` for each target. It checks the original flows, all 62 additional forms and 18 eligible standalone review buttons and the held inverse-only URL update action. It blocks device calls. The MCP trials use two real BIG-IP VEs through a shared lab supervisor.

## Run Studio

Use the [connected operator guide](STUDIO-DEPLOYMENT.md) for Windows x64, Linux x86-64 and Docker on Linux amd64. The Linux archive extracts into `Studio-Operator-1.06`. The Windows ZIP extracts into `Insight Studio`. Check **Deployment status** for the local Temporal worker. Preserve the private controller and enrollment directories when updating an installation. Never reuse an active controller home from a second process.

For a disconnected workstation use the [standalone offline editor](STUDIO-OFFLINE.md). It checks modeled changes and cannot authorize an appliance write.

## Verify the build

Run these commands from the repository root with Node 24.18.0. Use a new output filename if the standalone artifact already exists.

```sh
node --test test/release-version.test.mjs test/rc73-readiness.test.mjs test/plan-qualification.test.mjs
node --test test/qa106-receipts.test.mjs test/scope106.test.mjs test/fixture106-recovery.test.mjs
node scripts/release-readiness.mjs
node scripts/rc88-offline-build.mjs Studio-Offline-1.06.mjs
```

Compare the build digest with [the published offline digest](STUDIO-OFFLINE.md#start-the-offline-editor). Follow [the connected package build instructions](STUDIO-DEPLOYMENT.md#rebuild-the-packages) for the native verifier, Temporal Server and PostgreSQL prerequisites.

## Evidence

The [1.06 qualification record](MCP-QUALIFICATION.md#studio-106-paired-trials) describes 60 recorded paired lab trials across three revisions, excluded attempts, recovery and test limits. The original records are in `evidence/studio-106-*.json`. The scope is 17 typed wizard tasks and one pool priority operation on standalone TMOS 17.5.1.6 build 0.0.25. Of the 62 additional tasks, 18 have completed single-operation campaigns. Statistics is read-only. [41 VE changes](VE-BACKLOG-106.md) and two vCMP tasks remain outside deployment. HA, fleet, policy publication, arbitrary commands and startup configuration remain excluded.

## Release checks and follow-up

1. In a built source checkout run the commands above. The default report checks packaged inputs and paired evidence. It never authorizes a device. Use `--general` separately for broader historical gaps.
2. On Linux run `node scripts/rc91-regression.mjs` with both native engines installed. Run the privileged isolation cases and integration tests separately.
3. From each extracted operator run Node with `--test` and the absolute source paths for `test/qa106-lease.mjs`, `test/qa106-startup.mjs` and `test/qa-crash106.mjs` separately. These exercises use disposable storage. Follow [the package walkthrough](https://github.com/mikempw/insight-waf-studio/blob/main/test/qa-ui106.md) for disconnected Chrome checks.
4. For real changes, check **Deployment status** on the selected controller. Confirm the worker is ready, enroll the intended device, and use **Check on enrolled BIG-IP**. Settlement requires verified readback, service checks and a durable receipt. Investigate any missing acknowledgement against the actual appliance before continuing.

The original Windows stall and a transient service response timeout remain incompletely explained. Retain the 2.5 second deadline and preserve failed samples. Follow-up qualification should exercise native customer enrollment on each platform and actual data traffic on new listeners. Do not infer either result from the shared attended SSH transport.
