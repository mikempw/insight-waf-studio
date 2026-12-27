# RC.94 deployment qualification

Studio separates a model result, an observed sandbox exercise and permission to change a customer device. An offline PASS covers the modeled input. The pool priority change still carries the PRIORITY_EDIT review warning. A successful rehearsal never creates a production ticket.

## Check the release

Run `node scripts/release-readiness.mjs` to replay pinned lab evidence. Run `node scripts/rc82-preflight.mjs` on the enrolled Linux controller to include the current journal and protected sandbox decision. The first command cannot inspect a current appliance. Both commands return a nonzero status when the release is held.

The two historical lost-key incidents stay in the original journal. The protected RC.94 disposition covers the fixed sandbox service only. A zero count of active sandbox holds gives no customer deployment permission.

## Controller boundary

The host calls `runQualifiedPool(plan, evidence, context)` in [the private controller](lib/rc94-pool-controller.mjs). The browser cannot supply evidence, a transport, device credentials, file paths, command text or authority callbacks. The controller and service exchange four scoped MCP operations over a private channel. Each keeps its own durable SQLite journal. The service checks the original management journal under lock and refuses pending incidents. A missing or conflicting terminal receipt is unconfirmed. Inspect both journals before recovery. Never resubmit a write to discover whether it committed.

[Admission](lib/rc94-admission.mjs) requires the exact standalone TMOS 17.5.1.6 build 0.0.25 edit of member B in the lab pool from 5 to 15, the exact inverse to 5 and 16 probes. This is the only candidate operation. It cannot be generalized to different partitions, pool members, provisioning, HA or other builds. The general release ships with zero qualified customer operations.

A trusted Linux host must source all eight current records described by [the readiness checker](lib/rc47-readiness.mjs). Its local administrator can bind the authenticated records to a single request in `/etc/insight-studio/production-pool94.json`. The file must be root-owned with mode 0640 under protected directories. The controller reads it as a non-root user. Its canonical single-line JSON fields in order are format, uid, scope, adapter, records, issued and expires, followed by LF. The format is `studio.production.pool94`. The scope comes from `readinessScope`, the adapter identifies the loaded Studio code via `poolImplementation`, and records is SHA-256 over the exact serialized receipt object. Times are Unix milliseconds. Admission cannot outlast the shortest evidence deadline or 30 seconds after the management reservation began.

The file binds an existing authorization. It does not perform review, qualify the external device transport, supply a writer fence or replace the single-use dispatch claims. No production file was installed as part of qualification. A host must provide a backend that atomically checks the management epoch, configuration and profile when committing. The attended SSH driver serializes reads and commands. It cannot make that atomic guarantee, so it uses a separate handshake and mandatory compensation.

## Reproduce local tests

Use Node 24 with both pinned Linux Rust engines installed as described in [the README](README.md). Run `node scripts/rc91-regression.mjs` and `node --test --test-concurrency=1 test/*integration*.mjs`. The private deployment tests use a simulated device, simulated root file metadata and local SQLite journals. No test installs a production admission file.

## Live exercise

The two reserved lab VEs ran TMOS 17.5.1.6 build 0.0.25. Only their own temporary system disk copies received trust, provisioning, device group or failover changes. The host checked the original disk write counters before switching back. No HA test authorizes an automatic rollout.

### HA measurements

Each trial started with no LTM service objects. Studio measured A before the change, B after the priority edit, B after handoff and A after the inverse. Each stable phase required sixteen separate HTTP requests. The runner compared each VE's local service listing to its own pre-change value, and compared the peers after excluding only the local VS index. A synchronized removal had to return both service inventories to empty.

A separate transition test issued 120 new HTTP requests with a 450 ms timeout and 200 ms spacing. It also sent 122 requests with a one-second timeout over one established TCP socket, stopping on interruption without reconnecting. The diagnostic client used a ten-second deadline on its own socket. It never replaced a failed sample. During the automatic test the host paused only the active disposable guest for nine seconds and resumed it. Roles were sampled separately on rejoin, so two active reports do not establish the duration of a split election.

The first mirrored run failed despite both peers showing In Sync and the virtual server reporting mirroring enabled. F5BIGIP1 logged `01340004:3` with six local processing units and two remote units. F5BIGIP2 logged `01340002:3`. All primary mirror channels were closed. The approved lab correction used the local TMM count setting on the **temporary copy only**. Both guests reported two actual TMM units and two connected primary channels per guest before the repeated tests. This changed no VM CPU allocation. The original VEs retain their standalone provisioning.

| Trial | Failed new requests | Established socket | Rollback and cleanup |
| --- | ---: | --- | --- |
| Planned, no mirroring | 1 / 120 | Interrupted | Passed |
| Planned, mirroring configured, mismatched TMM counts | 1 / 120 | Interrupted | Passed |
| Automatic, mismatched TMM counts | 6 / 120 | Interrupted | Passed |
| Planned, four primary channels connected | 1 / 120 | 122 / 122 on one socket | Passed |
| Automatic, four primary channels connected | 6 / 120 | Interrupted | Passed |

The longer-lived diagnostic socket encountered a reset before alignment and a timeout after alignment during automatic takeover. Both automatic runs observed the peer active during the pause and two active reports immediately after resume. No LTM edits ran during that transition. Both tests required a fresh active/standby election and synchronized readback before the inverse. See [measurements](test/rc94-ve-handoffs.json) and [assessment](lib/rc94-results.mjs). A successful inverse does not establish uninterrupted availability.

### Repeat measurement and release criteria

The [three repeat runs](test/rc94-ve-ha-repeat.json) used the same two enrolled VEs on temporary disks. Each run required 16 consecutive correct HTTP responses before the edit, after the edit, on the new active peer and after the inverse. The observer recorded transport errors separately from unexpected HTTP responses. Times in the fault arrays are milliseconds since the observer started. Counts of missed requests do not measure the length of an outage.

| Handoff | New requests | Established connection | Assessment |
| --- | --- | --- | --- |
| Planned, mirroring off | 119 / 120 | Connection error | Warning. Reconnect clients |
| Planned, four channels connected | 120 / 120 | 122 / 122 on the original socket | Pass. The second connection also passed 115 / 115 |
| Automatic, four channels connected | 114 / 120 | Timeout | Hold for automatic takeover |

The final exercise suspended the active VE for nine seconds. The peer reported active during the pause. Sequential reads immediately after resume returned active from both peers. This leaves the election uncertain at that instant. It does not prove both peers served requests concurrently. The controller waited for an in-sync active/standby pair before the next edit. The one-second client timed out. Two separate clients with 10- and 32-second timeouts each completed 52 requests before timing out. These observations do not identify a TCP reset or its cause.

An unmirrored session can require reconnection. A temporary gap in new requests is a warning after verified recovery. The scorer also accepts a stricter failed-request budget or a session continuity requirement. It rejects incorrect responses, incomplete recovery, unavailable required mirrors, failed mirrored sessions and uncertain elections. None of the three outcomes grants deployment permission.

### Rechecking a local file

In **Configuration dry run**, use a versioned export for the intended target. If a file lacks a TMOS version header, Studio defaults to unknown. When the target is known to run 17.5.1.6, select it before verifying. This choice invalidates the prior review. A matching file header takes precedence. Without a known version the engine can generate a full member-list restoration instead of the one-member priority inverse. The browser test exercises both forms.

### Standalone workflow and failure recovery

After removing the temporary networks and disks, both original guests returned to their prior saved configuration and module sets. F5BIGIP1 also matched its earlier full running digest. F5BIGIP2's running digest differed across boots. The cause of that difference is unconfirmed. Two fresh reads matched before testing, and the fixed exercise used the new post-boot value without filtering any field. This does not establish continuity of the full running configuration across restarts.

The attended controller used the original enrollment and separate, expiring sandbox grants. Each trial bound the laboratory guest, boot, checkpoint, full running state, saved files, VM configuration, native binary and controller source. The isolation helper fenced management and moved only the enrolled guest's data ports to test bridges. It checked both boundaries while the workflow ran. Guest commands came only from the fixed MCP service.

The controller created a temporary IPv4 HTTP service and read back its pool and nodes. Rust and WASM checked the exported objects against the exact priority change and the one-member inverse. Both engines rejected an incorrect inverse offline. The guest checked the staged change and combined rollback without committing those dry runs. The test then committed the priority edit and verified the inverse under the same guard. Decisions remained REVIEW for the traffic impact. The research fixture never grants permission to execute a different customer plan.

The clean path checked 16 A, 16 B and 16 A responses on each VE. In the fault path, the device adapter deliberately withheld a successful response from the MCP service after a real guest commit. Both sides reconciled by inspection, issued one inverse, checked 16 restored responses and recorded recovery. No B sample is claimed during this fault. This test does not simulate loss of the host, a TCP interruption or a destroyed journal. See [workflow results](test/rc94-ve-workflows.json).

### Guarded transaction repeat

After the repeat HA tests, the host verified the original disks had received no writes during testing, restored the original VM configurations and removed the temporary disks, test networks and trial snapshots. The original module sets and TMM counts returned. F5BIGIP2 again had a different running digest across restart. Two post-boot reads matched. All 28 recorded fields matched the new baseline after the standalone trials.

The [guarded repeats](test/rc94-ve-transactions.json) ran on both original VEs. The separate Studio writer lock checks contention, directory identity and guest boot. The service validates each fixed edit in a native interactive TMSH transaction, checks readiness, active role, lock and expected configuration immediately before submit, then verifies readback. Each guest completed one clean trial and one lost acknowledgement. Each trial recorded one commit and one inverse. Both journals ended in RECOVERED and passed SQLite quick checks.

The lock coordinates Studio processes. It cannot prevent a separate administrator or internal process from writing between the state check and submission. The trials also do not establish recovery after a controller crash. No independent customer operation, retained production change or live traffic on a customer network was tested.

### Release decision

Keep general production deployment and HA rollout disabled. The planned handoff passed with connected mirrors. Automatic takeover still has a session timeout and an uncertain election. The production backend must also exclude competing writers through commit and recovery. The sandbox path verifies an isolated operation with a mandatory return to baseline. It never retains a live production change. No customer target was contacted, and no 1.0 tag was issued.
