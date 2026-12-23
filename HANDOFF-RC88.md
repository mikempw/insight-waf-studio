# Insight BIG-IP Studio RC.88

Local branch `rc88-prospective-requalification` builds on [RC.87](HANDOFF-RC87.md) at ccadc1f191a3f3959ad2dcd24a0f0c54ffc9cbaa. The intended scope is a prospective sandbox validation check on the two original Virtual Editions running TMOS 17.5.1.6 build 0.0.25. A successful candidate run permits no change to production or sandbox configuration. All earlier failures remain recorded.

## Paired results

Both the [initial run](test/rc88-live.json) and [repeat run](test/rc88-repeat.json) recorded the same 92 outcomes. Each VE accepted 40 service and inverse batches and rejected two invalid VLAN controls. ASM + LTM additionally accepted eight platform batches. The final native build was used in the repeat run. The two runs agreed on profile-specific drift and all 28 object listing results. Each window ended with unchanged measured state. No continuous lock or equality of all raw state between separate windows was inferred.

The [APM run](test/rc88-access-live.json) adds eight outcomes on APM + LTM. URL filter and webtop creation, each alone and with cleanup, validated and were discarded. Two access profile and policy creation variants validated and were discarded. MCPD rejected the combined creation and deletion sequence for both with default system profile error `01070295:3`. The initial typed run stopped at submission at 17:28:57 UTC. A diagnostic repeat at 17:31:02 captured the error code. The final trial at 17:33:33 checked for the exact error, profile and batch prompt, ended each rejected PTY session, and rechecked both VEs. Neither rejection counts as acceptance. The correction is to keep creation and recovery separate. RC.46 used a merge followed by separate cleanup. No committed recovery was repeated here.

The interactive verifier now warns on a simple create and delete of the same APM profile within a batch. This check recognizes ordinary unquoted names. It does not extend the raw command grammar. Use the declaration model for supported policy and profile pairs.

## What can be established today

The [pair inspector](test/rc88-pair.mjs) repeats the trusted VM mapping, provisioning, readiness, configured inventory, runtime inventory and historical journal checks. It compares original scoped LTM and network hashes against the archived observations. Where a precise prior software update status difference has been diagnosed, the historical mismatch remains visible. The current raw running hash participates in every new state comparison. No rewritten hash is accepted for recovery.

The [service trial](test/rc88-trial.mjs) checks the pair before testing, between devices and after testing. A distinct challenge binds each inspection. The original controller journal stays locked against competing local mutations. The trial checks each device against the sampled state before it releases the fixed validation batches. No external management-plane exclusion is inferred from that database lock. The results include only a digest of the redacted observation sequence, fixed suite identifiers and summary fields.

The [settings trial](test/rc88-settings.mjs) compares both devices again and checks 14 fixed object families on each. A readable listing alone proves neither object existence nor usable readback for every change. If effective ASM/LTM settings differ from the fixed fixtures, the controller skips those platform transactions and the evidence collector refuses the run. All submitted transactions must be validated and discarded. Repeat inventory and raw snapshots must agree.

## Repeating the trials

Use the original attended Linux controller with the approved manifest digest from separate custody, the pinned host-keys file and three established private SSH multiplex sockets in original order. See [RC.58](RC58.md#reproduction) for transport prerequisites. Use a new private receipt directory and the original journal. Do not supply a password or configuration text to the tool. The SSH transport disables fallback connections.

```sh
node scripts/rc82-preflight.mjs
node scripts/disposition-check.mjs
node scripts/rc88-recheck.mjs "$MANIFEST_DIGEST" "$PINS" "$FIRST_SOCKET" "$SECOND_SOCKET" "$HOST_SOCKET" "$NEW_RECEIPT_DIRECTORY"
```

To run just the separate APM checks, repeat the last command with a different new directory and append `--access`. This selects the fixed noncredential APM tool. It checks the original VM pair on entry and exit, and permits the secondary only. It needs readable APM families, the default logging dependency and no conflicting QA objects. The URL filter was originally recovered in a four-module profile. An APM + LTM discard cannot substitute for that profile.

The first two commands return 1 while the holds are in effect. Exit code 2 requires investigation. Inspect the actual pair, current archive agreement and controller status before any rehearsal. The recheck requires the built native verifier at `offline/bin/linux-x86_64/bigip-offline`. It invokes only the two fixed MCP tools. The collector requires original owner-only receipts less than an hour old and rejects incomplete or substituted suites. Content consistency does not authenticate an independent witness. Never overwrite an earlier run to hide an error.

## Remaining review cases

The historical corpus has 993 strict passes out of 1,067 cases. None of the 74 open reviews earned a strict pass. Each has a next action.

| Cases | Evidence still needed |
| ---: | --- |
| 29 | Health and traffic behavior for two zero timers, nine pool capacity cases and 18 IPv4 mask cases |
| 18 | Active enforcement for the intended WAF behavior, including both allowed and denied traffic |
| 2 | Real LDAP binds and restoration using protected secrets |
| 17 | Usable object listings under the original module combination |
| 7 | Three missing explicit prior values, two first-use residue checks and two already-enabled settings |
| 1 | Physical vCMP hardware |

The first 49 have historical live recovery evidence. Service behavior remains a distinct requirement. The dashboard now offers four scenarios for each of 17 unavailable readbacks and two credential cases. Selecting a scenario shows advice only. No directory password, device export or key is collected. An LDAP template still needs a controlled directory, genuine bind checks and verified restoration. Missing provisioning cannot be simulated into existence on the VEs.

Three earlier conditional NTP and URL database controls remain available. Analytics additionally requires an existing stanza, all three original effective settings and the specific observed change shape. Missing or empty input remains blocked. Two SSLO cases now demonstrate how to omit an already-enabled setting. Disabling SSLO in those cases would change the baseline. Neither change addresses first-use residue. vCMP requires physical hardware.

The 47 operational and WAF alternatives from RC.87 remain available. Changing a monitor, pool or WAF enforcement decision can alter behavior. Use representative traffic before relying on a correction. A merge check or transaction discard cannot prove live traffic, HA continuity or committed recovery.

## Historical incidents and re-entry

Neither incident has its original saved recovery plan. RC.52 lacks a pinned challenge and independent authority. RC.56 lost signing material before service proof. A present-day sample cannot reconstruct those observations. Never edit the original journal, replace its inventory, construct a substitute signing identity, or present a new trial as proof of those recoveries.

Retiring incidents as unverified still requires independent custody, an externally enforced exclusive writer lock and the signed review workflow in [RC.86](HANDOFF-RC86.md). The current exact-baseline gate still fails on the primary. Re-entry for writes would require an independently validated admission path for a new baseline and a mechanism to establish actual restoration and service continuity under that lock. The existing prospective review has no write authority. Production remains blocked.

## Test environment

The clean-source builds at b069c27 used Node 24.18.0, Rust 1.92.0 and Clang 18 for WebAssembly. The two builds agreed byte for byte on the native simulator, bundled browser worker and replay binary. The service trial began before the final analytics-only platform work and used native verifier digest `da6ddf483df015e0784827ee67b589b22077a52ff2cb386b34f361e461f9dfd`. The final native binary at `873d0801429a2b4c67d701a2c04ffe11d37905d93b11af099f69d6b9842cf4d7` reproduced the strict service and inverse checks locally using the synthetic baseline. The final browser worker at `1fd526dae8522c013b47372b7ab92aef2e0112406d75a3388155cd23aa24b60d` also passed the service regression. Native preflight did not authorize a deployment. It returned REVIEW with the expected modeled inverses. The MCPD checks use the fixed TMSH batches independently of the Rust model.

The first service trial used the exact profile, journal, runtime and challenge checks in the inspector. Additional defensive checks on the shape of in-memory reports and the shared observer refactor were added during the run and tested separately. Do not treat the collected receipt as an independent signature or as proof that the final executable ran on the appliances.

## Installed candidate and regression record

The local WSL container `insight-studio-rc88` runs the application from commit `329afd6` at [localhost port 8080](http://localhost:8080). Image ID `sha256:d2150c6019a344266dbb57d31b37e283237bb4010175f2483bd641c220dcd0b0` passed readiness and Docker health checks. The nine served JavaScript and worker files checked against the repository were byte-identical. Chrome exercised publishing an application, network setup, switching pools, changing a monitor and limiting node connections at 1280 and 375 pixels on this installation. These were local exercises.

The original RC.87 volume remains with its stopped container. To restore that installation run `sudo /home/mike/insight-rc88-ui/update.sh rollback` in WSL. Work made after the switch stays in the separate RC.88 volume. The five private receipts for the original and repeated pair, platform and APM checks are under `~/insight-rc88-ui/receipts` for the controller owner. They are historical after their freshness window. All three temporary multiplex sessions were closed.

Clean builds at `c2a3abc` repeated the earlier binary hashes. They passed 477 offline Rust tests, 41 replay tests and 17 integration tests. Subsequent changes were JavaScript, evidence, browser tests and documentation. At `329afd6`, 782 ordinary Node tests passed with six privileged skips. The separate privileged suite passed 66 tests, including the skipped cases. Upgrade, isolated provider, disaster recovery, controller loss and loopback Git checks passed. Chrome covered the module catalog, merge, rollback, stale edits, approval rehearsal, 47 alternative cases, APM profile warning and 19 recovery guides across four scenarios. A passing regression test can include an expected rejection. It confers no new deployment permission.

The original controller at the end of the trial reported 16 matching archived entries, two quarantines and zero signed dispositions. The policy and endpoint were absent. Both preflight checks exited 1 as expected. No production or sandbox write was enabled.
