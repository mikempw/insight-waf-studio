# Studio 1.06 qualification record

## Studio 1.06 paired trials

Each row covers Windows x64, Linux x86-64 under WSL2 and a Linux amd64 Docker container. Each controller used its own verifier, journal, Temporal Server 1.33.0, worker and PostgreSQL 17.12. Both standalone VEs ran TMOS 17.5.1.6 build 0.0.25. One ran ASM and LTM, the other APM and LTM. Those module profiles describe the environment. Changes to ASM and APM policies remain outside this deployment scope.

| Stage | Recorded result | Controller source |
| --- | --- | --- |
| 1. Deployment | [Seven proposals per pair](evidence/studio-106-deployments.json), 42 commits and 42 rollbacks. The proposals cover 17 modeled wizard tasks and the direct pool priority operation. | `2baa5de` |
| 2. Process interruption | [18 interrupted trials](evidence/studio-106-interruptions.json) and [six retained changes](evidence/studio-106-retained.json). A pre-dispatch stop produced NOT_SENT. After an unacknowledged apply or inverse the journal remained UNCONFIRMED even when the independent state check found restoration. A retained change survived restart and was explicitly rolled back. | `58a413f` |
| 3. Rejections and drift | [60 validate-only cases](evidence/studio-106-validation.json) with 24 expected MCPD rejections and 36 acceptances. [Six stale receipts](evidence/studio-106-drift.json) stopped before dispatch. Each run reversed an intervening VLAN edit and required a fresh node review. | `58a413f` |
| 4. Dependencies | [Six mixed transactions](evidence/studio-106-mixed.json) created a VLAN, self IP, pool, client SSL profile and TLS virtual server. Reverse cleanup removed the dependent listener and self IP before their prerequisites. | `6cc82ce` |
| 5. Browser | [Six Chrome workflows](evidence/studio-106-browser.json) covered sign-in, worker status, Create node, dry run selection, target, repository step, offline verification, live review, approval, deployment, rollback, status and sign-out. | `6cc82ce` |

The 60 recorded trials span several 1.06 builds. After stage 1 the changes addressed worker startup, IPC disconnect and Windows guardian shutdown. After stage 3 a failed guardian launch was found to retain an SQLite lock. The corrected service closes both handles even if the child never starts. The proposal compiler and appliance scripts stayed the same across the three builds.

### What the results establish

- Each platform ran the installed controller code for the measured operation. A shared attended Linux supervisor owned SSH and the temporary network topology. The browser was Windows Chrome for all three controllers. A temporary local account and synthetic enrollment kept credentials out of the test processes. The supervisor accepted only the precomputed guest programs, constrained verbs and independent probes. The VEs processed real transactions. These runs do not cover each platform's customer SSH enrollment, an unattended rollout or a second controller taking over.
- Rust and WASM agreed on the validation controls. Missing dependencies produced FAIL or REVIEW and blocked dispatch. Adding the absent pool, client profile or VLAN produced an accepted proposal. An explicit VLAN tag passed forward validation but its combined recovery failed with MCPD 01070061:3. Automatic tag assignment passed both checks. The operator must review corrected proposals before deploying.
- A healthy HTTP sample means 16 connections to the existing test service with a 2.5 second deadline per request. The priority change switched responses from A to B and back. Port binding used management checks. Results do not establish a TLS handshake, client trust or backend responses through newly created listeners.
- The interruption tests cover process loss with intact storage. Studio never automatically repeated an ambiguous write. Preserve the journal for investigation if an acknowledgement is missing. These results do not establish recovery from a lost disk, host, volume or controller key.
- Each counted trial required a protected result, a scoped grant, fixture removal, restored management access and 28 matching baseline fields across the pair. Public files omit credentials, private journals and inventory. They record observations only. The running worker, target enrollment, live review and confirmation remain mandatory.

### Excluded runs and fixes

The original Windows stall could not be attributed conclusively. A reproducible rejected-request hang was fixed by delivering EOF to the guest. A stalled startup probe can be replaced once before dispatch, while Windows controller termination now leaves the guardian time to stop the two private services. No operation retry was added.

An interface harness misread a terminal frame as a snapshot. A Docker drift run stopped during final checks despite a matching fresh baseline. Its failing subcheck could not be recovered. Separate fixture, isolation and release diagnostics now distinguish these steps. A Windows browser preflight stopped before fixture setup. Another attempt diagnosed a Windows profile directory created during the ACL check. The harness now validates the empty home before redirecting the profile.

One Windows post-change HTTP sample timed out. Studio sent the inverse and the raw baseline matched. The supervisor ended the disposable process before the final recovery probe and journal completion. The revised harness permits the recovery check while keeping the run failed. The exact cause of the transient HTTP delay remains unknown.

Scheduled software update failures on the first VE changed the running configuration during the campaign. Comparisons reproduced the previous hash after accounting for the exact update status fields in memory. A Docker review stopped with its isolated service still present. The recovery tool verified the protected trial stages, unchanged boot and saved configuration, exact fixture state, successful validation and both healthy origins before deleting only the eight QA objects. Waiting for the old ARP entries to expire allowed the new isolated endpoints to respond. The result matched the fresh baseline including the incremented counter. No device update settings were changed. Interrupted attempts and recovery-only actions are excluded from the pass counts.

## Earlier 1.0 observations

Studio registers 40 controller tools and one standalone offline tool. A tool can operate on local data, a VE, or a separate Replay controller. The table describes the required environment. The paired observations record only measured cases.

| Operations | Count | What a pass requires |
| --- | ---: | --- |
| Setup status, device inventory, disconnect and forget | 4 | Session isolation, correct inventory, durable storage and no credential leakage |
| Probe, connect, list and compatibility | 4 | Pinned TLS identity, authenticated VE response and distinction between empty and unavailable ASM |
| Policy export, coverage, history, checkpoint, create and update previews | 6 | A populated ASM device, matching export, revisions and findings. Preview gives no authority to import. |
| Saved and workspace policy plan and stage | 4 | Correct plan and single-use confirmation. Staging is simulation only. |
| Sandbox status, review and test | 3 | Replay capture and complete cleanup evidence |
| Guided status, review, start, stop, run, purge, cancel, emergency and recover | 9 | Dedicated Replay controller, owned session and a matching source |
| VE status, preview and apply | 3 | Replay setup controller. Live apply is limited to recovery. |
| Trusted VE inspect and compare | 2 | Same target, current export, real validate-only forward and inverse, unchanged snapshot |
| Enrollment, status, review, deploy and rollback | 5 | Controller enrollment, authorized receipt, post-image and verified restoration on standalone VE |

Run all commands in this guide from a built source checkout with Node 24. The operator archives omit test programs.

```sh
node --test --test-concurrency=1 test/mcp-*.test.mjs test/studio-mcp.test.mjs test/device-flow.test.mjs test/rc45-server.test.mjs
```

The fixtures use controlled iControl responses, a loopback HTTPS Replay service and synthetic SSH and service responses. They can reproduce failure paths without modifying a device. The tests include stale snapshots, replayed receipts, missing backend evidence, invalid approvals, missing policy ownership and post-change recovery. They cannot prove live compatibility.

## Paired lab procedure

The lab controller runs in an isolated Linux checkout. Use `bash test/build-attended-lab.sh /absolute/new/qa-directory` with the locked dependencies available. This builds a separate Rust test executable that requires private, preauthenticated OpenSSH master sockets. The enrolled controller verifies the host pins before opening them. The exercise verifies the selected target, login, guest MAC and baseline. Its transport cannot open a replacement network connection. Never distribute this checkout as the operator package. Ordinary packages use the unchanged key-based verifier.

The authenticated lab runner passes the existing enrolled inventory binding, session sockets and known hosts file to `checkPair` in `test/attended-lab.mjs`. The comparison uses the same MCP lab child, native rules, TMSH validation and rollback checks as Studio. Temporary live deployments use the attended, isolated controller and its fixed proposals, one target at a time. A completed exercise must return to its starting configuration and restore host connectivity. No configuration export, credential or appliance identity belongs in this record.

## Stacked service receipts on the 1.0 controller

[Recorded service trials](evidence/wizard-trials.json) cover seven wizard tasks in three consecutive changes on each standalone VE. The first adds a node, a pool with a reachable lab backend, and a TCP virtual server. The second edits the pool monitor, the node connection limit and the virtual server's pool. The third attaches the client TLS profile. Each receipt must be current, single use and visible through status. Studio undoes the changes in reverse order and checks that status returns to AVAILABLE.

Each successful run included twelve groups of sixteen HTTP requests against the independent lab service. Both runs returned the expected backend for every request. These requests check service continuity. They do not establish a TLS handshake, WAF enforcement or health for arbitrary customer applications.

An earlier trial used a new member without a responding backend. The monitor went from checking to down after the operator retained the receipt. The controller refused a mismatched rollback. The attended cleanup compared the entire recorded post-image, allowing exactly that one observed monitor transition, confirmed both original HTTP backends and validated the fixed inverse batch. The original running and saved configurations matched after cleanup. That recovery counts only as incident cleanup. The replacement trial uses a reachable backend and waits for two matching healthy readings before retention. The ordinary operator still refuses unexplained drift.

## Paired wizard coverage

The qualification checkout at `72ebc8e` exercised each of the 17 typed wizard tasks on standalone TMOS 17.5.1.6 build 0.0.25. F5BIGIP1 had ASM and LTM provisioned. F5BIGIP2 had APM and LTM. These are fixed examples on two lab configurations. Module provisioning alone does not qualify a policy or guarantee compatibility on another device.

| Workflow | Tasks | Receipts per VE | Acceptance checks |
|---|---:|---:|---|
| Service and edits | 7 | 3 | Commit, typed readback, status, replay refusal and reverse rollback |
| Client and server TLS, certificate reference, TLS virtual | 4 | 1 | Exact parents, explicit certificate and key references, profile membership and context |
| Network | 5 | 1 | VLAN MTU, assigned tag, self IP, route, route domain and automatic membership in domain 0 |
| Port binding | 1 | 1 | Isolated interface 1.1, active speed, explicit tag mode, untagged membership, readiness and raw restoration |

The three service-related groups each used an independent HTTP listener. Across both VEs, 640 requests accompanied changes and 256 requests bracketed idle periods of 15, 20, 25 and 35 seconds. All 896 returned the expected backend on that checkout. The unused-interface exercise required a clean target without a test listener. Its four checks per VE verified management reachability and device state. They do not measure packet forwarding through the new VLAN.

Earlier TLS rehearsals exposed an unrecognized inherited CA setting, followed by intermittent first-request failures. One timeout occurred while waiting for the HTTP response before a commit. The controller refused to proceed or verified restoration. With the temporary schema observer removed, both paired reruns and the no-change idle controls passed. The underlying cause of the intermittent timeouts was not conclusively identified. Every probe has a 2.5 second total deadline and failed probes remain failures.

The first port exercise revealed that a new assignment implicitly activates media and that a recursive listing abbreviates untagged membership. A subsequent attempt on the other VE required emergency rollback before the link settled. The final trial required explicit detailed membership, matching negotiated speed observations, normal receipt restoration and unchanged original running and saved configuration on each device. The helper for emergency cleanup cannot qualify an interrupted run.

## WAF declarations and applied state

The [WAF](evidence/paired-waf.json) and [guard](evidence/paired-guards.json) comparisons covered 180 existing declarations on each original VE. Each VE accepted 62 and rejected 118. Strict native and browser verification rejected all 118 on each. F5BIGIP1 passed all 62 accepted declarations. On the APM and LTM profile, 12 passed and 50 stayed in review. A validation-only result cannot establish that an unprovisioned module can run.

The [first VE](evidence/waf-lifecycle-first.json) and the [second VE on a temporary ASM disk](evidence/waf-lifecycle-second.json) each exercised the following sequence. The second VM used a copy of its own 114 GiB disk. Studio checked the parent snapshot and absence of writes to the original, validated the provisioning commands and inverse, and checked the new module state. The original remained detached throughout the trial.

| Input on a fresh ASM and LTM baseline | TMSH after commit | JSON enforcementMode | Disposition |
|---|---|---|---|
| RC.46 fixture 32 with virtual server and LTM binding | enabled | blocking | Readback matched, seven objects removed |
| RC.46 fixture 44 with the same binding | enabled | blocking | **Mismatch**. The declaration requested disabled. Block this proposal. |
| Explicit creation of a new detached policy requesting disabled | disabled | transparent | Readback matched, new policy removed |
| Fixture 32 again | enabled | blocking | Readback matched, seven objects removed |

Each row had a separate inverse and return to the empty baseline. The engine and MCPD both accepted fixture 44 for validation. Applying and reading it revealed the mismatch. The exact proposal now carries a blocking warning. Edited declarations requesting disabled mode receive a caution. Creating a detached policy does not fix an attached service, prove in-place editing, or demonstrate traffic enforcement. The export checks cover identity and mode. A populated JSON import, publication and complete field comparison with live traffic remain outside the verified controller operations. Offline browser tests include a synthetic populated policy, seven weakened controls, and byte-for-byte JSON restoration.

Earlier attempts exposed a generated Bot Defense profile during the precheck for standalone ASM creation. It was the sole delta from the protected baseline. An isolated recovery linked the interrupted intent and used the verified parent policy lifecycle to restore the exact configuration. The new test verifies the equivalent declaration without staging the create interactively. The connected plan adapter stages typed LTM and network operations. It does not stage this ASM policy creation.

On this build a synthetic TMSH JSON export used the basename under /var/tmp despite the supplied subdirectory. The test now uses an exclusively created random filename, checks identity and mode on the guest, and removes it. The initial synthetic file was matched to its creation time and policy before removal. Neither guest retained a fixture export. The spool can briefly expose mode 0644, so this attended helper must never handle customer data. Subsequent synthetic tests strengthened timeout cleanup without changing the TMSH request.

After the copy trial F5BIGIP2 booted its unchanged original disk with APM and LTM. Studio verified both saved configuration files, readiness, full configuration load, empty service scope, restored host layout and connectivity. The boot identity and recursive running digest changed across the restart. As in the earlier RC.94 restart, the exact cause of the running digest change is unknown. Repeated observations agreed before and after removal of the disposable disk and snapshot. Subsequent comparisons use that fresh baseline.

## Paired validation on the original disks

After returning F5BIGIP2 to its original profile, Studio ran the existing WAF, guard, DNS with WAF, firewall, attached firewall, access, sites, queries, failover and remaining firewall cases. The ten pairs contain 2,246 observations. The firewall projections repeat 117 inputs on each VE, leaving 1,006 distinct declarations per profile. Every repeated observation agreed. The forecast distinguished acceptance from rejection across these suites. Each VE recorded 297 MCPD rejections, 96 syntax rejections and three input rejections. These counts do not establish prediction of the rejection class or error code. Strict verification requires additional evidence and leaves some accepted inputs in review.

| Original profile | VE rejected, strict failed | MCPD accepted, strict passed | MCPD accepted, strict review |
|---|---:|---:|---:|
| ASM and LTM | 396 | 62 | 548 |
| APM and LTM | 396 | 14 | 596 |

These figures cover validation with `verify merge` on those two profiles. They do not demonstrate traffic handling, AFM enforcement, DNS resolution or rollback. The WAF mode mismatch above is one reason to require applied-state checks even after successful validation. No review counts as a successful strict verification.

Run `node --test test/qualification-matrix.test.mjs` to compare the browser model with the recorded results. For native agreement, build the locked release binary in `offline/validation` and run `node scripts/qualification-matrix.mjs` from the repository root with the same Cargo target directory. The script compares input and result digests, order, profiles and unchanged-state flags before grouping repeats. Neither command contacts a device.

## MCP failures and release scope

The controller rejects malformed inventory records, trailing output after a successful acknowledgement, and response bodies missing the expected phase or receipt. Tests exercise duplicated initialization, invalid parameters, cancelled requests, closed sessions and requests following a refusal. The fault tests use local doubles. The paired wizard trials called the shared plan tools through the attended lab transport with test HTTP or management probes. Browser and stdio client tests ran separately. Replay and Guided controller operations have loopback test coverage only in this campaign.

## Final adapter rerun

The [combined receipt](evidence/wizard-controller.json) records the rerun on `db5a5d2` after the acknowledgement and protocol fixes. The attended lab exercised priority, interface, stacked service, TLS and network dependencies, service plan and combined transactions in sequence. Both VEs completed each exercise. Each of the twelve results matched its protected journal within the corresponding grant window. Management access returned and the 28 baseline fields across the two VEs matched after every pair.

All 17 typed task forms matched the earlier wizard results, allowing for measured idle time. The priority and transaction exercises matched the expected retained state, rejected replay and inverse. The injected probe failures required a confirmed recovery. The release checks verify the combined receipt, pinned adapter inputs, controller files and executable digests. The attended operator compared the private journals and 28 fields during the campaign. The published receipt contains time pairs, grant digests and restoration flags. It cannot reproduce those private comparisons. They issue no customer authorization. The observations apply to the tested standalone profiles, fixed examples and current running configuration only. Saving across restart, failover, fleet rollout and arbitrary policy publication are outside this release scope.

## Temporal crash and rollback on two VEs

The [six recorded trials](evidence/temporal-controller.json) used Studio 1.0 controller build `67370d2`, Temporal Server 1.33.0 and PostgreSQL 17.12. Each run began with a private store and the same isolated priority example on standalone TMOS 17.5.1.6 build 0.0.25. The member priority changed from 5 to 15 and the reviewed inverse restored 5.

| Controller | ASM + LTM | APM + LTM | HTTP requests |
| --- | --- | --- | ---: |
| Linux x86-64 under WSL2 | Restored | Restored | 160 |
| Windows x64 | Restored | Restored | 160 |
| Docker on Linux amd64 | Restored | Restored | 160 |

Each package ran its own verifier, plan tools, worker, server, database and journal. The attended Linux supervisor held the reserved SSH sessions and allowed only the precomputed guest scripts and verbs for this trial. It also probed traffic independently. The Windows executable ran on Windows. The disposable container had no network access and communicated with the supervisor over a local socket. The controller exited with code 73 after committing and recording the retained change while its delivery activity was still running. The replacement used the same storage, matched the Temporal outcome to the journal, rejected reuse of the receipt and executed a separately requested inverse.

Each row represents two trials of 80 HTTP requests each. Groups of 16 reached backend A at review and just before deployment, B after deployment and after restart, then A after rollback. Each run required a matching protected record, ordered phase timestamps within its grant window, fixture removal, restored management connectivity and a fresh comparison of 28 baseline fields across the pair. The public summary omits private journals, inventory, credentials and addresses. Validate its integrity and coverage with `node --test test/temporal-evidence.test.mjs`.

Two earlier attempts stopped before dispatch. One Linux startup check never created a workflow. Readiness now retries only the device-free workflow and a regression test injects that failure. A Windows attempt timed out at the reviewed stage. The test transport now forwards early EOF and reports phase names. Its original stall was not conclusively diagnosed. After both attempts the baseline matched. The successful Linux trials used the original test transport at `67370d2`. The Windows and Docker trials used the diagnostic changes at `f2ff69d`, with the same packaged application.

These observations cover controller process loss after retention. They do not establish recovery from a lost host, disk or container volume. The container itself remained present during worker restart. The trials exercised the shared attended transport. Native enrollment, browser actions and stdio were tested separately. No additional operation, topology or platform receives deployment authority from these observations.

## Additional 1.06 operations

The [paired deployment record](evidence/extended-106-live.json) covers 12 isolated sessions, two groups per controller and VE. Windows, Linux and Docker each ran the installed Studio plan tools with Temporal against the ASM + LTM and APM + LTM standalone VEs. The shared Linux lab supervisor owned the enrolled SSH channels, management isolation and temporary HTTP endpoints. These tests did not exercise six independent customer enrollment paths. The operator source was `8f74812817a503bd1dcc384073fcc40195185ed8`, with the timing harness at `2fcf67944ee8adac72e6d302d7e55ab3df759524`. The subsequent release gate pins that transcript and further restricts provisioning.

Each settings session changed NTP, remote logging and an empty URL category. Each profile session created a DNS profile and a client SSL profile with explicit certificate, key and chain references. Every change was rolled back before the next change. All 30 cases reached RETAINED and RESTORED, refused a second deployment of the receipt and passed four sets of 16 HTTP requests. An additional two sets of 16 requests per session bracketed a 25-second idle interval before dispatch. The 2,304 successful samples cover the final campaign only. Both running and saved configuration, management access and the original lab state were checked after cleanup. See the [deployment guide](STUDIO-DEPLOYMENT.md#single-operation-changes-in-106) for scope.

Earlier attempts are excluded from the passing transcript.

- The empty NTP singleton changed from one line to several. The original projection treated formatting as unrelated drift. Recovery required a matching original hash after projecting out the exact new server and disposable fixture. The new comparison preserves all unrelated properties.
- Default port 514 was omitted from the normal syslog listing. Studio automatically restored the original settings when readback failed. Help on both VEs identified the default. The model now recognizes its omission only for the exact new single host.
- APM created two empty LTM classification entries for the custom URL category. The earlier guard stopped after submission. Recovery checked those exact companion objects, the recorded custom category and the original projected hash before deletion. The revised guard checks the companion pair only on the measured APM profile.
- Two attempts timed out while awaiting the first or second HTTP response before dispatch. The 25-second no-change control reproduced one timeout before the worker started. No NTP change was submitted in those attempts. The final series used stable temporary endpoint addresses and numeric request timing at the client and origin. No timeout recurred. The intermittent cause remains unresolved. No sample was dropped or retried within a run.

The separate validation surveys contain 41 discarded examples per VE, including inconclusive, staging and rejection results. They cannot unlock deployment. The [remaining task table](TASK-LIMITS-106.md) describes the limits of the local exercises.

## Partition and settings retests

On source `9490c2e`, each of three packaged controllers (Windows, Linux and Docker) ran two sessions on each VE with a shared isolated lab supervisor. TMOS 17.5.1.6 build 0.0.25 ran nominal ASM + LTM on the first and APM + LTM on the second. The [12 qualifying sessions](evidence/additional-106-live.json) cover 30 individual commits and 30 completed rollbacks. Each receipt rejected replay. The five operations were DNS resolver replacement, disabling automatic URL database downloads, detached traffic group, empty sync-only device group and empty partition. The resolver preimages differ. One had no resolver and the other had one resolver with a DHCP description.

The [control record](evidence/idle-106-http.json) binds pairs of ordinary and traced HTTP probes to these grants. Each set of 16 followed 25 idle seconds. The 384 controls matched the virtual server's request and client connection deltas. Each of 30 changes had four additional 16-request health checks. All 2,304 requests passed without retries or an extended deadline. These checks measure continuity of the sentinel service. They do not test the new resolver, downloads or HA behavior. The QA client uses the isolated lab transport. The Node controller deadline and delayed event loop were tested locally. The three older timeouts predate backend traces. Their cause is still unknown. The new instrumentation preserves failed sample timings and keeps origin logging off the response path.

Earlier attempts are excluded. On APM the partition created two default resource sandboxes. The original guard refused the changed image. A separate cleanup compared the exact synthetic objects, original saved state, boot and projected full running hash before invoking the validated inverse. The first cleanup stopped before completion. The guarded follow-up restored the baseline. The corrected guest checks each sandbox path, description and owner and rejects absent or extra entries. All five operations were rerun. One Linux settings run on the second VE confirmed recovery in isolation but could not confirm the immediate post-release read. Two subsequent baseline checks matched. A fresh full session passed. No failed run supplies release evidence.

Every session checked host restoration and both baselines. The release packages include the pinned records and eligibility checks added after collection. Physical hosts, additional provisioned modules, arbitrary multi-object combinations and startup configuration remain outside this evidence.

## Five-module VE trials

The [committed-change records](evidence/module-106-live.json) cover eight individual forms on disposable copies of the two enrolled VEs. Windows, Linux and Docker each completed eight deployments and eight rollbacks on each copy. The targets ran standalone TMOS 17.5.1.6 build 0.0.25 with AFM, ASM, AVR, GTM and LTM at nominal. The original modules and disks were restored afterward.

| Exercise | Order | Restoration |
| --- | --- | --- |
| Firewall | AFM address list, TCP rule list, detached firewall policy | Policy, rule list, address list |
| Global traffic | Data center, fallback IPv4 pool, A Wide IP | Wide IP, pool, data center |
| Reporting | AVR analytics profile and security logging profile | Each removed before starting the next |

Each edit had its own MCP review, committed change, readback, rejected receipt replay and verified inverse. All 18 sessions verified fixture removal and management restoration. Each controller used the same packaged source `19f9b0a`. A shared Linux lab supervisor held the transport and exclusive reservation. Seven successful sessions used the initial supervisor and eleven used `3332890`, which drains the MCP state response, waits three seconds after restoring network access and identifies failed checks. The release gate was added after collecting these observations.

The [HTTP controls](evidence/module-106-http.json) cover 576 idle requests reconciled with TMM counters. The runtime checks both evidence files. Each of the 18 grants must match its platform, module profile, VE and test group with 16 ordinary responses, 16 traced responses and increments of exactly 32 requests and 32 connections. A missing or inconsistent record blocks all eight operations. The four 16-request health checks per change add 3,072 requests. All passed within the 2.5-second deadline on the counted trials. Ordinary service probes omit diagnostic headers. These checks establish continuity of the synthetic HTTP listener. They do not establish DNS answers, policy enforcement, analytics collection, log delivery or direct customer SSH access from each operating system.

The [discarded surveys](evidence/module-106-survey.json) separately tested 15 fixed cases per copy. All forward cases were clean. Each copy rejected combined rollback for both cache forms and the application service with `01020036:3` and for the DoS profile with `01070295:3`. Those cases remain held. The bot-defense control tested one field without the wizard's parent reference.

### Excluded attempts and recovery

- A single firewall address list created matching network and shared security views. The initial guard detected these extra objects. The prepared copy was restarted to clear the unsaved fixture. The corrected projection requires exactly three identical one-host views and rejects additional fields. All three firewall forms passed fresh deployment and reverse rollback.
- An early Windows worker exhausted its lab time allowance during the last firewall rollback. The supervisor cleaned up and a separate check matched. Independent read-only checks now run concurrently for that one VM. Longer worker and cleanup limits leave the HTTP deadline intact.
- A Windows reporting cross-check found five new automatic software-update status records on the idle peer. Removing only those records from a diagnostic comparison reproduced the prior hash. Other Windows reporting and Docker GTM attempts could not confirm the immediate post-release read. Subsequent independent comparisons matched. Only new complete trials count. A local test reproduced early pipe closure in the old MCP state check. The earlier logs cannot prove it caused those failures.
- F5BIGIP2's first firewall attempt stopped at review. A later attempt stopped on drift before the final inverse. The temporary copy was restarted after each. On the idle copy the raw hash changed periodically. All other fields matched in diagnostic comparisons that omitted the SSL key's encrypted passphrase field. This does not establish equivalent passphrases. Each counted run began after an observed transition and required exact full snapshots throughout. No such field is omitted by the transaction guard. A future transition during a retained change can prevent automatic rollback and requires investigation.

The [disk restoration checks](evidence/module-106-restore.json) found no writes to either detached original during the test. Both original disk layouts and module profiles returned, both saved configurations matched and both devices reported full configuration load. The temporary clones and snapshots were removed. Neither raw running hash matched its immediate pre-shutdown value across the reboot. The first matched its earlier clean boot. The second difference has not been fully attributed. These records separate in-session rollback from persistence across reboot. They do not qualify saving startup configuration.
