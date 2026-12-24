# Insight BIG-IP Studio RC.88

[Connected deployment](RC88-LIVE-DEPLOYMENT.md) is the current development focus. The first scoped LTM pool protocol has synthetic tests. Live writes remain disabled pending independent qualification.

[Studio Offline](STUDIO-OFFLINE.md) packages the editor and verifier in one Node.js 24 file. It runs on [port 8081](http://127.0.0.1:8081/) without device or controller APIs. The connected application retains its independent recovery holds.

[Native Rust validation and paired VE results](RC88-NATIVE.md) cover 3,162 fresh forward checks, 100 additional transaction checks and 633 offline recovery checks. The 887 review predictions matched the observed categories. All 73 recovery entries remain held. Four stopped before simulation and 69 reached both native Rust and WebAssembly.

[RC.88 offline review results](RC88-REVIEW-RECHECK.md) cover 887 paired observations, 73 recovery entries and 3,262 fresh validation-only checks.

The local UI at [port 8080](http://localhost:8080) uses build 6c8d9aa. The copy-based upgrade retained the previous 6f54612 installation. The installed browser assets and four deployment modules matched the committed build. Desktop and mobile Chrome verified the recovery and license warnings, generator, downloads and correction flow on the installed build. Five guided workflows passed at both 1280 and 375 pixels. The local regression run passed 1,124 tests with six skips. The privileged suite passed 66. All 47 focused deployment tests passed on Windows. Both original incident holds remain in force.

The [MCP client](lib/rc88-deployment-mcp.mjs) now negotiates four scoped pool tools over stdio. A separate test process simulated success and an error after applying a change. The latter exercised readback and a single inverse. No VE participated in those tests. The production service, atomic device writes and independent authorization still need integration and qualification. Live deployment remains disabled.

[Generate and check a configuration offline](RC88-OFFLINE.md) without an appliance export. See the paired MCPD results, the recorded acceptance and rejection audit, and what remains open for rollback.

Local branch `rc88-prospective-requalification` builds on [RC.87](HANDOFF-RC87.md) at ccadc1f191a3f3959ad2dcd24a0f0c54ffc9cbaa. The intended scope is a prospective sandbox validation check on the two original Virtual Editions running TMOS 17.5.1.6 build 0.0.25. A successful candidate run permits no change to production or sandbox configuration. All earlier failures remain recorded.

## Current qualification boundary on 24 December 2026

The [fresh read-only comparison](test/rc88-native-baseline.json) recorded four matching observations from both VEs. Both historical differences were confined to pinned software-update status. No fresh observation survives as admission. Both encrypted VM archives were read back from the existing protected copies and matched the original local receipt. Both guests subsequently booted in isolation and MCPD loaded their configurations. Both reported invalid licenses despite a positive subsystem readiness flag. The originals separately returned active module headings. See the [attended recovery report](RC88-VM-BACKUP.md) for environment differences, evidence limits and cleanup. The original journal still has two missing plans and zero dispositions. No independent management fence or controlled live rollback was demonstrated.

Resume the six-stage release sequence at appliance qualification. Before any controlled write, establish licensed recovery in a supported isolated environment and prove management exclusion. The local exercise used a temporary harness, not a deployment adapter. No reactivation was attempted. Evidence must show that committed rollback restores configuration and service on both VEs. Independent unseen configurations, complete application QA and release approval remain later stages. Keep production disabled.

## Earlier seven-step sandbox assessment

Build 97652a9 previously ran at [localhost port 8080](http://localhost:8080) as insight-studio-rc88-97652a9. The prior bba3197 container and data volume remain available through update-97652a9.sh rollback. Open Change verification, Qualification, Show VE reviews, Review sandbox holds. Follow [the attended controller procedure](RC88-REQUALIFY.md). The guide shows recorded results. A new trial must obtain fresh observations.

The [paired preservation receipt](test/rc88-preservation.json) finished on 23 December 2026 at 21:08:34 UTC. Four observations bracketed a read-only MCP capture of bigip.conf and bigip_base.conf from both original VEs. Their scoped running state matched. The ASM/LTM historical software update status difference persists. Studio reopened all four encrypted files in a separate process and verified exact bytes. An encrypted copy of the original incident journal restored separately in tmpfs with 109 events, 16 rehearsals, two open incidents and zero dispositions. The active database was unchanged. Only redacted counts and comparison results are in Git. The protected materials and key references are private to the original controller and Windows user. Do not recreate keys or replace receipts.

Steps 1 and 2 have historical observations. Step 3 has partial saved-file coverage. No full appliance backup or isolated appliance restore is proven. Live steps 4–7 remain blocked. There is no qualified re-entry adapter, independent signed disposition, or proven exclusive writer. Both quarantines remain. Ten simulated recovery exercises tested faults in the controller without contacting either device. No new changes or actual rollback were committed to either VE.

All 73 original reviews remain on hold. The new per-case report binds 67 synthetic controls to 41 distinct baseline, profile and proposal combinations with 22 distinct inverses. Six cases lack a verified control inverse. Those are three LDAP templates, two already nominal settings and one first-use SSLO case. Historical removal or identical cleanup text cannot replace proof for the original plan.

The main suite passed 936 tests with six skips. The privileged suite passed 66. A clean GitHub clone passed Git integrity and 11 focused tests. Upgrade, controller loss, Docker restore, isolated service and policy installation, loopback Git and Chrome desktop and phone tests passed. All seven sections opened in the installed application and the served assets matched the build.

## Earlier RC.88 enrollment status

[Studio enrollment](RC88-ENROLLMENT.md) is installed on the original WSL controller under /opt/insight-enrollment-rc88-6452a07. The existing root-managed runtime is /opt/insight-authority-proxy/node. The root-owned release manifest verified and its enrollment request matched the original owner's private copy byte for byte. The web application remains on bba3197. This change adds controller tooling and tests, with no web application changes.

No independent issuer, signed role records, issued client certificate, CA or authority endpoint were available. Only the original CSR and private key are staged in the controller configuration directory. No policy was published on the real controller. The original journal still reports two missing plans, two quarantines and zero dispositions. The local archive matches. The management lock remains local to Studio. No VE writes, live rollback or admission were performed during this enrollment work.

An isolated container installation using separate controller and administrator accounts rejected a different inventory, wrong digest and overwrite. The isolated broker test rejected lost exclusion. The main suite passed 925 tests with six skips. The overlapping privileged RC.75–77 and RC.88 suite passed 238 with three skips. The initial privileged run could not traverse the private build directory as the test reader. Granting traversal of the temporary public source directory resolved it without changing provider permissions.

The 73 reviews remain open. A synthetic multi-address listener exercised destination lookup and kept its mask review. Separate host listeners had strict inverses but could not prove shared runtime counters. Forty mixed checks exercised seven platform cases and three LDAP cases with a reversible node in both orders. The reversible component never promoted the held plan.

## Earlier RC.88 controller and live comparison

Build bba3197 runs at [localhost port 8080](http://localhost:8080) as insight-studio-rc88-bba3197. The prior e59f007 volume and container remain available with update-bba3197.sh rollback. Docker health, browser checks at 1280 and 360 pixels and file comparisons passed. Use the original WSL checkout for the [incident workflow](RC88-INCIDENTS.md). The web container cannot operate the controller journal.

Two [paired comparisons](test/rc88-controller-comparisons.json) completed on 23 December 2026, the second at 20:52:54 UTC. Eight fresh observations across four receipts had distinct challenges and evidence. Each comparison was checked at collection. The retained summaries are historical only. Scoped state matched across the observations. The ASM/LTM VE differed from historical state in software update status and the APM/LTM VE matched. Neither VE was modified.

During the live run, the new Linux directory lock denied a competing process. The check returned CONTROLLER_BUSY while the attended operation held the lock. After the three SSH masters exited, the original controller check acquired and released the lock. The original archive still matched and both incidents remained quarantined with zero dispositions and two missing plans. The installed policy and endpoint were absent. No retirement was submitted. Historical retirement still requires the original baseline check, independent signed evidence and external exclusion. The local lock cannot establish those conditions or admit a new sandbox write.

The suite passed 910 tests with six skips and the separate privileged run passed 66. Upgrade, controller loss, loopback Git, Docker restore, isolated provider and the additional recorded comparison test passed. A clean GitHub checkout at e59f007 passed ten focused checks. The interrupted recovery tests cover 111 rollback boundaries and 102 changed baselines. Five interrupted states and 86 partial baselines required separate synthetic proposals that preserve surviving objects. All 91 alternatives passed strict generated and supplied inverse checks. These alternatives cannot establish runtime equivalence or close any of the 73 original VE reviews.

## Previous RC.88 installation and inverse dry runs

Application d2e1d17 runs at [localhost port 8080](http://localhost:8080) in insight-studio-rc88-d2e1d17. Docker health, served file comparisons, readiness and the Chrome recovery guide passed at desktop and phone widths. The WSL update-d2e1d17.sh rollback action targets the retained 4fe7047 application and volume. An intermediate copy named insight-studio-rc88-undefined remains stopped with its separate data. No device recovery depends on the application volume.

The [paired recheck](test/rc88-rollback-recheck.json) finished at 20:40:12 UTC on 23 December 2026. MCPD accepted 40 service and inverse dry runs on each VE and eight settings batches across both. All four invalid controls were rejected as expected. The two profiles and listings agreed with the earlier observation. Transactions were discarded and running state matched. Across the recorded RC.88 runs, 460 accepted executions include repetitions. These checks prove zero committed restorations.

The release preflight still reports two quarantines and zero dispositions. All 16 retained journal copies lack the original plans. RC.52 also lacks a pinned signer pair and challenge. RC.56 lacks signed recovery evidence after key loss. The [signer drill](RC88-LOCAL-RECOVERY.md) tests retained key custody for future protected backups. The original journal restore drill reproduced both holds without any signer test. The installed trust policy and endpoint are absent. Require authenticated disposition of the unrecovered incidents, proof of exclusive management access and prospective admission before any write trial. A new baseline cannot reproduce lost history.

Run `node test/rc88-review-report.mjs` to regenerate the 73-case checklist. Both offline engines reproduced 993 of 1,066 cases with strict checks and blocked 1,066 incorrect inverses. The 47 service cases map to 22 corrected trials and a separate multi-destination rate check. The 26 module cases map to 20 distinct inputs across two profiles. Existing alternate-profile results do not close the original cases. Preserve the exact profile and capture the effective change, service behavior, partial failure recovery and restoration before promoting a case.

The main suite passed 894 tests with six skips. The privileged suite passed 66. Upgrade, controller loss, Docker restore, isolated provider, loopback Git and four readiness viewport checks passed. A clean GitHub clone of d2e1d17 passed Git integrity and nine focused tests. [Draft PR 36](https://github.com/mikempw/insight-waf-studio/pull/36) remains open. Release and device writes remain disabled.

## Previous installation and second administrator comparison

Application commit 4fe7047 runs at [localhost port 8080](http://localhost:8080) in insight-studio-rc88-4fe7047. Docker health, readiness and Chrome desktop and phone recovery checks passed. A clean GitHub clone at a05a5e8 passed Git integrity and 21 focused tests. The served worker, readiness, review and qualification files matched that clone. The previous application and volume remain available through the controller's update-4fe7047.sh rollback action.

The [second administrator comparison](test/rc88-admin-repeat.json) finished at 20:27:33 UTC on 23 December 2026. Four fresh paired observations agreed with the prospective baseline. Both VEs retained their previous comparison results. The original controller and offline restore independently reported two open changes, two missing plans, one missing authority pair and one missing challenge. The counts overlap. All SSH masters closed after inspection. Neither VE was modified. No private signing key was tested or replaced.

Read [the recovery inventory](RC88-LOCAL-RECOVERY.md#read-the-recovery-inventory) before relying on a restored journal. Pinned executions now check plan and public key continuity before dispatch and completion. The customer Git integration rejects inherited repository routing that could hide drift or strand receipts. The service review panel checks actual rollback command ordering, targets and settings for all 47 cases.

The suite passed 883 ordinary tests and skipped six privileged checks covered by the 66-test privileged run. The RC.80 restore regression now requires the new recovery inventory when opening an older backup. Upgrade, restored incident holds, Docker recovery, isolated approval service, loopback Git and browser checks passed. Both offline engines reproduced the existing VE results with 993 strict passes and 73 cases open. The second comparison was read-only and supplies no new service restoration or deployment evidence.

## Previous RC.88 sandbox comparison and recovery

[Draft PR 36](https://github.com/mikempw/insight-waf-studio/pull/36) tracks rc88-prospective-requalification. A clean clone at 6185171 passed Git integrity checks and 15 focused recovery tests. The previous installation ran that commit in insight-studio-rc88-6185171. The served qualification, readiness, VE review and worker files matched the fresh GitHub clone. The prior container and its data volume are retained. Use the controller's update-6185171.sh rollback action to return to the prior installation. Later changes stay in the new volume.

The [administrator-authorized sandbox comparison](RC88-SANDBOX-REVIEW.md) ran against both original VEs on 23 December 2026. [The redacted result](test/rc88-admin-comparison.json) records four matching paired observations. The two current profiles matched the earlier prospective baseline. The historical ASM/LTM difference is still limited to software update status. The original journal passed its encrypted restore drill and remained unchanged. No appliance write, incident disposition, traffic recovery or write admission occurred. All three SSH sessions closed.

The source recovery test retrieved code and public receipts only. Git cannot supply absent recovery plans, recreate deleted signing keys or prove service restoration. Both original records remain quarantined. There is no qualified write path under the current controls. Do not use the restored journal as a new controller.

The ordinary Node run passed 871 tests with six privileged skips. The separate privileged suite passed 66. Both desktop and phone Chrome recovery checks passed on the installation. Upgrade, isolated provider, loopback Git, controller loss and Docker recovery checks passed. The 47 service cases now include 350 negative rollback checks and 226 successful modeled recoveries across their corrected alternatives. The 26 other cases include 94 negative checks covering module profiles, conditional settings and LDAP templates. All 73 still need their specified appliance evidence.

## Prior application and release evidence

The previous installation ran a4a1783 from image `sha256:ea5e192ccbe64f26857b0b98ea7dfc13e534280b5dd0395656292bf18abe2ff3` in insight-studio-rc88-a4a1783. The container is healthy. The qualification, readiness, review and offline worker files matched the clean Git build. Chrome opened the installed release results, VE reviews and both recovery modes at 1280 and 360 pixels. Use `sudo /home/mike/insight-rc88-ui/update-a4a1783.sh rollback` on the WSL controller to return to the previous container. Changes since the update remain in the separate new volume.

The pool rehearsal now snapshots synchronous transport responses before yielding. Reused response buffers and custom then accessors previously could obscure drift. The qualification panel now requires matching evidence in its counts, filters and rollback labels. A structural replay alone cannot establish restoration under strict checks.

The release diagnostic checks 29 pinned inputs. Its veEvidence section includes both runs of 95 merge checks, both runs of 88 paired checks and six access checks. These total 372 accepted validation executions, including repeats. Ten expected negative controls are counted separately. None of these observations proves restoration of live traffic after a committed change. The latest run of `node scripts/rc88-ve-parity.mjs` matched the recorded offline results. All 1,066 invalid inverses were blocked. Of 1,066 VE cases, 993 passed strict offline checks and 73 require review. No new device transactions were run during this update.

An observed journal hold, a recorded difference and an outstanding release requirement now have separate labels in the CLI. Nine release requirements remain explicitly unqualified in the diagnostic. It cannot authorize production, even with a clean journal. The original controller still reports 16 rehearsals, two quarantined scopes and zero signed dispositions. Offline journal recovery is available locally. It does not restore the missing historical keys or authorize either VE for write testing. Original incident disposition, supervised requalification, committed rollback and HA continuity remain outstanding. Customer identity, hosted Git, multi-host recovery, production adapter and independent security review also lack release evidence.

The ordinary suite passed 864 tests with six privileged skips. The separate privileged suite passed 66. A focused rerun of all eight preflight tests included the additional repeated-receipt test. Upgrade, controller loss, loopback Git, offline Docker journal recovery, isolated authority and provider checks passed. Test fixture approvals do not apply to a real controller.

## Previous installation and standalone recovery

The previous application ran code from 68805c4 in insight-studio-rc88-local, image sha256:5e084adb13e16919a9dac2e213bf3e049d53d14a797cb45c010599f07a8cc18e. Both readiness probes passed. The served qualification and review modules matched the committed files. Chrome exercised Qualification > Show VE reviews > Journal recovery, including both options, at 1280 and 360 pixels. To return to the previous container and its original volume, use `sudo /home/mike/insight-rc88-ui/update-local.sh rollback` in WSL. Changes made after switching remain on the new volume.

[Standalone recovery](RC88-LOCAL-RECOVERY.md) is the default guide and uses local administrator commands. The browser never takes custody of a passphrase or a journal. Every encrypted backup must survive a restore and digest comparison before publication. A WSL drill and a network-disabled Docker drill checked the original saved journal snapshot. The five tables and all rows matched the active journal. SQLite snapshot header bytes differed at offsets 27, 43 and 95. The restored snapshot retained 16 rehearsals, 109 events, two quarantines and zero dispositions. The drill intentionally retained no encrypted copy. It neither restores private signing keys nor provides device write authorization.

Enterprise recovery remains available separately. The external authority diagnostic still applies to historical incident disposition. There is no qualified standalone procedure for reauthorizing the two lost-key incidents. Never enroll replacement identities to close them.

## Repeated live checks on both VEs

On 23 December 2026 the original controller rechecked the pinned VE pair. Four baseline observations agreed. At 19:43:56 UTC [the second merge run](test/rc88-ve-repeat.json) matched all 95 check results on TMOS 17.5.1.6 build 0.0.25. F5BIGIP1 covered 69 service and 20 other declarations. F5BIGIP2 covered six APM declarations. The primary still differed only in software update status and the secondary had a raw match. The original SSH sessions closed. Private receipts are under ~/insight-rc88-ui/local.2a9WtU7V on the WSL controller. No changes were committed to either VE. The 73 cases remain under review pending exact service and recovery trials. The report now includes both run times.

Recovery controls now check exact source identities and proposal digests. A matching module profile and object count previously allowed a wrong AFM or DNS control link. The TCP probe also schedules each round after the latest actual send across all sockets to prevent duplicate timestamps during catch-up. Existing bounds remain unchanged.

The full Node run at 68805c4 passed 853 tests with six privileged skips. The privileged suite passed 66 tests separately. The additional repeat-evidence check passed in the four-test review suite. Upgrade, controller loss, isolated provider, Docker recovery and loopback Git tests passed. Release readiness still reports zero qualified production operations.

## Optional enterprise recovery setup on the original WSL controller

The local administrator ZIP is one directory above this checkout at Insight-RC88-Recovery.zip. Share only the verified ZIP with the designated administrator. It has not been sent anywhere. See [the administrator instructions](RC88-ADMIN.md). The role archives are from 70829ccb006e2c3995d5a69440e450e610cc3dfa. Their contents, relative paths and checksums were checked after extraction. Confirm these fingerprints through a trusted channel.

| Artifact | SHA-256 |
| --- | --- |
| ZIP | 5e35af93a4d7e99178ca7813be5c08ed59514e190df9e25d57c34401fdb09aeb |
| packages/SHA256SUMS | cfc01080e941fb0436bea4e299e70e6e20ed6b754dbd597966c855c5cd71721b |
| controller.csr | c3431e6840008561249804e02cd54d65b9547e7fb0a352c10bbbe7b6b339d147 |

The controller has a non-login studio-relay account, a root-owned Node 24.24.0 runtime under /opt/insight-authority-proxy and a validated, disabled insight-authority-proxy.service unit. The only unit adjustment points to that dedicated runtime. The default /usr/bin/node remains absent. The relay UID and GID are 988 on this installation. Recheck identities and the proposed caller group before activation. The original root-only TLS key stays under /etc/insight-studio and matches proxy.csr. Do not overwrite it when the public response arrives.

From the project directory in the original WSL user account, set RETURN to the secure location of the public response. Run these checks with Node 24 and OpenSSL 3 before considering installation.

~~~sh
bash scripts/rc88-client-check.sh "$RETURN/proxy-cert.pem"
node scripts/disposition-check.mjs --compare-public-policy < "$RETURN/disposition.json"
~~~

The first command reports the client leaf pin after checking its public key, dates, explicit TLS client usage and non-CA constraint. It does not establish chain trust. The second checks incident bindings and intentionally exits 1 on a matching candidate. Compare both results independently. Do not install returned files or start the relay on the strength of these checks alone. Use the [relay procedure](RC75-PROXY.md). There is no installed broker connection, signed decision or admission yet.

## Reproduce the VE review checklist

Run `node test/rc88-review-report.mjs > ../RC88-VE-REVIEWS.md` with Node 24. The report checks 73 distinct configuration and profile pairs across 67 original digests. Of the 47 service trials, 31 match the recorded merge profile. Of the other 26 reviews, 21 match. The remaining 21 require compatible profiles and three LDAP cases use templates. None of these observations closes a runtime or rollback review.

The local suite passed 844 tests with six privileged skips. The 66 privileged checks passed separately. Upgrade, loopback Git, controller loss, isolated provider and disaster recovery checks passed. Synthetic client certificate tests run with `bash test/rc88-client-check.sh`. The provider test retained both historical locks after retirement and denied access after loss of the exclusive writer lock. No VE was changed during setup.

## Previous RC.88 comparison baseline

Application commit `e9282e3` previously ran at [localhost port 8080](http://localhost:8080) in `insight-studio-rc88-baseline`. Its image is `sha256:6f505f631bb5c3f7742ea1a5cdbb30fe7ecaabee70dc1511f1855b1cf7b5d2b3`. To restore the previous application and its separate volume, run `sudo /home/mike/insight-rc88-ui/update-baseline.sh rollback` from WSL. Updates since the switch remain in the new volume.

[The new comparison baseline](test/rc88-baseline-live.json) records a stable prospective state for both original VEs. It includes no exported configuration. The comparison covers VM identity, management mapping, nominal provisioning, readiness, successful MCPD load, standalone active state, scoped and raw hashes, DNS resolver presence and the test object inventory. It does not contain restore commands, a VM backup or proof of service recovery. No quarantine, authority key, signed disposition or historical baseline was replaced.

The WSL controller owner retained the private captures at `~/insight-rc88-ui/baseline-20261223`. The journal backup and an isolated offline restore compared byte for byte. Both quarantine records survived and the restored database was never used as a controller. Keep that database offline.

Use the attended controller prerequisites below with a fresh output directory. Append `--baseline` to the recheck command to create two candidate receipts and compare four distinct observations. For a future comparison use `--compare-baseline "$PRIOR_CANDIDATE_FILE" "$PIN_RETAINED_AT_CAPTURE"` instead. The input is the private `initial/candidate.json`. Verify the separately retained pin before relying on a historical comparison. Never compute a replacement trusted pin from the file being examined. The CLI always reports HOLD. An unchanged comparison exits zero, drift exits one and malformed or incomplete checks fail closed. Even matching state does not grant write access.

[The archived comparison](test/rc88-baseline-repeat.json) matched the pin retained at initial capture. Eight paired observations across the two runs used eight different challenges and eight evidence digests with one shared state digest. The local checksum file is a convenience copy only. It does not prove independent custody. All three SSH sessions closed after inspection. At 18:30 UTC, the original journal still matched the archive, with two quarantines and no signed dispositions. No VE configuration was applied.

The clean builds at `473d53f` passed 518 Rust and 17 integration tests. The final application passed 835 ordinary Node tests plus 66 privileged tests covering the six standard skips. The qualification snapshot initially failed after the service guidance changed. Regenerating that data brought the published report back into agreement with its source. All nine checked assets matched the installed image, Docker health passed, and the installed wizard completed five workflows at both 1280 and 375 pixels.

The application now rejects inconsistent service, dependency and rollback reports before offering corrected declarations. Four APM and DNS scenarios require whole-group rehearsal. No exact live recovery receipt exists for any of their eight incomplete groups. The offline simulator blocked full undo against partial state as well as retries with an unsafe inverse.

## VE recovery and release gates

Start on the original Linux controller. Run `node scripts/rc82-preflight.mjs`, `node scripts/disposition-check.mjs` and `node scripts/rc88-admission.mjs`. The last diagnostic uses read-only retrieval through the installed authority if available. Missing local dispositions do not prove an external retirement receipt is absent. If independent storage acknowledged a retirement before the journal committed, compare that signed receipt with the original records before considering any retry. No diagnostic creates trust or clears an incident.

The controller still has two quarantines, matching incident history and no local disposition. The installed authority could not be confirmed. Device writes need independent custody and a management lock enforced outside Studio. Even a signed retirement preserves the historical holds and requires a separately validated path for prospective admission. The original historical status remains unverified. Do not change resolvers, provisioning or device identity to force an inventory match.

The pool rehearsal adapter now checks that its baseline probe begins with an active journal operation, caps baseline age before and after claiming dispatch, and rejects ambiguous request fields. The recovery path remains available after approval expiry. This is lab-adapter evidence. It does not certify a production writer. Local Git receipt verification ignores history grafts and inherited shallow-boundary overrides. Hosted approval and identity-provider tests still require customer environments.

The RC.52 failover record lost requests 1–5 of 32. The heartbeat gap was 9.5 seconds against a 3.1 second timeout. Both peers reported active on rejoin. There was no established-session observation. Test both new requests and existing TCP and TLS sessions throughout peer loss and rejoin when an authorized write-capable sandbox is available. A later successful request cannot establish session continuity.

Run `node test/rc88-behavior.mjs` for the 47 behavior reviews and 22 distinct alternatives. The ten archived traffic captures had no exact declaration match. Historical object removal was recorded for all 47 originals and 17 alternatives. The five missing alternative receipts cover 29 monitor, pool and rate cases. Eleven alternative flows selected the expected pool in the offline model. Eighteen need live rate counters and eighteen need proof of WAF behavior. Of 25 modeled partial states across 16 provisioning alternatives, three policy-only states and one empty DNS pool were blocked. Do not assume an entire plan can safely be split at any command.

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

For the 95 VE declaration checks use the same recheck command with a new receipt directory and append `--ve-reviews`. This invokes only `bigip_lab_reviews_rc88` with empty arguments. It checks the current pair before the first suite and after each suite, checks each running snapshot against its observed target and submits only pinned verify-merge declarations. Each credential template receives a fresh temporary value. First run the independent diagnostics above. Never present a dry run as proof of committed recovery.

To run just the separate APM checks, repeat the last command with a different new directory and append `--access`. This selects the fixed noncredential APM tool. It checks the original VM pair on entry and exit, and permits the secondary only. It needs readable APM families, the default logging dependency and no conflicting QA objects. The URL filter was originally recovered in a four-module profile. An APM + LTM discard cannot substitute for that profile.

The first two commands return 1 while the holds are in effect. Exit code 2 requires investigation. Inspect the actual pair, current archive agreement and controller status before any rehearsal. The recheck requires the built native verifier at `offline/bin/linux-x86_64/bigip-offline`. It invokes only the two fixed MCP tools. The collector requires original owner-only receipts less than an hour old and rejects incomplete or substituted suites. Content consistency does not authenticate an independent witness. Never overwrite an earlier run to hide an error.

## Remaining review cases

Virtual Edition is the release scope. One vCMP case is retained only for archive integrity. Of 1,066 accepted VE configurations, 993 passed strict modeled rollback and 73 remain under review. Among these 73, RC.87 rechecked 52 with the original provisioning and 21 with a different module mix. A repeat on a different profile cannot establish equivalent behavior.

In **Qualification**, choose **Show VE reviews**. Use **Check object visibility** to run **Compare module sets offline** for 16 cases with a noncredential fixture. The worker compares the original and provisioned baselines, binds the generated rollback to the test input and replays the supplied inverse. The three LDAP templates across visibility and credential reviews offer synthetic allowed, denied, restoration and revocation examples without collecting directory credentials.

| Cases | Evidence still needed |
| ---: | --- |
| 29 | Health and traffic behavior for two zero timers, nine pool capacity cases and 18 IPv4 mask cases |
| 18 | Active enforcement for the intended WAF behavior, including both allowed and denied traffic |
| 2 | Real LDAP binds and restoration using protected secrets |
| 17 | Usable object listings under the original module combination |
| 7 | Three missing explicit prior values, two first-use residue checks and two already-enabled settings |

The first 49 have historical live recovery evidence. Service behavior remains a distinct requirement. The dashboard now offers four scenarios for each of 17 unavailable readbacks and two credential cases. Selecting a scenario shows advice only. No directory password, device export or key is collected. An LDAP template still needs a controlled directory, genuine bind checks and verified restoration. Missing provisioning cannot be simulated into existence on the VEs.

Three earlier conditional NTP and URL database controls remain available. Analytics additionally requires an existing stanza, all three original effective settings and the specific observed change shape. Missing or empty input remains blocked. Two SSLO cases now demonstrate how to omit an already-enabled setting. Disabling SSLO in those cases would change the baseline. Neither change addresses first-use residue.

The 47 operational and WAF alternatives from RC.87 remain available. Changing a monitor, pool or WAF enforcement decision can alter behavior. Use representative traffic before relying on a correction. A merge check or transaction discard cannot prove live traffic, HA continuity or committed recovery.

## Historical incidents and re-entry

Neither incident has its original saved recovery plan. RC.52 lacks a pinned challenge and independent authority. RC.56 lost signing material before service proof. A present-day sample cannot reconstruct those observations. Never edit the original journal, replace its inventory, construct a substitute signing identity, or present a new trial as proof of those recoveries.

Retiring incidents as unverified still requires independent custody, an externally enforced exclusive writer lock and the signed review workflow in [RC.86](HANDOFF-RC86.md). The current exact-baseline gate still fails on the primary. Re-entry for writes would require an independently validated admission path for a new baseline and a mechanism to establish actual restoration and service continuity under that lock. The existing prospective review has no write authority. Production remains blocked.

## Test environment

The clean-source builds at b069c27 used Node 24.18.0, Rust 1.92.0 and Clang 18 for WebAssembly. The two builds agreed byte for byte on the native simulator, bundled browser worker and replay binary. The service trial began before the final analytics-only platform work and used native verifier digest `da6ddf483df015e0784827ee67b589b22077a52ff2cb386b34f361e461f9dfd`. The final native binary at `873d0801429a2b4c67d701a2c04ffe11d37905d93b11af099f69d6b9842cf4d7` reproduced the strict service and inverse checks locally using the synthetic baseline. The final browser worker at `1fd526dae8522c013b47372b7ab92aef2e0112406d75a3388155cd23aa24b60d` also passed the service regression. Native preflight did not authorize a deployment. It returned REVIEW with the expected modeled inverses. The MCPD checks use the fixed TMSH batches independently of the Rust model.

The first service trial used the exact profile, journal, runtime and challenge checks in the inspector. Additional defensive checks on the shape of in-memory reports and the shared observer refactor were added during the run and tested separately. Do not treat the collected receipt as an independent signature or as proof that the final executable ran on the appliances.

## Previous VE installation and attended run

Application commit `c30924d` previously ran at [localhost port 8080](http://localhost:8080) in `insight-studio-rc88-verified-merge`. The local Docker image is `sha256:1efe948b69fe205c502d12197938b9902e5c71c326e07580dd9e1098d6954123`. Nine served files matched source. Docker reported healthy and the local summary confirmed both holds. The installed wizard passed five workflows at 1280 and 375 pixels. To restore the previous installation run `sudo /home/mike/insight-rc88-ui/update-merge.sh rollback`. The current installation's data remains on a separate volume. Use rollback commands only for the currently running installation.

The [attended VE run](test/rc88-ve-live.json) completed at 18:15:04 UTC on 23 December 2026. F5BIGIP1 accepted 69 service declarations and 20 other checks. F5BIGIP2 accepted six APM checks. The 95 checks include repeated declarations and credential templates. The pinned data maps to 73 open VE cases and 22 distinct alternatives. All four pair observations agreed on the measured prospective state. An additional platform trial repeated the eight previously validated and discarded batches. Independent opening and closing inventory diagnostics agreed. No device configuration was committed. All SSH masters were closed.

The original 16 KiB collector limit refused the 17,677-byte completed review receipt. The 95-row format now has a 24 KiB limit. Other receipt limits are unchanged. The collector reprocessed the same owner-only original successfully after checking all expected rows and safety flags. New tests reject altered or oversized receipts. The private observations are retained under `~/insight-rc88-ui/ve-inspection` on the controller. No live authority can be inferred from them.

Clean-source checks at `7f7d91a` reproduced the same binaries and passed the Rust suites, 820 ordinary Node tests and 17 integration tests. The final Node run passed 822 tests with six privileged skips. The privileged run passed 66 tests. Upgrade, isolated recovery and Git tests passed. At 18:17 UTC the controller still reported two quarantine records, zero signed decisions and no installed policy or broker endpoint. Further signed recovery requires independent infrastructure. The exact production adapter, external writer exclusion, hosted identity and repository controls, separate-host disaster recovery, HA and release security review remain unqualified.

## Prior VE installation

Application commit `9e5d6e6` previously ran at [localhost port 8080](http://localhost:8080) in the WSL container `insight-studio-rc88-ve`. The Docker image is `sha256:fdc793f926590c04ad1c7fd23857ca78a9357c8b92abf4b64dc12c0e20f9141e`. Nine served files matched source. The installed wizard completed five workflows at desktop and phone widths. The preceding RC.88 container and volume are preserved. To restore them run `sudo /home/mike/insight-rc88-ui/update-ve.sh rollback`. The VE build's data stays on its separate volume.

The [offline parity report](test/rc88-ve-parity.json) groups each unique accepted case by its first workflow. To reproduce with Node 24 in WSL, use the pinned Linux binary and run the following from the checkout.

```sh
node scripts/rc88-ve-parity.mjs > /tmp/studio-ve-check.json && cmp /tmp/studio-ve-check.json test/rc88-ve-parity.json
```

The CLI and WebAssembly worker agreed on all 1,066 original decisions, 993 supplied inverse replays and 1,066 incorrect inverses. The negative control deletes an object absent from each fixture. Each engine ran 3,125 checks. These are two builds of the same Rust model. The run reused recorded appliance inputs and made no device calls.

All 47 operational and WAF alternatives restored their populated synthetic baselines. Tests blocked 228 individual command omissions, 47 reversed scripts and 47 unrelated-object deletions. The four conditional platform examples require known prior settings, two nominal SSLO examples omit redundant changes and first provisioning stays blocked. The analytics stanza was absent in both live samples. The LDAP exercises validate expected outcomes using synthetic observations only. No historical review was promoted.

## Previous installation and regression record

The local WSL container `insight-studio-rc88` runs the application from commit `329afd6` at [localhost port 8080](http://localhost:8080). Image ID `sha256:d2150c6019a344266dbb57d31b37e283237bb4010175f2483bd641c220dcd0b0` passed readiness and Docker health checks. The nine served JavaScript and worker files checked against the repository were byte-identical. Chrome exercised publishing an application, network setup, switching pools, changing a monitor and limiting node connections at 1280 and 375 pixels on this installation. These were local exercises.

The original RC.87 volume remains with its stopped container. Only after returning to the prior RC.88 container, restore RC.87 with `sudo /home/mike/insight-rc88-ui/update.sh rollback` in WSL. Work made after the switch stays in the separate RC.88 volume. The five private receipts for the original and repeated pair, platform and APM checks are under `~/insight-rc88-ui/receipts` for the controller owner. They are historical after their freshness window. All three temporary multiplex sessions were closed.

Clean builds at `c2a3abc` repeated the earlier binary hashes. They passed 477 offline Rust tests, 41 replay tests and 17 integration tests. Subsequent changes were JavaScript, evidence, browser tests and documentation. At `329afd6`, 782 ordinary Node tests passed with six privileged skips. The separate privileged suite passed 66 tests, including the skipped cases. Upgrade, isolated provider, disaster recovery, controller loss and loopback Git checks passed. Chrome covered the module catalog, merge, rollback, stale edits, approval rehearsal, 47 alternative cases, APM profile warning and 19 recovery guides across four scenarios. A passing regression test can include an expected rejection. It confers no new deployment permission.

The original controller at the end of the trial reported 16 matching archived entries, two quarantines and zero signed dispositions. The policy and endpoint were absent. Both preflight checks exited 1 as expected. No production or sandbox write was enabled.
