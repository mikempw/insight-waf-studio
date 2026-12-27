# Insight BIG-IP Studio RC.94

TMOS 17.5.1.6 build 0.0.25, 27 December 2026 UTC. This release replays the [RC.93 resource checks](HANDOFF-RC93.md) without changing the catalogue.

## Latest qualification

Read [RC94-QUALIFICATION.md](RC94-QUALIFICATION.md) first. The latest three repeat trials supplement five earlier HA trials. With mirroring off, reconnecting was expected. With four connected mirror channels, planned handoff passed all 120 new and 122 persistent requests. Automatic takeover still missed six new requests, timed out on all three persistent clients and produced two active role reports on rejoin. All three repeat runs restored service and removed the temporary objects.

The connected app on port 8080 and the [offline package](STUDIO-OFFLINE.md) now show the difference between HA recovery and continuity. For an unversioned file in **Configuration dry run**, select the actual TMOS version before relying on a version-specific rollback.

## F5BIGIP2 storage

| Measurement | Before | After restart |
| --- | ---: | ---: |
| Original virtual disk | 114 GiB | 114 GiB |
| /config allocation | 6 GiB | 6 GiB |
| /appdata allocation | 26,128,384 KiB | 33,554,432 KiB |
| Mounted filesystem | 25,717,852 KiB | 33,028,976 KiB |
| Whole MiB mounted | 25,115 | 32,254 |
| Unallocated volume group space | 40,156 MiB | 32,904 MiB |

The old filesystem fell 3,023 MiB short of the reported 28,138 MB requirement. The new filesystem exceeds that number by 4,116 MiB. This is a comparison with the previous error message. MCPD did not report a new numeric limit on success.

The operator shut down F5BIGIP2 cleanly, kept a local pre-resize snapshot (`studio94appdata`) and booted a temporary copy on the same VM. Studio bound a single-use request to the enrolled pair, layout and snapshot. Its fixed MCP tool scheduled only `/appdata` at 33,554,432 KiB. The host restarted the VM. Only after all 18 validation results passed on the trial did the operator switch back to the unwritten original. A separate authorization and restart applied the same change to the original. The host confirmed removal of the temporary disk, retention of the pre-resize snapshot and the original VM configuration. Neither temporary grant is retained.

## Paired results

F5BIGIP1 remained on ASM + LTM. F5BIGIP2 remained on APM + LTM. The tests used interactive transaction validation and explicit discard. No module levels changed.

| F5BIGIP2 request | Nominal | Minimum | Without APM, nominal | Without APM, minimum |
| --- | --- | --- | --- | --- |
| AFM + ASM + CGNAT | Accepted | Accepted | Accepted | Accepted |
| AFM + ASM + PEM | Accepted | Accepted | Accepted | Accepted |
| ASM + CGNAT + PEM | Accepted | Accepted | Accepted | Accepted |

The six controls on F5BIGIP1 covered AFM + CGNAT, AFM + PEM and CGNAT + PEM at nominal and minimum. These are resource decisions. They do not certify a license entitlement, module startup or TMM traffic.

Run `node --test test/rc94-storage.test.mjs test/rc94-service-check.test.mjs` with Node 24.18.0. The four storage receipts are deltas against the verified RC.93 pair. Tests reconstruct and hash the complete sanitized results, check stage order, and compare every group, parameter and outcome. Do not rerun either growth command. The original geometry is a precondition, the local intents are single-use, and the copy was temporary.

## Paired service check

With the temporary disk removed, the `--service-check` operation on the [attended controller](RC91-SANDBOX-RECOVERY.md) validates the existing RC.50 service. It takes the same receipt, inventory, pinned transports and backup key pipe as `--compare`. Exit 1 with a complete observation reports a deployment hold. Exit 2 represents an incomplete check. No caller-supplied commands are accepted.

The [paired result](test/rc94-ve-service-check.json) from 03:38 to 03:41 UTC shows four accepted and discarded batches per appliance plus two accepted and discarded SSL bindings on F5BIGIP2. The tested state remained stable across the run.

The transaction sequence is cumulative. Each transaction starts from the clean lab scope. The four batches create the eight service objects, include the change to pool member B from priority 5 to 15, add the inverse to 5, and finally include dependency-ordered cleanup. Each batch is discarded before the next. This sequence cannot show that a particular member served a client. The two SSL binding checks cover the protected saved and running representations on F5BIGIP2.

Run `STUDIO_LIMITS_CLI=1 node --test test/rc94-service-check.test.mjs` from the Linux build with the pinned native engine to compare native Rust and browser WASM. The local fixture uses the same service commands. Both engines generated the inverse to priority 5. Both rejected an inverse to 10 and a stale inverse to 5 when the baseline was 7.

## Committed rollback on the original VEs

On 27 December 2026, both real VEs committed the existing IPv4 HTTP pool edit under the attended MCP tool. The two [recorded results](test/rc94-ve-committed.json) retain every client round. The tested source was [1b88e56](https://github.com/mikempw/insight-waf-studio/commit/1b88e5668ac32c2b5abe98297f1fcc6a9e8129c6). The tests ran sequentially, with the VM on its own original system disk.

| Slot | Provisioned modules | UTC | Before | Priority increased | Inverse applied |
| --- | --- | --- | --- | --- | --- |
| F5BIGIP1 | ASM + LTM | 13:27:11–13:28:37 | 16 A | 16 B | 16 A |
| F5BIGIP2 | APM + LTM | 13:28:52–13:30:17 | 16 A | 16 B | 16 A |

Each cell shows the final two consecutive rounds of eight independent HTTP requests. Each VE also served three mixed rounds during initial pool convergence. The receipts therefore contain 144 requests, including 48 setup responses before the stable windows. Do not assume instantaneous priority enforcement. No established connections, failover, TLS traffic, WAF enforcement or other service configurations were tested by this exercise.

1. After a clean shutdown the host took a ZFS snapshot named `studio94service` on each enrolled system disk. Each temporary copy booted on its original VM. MCPD loaded the full configuration and the config, license and provisioning readiness fields all returned yes. The four saved files matched the originals. The readiness field is the meaning of `licensedRestore` in this record. The separate license query on the originals returned active modules only. It does not independently certify entitlements.
2. The host verified that the original disks had not been written during the trials, returned the originals and removed the temporary disks. Both snapshots remain local. The earlier F5BIGIP2 pre-resize snapshot is also retained. No persistent VM hardware or bridge settings were changed.
3. Running hashes changed across restart even though the saved files matched. F5BIGIP2's first running hash also changed after boot. The comparison stopped before any service writes. No software update status stanza explained that observation. Its cause remains undetermined. A fresh full read then held steady through isolation, the test, cleanup and two further comparisons. The new baseline is scoped to this clean service area.
4. Each enrolled VM had a temporary filter on its management tap permitting ARP and its pinned Studio SSH flow. Its data taps joined private bridges. The temporary client and two HTTP origins used network namespaces on the host. Studio checked the topology during the exercise and confirmed it was removed afterward. This arrangement assumes a trusted hypervisor administrator. It is not a general production management lock.
5. Before commit, Studio checked an empty LTM and network scope, the entire running fingerprint and the fixed setup and inverse transactions. It changed member B in `/Common/qa_origin` from priority 5 to 15, verified the single expected change, validated the inverse against the changed state, committed the inverse and compared the full state. The restored client responses came from A. Cleanup removed all eight temporary objects in reverse dependency order and compared each prior state.
6. After reconnecting over normal management, the controller saw matching running, saved, boot, snapshot and VM evidence, both TMM processes running and no remaining test objects. A repeat after closure matched again. One temporary postcheck log name was reused by the regression runner. The protected closure digest and individual phase receipts were preserved, and the repeated comparison used a separate log.

## Recovery status and limits

The original journal contains two interrupted APPLYING entries. Neither historical plan survives, and one entry lacks the original authority pair and challenge. Their original outcomes remain unverified. No history was replaced. Studio's local administrator decision records a new sandbox baseline for the fixed priority exercise. It does not sign either earlier incident as recovered.

Run `node scripts/rc88-incidents.mjs check` on the enrolled WSL controller. Exit 1 with `PRODUCTION_ADMISSION_REQUIRED` is the expected production hold. The nested `sandbox` section reports zero active holds **for this exercise only**, with committed rollback and live service recovery verified. The two top-level quarantine records are the original journal entries. The audit reconstructs the administrator-bound evidence from both targets, six records per target and the final comparison. A missing or altered record prevents a positive result. The administrator closure prevents reusing the grant. The raw journal still blocks general writes.

For offline replay, use `node --test test/rc94-live.test.mjs test/rc94-service-check.test.mjs test/rc94-storage.test.mjs`. Replay never opens an appliance session. The recorded results do not qualify arbitrary customer changes, the 1,999 file reviews, the general production adapter or HA service continuity. The app keeps production deployment disabled.

## Local checks

The connected RC.94 app uses [port 8080](http://localhost:8080). See [Studio Offline](STUDIO-OFFLINE.md) for the standalone package and checksum. The container smoke checks cover the policy workflow, scope, drift and single-use simulation. The installed app and the standalone package were checked in Chrome at 320 and 1280 pixels. These checks are separate from the appliance results.
