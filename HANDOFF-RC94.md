# Insight BIG-IP Studio RC.94

TMOS 17.5.1.6 build 0.0.25, 27 December 2026 UTC. This release replays the [RC.93 resource checks](HANDOFF-RC93.md) without changing the catalogue.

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

## What remains on hold

Both original journal entries reached APPLYING and then QUARANTINED. The attended check found two missing historical plans, one missing authority pair and one missing challenge. No plan was substituted, no new journal was enrolled and no disposition was recorded. The four saved files matched their protected copies. The raw historical comparison still reports a software update status difference on F5BIGIP1 and drift on F5BIGIP2. Matching scope and stable before/after observations are narrower checks.

A controller reservation excludes other Studio runs. It cannot exclude a second writer on another management path. A fresh sandbox admission needs a documented disposition for the old incidents, verified current restore points for both guests and exclusive management during the test. A new admission must preserve the distinction between historical recovery and a new baseline. Committed rollback requires observing the changed priority, applying the inverse, matching the restored configuration and confirming live client responses from A, B and A again. The service check made no committed changes and generated no live client traffic. The app keeps deployment disabled.

## Local checks

The connected RC.94 app uses [port 8080](http://localhost:8080). See [Studio Offline](STUDIO-OFFLINE.md) for the standalone package and checksum. The container smoke checks cover the policy workflow, scope, drift and single-use simulation. The installed app and the standalone package were checked in Chrome at 320 and 1280 pixels. These checks are separate from the appliance results.
