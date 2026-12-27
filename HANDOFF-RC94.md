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

The operator shut down F5BIGIP2 cleanly, kept a local pre-resize snapshot (`studio94appdata`) and booted a temporary copy on the same VM. Studio bound a single-use request to the enrolled pair, layout and snapshot. Its fixed MCP tool scheduled only `/appdata` at 33,554,432 KiB. The host restarted the VM. Only after all 18 validation results passed on the trial did the operator switch back to the unwritten original. A separate authorization and restart applied the same change to the original. Neither temporary grant is retained.

## Paired results

F5BIGIP1 remained on ASM + LTM. F5BIGIP2 remained on APM + LTM. The tests used interactive transaction validation and explicit discard. No module levels changed.

| F5BIGIP2 request | Nominal | Minimum | Without APM, nominal | Without APM, minimum |
| --- | --- | --- | --- | --- |
| AFM + ASM + CGNAT | Accepted | Accepted | Accepted | Accepted |
| AFM + ASM + PEM | Accepted | Accepted | Accepted | Accepted |
| ASM + CGNAT + PEM | Accepted | Accepted | Accepted | Accepted |

The six controls on F5BIGIP1 covered AFM + CGNAT, AFM + PEM and CGNAT + PEM at nominal and minimum. These are resource decisions. They do not certify a license entitlement, module startup or TMM traffic.

Run `node --test test/rc94-storage.test.mjs test/rc94-service-check.test.mjs` with Node 24.18.0. The four storage receipts are deltas against the verified RC.93 pair. Tests reconstruct and hash the complete sanitized results, check stage order, and compare every group, parameter and outcome. Do not rerun either growth command. The original geometry is a precondition, the local intents are single-use, and the copy was temporary.
