# RC.61 first-use diagnostics

**Both first-use operations remain blocked.** No new appliance changes were attempted. A complete synthetic trace still returns BLOCK with native verification, rollback verification and deployment disabled.

## Appliance observations

On TMOS 17.5.1.6 build 0.0.25, the [RC.52 first-use trials](RC52.md#first-use-tests) started with the corresponding entry absent.

| Operation | Observed inverse result | Required response |
| --- | --- | --- |
| Analytics on APM/LTM | All three off-box fields returned to their defaults. An empty global settings object remained. Snapshot recovery removed it, but a system SSL key record differed in the raw listing. | Keep the original full running comparison. Investigate drift even when a masked comparison or saved file hashes match. |
| SSLO on ASM/LTM | Enabling and disabling interrupted availability. Returning to active with zero allocation left an empty provisioning object. | Require separate recovery planning and service continuity evidence. Check level, allocation, entry presence and full running state independently. |

The [RC.54 checks](test/rc54-live.json) used validation-only transactions. These cannot establish runtime restoration. The [RC.52 JSON](test/rc52-live.json) describes separate LTM and HA exercises. Only the successful LTM restored probe pattern is reused as a synthetic service example here.

## Synthetic coverage

Run `node --test test/rc53-first-use.test.mjs test/rc61-first-use.test.mjs` with Node 24 from the repository root. The browser worker tests use both strict settings and the fixed [platform commands](test/rc46-platform.mjs). Mixed LTM batches and explicit default inverses must preserve the first-use warning and unverified rollback.

[diagnoseFirstUse](lib/first-use-diagnostic.mjs) is a local diagnostic for synthetic traces. It checks baseline, apply response, changed inventory, inverse response, restored inventory, service samples and final readback. Tests interrupt each prefix, lose each reply, substitute targets, change provisioning, simulate failed probes and reintroduce drift. They vary every nonempty subset of the three Analytics fields independently during apply and recovery.

The test uses a 30-second freshness budget for initial inspection, dispatch, final service verification and report age. Provisioning may take longer to settle. These are diagnostic assumptions. The probe pattern and timing do not define a production service objective. The helper cannot authenticate observations, prove continuity or issue commands. A missing reply requires reconciliation before any retry. Exact restoration and service behavior still require independent live qualification.
