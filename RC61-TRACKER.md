# 1.0 qualification tracker

**RC.61 starting point** · baseline `98f36b4` · TMOS 17.5.1.6 build 0.0.25 · **Production blocked**

At this baseline, `node scripts/release-readiness.mjs` reports nine release requirements, no qualified deployment operations and no evidence errors. Without `--journal`, inventory is also unknown. The [RC.60 observations](test/rc60-live.json) include 18 forward and 18 combined validations across the two VEs. Both explicit VLAN tag controls reproduced the expected rejection. These tests discarded each transaction. Neither VE supplied a running service rollback observation in this run.

## Work that can proceed in parallel

The table records the initial gap assessment. Check the current source and tests before repeating a task. A local regression pass can close an implementation task while the associated live gate remains open.

| Priority | Work item and owning source | Local acceptance check | Remaining external evidence |
| --- | --- | --- | --- |
| 1 | Share the [journal recovery checks](scripts/journal-recovery.mjs) with [release diagnostics](scripts/release-readiness.mjs) and [controller checks](test/rc57-authority.mjs). | Reject a partial schema, missing reservation index, weakened retirement trigger or invalid event history. Distinguish queued approvals, interrupted work, dispositions and active controller ownership. Preserve both quarantines. | A trusted controller inventory and independent custody of recovery authorities. |
| 2 | Audit retained [incident dispositions](lib/incident-retirement.mjs) independently of the original recording process. | Recheck archived pair, scope, journal, signature roles and original time window against trusted historical records. Detect altered payload, key substitution, changed history and conflicting claims. Historical disposition alone must never grant reentry. | Independent observation, fencing and review during a fresh controlled window. The original missing signatures cannot be recreated. |
| 3 | Add established connection tracking to [fleet rehearsal](lib/fleet-rehearsal.mjs) in a distinct evidence scope. | Exercise identity changes, resets, reconnects, missing samples, duplicate sequence numbers and contradictory nested claims across phase boundaries. Retain the [RC.52 outage](RC52.md) as a failure even after healthy probes resume. | Measure real established and new connections during peer loss, rejoin and restoration. |
| 4 | Exercise first-use Analytics and SSLO recovery and service rollback at each interrupted stage. | Keep the [absent baseline guard](test/rc53-first-use.test.mjs) active. Check partial progress, stale baselines, changed provisioning, residual objects and ambiguous responses. | Demonstrate exact running state, readiness and service recovery for each approved operation. |
| 5 | Extend controller loss and fleet drills to separate processes and interrupted storage. | Competing writers fail closed, stale approvals cannot survive recovery, and restoration preserves event order, lock state and audit anchors. | Independent hosts, real storage loss and enforceable control of all writers. |
| 6 | Exercise [customer Git](RC60-GIT.md), [identity](RC60-IDENTITY.md) and [disaster recovery](RC60-DR.md) together. | Reject revoked roles, changed review heads, drift, conflicting approvals and an older audit snapshot after upgrade. Keep all local fixtures separate from customer evidence. | Customer provider branch policies, identity gateway, separate signing authorities and off-host restore. |
| 7 | Qualify the exact candidate build and its MCP adapter. | Run `bash scripts/check-candidate.sh` on committed HEAD. Record browser, Docker, chart, upgrade and rollback results separately. Verify unsupported operations remain held. | Independent adapter and security reviews bound to the candidate and operation scope. |

## RC.61 review in progress

- Journal integrity checks now share a schema reference and compare transitions in the release diagnostic, controller and backup paths. Verify the malformed journal cases against all three consumers before closing the local check.
- The [HA diagnostic](lib/ha-continuity.mjs) replayed the [recorded RC.52 appliance evidence](test/rc52-live.json). The inverse restored the sampled configuration and traffic. Five of 32 requests failed during the pause, the heartbeat timeout was exceeded and both peers reported active on rejoin. Established connections were unobserved. The replay correctly returned HOLD. This review used archived evidence and performed no live changes.

## Decision procedure

1. Compare each rejection with the original appliance result and document the corrected input, expected hold or unresolved defect. Never silently rewrite customer VLAN tags to match the lab fixture.
2. Recheck the candidate on the controller with Node 24 using `node scripts/release-readiness.mjs --journal "$JOURNAL"`. Exit 2 means the evidence, arguments or journal need repair. Exit 1 means open requirements remain. Preserve the active journal and its original incident history.
3. Attach the candidate revision, operation, test source, environment and verdict to each result. Record modeled, validation-only, applied and restored outcomes separately. Keep production deployment disabled while required evidence is missing.
