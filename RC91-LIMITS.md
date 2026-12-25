# RC.91 pool limits and recovery

## What the VEs checked

Both sandbox VEs ran TMOS 17.5.1.6 build 0.0.25. The module profiles were ASM with LTM and APM with LTM. Inputs were synthetic. The results below come from real verify-merge checks and staged TMSH transactions submitted for validation only. The observed inventory stayed unchanged. No device received a committed change.

| Input set per VE | Accepted | MCPD rejected | Syntax or input refused |
| --- | ---: | ---: | ---: |
| [97 queue, retry and action declarations](test/rc91-ve-matrix-limits.json) | 67 | 1 | 29 |
| [32 queue prerequisites](test/rc91-ve-matrix-ceilings.json) | 27 | 5 | 0 |
| [37 pool edit batches](test/rc91-ve-backlog.json) | 31 | 0 | 6 |
| [26 ordered batches](test/rc91-ve-transition.json) | 23 | 3 | 0 |

The 29 declaration refusals comprise 16 syntax and 13 input errors. Of the six edit refusals, two reported a syntax error and four reported a generic command error. All six stopped at command five, before MCPD submission. Studio keeps the MCPD verdict unknown for these commands and shows a separate accepted example.

## Reproduce the checks in Studio

1. In configuration verification, select **Configuration merge**. In the pool monitor builder, choose **Connection queue**, **Slow ramp** or **Actions and retries**. Inspect the current members and compare a rejected example with its lab alternative.
2. Compare the connection limits on the virtual server, nodes and pool members. With queuing enabled, both VEs rejected an empty pool, all-zero limits and a limit on the listener alone with `0107006b`. Both accepted a single positive limit on a member or its node. An explicit zero member limit did not cancel a positive node limit in this test. Disable queuing or establish the backend limit first.
3. In TMSH mode, select **Queue limits and service recovery** in the service edit builder. Compare the complete batch with **Edits only**. Both VEs accepted all three batches that included incomplete undo commands. The final configuration was valid but differed from the starting settings. Studio checks the inverse separately against a populated baseline.
4. Inspect the flow trace for configured limits, service actions and the candidates remaining after simulated outages. These static values cannot predict saturation, queue occupancy, the state of active connections or recovery time under TMM.

## Order and rollback

The service setup already had a positive node limit. The second set removed that limit before measuring the effect of setting and clearing member limits. Both VEs rejected enabling a queue with no backend limit and removing the last limit from an enabled queue. They accepted four versions in which later commands repaired the invalid intermediate state. Studio holds these batches for review. Enable limits before queuing and disable queuing before removing the last limit.

Both VEs rejected deleting a last-hop pool while leaving the listener attached with `01020036`. Both accepted deleting the pool first when the listener was also deleted in that transaction. Delete the listener first for a standalone rollback.

The [declaration](test/rc91-limits-merge-plan.json), [prerequisite](test/rc91-ceilings-merge-plan.json), [edit](test/rc91-backlog-plan.json) and [order](test/rc91-transition-plan.json) forecasts were recorded before the corresponding VE runs. The updated tests replay these fixed observations. They do not establish accuracy for arbitrary configurations or other builds.

## Deployment boundary

The [controller reservation](RC91-STUDIO-POLICY.md) serializes cooperating local processes. It cannot prevent a separate management client or HA peer from writing. Both historical recovery incidents remain open. The [73 original recovery reviews](RC91-RECOVERY-REVIEWS.md) require committed evidence. The [deployment adapter](lib/rc88-deployment.mjs) checks [release readiness](lib/rc47-readiness.mjs) before dispatch and returns a hold even for complete synthetic evidence. The application also blocks non-demo staging. Clearing the controller alone would not enable deployment.

For the first supported trial, establish recovery and exclusive management control for each target. Exercise one standalone LTM pool priority change, read it back, verify traffic, restore the original value and verify traffic again. Repeat under partial failure and lost acknowledgement. A qualified MCP write path and separate release decision are still required.
