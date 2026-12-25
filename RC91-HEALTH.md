# RC.91 pool health checks

## Compare a pool

Open **Change verification**, choose **Configuration merge**, then expand **Compare pool health checks and failover**. Choose a monitor family and a threshold. Try one of two checks and then two of two. For two distinct checks with one success required, one failure can be tolerated. Requiring both leaves no margin for a failed check. The model describes configured requirements for each member, with assumptions about availability. It cannot establish the application's actual health or predict failover time.

* Two preferred members and a lower-priority member listen on port 8080. Verify that each check speaks the protocol the application expects. Opening a TCP connection alone cannot confirm a working HTTP application.
* When monitors are repeated or referenced using short names, verify the exact objects in the appropriate partition. Never assume duplicate names are independent checks.
* Review node and member overrides separately. A matching pool declaration can hide a less restrictive member override.

## What both VEs verified

Two sandbox VEs on TMOS 17.5.1.6 build 0.0.25 ran the same synthetic configurations. One had ASM and LTM provisioned. The other had APM and LTM. Both reported unchanged monitored state. Neither committed a configuration or ran service traffic for this exercise.

The [original merge forecast](test/rc91-health-merge-plan.json) contains ten false strict passes, 68 unknowns and 104 matching outcomes across the two VEs. The unknowns include 30 missing advisory responses where the strict engine could not restore inherited monitors. After correction both engines agree with the [182 recorded merge outcomes](test/rc91-ve-matrix-health.json). Each VE accepted 53 configurations, rejected 24 in MCPD and rejected 14 during parsing.

| Declaration | Observed file result | Suggested check |
| --- | --- | --- |
| `monitor /Common/http and /Common/tcp` | Accepted | Use when both checks must pass. |
| `monitor min 1 of { /Common/http /Common/tcp }` | Accepted | Confirm either check alone is sufficient. |
| `monitor min 1 of { /Common/http and /Common/tcp }` | MCPD rejected with `01070022` | Remove the conjunction inside the minimum list. |
| Minimum without `of`, zero, negative or above the number of checks | Syntax rejected | Use the complete expression and a feasible positive threshold. |
| Absent monitor, including in a member override | MCPD rejected with `01070022` | Supply or correct the referenced monitor. |
| Node-level service check | MCPD rejected with `01070588` | Confirm the monitor type and choose a suitable scope for the port. |
| Absent parent, wrong parent type or self-reference | MCPD rejected with `01070043`, `01071001` or `01070734` respectively | Supply a distinct parent of the right type. |

These values refer to the exact measured examples. They cannot establish behavior on another version or with a different inventory.

## Compare an edit with its inverse

In TMSH mode, open **Edit an existing pool service**. Choose **Monitor combinations** or **Restore a monitor rule**. The whole batch starts from an empty lab and creates the nodes, pool and virtual server. **Edits only** uses the four setup commands to construct a synthetic baseline. A VE record always belongs to the complete batch. The 45 monitor checks per VE include a repeated missing-reference control.

| Series | Accepted per VE | MCPD rejected per VE | TMSH refused before submission per VE |
| --- | ---: | ---: | ---: |
| [Monitor edits](test/rc91-ve-quorum.json) | 23 | 3 | 3 |
| [Starting rules and inverses](test/rc91-ve-threshold.json) | 12 | 4 | 0 |

The parser refused the fifth command in the missing-`of`, zero and excessive threshold examples. Studio retains the original `5:SYNTAX` response and presents these separately from MCPD rejections. Both VEs rejected an invalid intermediate reference when it was the final command but accepted the whole batch with a later replacement. Studio keeps all four such batches per device blocked. See the [first edit forecasts](test/rc91-quorum-plan.json) and [inverse forecasts](test/rc91-threshold-plan.json). Across the 90 recorded observations, 40 original forecasts were unknown and six disagreed. The corrected forecasts agree on acceptance or rejection risk across the recorded set.

## Rollback findings

* The previous verifier could delete a referenced monitor before the pool stopped using it, or a parent before its child. The standalone rollback now stops at the dependency error.
* The generator now restores a minimum using adjacent names in the list. Both VEs accepted the exact generated commands for one of two, two of two and both checks in a conjunction inside validation-only batches.
* Both VEs also accepted a final rule with only HTTP. For each of the three starting rules this leaves a different configuration. The verifier rejects the incomplete undo when replayed against that starting rule.
* An undo can restore the modeled objects while the proposed configuration still contains an unresolved dependency. Strict verification preserves the structural observation and keeps the recovery gate blocked.

Across the 106 accepted merge observations, the offline tests checked every supplied removal against the baseline and blocked all 734 single omissions. Six accepted examples per profile require review for name resolution. None of these checks clears an incident or proves live restoration.

## Reproduce locally

```sh
node scripts/rc91-matrix.mjs --wasm health
node --test test/rc91-health-*.test.mjs test/rc91-quorum-*.test.mjs test/rc91-threshold-trial.test.mjs
STUDIO_MONITOR_CLI=1 node --test test/rc91-quorum-replay.test.mjs
python test/rc91-health-ui-browser.py
python test/rc91-edit-browser.py
```

Use the Linux CLI build for native comparison and the repository Chrome environment for the two browser tests.
