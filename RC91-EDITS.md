# RC.91 edits to a populated LTM service

## Try the rollback check

In **Change verification**, select TMSH and open **Edit an existing pool service**. Choose **Member priority** and the incorrect undo example.

* **Setup and edits** stages two nodes, a pool, a virtual server and the edits together. Both VEs accepted the complete example even though the second member ended at priority 10. The original priority was 5.
* **Edits only** starts with those four objects in a synthetic configuration. Choose **Check supplied rollback**. The first command changes 5 to 15. The proposed undo sets 10. Studio blocks restoration because the priority differs from 5. The correct undo restores 5.
* For an edit without an undo, choose **Verify edits offline** to inspect the generated recovery. Studio can model the effect on eligible priority groups. A matching request path can still hide changes to the ratio, monitor or connection limit.

The recorded result applies only to the exact whole batch. An uploaded baseline, a different command or an isolated suffix needs separate verification. The four starting objects were never committed to a VE. No existing customer service was modified.

## Findings

Both VEs ran TMOS 17.5.1.6 build 0.0.25 under the original controller reservation. The two profiles were ASM with LTM and APM with LTM. The tool staged fixed commands, submitted only for validation and discarded the transaction. Both inventories matched before and after each run. The [initial plan](test/rc91-edit-plan.json) and [additional plan](test/rc91-restore-plan.json) were frozen on GitHub before their respective trials.

| Per VE | [First set](test/rc91-ve-edit.json) | [Additional controls](test/rc91-ve-restore.json) |
| --- | ---: | ---: |
| Whole transactions | 44 | 16 |
| Accepted | 32 | 15 |
| Rejected by MCPD | 12 | 1 |
| Original advisory undecided | 13 | 5 |
| Original strict passes contradicted by MCPD | 0 | 1 |
| Updated forward results matching MCPD | 44 | 16 |
| Updated strict reviews | 2 | 2 |

Across the two VEs, all 120 **updated** forward classifications match the recorded outcomes. This is replay after correction. The initial advisory abstained on 36 observations. The original strict engine falsely passed the zero-ratio sequence once per VE. The 13 distinct rejected transactions have alternatives accepted by both VEs. An alternative can change the proposed behavior. Review transport and policy intent before using it.

### What the original engine missed

A pool member ratio of zero followed by a valid ratio was rejected on both VEs with `01070712:3`. The simulator had inspected the final pool, where the later command hid the zero. The Rust engine now checks explicitly written member ratios at the affected step, stops the transaction and leaves later commands unexecuted. It keeps unrelated inherited fields separate.

By contrast, both VEs accepted four complete examples after a later replacement resolved a missing monitor, a missing translation pool or an incompatible protocol or profile. Studio verifies the prefix independently and warns that the first edit is unsafe on its own. It keeps the deployment hold. The two missing references without a correction are strict reviews because a missing companion file could change the outcome. The overwritten monitor and SNAT references also remain strict reviews. In both cases a replacement fixes the final batch without making the intermediate reference valid.

| Observed rejection | Example correction verified in a separate transaction |
| --- | --- |
| 01020036 | Use the actual member port or switch the listener to an existing pool before deleting the old one. |
| 01070712 | Use valid ratios at every step. |
| 01070022 | Choose an existing pool monitor. |
| 01020066 | Add a new member endpoint instead of repeating one already in the pool. |
| 01070096 | Change the protocol and transport profile together. |
| 01070734 | Restore the HTTP profile with matching context. |
| 01071811 | Restore Automap or supply a valid translation pool. |
| 0107163f | Correct the missing translation pool reference or choose an appropriate different translation mode. |

### Recovery is a separate decision

Eight incorrect undos per VE produced legal configurations and passed full-batch validation. The supplied-rollback checks verified 17 correct scripts and blocked 12 incorrect scripts against the synthetic service. These counts refer to distinct scripts. The six additional generated-undo comparisons bind the raw script to the exact Rust output. Each was accepted on both VEs as part of a single staged transaction.

A small member change could previously generate an entire member list containing monitor-owned session or state values. Studio now prefers targeted changes to explicitly configured fields and refuses to replay monitor-owned readback. A complete static member list can still be restored where supported.

The [flow tests](test/rc91-edit-flow.test.mjs) use modeled requests. They cover the priority groups, ports, backend selection, source translation and transport changes visible to that model. No live TMM traffic, committed rollback, HA recovery or production deployment was verified. Both quarantines and the [73 original recovery reviews](RC91-RECOVERY-REVIEWS.md) remain open.

## Reproduce locally

Use Node 24. The native comparison requires the paired release binary in `offline/bin/linux-x86_64/`. Omit `--native` for a WASM-only replay. Chrome and Playwright are required for the browser test.

~~~sh
node scripts/rc91-protocol-index.mjs --check --edit
node scripts/rc91-protocol-index.mjs --check --restore
node scripts/rc91-edit-audit.mjs --native
node --test test/rc91-edit*.test.mjs test/rc91-restore-trial.test.mjs
python test/rc91-edit-browser.py
~~~
