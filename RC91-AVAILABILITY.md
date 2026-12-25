# RC.91 node and pool member availability

## Offline walkthrough

In **Change verification → TMSH → Compare disabled and forced-offline members**, select IPv4 or IPv6. Compare the same change at member A and at its parent node. A member setting applies to one service port in one pool. A node can affect several pools. The model checks new connections and assumes administratively available members are healthy.

1. Compare the complete setup batch with an edit on the populated service. Only the complete batch has matching TMSH observations. The populated service is reconstructed locally from its eight creation commands.
2. Disable A or force A offline. The model excludes A, leaving B as the highest eligible priority. Enabling the member cannot override a forced-offline parent. Enabling the parent cannot override a forced-offline member.
3. Try an incomplete undo. Re-enabling the session leaves the state user-down. Restore both original fields and verify the supplied undo.
4. Try disabling both members. A correct undo is possible even though the proposed service has no eligible backend. Keep a healthy candidate available throughout maintenance.

In **Configuration merge → Check pool member availability → Compare node and member settings in bigip.conf**, inspect the complete object declarations separately. A status seen in an export may be inappropriate as a command argument. Use the device's actual prior settings for recovery.

## Validate and discard

The [blind forecast](test/rc91-availability-plan.json) committed at 62697e0 left all 52 full batches undecided. The [two VEs](test/rc91-ve-availability.json) agreed on every batch on TMOS 17.5.1.6 build 0.0.25. Each had LTM provisioned, one with ASM and one with APM. Neither appliance committed a change. The guarded state comparison was unchanged.

| Observation per VE | Count | Guidance |
| --- | ---: | --- |
| Accepted | 32 | Includes four incomplete undo sequences and six ways to remove every eligible member. |
| MCPD rejected | 4 | Verify the node name and member service port. Both missing targets returned 01020036. |
| TMSH refused command 9 | 16 | Use user-enabled or user-disabled for session and user-up or user-down for state. These syntax refusals never reached MCPD. |

For a monitor-owned or runtime value, the accepted setup alternative leaves the original administrative settings in place. A different node or port changes the target and requires review.

## Configuration file checks

Both profiles gave identical results on each file. Here are the counts per VE. All 104 declarations use two nodes, a pool and an HTTP virtual server. Each group covers IPv4 and IPv6.

| Series | Accepted | Syntax refused | Blind forecast errors | Blind forecast undecided |
| --- | ---: | ---: | ---: | ---: |
| [Administrative flags](test/rc91-ve-matrix-adminflags.json) | 48 | 4 | 2 | 18 |
| [Separate status spellings](test/rc91-ve-matrix-statuswords.json) | 24 | 28 | 6 | 24 |

The [first forecast](test/rc91-adminflags-plan.json) and [second forecast](test/rc91-statuswords-plan.json) use the preceding RC.91 workers. Each was committed before its own paired measurement. The second corpus changes the names, addresses and member port. It was designed after reviewing the first run, so it is a follow-up experiment.

Both VEs accepted the file spellings `state disabled`, `state checking` and `state unchecked`. They refused `state enabled`, `state dis`, `state invalid`, `state unknown`, `session enabled`, `session disabled` and `session invalid`. The file parser also accepted `state up` and `session monitor-enabled` where the TMSH staging path refused them. Studio preserves review for unresolved states. File acceptance alone does not show how a value is stored, whether it persists, or whether a member receives traffic.

## What the offline comparison proves

The corrected advisories reproduced all 208 configuration-file and 104 TMSH observations in these three runs. This measures replay after tuning. It does not predict accuracy for unseen configurations.

For the 144 accepted file observations, the strict offline engine verified 96 modeled inverses. The other 48 restored the object list only and stayed on review. Omitting any one of the four delete commands blocked restoration in all 576 tests. Eight accepted file observations across both profiles left no candidate for new traffic in the model.

The populated TMSH checks cover 30 synthetic change requests. Four supplied incomplete inverses were blocked. Six edits removed all candidates and 20 other edits moved the modeled active priority to B. A further eight omissions from generated multi-command undo scripts were blocked. These tests do not add to the appliance totals.

## Service evidence

The [paired historical comparison](scripts/rc91-paired-traffic.mjs) replays an earlier [RC.50 service](test/rc50-live.json) against the offline priority model. It used a different change, raising B from priority 5 to 15. All 320 measured requests reached the modeled member, including 32 that returned 503. The disconnected run has no changed-service sample. One measured round per phase is insufficient to infer stability. A healthy canary was also restored when its follower failed.

Those earlier requests do not demonstrate current service health, draining, persistence, HA or the effects of the new administrative edits. The new paired checks use validation only. Both incident holds remain active and production writes remain disabled.

## Reproduce with Node 24

Run the following at the project root. The native audits require the matching Linux CLI and validation build. The file audit also uses the frozen RC.88 reference binary as described in the handoff.

```sh
node scripts/rc91-protocol-index.mjs --check --availability
node scripts/rc91-priorityedit-replay.mjs --availability --native
node scripts/rc91-availability-audit.mjs --native
node scripts/rc91-adminflags-audit.mjs --native
node scripts/rc91-paired-traffic.mjs --native
node --test test/rc91-availability*.test.mjs test/rc91-member-advisory.test.mjs test/rc91-paired-traffic.test.mjs
python test/rc91-availability-browser.py
```
