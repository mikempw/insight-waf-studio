# RC.91 linked HTTPS service validation

Both sandbox VEs on TMOS 17.5.1.6 build 0.0.25 returned the same decisions for 20 staged TMSH transactions each. One profile had ASM and LTM, the other APM and LTM. The tests exercised LTM, SSL and optional VLAN references. They did not exercise policy enforcement. The harness discarded the transactions and checked the monitored inventory. No live change was committed.

## How to interpret a result

| Case per VE | Accepted | Rejected | What to do |
| --- | ---: | ---: | --- |
| Create the service | 2 | 0 | Check the planned inverse against the prior state. |
| Create and remove in dependency order | 2 | 0 | Both separate inverses also restored the modeled baseline. |
| Delete a node, pool or server SSL profile first, then finish cleanup | 6 | 0 | Keep independent undo steps safe at every step. Remove the virtual server first, then its pool before its nodes. |
| Delete the VLAN first | 0 | 1 | MCPD returned `01070623:3`. Remove the virtual server before the VLAN. |
| Leave a node, profile or VLAN behind | 5 | 0 | Include the missing delete. An accepted batch can leave a valid but different configuration. |
| Leave a dangling pool member or virtual server reference | 0 | 4 | MCPD returned `01020036:3`. Remove the referencing object before deleting its dependency. |

The [original plan](test/rc91-order-plan.json) predates the [paired observations](test/rc91-ve-order.json). The corrected forecast agrees with all 40 outcomes on replay. Five supplied undo scripts that previously passed now fail the independent step check. Of 18 supplied undo scripts, two restore the modeled baseline, five leave objects and eleven have unsafe sequences. This count uses each unique batch once. The additional 128 local order permutations are synthetic regression tests.

## Reproduce offline

Use Node 24 in the repository root. Omit `--native` to run the WebAssembly replay alone. Native comparison requires the matching Linux x86-64 verifier under `offline/bin/linux-x86_64/`.

```sh
node scripts/rc91-protocol-index.mjs --check --order
node scripts/rc91-order-replay.mjs --native
node --test test/rc91-order*.test.mjs test/rc91-linked-rollback.test.mjs
python test/rc91-order-browser.py
```

The browser test requires Playwright and Chrome. Paste the exact commands from [the fixed examples](test/rc91-order-vectors.mjs) into the TMSH editor to see the recorded result and recovery guidance. Editing the commands invalidates the exact match. Check the original configuration separately.

## Live deployment

Both recovery entries remain on hold. Studio has no qualified production write operation. Validating and discarding a transaction cannot establish persistence, traffic behavior, HA or recovery from an interrupted write. See [the recovery evidence inventory](RC91-RECOVERY-REVIEWS.md) and [deployment requirements](RC88-LIVE-DEPLOYMENT.md). The [three-family matrix](RC91-TRIPLES.md) remains a separate merge test.
