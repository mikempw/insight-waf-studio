# RC.91 transport transactions

## Try a complete transaction

Open **Change verification** in TMSH mode. Expand **Check TCP, UDP and FastL4 transactions**, choose where TLS runs and select a stack. The preview gives you a forward transaction and a separate cleanup script. **Verify example offline** loads a synthetic node, pool and virtual server. The example may also create a dedicated client SSL profile.

Read the offline forecast and the recorded result separately. The offline model checks the draft and the supplied undo. An exact match can also display what both VEs returned for that forward batch. Changing the commands or importing an inventory removes that exact binding. A recorded acceptance can still require a traffic review. The comparison checks a different proposal without changing your draft.

For an accepted transaction, expand **Modeled packet path**. Studio traces a synthetic request to port 443 using the protocol on the listener. In this baseline the destination has no matching listener before the transaction. The proposed configuration directs it to the example pool. After the supplied rollback the listener is absent again. The route assumes the backend is available and does not measure traffic. A review remains open if processing is uncertain.

## Appliance checks

Both original VEs ran TMOS 17.5.1.6 build 0.0.25. One ran ASM with LTM, the other APM with LTM. The pinned trials inspected the pair before and after each group, staged only synthetic objects, submitted with `validate-only` and discarded the transaction. The paired reports contain classifications and diagnostics without credentials, private keys or device exports.

Each row below counts transactions on one appliance. Both appliances returned identical results and diagnostic codes. The 164 forward batches reproduced the earlier file outcomes. The file and transaction inputs have separate receipts.

| TLS profiles | Accepted | Rejected by MCPD | Accepted with traffic review |
| --- | ---: | ---: | ---: |
| [None](test/rc91-ve-fpclear.json) | 13 | 24 | 2 |
| [Client](test/rc91-ve-fpterminating.json) | 17 | 28 | 7 |
| [Client and server](test/rc91-ve-fpbridge.json) | 17 | 28 | 7 |
| [Server](test/rc91-ve-fporigin.json) | 12 | 25 | 5 |
| Total per VE | 59 | 105 | 21 |

Each rejection has an alternative transaction accepted by both VEs. Each of the 21 accepted reviews has a separate comparison with a clean modeled inverse. Changing from UDP to TCP requires support from both endpoints. Neither alternative changes the original decision. All 59 complete inverses restored the synthetic object list, including the 21 still held for traffic review. Omitting any one cleanup command blocked restoration in 205 checks.

The [original forecast](test/rc91-faststack-plan.json) covers 164 transactions. Its 22 unknowns are preserved so improvements can be measured against the original predictions. [The earlier file checks](RC91-TRANSPORT-PROFILES.md) use different input and parser semantics.

## Why the HTTP braces matter

The [context matrix](test/rc91-ve-fpcontext.json) tested two stock SSL profiles with three ways of writing TCP and HTTP across three services. The [original predictions](test/rc91-fpcontext-plan.json) included three false passes per VE. The warning incorrectly focused on the TCP context.

| HTTP attachment in a TMSH profiles list | Both VEs, per appliance |
| --- | --- |
| `/Common/http { context all }` | 9 accepted |
| `/Common/http { }` | 9 accepted |
| `/Common/http` without braces | 9 rejected with `01070734:3` |

Each result held with the TCP context set to all, empty braces or no braces. The tested services included a single backend, a two-member HTTPS pool with a cookie and that pool without a cookie. Each correction adds `{ context all }` after the HTTP profile name while keeping the TCP form and all other commands unchanged. The single-backend comparison includes one repeated transaction from the bridge trials. Do not infer parser behavior for untested profile types or builds.

## Atomic edits and standalone rollback

A series of edits submitted together can finish with a valid listener even when the same intermediate profile set would fail by itself. The [repair plan](test/rc91-fprepair-plan.json) tests six kinds of profile errors. For each error the trial creates the invalid listener alone, fixes the listener before submission, introduces and resets the error after a valid creation, and removes the entire service before submission.

[Both VEs](test/rc91-ve-fprepair.json) accepted 22 of the 28 batches. Both rejected all six invalid listeners in isolation. The missing client profile returned `01020036:3`. The wrong side, missing client TLS, missing HTTP, transport mismatch and FastL4 overlap returned `01070734:3`. For every error both VEs accepted the batch with the profile repaired, the batch with the error introduced and reset, and the batch ending in teardown.

A standalone rollback must also work one command at a time. Removing the listener later cannot repair an earlier command that failed. To check this offline, the tests insert the bad profile change before a valid cleanup, both with and without an intervening reset. The absence of residual objects is only one part of the recovery check.

The [profile replacement controls](test/rc91-ve-fpmodify.json) added 29 batches per VE. Each accepted 19 net changes and three teardowns and rejected seven batches. Editing the pool after attaching bare HTTP did not correct the profile. Resetting the profiles before submission did. Adding an explicit HTTP context fixed all seven rejected batches on both appliances. Three of these seven had also passed the original strict model, bringing the total to six false passes per appliance across creation and replacement. The revised model retains the HTTP attachment syntax through later edits.

## What the combined results cover

Each VE accepted 121 and rejected 127 of 248 submissions across the seven groups. These include 245 distinct command batches and three repeated positive controls. The revised offline forecast matches the two sets of recorded outcomes. This measures agreement after corrections on these examples, not prediction accuracy on unseen configurations.

Of the 121 acceptances per VE, 90 passed strict offline checks and 21 still require traffic review. All 111 changed examples restored the synthetic baseline with their full inverse. The other ten batches left no net change and do not count as verified rollbacks. Omitting a single cleanup command blocked each of 315 rollback attempts among the 90 strict passes. Including the traffic reviews adds 73 omission checks per set.

## Reproduce offline

On Linux x86-64 with Node 24 and the matching Rust binary installed, run the following from the repository root.

```sh
STUDIO_GATEWAY_CLI=1 node --test test/rc91-faststack-*.test.mjs test/rc91-fprepair-undo.test.mjs test/rc91-fpcontext-replay.test.mjs test/rc91-fpmodify-undo.test.mjs
node scripts/rc91-faststack-index.mjs
```

No trial committed a configuration. The tests do not establish application reachability, TLS negotiation, uninterrupted sessions or restoration after a live change. Both quarantines and the [original recovery reviews](RC91-RECOVERY-REVIEWS.md) remain in place.
