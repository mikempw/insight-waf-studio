# RC.91 source persistence and FastHTTP

## Reproduce a service

In TMSH mode, open **Replay an HTTP service and a backend outage**. Choose source address persistence or FastHTTP, preview the commands and click **Replay HTTP offline**. Select a failed combination under the comparison section. The alternative is a separate, accepted batch. Inspect the differences before adopting an example. A protocol or persistence change can alter the service contract.

The request trace uses a synthetic network with two pool members. It identifies a configured source address primary, source address fallback, standalone FastHTTP, FastHTTP with a cookie default, or an unresolved configuration. A candidate set is not a prediction of the selected origin. Studio neither reads nor creates live persistence records in this exercise.

## Paired MCPD evidence

Both original VEs ran TMOS 17.5.1.6 build 0.0.25. One had ASM and LTM provisioned and one had APM and LTM. The two validation methods have separate forecasts, inputs and receipts. Validation left the inventories unchanged.

| Inputs per VE | Accepted | Rejected | Check |
| --- | ---: | ---: | --- |
| [40 TMSH transactions](test/rc91-ve-affinity.json) | 10 | 30 | Validate and discard the eight commands or a combined setup and cleanup |
| [38 configuration files](test/rc91-ve-matrix-affinity.json) | 10 | 28 | Verify-merge a two-node pool and a virtual server without network setup |

[Original TMSH forecasts](test/rc91-affinity-plan.json) made 22 correct calls, four incorrect calls and 54 abstentions across the two VEs. The four incorrect calls were false passes for client-only and server-only FastHTTP. The [original file forecasts](test/rc91-affinity-merge-plan.json) made 70 correct and six incorrect calls. Both VEs accepted FastHTTP with a cookie primary and rejected both one-sided contexts. The same split profile produced different codes on each path, 01020066 in TMSH and 01070288 on import. The corrected models reproduce all 156 observed outcomes on replay. This result applies only to the named examples.

## What to check before changing a service

| Observed configuration | Action |
| --- | --- |
| FastHTTP on just the client or server side | Attach it once for both sides. An implicit context was also accepted. Two separate entries for the same profile were rejected in TMSH. |
| FastHTTP with TCP or HTTP profiles, or a UDP listener | Select a compatible transport and remove conflicting profiles. Switching UDP traffic to TCP changes the service. |
| FastHTTP with source address persistence | Use TCP plus HTTP with source address persistence when affinity is required. Setting the source default to no still caused rejection in this example. |
| FastHTTP with cookies | The explicit cookie primary passed. Adding the source address fallback failed. Removing the fallback changes behavior for clients without usable cookies. |
| Duplicate defaults, missing profile or fallback alone | Choose one primary, resolve the profile in its partition and confirm fallback compatibility. |
| Setup plus removal in one transaction | Both examples with explicit VLAN tags failed when combined with cleanup. Supply a separate inverse and check it against the starting inventory. |

All 30 rejected TMSH batches have an [independently tested comparison](scripts/rc91-affinity-index.mjs) with the same seven setup commands. Studio keeps the rejected text and both diagnostics. A comparison never changes the editor automatically.

## Rollback and traffic limits

All ten accepted TMSH setups restored the synthetic inventory under the supplied inverse. The simulator blocked all 80 single omissions. All ten accepted files restored both modeled baselines. The file checks blocked 80 missing deletes and 60 early deletes. The [TMSH tests](test/rc91-affinity-replay.test.mjs) and [merge tests](test/rc91-affinity-recovery.test.mjs) check these independently of acceptance.

 The [older RC.30 traffic capture](test/rc30-ltm-traffic.json) has three observations. Two sources sent 24 requests, all reaching A. The next four sources sent 48 requests and each stayed on one origin, with four records observed. The FastHTTP run returned 24 replies, split 7/5 and 6/6 by source. Those counters have no exact baseline, request tuple, build or proposal digest. They describe earlier traffic only. The fresh VE runs did not commit a change, send traffic or test committed rollback. Both recovery holds and the production write gate remain in place.

## Repeat the offline checks

Use Node.js 24 from the project root. These commands require no appliance credentials.

```sh
node --test test/rc91-affinity*.test.mjs
node scripts/rc91-affinity-index.mjs --check
node scripts/rc91-http-replay.mjs --affinity
node scripts/rc91-matrix.mjs --wasm affinity
```

Use the matching Linux binaries for native comparisons. Add `--native` to the HTTP replay or replace `--wasm` with `--native` for the file matrix. The browser regression is [test/rc91-affinity-browser.py](test/rc91-affinity-browser.py).
