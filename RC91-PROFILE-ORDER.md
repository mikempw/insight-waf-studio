# RC.91 profile order and TLS settings

## Check a listener

Open **Change verification** in TMSH mode. Expand **Check TCP, UDP and FastL4 transactions** and then **Compare profile order and settings**. Choose which sides use TLS, select a profile order and change the settings. Read the preview before choosing **Verify profile order**. Confirming replacement loads a synthetic node, pool, listener and their separate rollback commands.

A bare profile has no settings block. In the first group of 48 [transactions](test/rc91-ve-fporder.json), both TMOS 17.5.1.6 build 0.0.25 VEs accepted all 24 orders with explicit settings. With the HTTP settings omitted, they rejected 12 and accepted 12. Every refusal in that group placed the bare HTTP name directly before a client or server SSL profile with a directional context. The original verifier [predicted rejection for all 24](test/rc91-fporder-plan.json). It missed the 12 acceptances where HTTP came last or before explicit TCP.

For example, these two profile lists differ only in the position of HTTP. The first was rejected with `01070734:3` and the second was accepted. The last is a correction that preserves the first order.

~~~text
profiles add { /Common/tcp { context all } /Common/http /Common/clientssl { context clientside } /Common/serverssl { context serverside } }
profiles add { /Common/tcp { context all } /Common/clientssl { context clientside } /Common/serverssl { context serverside } /Common/http }
profiles add { /Common/tcp { context all } /Common/http { context all } /Common/clientssl { context clientside } /Common/serverssl { context serverside } }
~~~

These are fragments of the full staged batches. They illustrate the measured behavior without assuming how the appliance parser implements it. For a proposed listener, prefer explicit settings and verify the whole batch. See [the earlier bridge trials](RC91-TRANSPORT-TRANSACTIONS.md) for profile replacement and teardown.

## Verify a pasted service

Paste a three-command node, pool and listener service into the TMSH editor. Include the existing configuration when checking a real change. If the verifier isolates an incorrect stock profile context, it can preview explicit settings. It checks the corrected batch and the generated inverse against the same baseline before offering a replacement. The preview preserves the addresses, object names, ports, pool monitor and profile order. Confirming **Use explicit settings and verify again** edits the draft and repeats the offline check. Declining keeps the original failure visible.

The comparison is limited to the tested profile syntax. An unrelated missing object, incomplete scope, unsupported profile or unsuccessful inverse can prevent a suggestion. A model-only comparison never extends a lab result to your service.

## Paired observations

These are submission counts per VE. Both inventories agreed on every decision and refusal code. The first predictions for [TCP and HTTP](https://github.com/mikempw/insight-waf-studio/commit/002e498201eca6a19ef93c5e0b2c3125b699778f) and [SSL settings](https://github.com/mikempw/insight-waf-studio/commit/15e7867e1e4db197ded5e8699ac9cc34be5072b7) were committed before the corresponding live trials.

| Group | Accepted | Refused | Original false passes | Original false rejections |
| --- | ---: | ---: | ---: | ---: |
| [Explicit settings and bare HTTP](test/rc91-ve-fporder.json) | 36 | 12 | 0 | 12 |
| [Bare TCP with or without HTTP settings](test/rc91-ve-fptcp.json) | 16 | 32 | 12 | 4 |
| [One SSL profile or neither](test/rc91-ve-fpone.json) | 40 | 16 | 16 | 0 |
| [SSL contexts and direction](test/rc91-ve-fpside.json) | 38 | 22 | 2 | 0 |
| Total | 130 | 82 | 30 | 16 |

The 212 batches include four repeated acceptances. The picker presents the 208 distinct batches. Among those, 126 were accepted and 82 refused. Both VEs rejected the same 82 with `01070734:3`. All 82 have separate accepted controls with explicit settings in the same order. There is no blanket rejection of omitted braces. The tests distinguish an omitted block from an empty block, and consider the next profile in the same list. For example, client SSL without braces failed immediately before server SSL with an explicit server context. Reversing the sides produced the corresponding client-context refusal.

All 126 complete modeled inverses restored the synthetic object list. The verifier blocked 378 scripts with a missing delete and 630 with an unsafe deletion order. These checks use the dependency chain from listener to pool to node. A configuration file merge has different syntax. Do not apply the TMSH ordering results to file declarations or to untested custom profiles.

## How to read the results

Each trial ran against the same pair, one ASM + LTM VE and one APM + LTM VE. The paired reports bind the commands and diagnostics to validation-only transactions. The test protocol compared inventories before and after each group. It did not commit any of these listeners. A recorded outcome describes one complete command batch. The modeled packet path assumes an available backend. It cannot establish TMM delivery, application health or TLS negotiation.

When Studio offers a correction, **Check alternative offline** keeps your draft unchanged. **Load alternative** replaces it after confirmation. Editing commands or rollback inside a loaded example removes the paired comparison. An accepted validation result cannot authorize deployment or verify a live rollback.


## Separate service check

After correcting the TCP and HTTP rule, we [froze 24 more predictions](https://github.com/mikempw/insight-waf-studio/commit/d3913caaed2ca3e74db9152cbfd242095693cc8e) before [submitting those services to both VEs](test/rc91-ve-fpcustom.json). These drafts change the node, pool and listener names, addresses and ports. One service adds a pool monitor. They are absent from the picker's lookup table. The same profile patterns are reused, so these are new services within an existing family.

Both VEs matched the first forecasts on those services. Each accepted 16 and rejected eight. Every rejected proposal had a separate, accepted explicit-settings version in the same order. All 16 generated inverses restored the modeled baseline, and 48 omission tests failed as intended. The 24 submissions plus the 212 picker trials give 236 submissions per appliance, 232 distinct batches and 472 device observations. The revised model agrees with all 472 observations. Only the separate service check measures new proposals after correcting the TCP and HTTP model.

## Reproduce without device access

Use Node.js 24 and the matching native verifier in `offline/bin/linux-x86_64` on Linux. Without `STUDIO_GATEWAY_CLI=1`, the tests use the packaged WebAssembly verifier alone.

~~~sh
export STUDIO_GATEWAY_CLI=1
node scripts/rc91-profile-order-index.mjs
node --test test/rc91-fporder-*.test.mjs test/rc91-fpcustom-replay.test.mjs test/rc91-order-picker.test.mjs test/rc91-profile-fix.test.mjs test/rc91-faststack-flow.test.mjs
~~~

The [order walkthrough](test/rc91-fporder-browser.py) and [custom draft walkthrough](test/rc91-profile-fix-browser.py) use Python Playwright, Chrome and a loopback server. Neither contacts an appliance. The [73 recovery reviews](RC91-RECOVERY-REVIEWS.md) remain open for committed changes.
