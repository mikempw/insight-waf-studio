# RC.91 paired corrections and rollback rehearsals

On 24 December 2026 the Studio harness ran 100 configuration merges on each original BIG-IP VE with TMOS 17.5.1.6 build 0.0.25. The two inventories reported ASM + LTM and APM + LTM. It used the pinned MCP validation-only tool and checked the pre/post state. Both VEs reported unchanged state. There was no live commit, provisioning change, TMM traffic test or appliance rollback.

## What the appliances returned

The [forecast](test/rc91-remedies-plan.json) was committed in `5ffb527` before observation. The [paired results](test/rc91-ve-matrix-remedies.json) are separate. Both Rust and WebAssembly matched all 200 forward outcome classes without further prediction changes.

| Result | ASM + LTM | APM + LTM |
| --- | ---: | ---: |
| Alternative accepted | 50 | 50 |
| Broken control rejected by MCPD | 48 | 48 |
| Broken control rejected by syntax checks | 2 | 2 |

The 50 alternatives include 22 distinct corrected service declarations under two different prefixes and six additional DNS, TLS, CGNAT and ASM examples. The controls break one setting per alternative. Of the missing-pool controls, 19 returned different codes across the VEs. Both 01020036 and 01020056 occurred on the same input. Both VEs accepted the counterpart with the declared pool reference. Studio preserves the two codes and identifies the missing pool. The data cannot establish which internal check ran first.

Nine of the 100 inputs repeat earlier declarations. The [previous matrix](RC91-TRANSPORT.md) contained 2,101 distinct inputs per VE. The two sets together cover 2,192 distinct inputs per VE, or 4,384 declaration and profile combinations after removing repeats. The 91 new inputs add 44 accepted and 47 rejected configurations per VE. The original run recorded 996 accepted observations that still required strict review. The accepted CGNAT alternative in this run was already counted there.

## Try the comparison

In **Change verification**, select **Configuration merge** and open **Compare a lab example with a correction**. Choose a topic, profile and version. Check each version separately. The editor asks before replacing a draft. The original, suggestion and broken example have separate results. Choosing **Rehearse rollback offline** leaves the original in place. Only exact lab inputs and matching baseline hashes can show recorded evidence.

For example, select TLS with a UDP listener. Both VEs accepted the original. Check the intended transport and test the TLS handshake before relying on it. The stream alternative switches to TCP. It cannot establish that the UDP design works. The broken example attaches client SSL to the wrong side and was rejected. The 18 original examples link to 16 distinct corrected declarations because two monitor defects can share a correction.

## What rollback testing established

The [inventory](scripts/rc91-accepted-inventory.mjs) covers the original 14 matrix parts. It counts each declaration once per modeled profile. The two profiles recorded 2,734 acceptances across 4,202 observations. The first strict replay held 996 of those acceptances across 518 proposals. Its [original forecasts](test/rc91-review-start.json) and the paired appliance receipts remain unchanged.

A later RC.91 replay generated and checked inverses for **131 of the 996 held observations**. Each [pinned recovery](test/rc91-accepted-undo.json) requires both original VEs to have accepted the declaration. The offline checks verify the same input, the applicable modeled profile and the exact inverse. They do not establish committed recovery on the VEs.

| Modeled profile | Originally held | Newly verified offline | Still held |
| --- | ---: | ---: | ---: |
| ASM + LTM | 508 | 72 | 436 |
| APM + LTM | 488 | 59 | 429 |
| Total | 996 | 131 | 865 |

The remaining 865 reviews cover 459 distinct proposals. They include 450 observations from the original seven parts and 415 from the expanded set. Of the 131 verified observations, 74 retain an operational block with a separate correction. Each remaining observation stays blocked, even if a separate example passes.

| Treatment of the 865 remaining observations | Count |
| --- | ---: |
| Strict example with different modeled provisioning | 669 |
| Strict example with a different proposed service | 56 |
| Strict example with a synthetic previous setting | 6 |
| Structural restoration only | 96 |
| SSLO provisioning needs prior state and reversal evidence | 36 |
| LDAP template needs actual binding and protected credential reference | 2 |

For 821 observations, a supplied inverse restored the modeled object list and an incomplete inverse failed. These include the first two rows and the 96 structural-only cases. Another 42 lack prior state, including six with a separate synthetic example. The two credential templates cannot establish exact recovery. The 731 strict examples are separate exercises. The UI checks the identity, action and status of failed and skipped steps before reporting a successful exercise.

The earlier rehearsal audit compared 5,120 native and browser reports across the original 996 reviews. Excluding the 131 newly verified observations, the current native and browser engines agreed on all 4,777 reports in the remaining rehearsals, including failed controls.

The [DNS audit](scripts/rc91-dns-checks.mjs) separately replays 358 affected observations with a populated synthetic GTM baseline. It found 244 strict modeled inverses, 112 structural restorations and two cases without prior SSLO state. It detected 2,492 deliberate inverse omissions. Those results overlap the table and carry no new appliance evidence.

## Reproduce offline

Use the [transport build prerequisites](RC91-TRANSPORT.md#recheck-without-a-device) and the matching RC.91 binaries. The current rehearsal checks the pinned RC.91 binary and worker before comparing reports. The commands below only read recorded VE results or run local models.

~~~sh
node scripts/rc91-remedy-index.mjs --native
node scripts/rc91-accepted-inventory.mjs
node scripts/rc91-accepted-inverses.mjs
node scripts/rc91-dns-checks.mjs
node scripts/rc91-rehearsal-audit.mjs --native
node --test test/rc91-accepted*.test.mjs test/rc91-dns-checks.test.mjs test/rc91-rehearsal-audit.test.mjs test/rc91-remedy-index.test.mjs
python test/rc91-matrix-browser.py
~~~

A separate historical audit, `node scripts/rc91-merge-audit.mjs --native`, scored 3,493 observations with no unknowns or differences and exited nonzero for an inconclusive ASM + iRules LX + LTM record. Its inputs overlap this work. The [workspace incident](RC29.md) showed that discard could leave persistent state. The excluded plugin path remains disabled. The [73 recovery reviews](RC91-RECOVERY-REVIEWS.md) and both live deployment holds remain open. This release does not establish universal MCPD or TMM compatibility.
