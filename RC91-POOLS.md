# RC.91 pool availability and priority groups

## Try a pool

Open **Change verification**, select **Configuration merge**, then **Check pool member availability**. Select a profile and **Verify pool offline**. Open **Trace a request offline**. The fixed example listens on 198.51.100.95 port 80. The trace shows members A and B at priority 10 and C at priority 5. With a minimum of one and all available members assumed healthy, the model uses the entire higher group. C is on standby.

- Under **Disable members or nodes**, disable the sessions on A and B. C becomes eligible. Disable all three and the review blocks the change even though the VE accepted the configuration.
- Set **Minimum active members** to four. A three-member pool cannot reach that minimum. MCPD accepted this declaration. Studio keeps it under review and offers a separate comparison.
- Under **Weighted connection limits**, try member mode with limits only on A and B. Both devices rejected it with `0107007a`. Select **Compare a lab alternative**, then **Check alternative offline** to compare the same method with limits on all three members. The node method requires limits on all three nodes instead. The lab value of 100 is an example. Size connection limits for the real application.

The trace simulates new connections. It never sends traffic or chooses an exact member within a group. Actual health, live counters, persistence, scripts and scheduler decisions can change the path. Ambiguous state, missing or truncated inputs and unsupported thresholds can withhold a prediction. An edited example loses its exact lab result.

## Paired VE checks

Both original VEs ran validation-only merges on 24 December 2026 with TMOS 17.5.1.6 build 0.0.25. The controller recorded unchanged state before and after. The first device had ASM and LTM provisioned, the second APM and LTM. These are LTM pool tests. They provide no new evidence for enforcing an ASM or APM policy.

| Per device | Configurations | Accepted | MCPD rejected | Syntax rejected | Input rejected |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Pool settings](test/rc91-ve-matrix-tiers.json) | 159 | 128 | 8 | 15 | 8 |
| [Weighted connection limits](test/rc91-ve-matrix-weights.json) | 38 | 16 | 18 | 0 | 4 |
| Total | 197 | 144 | 26 | 15 | 12 |

The [pool](test/rc91-tiers-plan.json) and [limit](test/rc91-weights-plan.json) forecasts were committed before the trials. The original model made 382 correct forecasts and returned 12 unknowns. Both VEs accepted the six previously unknown declarations with a disabled or forced-down parent node. Rust now recognizes those explicit settings on static nodes in this release. Member enablement cannot override the parent in the offline model. A missing or zero limit on the level selected by the weighted method produced `0107007a` for members or `0107007b` for nodes. Negative and overflowing connection limits now fail strict validation.

After these changes, native and browser forecasts matched all 394 recorded results on replay. All 53 rejected declarations have separately accepted alternatives on both VEs. The correction view keeps the original draft intact. The 11 accepted examples with insufficient capacity or no administratively enabled backend also have comparisons. Keep the business intent in mind when changing health thresholds or enabling members.

Across both baselines 272 accepted observations had a verified modeled inverse. All 1,360 single-command omissions failed. The other 16 accepted observations had structural restoration only. These counts measure offline recovery. A verified modeled inverse can coexist with a risk block. No live changes or live rollback were attempted.

## Traffic evidence and limits

The prior trace could report an unchanged path when B moved from priority 5 to 15 while A stayed at 10. The model now reports the priority change, including when the pool name stays the same. A successful inverse restores the original modeled selection. The [flow tests](test/rc91-priority-flow.test.mjs) compare reconstructed scenarios with earlier traffic summaries, including IPv4 and IPv6, and separately test synthetic outage and ambiguity controls. They preserve the limitations of each recording. The [RC.50 test](RC50.md) measured traffic at the time of its experiment. This RC.91 trial did not observe new traffic.

The RC.91 merge matrix now includes 9,394 observations with repeats and 4,639 distinct declaration or template keys per profile. This is bounded coverage. The two incident holds, 73 existing recovery reviews and live deployment restrictions remain in place.

## Reproduce offline

Use Node.js 24 and the pinned Linux native verifier and predictor builds. Set BROWSER to Chrome for Playwright. These commands replay evidence locally.

~~~sh
node scripts/rc91-matrix.mjs --native tiers weights
node scripts/rc91-service-audit.mjs --native --pools
node --test test/rc91-pool-comparison.test.mjs test/rc91-priority-flow.test.mjs test/rc91-matrix-evidence.test.mjs
python test/rc91-priority-browser.py
~~~
