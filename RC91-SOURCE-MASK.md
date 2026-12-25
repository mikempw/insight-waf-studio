# RC.91 source address persistence

In **Change verification → Configuration merge → Compare session persistence profiles and source masks**, choose **Two clients and a source mask**. Preview an HTTP or TCP service. Run verification, then compare the two client addresses in the request trace.

With the default example, `203.0.113.11` and `203.0.113.91` group under `203.0.113.0/24`. With a /26 they fall into separate networks, `203.0.113.0/26` and `203.0.113.64/26`. A configured group alone cannot identify the selected backend. Existing persistence records, their ages, availability, routing and the actual use of a fallback remain unknown.

## What the appliances reported

Both original VEs ran TMOS 17.5.1.6 build 0.0.25. Their profiles were ASM with LTM and APM with LTM. The paired MCP tool submitted complete files for merge verification. The post-check allowed only the existing software update status difference. Neither run applied a proposal, created a persistence record or sent client traffic.

Each row below is per VE. The refusal columns distinguish MCPD diagnostics from syntax and input errors.

| Trial | Files | Accepted | MCPD | Syntax | Input |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Initial](test/rc91-ve-matrix-sourcemask.json) | 88 | 48 | 16 | 12 | 12 |
| [Additional profiles](test/rc91-ve-matrix-sourcemore.json) | 44 | 27 | 4 | 7 | 6 |

### Corrections

* The [initial forecast](test/rc91-sourcemask-plan.json) included 12 strict false passes across the two VEs. Noncontiguous masks such as `255.0.255.0` produced `01071329`. A zero timeout produced `01070695`. Both conditions now fail. A dotted, contiguous IPv4 mask and a positive timeout give an accepted alternative. Confirm the intended client grouping and session lifetime before adopting any comparison.
* Both VEs accepted `timeout indefinite`. The four earlier false refusals now receive a review warning and a separate acceptance prediction. The offline model does not simulate expiry. Both VEs also accepted the maximum unsigned 32-bit value and refused the next integer. This boundary test is not an operational recommendation.
* The file loader accepted IPv6 masks on these IPv4 listeners, `none` and a zero mask. The trace deliberately leaves their effective grouping unresolved. The stock parent or a missing explicit mask cannot establish the effective custom key offline.
* The initial model abstained on 24 paired observations, including duplicate fields and malformed masks. The revised predictor handles those shapes. Every measured refusal has a separate file accepted by both appliances. A changed fallback or default can change service behavior.

### Scope of the test

The [second forecast](test/rc91-sourcemore-candidate.json) was frozen in [77c39e8](https://github.com/mikempw/insight-waf-studio/commit/77c39e8bae2f1c05f34e2493662cacab06748376) before the second trial. It uses different object names and endpoints, additional prefix lengths, timeout boundaries and cookie fallback. It predicts acceptance or refusal. It does not predict the exact native diagnostic.

All 88 predictions in that second trial agreed with the two VEs. Across both trials the advisory forecasts match all 264 recorded acceptance and refusal outcomes on replay. The strict verifier passed 126, failed 60 and held 78 for review. Of the reviews, 24 were accepted and 54 were refused by the appliances. The trace showed configured groups on 114 accepted observations.

For the 126 strict passes, generated rollback restored the modeled baseline. The other 24 accepted observations only passed a structural deletion check and remain blocked. In all 150 accepted observations the model caught every omitted command (750 checks) and every early deletion of a referenced dependency (600 checks). Each accepted alternative was tested in its own right.

### Earlier traffic and the limits of the comparison

The [earlier source persistence run](test/rc30-ltm-traffic.json) used the stock source profile. Its two-client sample recorded 24 requests to one backend. The four-client repeat recorded 48 requests, split across two backends, with four persistence records. A separate FastHTTP control had 24 requests and each source reached both origins.

The [comparison](scripts/rc91-sourcemask-history.mjs) explores a hypothesis. Assume each distinct source group always reaches one backend during a sample. The earlier [lab subnet](test/rc29-network.mjs) has four usable client addresses after excluding the self IP and listener. The archive omits the mapping from source rows to addresses. Try every distinct assignment within this topology instead of guessing the order.

| Modeled mask | Consistent two-client assignments out of 12 | Consistent four-client assignments out of 24 |
| --- | ---: | ---: |
| /29 | 12 | 0 |
| /30 | 12 | 0 |
| /31 | 12 | 8 |
| /32 | 12 | 24 |

These counts compare response patterns only. The /31 case can reproduce some response patterns with three groups, which cannot explain four simultaneous distinct source keys under a one-record-per-group assumption. The FastHTTP control contradicts stable affinity in all assignments. The archive lacks a complete configuration binding. No historical request verified a new custom mask.

## Reproduce the checks

Use Node 24. The audit compares both browser workers with the recorded outcomes. Add `--native` to compare the Linux binaries as well. Set `CARGO_TARGET_DIR` to the advisory build directory and place the strict binary at `offline/bin/linux-x86_64/bigip-offline`. The browser test uses Python Playwright and the browser in `BROWSER`.

~~~sh
node scripts/rc91-sourcemask-audit.mjs --native
node --test test/rc91-sourcemask-*.test.mjs
python3 test/rc91-sourcemask-browser.py
~~~

Both incident holds and the [73 committed recovery reviews](RC91-RECOVERY-REVIEWS.md) remain open. Model restoration and an accepted file do not establish live recovery.
