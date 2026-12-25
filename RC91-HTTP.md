# RC.91 HTTP service replay and deployment limits

## Run the comparison

In **Configuration dry run**, choose TMSH and expand **Replay an HTTP service and a backend outage**. Select **Complete rollback** and click **Replay HTTP offline**. Check the eight setup commands, the separate inverse, the candidate backends and the paired VE results. Select any **Skip** option and run again to see the residual configuration. The fixture uses a synthetic baseline, reserved benchmark addresses and lab interfaces. Keep it off connected networks.

[The setup](public/rc91-http-vectors.mjs) creates two VLANs, two self IPs, two nodes, an HTTP-monitored pool and a virtual server. The trace models eligible origins for a single request. With both members eligible, the candidate set is A and B. Excluding A leaves B. The earlier [48 HTTP replies](test/rc29-traffic.json) cover baseline, outage and recovery across two profiles. The recorded origins agree with the candidate sets. Neither the complete original configuration nor the exact original request tuple is available. The current trial sent no HTTP requests, measured no timing and observed no failover. It cannot prove a TMM decision on customer traffic.

## What the appliances checked

Both original VEs ran TMOS 17.5.1.6 build 0.0.25 with ASM/LTM and APM/LTM respectively. Each trial used the fixed MCP inspection tool, validation-only transactions, discard and inventory checks. Both inventories were unchanged. The results below count a declaration once per VE, independently of the 48 earlier replies and the separate merge suite.

| Fixed TMSH batches | Accepted per VE | Rejected per VE |
| --- | ---: | ---: |
| [Explicit tags and service variants](test/rc91-ve-http.json) | 17 | 23 |
| [Automatic and single explicit tag controls](test/rc91-ve-auto.json) | 22 | 6 |
| Total per VE | 39 | 29 |

Across 136 observations, the original forecast made 120 correct calls and abstained 16 times. The corrected forecast matches 136 of 136 on replay. This measures the named batches only. The two VEs agreed on every disposition.

Both VEs accepted setup with explicit VLAN tags. Both rejected setup plus all eight deletes submitted together with `01070061:3`. Both also rejected a combined batch that omitted the virtual server delete. The first diagnostic differed between VEs (`01070061:3` and `01070623:3`). The simulator predicts the acceptance category and retains the two diagnostics separately.

With automatic tags on both VLANs the combined validation succeeded. Specifying either one explicitly reproduced the rejection. Changing the tag request changes the network configuration. Do not substitute automatic tags for required VLAN IDs. In the automatic controls, leaving either node or either VLAN behind was accepted on both VEs. Studio still refused all four incomplete inverses. A valid partial cleanup can leave configuration behind.

The [original projections](test/rc91-http-plan.json) and [automatic controls](test/rc91-auto-plan.json) were committed before the corresponding trials. The updated forecast resolves missing monitor, pool and VLAN references, duplicate node and self addresses, and self IPs retained after deleting their VLAN. It scopes these inferences to the strict lab report. A reference absent from a partial customer export still needs inventory review.

## How to correct a failed check

- Compare the failing declaration with the accepted forward case. Restore the missing pool, monitor or VLAN reference, assign distinct addresses and align the listener protocol with its profiles. Changing a listener address, source range, port or VLAN can leave the intended client without a match even when MCPD accepts it.
- Supply all eight deletes separately in dependency order. The model restores the lab objects with that inverse. All eight single omissions fail the supplied rollback check for each tag strategy. Treat a net transaction that leaves a node or VLAN behind as incomplete recovery even if MCPD accepts it.
- Never infer committed rollback from a combined transaction. A combined validation has no intervening committed service. An actual restoration test needs a baseline readback, a committed change, service probes, a committed inverse and independent post-restore readback and probes.

## Reproduce offline

Use Node.js 24 from the repository root. The checked-in captures are sufficient.

```sh
node --test test/rc91-http*.test.mjs
node scripts/rc91-http-index.mjs --check
node scripts/rc91-http-replay.mjs
node scripts/rc91-http-replay.mjs --auto
```

Add `--native` to either replay command on Linux with the matching strict CLI installed under `offline/bin/linux-x86_64/`. It compares each full report against the WebAssembly result, including intermediate checks. The [browser test](test/rc91-http-browser.py) covers both viewport sizes and checks exported review data.

## What still blocks live deployment

The production [readiness decision](lib/rc47-readiness.mjs) disables writes. The [adapter](lib/pool-priority-adapter.mjs) delegates conditional writes to a device implementation. Only the sandbox simulation and tests supply that operation. The [recovery workflow](lib/rc88-sandbox-progress.mjs) can compare two fresh observations but cannot admit a quarantined VE for a new write. Both historical plans are missing. Retiring the incidents preserves those holds.

The first committed qualification target is a standalone LTM pool priority edit. It needs a real scoped MCP device adapter, protected restore evidence, exclusive management control, an authenticated recovery admission path and fault testing before any production enablement. Verify the original, changed and restored pool with readbacks and traffic. The [73 recovery cases](RC91-RECOVERY-REVIEWS.md) and [remaining release gates](scripts/release-readiness.mjs) stay open. None of the HTTP checks authorizes deployment.
