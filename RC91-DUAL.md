# RC.91 dual-stack priority services

## Try the failover example

Open TMSH mode in change verification. Expand **Replay an HTTP service and a backend outage**. Choose the IPv4 or IPv6 priority example, preview setup and rollback, then choose **Replay HTTP offline**. Each fixture includes client and server VLANs, two self IPs, two nodes, a monitored pool and a virtual server.

The pool requires one active member. Origin A is in priority group 10 and B in group 5. With both healthy, the configured candidate is A. Simulating an outage of A makes B eligible. The trace checks routes to candidates before and during the outage, and withholds a positive result when cross-family translation or route-domain transit is unclear. It leaves the active group after A returns and the time to recover unknown. A modeled path cannot establish health, TMM scheduling or connectivity.

## Historical traffic

The separate [RC.32 sample file](test/rc32-traffic.json) contains 160 replies across four runs. It lacks a complete baseline, client request, exact build and proposal digest. The reconstructed IPv4 and IPv6 command arrays match the [earlier test harness](test/rc32-live.mjs). These are historical observations, independent of the new verification results.

- IPv4 sent all eight requests to A, then all eight to B during the outage, then all eight to A in the return sample.
- In the first IPv6 run, two replies still came from B after 18 seconds. This remains a failed observation. An intermediate run recorded two mixed samples followed by four all-A samples.
- In the confirming IPv6 run the first two samples after A returned still had group 5 active. At 16 and 21 seconds the current group was 10 and all eight replies came from A each time. This met the [lab recovery rule](test/rc32-recovery.mjs) of two consecutive matching observations. A fixed timer cannot establish recovery on another system.

## Paired configuration checks

The original ASM/LTM and APM/LTM VEs ran TMOS 17.5.1.6 build 0.0.25. The fixed MCP inspectors checked both inventories before and after validation. Both were unchanged. Each row counts inputs once per VE.

| Validation method | Inputs | Accepted | Rejected |
| --- | ---: | ---: | ---: |
| [TMSH validate and discard](test/rc91-ve-dual.json) | 44 | 26 | 18 |
| [Verify configuration merge](test/rc91-ve-matrix-dual.json) | 58 | 32 | 24 MCPD and 2 syntax |

The [pretrial TMSH model](test/rc91-dual-plan.json) made 66 correct predictions, six incorrect acceptances and 16 abstentions across both profiles. On both VEs, the original engine incorrectly accepted IPv6 sources with nonzero host bits and two bare IPv6 sources without a prefix length. The [file forecasts](test/rc91-dual-merge-plan.json) made 98 correct calls, 16 incorrect acceptances and two abstentions. The updated forecasts match all 204 recorded dispositions on replay. This measures these specific fixtures after correction.

The file examples omit device networking and use separate names. They add explicit route domain zero, overlong source prefixes, /0 with host bits and the last two-address subnet boundary. The current editor matches the recorded file only on the exact proposal, lab baseline, provisioned profile and target build.

## Correct a rejected configuration

- **Source network**. Use an aligned network, or specify /32 for one IPv4 source and /128 for one IPv6 source. A route domain qualifies the address. It cannot replace the length. Check the family against the virtual destination.
- **Destination**. Align a network listener with its mask. A full host mask preserves a single virtual address.
- **Dependencies**. Assign distinct node addresses, choose an existing monitor and match transport profiles to the listener protocol.
- **Recovery**. Keep the eight deletes separate from setup. Both VEs rejected creating and deleting the explicitly tagged VLANs within one TMSH transaction. Combining setup with teardown does not exercise a committed rollback.

The editor shows a separately accepted comparison for every one of the 18 rejected command batches. Inspect the differences first. A host mask, monitor change or different transport can change which users reach the service.

## Separate service and rollback gates

Both VEs accepted a minimum of three active members in a two-member pool. They also accepted mixed-family members and an opposite-family pool. Studio retains a service review for these examples even after the inverse restores the modeled object set. Check the available capacity, translation and return route for every priority level.

The [command checks](test/rc91-dual-replay.test.mjs) restored the starting object set for all 26 accepted setups and blocked 208 incomplete inverses. The [file checks](test/rc91-affinity-recovery.test.mjs) restored all 32 accepted files in each of the two modeled inventories, blocked 256 single omissions and detected 192 early deletions. On each profile, 26 passed strict review and six stayed on hold despite restoration. No live traffic, member recovery or committed rollback was performed during these checks. Both recovery incidents remain open. Production writes stay disabled.

## Repeat offline

With Node 24 from the repository root, use the following commands. The saved observations require no credentials.

```sh
node --test test/rc91-dual*.test.mjs test/rc91-affinity-recovery.test.mjs
node scripts/rc91-dual-index.mjs --check
node scripts/rc91-http-replay.mjs --dual
node scripts/rc91-matrix.mjs --wasm dual
```

For native parity, add `--native` to the TMSH replay and replace `--wasm` with `--native` for the matrix. These require the matching Linux binaries. The [Chrome walkthrough](test/rc91-dual-browser.py) exercises both families, comparisons, exports and invalidation after edits.
