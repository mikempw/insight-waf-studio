# RC.88 VE validation of the offline editor

[RC.88 offline review results](RC88-REVIEW-RECHECK.md) cover 887 paired observations, 73 recovery entries and 3,262 fresh validation-only checks.

On 23 December 2026 Studio sent the [full replayable VE catalog](test/rc88-full-offline.test.mjs) to two sandbox BIG-IPs running TMOS 17.5.1.6 build 0.0.25. Both VEs returned the same verdict and diagnostic codes for each declaration. The [paired report](test/rc88-full-report.json) covers seven runs of validation-only configuration merges. State checks matched before and after each confirmed run. No device changes were committed.

## Configuration merges

Each VE checked 1,351 literal declarations and two LDAP templates with temporary values. The templates cannot establish exact credential matches. Hardware and vCMP are excluded. One historical observation without a recoverable input cannot be replayed. Repeated declarations across historical profiles count once per current VE. The earlier [100-input review run](RC88-OFFLINE.md) overlaps this set and is counted only once.

| VE profile | Accepted | MCPD rejected | Syntax rejected | Input rejected | Warning | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ASM + LTM | 1,034 | 246 | 41 | 26 | 6 | 1,353 |
| APM + LTM | 1,034 | 246 | 41 | 26 | 6 | 1,353 |

The offline engine made these strict predictions before comparison. Rust and WebAssembly agreed across both profiles.

| Appliance outcome | Offline pass | Offline fail | Offline review |
| --- | ---: | ---: | ---: |
| Accepted | 1,557 | 0 | 511 |
| Rejected | 0 | 262 | 364 |
| Warning | 0 | 0 | 12 |

**No rejected input received an offline pass.** The model made 1,819 definitive decisions and held 887 for review. Studio can show a recorded rejection even when the model alone needs review. The lookup binds the declaration, modeled baseline, provisioning, engine, TMOS version and build. Editing the input invalidates that match. The four APM log warnings and two monitor warnings per VE remain warnings.

Two missing-pool examples (indices 520 and 928) previously returned `01020036` on the ASM profile. Both VEs now return `01020056`. Studio retains both codes and tells the user to include the referenced pool or choose an existing one. Both examples remain rejected.

All 67 distinct inputs behind the [73 review entries](RC88-REVIEW-RESULTS.md) were accepted by both VEs. For 21 entries neither VE had the original provisioning. A merge can pass with an inactive module. Acceptance does not demonstrate service behavior or prove that undo restores state. These recovery reviews remain open.

The original state comparison detected scheduled software update status changes. The [validation guard](test/rc88-update-status.sh) checks pinned snapshots and accounts for those specific records. Incomplete runs received no credit. Drift checks still include those records during each run.

## TMSH validation and discard

| Scope | Accepted batches | Expected rejections | Where checked |
| --- | ---: | ---: | --- |
| Base, editor, resume, profiles, checkpoints, network and additions | 210 | 14 | Both VEs |
| Services and inverse commands | 80 | 4 | Both VEs |
| Settings | 8 | 0 | ASM + LTM after both readbacks |
| Access | 6 | 2 | APM + LTM |
| Total | 304 | 20 | 324 checks |

The first three [transaction groups](test/rc88-all-tmsh.mjs) contain 87 distinct accepted command batches per profile and repeat one negative control across suites. The two [APM rejections](test/rc88-transactions-live-4.json) are combined transactions for typed and caption changes. MCPD reported `01070295:3`. Forward acceptance alone cannot establish a safe inverse. Both remain blocked.

Together the two types of checks account for 3,030 observations including repeats. The run covers the fixed merge and TMSH catalog on the two current profiles. It excludes committed changes, live rollback, service traffic, WAF JSON imports and alternate provisioning. Both incident holds remain in force and deployment stays disabled.

## Reproduce the comparison offline

Run from the repository root on Linux or WSL with Node.js 24. The report and index commands check the committed files without rewriting them. The tests also exercise the packaged Linux x86-64 executable and the browser worker. They use recorded VE responses and do not connect to a device.

```sh
node scripts/rc88-full-report.mjs
node scripts/rc88-full-index.mjs
node --test test/rc88-full-*.test.mjs test/rc88-transactions-live.test.mjs
```

The [transaction regression](test/rc88-transactions-live.test.mjs) verifies all five sanitized receipts against their original suite definitions and time windows. Replaying them cannot establish fresh device state.
