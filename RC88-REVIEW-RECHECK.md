# RC.88 offline reviews and paired VE recheck

On 23–24 December 2026 Studio repeated the catalog on two BIG-IP VEs running TMOS 17.5.1.6 build 0.0.25. The profiles were ASM + LTM and APM + LTM. The earlier [catalog results](RC88-VE-CHECKS.md) are preserved. These runs used validation and discard only.

## What to open

Open **Change verification → Qualification → Browse 887 offline reviews**. Select the VE profile and result or search by object, source or diagnostic code. Choose **Check this example offline**. Replacing an existing draft requires confirmation. The browser can replay 879 entries. Eight display only metadata to avoid publishing directory bindings and key references.

* For a rejection or warning, read the corrective action. **Compare a lab alternative** opens a separate check when a safe declaration is available. The editor keeps the original proposal and its block.
* For an accepted declaration that failed strict coverage, choose **Rehearse rollback offline**. Compare the original object list, alternative baseline and example inverse. A checked alternative can require different modules, settings or service behavior.
* For the 73 historical entries, choose **Show VE reviews** and open the original case. Check the service or module alternative, or supply current settings when needed. These entries overlap the paired catalog and cannot be added to the 887.
* With a customer export, the risk checks use findings from the local Rust model. For modeled lab inputs, Studio can also identify a paired example with a different object prefix. An edited name does not inherit an exact match, deployment permission or a rollback download.

## Review outcomes

| Original strict review | Observations | Result |
| --- | ---: | --- |
| Rejection | 364 | All flagged as rejection risks, including two temporary-template observations |
| Warning | 12 | All flagged for monitor timing or default access logging |
| Accepted | 511 | 501 manual undo checks restored the modeled object list with remaining coverage gaps |
| Total | 887 | The original strict classifications and safety gates are retained |

The [preflight regression](test/rc88-preflight.test.mjs) checks the Rust findings independently of the exact-match table. The rules were calibrated against this catalog. This is a regression result and cannot measure general accuracy for unseen configurations.

The [376 negative and warning observations](test/rc88-rejection-review.test.mjs) provide 366 alternative checks, with 269 strict passes and 97 remaining reviews. Four cases withhold LDAP template content. Six have AFM transaction evidence only. The 366 checks use 104 distinct literal alternatives.

The [511 accepted observations](test/rc88-accepted-review.test.mjs) include 507 strictly verified **separate examples**. Of these, 407 change the model profile, 94 use a different service declaration and six use a synthetic prior setting. The 1,008 damaged inverse checks were blocked. Two LDAP observations require real bindings and two SSLO observations involve first-use residue. These examples confer no recovery credit on the originals.

For the [73 historical recovery entries](test/rc88-recovery-review.test.mjs), all 67 underlying declarations were accepted on both VEs. Neither VE matched the historical provisioning for 21 entries. The 47 service alternatives and 16 module alternatives passed strict offline replay. The corresponding original inverses restored the modeled object list under incomplete coverage. All 402 interrupted or misdirected inverse checks were blocked. Four settings require explicit current values. Two SSLO settings can be omitted only when the expected value is already present. One SSLO first-use change leaves a residual setting. Three LDAP cases require credential evidence. No committed rollback was attempted.

## Live validation

| Cohort | Checks | Accepted | Rejected | Warnings |
| --- | ---: | ---: | ---: | ---: |
| Fixed catalog repeat | 2,706 | 2,068 | 626 | 12 |
| First renamed set | 200 | 52 | 146 | 2 |
| Second rename and controls | 256 | 108 | 146 | 2 |
| Service and inverse batches on both VEs, settings on ASM + LTM | 92 | 88 | 4 | 0 |
| Access transactions on APM + LTM | 8 | 6 | 2 | 0 |
| Total | 3,262 | 2,322 | 924 | 16 |

The [service and settings](test/rc88-inverse-live-3.json) and [APM](test/rc88-inverse-live-4.json) results match the previous validation-only runs. The APM VE rejected combined creation and deletion of the typed and caption examples with `01070295:3`. Keep their recovery holds. Validate the inverse separately against the resulting state before considering a real change. The TMSH suites exercise fixed projections. They do not run every original undo on a committed appliance configuration.

Counts include repeated inputs and both profiles. They measure observations, not unique configurations. The [repeat comparator](scripts/rc88-repeat-report.mjs) checks disjoint time windows, suite identities, model predictions and both VE reports. These files provide retrospective consistency checks. They cannot authenticate present device state.

* The first and second catalog runs had identical outcomes on both VEs. For index 284 the APM VE changed its missing-pool code from `01020056` to `01020036`. Index 282 changes only that reference and was accepted on both. The first renamed set showed the same code pair on index 357. Both VEs accepted its one-reference repair in follow-up slot 103. The observed difference concerns diagnostic selection. Its internal MCPD cause is unknown.
* The [first frozen forecasts](test/rc88-variant-forecasts.json) made 177 decisions and abstained on 23 accepted observations. All 177 decisions agreed with the [appliance results](test/rc88-variants-live.json).
* The [second frozen set](test/rc88-followup-forecasts.json) used a new prefix and 28 extra reference controls per VE. It produced 222 direct predictions and 34 name-only comparisons to previously accepted examples. All 222 matched the [observed results](test/rc88-followup-live.json). All 34 related examples were accepted, but the UI still labels these comparisons unverified. All bodies came from existing synthetic examples. Renaming objects tests a narrow variation, not unseen object semantics.
* One incomplete catalog attempt was discarded when the ASM VE's software update error counter changed during verification. Excluding only the status and count reproduced the original archived hash. The [read-only diagnostic](test/rc88-update-status.sh) recognizes that exact pinned state. A new error count, different settings or raw state change during a check still stops the run. No update settings were changed.

## Recheck the saved evidence

Run from the repository root on Linux or WSL using Node.js 24.

```sh
node scripts/rc88-repeat-report.mjs
node scripts/rc88-full-index.mjs
node scripts/rc88-review-catalog.mjs
node scripts/rc88-rejection-index.mjs
node scripts/rc88-variants.mjs
node --test test/rc88-{preflight,accepted-review,rejection-review,recovery-review,review-catalog,repeat,variants,transactions-live}.test.mjs
```

These commands operate offline. The test suite checks altered results, stale inputs, wrong profiles, incomplete inverses, raw drift, output redaction and unsupported cases. Fresh measurements require the attended pinned MCP session. Keep credentials, original configuration exports, private journals and keys outside Git.
