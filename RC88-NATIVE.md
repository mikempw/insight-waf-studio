# RC.88 native validation and recovery

Studio compared 3,162 raw-input forward assessments with fresh validation-only observations from two BIG-IP VEs on 24 December 2026. Each VE checked 1,581 inputs on TMOS 17.5.1.6 build 0.0.25. One had ASM + LTM, the other APM + LTM. Each paired session enforced the existing inventory, journal and raw-state checks.

| Set | Accepted | Rejected | Warnings | Forward category disagreements |
| --- | ---: | ---: | ---: | ---: |
| Existing catalog | 2,068 | 626 | 12 | 0 |
| First rename | 52 | 146 | 2 | 0 |
| Follow-up including controls | 108 | 146 | 2 | 0 |
| Total | 2,228 | 918 | 16 | 0 |

The 918 rejections include 712 MCPD errors, 130 syntax errors and 76 input errors. Two LDAP templates per VE used temporary values. All nine sessions confirmed unchanged configuration. The [comparison](scripts/rc88-native-live.mjs) records six diagnostic differences between 01020036 and 01020056 on missing-pool cases. The rejections remained consistent. No claim is made about exact MCPD message selection.

The classifications were [frozen before this run](https://github.com/mikempw/insight-waf-studio/commit/3f4ceae46afb5da19c4a1941a95af0e393be59a7). The final reproducible build changed only the worker digest in that file. The original catalog and renamed examples had been used in earlier development. This run measures regression agreement on those inputs. It cannot establish general accuracy for previously unseen customer configurations.

## Strict safety decisions

Of the 2,228 accepted observations, 1,660 passed strict modeling and 568 were classified as possible acceptances under review. The 887 original reviews yielded 511 possible acceptances, 364 rejection risks and 12 warning risks. The model may use a separate profile or corrected service to explain plausibility. None of the possible acceptances is a strict rollback pass. The Rust worker does not read the lab verdict table.

In **Change verification → Qualification → Browse 887 offline reviews**, load a safe example to see the Rust assessment alongside the recorded lab outcome. **Show VE reviews** opens the 73 historical recovery entries. These are overlapping populations.

The [native rollback regression](test/rc88-native-recovery.test.mjs) evaluates all 73 recovery entries. It compares full CLI and WebAssembly reports for 69. Three LDAP credential templates and one SSLO case stop before simulation. The 633 checks include 548 manual inverse checks. All 402 deliberately broken inverses were rejected. The original 73 changes remain blocked for deployment. A successful inverse on an alternative does not clear the original. No running configuration was committed or restored on the VEs.

The [fresh transaction checks](test/rc88-transactions-live.test.mjs) added 100 validation-only observations in separate sessions. Both VEs accepted 40 service and inverse batches each. The ASM profile accepted eight settings batches. The APM checks added six accepted batches across the pair. All six negative controls were rejected as expected. The observed state was unchanged. These checks include repeats and do not measure accuracy on new configurations. They do not prove committed rollback.

Run `node scripts/rc88-recovery-dispositions.mjs` to audit all 73 holds against the fresh observations. Exit 1 indicates a completed audit with holds. The 67 distinct inputs include 50 review rows with literal current-profile matches, 21 with unavailable historical profiles and three credential templates. One template also has an unavailable profile.

See [build and reproduction instructions](offline/validation/README.md), the [earlier review analysis](RC88-REVIEW-RECHECK.md) and the [paired incident procedure](RC88-INCIDENTS.md).

## Recovery qualification on 24 December 2026

The [paired baseline comparison](test/rc88-native-baseline.json) followed the final APM transaction check. Four consecutive samples matched each other. The historical comparison classified both profiles as SOFTWARE_UPDATE_STATUS_ONLY. The first baseline attempt could not classify the scheduled updates. The successful repeat used the same pinned status checks as the validation trials. Every current raw hash still participates in the stability comparison. The incident readers and write admission rules remain unchanged.

The attended baseline command now retains progress.json beside the private receipts during their freshness window. It describes only the current pair. When comparing an archive, inspect the separate archive comparison for historical drift. Never submit this public record as fresh evidence.

Both existing encrypted disk streams passed a new in-memory readback against the retained local receipt and the original controller history. The verifier now checks capture timing, distinct samples and their identities. The original local receipt shares the controller failure domain. No guest was restored, booted or traffic tested. The [requalification procedure](RC88-REQUALIFY.md) still requires isolated restore evidence before controlled changes. Both lost-plan incidents remain unresolved. Exclusive management access and an independent disposition have not been established. Deployment remains disabled.
