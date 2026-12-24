# Insight BIG-IP Studio RC.91 qualification record

**Decision on 24 December 2026 UTC — PASS for the 95 recorded validation-only merges and the separate 88 validation-only transactions. HOLD for production deployment.**

| Item | Verified scope |
| --- | --- |
| Initial RC.91 build | 1.0.0-rc.91, connected build `b0ffa1770d4609dceb32d457d7719dc3df355edf`, Docker health check passed |
| Image ID | `sha256:94ae26b4182f87fba8d230a5263472ac967e7cb970ece4300960371735577a32` |
| Evidence revision | `c7cbffd9e3ad3ee069f79a456f4195e6df3a78c6` |
| Appliance scope | Two BIG-IP VEs on TMOS 17.5.1.6 build 0.0.25 |
| Observed outcome | 89 ASM/LTM and 6 APM/LTM validation-only merges accepted. Running configuration unchanged. |
| Evidence check | The original private receipt reproduced the [published summary](test/rc91-ve-merge.json) exactly. Its three suite digests matched the prior run. |
| Published summary SHA-256, LF | `5fb7177e3bd758b86d0f763c83f32463d08557a5731f0b54625e0d1c45009a6b` |
| Focused recheck | 88 tests passed, zero skipped. The service and crash tests used simulated devices. |

The result applies only to the recorded inputs on their respective profiles. It gives no approval for committing changes. No new appliance transactions were run during this evidence review.

## Updated RC.91 adapter

The updated connected build is `e0dcf3a1e5e6fb8f5fe0ebd1fe25e1d055365791`, Docker image `sha256:a059834d0025a4c09453d39093610d5bdbf0f92fef661d988166665194eadab3`. The private service now binds the fixed LTM pool priority action to an explicit adapter. Its tests used a simulated device channel. The [handoff](HANDOFF-RC91.md#earlier-connected-adapter-build) describes the test boundaries.

## Paired MCPD checks completed at 13:50 UTC on 24 December 2026

The [sanitized receipt](test/rc91-ve-priority.json) records the original VE pair. Its LF SHA-256 is `f001a47d384cacb6b8b54be262c62b3f4c39964b7acbff794494b222951e1131`. The [regression test](test/rc91-ve-priority.test.mjs) binds the adapter's command digests to the fixed forward and inverse suites and compares the observed results with the prior run.

| Profile | Service and cleanup batches | Independently constructed post-change and recovery batches | Settings batches | Invalid controls rejected |
| --- | ---: | ---: | ---: | ---: |
| ASM + LTM | 24 | 16 | 8 | 2 |
| APM + LTM | 24 | 16 | 0 | 2 |

The service fixtures span IPv4 and IPv6 with HTTP and TLS. The inverse-only fixtures construct a member at priority 15 and validate restoration to 5 without relying on a previous forward change. The settings checks cover NTP, Analytics, URL database and SSLO. Both running configurations were unchanged. The diagnostic comparison still classified both historical differences as software update status only. Neither license query established more than an active modules heading.

The existing attended MCP tools validated and discarded these batches. They did not dispatch live writes through the new service. No committed restoration, persistence after restart or traffic recovery was measured. The controller still needs independent authority and exclusive management access. Neither the previous license-invalid isolated guests nor the current observations qualify restoration.

## Local recovery assessment

Build `553d15027dea2cdfc2a78bf7c56225bdcd832027` runs in Docker image `sha256:cfa4ae623a15f7a9e6d46bf1cf3d708fc5ca6de8604b0dd58537234c479d9ad1`. Studio prepared [two prospective recovery drafts](HANDOFF-RC91.md#studio-recovery-plans) from the original local records, a new paired baseline and the existing archive manifest. Full encrypted stream readback succeeded for both VM disks. No guest restore or live rollback occurred during this assessment. The historical recovery evidence is still incomplete.

## Production decision

The original controller reported two pending quarantines, two missing recovery plans and zero dispositions. Exclusive management control remained unproven. The readiness diagnostic read the journal successfully and returned **zero qualified production operations** and 12 blockers. The 73 recovery reviews lack proof of live restoration. The production device adapter, independent authorization and security review remain outstanding. See the [full findings](HANDOFF-RC91.md#release-decision).

This record documents internal QA. It grants no deployment authority, independent approval or vendor certification. RC.91 remains a release candidate.

## Reproduce the decision

Use Node 24 on the original Linux controller as the journal owner. Set JOURNAL to the existing rehearsal journal. The last two commands return exit code 1 for an inspected hold.

~~~sh
node --test test/rc88-review-trial.test.mjs test/rc91-*.test.mjs test/release-version.test.mjs test/pool-*.test.mjs test/rc88-deployment*.test.mjs
node scripts/rc88-incidents.mjs check
node scripts/release-readiness.mjs --journal "$JOURNAL"
~~~
