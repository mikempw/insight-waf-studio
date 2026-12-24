# Insight BIG-IP Studio RC.91 qualification record

**Decision on 24 December 2026 UTC — PASS for the 95 recorded validation-only merges. HOLD for production deployment.**

| Item | Verified scope |
| --- | --- |
| Installed release | 1.0.0-rc.91, connected build `b0ffa1770d4609dceb32d457d7719dc3df355edf`, Docker health check passed |
| Image ID | `sha256:94ae26b4182f87fba8d230a5263472ac967e7cb970ece4300960371735577a32` |
| Evidence revision | `c7cbffd9e3ad3ee069f79a456f4195e6df3a78c6` |
| Appliance scope | Two BIG-IP VEs on TMOS 17.5.1.6 build 0.0.25 |
| Observed outcome | 89 ASM/LTM and 6 APM/LTM validation-only merges accepted. Running configuration unchanged. |
| Evidence check | The original private receipt reproduced the [published summary](test/rc91-ve-merge.json) exactly. Its three suite digests matched the prior run. |
| Published summary SHA-256, LF | `5fb7177e3bd758b86d0f763c83f32463d08557a5731f0b54625e0d1c45009a6b` |
| Focused recheck | 88 tests passed, zero skipped. The service and crash tests used simulated devices. |

The result applies only to the recorded inputs on their respective profiles. It gives no approval for committing changes. No new appliance transactions were run during this evidence review.

## Production decision

The original controller reported two pending quarantines, two missing recovery plans and zero dispositions. Exclusive management control remained unproven. The readiness diagnostic read the journal successfully and returned **zero qualified production operations** and 12 blockers. The 73 recovery reviews lack proof of live restoration. The production device adapter, independent authorization and security review remain outstanding. See the [full findings](HANDOFF-RC91.md#release-decision).

This record documents internal QA. It grants no deployment authority, independent approval or vendor certification. RC.91 remains a release candidate.

## Reproduce the decision

Use Node 24 on the original Linux controller as the journal owner. Set JOURNAL to the existing rehearsal journal. The last two commands return exit code 1 for an inspected hold.

~~~sh
node --test test/rc88-review-trial.test.mjs test/release-version.test.mjs test/pool-*.test.mjs test/rc88-deployment*.test.mjs
node scripts/rc88-incidents.mjs check
node scripts/release-readiness.mjs --journal "$JOURNAL"
~~~
