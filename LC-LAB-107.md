# Detached LC link trial for row 30

Use the attended test harness on disposable, isolated VE copies only. No Studio deployment path or customer proposal is added.

## Why this profile

Both originals discarded the exact routing provision request and combined inverse cleanly in `evidence/capacity-107.json`. F5BIGIP1 subsequently reported ModuleNotLicensed after the three-module provisioning request even though its general readiness fields returned yes. A disposable-copy trial now requests GTM and LTM only. The two-command change and inverse must pass fresh validation on that copy. No result here grants LC entitlement.

Both originals rejected the link by itself with `01070178:3` and accepted the fixed data-center-first merge in `evidence/remedy-107-exact.json`. The three attempted interactive create forms failed during staging. The paired file is byte-identical to the historical `test/rc41-link.json` example on ASM, LC and LTM.

These records cover validation only. They cannot establish startup, entitlement, a working delete command, a committed rollback or router reachability.

## Attended sequence

1. Bind a new copy reference on the slot's original profile. Use `routingFixture(ref,'routing-provision')` from `test/module106-provision.mjs` with `routingScope(side,step,ref,fixture)` from `test/module106-grant.mjs`. The original profile is ASM and LTM on slot 1 or APM and LTM on slot 2. Provisioning and restoring both require separate, current, one-shot workflow94 grants.
2. Confirm the request and the newly measured copy inventory. If the supervisor independently observes REBOOT REQUIRED, `routing-save` can bind a fresh permit to the exact preceding closed grant and receipt using `routingRequest`, `routingIssued` and `saveScope(side,ref,priorDigest)` in `test/routing107-save.mjs`. Do not infer a successful boot from a save. Refresh the boot and inventory after the copy restarts. Stop on licensing or readiness errors.
3. Use the new reference for `link-lifecycle` on `gtm,ltm`, bound through `routingScope` to `detachedLifecycleScope('link')`. The copy must have no data center or link. Both absent-object delete controls must reach MCPD and return one rejection each. A staging error is a hold. The supervisor guards the fixed two-object merge and the separately validated, ordered link-then-data-center inverse.
4. Re-read the copy reference after management release. Require exact restoration. Use `verifyLinkReceipt(grantBytes,side,'link',files,proof)` and `matchesLinkReceipts(record)` from `test/link107-receipt.mjs`. The proof includes separate closure bytes and before and after observations of the same copy. No source commit, boot, grant or raw device identity can be inferred from a synthetic test.
5. With a fresh reference and permit, use `routing-restore` to request the exact original allocation before the supervisor returns to the original disk. Verify each original disk independently. If an object readback or submission is uncertain, discard the disposable copy using the established recovery procedure. Never retry a blind delete.

The readback parser proposes a strict two-object shape based on the accepted file. An unexpected generated field, a changed GTM save file or any sibling drift stops the guest. Analyze actual appliance output before changing the parser. This trial covers the detached link and data center only. It does not test gateway reachability, health monitoring, inbound load balancing, routing changes or delivery on a packaged controller.
