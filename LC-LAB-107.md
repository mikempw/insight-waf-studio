# Detached LC link trial for row 30

The [two controller receipts](evidence/link-107-live.json) cover creation and removal of one detached data center and link on isolated copies of both VEs. To review that exact change in Studio 1.07, choose **LC → Link → Add fixed configuration**. Follow the [enrolled controller instructions](VE-QUALIFICATION-107.md#deploy-a-fixed-configuration-on-an-enrolled-ve). The attended harness below is for disposable, isolated VE copies only.

## Why this profile

Both originals discarded the exact routing provision request and combined inverse cleanly in `evidence/capacity-107.json`. F5BIGIP1 subsequently reported ModuleNotLicensed after the three-module provisioning request even though its general readiness fields returned yes. The detached link trials used only GTM and LTM at nominal level with LC at level none. The two-command change and inverse must pass fresh validation on that copy. No result here grants LC entitlement.

Both originals rejected the link by itself with `01070178:3` and accepted the fixed data-center-first merge in `evidence/remedy-107-exact.json`. The three attempted interactive create forms failed during staging. The paired file is byte-identical to the historical `test/rc41-link.json` example on ASM, LC and LTM.

The earlier merge and command checks cover validation only. They cannot establish startup, entitlement, a working delete command, a committed rollback or router reachability.

## Attended sequence

1. Bind a new copy reference on the slot's original profile. Use `routingFixture(ref,'routing-provision')` from `test/module106-provision.mjs` with `routingScope(side,step,ref,fixture)` from `test/module106-grant.mjs`. The original profile is ASM and LTM on slot 1 or APM and LTM on slot 2. Provisioning and restoring both require separate, current, one-shot workflow94 grants.
2. Confirm the request and the newly measured copy inventory. If the supervisor independently observes REBOOT REQUIRED, `routing-save` can bind a fresh permit to the exact preceding closed grant and receipt using `routingRequest`, `routingIssued` and `saveScope(side,ref,priorDigest)` in `test/routing107-save.mjs`. Do not infer a successful boot from a save. Refresh the boot and inventory after the copy restarts. Stop on licensing or readiness errors.
3. Use the new reference for `link-lifecycle` on `gtm,ltm`, bound through `routingScope` to `detachedLifecycleScope('link')`. The copy must have no data center or link. Both absent-object delete controls must reach MCPD and return one rejection each. A staging error is a hold. The supervisor guards the fixed two-object merge and the separately validated, ordered link-then-data-center inverse.
4. Re-read the copy reference after management release. Require exact restoration. Use `verifyLinkReceipt(grantBytes,side,'link',files,proof)` and `matchesLinkReceipts(record)` from `test/link107-receipt.mjs`. The proof includes separate closure bytes and before and after observations of the same copy. No source commit, boot, grant or raw device identity can be inferred from a synthetic test.
5. With a fresh reference and permit, use `routing-restore` to request the exact original allocation before the supervisor returns to the original disk. Verify each original disk independently. If an object readback or submission is uncertain, discard the disposable copy using the established recovery procedure. Never retry a blind delete.

## GTM autosave and recovery

GTM automatically writes `/config/bigip_gtm.conf`. Record the original file digest before the merge. After creation, require the data center and link in both the live and saved configuration, including the generated `bigip_link` monitor and the expected router address. The saved file must match the original bytes after removing exactly those two stanzas. A different monitor, another object or an unexpected change to the saved file stops the trial.

Validate both deletes against the new state, then remove the link before its data center in one transaction. Allow up to 20 reads two seconds apart for each autosave. The original file must be restored byte for byte after rollback. Check the baseline again after 15 seconds. An early return to an empty live inventory alone cannot prove recovery.

This trial covers the detached link and data center only. It does not test gateway reachability, health monitoring, inbound load balancing, routing changes or delivery on a packaged controller.
