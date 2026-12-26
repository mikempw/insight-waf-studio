# RC.91 sandbox recovery inspection

Run this from Studio's attended Linux or WSL controller. It uses the existing enrolled pair, journal, local reservation and original encrypted saved files. The Docker browser process has no access to those secrets.

## Requalify with one Studio operator

The default sandbox workflow uses the original controller owner, enrolled Studio pair and local reservation. No second account, signature, approval host or broker is required. Run `node scripts/rc82-preflight.mjs` and `node scripts/rc88-incidents.mjs check` to read the current deployment holds. Exit 1 means the check completed and holds remain. Resolve an unavailable controller or busy reservation before starting the trial.

Use the session setup and private paths below. First confirm the existing checkpoint with `--compare`. Never recapture a checkpoint to make drift disappear. With the matching pair, run the fixed MCP operation as the same operator.

```bash
umask 077
set -o pipefail
backup_key Open | node scripts/rc91-sandbox-recovery.mjs --requalify \
  "$receipt" "$anchor" "$pins" "$first" "$second" "$hypervisor" \
  3<&0 </dev/null > "$work/requalification.json"
```

Only `--requalify` returns exit 0 for a completed trial. It requires both observations to match the encrypted checkpoint, saved files, pinned sessions and device profiles before and after. An incomplete result requires inspection before another attempt. The output qualifies only `prior-settings-discard`. The HOLD field covers committed changes.

On 26 December 2026 [the enrolled operator's run](test/rc91-ve-local-admission.json) on TMOS 17.5.1.6 build 0.0.25 completed all 18 batches. Both ASM + LTM and APM + LTM accepted forward, inverse and combined batches for NTP, analytics and URL database scheduling. Studio discarded each transaction and both VEs matched their current checkpoint afterward. The APM + LTM historical baseline difference remains visible. This repeat adds no catalogue entries. Neither service restoration nor committed rollback was tested.

## What the check does

1. Verify the separately retained capture receipt against the private manifest. Check the inventory and incident bindings. Restore the four encrypted files to memory, check their authenticated contents and erase the temporary plaintext buffers.
2. Check both VM mappings, pinned SSH sessions, module levels, configuration and runtime scope through Studio. Stop on instability, an unavailable device, changed VM identity, or an LTM or network scope mismatch. A stable difference elsewhere is reported for investigation.
3. Compare the saved files against the authenticated copies. Check file identity, metadata, size and content stability. Query the existing fourteen object families and the effective settings. Repeat the paired observation even if an individual inspection fails.
4. Return file comparisons and visibility results. The report omits configuration text, device addresses, key material and private file hashes. Keep it private. A different raw archive state remains visible even when the scoped comparison succeeds. If either full configuration has unexplained drift, unresolvedDrift is true and archiveStateMatched is null. Check each profile’s drift field. The passive check cannot authorize a new validation baseline.

Follow [session setup](RC58.md) and the [backup key procedure](RC88-REQUALIFY.md). Use the original receipt produced by the preserve command. Do not regenerate a receipt from the manifest. Set `receipt` to a protected absolute file path and `work` to a new private directory.

```bash
umask 077
set -o pipefail
backup_key Open | node scripts/rc91-sandbox-recovery.mjs \
  "$receipt" "$anchor" "$pins" "$first" "$second" "$hypervisor" \
  3<&0 </dev/null > "$work/inspection.json"
```

Exit 1 with a complete OBSERVED response means the inspection finished under HOLD. Check both saved.matched fields. Missing, partial or malformed output, key failure or exit 2 means the inspection is incomplete. Neither outcome authorizes writes. The controller operation selects only bigip_lab_recovery_rc91 with empty arguments. Keep using the separate [full VM backup procedure](RC88-VM-BACKUP.md) for disks and the [incident procedure](RC88-INCIDENTS.md) for historical recovery.

## Capture and compare a new baseline

Use the same original controller, capture receipt and authenticated sessions as above. The two commands run separate live inspections. Each operation checks both VEs before and after reading the saved files and module settings. The capture creates one local, encrypted comparison reference for this pair. The compare operation requires a later observation with new challenges.

```bash
# The inspected HOLD uses exit 1. Stop on any other status or missing receipt.
run_checkpoint() {
  local mode="$1" output="$2" codes
  backup_key Open | node scripts/rc91-sandbox-recovery.mjs "$mode" \
    "$receipt" "$anchor" "$pins" "$first" "$second" "$hypervisor" \
    3<&0 </dev/null > "$output" && return 1
  codes=("${PIPESTATUS[@]}")
  [[ ${codes[0]} == 0 && ${codes[1]} == 1 && -s "$output" ]]
}
# Capture once only when there is no existing checkpoint.
run_checkpoint --capture "$work/captured.json" || exit 1
run_checkpoint --compare "$work/compared.json" || exit 1
```

Repeat only `--compare` on an enrolled controller. Keep the original receipt and key available. Studio derives a separate encryption key in memory and publishes `~/.local/state/insight-studio/rc91-paired-checkpoint.enc` with owner-only access and no overwrite. The reference is bound to the inventory, original incident trace, two protected plan drafts and authenticated saved-file manifest. A missing, substituted or damaged reference stops comparison. Keep it in place for investigation.

Read `checkpoint.comparison` alongside the original drift fields. PENDING means the first capture completed. MATCH means both complete running fingerprints, module observations and resolver states match this reference. DRIFT identifies changes per profile in `runningMatched` and `readbackMatched`. Historical mismatches remain visible even if the new reference matches. An inspection that fails before comparison cannot be counted as a match.

The checkpoint belongs to the controller. It cannot attest independent custody, issue an incident decision, change the original journal, fence outside writers or qualify a transaction. The deployment and historical requalification paths do not read this file.

## Why the inspection is passive

During development, full saved configuration verification on the two original appliances left the last load status at `config-load-in-progress`. Both still reported a running MCPD and active failover. The controller refused the incomplete postcheck. This matches [F5 bug 1352445](https://cdn.f5.com/product/bugtracker/ID1352445.html). A successful exit from that verification cannot establish a clean recovery baseline. The final implementation omits the operation altogether. It never runs a load, save, provisioning change or restart. The original successful-load requirement stays in place.

A match covers the two saved files per VE and the observed scope only. It cannot prove restoration of unsaved edits, external dependencies, traffic behavior, a committed inverse, the two historical incidents or a licensed guest from an encrypted disk archive.

## Controller exercise on 26 December 2026 UTC

The owner reopened both full encrypted VM streams and all four saved configuration files. Both VEs initially matched the scoped LTM and network baselines. Both initially differed from the historical full configuration in software update status. The first development check triggered the load-status issue described above. Studio rejected the incomplete result.

The operator took separate Proxmox memory and disk snapshots for F5BIGIP1 and F5BIGIP2. Each restarted separately. F5BIGIP1 returned to active status with a successful full configuration load before F5BIGIP2 restarted. The second VE reported a different full configuration after startup. The operator restored its snapshot, confirmed that it returned to the pre-restart state including the stale load marker, and restarted it again. Both VEs returned to active status with successful full loads. These host maintenance operations were separate from the passive Studio command.

On F5BIGIP2 the first before and after comparison found five software update status records and a changed encrypted passphrase field in one SSL key object. The stored file and the running object had different encrypted representations even before the restart. A separate diagnostic comparing the remaining configuration across the second restart matched. The underlying passphrase was never retrieved or compared. The difference remains unresolved. The diagnostic does not alter a fingerprint or make either appliance eligible for writes.

Do not overwrite or remove the original key, change its passphrase, save the running state over the backup or use a broader exception to force a match. Establish the original key binding and demonstrate operation through the supported service that uses it. Recheck the exact target pair before any configuration trial.

### Checkpoint result on the original Studio controller

On 26 December 2026 the [two live inspections](test/rc91-ve-checkpoint.json) ran from 14:36:36 to 14:39:19 UTC. Both full running fingerprints and both module readbacks matched the new checkpoint. A competing Studio reservation returned BUSY during comparison. The original controller verified release afterward. All fields other than purpose, timestamps and checkpoint details matched the [earlier inspection](test/rc91-saved-recovery.json).

Use `--compare` on this controller. It already has a checkpoint. The new match establishes stability across these observations only. F5BIGIP2 still differs from the original historical state. The earlier broker diagnostic returned TRUST_POLICY_MISSING. That diagnostic is now optional via --enterprise. The original journal contains two quarantines and zero dispositions. Studio cannot establish independent authorization or exclusive management access from this local reference. No provisioning or configuration change was attempted.

## What the paired inspection found

The [final inspection](test/rc91-saved-recovery.json) ran from 13:48:05 through 13:49:21 UTC. The VM mapping, saved files, scoped LTM and network observations, and individual configuration fingerprints were stable throughout the call. The results apply to the original 17.5.1.6 build 0.0.25 pair.

| Observation | F5BIGIP1 | F5BIGIP2 |
| --- | --- | --- |
| Provisioned | ASM and LTM | APM and LTM |
| Encrypted copies matching current files | 2 of 2 | 2 of 2 |
| Full historical running baseline | Exact match | Unresolved drift |
| Readable object families in the 14 fixed queries | 0 | 4 APM families |
| Quarantine | Retained | Retained |

The second VE’s SSL key name appeared in crypto and file records only. No active service using that name was identified in the listing. F5BIGIP1’s temporary snapshot was removed. The pre-restart memory and disk snapshot of F5BIGIP2 was retained on the original hypervisor while the encrypted field difference remains unresolved. Treat this snapshot as sensitive. The full encrypted disk archives remain protected separately.

### Follow-up on F5BIGIP2 at 14:02 UTC

Both appliances again reported a successful full load and active status. All four saved files matched their authenticated capture. The second VE's default root-folder SSL key query returned no rows. Explicitly listing the Common partition and recursively listing the root both identified the protected key. The absolute saved name and relative running name resolved to the same object. Its revision and source path matched. Both running views omitted the stored cache path. The saved path resolved to a regular file whose size matched the full object's reported size. File size alone cannot prove content or key identity.

The encrypted passphrase representation still differed. Neither the recursive nor Common-partition client or server SSL profile listings contained a literal reference to the key name. These checks cannot establish passphrase equivalence or rule out indirect use. No key contents or passphrase values were exported. No service, provisioning level, device configuration or recovery decision changed during this check.

The controller reported two quarantined changes, two missing original plans, zero dispositions and no authenticated management authority. Its local reservation was released. Validating the SSL key separately would still leave those incident and management requirements outstanding.

### Reproduce the review mapping

Run `node scripts/rc91-review-readback.mjs --details` in the prepared validation checkout. This compares each reviewed declaration with its exact paired device receipts and the recorded list queries. The command contacts no appliance. It returns case identifiers, affected profiles, hidden or unknown object families and the recorded outcome. It does not print configuration text. A declaration is counted once even if multiple object families were hidden.

| Existing review group | Distinct inputs |
| --- | ---: |
| A declared family was hidden on both affected VEs | 1,371 |
| A declared family was hidden on the ASM and LTM VE only | 296 |
| Accepted without a detected hidden declaration | 306 |
| Monitor timing warning | 19 |
| APM logging warning | 7 |
| Total | 1,999 |

The 306 include cases outside the fixed list queries. Visibility alone cannot establish prior state, service behavior or safe removal. The 26 [warning alternatives](RC91-REVIEWS.md#warnings-and-corrected-proposals) change the original text. No original review was closed by substituting a correction. The strict validator and write restrictions are unchanged. There was no fresh 1,999-case submission, guest provisioning change, committed inverse or service qualification.

## Check both disks and the live pair together

Use the attended controller setup above. The controller owner supplies the original configuration backup key on descriptor 3 and the distinct virtual disk backup key on descriptor 4. In the Bash example below, `backup_key Open` and `disk_key Open` represent the two local secret readers. Each must write exactly 32 binary bytes to its own anonymous pipe. Never put a key in an argument, report or file in this repository.

```bash
umask 077
set -o pipefail -C
backup_key Open | node scripts/rc91-sandbox-recovery.mjs --verify-recovery \
  "$receipt" "$anchor" "$pins" "$first" "$second" "$hypervisor" \
  3<&0 4< <(disk_key Open </dev/null 3<&-) </dev/null > "$work/checked.json"
```

The fixed MCP operation reads the two archive references from the enrolled plans, checks the original manifest and authenticates each disk stream. It decompresses each archive and checks the VM identity, disk coverage and boot signature in memory. It never boots or replaces a VM. If either archive fails, the operation stops before inspecting the live pair.

A complete check also runs the 18 discarded transactions with a fresh paired comparison on both sides of the trial. Read `progress.steps` in the returned report. Only the current run can establish steps 1 and 2. A standalone check still asks for a new baseline because an old result cannot establish current device state. A successful disk check leaves step 3 at `LICENSED_GUEST_RESTORE_UNVERIFIED` until the recovered services have been tested in a licensed environment. A failure or unknown outcome requires inspection before another attempt. No result authorizes a device write.

## Read the existing review families

The following command uses the configuration backup key only. It checks the same identities and checkpoint before and after the read-only listing. Exit 1 with a complete report means that the observation finished and the deployment hold remains. Exit 2 means the observation is incomplete.

```bash
backup_key Open | node scripts/rc91-sandbox-recovery.mjs --read-reviews \
  "$receipt" "$anchor" "$pins" "$first" "$second" "$hypervisor" \
  3<&0 </dev/null > "$work/listings.json"
```

The 55 fixed object families and four prior settings come entirely from the original 1,999 open reviews. Device output stays on the VE. An empty but valid listing is readable. A hidden namespace and an unrecognized response are recorded separately. A readable namespace does not establish that the proposed object exists, functions or can be removed. This operation submits no configurations.

### Results from 26 December 2026

The [combined disk and VE check](test/rc91-ve-disk-check.json) authenticated both encrypted disk streams and confirmed the expected VM identities and boot signatures. The original VEs then accepted nine discarded transactions each on TMOS 17.5.1.6 build 0.0.25. The paired running state, readback and four saved files matched the current checkpoint again. The older APM + LTM difference remains unresolved.

The report records the original history and current paired baseline as evidenced. The next required result is a licensed guest restore. [Earlier isolated boot checks](RC88-VM-BACKUP.md#isolated-disk-reconstruction) reported invalid licenses on both copies. The disk check did not start either copy, commit an inverse, measure TMM traffic, modify provisioning or clear a quarantine.

## Check proposed module levels on the enrolled pair

Use the same private session and backup key reader as for `--compare`.

```bash
umask 077
set -o pipefail -C
backup_key Open | node scripts/rc91-sandbox-recovery.mjs --check-provision \
  "$receipt" "$anchor" "$pins" "$first" "$second" "$hypervisor" \
  3<&0 </dev/null > "$work/provisioning.json"
```

The Studio operator must hold the original local reservation. The scope accepts no custom commands. Both profiles must match the saved checkpoint before and after. The first profile has ASM and LTM enabled. The second has APM and LTM enabled. The operation reads the current levels on each device, requires the Best keyword under active modules and rejects explicit invalid license signals. Only a short list of matching words is retained. License keys and device output stay on the appliance. A missing keyword does not prove an entitlement is absent.

For each profile the fixed requests come from the hidden declarations and SSLO settings of the existing reviews. There are eight single requests, 28 pairs and 56 triples per VE. Each request asks for nominal resources. Eight additional controls per VE request the prior level of none for each candidate individually. All transactions use [TMSH validation only](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/cli/cli_transaction/) followed by explicit discard. After every discard Studio rechecks all 15 module levels. It also compares the running configuration every ten transactions and at both ends. A control that requests the current level cannot verify deprovisioning after an actual change.

A complete observation exits 1 while the deployment hold remains. Exit 2 means the operation is incomplete. Inspect the pair before repeating. A clean response applies only to the exact request for [module resources](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/sys/sys_provision/). It cannot establish runtime capacity, licensed operation, visibility after provisioning, acceptance of an application configuration or successful recovery. Never use this report to clear a write hold.

The first development run failed the final checkpoint comparison because the controller erased its temporary comparison key while the paired operation was still awaiting device responses. The fix awaits the entire operation and erases that key on either exit. The initial attempt contributes no evidence. The retry used the original checkpoint.

### Results on 26 December 2026 UTC

Both devices matched the current checkpoint after both completed runs. The [module receipt](test/rc91-ve-provision-check.json) contains 92 accepted resource requests on ASM + LTM and 89 on APM + LTM. All 16 prior-level controls were accepted. All 197 accepted requests were discarded. The remaining three requests returned `01071008:3` on APM + LTM. Both active license listings contained Best, AFM, APM and GTM. The license report is a limited keyword check.

The affected triples were AFM + ASM + CGNAT, AFM + ASM + PEM and ASM + CGNAT + PEM. Replacing `--check-provision` with `--check-capacity` runs the fixed [follow-up](test/rc91-ve-capacity-check.json). The first VE already runs ASM and accepted each corresponding pair at nominal and minimum. The second VE rejected all three triples at both levels, including a second set of dry runs staging APM at none. No live level changed.

A separate read-only diagnostic filtered the last 15 matching MCPD log records on F5BIGIP2. The disk limit was 25,115 MB with 28,138 MB required, a shortfall of 3,023 MB. The log values are an operator observation outside the transaction receipt. Available provisioning space differs from free space inside /config or /shared. See [F5's guidance on volume group capacity](https://cdn.f5.com/product/bugtracker/ID2459237.html). The host reported a 113 GiB primary disk and one existing recovery snapshot. No disk was resized. Preserve the historical snapshot and current protected files.

## F5BIGIP2 maintenance and passive review

On 26 December 2026 the operator checked the original encrypted reference and four saved files. Proxmox reported a 113 GiB primary disk, no pending changes and the earlier recovery snapshot. After a normal shutdown the operator took a second snapshot with the guest stopped, resized only F5BIGIP2's primary disk to 114 GiB and started the same VM. Keep both snapshots protected pending incident recovery. The previous encrypted VM backup predates the expansion. Restoring an earlier snapshot may discard newer state.

The guest and Proxmox agreed on 114 GiB. The guest reported 122,406,567,936 bytes, /config at 6,291,456 KiB, a successful full configuration load and active failover. APM and LTM remained nominal. Volume group free space grew from 39,132 to 40,156 MiB. This value cannot establish MCPD provisioning capacity. The earlier 3,023 MB shortfall was recorded before the resize.

The original checkpoint matched both devices before shutdown. After startup the running fingerprint on F5BIGIP2 changed, while the two saved files on each guest and the observed module settings matched. The fixed capacity check stopped **before** it staged any transaction. A separate diagnostic checked the expected change in the reported logical disk size from 115,712 to 116,736 MiB. Accounting for that field alone did not reproduce the earlier fingerprint. A structural comparison also still differed after omitting the known passphrase and update status fields. No encrypted checkpoint, guest configuration or journal entry was replaced. The exact remaining difference is unknown. Do not assume a passphrase change or assume that the disk fully explains the drift.

Use this restricted readback with the original controller and attended sessions described above.

```bash
umask 077
set -o pipefail -C
backup_key Open | node scripts/rc91-sandbox-recovery.mjs --inspect-disk \
  "$receipt" "$anchor" "$pins" "$first" "$second" "$hypervisor" \
  3<&0 </dev/null > "$work/disk-readback.json"
```

The command expects the recorded drift pattern. It can list disk metadata, object families and selected settings. It checks raw stability, saved files and resource measurements again before returning. The [recorded report](test/rc91-ve-disk-readback.json) applies to that interval only. The unchanged flag means the listing did not alter either observed state. The historical comparison remains DRIFT. Exit 1 with a complete report is a held observation. Exit 2 indicates an incomplete inspection. No staged transaction, disk resize or recovery authorization is available through this command.

Investigate the remaining difference against trusted pre-maintenance running state before repeating any module request. Neither free space nor the earlier nominal and minimum responses prove the new limit. A committed recovery test also needs working recovery material and successful licensed service restoration. A boot of the original VE is insufficient to prove either.

Two separate observations finished at 17:06:06 and 17:13:52 UTC. Their reports were identical except for timestamps. The [comparison record](test/rc91-disk-comparison.json) preserves the timestamps and hashes of the matching pre-maintenance comparison and the repeated passive inspection. Run `node --test test/rc91-disk-readback.test.mjs` to reconstruct both records from the shared fields and verify them. These are historical observations only.

### Two-field comparison

On 26 December 2026 at 17:31:18 and 17:34:51 UTC the enrolled controller repeated a pinned, read-only comparison. The [sanitized observations](test/rc91-ve-resize-trace.json) agree. Both running states were stable within each inspection and all four saved files matched. F5BIGIP1 matched its full reference.

F5BIGIP2 reported a successful configuration load. Two fields inside the running logical disk stanza changed by exactly 1,024 MiB each. Disk size went from 115,712 to 116,736 MiB and volume group free space from 39,132 to 40,156 MiB. Volume group usage stayed at 76,360 MiB. The [diagnostic](test/rc91-resize-trace.mjs) compared the recursive listing in memory with the old values substituted only in that stanza. It made no writes.

| Comparison on F5BIGIP2 | Matched |
| --- | --- |
| Unmodified full checkpoint | No |
| Earlier layout with only size accounted for | No |
| Earlier layout with size and free space accounted for | Yes |
| Full checkpoint with both fields accounted for | No |

The two earlier boot observations agreed on a layout digest that excluded passphrase lines and software update status. The live diagnostic required exactly one protected passphrase line under an SSL key, no update status stanzas and one measured disk. It retained the protected line for the full comparison. The historical layout is a separate observation and cannot establish what the original encrypted field contained, whether the underlying key changed, or whether it is usable. No secret, raw listing or private fingerprint is in the published observation.

Run `node --test test/rc91-resize-trace.test.mjs` on Linux for the fixture checks, unrelated-change controls and recorded result. A live comparison needs the original protected controller inputs. The operator used the disk inspection reservation with pinned sessions, verified both saved file pairs and stable snapshots, and passed the device digest output and both earlier layout observations to `compareResize` inside the controller. The published report alone cannot reproduce those private measurements. The standard `--inspect-disk` operation and transaction admission checks are unchanged.

The original fingerprint covers the old storage geometry. Even a verified SSL key alone cannot make that fingerprint match a larger disk. Preserve the original evidence. Do not normalize disk or secret fields in transaction admission. The next recovery decision needs a trusted full comparison across the maintenance event, or verified restoration of the original licensed state. No new module resource request, committed change or recovery trial ran in either inspection.

### Licensed boot of the 113 GiB snapshot

On 26 December 2026 the operator approved a temporary restore of F5BIGIP2 followed by a return to 114 GiB. F5BIGIP1 remained running. No other VM was modified. The test used the existing VM identity, boot slot, management adapter and licensed hypervisor environment.

The operator shut down F5BIGIP2 normally and created a return snapshot of the 114 GiB disk. A [writable ZFS clone](https://openzfs.github.io/openzfs-docs/man/master/8/zfs-clone.8.html) of the powered-off 113 GiB snapshot was temporarily attached to the same VM. This kept both source disks separate. [Rolling the active dataset back](https://openzfs.github.io/openzfs-docs/man/master/8/zfs-rollback.8.html) could have destroyed a newer return point. The host verified the clone origin, exact volume sizes and unchanged non-storage configuration. The original disk remained detached throughout the test boot.

| Check | 113 GiB copy | Original 114 GiB disk on return |
| --- | --- | --- |
| MCPD full load, configuration, license, provisioning and active status | Ready | Ready |
| APM and LTM | Nominal | Nominal |
| /config | 6 GiB | 6 GiB |
| Four saved configuration files across both VEs | Matched | Matched |
| F5BIGIP1 full comparison | Matched | Matched |
| F5BIGIP2 full comparison | Different | Different |
| Earlier layout, accounting for disk size and free space when needed | Matched | Matched |

Readiness took longer than management connectivity. The copy initially reported offline failover status even after a successful full configuration load. The original disk had an unstable observation during startup. Only complete, stable observations count. The [record](test/rc91-ve-boot-comparison.json) gives two completion times per boot. The second check in each pair includes the subsequent host operation in its completion time.

After another normal shutdown the host measured zero bytes written to the detached return volume since its snapshot. It reattached that volume and started the VM. The operator verified the running disk identity and size, then removed only the temporary clone. The original VM settings matched except for the new snapshot parent. The existing unused disk remained intact. The earlier recovery snapshot, powered-off pre-expansion snapshot and fresh return snapshot remain on the protected host. Treat them as sensitive.

Even the direct comparison of the two test boots differed with both storage fields accounted for. The layout check excludes one protected SSL line and the full comparison includes separate scoped fingerprints. A layout match cannot establish encrypted-field equivalence, SSL service behavior or the original running state. The original checkpoint was kept intact.

This demonstrates a licensed boot of one local snapshot on the original virtualization platform. The encrypted export restore path, missing incident plans, live application rollback and traffic continuity remain unverified. The two incident holds remain in force. No module change or deployment occurred.

After cleanup the paired `--inspect-disk` MCP check ran from 17:50:09 to 17:53:47 UTC. All fields matched the earlier 114 GiB readback except its timestamps. All 55 object families and four prior settings on each device retained their previous visibility. The check recorded zero transactions. Run `node --test test/rc91-resize-trace.test.mjs test/rc91-disk-readback.test.mjs` on Linux to reconstruct the repeated report, verify its digest and exercise the two disk sizes. These tests do not repeat any hypervisor operations.

### Full post-maintenance reference on both VEs

The original encrypted checkpoint still describes the old 113 GiB configuration. Studio keeps it intact and records a second reference, `rc91-maintenance-114.enc`, in the same protected directory. Both files are required. The new reference is specific to this enrolled lab and its maintenance event. It cannot clear an incident, approve a write or substitute for the original comparison.

During the one-time capture the operator compared two separately retained, owner-only pre-resize layout observations and supplied their identical 32-byte digest through a private pipe on descriptor 4. That historical layout input comes from the operator. It has no independent signature. The capture checks both saved file pairs, inventory, version, module state, original checkpoint identity and the two disk geometries. It checks the live structural projection against that layout. The stored targets include the full, unmodified running fingerprints on both appliances. The only substitution of old storage values occurs in the diagnostic layout comparison. Changes to an encrypted passphrase line invalidate the full reference, even if the layout still matches.

The additional evidence covers the protected SSL object's canonical name, its source, revision, certificate name, regular file metadata and device-reported checksum. The appliance checks the file size without reading the private key file. It checks that the saved passphrase representation differs from the running one, and that the two running views agree. No secret, private digest, device name or key name is exported in the MCP report.

Use the existing pinned sessions and key pipe described above. Run each operation separately. The first response to check is the comparison.

```bash
umask 077
set -o pipefail -C
backup_key Open | node scripts/rc91-sandbox-recovery.mjs --postcompare \
  "$receipt" "$anchor" "$pins" "$first" "$second" "$hypervisor" \
  3<&0 </dev/null > "$work/maintenance-comparison.json"
```

On this controller do not repeat `--postcapture`. The reference is create-only. The original capture wrote the encrypted file, but the client was updated while it ran and rejected the response. Only a subsequent, fresh full comparison established a match. A complete held observation exits 1. Exit 2 or incomplete output requires a fresh state check. Inspect `checkpoint.comparison` and `maintenance.comparison` separately. The expected values are DRIFT for the pre-expansion state and MATCH for the post-maintenance state. Times refer to the paired configuration samples. Metadata checks can finish later.

The following fixed MCP operations take no operator-supplied object, command or key. Change only the operation flag and choose a fresh output file. Each trial checks the full paired state before and after. Unknown or interrupted operations remain unverified.

| Flag | Scope |
| --- | --- |
| `--postssl` | Check the second VE's existing certificate and encrypted key in a temporary client SSL profile. Validate and discard. |
| `--postcapacity` | Repeat the 18 fixed resource checks for the six affected proposals. |
| `--postprovision` | Repeat the 184 nominal requests and 16 no-change controls from the frozen reviews. |

The SSL test uses the [client SSL profile certificate list](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_profile_client-ssl/). The first attempt was unconfirmed. The next isolated the failure at staging. Specifying `cert-key-chain replace-all-with` allowed the fixed command to stage. A clean MCPD response can demonstrate configuration acceptance of this particular pairing. It cannot establish equivalence of historical passphrases, a successful live handshake, or TMM traffic behavior.

### Result of the SSL binding check

The [recorded comparison](test/rc91-ve-maintenance-ssl.json) covers one specific encrypted key on the APM + LTM appliance and its existing certificate. MCPD rejected the profile without a passphrase setting with `01070313:3`. The saved and running encrypted values differed. The corrected test supplied each value unchanged to a separate validation-only transaction on that same VE. Both were accepted and discarded. Both VEs matched the full post-maintenance reference before and after the test.

The first attempt to collect both responses failed in the controller because its parser used literal backslash characters between lines. It contributes no evidence. After fixing the parser, the successful paired measurement completed at 18:32 UTC on 26 December 2026. The current `--postssl` operation tests the two protected settings. The earlier omission remains a recorded negative control only.

This resolves the effect of the representation difference on MCPD acceptance for the tested binding. It does not recover any old secret, certify other keys, establish historical byte equality or prove a live TLS handshake. Studio never receives the protected values. Run `node --test test/rc91-maintenance.test.mjs` to verify the evidence, negative controls and tamper cases offline.

## Repeat the frozen application inputs

The paired run on 26 December 2026 took 76 minutes. Use the attended session setup above, the enrolled controller and the existing encrypted post-maintenance reference. Keep all three authenticated control sessions available through the final paired reads. Do not recapture a reference to handle drift. Confirm known device identities, build, module profiles and the retained 114 GiB configuration before starting.

```bash
umask 077
set -o pipefail
backup_key Open | node scripts/rc91-sandbox-recovery.mjs --postheld \
  "$receipt" "$anchor" "$pins" "$first" "$second" "$hypervisor" \
  3<&0 </dev/null > "$work/paired-application-repeat.json"
```

This fixed MCP operation accepts no caller commands, file bodies or indexes. It checks all 1,999 existing input digests for both profiles before submitting files. Both devices process one file at a time, in parallel with each other. Each request verifies a temporary file, removes it and compares the running, network and LTM fingerprints. A changed snapshot, unrecognized response, rejection or missing result stops the batch without publishing a complete comparison. The controller verifies the encrypted pair before and after the run. The three-hour time allowance is specific to the whole paired report. The normal half-hour limit remains for individual inspections.

As with the other post-maintenance checks, exit 1 with a complete, verified HOLD record means the read finished with deployment blocked. Exit 2 indicates an incomplete inspection. Check the receipt and error output before retrying. Only outcome codes, input bindings and the original sanitized comparison fields belong in evidence. Keep private sessions and recovery material outside Git.

The live operation started at commit `63c0056`. The controller's final receipt reader used the batch duration limit in `16ad694`. The device requests and per-file comparisons were unchanged. Both final states matched the separate post-maintenance reference. The original historical drift and both quarantine records remain. See [paired comparison](RC91-REVIEWS.md#fresh-paired-mcpd-results-on-26-december-2026) to reproduce the results.
