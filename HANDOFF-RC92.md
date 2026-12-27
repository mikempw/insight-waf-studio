# Insight BIG-IP Studio RC.92

RC.92 continues the [RC.91 paired comparison](HANDOFF-RC91.md) on TMOS 17.5.1.6 build 0.0.25. Existing MCPD outcomes remain attributed to their original runs. The validation engine has its own pinned version.

Run `node scripts/rc82-preflight.mjs` on the enrolled controller before any lab work. A HOLD response does not authorize configuration writes. Preserve the original journal, checkpoints and recovery records. The two VEs remain subject to the existing recovery checks.

## Temporary disk test on 27 December 2026 UTC

The enrolled controller compared both guests against the encrypted maintenance reference before shutdown. The comparison matched. The earlier historical checkpoint still reported drift.

Only F5BIGIP2 booted a temporary ZFS clone. Its detached original remained at 114 GiB. The temporary virtual disk was 124 GiB. The guest reported 126,976 MiB total, 50,396 MiB free and 76,360 MiB used. Free space increased by 10,240 MiB. The 6 GiB configuration volume remained unchanged.

The first check stopped before staging any commands. F5BIGIP1's automatic software update check recorded a failure and an error counter of one. The controller reproduced the archived fingerprint by excluding those two status fields only. For these diagnostics Studio checks the classified difference against the encrypted reference and compares the unmodified running fingerprints before and after every trial. The full comparison still reports drift. No reference was replaced.

### MCPD decisions

The [paired receipt](test/rc92-ve-copy.json) covers 18 requests on the same TMOS build. All 18 outcomes matched the earlier 114 GiB run. Every accepted request was discarded.

| F5BIGIP1 with ASM and LTM | F5BIGIP2 temporary copy with APM and LTM |
| --- | --- |
| AFM + CGNAT accepted twice | AFM + ASM + CGNAT refused four times |
| AFM + PEM accepted twice | AFM + ASM + PEM refused four times |
| CGNAT + PEM accepted twice | ASM + CGNAT + PEM refused four times |

Both profiles tested nominal and minimum levels. The second profile also staged each request at both levels with APM set to none. The 12 matching disk-limit messages between 00:44:39 and 00:44:57 UTC each reported 28,138 MB required and 25,115 MB available. MCPD returned `01071008:3`. Increasing the virtual disk did not change that 3,023 MB deficit. The appliance observations do not identify which internal allocation limits that budget. Avoid recommending another disk expansion on this evidence.

The six affected proposals now show the 124 GiB finding in Studio. Choosing the existing ASM + LTM lab is an alternative for a resource dry run only. No module level changed. A dry run cannot establish entitlement, object visibility, committed recovery or traffic behavior.

### Return to the original disk

Proxmox confirmed zero bytes written to the original disk during the trial, including after the clone shut down. F5BIGIP2 restarted on the original 114 GiB disk with 40,156 MiB free. MCPD reached running, the full configuration loaded and the license and provisioning checks were ready. The four saved configuration files matched across the two VEs. The observed layout and SSL key metadata matched, but the unmodified running fingerprint differed. The structural comparison omits one protected field and cannot authorize a write.

After checking the original disk, the operator removed only the temporary clone and its temporary ZFS snapshot. All three existing VM snapshots remained. The VM configuration matched its pretrial hash. The copy check cannot run against the restored original.

## Reproduction and release limits

Use the attended controller setup in [RC91-SANDBOX-RECOVERY.md](RC91-SANDBOX-RECOVERY.md). The new fixed MCP scopes take no device commands or operator-supplied values. `--copy-capacity` requires the attached 124 GiB clone, its exact origin and an unwritten original. `--return-ssl` requires the original disk and absence of the temporary disk. Both require the authenticated maintenance record, uncompromised inventory and paired stability checks. A complete observation has a JSON result and returns exit 1 for HOLD. An incomplete run supplies no receipt. Preserve the original reference generations.

Follow [Build and verification](README.md#build-and-verification) in a full Linux or WSL checkout. Both native binaries are outside Git. The regression runner now checks the hashes and executable permissions before starting. For a focused offline replay use the following command.

~~~sh
node --test test/rc92-copy.test.mjs test/rc91-maintenance.test.mjs test/rc91-provision-check.test.mjs test/rc91-resize-trace.test.mjs
~~~

The installed RC.92 application on localhost port 8080 uses the existing Docker volume. The standalone package from 8513f99 has SHA-256 `4a2b470ec9599a2d31fd5e165838feae7afc82b244d503e3ee070519d1e9d2e6` on Windows and WSL. The browser checks exercise the connected app and the extracted standalone assets at 320 and 1280 pixels. Controller-only code runs separately from the browser.

## Returned SSL check and decision

On 27 December 2026 at 00:54 UTC, the [post-return observation](test/rc92-ve-return.json) confirmed the original disk and the absence of the clone. F5BIGIP2 accepted and discarded both the saved and running SSL reference in separate MCPD transactions. Both raw snapshots remained stable during this check. The receipt stores the changed fields and a digest of the complete observation. [The replay test](test/rc92-copy.test.mjs) verifies the unchanged fields against the preceding receipt. No key or protected value leaves the guest.

**Production remains on hold.** The controller reported two quarantines, no incident dispositions and two missing original recovery plans. Its local reservation cannot exclude management writers outside Studio. A licensed reboot and successful validation do not demonstrate an applied inverse, a TLS handshake or client service restoration. Keep the journal intact. The 1,999 existing forward comparisons and 26 corrections per VE are recorded RC.91 results. This trial added no proposals and closed no committed recovery reviews.
