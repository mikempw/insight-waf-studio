# Attended sandbox recovery in RC.88

Open Change verification, Qualification, Show VE reviews and Review sandbox holds. Each step describes its evidence requirements. The browser displays historical observations. Use the original journal owner on Linux or WSL with Node 24 for current checks. A completed check exits 1 with HOLD. Incomplete operations exit 2. There is no release switch.

## Preserve history and compare the pair

~~~sh
node scripts/rc88-requalify.mjs check
node scripts/rc88-incidents.mjs check
~~~

The status check rereads the journal, inventory and incident archive. A fresh baseline is required for every trial. Earlier observations do not persist as admission. Use [the journal procedure](RC88-LOCAL-RECOVERY.md) for a separate retained encrypted copy and verify the restored history in an isolated location. The encrypted database cannot replace lost approvals.

## Interpret license diagnostics

The attended `--baseline` operation also inspects the original VEs with a fixed read-only `tmsh -q show sys license` query between observations. Only a reduced signal leaves each VE. The private `license-signals.json` file binds the two pairs of signals to the comparison evidence and observation window. Each row lists ASM + LTM first and APM + LTM second.

| Signal | Meaning |
| --- | --- |
| INVALID | An explicit invalid, unlicensed, revoked or expired marker blocks qualification even when `show sys ready` says yes. |
| MODULE_LIST_ONLY | The command succeeded and reported an active modules heading. This alone cannot establish entitlement or service operation. |
| UNKNOWN | The check produced insufficient information. Keep qualification on hold. |

The baseline command prints one result per profile in that same order. An invalid reading in either sample takes precedence over all later readings. Exit 1 indicates LICENSE_INVALID, LICENSE_CHECK_INCOMPLETE or BASELINE_CHANGED. Exit 0 means COMPARISON_ONLY. Neither exit code grants license or rollback approval. An incomplete operation without a final structured result is never a completed comparison.

The readiness flag reports subsystem readiness. It cannot certify license validity. Keep original appliance observations separate from isolated guest results. No signal authorizes deployment, license activation or quarantine removal.

## Capture two saved files on each VE

The attended preserve action selects only bigip_lab_preserve_rc88 with empty arguments. Follow [the session setup](RC58.md) with the approved original inventory digest, host pins and three authenticated master sockets. Only the original two appliances are read. The hypervisor session checks the VM mapping. The action reads existing /config/bigip.conf and /config/bigip_base.conf. It never saves running state to disk or invokes an appliance restore.

Provide exactly 32 random bytes through a Linux anonymous pipe on descriptor 3. Keep the key separately protected and reusable for verification. Never put the raw key in arguments, logs, environment variables or a regular file. The example below uses Windows DPAPI for the current account. Choose a new file directly under the account's local application data folder. Do not use a synchronized folder. Protect the Windows account, WSL home directory, memory and swap. A local key tied to one Windows profile is insufficient for off-host disaster recovery.

~~~bash
set -o pipefail
umask 077
keytool=$(wslpath -w "$PWD/scripts/rc88-backup-key.ps1")
backup_key() {
  powershell.exe -NoProfile -NonInteractive -File "$keytool" -Mode "$1" -Path "$WINDOWS_KEY_FILE"
}
backup_key Create
backup_key Open | node scripts/rc88-requalify.mjs preserve \
  "$INVENTORY_SHA256" "$PINS" "$PRIMARY" "$SECONDARY" "$HYPERVISOR" \
  3<&0 </dev/null
~~~

Require success from key creation. Invoke Open only in a direct pipeline to the intended consumer. Use a private output destination for the controller receipt. Check pipeline statuses immediately. The key helper must exit 0 and the controller must report HOLD with exit 1. Preserve the returned id and manifest pin independently outside Git.

Studio observes the pair twice before and twice after capture, checks the expected management MAC, module profile and running snapshot around each file and checks file size, identity and SHA-256. Only encrypted file contents and private verification metadata go to the controller owner's saved-ID directory under ~/.local/state/insight-studio. Treat all artifacts as sensitive. After an interruption, preserve existing evidence and treat any incomplete directory without a verified receipt as unconfirmed.

## Reopen the saved files

Use the original key file and retained ID and pin. Do not recreate the key.

~~~bash
backup_key Open | node scripts/rc88-requalify.mjs verify-copy "$ID" "$PIN" 3<&0 </dev/null
~~~

Verification authenticates each file under its original slot, name, inventory, incident and baseline. Decryption and byte comparisons occur in memory. This does not cover unsaved edits, partition files, keys, policy databases, other external files or a complete appliance image. Step 3 remains open until a protected complete backup and isolated device restoration are verified.

## Exercise changes, rollback and restoration

~~~sh
node scripts/rc88-requalify.mjs drill
~~~

RC.91 runs fourteen synthetic exercises through the rehearsal controller, private MCP client and server, priority adapter and separate in-memory journals. Each profile covers a healthy round trip, lost forward and inverse acknowledgements, an unchanged device after a refused write, failed post-change probes, a stuck inverse and failed post-restore probes. They test controller behavior only. The drill accepts no target, proof, approval or command arguments. It cannot prove MCPD behavior or restore device eligibility.

Live steps 4–7 require a separately authorized and fenced trial. See [incident review](RC88-INCIDENTS.md) and [enrollment](RC88-ENROLLMENT.md). A signed historical retirement still retains both holds. RC.88 has no qualified live re-entry adapter for these unresolved incidents. Neither the drill nor any file upload can unlock the pair.

## Case-by-case report

Run `node test/rc88-review-bindings.mjs` for JSON containing all 73 reviews and `node test/rc88-review-report.mjs` for the trial checklist. The same inverse can appear on different plans. Compare the build, provisioning, original case, actual baseline, proposed alternative and inverse together. A synthetic control pass cannot qualify the original.
