# RC.88 attended sandbox comparison

This administrator action compares both original Virtual Editions against an earlier pinned observation. It uses the fixed MCP baseline tool through three existing authenticated SSH sessions. It cannot commit a change, clear a hold, replace the controller, or issue a recovery signature.

## Prepare the original controller

Use the original owner account on Linux or WSL with Node 24. Stop other writers and keep the original journal in place. Review the [session setup](RC58.md#reproduction), the [local recovery drill](RC88-LOCAL-RECOVERY.md) and the [comparison procedure](HANDOFF-RC88.md). Retain these inputs outside Git.

* Confirm the controller owner's numeric UID and primary GID, home directory and trusted Node executable. Review the checkout before using it. Use the owner's three pinned SSH masters in the original order.
* Collect the approved inventory digest and the retained digest of the earlier private candidate.json. Require the original private files. A new digest computed from an untrusted candidate does not authenticate it.
* Check the current incident summary and compare the original journal with its archive. Review and approve the exact journal SHA-256 for this run. A journal digest binds the bytes being checked. It cannot establish that a historical change succeeded.
* Select a new private output directory under a protected parent. Keep the variable values out of shell history and logs.

## Run one comparison

Run from the reviewed Studio directory as the local Linux administrator. The following Bash template uses a root-created anonymous pipe for the scope and drops privileges before invoking Studio. The inventory, previous receipt and journal digests must match the values approved above. The administrator record expires after 30 seconds for starting the inspection. The check must complete within ten minutes. Keep the shell under local administrative control. Pipe ownership is a local operator check, never an independent signature or evidence of exclusive device access.

~~~bash
set -eo pipefail
printf 'RC88_PAIR_COMPARE %s %s %s %s %s\n' "$OWNER_UID" "$(/usr/bin/date +%s%3N)" \
  "$MANIFEST_DIGEST" "$PRIOR_DIGEST" "$JOURNAL_DIGEST" |
  /usr/bin/setpriv --reuid="$OWNER_UID" --regid="$OWNER_GID" --clear-groups --no-new-privs \
  /usr/bin/env -i HOME="$OWNER_HOME" PATH=/usr/bin:/bin "$NODE24" scripts/rc88-sandbox-review.mjs \
  "$MANIFEST_DIGEST" "$PINS" "$FIRST_SOCKET" "$SECOND_SOCKET" "$HOST_SOCKET" \
  "$NEW_DIRECTORY" "$PRIOR_CANDIDATE" "$PRIOR_DIGEST"
~~~

The command first exercises encryption and restoration in memory. It compares the restored counts and watermark to the original controller, checks four fresh observations against each other and the retained baseline, and requires an unchanged original journal and archive at completion. Close all three masters after the command exits. Preserve partial receipts on failure. A successful exit means the comparison completed. The resulting admin-review.json still says HOLD. It is a report of observations, never a device backup or authority to execute.

## What Git can recover

The development branch contains reviewed code, redacted observations and regression tests. The customer integration in [customer-git.mjs](customer-git.mjs) writes a receipt containing the plan digest, approval requirement and rollback reference. The reference is useful only if its referenced state still exists and is safe to restore. Keep protected device backups, the encrypted journal, actual recovery material and separately protected key backups outside the source repository. Test recovery before relying on them.

Neither historic incident has a saved plan. The earlier incident has no pinned challenge. The later incident has a challenge and no signed service observation. Preserve both records. A new comparison cannot reconstruct those missing facts or establish post-commit traffic restoration.
