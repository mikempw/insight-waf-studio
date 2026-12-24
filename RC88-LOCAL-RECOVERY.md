# RC.88 encrypted journal recovery

Use this offline Linux or WSL tool to preserve a cold Studio rehearsal journal and restore a separate copy for inspection. The tool calls the [existing journal checker](RC60-DR.md). It does not switch controllers, restore a BIG-IP, complete an interrupted operation or clear a quarantine.

## Prepare

Stop participating controllers and exclude other writers. Reconcile pending work with independently retained records before relying on the backup. Use Node.js 24 and canonical absolute paths on a private Linux filesystem. The source must be a single regular file owned by the calling user with mode 0600. Source and destination directories must be owned by that user with mode 0700. Existing destinations, SQLite sidecars, symlinks and hard-linked sources are refused. Choose new output paths outside the active Studio state tree.

Provide enough space on the private Linux host's `/dev/shm` tmpfs for four journal copies plus SQLite temporary data. Protect swap, memory and temporary files appropriately. The final restored database is **plaintext**. Keep it in protected storage.

## Run a standalone drill

~~~sh
node scripts/rc88-local-recovery.mjs drill "$JOURNAL"
~~~

Use a cold journal. No external host, passphrase or network connection is needed. The drill generates a temporary secret and exercises encryption, digest comparison, decryption, SQLite restore and hold verification on tmpfs. It retains no usable backup. The same restore check runs before every encrypted backup is published. A matching journal does not establish that a device or service was restored.

## Prepare a retained copy

Have a trusted local secret manager open a fresh one-use pipe on descriptor 3 for each command below. It must supply one high-entropy passphrase of 16 to 1024 bytes and close the pipe. One trailing LF or CRLF is optional. Do not place a passphrase in arguments, environment variables, Git or logs. Retain it separately from the backup. The tool rejects interactive terminal input.

## Back up

```sh
node scripts/rc88-local-recovery.mjs backup "$JOURNAL" "$NEW_ENCRYPTED_COPY" <&3
```

Keep the returned `encryptedSha256`, event counts, watermark and backup generation in independently protected records. Preserve the encrypted snapshot outside the controller failure domain. A valid older file can omit a more recent hold. Independently protect the associated inventory, authority records, signer custody and audit trail.

## Restore for review

Use a fresh pipe with the same passphrase. Supply the independently recorded encrypted digest. Never generate the trusted digest from the file being inspected.

```sh
node scripts/rc88-local-recovery.mjs restore "$ENCRYPTED_COPY" "$NEW_REVIEW_DB" "$ENCRYPTED_SHA256" <&3
```

Compare the counts and watermark against the original receipt and check all subsequent activity independently. Keep both quarantines and any interrupted controller reservation intact. A successful command establishes a verified copy only. On failure or interruption, preserve the source, inspect any temporary files or partially published links and reconcile the previous operation before retrying.

## Read the recovery inventory

A successful copy reports `journalRestoreChecked`. For a backup or drill, Studio has decrypted the copy, opened the restored SQLite file and compared it with the snapshot. Check the separate `recovery` object before relying on this evidence.

| Field | Meaning |
| --- | --- |
| openChanges | Approved or in-progress operations, including holds |
| missingPlans | Open operations with no stored recovery plan |
| missingAuthorityPairs | Open operations without both pinned public keys |
| missingChallenges | Quarantined operations without a recovery challenge |
| signerAccessTested | Only the separate verify-signers test can set this to true. No private keys belong in the journal. |
| deviceRecoveryVerified | Always false during a journal drill. No device or service was tested. |

Treat any missing item as unresolved. The counts can overlap. Preserve older journals with missing records. Never insert replacement plans, keys or challenges to change those counts. Malformed stored plans, scope mismatches, broken public keys and inconsistent challenge timestamps fail integrity checking. Missing records can still be preserved in a backup so the remaining history is not lost.

For the pinned sandbox workflow, Studio checks the approved plan and both pinned public identities when starting, immediately before requesting the change and before recording completion. If these records are damaged after the change, the previously armed one-time inverse remains available. Clean completion stays blocked.

## Test separately restored signer backups

For a future lab backup that includes open changes, restore the original encrypted observer and reviewer key files into protected directories on an isolated Linux controller. Keep each file at mode 0600 and its containing directory at 0700. Use the two original independent wrapping secrets. Never upload these files or secrets to Git. Keep the journal passphrase separate.

Run this command from a trusted local supervisor that supplies three one-use pipes. Standard input carries the journal passphrase. Descriptors 3 and 4 carry exactly 32 raw bytes each for the observer and reviewer wrapping keys respectively. Close each pipe after writing. Do not pass private material on the command line.

~~~sh
node scripts/rc88-local-recovery.mjs verify-signers "$ENCRYPTED_COPY" "$ENCRYPTED_SHA256" "$OBSERVER_ENVELOPE" "$REVIEWER_ENVELOPE"
~~~

The command verifies the encrypted digest, restores a temporary copy in memory and requires complete plans, pins and applicable challenges for every open change. It requires a single matching pair across all those changes. It verifies possession of each key using a fresh local test message. It emits no signatures and retains no plaintext database on normal exit. An empty set, mixed signer generations, missing plans, new keys, swapped roles and damaged envelopes cannot pass. Check for temporary files after a system interruption.

This exercise tests key access only. It cannot grant an approval, reconstruct lost material, establish independent custody or demonstrate that service was restored. The two historical incidents lack the required records and cannot pass this test retroactively.

## Format and local tests

Version 1 uses Node's built-in scrypt with N = 131072, r = 8 and p = 1, a random 16-byte salt, and AES-256-GCM with a random 12-byte IV and 16-byte authentication tag. The header is authenticated. The tool verifies authentication and the encrypted digest before submitting restored bytes to SQLite.

```sh
node --test test/rc60-dr.test.mjs test/rc88-local-recovery.test.mjs test/rc88-signer-drill.test.mjs
```

The tests use disposable journals and synthetic accounts. They do not qualify an off-host recovery or establish management authority.
