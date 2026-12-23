# RC.60 rehearsal journal disaster recovery

The Linux and WSL utility makes an offline SQLite backup and restores it into a separate file for inspection. It never switches the active database, clears a hold, authorizes a deployment or contacts a BIG-IP.

## Prepare a cold backup

Stop participating controllers and exclude other writers. Account for pending operations before taking the snapshot. Use Node 24 with the current Studio journal schema on a local Linux filesystem. Choose canonical absolute paths under trusted owner-only directories with mode 0700 and regular source files with mode 0600. Use a new filename for each artifact. The utility rejects links, existing destinations, SQLite sidecars, WAL mode and missing lock indexes. Preserve any unexpected files for investigation.

```sh
node scripts/journal-recovery.mjs backup "$JOURNAL" "$NEW_BACKUP"
```

Keep the returned SHA-256 digest, event count, clock watermark and backup generation in an independently protected record. Store the snapshot on encrypted storage outside the controller failure domain. The utility provides no encryption. Protect signer keys, wrapping secrets, inventory, previous incident archives and the separate application audit log through their own recovery procedures.

## Restore for review

Confirm the expected digest belongs to the latest approved generation. Recover the digest through the independent record. A digest obtained from the supplied file cannot establish its authenticity.

```sh
node scripts/journal-recovery.mjs restore "$BACKUP" "$NEW_REVIEW_COPY" "$EXPECTED_SHA256"
node scripts/release-readiness.mjs --journal "$NEW_REVIEW_COPY"
```

The recovery command stages the copy in a private directory, checks the digest before opening the restored database and verifies integrity, foreign keys, core schema, event numbering, time ordering and final states. Publication uses a no-overwrite filesystem link. A failed command exits 1. If interrupted during publication, preserve all copies for review and check link counts and the trusted digest. The readiness command separately exits 1 for unresolved gates and 2 for invalid evidence.

Reconcile all activity since the snapshot against independently retained records and actual device state. An older, genuine backup may omit a later controller reservation or quarantine. Leave the controller stopped if the latest generation or exclusive ownership cannot be established. Recovery of a journal cannot establish recovery of service.

## Tested scope

Run `node --test test/rc60-dr.test.mjs` on Linux. Tests create disposable SQLite journals, remove the original, restore into a fresh path and confirm the stored plan, recovery challenge, event history, target lock, quarantine and controller refusal survive. Negative cases cover changed bytes, bad or absent digests, missing records, unsafe paths, overwritten destinations and a missing lock index. These tests do not demonstrate host failover, recovery of lost keys, restoration of appliance state or an off-host production drill.
