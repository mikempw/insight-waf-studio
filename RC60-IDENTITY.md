# Identity revocation and audit recovery

Studio checks signed-in identities against the configured accounts and current credential files. Each account must have a unique name under case-insensitive comparison. Gateway claims still use the exact registered spelling. The gateway must strip incoming identity headers and authenticate every request. Keep the service behind an approved gateway and a restricted management network.

## Revocation

Remove an account or change its role in the file mounted at `STUDIO_AUTH_FILE`. Use an atomic replacement visible inside the running container. The next session check rejects the old role. Credential rotation invalidates sessions that use the earlier named token or proxy secret. Once Studio observes a revocation it will not restore the same in-memory session even if the previous value reappears.

Restart Studio after changing accounts, roles, credential paths, authentication mode or origin. A restart is required to grant changed permissions. A rotated lab operator token also requires a restart. Verify mounted content as part of the deployment, since some single-file bind mounts continue pointing at the old inode after replacement. Revocation cannot recall requests already accepted by an appliance.

## Audit recovery

Back up the audit database while Studio is stopped. Keep its original key in separate escrow. Export the audit report's `head` object to a trusted location outside the Studio data volume. Preserve its positive integer `sequence` and 64-character hexadecimal `tag` together. An administrator with access to both the journal and this record could restore both to an older state, so protect the record under separate custody.

On an existing installation or during restoration, mount that object as read-only JSON and set `AUDIT_ANCHOR_FILE` to its absolute path inside the service. Startup checks the entire chain and requires that it contain the trusted event. Later records are allowed. An empty database, malformed anchor, wrong history or backup older than that event fails closed. Studio loads the anchor at startup. Advance it through a controlled restart after independent archival. Without a trusted anchor, an older valid snapshot may pass startup verification. Events after the latest trusted head require separate archival to detect loss.

During operation the audit writer checks the signing key, writer lock file identity, database identity and sealed head. A failed check blocks ordinary audited actions. Investigate the storage fault and verify backups before restarting. The existing authenticated emergency stop and logout paths remain available during audit failure when session credentials are valid.

## Evidence and limits

Run `node --test test/rc60-identity.test.mjs test/access.test.mjs test/approval-inbox.test.mjs test/rc50-approval-flow.test.mjs` on Node 24. Tests use isolated accounts, local HTTP and SQLite. They cover session rotation, role revocation, duplicate identity rejection, audit rollback, writer replacement and reviewed rehearsal authorization. They do not qualify an external identity provider, independently managed audit archive or customer network.

## Docker Compose

Set `STUDIO_AUDIT_HEAD` to the host path of the independently archived JSON head. Confirm that the container user can read the file. Append `-f compose.audit-anchor.yaml` after `-f compose.yaml -f compose.enterprise.yaml` for an existing installation. The overlay refuses an unset variable and disables automatic creation of a missing host path. Preserve the original head outside Studio when restoring the data volume.
