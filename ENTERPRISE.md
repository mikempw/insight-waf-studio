# Studio RC.14.1 access, auditing and reports

Studio 1.0.0-rc.14.1 and Replay 0.15.0 support a single Studio instance with multiple named accounts. Start with an isolated lab. The default loopback installation retains the shared operator login. Enterprise access requires explicit configuration. The gateway remains responsible for public TLS and, in SSO mode, identity verification and MFA. Studio has no direct OIDC or SAML client.

## Choose one sign-in method

| Mode | Browser experience | Deployment |
| --- | --- | --- |
| Proxy SSO | Sign in at your organization's gateway, then choose **Continue with SSO** in Studio | Start from [auth.proxy.example.json](auth.proxy.example.json). The gateway sends a verified identity and an independent secret on every API request. |
| Named tokens | Paste an individual high-entropy Studio token once per session | Start from [auth.named.example.json](auth.named.example.json). Place one token per user in a separate mounted file. |
| Local lab | Existing operator token | Omit the enterprise overlay. The default operator has administrator access. |

The enterprise modes disable the shared Studio bearer login. Both require the configured HTTPS origin and a Studio session. A session combines a random tab identifier with a Secure, HttpOnly, SameSite=Strict host cookie. Opening another session in the same browser profile replaces that cookie. Use distinct browser profiles for different accounts. Session lifetime is absolute, 30 minutes in the enterprise overlay, configurable from 5 to 480 minutes. Sign out of Studio and the upstream identity provider separately.

## Temporary creation drafts

The new-policy wizard automatically keeps one unencrypted draft in the current tab’s session storage. It can contain policy fields and inline schema contents. Use dedicated browser profiles, avoid secrets in policy text, and sign out or discard the draft before handing over a workstation. Session expiry alone preserves local work. A restored draft must pass the normal authorization, device checks and fresh approval before deployment. Use the passphrase-encrypted save options at Review for longer retention.

## Configure once

1. Finish active capture and cleanup, then back up the current data volume and configuration. Keep one Studio writer. Build the matching controller for live replay.
2. Create a private directory called `private` in the Compose project. Copy the selected example to `private/auth.json`. Set the exact public HTTPS origin with no trailing slash or path. Replace the sample users with stable, case-sensitive account names. Use distinct accounts with at least one admin.
3. Supply a separate `private/audit.key` and either `private/gateway.token` or the individual account token files. Use independent random values of 32–512 printable non-space characters. Generate each secret separately, for example with `openssl rand -hex 32`. Prefer read-only files delivered by your secret manager. Give UID 1000 read access and keep the directory inaccessible to other users. Never commit it.
4. Add `private/management.json` using the [approved management inventory](README.md#optional-restricted-device-connections). The enterprise overlay requires this allowlist. Connections still require independent BIG-IP authentication. Protect management networks with egress controls.
5. Place a TLS gateway on the Studio host. Preserve the configured Host and browser Origin, cookies, JSON bodies and X-Studio-Session header. Restrict the backend listener to loopback. Set request and login rate limits at the gateway. Prevent public access to the origin service and controller. Keep the external port in the configured origin if needed.
6. In proxy mode authenticate the entire site, including static files. Remove any incoming `X-Studio-User` and `X-Studio-Proxy-Secret` values and overwrite them with the verified account name and gateway secret. Never accept an identity supplied by the browser. Missing or unmapped users are denied. Prevent logging either secrets or session headers at all proxies. In named mode forward the Authorization header to the session endpoint.
7. Start Studio with the enterprise overlay last. Compose still binds the Studio container to localhost.

```sh
docker compose -f compose.yaml -f compose.enterprise.yaml up -d --build
```

For a configured live lab, include `-f compose.sandbox.yaml` before the enterprise overlay and retain the [controller settings](GUIDED-REPLAY.md). Enterprise mode ignores a legacy Studio TOKEN_FILE. Guided capture, VE provisioning, inventory staging and full workspace staging retain independent administrative opt-ins. The roles alone cannot enable these features.

8. Visit the configured HTTPS origin. Verify each assigned role, sign out and check the audit report with a separate auditor account. Test revoked credentials and rotated gateway secrets before using real lab data.

## Permissions

| Capability | Analyst | Operator | Administrator | Auditor |
| --- | --- | --- | --- | --- |
| Read shared revisions, save policies, simulate and preview staging | Yes | Yes | Yes | No |
| Connect to existing approved devices and export policies | Yes | Yes | Yes | No |
| Review shared scanner findings and references | Yes | Yes | Yes | Yes |
| Read installed signatures for the selected BIG-IP policy | Yes | Yes | Yes | No |
| Import scans and NVD records, replace or clear shared signature references | No | No | Yes | No |
| Register or forget BIG-IP profiles | No | No | Yes | No |
| Preview or create a new inactive policy on a connected device, when enabled | No | No | Yes | No |
| Guided capture, recovery, replay and authorized staging | No | Yes | Yes | No |
| Save, compare, update or restore inactive device versions, when enabled | No | No | Yes | No |
| Create or clean up sandbox VE configuration | No | No | Yes | No |
| Read and export the audit trail | No | No | Yes | Yes |

These controls apply to server operations. Anyone with the HTML can use offline editing with files they already have. Studio does not implement tenant isolation or independent two-person approval. The same signed-in session that reviews a staging plan must confirm it. Direct controller access remains a separate privileged boundary. Restrict its network and token to Studio and administrators.

The [inactive update workflow](RC14.md) requires ALLOW_INACTIVE_UPDATE=yes and a signed-in administrator. The separate version database stores encrypted JSON and plaintext metadata. Keep the audit key with the protected recovery materials. History is shared by administrators and scoped to the device and policy. Updates and restores can replace existing inactive configurations without fleet replay proof. Leave this permission off unless approved for the isolated lab.

The [connected creation workflow](RC13.md) requires ALLOW_INACTIVE_CREATE=yes and an authenticated administrator on a registered device. Limit the approved management inventory and device permissions to intended lab targets. Its write permission is separate from fleet staging. Starting in RC.13.1, REQUIRE_SANDBOX_PASS gates fleet staging only. Leave direct creation disabled if every device write must have sandbox proof.

## Audit integrity and reports

Select **Audit** at the top of Studio. Filter by account, time period and outcome. Expand an action to find the request identifier and available evidence. Event counts cover all matches. JSON and CSV downloads contain the current page of up to 250 rows. JSON includes totals, per-action counts and the verified chain head. Use **Older** for further pages. Keep exports restricted because they contain account names, operational metadata and configured target IDs.

See [Storage recovery](RC9.md) for the writer lock, degraded operation and backup requirements. Enterprise accounts have four concurrent sessions each. A fifth login replaces that account’s oldest session. The service has 32 slots overall and refuses new accounts when full.

Each recorded server change has an intent before execution and a separate outcome. A started event with no outcome requires investigation. Queued means the controller accepted work. Check the controller before treating it as complete. Successful routine reads and status polling are omitted except audit access and observed replay reports. The audit trail covers Studio requests, excluding work performed offline, directly on BIG-IP or directly on the Replay controller. Policy bodies, request headers, passwords, traffic and raw device errors are excluded.

The single-writer SQLite audit database uses HMAC-SHA256 chaining and a sealed head. Startup and report generation verify the chain. Failed audit writes or detected integrity faults block ordinary changes and new logins. Emergency stop and sign-out for existing sessions remain available with role checks and a metadata-only fallback to standard error. Preserve the database and original key for investigation and check device state before retrying an interrupted operation. Back up `audit.sqlite` while Studio is stopped and escrow the signing key separately. The lab generates `audit.key` in its data directory on first use. When migrating a lab with existing audit history, supply that same key in the enterprise secret mount before restart.

This local chain cannot prove that an administrator has not replaced the entire database with a consistent earlier snapshot. Store copies or chain heads externally under independent access control. Set retention, disk monitoring, backup and restore procedures before shared deployment. RC.14 has no automated rotation, immutable remote log sink or signed report exports.

## Secret rotation

- Replace named user tokens atomically. Studio checks the token binding again on subsequent requests. Replace the proxy secret at both ends together. Restart Studio after account, role, origin or inventory changes. Restarting invalidates active Studio sessions.
- Preserve the audit key across restarts. Key changes require a separately archived and verified audit history. Do not rotate that key in place.
- Replay accepts `INSIGHT_OPERATOR_TOKEN_FILE` and the file variants of the configured management variables, by default `INSIGHT_PROD_TOKEN_FILE` and `INSIGHT_SANDBOX_TOKEN_FILE`. Set absolute file paths. Configure exactly one source for each credential. Existing environment-only deployments remain supported.
- Studio reads the Replay token from its configured file on each controller call. The Rust service reads the operator token at startup and management credentials when constructing new clients. Finish active work before rotating tokens, restart the controller and verify both connections. The Studio and controller copies of the Replay operator token must agree.

## Verify locally

Run `node --test test/*.test.mjs`, then `node test/enterprise.cjs` with Playwright, Chromium and OpenSSL installed. The latter launches a temporary HTTPS gateway on loopback with a synthetic identity. It never contacts your identity provider. See [release checks](RELEASE-CHECKS.md) for the remaining validation.
