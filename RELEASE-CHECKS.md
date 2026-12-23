# Release checks for Studio 1.0.0-rc.80

[RC.80 verification guide](RC80.md) covers the two appliance profiles, exact batch comparisons and the limits of offline rollback. [Previous session handoff](HANDOFF-RC79.md) records the prior installation and outstanding release work.

[RC.79](RC79.md) adds file-free checks for nine typed operations, transport deadlines and an optional local incident count. [Browser cases](test/rc79-rules.py) use the installed application. [Worker tests](test/rc79-rules.test.mjs) exercise dependency ordering and rollback with synthetic objects.

[Wizard walkthrough](test/rc78-walkthrough.py) checks the shipped WebAssembly engine with synthetic configurations on desktop and mobile. Use STUDIO_WIZARD_LOCAL=1 for a GET-only walkthrough of the installed localhost app. The standalone test uses local assets by default. The trusted VE mock is separate from appliance results.

[RC.77 local qualification](RC77.md) covers transaction evidence, session revocation, HA traffic and the remaining production holds. The local app stays in preview mode.

[RC.76 approval provider](RC76.md) and [RC.75 broker](RC75.md) have been exercised with disposable identities. No live custodians were enrolled.

[RC.74 log comparison](RC74.md) and [RC.73 drift diagnosis](RC73.md) compares raw appliance state with the incident archive and checks resolver presence. This inspection cannot release a hold.

[RC.72 rollback checks](RC72.md) compare intermediate service states and both cleanup orders. The wizard and trusted comparison reject conflicting recovery evidence. Live recovery remains blocked.

[RC.71 TLS measurements](RC71.md) and [paired HA checks](RC71-PAIRED.md) correlate persistent sessions, fresh requests and device roles. Live failover remains unverified.

[RC.70 qualification](RC70.md) covers independent inverse batches, crash recovery, persistent TCP checks, first-use diagnostics and Git rollback references. Both lab write holds remain in effect.

[RC.65 authority integration](RC65.md) connects paired inspection, signed incident disposition and independent archive checks. Run `node scripts/disposition-check.mjs` on the original controller. Both live holds remain.

[RC.64 controlled requalification](RC64.md) matched both VEs to the archived baseline. Both historical holds remain in place pending signed disposition and independent review. Production writes remain blocked.

[RC.63 service qualification](RC63.md) separates MCPD transaction acceptance from applied service recovery for HTTP and TLS over IPv4 and IPv6. Production changes remain blocked.

[RC.62 recovery qualification](RC62.md) adds separate signing roles and verifies that expired authority stays expired across controller restarts.

[RC.61 qualification](RC61.md) compares both VEs with the archived baseline, checks controller and recovery evidence and reports HA continuity gaps. **Production writes remain blocked.**

Follow the [prior evidence and reproduction instructions](RC60.md). The release decision remains blocked. Earlier results below belong to their named build.

## Historical checks for Studio 1.0.0-rc.14.1

Use this build for an isolated evaluation. Production approval remains open.

## Results from the build environment

| Check | Evidence |
| --- | --- |
| Node 24 | 96 automated tests passed, including a loopback HTTPS device fixture, both export formats, reference resolution and altered snapshots |
| RC.14.1 | Tested Back from Basics and Protection, a reload at each creation step, stored rule changes, draft replacement and removal, malformed data, storage failure, signed-in recovery, disconnected destinations and sign-out. A mobile browser resumed a pinned local HTTPS fixture at Review without restoring confirmation or issuing an import. RC.14 upgrade, restart and previous backup restore passed. |
| RC.14 | [Inactive update and restore](RC14.md) exercised in mobile Chromium through Studio and a pinned local 17.5.1.6 HTTPS fixture. Tests cover encrypted snapshots, reopening, altered data, authorization, approval expiry, attached policies, drift during upload, backup failure and inconclusive readback. RC.13.1 upgrade and restore and five Helm profiles exercised locally. Live qualification remains open. |
| RC.13.1 | New local drafts can connect at Review. Mobile Chromium exercised both entry points with fleet sandbox proof required, no controller and no virtual server. Fleet staging still refused missing proof. RC.13 upgrade and restore passed on disposable storage. Helm validated 28 resources in five profiles. |
| RC.13 | [New inactive policy](RC13.md) exercised from mobile Chromium through Studio to a pinned loopback HTTPS fixture for 17.5.1.6 build 0.0.25. Tests cover empty lists, typed confirmation, canceled previews, drift, incomplete inventory, inactive readback, audit evidence and uncertain imports. RC.12.1 upgrade and restore exercised on disposable storage. Live 17.5.1.6 validation remains open. |
| RC.12.1 | [Connection guide](RC12.1.md) covers WSL2 and certificate verification. Compose 2.40.3 rendered the base, restricted and sandbox overlays. Local HTTPS tests exercised rejection before HTTP after certificate rotation, pin consent and saved profiles. Rehearsed upgrade and backup recovery from RC.12. Live Docker, WSL and appliance checks remain open. |
| RC.12 | [Compatibility and HA guide](RC12.md) covers read-only compatibility, manual-sync pair fixtures, interruption and ownership drift, larger uploads, version-pinned schema validation and staged re-export comparison. |
| RC.11 | [Signature review and upgrade checks](RC11.md) cover authenticated inventory against a mock HTTPS appliance, stale and incomplete evidence, a mobile draft preview, local backup recovery and 24 Helm resources across four rendered profiles. |
| RC.10 | [Wizard and deployment checks](RC10.md) cover configuration generation, encrypted resume, policy comparison, CVE evidence, a staging requirement, and Helm validation. |
| RC.9 | See [qualification results](RC9.md) for repeatable timings, concurrent saves, process termination, failed storage writes, collector bounds, audit disruption and the emergency stop exception. |
| RC.8 | Named and proxy authentication, role denials, account binding, cookie checks, file token rotation, redaction, audit paging and integrity checks. The loopback HTTPS proxy test exercised Chromium login, report filters, both downloads and logout using a synthetic identity. Real IdP and gateway integration remain open. |
| Wizard | Chromium at 390 and 1280 pixels exercised new policies, the guided example, local file replay, JSON and XML downloads, return from Advanced tools, and device export, guided capture, stop, sandbox comparison, purge and staging with mocked responses. |
| RC.7 | Guided request rules, imported field preservation, violation action changes, local and sandbox outcome filtering, simulator differences, redaction of unknown evidence and compatibility with the RC.6 evidence template. The Tcl event formatting test uses local stubs. TMOS behavior remains unverified. |
| Template changes | Exercised direct example selection, imported JSON preview, cancel, Escape, undo, preservation of custom fields and pending edits, invalidation of replay, the XML explanation and a simulated staging payload. |
| Advanced tools | Chromium at 1280 and 390 pixels exercised profile creation, associations, schema loading, undo, encrypted snapshot recovery, traffic comparison and XML changes. The tested local flow made no request outside the local service. |
| Rust transport | The locally built 0.15.0 Linux release binary passed the baseline and detected each of the three intentionally changed synthetic cases. All four completed cleanup and purge checks. |
| Guided controller | 40 Rust tests passed, including HTTPS management fixtures, mTLS simulation, two-page signature inventory, session and digest checks, sensitive header rejection, source cleanup, JSON candidate readback, restoration, foreign attachment refusal and purge. Clippy passed with warnings denied. |
| Readiness | Tested rejection of incomplete checks and stale approvals, overload stop with verified purge, journal recovery, ownership conflicts, fractional sampling, blocked HA, conflicting collection and an unexpected simulator destination. The wizard tests include suggested limits, emergency stop and recovery from Start. |
| VE setup | Browser checks covered both entry points, confirmation, blockers, success and cleanup. HTTPS fixtures exercised 12-object creation, readback, drift, rollback, interrupted setup, changed ownership, authentication and busy rejection. Validate actual field normalization, TLS, ASM events and cleanup on a licensed VE before deployment. |
| Packaging | Built the locked Rust release locally. This update publishes source only. Rebuild Studio and the controller. The old offline image predates guided replay. |
| Deployment boundary | Simulated staging tested with missing or reused approvals, changed content and approval by a different session. Controller behavior tested with fixtures. No live appliance or Docker daemon was available. |

## Reproduce

Install locked Node dependencies with npm ci --ignore-scripts. Use Node 24, OpenSSL, Python 3 for the XML test adapter and the locked Rust release executable. See the README for unit tests and the smoke test. To repeat browser checks, install Playwright and Chromium in a test environment. Start a disposable Studio service on port 8011 with a fresh data directory. Run the browser test in another terminal with Playwright available to Node.

```sh
STUDIO_DATA="$(mktemp -d)" PORT=8011 node server.mjs
# Second terminal
node test/browser.cjs
node test/wizard.cjs
node test/enterprise.cjs
tclsh test/evidence.tcl
```

## Before a production decision

1. Build the Dockerfile and load the offline archive separately on the intended Docker host. Verify health, unprivileged UID, loopback-only access, CA trust, DNS, reboot behavior, persistent data and read-only filesystem. Review the image SBOM, dependencies, provenance, signing and vulnerability scan. Set the restricted inventory and a unique operator secret. Restrict egress.
2. Record TMOS version, hotfix, application security provisioning, signatures and policy template for each intended appliance. Confirm least-privileged discovery and export with invalid credentials, expired tokens, missing CA trust and non-default partitions. Include the intended 21.1 release before claiming 21.1 compatibility.
3. Test representative sanitized XML and declarative policies with large IDs, links, template inheritance, custom signatures, JSON schemas, overrides and unknown fields. Reimport only under a new name on a licensed isolated VE. Re-export, normalize and compare the effective policy. Check for warnings or missing rules. Compare header priority, limits, masking and malformed JSON behavior to the source.
4. Run representative sanitized traffic against isolated, inert backends. Confirm expected handling, coverage, cleanup, readback and restore. Exercise timeouts and crash recovery. Confirm that replay cannot contact live backends. Never promote an offline estimate as an appliance verdict.
5. Check single-writer operation, HA synchronization ownership, maintenance windows, monitoring, backups and an independently rehearsed restore. Qualify your gateway, MFA, account lifecycle, role assignments, independent approvals, audit storage, retention and incident response before organizational deployment. See [enterprise setup](ENTERPRISE.md) for the single-instance scope.
6. Production association, policy activation, ConfigSync and rollback are outside Studio. Perform approved production changes through the established device change process. Keep the previous tested policy and its associations available for rollback. Stop on incomplete inventory, warnings, uncertain restore or readback mismatch.

## Upgrade and rollback

Back up the existing data volume and record the deployed image tag and Git commit first. Rebuild with the same Compose project and named volume. Never remove volumes during an upgrade. To roll back, stop Studio and restore the previous image, Compose files and matching pre-upgrade volume backup. Earlier releases do not understand the new eight-row quick builder revisions. Downgrading Studio does not revert any policy staged on a device.
