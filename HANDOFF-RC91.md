# Insight BIG-IP Studio RC.91

This is the second planned candidate. Live deployment remains disabled.

[The service host](lib/pool-service-host.mjs) checks the same release decision as the controller before it opens any storage, stream or device capability. It requires a provisioned Linux service journal under a private directory. The trusted host supplies the expected filesystem device and inode independently. Missing, empty, replaced, hard-linked or accessible journals are refused. Identity checks cannot detect an in-place restore by a privileged party. Production still requires independent authority and a qualified device adapter enforcing exclusive writes.

[Crash tests](test/pool-service-host.test.mjs) terminate a child MCP service at the simulated apply and inverse boundaries. Reopening the database keeps the affected target reserved. The tests do not alter an appliance. [RC.90](HANDOFF-RC90.md) introduced the server sequence. [RC.89](HANDOFF-RC89.md) covers reproducing the pinned verifier.

On a non-root Linux controller with Node 24, run the following from the repository root.

~~~sh
node --test test/pool-*.test.mjs test/rc88-deployment*.test.mjs test/release-version.test.mjs
node scripts/rc88-incidents.mjs check
node scripts/release-readiness.mjs --journal "$JOURNAL"
~~~

The two diagnostics exit with code 1 for an inspected hold. The incident check belongs on the original controller. Never substitute an empty database. A test pass cannot release an incident.

## Qualification results

The installed connected app at [port 8080](http://localhost:8080) runs b0ffa17. RC.89 and its volume were retained separately. The installed assets and service modules matched the Git archive and the container passed its health check. The Windows and WSL standalone builds were identical. RC.91 standalone passed on temporary port 8082. The previous standalone process on 8081 was left alone.

* [Paired MCPD receipt](test/rc91-ve-merge.json) on TMOS 17.5.1.6 build 0.0.25, 24 December 2026. The three suites passed 69 and 20 merges on ASM/LTM and six on APM/LTM. Both devices retained their running state. The 95 checks cover the 73 forward review cases and 22 alternatives. These are profile-specific tests. They do not establish acceptance of arbitrary configurations, live recovery or persistence.
* The first invocation failed without a usable receipt. The 95-case runner omitted the additional pinned software update diagnosis used by the full validation runner. After aligning the two, the complete rerun matched all three earlier suite digests. The first invocation did not preserve enough information to attribute its failure conclusively. Both current profile comparisons reported software update status differences from history. All before and after comparisons still include the raw running state.
* A fresh Git checkout passed 1,155 Node tests with six privileged skips using two test workers. The privileged suites passed 16 tests including those six under root. A separate check of the new receipt and version metadata passed eight tests. The first four-worker run missed TCP sample 57 in the synthetic dual-active scenario. The isolated test and full two-worker rerun passed unchanged. The cause of the missed sample remains unconfirmed. The root fixture also needed a traversable staging directory so the unprivileged child could import its module.
* Chrome covered the connected and standalone generators, rejection and correction, downloads and five guided tasks on desktop and phone widths. The standalone sweep found 17 modeled entries, 62 held entries and one WAF handoff. The WAF builder, imports, exports and undo checks passed.

## Release decision

The original journal reported 16 rehearsals, two pending quarantined incidents, zero dispositions and two missing recovery plans. Both license observations returned module headings only. Exclusive management access remains unproven. No appliance writes were issued. The 73 rollback reviews remain open.

The release check returned 12 blockers. Incident disposition, pending changes and historical drift require reconciliation. The remaining areas are recovery, continuity, rollback, adapter qualification, identities, fleet, Git, operations and security. Keep release 1.0 on hold until the evidence supports these claims. The independent service authority and atomic device adapter are outstanding dependencies. A version bump or a simulated crash test cannot establish their behavior.
