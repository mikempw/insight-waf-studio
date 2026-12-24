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
