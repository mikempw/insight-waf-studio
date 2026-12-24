# Connected deployment work in RC.88

**Live writes are disabled.** The connected app runs at [port 8080](http://localhost:8080). The standalone editor at port 8081 has no device API. No environment setting or browser interaction grants production authority.

## First operation

The internal controller protocol covers one standalone LTM pool modification on TMOS 17.5.1.6 build 0.0.25. The operation is identified by the existing readiness plan. The browser cannot pass commands or choose an arbitrary management endpoint. This protocol is unregistered. The pinned production MCP service, independent authorization integration and device-side atomic write implementation remain outstanding. The current lab service can inspect and perform validation-only transactions.

The [orchestrator](lib/rc88-deployment.mjs) checks the release decision before touching a journal, transport or approval. The current release decision always includes PRODUCTION_DISABLED. No deployment can be invoked, even with a complete set of synthetic evidence.

* The [journal](lib/rc88-deployment-journal.mjs) records a unique request, scope, target reservation and dispatch intent before a change. Incomplete operations keep their target reserved across restart. This database is separate from the original rehearsal journal and cannot release any of its holds.
* The [stdio client](lib/rc88-deployment-mcp.mjs) accepts only an already authenticated private stream pair from the controller. It negotiates MCP 2025-11-25, requires a fixed inventory of four tools and rejects mismatched schemas, unexpected messages, malformed UTF-8 and oversized replies. The server name and version are compatibility checks. The host must independently verify the service identity before providing a channel. No browser endpoint can provide that channel.
* The [MCP session](lib/rc88-deployment-session.mjs) binds each request and response to the target, adapter, scope, request ID, session nonce, sequence and management epoch. An inspection requires explicit license verification. A module heading is insufficient.
* A successful sequence checks the baseline, probes service, confirms the unchanged baseline, consumes the deployment approval once and records dispatch intent. It requires confirmation of the change, an exact readback, healthy probes and another exact read. VERIFIED in the internal sequence describes the running state only.
* An ambiguous reply never triggers a second forward write. A settled expected state permits one conditional inverse under the same fence. Recovery requires exact baseline readback, successful service checks and a final baseline comparison. Unexpected drift, an unconfirmed write timeout, lost management control or incomplete restoration stop the sequence. A failed journal update leaves the persisted reservation intact.

## RC.91 rollback rehearsal

The [trial session](lib/pool-trial-session.mjs) connects the rehearsal journal to the private MCP client and priority adapter. The server and client use separate rehearsal identities during initialization. A deployment claim cannot authorize the rehearsal. The service checks the same fixed proposal, inverse and 16 probes. A healthy rehearsal requires both command acknowledgements, six settled reads and successful A, B and A probe groups before the controller and service can both return REHEARSED.

Run `node scripts/rc88-requalify.mjs drill` as an unprivileged Linux or WSL user. It exercises fourteen simulated cases and returns exit 1 because live qualification remains on hold. The only connected implementation uses in-memory streams and simulated devices. This does not register a network listener or connect to a VE. Lost acknowledgements can produce RECOVERED_FAILURE after confirmed restoration. A refused change must read back the original state twice before the restored probe and final inspection. A stuck inverse or a failed restoration probe keeps the simulated target quarantined.

The original journal still requires authenticated disposition, a licensed restoration demonstration and independent management fencing for live re-entry. The drill cannot satisfy those requirements or change either reservation.

## What was tested

Run the following from the repository on Node.js 24.

~~~sh
node --test test/rc88-deployment-mcp.test.mjs test/rc88-deployment.test.mjs test/rc88-deployment-session.test.mjs test/rc88-deployment-journal.test.mjs
~~~

The tests use a simulated target, a scoped mock transport and SQLite. Two additional sequences use a local child process over stdin and stdout to exercise the MCP exchange, including a tool error after a simulated change. The fixture holds its entire device state in memory. They exercise the protocol separately from the release decision. They also check that the production entry point denies an otherwise complete synthetic request. They do not establish appliance execution, persistence across restart, working incident recovery or production eligibility.

## Current live evidence

On 24 December 2026, fresh paired read-only observations of the original VEs agreed with each other. Each license query reported a module heading only. Neither target has a signed incident disposition. The original controller lacks two recovery plans and could not confirm the independent authority or exclusive management control. The isolated guest copies previously reported invalid licenses. See [the recovery evidence](RC88-VM-BACKUP.md).

Before activation, the qualified service must validate the immutable proposal and recovery material, bind a single-use authorization to a deployment purpose and the actual inventory identity, enforce exclusive management and atomic preconditions at the device, and reconcile every response under the same durable controller records. A licensed controlled trial must verify committed rollback, failure handling, persistent configuration and service restoration. Independent qualification is required before connecting the browser request flow. HA, fleet, WAF and other module writes remain outside this first operation.
