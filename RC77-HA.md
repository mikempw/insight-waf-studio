# Concurrent fresh TCP observations

The [collector](lib/ha-fresh-probe.mjs) adds fresh requests alongside [established sessions](lib/ha-session-probe.mjs) for the [paired exercise](RC71-PAIRED.md). This path supports plain TCP only. It performs no HA actions or configuration changes and grants no deployment rights.

## Trusted controller contract

Start `measureFresh({plan,runId,connections,boundaries,connectFresh,telemetry})` from the synchronous onEnroll callback of `measureSessions`. Store its promise and return undefined from the callback. Supply connections and boundaries unchanged from enrollment. Use the same authenticated plan, run ID and controller clock. Pre-enroll the independent public keys outside the collection path.

* connectFresh({signal}) synchronously returns a new connecting Node TCP Socket. Use a single approved numeric address and fixed port with autoSelectFamily disabled. No pooling, retry, prewritten bytes, connection handlers that send data or transparent proxy retries are permitted. The controller must constrain the factory and destination independently. The collector closes admitted sockets, checks that the destination remains fixed, and rejects duplicate socket identities and repeated source and destination tuples within a trial.
* telemetry({signal}) returns or resolves to an object with roles in plan order, sync and at. Time is an integer in milliseconds from Math.floor(performance.timeOrigin + performance.now()). Read the currently authenticated HA state after the request starts. Never derive telemetry from the planned sequence. Cancellation should interrupt outstanding operations. Callbacks must avoid blocking the event loop.
* The dedicated backend reads a line containing studio-fresh, the decimal sequence and a random 32-character lowercase hexadecimal challenge separated by single spaces. It echoes that line with a space and its own A or B identity appended before LF, then closes. An isolated, independently verified data path is required. The challenge binds the reply to the request and does not authenticate a backend.

One attempt is scheduled for each of 80 slots in four phases. Connecting and sending must finish within 100 ms of the slot. The request, response including EOF and telemetry must finish within 400 ms of the slot and before phase end. A failed attempt stops collection and records the failed sequence. No partial set can be bound. A completed set can include adverse role and routing readings.

After the independent established-session observer signs its evidence, use `bindFresh(context,sessions,result)` with the current controller time. Have the independent peer review and sign the compact JSON object returned. Always run `assessPair(context,sessions,observation)` on both signed reports. Only this final check compares the actual sample skew, routing, HA roles and synchronization. COLLECTED describes capture completion alone.

## Local evidence

Run `node --test test/rc77-ha-fresh.test.mjs` with Node 24. The tests use real loopback TCP sockets, ephemeral signing keys, simulated telemetry and scripted backend identities. The healthy pair is consistent. Losing the 17th request halts collection without a retry. A dual-active sample produces an unexpected_roles hold. Additional cases reject stale telemetry, callback timeout, expired schedules and reused sockets. No appliance failover, session mirroring, independent operator custody or production safety is established by these tests.
