# HA continuity qualification

**Current decision — HOLD.** The [RC.52 appliance observations](test/rc52-live.json) show five missed requests out of 32 during the pause, a 9.5-second gap against the 3.1-second heartbeat threshold, and two active reports at rejoin. Both original service hashes and traffic to backend A returned after the inverse. This demonstrates recovery after interruption. The trial measured fresh requests and left established sessions unobserved.

[Historical diagnosis](lib/ha-continuity.mjs) checks the phase sequence, both local fingerprints, common digest, expected backend, roles and final cleanup. [Fleet rehearsal](lib/fleet-rehearsal.mjs) separately requires exact signed fields and confirmed observations. It preserves the recovery path for a lost acknowledgement when the exact post-change state is available.

## Established connections

[The session diagnostic](lib/ha-session.mjs) checks one signed observation envelope. It cannot sign, dispatch, restore, release quarantine or grant approval. Its local regression uses simulated connections only.

The controller supplies the strict HA plan, a fresh run ID, one to sixteen unique connection digests in fixed order, five measured phase boundaries, a pinned Ed25519 observer public key and the current time in milliseconds. The observing client must bind each digest to one open socket for its lifetime. Reconnecting or reusing an address requires a different identity. Avoid logging raw connection details. Never accept the expected connection list, clock, observer key or phase times from the envelope itself.

The observer signs the UTF-8 bytes of compact JSON containing exactly `scope`, `at` and `streams`. Use `sessionScope(context)` for the scope and one ordered stream per enrolled socket. Each observation includes phase, sequence, connection, sent, received and event. Sequence starts at one and continues across all four phases. Use ACK only after receiving the matching application reply on the same connection. Report TIMEOUT, RESET, CLOSED or RECONNECT with a null receive time on failure.

| Phase | Required exchanges per connection |
| --- | ---: |
| BEFORE | 16 |
| LOSS | 32 |
| REJOIN | 16 |
| RESTORED | 16 |

These are local test criteria derived from the RC.52 request schedule. Timestamps use one controller clock. A send and its matching reply must fit inside the same phase, with a reply within 400 ms. Sends must increase and remain within 600 ms of each other, including at phase boundaries. The complete exercise is limited to 60 seconds. The signature must be observed within 30 seconds after completion.

Call `assessSessions(context, {payload, signature})` with the JSON string and lowercase hex signature. HOLD identifies missing, malformed or failed observations. CONSISTENT means only that the submitted streams met the local criteria. It cannot demonstrate independent custody, observer accuracy, fresh request health or actual failover. A real controlled exercise still needs simultaneous role, synchronization, fresh-request and established-connection measurements through loss and rejoin.

Run `node --test test/rc61-ha.test.mjs test/rc61-session.test.mjs test/*fleet*.test.mjs` on Node 24. The fixture tests use ephemeral keys and simulated streams. No signatures have been added to historical observations.
