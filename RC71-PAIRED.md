# RC.71 paired HA evidence

The [correlator](lib/ha-paired.mjs) diagnoses one fixed exercise. It never signs, applies changes, approves a run or releases a device hold. Synthetic tests use two ephemeral observers. The historical HA run lacks established-session measurements and cannot qualify through this path.

1. The trusted controller provides the [session context](RC61-HA.md) with a new run ID, a two-member HA plan with probeCount 32, ordered members, a pinned session observer key and a distinct pinned public Ed25519 peerKey. Supply the [TLS settings](RC71.md) for a TLS trial. Scope, pins, time boundaries and identity must come from the controller.
2. Both observers sample the same scheduled intervals on the controller clock. Each session performs 16, 32, 16 and 16 exchanges. The other observer makes one new connection per exchange. Its send time must fall within 100 ms of every established stream's corresponding send. Use unique opaque connection identifiers, each represented by 64 lowercase hexadecimal characters. Response time is capped at 400 ms and gaps at 600 ms.
3. The peer observer retains its own measurements. After checking the signed session evidence it signs compact UTF-8 JSON containing scope from pairedScope(context, sessions), completion time at, and samples. Each sample contains phase, sequence, sent, received, connection, backend, roles and sync. Times are integer milliseconds. Sequences start at one.
4. Call assessPair(context, sessions, observation) with both signed envelopes, each containing payload and lowercase hex signature. The second signature binds the precise session payload and signature. HOLD means missing or inconsistent evidence. CONSISTENT means the reports satisfy local checks. Neither proves that the observers are independently operated or that fencing happened.

| Phase | Roles in plan order | Sync | Backend |
| --- | --- | --- | --- |
| BEFORE | active, standby | in-sync | B |
| LOSS | fenced, active | isolated | B |
| REJOIN | standby, active | in-sync | B |
| RESTORED | standby, active | in-sync | A |

These strict expectations apply to the pool priority trial with an already edited baseline before loss. An unreachable unit alone does not establish fencing. Keep timeouts, failed requests, election delays and transient sync failures in the record. Never shift phase boundaries after sampling. Configuration restoration requires separate evidence.
