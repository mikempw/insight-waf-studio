# Control API

Same HTTPS origin as the UI. Every `/api/` route requires `Authorization: Bearer <operator token>`. POST requests require `Content-Type: application/json`. Control actions return 202 when queued; poll `/api/status`. A 202 is not a completed device operation. Error responses intentionally omit upstream body text.

| Method/path | Body / behavior |
|---|---|
| GET `/api/status` | Operation metadata, session counts/state, verdict, recovery flag |
| GET `/api/setup` | Current nonsecret production capture config; management token environment name only |
| GET `/api/snapshots` | Current hashes of declared scoped sandbox fields; rejected during an operation |
| POST `/api/ve-preview` | Empty JSON object. Returns 200 with a blocked, create, recover or ready view for the registered VE. Only create and recover are actionable. |
| POST `/api/ve-apply` | Send the reviewed state, single-use fingerprint and exact hostname as confirm within two minutes. Poll status and repeat preview to verify. See [VE setup](../../PROVISIONING.md). |
| POST `/api/preview` | Full production capture config; returns rendered temporary plan without device writes |
| POST `/api/setup` | Reviewed production capture config; preserves pinned management and owner ID; validates and atomically saves |
| POST `/api/ingest` | `{}`; imports policy into the configured sandbox virtual |
| POST `/api/create` | `{"capture_seconds":300,"ttl_seconds":900,"proposal":{...}}` |
| POST `/api/start` | `{}`; installs temporary capture objects |
| POST `/api/seed` | `{}`; demo only, sends three synthetic cases over mTLS |
| POST `/api/stop` | `{}`; removes and verifies production capture objects |
| POST `/api/test` | `{}` or `{"proposal":{...}}`; run baseline, candidate, restore |
| POST `/api/finalize` | Same as test; purges retained data/detailed results after test/restoration attempt |
| POST `/api/cancel` | `{}`; sets cancellation immediately; watchdog purges after cleanup/restoration |
| POST `/api/recover` | `{}`; discovers/cleans expired owned production objects, not sandbox policy recovery |

Session states: proposed → setting_up → capturing → stopping → ready → testing → ready/purged. Cleanup failure produces cleanup_required. Recovery markers are independent from session state; a purged session can still have a blocked sandbox requiring manual restoration.

Replay 0.11 reports fixed comparison signal names per lane. The optional sandbox event field 'violations' contains a comma-separated list of up to four unique catalog names or an empty string for a confirmed empty list. Unknown, incomplete or absent lists map to null. Status returns recognized names as arrays. See [RC.7](../../RC7.md#optional-violation-names).

Collector uses newline-delimited JSON v3 over mTLS, not HTTP. The supplied capture template emits `event`, `session`, raw request/header/body encodings and observed decision/response metadata. WAF evidence uses `session`, `run`, `case_id`, `lane`, `decision`, `support_b64`. No caller can access a fixture without the active session/run/phase/case and secret receipt key.
