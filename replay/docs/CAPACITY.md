# Capture capacity and production load

A 60-second window at 10,000 requests/second contains 600,000 requests. This release does not attempt to retain or replay all of them.

| Bound | Current behavior |
|---|---|
| Capture duration | Maximum 600 seconds; can end earlier on capacity |
| Sampling | Default 1%, configurable integer 1–100% |
| iRule rate cap | 20 selected requests/second per TMM; not a global appliance limit |
| Connection selection | First eligible request only per client TCP connection |
| Case cap | 2,000 |
| Encrypted vault | Default 16 MiB, configurable 64 KiB–64 MiB in startup config |
| Capture memory budget | 75% of vault capacity, including existing vault overhead; reserve 25% for receipts/evidence/undo |
| Body limit | 64 KiB each for request and response |
| Collector concurrency | 32 connections per listener, bounded 240,000-byte frames |
| Replay rate | Sequential functional replay, not timed production-rate replay |

At 1% selection, 600,000 requests could select approximately 6,000 before the first-request-per-connection and per-TMM limits. The 2,000-case or memory cap will likely end capture first. Sampling is not stratified by endpoint; rare business flows may be absent. Required route tags and expected-block cases help detect known coverage gaps but cannot prove all meaningful traffic was represented.

Example bandwidth: 600,000 exchanges averaging a combined 8 KiB request/response payload total about 4.9 GB raw. Base64 raises this to approximately 6.6 GB before JSON, headers and TLS/TCP overhead: about 875 Mbps averaged over 60 seconds. The sampled export is smaller, but the production iRule still performs eligibility checks, and selected body collection can add CPU/buffering/latency. No measured safe production throughput is claimed.

When a record would exceed the capture memory budget, or the 2,000th case is accepted, capture admission closes and a stop reason is recorded. The watchdog requests production detach/cleanup and verifies it. The window may therefore last less than the configured duration. Export may continue briefly until the device processes cleanup; if management connectivity fails, the iRule's original deadline remains the device-side expiry guard. Retained memory remains bounded in the meantime. A capacity gap prevents PASS; the result is INCONCLUSIVE unless an independently observed regression produces FAIL.

The vault cap is not a total process RAM limit. TLS/parser/transient buffers, connection workers, policy import and the runtime consume additional memory. Use externally enforced process/container resource limits with enough headroom, and validate them in a lab. No spill-to-disk fallback exists. HSL has no application-level acknowledgement/retransmission protocol here, so the collector cannot count all device-side export losses; observed gap counts are a lower bound.

For high-throughput deployments, choose a lower-risk exact-route scope and small sampling rate, establish a measured capture budget per application/TMM, and validate BIG-IP impact first. Sub-1% adaptive sampling, a global on-device bandwidth budget, statistically balanced route sampling and production-rate load replay are not implemented in this build.
