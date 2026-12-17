# Validation for Rust 0.10.0

See the [Studio release checks](../../RELEASE-CHECKS.md) for the current build. The integration test now also exercises the guided controller against distinct HTTPS source and sandbox fixtures. An allow-only sample exercises both passes and produces INCONCLUSIVE. A separate test switch checks recovery when a foreign policy appears. The [readiness tests](../../READINESS.md) also exercise failed preflight, operator thresholds, recovery, foreign ownership and overload cleanup. Real TMOS and VE validation remain open.

## Historical checks for Rust 0.7.1

Test environment: Ubuntu 24.04 x86-64, Rust 1.99.1. No real BIG-IP was available.

`cargo test --locked`: 24 tests passed. Tests include:

- Encrypted roundtrip, absence of literal plaintext in retained ciphertext, tamper detection, record-name binding, purge and atomic capacity failure.
- Capture parsing, invalid framing/route/instrumentation-header rejection, complete template rendering and parameter injection rejection.
- Policy XML name normalization, security-relevant difference detection, and entity/DTD rejection.
- Full HTTPS/mTLS lifecycle: capture, stop, baseline/candidate replay, valid PASS, legitimate-request blocking FAIL, weakened-WAF FAIL, wrong-backend FAIL, missing-coverage INCONCLUSIVE, final purge, cancelled/expired session rejection.
- Missing client certificate, wrong server CA, uncorrelated fixture and unauthenticated UI API rejection.
- Duplicate HTTP length / transfer-encoding rejection.
- Exclusive recovery marker creation.
- Capture capacity overflow requests automatic early stop; the watchdog verifies cleanup.
- Synthetic HTTPS BIG-IP API capture object creation/readback/attachment and cleanup preserving unrelated iRules; refusal to delete foreign-owned objects.
- Synthetic HTTPS BIG-IP API policy export/import/roundtrip/attachment/apply and source revision drift rejection.
- Sequential candidate PATCH/apply/restore over the management HTTPS fixture, and a forced restore failure leaving the marker and purging retained traffic.

`cargo clippy --locked --all-targets -- -D warnings` and `node --check web/app.js` are part of package validation. A release-mode demo smoke test checks the UI/API entry point. These checks do not establish real appliance compatibility or browser layout correctness.

The management fixtures intentionally model supported API response shapes. They do not prove a particular TMOS version returns those shapes, resolves policy dependencies equivalently, allows these role permissions, or processes HTTP::collect/iRule events as assumed. Actual TMOS syntax/event, signature-policy, certificate-profile, performance, HA, failure/recovery and browser visual testing remain outstanding. No measured throughput or production readiness is claimed.

0.7.1 adds exact path/full URI matching, backward compatibility, invalid-filter rejection, safe template encoding, and receiver filter enforcement checks. Release binary smoke verified the new UI controls, setup persistence, rendered preview, and /upload-only demo capture plus cleanup/purge.
