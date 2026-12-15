# Security properties and remaining work

## What is implemented

- TLS 1.2/1.3 transport using rustls; normal certificate/hostname verification. The collector/fixtures require a trusted client certificate and registered exact certificate fingerprint role.
- AES-256-GCM encryption for retained cases, proposal, original scoped values, receipts and evidence. Each record uses a random 96-bit nonce and its record name as authenticated additional data.
- A random 256-bit vault key is held on a dedicated anonymous mmap page, locked with mlock and excluded from core dumps. Drop wipes the mapped page before unmapping it. Ciphertext is bounded and cleared on purge.
- Owned decoded/serialized byte buffers use Zeroizing. Parsed Secret values recursively wipe string values on drop. The HTTP request object's captured path/headers/body are explicitly cleaned up.
- Startup rejects enabled host swap and SSLKEYLOGFILE, sets the core limit to zero and disables process dumpability. Key locking failure is fatal; there is no insecure fallback.
- UI metadata/results only, no raw captured payload export; no browser local/session storage or external scripts; no-store responses and restrictive CSP. No request/error payload logging.
- Pinned management IPs and certificate names; no redirects/proxies; tokens supplied through environment variables; no production policy apply endpoint.
- Bounded bodies, records, ciphertext capacity, connections, capture duration and retention duration. Unsupported framing is rejected.
- Ownership-checked production cleanup and sandbox recovery markers. Only one active control operation/session per process.

## What these properties do not guarantee

**This is not an “all memory is always encrypted” or “no sensitive byte can ever reach disk anywhere” guarantee.** HTTP inspection and replay require transient plaintext. TLS libraries, HTTP clients, JSON/XML parsers, cipher schedules, allocators, kernel buffers and temporary copies may retain plaintext or key material outside application-owned zeroized buffers. Zeroize does not retroactively erase prior copies/reallocations. Secret object map keys are not wiped. mlock protects the dedicated vault key page, not every allocation.

This release runs one Rust process, with threads and an application-owned session vault. It does not yet run a separate disposable worker process per session, use confidential-computing memory encryption, or lock every process page. A privileged host, hypervisor, compromised kernel, debugger with sufficient privileges, VM snapshot or hibernation can defeat these protections. Avoid swap/hibernation/snapshots and runtime tracing in the deployment environment. Container checks must reflect the actual host policy; containers are not a guarantee against host-level persistence.

Captured traffic is never deliberately written to files or a database by this controller. Nonsecret configuration, baseline identifiers and recovery markers **are** persisted. TLS certificates/private keys and management tokens must be provisioned securely by the operator. Demo private keys are in anonymous memfd files, not disk files.

Production/sandbox BIG-IP WAF logging, troubleshooting, packet capture, crash collection and policy task behavior are outside the controller's memory boundary. Configure logging and retention on those devices before claiming an end-to-end no-persistence deployment. Imported policy configuration deliberately persists on the sandbox and may include sensitive application configuration. BIG-IP import tasks can retain policy material; this controller does not erase the appliance's task history.

There is no independent penetration test, FIPS validation, dependency vulnerability audit, SSO/RBAC integration, signed-release pipeline or production certification for this package. Bearer authentication is a single-operator lab control, not a complete enterprise identity layer. Do not expose the service publicly.

## Hardening work before production use

A disposable per-session worker process, strict memory/cgroup limits, authenticated enterprise control plane, certificate lifecycle/revocation handling, dependency/release review and actual TMOS integration/load/failure testing remain necessary. Review the iRule in the context of existing HTTP::collect usage and TMM behavior. Validate recovery across reboots/HA failover and concurrent administrative changes. These are limitations, not optional settings silently claimed to be implemented.
