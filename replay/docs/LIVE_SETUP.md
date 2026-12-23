# Live lab setup

**RC.59 safety notice.** The live change instructions below describe earlier releases. New live setup, capture and device replay are disabled. Inspection and scoped emergency cleanup remain available.

Replay 0.15 also supports [mounted token files](../../ENTERPRISE.md#secret-rotation).

For Studio, complete the network and certificate setup below, then follow [Guided capture and replay](../../GUIDED-REPLAY.md). The standalone ingestion and PATCH screens are separate.

For RC.12.1, configure the [readiness controls](../../READINESS.md) before enabling guided capture. Guided mode reserves the controller for Studio. The standalone setup and manual start instructions below apply with guided mode disabled.

## Prepare one sandbox VE

Use an isolated, licensed BIG-IP VE with the same software version/build and installed signature definitions as production. Match the application profiles and policy dependencies needed for the test. The topology does not have to duplicate production addresses. The replay destination is pinned to the configured sandbox IP and uses the captured Host for TLS name validation.

With guided mode enabled, [wizard setup](../../PROVISIONING.md) can create these objects on an empty VE after you supply the network and certificates. Follow the next paragraph for manual installations.

Provision the sandbox application virtual, HTTP/client TLS profiles, backend pool(s) pointing to this controller's TLS simulator listeners, and Server SSL with a sandbox client identity. Configure client-side mTLS on the sandbox replay virtual to admit only the worker identity. Restrict access with routing/firewall rules. Provision an evidence HSL path through an on-device TLS encryptor to the collector, and attach the rendered `irules/sandbox-evidence.tcl.in` with its `__POOL__` set to that sandbox's local encryptor pool. Enable ASM iRule events on the imported policy and verify that evidence is emitted on your TMOS version; otherwise testing cannot validate blocks.

The sandbox should initially have no policy attached to the target virtual, or the policy recorded by a prior successful ingestion. The controller refuses to overwrite an unmanaged/shared policy. Previously ingested policies are retained on the device, not automatically deleted.

Stateful protections cannot be made equivalent merely by applying a baseline twice. Leave `stateless_reviewed` false until you have confirmed the policy/test scope is request-independent. Matching hashes only cover declared snapshot fields, not the full VE.

## Configure certificates and routing

There are three sensitive transport paths:

1. Production capture HSL goes to an **on-device, private** encryptor virtual. Its Server SSL profile establishes verified TLS/mTLS to the collector. HSL itself is TCP, not TLS.
2. The worker replays HTTPS requests to the sandbox virtual using the worker client certificate.
3. The sandbox connects via mTLS to the backend fixtures and WAF evidence collector using its registered sandbox identity.

The internal production encryptor uses a dedicated VLAN with **no external interfaces**, an existing local-only self IP, and an existing local-only virtual address. The controller verifies these objects before installation. Those initial network objects and certificate/key files are not created/uploaded by the application. The encryptor VIP must be within the private self-IP subnet. Use network rules to prevent unintended access to this internal virtual.

The collector IP must be reachable from the BIG-IP egress path. Permit that real TLS connection through relevant firewalls. No external route to the internal encryptor VIP is needed. The application does not configure external firewalls or cloud networking.

Install the production capture client certificate/key and trusted CA on BIG-IP, then select their object names in the UI. Set collector hostname verification to the certificate's DNS name. No insecure TLS option is exposed. Register SHA-256 hashes of the exact DER client certificates in `certificate_peers`, with roles `capture` and `sandbox`. Example fingerprint command:

```bash
openssl x509 -in capture-client.pem -outform DER | sha256sum
```

The controller's `receiver_tls.client_ca` validates clients, and the exact hashes enforce roles. `ui_tls` is independently configured. The management clients use pinned IPs, configured TLS names and CA files, disable proxies/redirects, and use the API tokens referenced by the config. Restrict production credentials to the operations needed for capture management and policy reads/export; the sandbox identity needs policy import/edit/apply. Device RBAC granularity must be validated for the TMOS release.

## Controller startup and UI

Use `examples/live.config.json`. Configure management endpoints and token environment names locally. They cannot be changed through the UI. Generate and retain a unique 32-character lowercase hexadecimal `owner_id`; it identifies temporary objects for cleanup across restarts.

Set the absolute recovery-marker path under a persistent directory writable by the controller. Use an absolute config path or launch `serve` with a path that resolves to the intended file. Captured traffic is not written there; nonsecret configuration/baseline identifiers and recovery metadata are persistent by design.

Start `serve`, connect to the HTTPS UI, fill exact host/path allowlist and backend pool mappings, review topology, then **Validate & save**. Preview shows fully rendered object definitions and iRule text. Start capture generates fresh session names and deadlines; no template-variable editing is needed for the production capture rule.

## Policy ingestion

Click **Ingest baseline** before creating a live capture session. The controller:

1. Resolves exactly one directly attached policy and requires it active with no pending modifications.
2. Rejects conditional/manual/inherited parent assignments.
3. Compares software version/build and installed signature definitions.
4. Exports bounded inline XML, stores it encrypted in a temporary in-memory vault, and records source revision.
5. Writes a metadata recovery marker before importing a newly named sandbox policy.
6. Re-exports it and compares XML structure/content, normalizing only the policy name and whitespace-only text nodes. Unexplained differences fail closed.
7. Rechecks dependencies and attachments, attaches/applies the new policy and verifies its state.
8. Saves baseline metadata and edit scopes in config, then removes the recovery marker.

Inline export format and task response compatibility are version-dependent. This implementation expects task result `file` and optional `isBase64`. XML is limited to 4 MiB; management responses to 8 MiB. Replay 0.15 requests ASM policy and signature pages from the pinned address using offsets. It rejects missing totals on continued pages, duplicate IDs, inconsistent results and inventories exceeding 256 pages, 64,000 items or 64 MiB. Other resource listings must fit one complete response. It does not install missing signatures or resolve every external policy dependency.

## Capture and test

Read revision hashes in the UI, review the generated proposal, and queue it. Capture traffic for the chosen window, then stop and verify cleanup. Replay cannot begin until the temporary production rule and owned TLS/HSL objects have been removed and verified absent.

The candidate is an allowlisted PATCH to sandbox resources only. The default scope is policy `enforcementMode`. Full baseline cases run before any candidate mutation. A baseline failure prevents the candidate from being applied. Candidate apply/readback is followed by replay; then original scoped fields are restored and verified. Unrecognized concurrent changes halt automatic restoration.

Expected blocks require authenticated WAF block evidence and no backend receipt. A generic 403 is insufficient. Allowed requests require a matching backend receipt and captured response equivalence. Gaps, missing attack cases, unsupported context and missing evidence produce INCONCLUSIVE results.

## Recovery

- Cancel/expiry requests stop replay between bounded operations. Cleanup/restoration may take time because pending device tasks have timeouts. Keys are not destroyed before the restoration attempt.
- Failed production cleanup retains the owned-object plan and retries while the controller is running. After restart, use the API `recover` action (or a new-session preflight) to discover expired objects by owner/session/deadline and clean them. Do not change owner ID or application configuration while leftovers exist.
- A sandbox recovery marker after crash or ambiguous API failure means **manual baseline restoration is required**. Inspect the isolated sandbox, restore its verified baseline/attachments, and only then remove the marker and restart. The lost in-memory undo record cannot be recovered after a process crash.
- Ingestion failure after import begins may leave an imported or partially attached policy. Inspect it using marker metadata. The controller does not blindly overwrite device state during recovery.
- Do not remove markers merely to bypass a blocked test. Production WAF changes are not deployed by this release.

## Optional URI filter

Capture setup offers Off, Exact path (ignore query), and Exact URI (include query). Enter `/upload` or an origin-relative URI such as `/catalog?category=books`. This is an additional literal, case-sensitive constraint on the existing host/path allowlist. The controller rejects a filter whose path is absent from that allowlist. Click Preview, then Validate & save before opening a session. No manual iRule variable editing is needed. Filter values are persistent configuration: avoid sensitive query values.
