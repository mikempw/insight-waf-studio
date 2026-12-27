# Deploy a verified transaction in Studio

Use the connected Linux or WSL controller for live review. The offline file and the evaluation container remain simulation environments. The original 1.0.0 release archive contains only the fixed priority command. Build the updated controller from this checkout.

## Enroll one standalone BIG-IP

Use Node 24 on Linux x86-64, OpenSSH and a private Linux filesystem. The current transaction adapter checks TMOS 17.5.1.6 build 0.0.25, active standalone state and provisioned LTM. Reserve a maintenance window without competing administrators or automation. The appliance lock coordinates Studio clients only.

1. Build and install the [pinned Rust CLI](README.md#build-and-verification) from this checkout. Package it with `bash scripts/package-operator.sh /path/to/new-operator.tar.gz` from the repository. Extract into a new directory. In `Studio-Operator-1.0`, run `npm ci --omit=dev --ignore-scripts --no-audit --no-fund`. Keep the controller account and its home private. Use an approved SSH agent with a key for an account authorized for Bash, TMSH and the root-owned guest lock.
2. Follow [operator enrollment](OPERATOR-1.0.md#install-the-operator) for `target.json`, `known_hosts` and one-time `node scripts/studio-live.mjs init`. An existing enrollment uses the same journal. Do not replace a missing or damaged journal. The management address and service address must be different. The browser cannot supply them to the execution service.
3. Add `~/.insight-studio-live/plan-service.json` with mode 0600. Define the expected SHA-256 of a known good HTTP response body before and after the plan. Use the same digest for both when service should remain unchanged. Use the approved response from the affected service. Never use a generic health page unrelated to the change.

```json
{"before":"<64 lowercase hex digits>","after":"<64 lowercase hex digits>"}
```

The operator makes 16 independent GET requests to the enrolled service IPv4 address on port 80, path `/`. Each response must be HTTP 200, complete, nonempty, at most 1 MiB and match the corresponding digest. This probe works for a stable HTTP response. It does not establish TLS handshake behavior, DNS correctness, WAF enforcement or long-lived connection continuity.

4. Use a separate Studio operator token file with at least 32 random non-whitespace characters and mode 0600. Keep the token, SSH agent and data outside the source tree. From the controller directory start the authenticated application.

```sh
umask 077
export STUDIO_DATA="$HOME/.insight-studio-live/studio"
export TOKEN_FILE="$HOME/.insight-studio-live/operator.token"
export STUDIO_LIVE_PLANS=yes BIND=127.0.0.1 PORT=8090
node server.mjs
```

Use [Studio on the controller](http://127.0.0.1:8090/) and sign in. Only an authenticated local administrator session can call the deployment tools. Named administrators can also use the existing enterprise authentication setup. Live controls are opt-in. Never expose this process on a public interface. A Studio operator token is separate from BIG-IP credentials.

## Review, deploy and recover

- Start **Configure a BIG-IP**, enter the change and choose **Verify offline**. A file-free check can use **Check on enrolled BIG-IP** immediately. This reads the real inventory and replaces local assumptions. For a file-based check, proceed through rollback to approval. Advanced plans must select **Single device** and name the enrolled management address. A raw transaction with a generated inverse can request the same review from Change verification.
- Studio compiles the proposal again, checks strict native Rust and WASM results for both generated and explicit rollback, rejects blocking decisions and validates the exact forward and combined transaction with MCPD. It binds the original device and boot, hashes of running configuration and inventory, operator, service policy, proposal and rollback. The real baseline stays on the controller. A sample, browser success flag, replay record, Git approval or validation-only result cannot authorize deployment.
- Check the enrolled addresses, commands, inverse and risk warnings. **Approve and deploy** authorizes the reviewed running change once, within five minutes. Studio repeats target verification, stages the transaction, checks the running state immediately before submit, checks readback and the inverse, and tests the service. A failed readback or probe triggers rollback of a known stable post-image. Startup configuration is unchanged.
- Use **Roll back** on the result or reopen **Configure a BIG-IP** and choose **Check deployment status**. Later changes must start from the exact last retained state. Undo them newest first. Keep the original enrollment and service policy for recovery. Rollback receipts do not expire with the review window.
- If a disconnect, unexpected device change or uncertain submission leaves a pending journal entry, inspect the actual state and controller history before any further write. Never replay an uncertain transaction, remove the journal or start a second history. A successful rollback requires matching configuration and service checks.

## What can be checked

The transaction tool accepts up to 32 typed edits and one edit per object. It supports the editor grammar for LTM nodes, pools, virtual servers, pool monitor and default pool changes, node limits, TLS profiles and references, VLANs, self IPs, route domains and routes. It also accepts individual member priority updates with supplied object paths, ports and values. Every operation still needs a representable inverse, applicable health probe, strict coverage and a clean target validation. A supported form can be refused for a particular dependency graph, implicit default, incompatible inverse or unmodeled property. A fixed-tag VLAN requiring separate recovery remains blocked.

Arbitrary shell text, unsupported raw TMSH, declaration merges, WAF policy publication, module provisioning, Git-gated releases, persistent saves, HA, canary and fleet execution remain outside this operator. Use a dedicated adapter and relevant service checks before enabling these. No recorded lab run authorizes another device or proves all configurations in a task family.

## Evidence and operating limits

The browser session requests a local MCP tool through Studio's authenticated API. A review sends a candidate only. Deploy and rollback carry a receipt only. The enrolled operator owns SSH, validation, commit, the SQLite journal and the service probe. The checks in `scripts/release-readiness.mjs` distinguish the original fixed command from `studioTransactions`. Installation checks do not inspect a customer target.

[Paired lab observations](evidence/live-plans.json) distinguish the original exercise from the follow-up after adding profile-list recovery. The two module mixes are ASM with LTM and APM with LTM. Their presence does not qualify ASM or APM changes. The tests use the operator transaction service in an isolated lab with a dedicated HTTP client. The Chrome test uses real WASM and authenticated sessions with simulated operator responses.

- The first exercise creates a node and pool together, reads the retained state from a new journal handle, rejects receipt reuse and rolls back. It repeats the transaction with an injected service failure. An independent priority transaction moves the HTTP response from A to B and restores A.
- The follow-up validates the TLS attachment and exact original profile list in discarded transactions. It then creates a node, pool and virtual server together and verifies readback and rollback. HTTP checks exercise the existing lab service. No backend response or TLS handshake on the new listener is claimed.
- The [local tests](test/verified-plan.test.mjs) exercise all 17 modeled wizard task forms with populated synthetic baselines, the additional priority grammar, unsupported controls, and reverse-order receipt handling. These tests do not turn an untested object or feature into an appliance observation.

After a partial or uncertain transaction, a failed restoration, or an unexpected state change, the operator leaves the target on hold. Check the enrolled controller's journal and compare the actual running configuration to the reviewed plan. Never clear a hold by deleting files. A maintenance window is required because an unrelated writer or a monitor state transition can invalidate a readback.
