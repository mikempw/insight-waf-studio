# RC.8 readiness and emergency recovery

Use Studio 1.0.0-rc.8 with Replay 0.12.0. This release targets lab qualification of one active standalone BIG-IP and a separate active standalone sandbox VE. It blocks clustered configurations, even if they report In Sync. The controller cannot yet prove ownership and propagation of temporary objects across an HA pair. Keep production activation separate.

## Upgrade

1. Finish outstanding captures with the existing controller. Verify source and sandbox cleanup and back up the configuration. Keep the owner ID, config path, sandbox baseline, marker directory and credentials stable.
2. Rebuild both components using the [guided setup](GUIDED-REPLAY.md). Add the top-level `safety` section from the [example](replay/examples/live.config.json) to the private controller configuration. The example deliberately starts without approvals. Restrict configuration writes to lab administrators. Keep one controller process per source and a private persistent marker directory. Never start a second instance against an active session.
3. Use an approved nonsensitive application on a nonproduction source. Rehearse cleanup with the actual capture service account. Confirm that it can create, read back and remove the six temporary objects and update the application rule list while preserving unrelated rules. Record the rehearsal and independently verify network egress isolation. Complete the settings below and restart the controller. Keep the independent Studio and controller opt-ins disabled until lab preparation is complete.
4. Open a connected policy, edit the draft and choose **Test → Capture from BIG-IP → Check readiness**. A policy export task checks the current revision. Readiness also checks local storage using a short-lived marker. No device configuration changes occur during the check. Every check must pass to issue a two-minute review ticket. Changing the selection requires another check.

## Settings under safety

| Field | Set it to |
| --- | --- |
| `max_cpu_pct`, `max_memory_pct` | Whole-number exclusive ceilings from 1 through 95. The example uses 65 and 75. Choose limits based on measured headroom. |
| `peak_rps` | Approved peak requests per second for the whole source virtual. Zero blocks capture. The planner uses the greater of this value and the observed rate. |
| `max_export_mbps` | Approved export budget in decimal Mbps. The conservative admission model requires at least one 256 KiB event per second. |
| `public_routes` | An independent list of privacy-reviewed exact host and path pairs, such as `["shop.example.test\u007c/catalog"]`. These must also be present in the source capture allowlist. Use public, stateless routes with nonsensitive headers, bodies and responses. |
| `source_rules`, `sandbox_rules` | Maps from full rule names to lowercase SHA-256 digests of their exact UTF-8 iControl REST `apiAnonymous` strings. Review the code and dependencies before pinning. Include every attached rule. An empty source map requires no attached rules. For a manual VE, pin the rendered sandbox evidence rule. [Wizard provisioning](PROVISIONING.md) derives this pin and verifies the managed installation on each isolation check. |
| `sandbox_pool`, `sandbox_backend` | Dedicated VE default pool full path and one configured simulator backend. Every member must point at the controller's specific bind IP and that backend's port. Set the production collector IP and port to the controller listener. |
| `client_ssl`, `server_ssl` | Full paths of the VE client-side and server-side TLS profiles. Both require peer certificates and CA configuration. Review key, identity, SNI, certificate chain and network ACLs independently. |
| `cleanup_rehearsed`, `egress_reviewed` | Operator attestations. Set true after testing cleanup permissions and confirming the VE cannot reach application networks. A successful read cannot prove write permissions or firewall isolation. Revoke on credential, role, routing or topology changes. |
| `review_until_epoch` | UTC Unix time in seconds. The approval must have more than 15 minutes remaining and be no more than 30 days away. Set zero to revoke. |

To calculate a rule pin from a trusted local JSON response for a single rule, run the following on the review workstation. This preserves line endings and adds no newline to the hashed bytes.

```sh
node -e "const r=JSON.parse(require('node:fs').readFileSync('rule.json','utf8')); console.log(require('node:crypto').createHash('sha256').update(r.apiAnonymous).digest('hex'))"
```

## What can block a run

| Area | Gate |
| --- | --- |
| Existing iRules | The rule set and hashes must match. Direct HTTP or TCP collect/release and HTTP payload manipulation on the source block capture. Review indirect calls and dynamic Tcl manually. |
| HA and ConfigSync | Check failover state, sync status and device groups on both appliances. Unknown or clustered state blocks the operation. |
| Device load | Use the largest reported per-core system plus user CPU, TMM utilization, host memory percentage and TMM memory percentage. Missing required stats block capture. |
| Policy | Verify the unique direct source association, unmodified state, selected ID and export digest. The VE must be empty or use the controller's recorded baseline. |
| Version parity | Compare software version, build and signature inventories. |
| Source network | Verify the private VLAN, local-only self IP, virtual address and subnet. |
| VE isolation | Check the replay address, virtual, reviewed rules, TLS profiles, simulator-only pool and absence of other LTM controls beyond ASM. |
| Privacy | Apply the exact allowlists and sensitive path exclusions. Skip queries and common credential-bearing headers. Bodies can still contain personal data. |
| Controller | Check disabled swap, locked key allocation and available memory. Require twice the vault size plus 128 MiB of headroom. A visible cgroup v2 memory ceiling also limits the estimate. |
| Capacity | Read consecutive virtual counters about one second apart. The first-request-per-connection capture can use new connections when HTTP request totals are unavailable. The UI labels the counter. |
| Recovery | Probe durable marker storage and inventory owned source objects. Unresolved markers or ownership conflicts prevent a new run. |
| Operator review | Require both time-limited operator attestations. |

The controller repeats checks at start and verifies critical state again before attachment. A change during review can invalidate the ticket. A validated baseline is mandatory before testing the candidate. Unsupported response shapes or API access failures need investigation on the target release.

## Sampling and runtime protection

Sampling supports increments of 0.001%. The example 10 Mbps limit permits four admissions per second. At 10,000 requests per second, a 1% request would exceed this budget. The wizard can recommend 0.04%. Select **Use suggested limits** and check again. The controller reserves a quarter of its vault for replay and 64 KiB for overhead. The application rule uses a shared per-session counter and an expiry. The collector stops a run that exceeds its one-second frame-byte budget. This estimates application traffic, not exact wire usage. In-flight work, TLS overhead and burst timing can change observed bandwidth.

During capture a separate monitor checks source load, HA, review expiry and controller headroom. During replay it checks VE load and isolation. It waits two seconds between probes. Management timeouts can extend detection time. A failed probe requests a stop and purge. The expiry watchdog runs separately. Capture time includes temporary object setup. Pick a window that allows for management latency.

## Stop and recover

- **Stop and verify cleanup** ends capture and keeps eligible cases for comparison. **Emergency stop and purge** requests termination, cleanup and destruction of the capture. An in-flight device task can finish before the stop takes effect. Verify cleanup in the wizard.
- After a refresh, choose **Replay status and recovery** on the first wizard screen. The signed-in operator can monitor or stop an owned job without reimporting the draft.
- The source journal is the sandbox marker path with a `.source` suffix. It contains the scope digest, session ID and deadline. At startup the controller checks identity, standalone status and ownership, then tries to detach and remove the interrupted capture's objects. A scope or ownership mismatch leaves the journal for investigation. Correct the underlying issue before using **Recover source**. Verify the virtual's rule list, temporary objects and audit logs.
- The sandbox marker remains a separate manual recovery boundary. Reconcile the imported policies and restore the verified association before clearing that marker. A restart cannot recover encrypted session data.
- Changes made outside Studio can race with device operations. Use an exclusive change window. Validate failure behavior, load, application latency, expired credentials and actual isolation on your exact TMOS build before considering production use.
