# Insight BIG-IP Studio 1.0 operator guide

For the current connected application, see [Deploy a verified transaction in Studio](STUDIO-DEPLOYMENT.md). The fixed command below remains available for the original 1.0.0 example.

## Choose the right workflow

Use the offline editor for configuration review, modeled TMSH transactions, WAF authoring, configuration differences and inverse generation. An offline pass applies to modeled behavior. A native validation result reports what MCPD accepted on a particular build and baseline. Neither predicts every TMM traffic outcome.

The web app supports optional trusted VE checks and customer Git workflows. Browser simulation approval cannot authorize a live write. Git commits and pull requests cannot authorize one either. The Linux operator package owns the live MCP tools, SSH connection, local approval and private journal. It needs no LLM or external signing server.

## Fixed command scope

The fixed Linux command supports one operation. See [paired controller results](MCP-QUALIFICATION.md) for the connected application’s wider scope. The fixed command changes the running priority of member B from 5 to 15. Use a maintenance window with no other writers. The change moves new requests from A to B. The inverse restores priority 5. It does not save to startup configuration, synchronize an HA group or promise preservation of existing sessions.

```text
modify ltm pool /Common/qa_origin members modify { /Common/qa_backend_b:8443 { priority-group 15 } }
```

The service must already exist. The operator command never creates the lab fixture. It accepts the following paired profile only.

- TMOS 17.5.1.6 build 0.0.25, standalone active, nominal LTM, either ASM + LTM or APM + LTM.
- One IPv4 HTTP virtual server named `/Common/qa_vip` on port 80 using TCP, HTTP, automap and the client VLAN. It selects `/Common/qa_origin` with the HTTP monitor and one minimum active member.
- Nodes `/Common/qa_backend_a` and `/Common/qa_backend_b` on member port 8443, priorities 10 and 5. A GET of `/` through the VIP returns HTTP 200 and the single byte A or B from the active member. Set up the controller's route to that service before review.
- The whole node, pool and virtual export must match a measured profile. Only IPv4 literals and system-assigned VIP times and index values are generalized for compatibility. Extra objects, changed names and unrecognized fields can cause a hold. The live drift check compares the exact state including addresses and timestamps.

Other LTM configurations, other modules, WAF policies, persistence across restart, HA and fleet writes are outside this live scope. Use offline and trusted sandbox validation for those workflows. This is not a general MCPD emulator.

## Install the operator

Use the release's Linux x86-64 operator archive on a trusted Linux or WSL controller with Node.js 24, OpenSSH and a local filesystem. Verify the archive against the published checksums. Preserve the directory layout. Run as a dedicated non-root Linux user. The account must have exclusive access to its journal and enrollment. The enrolled BIG-IP account must have Bash, TMSH and permission to take the root-owned writer lock on the guest. Use the approved SSH agent on that controller. Never put a password or private key in the JSON, a Git repository, a command line or the browser.

Create `~/.insight-studio-live` with mode 0700. Create two owner-only files with mode 0600.

- `target.json` contains exactly three strings. Use the management IPv4 address, service IPv4 address and BIG-IP SSH username. Replace the placeholders below.
- `known_hosts` contains one OpenSSH host key entry for the literal management IPv4 address. Confirm the key from a trusted inventory or console. Unknown or changed host keys stop the connection.

```json
{"management":"<management IPv4>","service":"<VIP IPv4>","user":"<SSH account>"}
```

From the extracted directory, run the following commands. Initialization creates an empty private journal once. It does not connect to the BIG-IP. Review checks the actual target before any deploy command.

```sh
node scripts/studio-live.mjs init
node scripts/studio-live.mjs review
```

Check the returned target, member, service, traffic warning, proposal and inverse. Review requires strict agreement between Rust and WASM, rejection of an incorrect inverse, MCPD validation of the change and combined inverse, stable readback and 16 correct HTTP responses. The receipt expires for deployment in five minutes. It authorizes only this target, boot, baseline, service and edit. The operator gives approval by explicitly accepting the shift. Keep the receipt private for rollback.

```sh
node scripts/studio-live.mjs deploy RECEIPT --accept-priority-shift
node scripts/studio-live.mjs rollback RECEIPT
```

Run rollback when the original priority is needed again. The five-minute deployment window does not expire the rollback reference. Rollback requires the matching post-image, enrollment and boot. Studio rejects stale approvals and concurrently unresolved edits. The guest checks a Studio lock, readiness, active role and the configuration immediately before native transaction submission. This lock cannot exclude out-of-band administrators. Pause other automation for the entire change.

## Understand the result

| Result | Meaning |
| --- | --- |
| REVIEWED | A fresh review passed. No change was submitted. |
| RETAINED | The running change was committed, read back and served 16 correct responses. Save the receipt. |
| RESTORED | A new session verified the inverse, restored the original state and served 16 correct responses. |
| RECOVERED_FAILURE | A post-change probe failed. Studio restored and verified the original state. The process returns an error. |
| HOLD | A prerequisite failed or the final state could not be confirmed. Never assume an ambiguous write succeeded or failed. |

After an interrupted or uncertain operation, stop other writers. Preserve `live.sqlite` and any sidecar files, the target enrollment and the receipt. Inspect the running state, both member priorities and live traffic before any recovery action. Never delete the journal or retry an uncertain change to clear a hold. An interrupted dispatch can require manual recovery. A lost controller, guest power loss, an external concurrent write and a lost journal are outside the automatic recovery guarantee.

## Qualification evidence

See `evidence/live-1.0.json` for the paired cases. Each VE retained the change after its deployment connection closed. A new client verified B. A replay of the old approval was rejected. A new rollback connection restored A. A second trial injected an unavailable health result after observing B and verified automatic recovery to A. The evidence covers one synthetic service on real appliances. Operator enrollment and the direct HTTP client are separately tested. The paired lab used isolated network namespaces and pinned SSH transports.

The repository command `node scripts/release-readiness.mjs` checks the scoped release files and pinned comparison evidence. It never grants target approval. `--general` reports unsupported wider deployment modes and historical incidents. RC.94 measured a successful planned mirrored handoff and an automatic takeover with client timeouts. That automatic HA path remains unavailable.
