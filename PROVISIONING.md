# Set up a sandbox VE in Studio RC.13.1

Use **Start → Set up sandbox VE** before you import a policy, or **Test → Capture from BIG-IP → Sandbox setup** with a connected JSON draft. Both open the same setup window and preserve the draft. Studio 1.0.0-rc.13.1 requires Replay 0.15.0 for this workflow.

The wizard configures an existing licensed BIG-IP Virtual Edition. The lab administrator supplies the VM, network, certificates and controller registration once. The replay configuration stays on the VE between tests. Setup reads the source, writes only to the registered VE and never starts traffic capture. Use an isolated evaluation lab until you have qualified your TMOS release.

## 1. Prepare the lab

- Use a dedicated active standalone VE with ASM provisioned and the same software build and signatures as the selected active source. Reserve it for one controller. The initial VE must have no virtual servers. Studio refuses to adopt or replace a manually built lab. Existing RC.5 labs can leave provisioning disabled and keep their manual pins.
- Create the replay VLAN and an isolated internal VLAN without interfaces. Give the latter a local-only self IP, for example `198.18.255.1/29`. Reserve an unused host in that subnet for the evidence encryptor. Keep the replay VIP separate from the management IPs, source VIP, controller address and evidence address. Use IPv4 and the Common partition.
- Restrict replay ingress to the controller worker. Deny egress to application networks. Allow the VE data plane to reach only the designated simulator and evidence collector. Check routing, self IPs and automap independently. The controller must reach both management endpoints over trusted HTTPS. Use separate accounts. Limit VE write access to the designated lab. For capture permissions on the source, follow [readiness and recovery](READINESS.md).
- Install the six TLS file objects listed below. Use a dedicated worker CA, a VIP certificate covering the tested host and a dedicated sandbox client identity registered with the controller as a sandbox peer. Validate the chains, key pairs, expiry and identity fingerprints independently. Confirm both controller listeners use the certificate for the configured controller TLS name.

## 2. Register the VE once

Start from the [live configuration example](replay/examples/live.config.json) in a private persistent directory. Follow [guided setup](GUIDED-REPLAY.md) for the source, TLS trust, operator tokens, service accounts, controller host and safety approvals. Never commit the private configuration. Rebuild both services. Keep a unique stable 32-character lowercase hexadecimal `production.owner_id` for this controller.

| Setting | What to enter |
| --- | --- |
| `sandbox.management` | The VE management IP, port, trusted TLS name, CA path and token environment variable |
| `sandbox.target` | The reserved replay VIP and port, application TLS name, trusted CA and worker certificate and key paths |
| `sandbox.provisioning.hostname` | Exact local device hostname reported by the VE |
| `replay_vlan`, `internal_vlan`, `internal_self` under provisioning | Existing full paths such as `/Common/replay` |
| `internal_ip`, `internal_port` | Reserved evidence VIP and TCP port on the isolated VLAN |
| `worker_ca`, `vip_cert`, `vip_key` | Full VE object paths for the client SSL profile |
| `controller_ca`, `sandbox_cert`, `sandbox_key`, `controller_tls_name` | Full VE object paths and the DNS name the VE must verify on the controller |
| `ingestion.sandbox_virtual`, `safety.sandbox_pool`, `safety.client_ssl`, `safety.server_ssl` | Unique new full paths in /Common |
| `safety.sandbox_backend` | One configured simulator backend. The production collector address and port must match the controller bind IP and collector port. |

After reviewing the isolation, stateless scope and source cleanup rehearsal, configure the [safety approvals](READINESS.md). Set `guided_replay`, `production.topology_reviewed`, `sandbox.stateless_reviewed` and `sandbox.provisioning.enabled` to true. Managed setup derives the sandbox rule pin from the bundled [evidence template](replay/irules/sandbox-evidence.tcl.in) and the installation record. Leave `safety.sandbox_rules` empty in this mode. Source rule pins are still mandatory for any attached source rules.

Restart the separate controller with its private configuration. From the repository root on the Studio host, with the trusted controller origin and token files configured, run

```sh
export ALLOW_VE_PROVISIONING=yes
export ALLOW_GUIDED_REPLAY=yes
docker compose -f compose.yaml -f compose.sandbox.yaml up -d --build
```

Keep any existing restricted management overlay before the sandbox overlay. To close the Studio setup window to new operations after verification, recreate Studio with `ALLOW_VE_PROVISIONING=no`. Keep controller provisioning enabled so managed checks continue at replay time. Protect direct controller access separately.

For new labs the example enables [violation name comparisons](RC7.md#optional-violation-names). Preserve the existing setting, including its absence, when upgrading a managed lab. A changed evidence rule invalidates the stored installation digest.

## 3. Review and create

1. Sign in to Studio and open **Set up sandbox VE**. Check the VE hostname, VIP and simulator. Expand **Objects to create**. A blocked preview issues no approval.
2. Review all 12 objects. The plan contains two virtual addresses, two nodes, three pools, two SSL profiles, a private TLS encryptor virtual, the evidence iRule and the replay virtual. The worker source is limited to the controller IP. The replay pool points to the selected simulator. The evidence pools route through the private encryptor to the collector.
3. Type the VE hostname exactly and select **Create sandbox** within two minutes. The controller rechecks the plan and creates each object only if absent. You can close the window and check back. A queued request alone proves nothing about completion.
4. Wait for **Sandbox verified**. Checking an intact installation again performs no device writes. Verification covers configuration readback. Independently verify the TLS handshakes, egress restrictions and ASM event delivery on your build. Ensure both policies have ASM iRule events enabled.
5. Return to the wizard, connect to the source, import the JSON policy and edit the draft. Choose **Test → Capture from BIG-IP → Check readiness**. Capture approval, policy ingestion, sequential replay and baseline restoration stay separate. Follow the [comparison workflow](GUIDED-REPLAY.md#run-a-comparison).

## Interrupted setup or drift

Keep the private `.ve` file next to `sandbox.recovery_marker` across controller upgrades and restarts. It holds a random installation ID, configuration digest and readiness state. It contains no keys or captured traffic. The source journal and baseline restoration marker serve different purposes.

On failure the controller attempts reverse-order cleanup of the incomplete installation. It checks ownership and expected settings before each deletion. If interrupted, reopen setup and review **Remove incomplete objects**. Confirm the hostname to clean up and then preview again. A normal wizard retry never tears down a verified installation.

If a name, destination, owner, association or configuration conflicts, stop and reconcile the controller record and VE inventory with the lab administrator. Preserve the record for investigation. A lost record, partial readback or an unsupported TMOS response can require manual reconciliation. After a timeout, inspect status before retrying. Never run concurrent administrators or controllers against this VE.
