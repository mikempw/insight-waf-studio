# Install RC.14.1 with Helm

This chart installs one Studio writer and optionally one Replay controller. Use Kubernetes 1.29+ or compatible K3s, Helm 3, private image storage, a CNI enforcing NetworkPolicy, DNS and persistent storage with SQLite-compatible filesystem locking and directory sync. The default is ReadWriteOncePod on compatible CSI storage. For a lab using a single-node local provisioner select ReadWriteOnce after verifying placement and backups. Keep one replica and the Recreate strategy.

## Inactive updates and history

Set **studio.allowInactiveUpdate=true** only for a dedicated lab with approved management destinations. This permits administrator checkpoints and replacement of existing inactive policies, independently of creation and fleet staging. Keep the audit secret and Studio volume together across upgrades and backups. See the [RC.14 guide](../../RC14.md) for qualification and storage limits.

## Inactive creation

Set `studio.allowInactiveCreate` to true to allow the [new policy workflow](../../RC13.md) on approved, connected lab devices. Use `studio.managementInventory` or enterprise mode and restrict `network.managementCIDRs` to the lab. This grants a separate write capability even without a fleet staging inventory. Keep **studio.requireSandboxPass=true** to enforce sandbox evidence for fleet staging. As of RC.13.1, inactive creation works without a controller or virtual server. Leave direct creation disabled if all writes require replay evidence.

## First installation

From the repository root build the image for your Linux nodes. Replace the example registry with a private registry accessible to the cluster. Supply imagePullSecrets if necessary. Use a fresh namespace for this example.

```sh
export IMAGE=registry.example.test/insight-waf-studio
docker build -t "$IMAGE:1.0.0-rc.14.1" .
docker push "$IMAGE:1.0.0-rc.14.1"
kubectl create namespace insight
umask 077
mkdir -p private/rc12
openssl rand -hex 32 >private/rc12/operator.token
openssl rand -hex 32 >private/rc12/audit.key
kubectl create secret generic studio-runtime -n insight \
  --from-file=private/rc12/operator.token --from-file=private/rc12/audit.key
helm upgrade --install lab ./charts/insight-waf-studio -n insight \
  --set image.repository="$IMAGE" --wait
kubectl port-forward -n insight service/lab-waf 8080:8080
```

Never regenerate credentials or audit keys on an upgrade. Open [Studio](http://localhost:8080). Sign in with the operator token to use **Live traffic replay setup**. The default chart exposes Studio via ClusterIP with ingress denied by policy. Replay, staging, NVD sync and device egress start disabled. Synthetic Rust testing still requires swap disabled and available locked memory.

## Configure shared access

Set `studio.enterprise` to true and mount the approved `auth.json`, `management.json`, existing `audit.key` and required user or proxy secrets through `studio.secret` at `/run/studio`. Follow [enterprise setup](../../ENTERPRISE.md). Set `network.managementCIDRs` to explicit IPv4 /32 entries for approved devices. Use an internal HTTPS ingress with the exact configured origin, TLS secret, ingress class and dedicated trusted controller namespace. Require authentication and strip client identity headers at the gateway. Verify network policy enforcement, forwarded Host, origin, uploads and timeouts at the ingress. Proxy mode requires trusted identity injection. Never expose lab mode through an ingress.

Real staging requires `studio.stagingInventory`, a mounted `devices.json` and separate target credentials. Writes require `studio.allowStage`. The chart requires a reviewed sandbox PASS by default for real staging. See [staging checks](../../RC12.md). For automatic NVD updates enable `studio.nvdSync` and explicitly allow the approved IPv4 /32 addresses under `network.nvdCIDRs`. If addresses cannot be pinned reliably, keep sync disabled and import NVD files.

For the experimental RC.14 manual-sync pair, add the standby management /32 to network.managementCIDRs and a separate read-only peer.token to the Replay runtime Secret. Include both device CA chains in the configured trust file. The bootstrap and working volume must agree on the pair registration. The controller never performs ConfigSync.

For exact version and build checks, mount the reviewed schema manifest and local schema files using studio.schemaSecret. See the [RC.12 lab guide](../../RC12.md).

## Choose the controller

Both modes require `replay.token` and `replay-ca.pem` in the Studio Secret. Keep separate credentials for Studio, Replay and both devices. Set the explicit operation flags only after reviewing the lab. Set `replay.allowProvisioning` back to false when provisioning is complete.

**External mode** uses an existing controller with a stable private address. Supply a trusted HTTPS origin at port 8443 and the approved controller /32. Maintain your original configuration, baseline and recovery markers.

```yaml
replay:
  mode: external
  externalOrigin: https://replay.lab.example:8443
  allowGuided: true
network:
  managementCIDRs: [192.0.2.11/32]
  externalControllerCIDRs: [192.0.2.10/32]
```

**Managed mode** starts a separate controller pod. It supports a fresh registration generated with **Live traffic replay setup → Kubernetes**. Prepare the following before installation.

1. Label a dedicated Linux node pool `insight-replay=true`. Confirm swap is disabled, key memory can be locked and the runtime permits process dump protection. Avoid node maintenance during capture. Termination signals request cancellation and cleanup with a 180-second pod grace period. A forced exit can still require recovery.
2. For release `lab` and namespace `insight`, issue the API certificate for `lab-waf-replay.insight.svc`. Keep port 8443 internal to Studio. The controller listens on the pod interfaces. Set the advertised address (`bind_ip`) to a stable private address routed to the **lab-waf-replay-data** ClusterIP Service, ports 6514 and 9444. Use private L4 routing with TLS passthrough. The chart does not assign an external VIP or configure NAT. Set `worker_ip` to the fixed egress address the VE sees. Both addresses can be equal when routing permits.
3. Create `replay-runtime` from the controller-only files listed below, mounted at `/run/certs`. Place the generated configuration in `replay-bootstrap` under `live.config.json`. Avoid adding credentials to values or the bootstrap file. Studio must receive only its own required files.
4. Configure `network.applianceCIDRs` for allowed traffic sources as seen by the CNI. Include the VE and source self IPs or dedicated translated addresses. Configure `network.managementCIDRs` for the two management IPs and `network.replayVIPCIDRs` for the isolated sandbox VIP. Verify the source addresses, service routing, return paths, mTLS and network isolation before any capture.

| Replay Secret keys | Purpose |
| --- | --- |
| replay.token, source.token, sandbox.token | Operator and device credentials |
| ui.pem, ui.key | Controller API certificate chain and key |
| receiver.pem, receiver.key, client-ca.pem | Collector and simulator identity and client trust |
| ca.pem, worker.pem, worker.key | Management and VIP trust bundle and replay worker identity |

```yaml
replay:
  mode: managed
  allowProvisioning: true
  allowGuided: true
network:
  managementCIDRs: [192.0.2.11/32, 192.0.2.21/32]
  applianceCIDRs: [192.0.2.13/32, 192.0.2.23/32]
  replayVIPCIDRs: [192.0.2.22/32]
```

Store the selected profile in a private values file. Update the Studio runtime Secret to include its Replay credentials. For a new managed registration use the following commands after preparing the files.

```sh
kubectl create secret generic replay-runtime -n insight --from-file=private/replay-runtime/
kubectl create secret generic replay-bootstrap -n insight --from-file=private/live.config.json
helm upgrade --install lab ./charts/insight-waf-studio -n insight \
  --set image.repository="$IMAGE" -f private/values.yaml --wait
```

## Lifecycle and verification

The init container seeds a fresh Replay volume once. It preserves the writable config, ingestion baseline, journal and owner across restarts. Changing the bootstrap Secret will not replace the working config. Retain the Secret for subsequent starts. RC.14 stops initialization if the owner, controller or worker IP, management IPs, VE VIP or virtual server identifiers in that Secret disagree with the volume. Verify that the Secret and PVC belong together. Reconcile any approved routing changes offline on both copies before starting. For changes, quiesce jobs, verify cleanup, stop the controller, back up both volumes and update the working configuration while preserving ownership and recovery state. Never start a second controller on the same source.

Optionally set the top-level value `protectDisruptions: true` to give Studio and each chart-managed Replay controller separate PodDisruptionBudgets. Each requires one available pod and can block a voluntary node drain. Plan a maintenance window, stop jobs, verify restoration and purge, back up the volumes, temporarily disable the budgets for planned eviction, then restore them after checking readiness. These single replicas still have downtime during upgrades and node failures.

PVCs have a retain annotation. To reuse existing volumes, set each `storage.existingClaim` explicitly. Validate actual storage reclaim settings and test restoration. Helm rollback alone cannot restore appliance state or volume contents. Monitor Studio `/healthz` with Host `localhost:8080`. The pod checks `/readyz` separately so a degraded audit store does not remove the emergency path. The controller TCP probe checks startup only. Use Studio for authenticated readiness.

Run `bash test/chart.sh` from the repository with Helm and kubeconform. Four rendered profiles passed strict Kubernetes 1.31 schema checks locally. Live cluster admission, storage, network enforcement, credentials, HA, image distribution and BIG-IP compatibility still require lab validation.
