#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
chart=charts/insight-waf-studio
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
helm lint --strict "$chart"
helm package "$chart" --destination "$dir"
render(){
  local name=$1
  shift
  helm template lab "$dir"/*.tgz --namespace insight --kube-version 1.31.0 "$@" >"$dir/$name.yaml"
}
render basic
render inactive --set studio.allowInactiveUpdate=true --set studio.managementInventory=true --set studio.allowInactiveCreate=true \
  --set 'network.managementCIDRs[0]=192.0.2.11/32'
grep -q 'ALLOW_INACTIVE_UPDATE, value: "yes"' "$dir/inactive.yaml"
grep -q 'ALLOW_INACTIVE_UPDATE, value: "no"' "$dir/basic.yaml"
grep -q 'ALLOW_INACTIVE_CREATE, value: "yes"' "$dir/inactive.yaml"
grep -q 'REQUIRE_SANDBOX_PASS, value: "yes"' "$dir/inactive.yaml"
if grep -q 'REPLAY_CONTROLLER' "$dir/inactive.yaml"; then exit 1; fi
if helm template lab "$chart" --set studio.stagingInventory=true --set studio.allowStage=true \
    --set 'network.managementCIDRs[0]=192.0.2.11/32' >/dev/null 2>&1; then
  echo 'Unexpectedly allowed fleet staging without required replay' >&2; exit 1
fi
render external --set replay.mode=external --set replay.externalOrigin=https://replay.lab.example:8443 \
  --set 'network.externalControllerCIDRs[0]=192.0.2.10/32'
render managed --set studio.auditAnchorSecret=escrow-audit-head --set studio.schemaSecret=policy-schemas --set protectDisruptions=true --set replay.mode=managed --set replay.allowProvisioning=true --set replay.allowGuided=true \
  --set 'network.managementCIDRs[0]=192.0.2.11/32,network.managementCIDRs[1]=192.0.2.21/32' \
  --set 'network.applianceCIDRs[0]=192.0.2.15/32,network.replayVIPCIDRs[0]=192.0.2.22/32' \
  --set studio.enterprise=true --set studio.stagingInventory=true --set studio.allowStage=true --set studio.allowInactiveCreate=true \
  --set ingress.enabled=true --set ingress.host=studio.example.test --set ingress.className=internal \
  --set ingress.controllerNamespace=ingress --set ingress.tlsSecret=studio-tls
render nvd --set studio.nvdSync=true --set 'network.nvdCIDRs[0]=192.0.2.55/32'
for invalid in protectDisruptions=invalid studio.allowInactiveUpdate=true studio.allowInactiveCreate=true replay.mode=managed replay.mode=external ingress.enabled=true studio.nvdSync=true studio.allowStage=true \
   replay.allowGuided=true 'network.managementCIDRs[0]=0.0.0.0/0' studio.storage.accessMode=ReadWriteMany; do
  if helm template lab "$chart" --set "$invalid" >/dev/null 2>&1; then
    echo "Unexpectedly accepted $invalid" >&2; exit 1
  fi
done
test "$(grep -c '^kind: Deployment' "$dir/managed.yaml")" = 2
test "$(grep -c '^kind: Deployment' "$dir/basic.yaml")" = 1
test "$(grep -c '^kind: PodDisruptionBudget' "$dir/managed.yaml")" = 2
if grep -q '^kind: PodDisruptionBudget' "$dir/basic.yaml"; then exit 1; fi
grep -q 'https://lab-waf-replay.insight.svc:8443' "$dir/managed.yaml"
grep -q 'POLICY_SCHEMA_FILE' "$dir/managed.yaml"
grep -q 'INSIGHT_PEER_TOKEN_FILE' "$dir/managed.yaml"
grep -q 'ALLOW_INACTIVE_CREATE, value: "yes"' "$dir/managed.yaml"
grep -q 'ALLOW_INACTIVE_CREATE, value: "no"' "$dir/basic.yaml"
grep -q 'REQUIRE_SANDBOX_PASS, value: "yes"' "$dir/managed.yaml"
grep -q 'ALLOW_NVD_SYNC, value: "no"' "$dir/basic.yaml"
grep -q 'ALLOW_NVD_SYNC, value: "yes"' "$dir/nvd.yaml"
grep -q 'AUDIT_ANCHOR_FILE' "$dir/managed.yaml"
if grep -q 'AUDIT_ANCHOR_FILE' "$dir/basic.yaml"; then exit 1; fi
if helm template lab "$chart" --set studio.auditAnchorSecret=studio-runtime >/dev/null 2>&1; then
  echo 'Audit anchor cannot share the operator secret' >&2; exit 1
fi
kubeconform -strict -summary -kubernetes-version 1.31.0 "$dir"/*.yaml
