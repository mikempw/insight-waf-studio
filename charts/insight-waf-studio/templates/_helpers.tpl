{{- define "iw.name" -}}
{{- if gt (len .Release.Name) 41 -}}
{{- printf "%s-%s-waf" (trunc 31 .Release.Name) (trunc 8 (sha256sum .Release.Name)) -}}
{{- else -}}
{{- printf "%s-waf" .Release.Name -}}
{{- end -}}
{{- end -}}
{{- define "iw.pod" -}}
automountServiceAccountToken: false
securityContext:
  runAsNonRoot: true
  runAsUser: 1000
  runAsGroup: 1000
  fsGroup: 1000
  seccompProfile: {type: RuntimeDefault}
{{- with .Values.imagePullSecrets }}
imagePullSecrets: {{ toJson . }}
{{- end }}
{{- end -}}
{{- define "iw.container" -}}
image: {{ printf "%s:%s" .Values.image.repository .Values.image.tag | quote }}
imagePullPolicy: {{ .Values.image.pullPolicy }}
securityContext:
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities: {drop: ["ALL"]}
{{- end -}}
{{- define "iw.validate" -}}
{{- $r := .Values.replay -}}
{{- $s := .Values.studio -}}
{{- $n := .Values.network -}}
{{- range $flag := list $.Values.protectDisruptions $s.enterprise $s.managementInventory $s.stagingInventory $s.allowStage $s.allowInactiveCreate $s.requireSandboxPass $s.nvdSync $r.allowGuided $r.allowProvisioning $.Values.ingress.enabled -}}
{{- if not (kindIs "bool" $flag) }}{{ fail "Use boolean flags, not quoted strings" }}{{ end -}}
{{- end -}}
{{- if and $s.nvdSync (not $n.nvdCIDRs) }}{{ fail "NVD sync requires approved HTTPS egress in nvdCIDRs" }}{{ end -}}
{{- if not (has $r.mode (list "managed" "external" "disabled")) }}{{ fail "Select disabled, external or managed replay" }}{{ end -}}
{{- if and (eq $r.mode "disabled") (or $r.allowGuided $r.allowProvisioning) }}{{ fail "Enable a controller before replay operations" }}{{ end -}}
{{- if and (eq $r.mode "external") (or (not $n.externalControllerCIDRs) (not (regexMatch "^https://[a-zA-Z0-9.-]+:8443$" $r.externalOrigin))) }}{{ fail "Provide externalControllerCIDRs and https://controller-name:8443" }}{{ end -}}
{{- if and (eq $r.mode "managed") (or (not $n.applianceCIDRs) (not $n.managementCIDRs) (not $n.replayVIPCIDRs) (not $r.nodeSelector)) }}{{ fail "Managed Replay needs appliance, management and VIP CIDRs and a node selector" }}{{ end -}}
{{- if and (or $s.enterprise $s.managementInventory $s.stagingInventory) (not $n.managementCIDRs) }}{{ fail "Supply managementCIDRs for device access" }}{{ end -}}
{{- if and $s.allowInactiveCreate (or (not (or $s.enterprise $s.managementInventory)) (and $s.requireSandboxPass (not $r.allowGuided))) }}{{ fail "Inactive creation requires approved devices and any required guided replay" }}{{ end -}}
{{- if and $s.allowStage (or (not $s.stagingInventory) (and $s.requireSandboxPass (not $r.allowGuided))) }}{{ fail "Staging requires an inventory and any required guided replay" }}{{ end -}}
{{- $i := .Values.ingress -}}
{{- if and $i.enabled (or (not $s.enterprise) (not $i.host) (not $i.tlsSecret) (not $i.controllerNamespace) (not $i.className)) }}{{ fail "Ingress requires enterprise auth, TLS, DNS host, class and controller namespace" }}{{ end -}}
{{- range $cidrs := $n -}}
{{- range $ip := $cidrs -}}
{{- if not (regexMatch "^[0-9.]+/32$" $ip) }}{{ fail "Use individual IPv4 /32 endpoints for NetworkPolicy" }}{{ end -}}
{{- end -}}
{{- end -}}
{{- if and (eq $r.mode "managed") $r.storage.existingClaim (eq $r.storage.existingClaim $s.storage.existingClaim) }}{{ fail "Use separate data volumes" }}{{ end -}}
{{- end -}}
