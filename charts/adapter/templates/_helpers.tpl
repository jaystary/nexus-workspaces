{{/* Feature: WS-ENT-1 */}}
{{/* Fail-closed helpers, quantity arithmetic, and config builders for charts/adapter (SPEC.md section 8.5). */}}

{{- define "adapter.registryHostPath" -}}
{{- $raw := required "installation.registry.url is required" .Values.installation.registry.url | trimSuffix "/" -}}
{{- if hasPrefix "oci://" $raw -}}
  {{- trimPrefix "oci://" $raw -}}
{{- else if hasPrefix "https://" $raw -}}
  {{- trimPrefix "https://" $raw -}}
{{- else -}}
  {{- fail (printf "installation.registry.url must start with oci:// or https://, got %q" $raw) -}}
{{- end -}}
{{- end -}}

{{- define "adapter.validatePinnedImage" -}}
{{- $field := .field -}}
{{- $ref := .value -}}
{{- $regPrefix := printf "%s/" .registryHostPath -}}
{{- $zeroDigest := "@sha256:0000000000000000000000000000000000000000000000000000000000000000" -}}
{{- if or (not (kindIs "string" $ref)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*(:[0-9]{1,5})?(/[a-z0-9]+(([._]|__|[-]+)[a-z0-9]+)*)+(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?@sha256:[0-9a-f]{64}$" $ref)) -}}
  {{- fail (printf "%s must be a digest-pinned OCI image ref, got %q" $field $ref) -}}
{{- end -}}
{{- if hasSuffix $zeroDigest $ref -}}
  {{- fail (printf "%s must use a non-zero sha256 digest, got %q" $field $ref) -}}
{{- end -}}
{{- if not (hasPrefix $regPrefix $ref) -}}
  {{- fail (printf "%s (%q) must lie under installation.registry.url (%q)" $field $ref $regPrefix) -}}
{{- end -}}
{{- end -}}

{{- define "adapter.validateIntRange" -}}
{{- $field := .field -}}
{{- $raw := .value -}}
{{- $min := int64 .min -}}
{{- $max := int64 .max -}}
{{- if or (kindIs "invalid" $raw) (kindIs "bool" $raw) (kindIs "string" $raw) (kindIs "map" $raw) (kindIs "slice" $raw) -}}
  {{- fail (printf "%s must be an integer in %d..=%d, got %v (%T)" $field $min $max $raw $raw) -}}
{{- end -}}
{{- $n := int64 $raw -}}
{{- if or (ne (float64 $n) (float64 $raw)) (lt $n $min) (gt $n $max) -}}
  {{- fail (printf "%s must be an integer in %d..=%d, got %v" $field $min $max $raw) -}}
{{- end -}}
{{- printf "%d" $n -}}
{{- end -}}

{{- define "adapter.validateSecretKey" -}}
{{- $field := .field -}}
{{- $val := .value -}}
{{- if or (not (kindIs "string" $val)) (lt (len $val) 1) (gt (len $val) 253) (not (regexMatch "^[A-Za-z0-9._-]+$" $val)) (eq $val ".") (eq $val "..") -}}
  {{- fail (printf "%s must be a valid Kubernetes key (1..=253 chars ^[A-Za-z0-9._-]+$, not . or ..), got %q" $field $val) -}}
{{- end -}}
{{- end -}}

{{- define "adapter.validateDnsSubdomain" -}}
{{- $field := .field -}}
{{- $val := .value -}}
{{- if or (not (kindIs "string" $val)) (gt (len $val) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$" $val)) -}}
  {{- fail (printf "%s must be a valid RFC 1123 DNS subdomain, got %q" $field $val) -}}
{{- end -}}
{{- end -}}

{{- define "adapter.validateLabelMap" -}}
{{- $field := .field -}}
{{- $sel := .value -}}
{{- if or (not (kindIs "map" $sel)) (eq (len $sel) 0) -}}
  {{- fail (printf "%s must be a non-empty Kubernetes label map" $field) -}}
{{- end -}}
{{- range $k, $v := $sel -}}
  {{- if or (gt (len $k) 317) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $k)) -}}
    {{- fail (printf "%s contains invalid Kubernetes label key %q" $field $k) -}}
  {{- end -}}
  {{- if or (not (kindIs "string" $v)) (gt (len $v) 63) (not (regexMatch "^([A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?$" $v)) -}}
    {{- fail (printf "%s[%q] contains invalid Kubernetes label value %q" $field $k $v) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "adapter.assertDisjointSelectors" -}}
{{- $aName := .aName -}}
{{- $a := .a -}}
{{- $bName := .bName -}}
{{- $b := .b -}}
{{- $aSubB := true -}}
{{- range $k, $v := $a -}}
  {{- if or (not (hasKey $b $k)) (ne (toString (index $b $k)) (toString $v)) -}}
    {{- $aSubB = false -}}
  {{- end -}}
{{- end -}}
{{- $bSubA := true -}}
{{- range $k, $v := $b -}}
  {{- if or (not (hasKey $a $k)) (ne (toString (index $a $k)) (toString $v)) -}}
    {{- $bSubA = false -}}
  {{- end -}}
{{- end -}}
{{- if or $aSubB $bSubA -}}
  {{- fail (printf "%s must be disjoint from %s (neither equal to, a subset of, nor a superset of it; SPEC.md section 8.5)" $aName $bName) -}}
{{- end -}}
{{- end -}}

{{- /* Parses a CPU quantity (e.g. "50m", "1", "0.25") into positive integer millicores. */ -}}
{{- define "adapter.cpuToMilli" -}}
{{- $field := .field -}}
{{- $raw := .value -}}
{{- if or (not (kindIs "string" $raw)) (not (regexMatch "^([1-9][0-9]*m|[1-9][0-9]*(\\.[0-9]{1,3})?|0\\.([1-9][0-9]{0,2}|0[1-9][0-9]?|00[1-9]))$" $raw)) -}}
  {{- fail (printf "%s must be a valid positive CPU quantity, got %q" $field $raw) -}}
{{- end -}}
{{- if hasSuffix "m" $raw -}}
  {{- printf "%d" (int64 (trimSuffix "m" $raw)) -}}
{{- else if contains "." $raw -}}
  {{- $parts := splitList "." $raw -}}
  {{- $whole := int64 (index $parts 0) -}}
  {{- $fracStr := index $parts 1 -}}
  {{- $fracLen := len $fracStr -}}
  {{- $fracNorm := regexReplaceAll "^0+" $fracStr "" | default "0" -}}
  {{- $fracVal := int64 $fracNorm -}}
  {{- $scale := 1 -}}
  {{- if eq $fracLen 1 -}}{{- $scale = 100 -}}{{- else if eq $fracLen 2 -}}{{- $scale = 10 -}}{{- end -}}
  {{- printf "%d" (add (mul $whole 1000) (mul $fracVal $scale)) -}}
{{- else -}}
  {{- printf "%d" (mul (int64 $raw) 1000) -}}
{{- end -}}
{{- end -}}

{{- /* Parses a byte quantity (e.g. "64Mi", "1Gi", "500M") into positive integer bytes. */ -}}
{{- define "adapter.bytesToInt" -}}
{{- $field := .field -}}
{{- $raw := .value -}}
{{- if or (not (kindIs "string" $raw)) (not (regexMatch "^([1-9][0-9]*(\\.[0-9]+)?|0\\.0*[1-9][0-9]*)(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E)$" $raw)) -}}
  {{- fail (printf "%s must be a valid positive byte quantity, got %q" $field $raw) -}}
{{- end -}}
{{- $unit := regexFind "(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E)$" $raw -}}
{{- $numStr := trimSuffix $unit $raw -}}
{{- $mult := int64 1 -}}
{{- if eq $unit "Ki" -}}{{- $mult = int64 1024 -}}
{{- else if eq $unit "Mi" -}}{{- $mult = int64 1048576 -}}
{{- else if eq $unit "Gi" -}}{{- $mult = int64 1073741824 -}}
{{- else if eq $unit "Ti" -}}{{- $mult = int64 1099511627776 -}}
{{- else if eq $unit "Pi" -}}{{- $mult = int64 1125899906842624 -}}
{{- else if eq $unit "Ei" -}}{{- $mult = int64 1152921504606846976 -}}
{{- else if eq $unit "k" -}}{{- $mult = int64 1000 -}}
{{- else if eq $unit "M" -}}{{- $mult = int64 1000000 -}}
{{- else if eq $unit "G" -}}{{- $mult = int64 1000000000 -}}
{{- else if eq $unit "T" -}}{{- $mult = int64 1000000000000 -}}
{{- else if eq $unit "P" -}}{{- $mult = int64 1000000000000000 -}}
{{- else if eq $unit "E" -}}{{- $mult = int64 1000000000000000000 -}}
{{- end -}}
{{- if contains "." $numStr -}}
  {{- $val := float64 $numStr -}}
  {{- printf "%d" (int64 (ceil (mulf $val (float64 $mult)))) -}}
{{- else -}}
  {{- printf "%d" (mul (int64 $numStr) $mult) -}}
{{- end -}}
{{- end -}}

{{- define "adapter.formatBytes" -}}
{{- $b := int64 . -}}
{{- $gib := int64 1073741824 -}}
{{- $mib := int64 1048576 -}}
{{- $kib := int64 1024 -}}
{{- if eq (mod $b $gib) 0 -}}
  {{- printf "%dGi" (div $b $gib) -}}
{{- else if eq (mod $b $mib) 0 -}}
  {{- printf "%dMi" (div $b $mib) -}}
{{- else if eq (mod $b $kib) 0 -}}
  {{- printf "%dKi" (div $b $kib) -}}
{{- else -}}
  {{- printf "%d" $b -}}
{{- end -}}
{{- end -}}

{{- define "adapter.namespace" -}}
{{- printf "adapter-%s" .Values.adapter.name -}}
{{- end -}}

{{- define "adapter.dbServiceName" -}}
{{- index (splitList "/" .Values.adapter.databaseTarget.service) 1 -}}
{{- end -}}

{{- define "adapter.runAsUser" -}}
{{- $raw := 65532 -}}
{{- if hasKey .Values.adapter "runAsUser" -}}
  {{- $candidate := index .Values.adapter "runAsUser" -}}
  {{- if not (kindIs "invalid" $candidate) -}}
    {{- $raw = $candidate -}}
  {{- end -}}
{{- end -}}
{{- include "adapter.validateIntRange" (dict "field" "adapter.runAsUser" "value" $raw "min" 1 "max" 65535) -}}
{{- end -}}

{{- define "adapter.spiffeId" -}}
{{- printf "spiffe://%s/adapter/%s" .Values.installation.core.trustDomain .Values.adapter.name -}}
{{- end -}}

{{- define "adapter.commonLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/adapter" $prefix | quote }}: {{ .Values.adapter.name | quote }}
app.kubernetes.io/part-of: workspace-layer
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- end -}}

{{- define "adapter.bindingPodLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
app.kubernetes.io/name: binding-adapter
app.kubernetes.io/instance: {{ .Values.adapter.name | quote }}
app.kubernetes.io/component: binding-adapter
app.kubernetes.io/part-of: workspace-layer
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/adapter" $prefix | quote }}: {{ .Values.adapter.name | quote }}
{{ printf "%s/task" $prefix | quote }}: betrieb
{{- end -}}

{{- define "adapter.dbPodLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
app.kubernetes.io/name: reference-pg-db
app.kubernetes.io/instance: {{ .Values.adapter.name | quote }}
app.kubernetes.io/component: reference-pg-db
app.kubernetes.io/part-of: workspace-layer
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/adapter" $prefix | quote }}: {{ .Values.adapter.name | quote }}
{{ printf "%s/task" $prefix | quote }}: betrieb
{{- end -}}

{{- define "adapter.bindingJson" -}}
{{- pick .Values "name" "system" "level" "backends" "types" "failure" "contract" | toJson -}}
{{- end -}}

{{- define "adapter.keysJson" -}}
{{- pick .Values "keys" | toJson -}}
{{- end -}}

{{- define "adapter.spiffeHelperConf" -}}
agent_address = "/spiffe-workload-api/spire-agent.sock"
cert_dir = "/var/run/adapter/svid"
svid_file_name = "svid.pem"
svid_key_file_name = "svid_key.pem"
svid_bundle_file_name = "svid_bundle.pem"
cert_file_mode = 0644
key_file_mode = 0600
add_intermediates_to_bundle = false
include_federated_domains = false
{{- end -}}

{{- define "adapter.referencePgInitScript" -}}
#!/bin/sh
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
CREATE SCHEMA IF NOT EXISTS "{{ .Values.adapter.schema }}";
EOSQL

cat > "$PGDATA/pg_hba.conf" <<'EOF'
local   all             postgres                                peer
local   all             all                                     scram-sha-256
hostssl all             all             0.0.0.0/0               scram-sha-256
hostssl all             all             ::/0                    scram-sha-256
EOF
{{- end -}}

{{- define "adapter.requireInputs" -}}
{{- if or (not (kindIs "map" .Values.installation)) (empty .Values.installation) -}}
  {{- fail "installation values are required" -}}
{{- end -}}
{{- if or (not (kindIs "map" .Values.adapter)) (empty .Values.adapter) -}}
  {{- fail "adapter values are required" -}}
{{- end -}}
{{- $inst := .Values.installation -}}
{{- $ad := .Values.adapter -}}

{{- $instName := required "installation.name is required" $inst.name -}}
{{- if or (not (kindIs "string" $instName)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $instName)) -}}
  {{- fail (printf "installation.name must be an RFC 1123 DNS label, got %q" $instName) -}}
{{- end -}}
{{- $prefix := required "installation.labelPrefix is required" $inst.labelPrefix -}}
{{- if or (not (kindIs "string" $prefix)) (gt (len $prefix) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$" $prefix)) -}}
  {{- fail (printf "installation.labelPrefix must be a qualified DNS name, got %q" $prefix) -}}
{{- end -}}
{{- $regHostPath := include "adapter.registryHostPath" . -}}

{{- if or (not (hasKey $inst "core")) (not (kindIs "map" $inst.core)) (empty $inst.core) -}}
  {{- fail "installation.core is required for charts/adapter" -}}
{{- end -}}
{{- $core := $inst.core -}}
{{- if or (not (hasKey $core "adapters")) (not (kindIs "map" $core.adapters)) (empty $core.adapters) -}}
  {{- fail "installation.core.adapters is required for charts/adapter" -}}
{{- end -}}
{{- $coreAdapters := $core.adapters -}}

{{- $td := toString (required "installation.core.trustDomain is required" $core.trustDomain) -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9._-]{0,253}[a-z0-9])?$" $td) -}}
  {{- fail (printf "invalid installation.core.trustDomain %q" $td) -}}
{{- end -}}
{{- $kid := toString (required "installation.core.kernelSpiffeId is required" $core.kernelSpiffeId) -}}
{{- $tdPrefix := printf "spiffe://%s/" $td -}}
{{- if or (not (hasPrefix $tdPrefix $kid)) (contains "*" $kid) (contains ".." $kid) -}}
  {{- fail (printf "installation.core.kernelSpiffeId %q must lie under %s" $kid $tdPrefix) -}}
{{- end -}}
{{- $kidPath := trimPrefix $tdPrefix $kid -}}
{{- if or (eq $kidPath "") (hasPrefix "/" $kidPath) (hasSuffix "/" $kidPath) (contains "//" $kidPath) (eq $kidPath "stream") (hasPrefix "stream/" $kidPath) (eq $kidPath "adapter") (hasPrefix "adapter/" $kidPath) -}}
  {{- fail (printf "installation.core.kernelSpiffeId %q must have a non-empty non-reserved path outside /stream and /adapter" $kid) -}}
{{- end -}}

{{- if or (not (hasKey $core "kernel")) (not (kindIs "map" $core.kernel)) -}}
  {{- fail "installation.core.kernel is required" -}}
{{- end -}}
{{- $kernelSvc := required "installation.core.kernel.service is required" $core.kernel.service -}}
{{- if or (not (kindIs "string" $kernelSvc)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $kernelSvc)) -}}
  {{- fail (printf "installation.core.kernel.service must be namespace/service, got %q" $kernelSvc) -}}
{{- end -}}
{{- $kernelNs := index (splitList "/" $kernelSvc) 0 -}}
{{- if or (hasPrefix "stream-" $kernelNs) (hasPrefix "adapter-" $kernelNs) -}}
  {{- fail (printf "installation.core.kernel.service namespace %q must not use reserved stream-* or adapter-* prefix" $kernelNs) -}}
{{- end -}}
{{- include "adapter.validateLabelMap" (dict "field" "installation.core.kernel.podSelector" "value" $core.kernel.podSelector) -}}

{{- if or (not (hasKey $inst "host")) (not (kindIs "map" $inst.host)) -}}
  {{- fail "installation.host is required" -}}
{{- end -}}
{{- $cniKind := required "installation.host.cniPolicyKind is required" $inst.host.cniPolicyKind -}}
{{- if ne $cniKind "CiliumNetworkPolicy" -}}
  {{- fail (printf "unsupported installation.host.cniPolicyKind %q (v1 supports CiliumNetworkPolicy only)" $cniKind) -}}
{{- end -}}
{{- if or (not (hasKey $inst.host "dns")) (not (kindIs "map" $inst.host.dns)) -}}
  {{- fail "installation.host.dns is required" -}}
{{- end -}}
{{- $dnsNs := required "installation.host.dns.namespace is required" $inst.host.dns.namespace -}}
{{- if or (not (kindIs "string" $dnsNs)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $dnsNs)) -}}
  {{- fail (printf "installation.host.dns.namespace must be an RFC 1123 DNS label, got %q" $dnsNs) -}}
{{- end -}}
{{- include "adapter.validateLabelMap" (dict "field" "installation.host.dns.podSelector" "value" $inst.host.dns.podSelector) -}}
{{- $_ := include "adapter.validateIntRange" (dict "field" "installation.host.dns.port" "value" $inst.host.dns.port "min" 1 "max" 65535) -}}

{{- $psaVer := required "installation.core.adapters.podSecurityVersion is required" $coreAdapters.podSecurityVersion -}}
{{- if or (not (kindIs "string" $psaVer)) (not (regexMatch "^v1\\.(29|[3-9][0-9])$" $psaVer)) -}}
  {{- fail (printf "installation.core.adapters.podSecurityVersion must match ^v1\\.(29|[3-9][0-9])$, got %q" $psaVer) -}}
{{- end -}}
{{- include "adapter.validatePinnedImage" (dict "field" "installation.core.adapters.spiffeHelperImage" "value" $coreAdapters.spiffeHelperImage "registryHostPath" $regHostPath) -}}
{{- include "adapter.validateLabelMap" (dict "field" "installation.core.adapters.nodeSelector" "value" $coreAdapters.nodeSelector) -}}
{{- if and (hasKey $inst "pools") (kindIs "map" $inst.pools) -}}
  {{- if and (hasKey $inst.pools "shared") (kindIs "map" $inst.pools.shared) (hasKey $inst.pools.shared "nodeSelector") (kindIs "map" $inst.pools.shared.nodeSelector) (gt (len $inst.pools.shared.nodeSelector) 0) -}}
    {{- include "adapter.assertDisjointSelectors" (dict "aName" "installation.core.adapters.nodeSelector" "a" $coreAdapters.nodeSelector "bName" "installation.pools.shared.nodeSelector" "b" $inst.pools.shared.nodeSelector) -}}
  {{- end -}}
  {{- if and (hasKey $inst.pools "controlPlane") (kindIs "map" $inst.pools.controlPlane) (hasKey $inst.pools.controlPlane "nodeSelector") (kindIs "map" $inst.pools.controlPlane.nodeSelector) (gt (len $inst.pools.controlPlane.nodeSelector) 0) -}}
    {{- include "adapter.assertDisjointSelectors" (dict "aName" "installation.core.adapters.nodeSelector" "a" $coreAdapters.nodeSelector "bName" "installation.pools.controlPlane.nodeSelector" "b" $inst.pools.controlPlane.nodeSelector) -}}
  {{- end -}}
{{- end -}}
{{- if hasKey $coreAdapters "tolerations" -}}
  {{- $tols := index $coreAdapters "tolerations" -}}
  {{- if not (kindIs "slice" $tols) -}}
    {{- fail "installation.core.adapters.tolerations must be a list when present" -}}
  {{- end -}}
  {{- if gt (len $tols) 8 -}}
    {{- fail "installation.core.adapters.tolerations must contain at most 8 entries" -}}
  {{- end -}}
  {{- range $tIdx, $tol := $tols -}}
    {{- if not (kindIs "map" $tol) -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d] must be an object" $tIdx) -}}
    {{- end -}}
    {{- range $tk, $_ := $tol -}}
      {{- if not (has $tk (list "key" "operator" "value" "effect")) -}}
        {{- fail (printf "unexpected key installation.core.adapters.tolerations[%d].%s" $tIdx $tk) -}}
      {{- end -}}
    {{- end -}}
    {{- if not (hasKey $tol "key") -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].key is required" $tIdx) -}}
    {{- end -}}
    {{- $tKey := index $tol "key" -}}
    {{- if or (not (kindIs "string" $tKey)) (lt (len $tKey) 1) (gt (len $tKey) 317) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $tKey)) -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].key must be a non-empty valid Kubernetes taint key, got %v" $tIdx $tKey) -}}
    {{- end -}}
    {{- $tKeyParts := splitList "/" $tKey -}}
    {{- if and (eq (len $tKeyParts) 2) (gt (len (index $tKeyParts 0)) 253) -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].key prefix exceeds 253 characters" $tIdx) -}}
    {{- end -}}
    {{- if not (hasKey $tol "operator") -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].operator is required" $tIdx) -}}
    {{- end -}}
    {{- $tOp := index $tol "operator" -}}
    {{- if or (not (kindIs "string" $tOp)) (and (ne $tOp "Equal") (ne $tOp "Exists")) -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].operator must be Equal or Exists, got %v" $tIdx $tOp) -}}
    {{- end -}}
    {{- if not (hasKey $tol "effect") -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].effect is required" $tIdx) -}}
    {{- end -}}
    {{- $tEff := index $tol "effect" -}}
    {{- if or (not (kindIs "string" $tEff)) (and (ne $tEff "NoSchedule") (ne $tEff "PreferNoSchedule") (ne $tEff "NoExecute")) -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].effect must be NoSchedule, PreferNoSchedule, or NoExecute, got %v" $tIdx $tEff) -}}
    {{- end -}}
    {{- if eq $tOp "Equal" -}}
      {{- if not (hasKey $tol "value") -}}
        {{- fail (printf "installation.core.adapters.tolerations[%d].value is required when operator is Equal" $tIdx) -}}
      {{- end -}}
      {{- $tVal := index $tol "value" -}}
      {{- if or (not (kindIs "string" $tVal)) (lt (len $tVal) 1) (gt (len $tVal) 63) (not (regexMatch "^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $tVal)) -}}
        {{- fail (printf "installation.core.adapters.tolerations[%d].value must be a non-empty valid Kubernetes taint value, got %v" $tIdx $tVal) -}}
      {{- end -}}
    {{- else -}}
      {{- if hasKey $tol "value" -}}
        {{- fail (printf "installation.core.adapters.tolerations[%d].value must be omitted when operator is Exists" $tIdx) -}}
      {{- end -}}
    {{- end -}}
    {{- range $prevIdx, $prevTol := $tols -}}
      {{- if and (lt $prevIdx $tIdx) (eq (toJson $prevTol) (toJson $tol)) -}}
        {{- fail (printf "installation.core.adapters.tolerations[%d] duplicates entry [%d]" $tIdx $prevIdx) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}

{{- /* Validate adapter declaration fields strictly (closed keys + kind == reference-pg only). */ -}}
{{- $allowedAdapterKeys := list "name" "lifecycle" "kind" "image" "port" "replicas" "runAsUser" "resources" "schema" "databaseImage" "databaseTarget" "databaseSecret" "databaseTlsSecret" "databaseCaConfigMap" -}}
{{- range $ak, $_ := $ad -}}
  {{- if not (has $ak $allowedAdapterKeys) -}}
    {{- fail (printf "unexpected key adapter.%s" $ak) -}}
  {{- end -}}
{{- end -}}

{{- $adName := required "adapter.name is required" $ad.name -}}
{{- if or (not (kindIs "string" $adName)) (not (regexMatch "^[a-z]([a-z0-9-]{0,43}[a-z0-9])?$" $adName)) -}}
  {{- fail (printf "adapter.name must be a 1..=45 char RFC 1035 label, got %q" $adName) -}}
{{- end -}}
{{- $lc := required "adapter.lifecycle is required" $ad.lifecycle -}}
{{- if not (has $lc (list "active" "disabled")) -}}
  {{- fail (printf "adapter.lifecycle must be active or disabled, got %q" $lc) -}}
{{- end -}}
{{- $kind := required "adapter.kind is required" $ad.kind -}}
{{- if ne $kind "reference-pg" -}}
  {{- fail (printf "adapter.kind %q is refused fail-closed in W1 (#104): only kind: reference-pg is implemented" $kind) -}}
{{- end -}}

{{- include "adapter.validatePinnedImage" (dict "field" "adapter.image" "value" $ad.image "registryHostPath" $regHostPath) -}}
{{- $_ := include "adapter.validateIntRange" (dict "field" "adapter.port" "value" $ad.port "min" 1024 "max" 65535) -}}
{{- $_ := include "adapter.validateIntRange" (dict "field" "adapter.replicas" "value" $ad.replicas "min" 1 "max" 4) -}}
{{- $_ := include "adapter.runAsUser" . -}}

{{- if or (not (hasKey $ad "resources")) (not (kindIs "map" $ad.resources)) (not (hasKey $ad.resources "requests")) (not (hasKey $ad.resources "limits")) -}}
  {{- fail "adapter.resources.{requests,limits} are required" -}}
{{- end -}}
{{- $reqCpu := int64 (include "adapter.cpuToMilli" (dict "field" "adapter.resources.requests.cpu" "value" $ad.resources.requests.cpu)) -}}
{{- $limCpu := int64 (include "adapter.cpuToMilli" (dict "field" "adapter.resources.limits.cpu" "value" $ad.resources.limits.cpu)) -}}
{{- if gt $reqCpu $limCpu -}}
  {{- fail "adapter.resources.requests.cpu must not exceed adapter.resources.limits.cpu" -}}
{{- end -}}
{{- $reqMem := int64 (include "adapter.bytesToInt" (dict "field" "adapter.resources.requests.memory" "value" $ad.resources.requests.memory)) -}}
{{- $limMem := int64 (include "adapter.bytesToInt" (dict "field" "adapter.resources.limits.memory" "value" $ad.resources.limits.memory)) -}}
{{- if gt $reqMem $limMem -}}
  {{- fail "adapter.resources.requests.memory must not exceed adapter.resources.limits.memory" -}}
{{- end -}}
{{- $reqEph := int64 (include "adapter.bytesToInt" (dict "field" "adapter.resources.requests.ephemeralStorage" "value" $ad.resources.requests.ephemeralStorage)) -}}
{{- $limEph := int64 (include "adapter.bytesToInt" (dict "field" "adapter.resources.limits.ephemeralStorage" "value" $ad.resources.limits.ephemeralStorage)) -}}
{{- if gt $reqEph $limEph -}}
  {{- fail "adapter.resources.requests.ephemeralStorage must not exceed adapter.resources.limits.ephemeralStorage" -}}
{{- end -}}

{{- /* Strict kind: reference-pg field validation. */ -}}
{{- $schema := required "adapter.schema is required for kind: reference-pg" $ad.schema -}}
{{- if or (not (kindIs "string" $schema)) (not (regexMatch "^[a-z_][a-z0-9_]{0,62}$" $schema)) -}}
  {{- fail (printf "adapter.schema must match ^[a-z_][a-z0-9_]{0,62}$, got %q" $schema) -}}
{{- end -}}
{{- include "adapter.validatePinnedImage" (dict "field" "adapter.databaseImage" "value" $ad.databaseImage "registryHostPath" $regHostPath) -}}

{{- if or (not (hasKey $ad "databaseTarget")) (not (kindIs "map" $ad.databaseTarget)) -}}
  {{- fail "adapter.databaseTarget is required for kind: reference-pg" -}}
{{- end -}}
{{- $dbSvcFull := required "adapter.databaseTarget.service is required" $ad.databaseTarget.service -}}
{{- if or (not (kindIs "string" $dbSvcFull)) (not (regexMatch "^adapter-[a-z]([a-z0-9-]{0,43}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $dbSvcFull)) -}}
  {{- fail (printf "adapter.databaseTarget.service must be adapter-<name>/<dbService>, got %q" $dbSvcFull) -}}
{{- end -}}
{{- $dbParts := splitList "/" $dbSvcFull -}}
{{- $expectedNs := printf "adapter-%s" $adName -}}
{{- if ne (index $dbParts 0) $expectedNs -}}
  {{- fail (printf "adapter.databaseTarget.service namespace %q must equal %q (zero cross-namespace egress for reference-pg)" (index $dbParts 0) $expectedNs) -}}
{{- end -}}
{{- if eq (index $dbParts 1) "adapter" -}}
  {{- fail "adapter.databaseTarget.service name must not equal \"adapter\" (collides with Service/adapter)" -}}
{{- end -}}
{{- $_ := include "adapter.validateIntRange" (dict "field" "adapter.databaseTarget.port" "value" $ad.databaseTarget.port "min" 1024 "max" 65535) -}}

{{- if or (not (hasKey $ad "databaseSecret")) (not (kindIs "map" $ad.databaseSecret)) -}}
  {{- fail "adapter.databaseSecret is required for kind: reference-pg" -}}
{{- end -}}
{{- include "adapter.validateDnsSubdomain" (dict "field" "adapter.databaseSecret.name" "value" $ad.databaseSecret.name) -}}
{{- include "adapter.validateSecretKey" (dict "field" "adapter.databaseSecret.key" "value" $ad.databaseSecret.key) -}}
{{- include "adapter.validateSecretKey" (dict "field" "adapter.databaseSecret.passwordKey" "value" $ad.databaseSecret.passwordKey) -}}
{{- if eq $ad.databaseSecret.key $ad.databaseSecret.passwordKey -}}
  {{- fail "adapter.databaseSecret.key and adapter.databaseSecret.passwordKey must be distinct" -}}
{{- end -}}

{{- if or (not (hasKey $ad "databaseTlsSecret")) (not (kindIs "map" $ad.databaseTlsSecret)) -}}
  {{- fail "adapter.databaseTlsSecret is required for kind: reference-pg" -}}
{{- end -}}
{{- include "adapter.validateDnsSubdomain" (dict "field" "adapter.databaseTlsSecret.name" "value" $ad.databaseTlsSecret.name) -}}
{{- if eq $ad.databaseTlsSecret.name $ad.databaseSecret.name -}}
  {{- fail "adapter.databaseTlsSecret.name must be distinct from adapter.databaseSecret.name" -}}
{{- end -}}

{{- if or (not (hasKey $ad "databaseCaConfigMap")) (not (kindIs "map" $ad.databaseCaConfigMap)) -}}
  {{- fail "adapter.databaseCaConfigMap is required for kind: reference-pg" -}}
{{- end -}}
{{- include "adapter.validateDnsSubdomain" (dict "field" "adapter.databaseCaConfigMap.name" "value" $ad.databaseCaConfigMap.name) -}}
{{- if has $ad.databaseCaConfigMap.name (list "adapter-config" "adapter-spiffe-helper" "reference-pg-init" "kube-root-ca.crt") -}}
  {{- fail (printf "adapter.databaseCaConfigMap.name %q collides with a chart-owned or system ConfigMap (W6)" $ad.databaseCaConfigMap.name) -}}
{{- end -}}
{{- include "adapter.validateSecretKey" (dict "field" "adapter.databaseCaConfigMap.key" "value" $ad.databaseCaConfigMap.key) -}}

{{- /* Explicit numeric checks on binding.json / keys.json (never Sprig empty/required on 0-admitting fields). */ -}}
{{- $rawLevel := index .Values "level" -}}
{{- if or (kindIs "invalid" $rawLevel) (kindIs "bool" $rawLevel) (kindIs "string" $rawLevel) (kindIs "map" $rawLevel) (kindIs "slice" $rawLevel) -}}
  {{- fail (printf "binding.json level must be an integer, got %v (%T)" $rawLevel $rawLevel) -}}
{{- end -}}
{{- $lvl := int64 $rawLevel -}}
{{- if ne (float64 $lvl) (float64 $rawLevel) -}}
  {{- fail (printf "binding.json level must be an integer, got %v" $rawLevel) -}}
{{- end -}}
{{- $bindingSupplied := or (ne (toString (.Values.name | default "")) "") (ne (toString (.Values.system | default "")) "") (ne $lvl -1) (gt (len (.Values.backends | default list)) 0) (gt (len (.Values.types | default list)) 0) (gt (len (.Values.failure | default dict)) 0) (ne (toString (.Values.contract | default "")) "") -}}

{{- if and $bindingSupplied (ne $lvl 0) -}}
  {{- fail (printf "kind: reference-pg requires binding.json level == 0 (simulated store only; got level %d; level >= 1 requires kind: gateway)" $lvl) -}}
{{- end -}}

{{- if eq $lc "active" -}}
  {{- if not $bindingSupplied -}}
    {{- fail "lifecycle: active requires binding.json to be supplied" -}}
  {{- end -}}
  {{- if or (not (kindIs "string" .Values.name)) (eq .Values.name "") -}}
    {{- fail "binding.json name is required when lifecycle is active" -}}
  {{- end -}}
  {{- if or (not (kindIs "string" .Values.system)) (eq .Values.system "") -}}
    {{- fail "binding.json system is required when lifecycle is active" -}}
  {{- end -}}
  {{- if ne $lvl 0 -}}
    {{- fail (printf "kind: reference-pg requires binding.json level == 0, got %d" $lvl) -}}
  {{- end -}}
  {{- if or (not (kindIs "slice" .Values.backends)) (lt (len .Values.backends) 1) (gt (len .Values.backends) 4) -}}
    {{- fail "binding.json backends must contain 1..=4 entries when lifecycle is active" -}}
  {{- end -}}
  {{- $matchesAdapter := false -}}
  {{- $seenLevels := dict -}}
  {{- $hasExactLevel := false -}}
  {{- range $bi, $b := .Values.backends -}}
    {{- if or (not (kindIs "map" $b)) (not (hasKey $b "level")) (not (hasKey $b "adapter")) -}}
      {{- fail (printf "binding.json backends[%d] must be an object with level and adapter" $bi) -}}
    {{- end -}}
    {{- $bLvlStr := include "adapter.validateIntRange" (dict "field" (printf "binding.json backends[%d].level" $bi) "value" (index $b "level") "min" 0 "max" 3) -}}
    {{- $bLvl := int64 $bLvlStr -}}
    {{- if gt $bLvl $lvl -}}
      {{- fail (printf "binding.json backends[%d].level (%d) exceeds binding level (%d)" $bi $bLvl $lvl) -}}
    {{- end -}}
    {{- if hasKey $seenLevels $bLvlStr -}}
      {{- fail (printf "binding.json backends[%d].level (%d) duplicates an earlier backend level" $bi $bLvl) -}}
    {{- end -}}
    {{- $_ := set $seenLevels $bLvlStr true -}}
    {{- if eq $bLvl $lvl -}}{{- $hasExactLevel = true -}}{{- end -}}
    {{- if eq (toString (index $b "adapter")) $adName -}}{{- $matchesAdapter = true -}}{{- end -}}
  {{- end -}}
  {{- if not $hasExactLevel -}}
    {{- fail (printf "binding.json backends must include an entry at level %d" $lvl) -}}
  {{- end -}}
  {{- if not $matchesAdapter -}}
    {{- fail (printf "binding.json backends must name adapter %q" $adName) -}}
  {{- end -}}
  {{- if or (not (kindIs "slice" .Values.types)) (lt (len .Values.types) 1) -}}
    {{- fail "binding.json types must be a non-empty array when lifecycle is active" -}}
  {{- end -}}
  {{- if or (not (kindIs "map" .Values.failure)) (not (hasKey .Values.failure "timeout")) (not (hasKey .Values.failure "retry")) (not (kindIs "map" (index .Values.failure "retry"))) (not (hasKey (index .Values.failure "retry") "max")) -}}
    {{- fail "binding.json failure.{timeout,retry.max} are required when lifecycle is active" -}}
  {{- end -}}
  {{- $failTimeout := int64 (include "adapter.validateIntRange" (dict "field" "binding.json failure.timeout" "value" (index .Values.failure "timeout") "min" 1 "max" 4503599627370496)) -}}
  {{- $failRetryMax := int64 (include "adapter.validateIntRange" (dict "field" "binding.json failure.retry.max" "value" (index (index .Values.failure "retry") "max") "min" 0 "max" 4503599627370495)) -}}
  {{- if gt $failTimeout (div (int64 4503599627370496) (add $failRetryMax 1)) -}}
    {{- fail (printf "binding.json (failure.retry.max + 1) * failure.timeout exceeds SPAN_MAX (4503599627370496)") -}}
  {{- end -}}
  {{- if or (not (kindIs "string" .Values.contract)) (not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.contract)) -}}
    {{- fail (printf "binding.json contract must match ^sha256:[0-9a-f]{64}$, got %q" (.Values.contract | default "")) -}}
  {{- end -}}

  {{- if or (not (kindIs "slice" .Values.keys)) (lt (len .Values.keys) 1) (gt (len .Values.keys) 64) -}}
    {{- fail "keys.json keys must contain between 1 and 64 entries when lifecycle is active" -}}
  {{- end -}}
  {{- $hasGateKey := false -}}
  {{- $seenKeyIds := dict -}}
  {{- range $ki, $k := .Values.keys -}}
    {{- if not (kindIs "map" $k) -}}
      {{- fail (printf "keys.json keys[%d] must be an object" $ki) -}}
    {{- end -}}
    {{- $kidVal := toString ($k.id | default "") -}}
    {{- if or (eq $kidVal "") (hasPrefix "example-" $kidVal) (hasKey $seenKeyIds $kidVal) -}}
      {{- fail (printf "keys.json keys[%d].id must be non-empty, unique, and not prefixed with example-, got %q" $ki $kidVal) -}}
    {{- end -}}
    {{- $_ := set $seenKeyIds $kidVal true -}}
    {{- if ne (toString ($k.scheme | default "")) "ed25519" -}}
      {{- fail (printf "keys.json keys[%d].scheme must be ed25519" $ki) -}}
    {{- end -}}
    {{- if not (regexMatch "^[0-9a-f]{64}$" (toString ($k.public | default ""))) -}}
      {{- fail (printf "keys.json keys[%d].public must be 64 lowercase hex characters" $ki) -}}
    {{- end -}}
    {{- if or (not (kindIs "slice" $k.kinds)) (lt (len $k.kinds) 1) -}}
      {{- fail (printf "keys.json keys[%d].kinds must be a non-empty list" $ki) -}}
    {{- end -}}
    {{- if has "gate" $k.kinds -}}{{- $hasGateKey = true -}}{{- end -}}
  {{- end -}}
  {{- if not $hasGateKey -}}
    {{- fail "keys.json must include at least one key authorized for kind \"gate\"" -}}
  {{- end -}}
{{- end -}}
{{- end -}}
