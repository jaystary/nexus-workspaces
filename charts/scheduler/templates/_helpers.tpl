{{/* Feature: WS-ENT-3 */}}
{{/* Fail-closed helpers, quantity arithmetic, and Layer-2 overlay builders for charts/scheduler (SPEC.md section 8.6). */}}

{{- define "scheduler.registryHostPath" -}}
{{- $raw := required "installation.registry.url is required" .Values.installation.registry.url | trimSuffix "/" -}}
{{- if hasPrefix "oci://" $raw -}}
  {{- trimPrefix "oci://" $raw -}}
{{- else if hasPrefix "https://" $raw -}}
  {{- trimPrefix "https://" $raw -}}
{{- else -}}
  {{- fail (printf "installation.registry.url must start with oci:// or https://, got %q" $raw) -}}
{{- end -}}
{{- end -}}

{{- define "scheduler.validatePinnedImage" -}}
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

{{- define "scheduler.validateIntRange" -}}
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

{{- define "scheduler.validateLabelMap" -}}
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

{{- define "scheduler.assertDisjointSelectors" -}}
{{- $aName := .aName -}}
{{- $a := .a -}}
{{- $bName := .bName -}}
{{- $b := .b -}}
{{- $aSubB := true -}}
{{- range $k, $v := $a -}}
  {{- if not (and (hasKey $b $k) (eq (toString (index $b $k)) (toString $v))) -}}
    {{- $aSubB = false -}}
  {{- end -}}
{{- end -}}
{{- $bSubA := true -}}
{{- range $k, $v := $b -}}
  {{- if not (and (hasKey $a $k) (eq (toString (index $a $k)) (toString $v))) -}}
    {{- $bSubA = false -}}
  {{- end -}}
{{- end -}}
{{- if or $aSubB $bSubA -}}
  {{- fail (printf "%s must be disjoint from %s (neither equal, subset, nor superset; SPEC.md section 8.6)" $aName $bName) -}}
{{- end -}}
{{- end -}}

{{- define "scheduler.poolAntiAffinityExprs" -}}
{{- $inst := .Values.installation -}}
{{- $sc := .Values.scheduler -}}
{{- $prefix := toString $inst.labelPrefix -}}
{{- $poolKey := printf "%s/pool" $prefix -}}
{{- $sNs := $sc.nodeSelector -}}
{{- $sharedNs := $inst.pools.shared.nodeSelector -}}
{{- $cpNs := $inst.pools.controlPlane.nodeSelector -}}
{{- $exprs := list -}}
{{- $hasPoolDoesNotExist := false -}}
{{- if not (hasKey $sNs $poolKey) -}}
  {{- $exprs = append $exprs (dict "key" $poolKey "operator" "DoesNotExist") -}}
  {{- $hasPoolDoesNotExist = true -}}
{{- end -}}
{{- $notInMap := dict -}}
{{- range $poolNs := (list $sharedNs $cpNs) -}}
  {{- $alreadyExcluded := false -}}
  {{- range $k, $v := $poolNs -}}
    {{- if and (hasKey $sNs $k) (ne (toString (index $sNs $k)) (toString $v)) -}}
      {{- $alreadyExcluded = true -}}
    {{- end -}}
    {{- if and $hasPoolDoesNotExist (eq $k $poolKey) -}}
      {{- $alreadyExcluded = true -}}
    {{- end -}}
  {{- end -}}
  {{- if not $alreadyExcluded -}}
    {{- $sortedKeys := keys $poolNs | sortAlpha -}}
    {{- $picked := false -}}
    {{- range $k := $sortedKeys -}}
      {{- if and (not $picked) (not (hasKey $sNs $k)) -}}
        {{- $cur := index $notInMap $k | default list -}}
        {{- $cur = append $cur (toString (index $poolNs $k)) | uniq | sortAlpha -}}
        {{- $_ := set $notInMap $k $cur -}}
        {{- $picked = true -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- range $k := keys $notInMap | sortAlpha -}}
  {{- $exprs = append $exprs (dict "key" $k "operator" "NotIn" "values" (index $notInMap $k)) -}}
{{- end -}}
{{- $exprs | toJson -}}
{{- end -}}

{{- define "scheduler.cpuToMilli" -}}
{{- $field := .field -}}
{{- $raw := .value -}}
{{- if or (not (kindIs "string" $raw)) (gt (len $raw) 32) (not (regexMatch "^([1-9][0-9]*m|[1-9][0-9]*(\\.[0-9]{1,3})?|0\\.([1-9][0-9]{0,2}|0[1-9][0-9]?|00[1-9]))$" $raw)) -}}
  {{- fail (printf "%s must be a valid positive CPU quantity (<= 32 chars), got %q" $field $raw) -}}
{{- end -}}
{{- $millis := int64 0 -}}
{{- if hasSuffix "m" $raw -}}
  {{- $digits := trimSuffix "m" $raw -}}
  {{- if gt (len $digits) 10 -}}
    {{- fail (printf "%s exceeds maximum supported CPU quantity (1000000000m), got %q" $field $raw) -}}
  {{- end -}}
  {{- $millis = int64 $digits -}}
{{- else if contains "." $raw -}}
  {{- $parts := splitList "." $raw -}}
  {{- $wholeStr := index $parts 0 -}}
  {{- if gt (len $wholeStr) 7 -}}
    {{- fail (printf "%s exceeds maximum supported CPU quantity (1000000000m), got %q" $field $raw) -}}
  {{- end -}}
  {{- $whole := int64 $wholeStr -}}
  {{- $fracStr := index $parts 1 -}}
  {{- $fracLen := len $fracStr -}}
  {{- $fracNorm := regexReplaceAll "^0+" $fracStr "" | default "0" -}}
  {{- $fracVal := int64 $fracNorm -}}
  {{- $scale := 1 -}}
  {{- if eq $fracLen 1 -}}{{- $scale = 100 -}}{{- else if eq $fracLen 2 -}}{{- $scale = 10 -}}{{- end -}}
  {{- $millis = add (mul $whole 1000) (mul $fracVal $scale) -}}
{{- else -}}
  {{- if gt (len $raw) 7 -}}
    {{- fail (printf "%s exceeds maximum supported CPU quantity (1000000000m), got %q" $field $raw) -}}
  {{- end -}}
  {{- $millis = mul (int64 $raw) 1000 -}}
{{- end -}}
{{- if or (lt $millis 1) (gt $millis 1000000000) -}}
  {{- fail (printf "%s must be in 1m..=1000000000m (prevents int64 quota overflow), got %q" $field $raw) -}}
{{- end -}}
{{- printf "%d" $millis -}}
{{- end -}}

{{- define "scheduler.bytesToInt" -}}
{{- $field := .field -}}
{{- $raw := .value -}}
{{- if or (not (kindIs "string" $raw)) (lt (len $raw) 3) (gt (len $raw) 32) (not (regexMatch "^[1-9][0-9]*(Ki|Mi|Gi)$" $raw)) -}}
  {{- fail (printf "%s must be a whole-integer Ki/Mi/Gi quantity (3..=32 chars), got %q" $field $raw) -}}
{{- end -}}
{{- $unit := regexFind "(Ki|Mi|Gi)$" $raw -}}
{{- $numStr := trimSuffix $unit $raw -}}
{{- if gt (len $numStr) 10 -}}
  {{- fail (printf "%s exceeds maximum supported byte quantity (1024Gi / 1TiB), got %q" $field $raw) -}}
{{- end -}}
{{- $mult := int64 1024 -}}
{{- if eq $unit "Mi" -}}{{- $mult = int64 1048576 -}}
{{- else if eq $unit "Gi" -}}{{- $mult = int64 1073741824 -}}
{{- end -}}
{{- $num := int64 $numStr -}}
{{- $maxBytes := int64 1099511627776 -}}
{{- $maxForUnit := div $maxBytes $mult -}}
{{- if or (lt $num 1) (gt $num $maxForUnit) -}}
  {{- fail (printf "%s exceeds maximum supported byte quantity (1024Gi / 1TiB, prevents int64 quota overflow), got %q" $field $raw) -}}
{{- end -}}
{{- printf "%d" (mul $num $mult) -}}
{{- end -}}

{{- define "scheduler.formatBytes" -}}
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

{{- define "scheduler.namespace" -}}
{{- printf "scheduler-%s" .Values.scheduler.name -}}
{{- end -}}

{{- define "scheduler.spiffeId" -}}
{{- printf "spiffe://%s/scheduler/%s" .Values.installation.core.trustDomain .Values.scheduler.name -}}
{{- end -}}

{{- define "scheduler.runAsUser" -}}
{{- $raw := 65532 -}}
{{- if hasKey .Values.scheduler "runAsUser" -}}
  {{- $candidate := index .Values.scheduler "runAsUser" -}}
  {{- if not (kindIs "invalid" $candidate) -}}
    {{- $raw = $candidate -}}
  {{- end -}}
{{- end -}}
{{- include "scheduler.validateIntRange" (dict "field" "scheduler.runAsUser" "value" $raw "min" 1 "max" 65535) -}}
{{- end -}}

{{- define "scheduler.priorityClassName" -}}
{{- if hasKey .Values.scheduler "priorityClassName" -}}
  {{- fail "scheduler.priorityClassName is pinned to workspace-scheduler and may not be overridden (SPEC.md section 8.6)" -}}
{{- end -}}
workspace-scheduler
{{- end -}}

{{- define "scheduler.commonLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/scheduler" $prefix | quote }}: {{ .Values.scheduler.name | quote }}
app.kubernetes.io/part-of: workspace-layer
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- end -}}

{{- define "scheduler.podLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
app.kubernetes.io/name: scheduler
app.kubernetes.io/instance: {{ .Values.scheduler.name | quote }}
app.kubernetes.io/component: scheduler
app.kubernetes.io/part-of: workspace-layer
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/scheduler" $prefix | quote }}: {{ .Values.scheduler.name | quote }}
{{ printf "%s/task" $prefix | quote }}: betrieb
{{- end -}}

{{- define "scheduler.spiffeHelperConf" -}}
agent_address = "/spiffe-workload-api/spire-agent.sock"
cert_dir = "/var/run/scheduler/svid"
svid_file_name = "svid.pem"
svid_key_file_name = "svid_key.pem"
svid_bundle_file_name = "svid_bundle.pem"
cert_file_mode = 0644
key_file_mode = 0600
add_intermediates_to_bundle = false
include_federated_domains = false
{{- end -}}

{{- define "scheduler.installationCallsJson" -}}
{{- $sc := .Values.scheduler -}}
{{- $calls := list -}}
{{- if eq $sc.lifecycle "active" -}}
  {{- $spiffeId := include "scheduler.spiffeId" . -}}
  {{- range $b := ($sc.bindings | sortAlpha) -}}
    {{- $calls = append $calls (dict "subject" $spiffeId "call" "inbound" "capability" "" "object_type" $b) -}}
  {{- end -}}
{{- end -}}
{{- $calls | toJson -}}
{{- end -}}

{{- define "scheduler.installationAuthorityJson" -}}
{{- $sc := .Values.scheduler -}}
{{- $starts := list -}}
{{- if eq $sc.lifecycle "active" -}}
  {{- $spiffeId := include "scheduler.spiffeId" . -}}
  {{- range $cap := ($sc.startCapabilities | sortAlpha) -}}
    {{- $starts = append $starts (dict "subject" $spiffeId "capability" $cap) -}}
  {{- end -}}
{{- end -}}
{{- dict "start" $starts | toJson -}}
{{- end -}}

{{- define "scheduler.configJson" -}}
{{- $inst := .Values.installation -}}
{{- $sc := .Values.scheduler -}}
{{- $kernelParts := splitList "/" $inst.core.kernel.service -}}
{{- $kernelUrl := printf "https://%s.%s.svc.cluster.local:%d" (index $kernelParts 1) (index $kernelParts 0) (int64 $inst.core.kernel.port) -}}
{{- $adapterEndpoints := list -}}
{{- range $ad := $sc.adapters -}}
  {{- $adapterEndpoints = append $adapterEndpoints (dict "name" $ad.name "url" (printf "https://adapter.adapter-%s.svc.cluster.local:%d" $ad.name (int64 $ad.port)) "spiffeId" (printf "spiffe://%s/adapter/%s" $inst.core.trustDomain $ad.name)) -}}
{{- end -}}
{{- $interval := 60 -}}
{{- if hasKey $sc "intervalSeconds" -}}
  {{- $interval = int64 (index $sc "intervalSeconds") -}}
{{- end -}}
{{- dict "name" $sc.name "spiffeId" (include "scheduler.spiffeId" .) "kernelUrl" $kernelUrl "kernelSpiffeId" $inst.core.kernelSpiffeId "intervalSeconds" $interval "bindings" $sc.bindings "startCapabilities" $sc.startCapabilities "adapters" $adapterEndpoints | toJson -}}
{{- end -}}

{{- define "scheduler.requireInputs" -}}
{{- $inst := .Values.installation -}}
{{- $sc := .Values.scheduler -}}
{{- if or (not (kindIs "map" $inst)) (empty $inst) -}}
  {{- fail "installation values are required for charts/scheduler" -}}
{{- end -}}
{{- if or (not (kindIs "map" $sc)) (empty $sc) -}}
  {{- fail "scheduler values are required for charts/scheduler" -}}
{{- end -}}
{{- if or (not (hasKey $inst "core")) (not (kindIs "map" $inst.core)) (empty $inst.core) -}}
  {{- fail "installation.core is required for charts/scheduler (standalone installations cannot deploy schedulers)" -}}
{{- end -}}
{{- $instName := required "installation.name is required" $inst.name -}}
{{- if or (not (kindIs "string" $instName)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $instName)) -}}
  {{- fail (printf "installation.name must be a valid DNS label, got %q" $instName) -}}
{{- end -}}
{{- $prefix := required "installation.labelPrefix is required" $inst.labelPrefix -}}
{{- if or (not (kindIs "string" $prefix)) (gt (len $prefix) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$" $prefix)) -}}
  {{- fail (printf "installation.labelPrefix must be a qualified DNS name, got %q" $prefix) -}}
{{- end -}}
{{- $cniKind := required "installation.host.cniPolicyKind is required" $inst.host.cniPolicyKind -}}
{{- if ne $cniKind "CiliumNetworkPolicy" -}}
  {{- fail (printf "unsupported installation.host.cniPolicyKind %q (v1 supports CiliumNetworkPolicy only)" $cniKind) -}}
{{- end -}}
{{- $dns := required "installation.host.dns is required" $inst.host.dns -}}
{{- $dnsNs := required "installation.host.dns.namespace is required" $dns.namespace -}}
{{- if or (not (kindIs "string" $dnsNs)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $dnsNs)) -}}
  {{- fail (printf "installation.host.dns.namespace must be a DNS label, got %q" $dnsNs) -}}
{{- end -}}
{{- include "scheduler.validateLabelMap" (dict "field" "installation.host.dns.podSelector" "value" $dns.podSelector) -}}
{{- $_ := include "scheduler.validateIntRange" (dict "field" "installation.host.dns.port" "value" $dns.port "min" 1 "max" 65535) -}}

{{- $td := required "installation.core.trustDomain is required" $inst.core.trustDomain -}}
{{- if or (not (kindIs "string" $td)) (not (regexMatch "^[a-z0-9]([a-z0-9._-]{0,253}[a-z0-9])?$" $td)) -}}
  {{- fail (printf "installation.core.trustDomain is invalid: %q" $td) -}}
{{- end -}}
{{- $kernelSpiffe := required "installation.core.kernelSpiffeId is required" $inst.core.kernelSpiffeId -}}
{{- if or (not (kindIs "string" $kernelSpiffe)) (not (regexMatch "^spiffe://[a-z0-9]([a-z0-9._-]{0,253}[a-z0-9])?(/[A-Za-z0-9._-]+)+$" $kernelSpiffe)) (not (hasPrefix (printf "spiffe://%s/" $td) $kernelSpiffe)) (regexMatch "/\\.{1,2}(/|$)" $kernelSpiffe) (regexMatch "^spiffe://[^/]+/(stream|scheduler)(/|$)" $kernelSpiffe) -}}
  {{- fail (printf "installation.core.kernelSpiffeId (%q) must be a valid non-stream/non-scheduler SPIFFE ID under spiffe://%s/" $kernelSpiffe $td) -}}
{{- end -}}
{{- $kernelSvc := required "installation.core.kernel.service is required" $inst.core.kernel.service -}}
{{- if or (not (kindIs "string" $kernelSvc)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $kernelSvc)) -}}
  {{- fail (printf "installation.core.kernel.service must be <namespace>/<service>, got %q" $kernelSvc) -}}
{{- end -}}
{{- include "scheduler.validateLabelMap" (dict "field" "installation.core.kernel.podSelector" "value" $inst.core.kernel.podSelector) -}}
{{- $_ := include "scheduler.validateIntRange" (dict "field" "installation.core.kernel.port" "value" $inst.core.kernel.port "min" 1 "max" 65535) -}}

{{- $name := required "scheduler.name is required" $sc.name -}}
{{- if or (not (kindIs "string" $name)) (not (regexMatch "^[a-z]([a-z0-9-]{0,43}[a-z0-9])?$" $name)) -}}
  {{- fail (printf "scheduler.name must be a 1..=45 char RFC 1035 label, got %q" $name) -}}
{{- end -}}
{{- $lc := required "scheduler.lifecycle is required" $sc.lifecycle -}}
{{- if not (has $lc (list "active" "disabled")) -}}
  {{- fail (printf "scheduler.lifecycle must be active or disabled, got %q" $lc) -}}
{{- end -}}
{{- $psaVer := required "scheduler.podSecurityVersion is required" $sc.podSecurityVersion -}}
{{- if or (not (kindIs "string" $psaVer)) (not (regexMatch "^v1\\.(29|[3-9][0-9])$" $psaVer)) -}}
  {{- fail (printf "scheduler.podSecurityVersion must match ^v1\\.(29|[3-9][0-9])$, got %q" $psaVer) -}}
{{- end -}}
{{- $regHostPath := include "scheduler.registryHostPath" . -}}
{{- include "scheduler.validatePinnedImage" (dict "field" "scheduler.image" "value" $sc.image "registryHostPath" $regHostPath) -}}
{{- include "scheduler.validatePinnedImage" (dict "field" "scheduler.spiffeHelperImage" "value" $sc.spiffeHelperImage "registryHostPath" $regHostPath) -}}
{{- $_ := include "scheduler.validateIntRange" (dict "field" "scheduler.replicas" "value" $sc.replicas "min" 1 "max" 2) -}}
{{- $_ := include "scheduler.runAsUser" . -}}
{{- if hasKey $sc "intervalSeconds" -}}
  {{- $_ := include "scheduler.validateIntRange" (dict "field" "scheduler.intervalSeconds" "value" (index $sc "intervalSeconds") "min" 5 "max" 86400) -}}
{{- end -}}

{{- include "scheduler.validateLabelMap" (dict "field" "scheduler.nodeSelector" "value" $sc.nodeSelector) -}}
{{- include "scheduler.validateLabelMap" (dict "field" "installation.pools.shared.nodeSelector" "value" $inst.pools.shared.nodeSelector) -}}
{{- include "scheduler.validateLabelMap" (dict "field" "installation.pools.controlPlane.nodeSelector" "value" $inst.pools.controlPlane.nodeSelector) -}}
{{- include "scheduler.assertDisjointSelectors" (dict "aName" "scheduler.nodeSelector" "a" $sc.nodeSelector "bName" "installation.pools.shared.nodeSelector" "b" $inst.pools.shared.nodeSelector) -}}
{{- include "scheduler.assertDisjointSelectors" (dict "aName" "scheduler.nodeSelector" "a" $sc.nodeSelector "bName" "installation.pools.controlPlane.nodeSelector" "b" $inst.pools.controlPlane.nodeSelector) -}}

{{- $bindings := required "scheduler.bindings is required" $sc.bindings -}}
{{- if or (not (kindIs "slice" $bindings)) (eq (len $bindings) 0) (gt (len $bindings) 64) -}}
  {{- fail "scheduler.bindings must be a list of 1..=64 DNS labels" -}}
{{- end -}}
{{- $seenBindings := dict -}}
{{- range $idx, $b := $bindings -}}
  {{- if or (not (kindIs "string" $b)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $b)) -}}
    {{- fail (printf "scheduler.bindings[%d] must be a valid DNS label, got %v" $idx $b) -}}
  {{- end -}}
  {{- if hasKey $seenBindings $b -}}
    {{- fail (printf "scheduler.bindings contains duplicate entry %q" $b) -}}
  {{- end -}}
  {{- $_ := set $seenBindings $b true -}}
{{- end -}}

{{- $caps := required "scheduler.startCapabilities is required" $sc.startCapabilities -}}
{{- if or (not (kindIs "slice" $caps)) (eq (len $caps) 0) (gt (len $caps) 64) -}}
  {{- fail "scheduler.startCapabilities must be a list of 1..=64 DNS labels" -}}
{{- end -}}
{{- $seenCaps := dict -}}
{{- range $idx, $c := $caps -}}
  {{- if or (not (kindIs "string" $c)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $c)) -}}
    {{- fail (printf "scheduler.startCapabilities[%d] must be a valid DNS label, got %v" $idx $c) -}}
  {{- end -}}
  {{- if hasKey $seenCaps $c -}}
    {{- fail (printf "scheduler.startCapabilities contains duplicate entry %q" $c) -}}
  {{- end -}}
  {{- $_ := set $seenCaps $c true -}}
{{- end -}}

{{- $adapters := required "scheduler.adapters is required" $sc.adapters -}}
{{- if or (not (kindIs "slice" $adapters)) (eq (len $adapters) 0) (gt (len $adapters) 32) -}}
  {{- fail "scheduler.adapters must be a list of 1..=32 adapter targets" -}}
{{- end -}}
{{- $seenAdapters := dict -}}
{{- range $idx, $ad := $adapters -}}
  {{- if not (kindIs "map" $ad) -}}
    {{- fail (printf "scheduler.adapters[%d] must be an object" $idx) -}}
  {{- end -}}
  {{- $an := required (printf "scheduler.adapters[%d].name is required" $idx) $ad.name -}}
  {{- if or (not (kindIs "string" $an)) (not (regexMatch "^[a-z]([a-z0-9-]{0,43}[a-z0-9])?$" $an)) -}}
    {{- fail (printf "scheduler.adapters[%d].name must be a 1..=45 char RFC 1035 label, got %q" $idx $an) -}}
  {{- end -}}
  {{- if hasKey $seenAdapters $an -}}
    {{- fail (printf "scheduler.adapters contains duplicate adapter %q" $an) -}}
  {{- end -}}
  {{- $_ := set $seenAdapters $an true -}}
  {{- $_ := include "scheduler.validateIntRange" (dict "field" (printf "scheduler.adapters[%d].port" $idx) "value" $ad.port "min" 1024 "max" 65535) -}}
{{- end -}}

{{- $res := required "scheduler.resources is required" $sc.resources -}}
{{- $reqCpu := int64 (include "scheduler.cpuToMilli" (dict "field" "scheduler.resources.requests.cpu" "value" $res.requests.cpu)) -}}
{{- $limCpu := int64 (include "scheduler.cpuToMilli" (dict "field" "scheduler.resources.limits.cpu" "value" $res.limits.cpu)) -}}
{{- if gt $reqCpu $limCpu -}}
  {{- fail "scheduler.resources.requests.cpu must be <= limits.cpu" -}}
{{- end -}}
{{- $reqMem := int64 (include "scheduler.bytesToInt" (dict "field" "scheduler.resources.requests.memory" "value" $res.requests.memory)) -}}
{{- $limMem := int64 (include "scheduler.bytesToInt" (dict "field" "scheduler.resources.limits.memory" "value" $res.limits.memory)) -}}
{{- if gt $reqMem $limMem -}}
  {{- fail "scheduler.resources.requests.memory must be <= limits.memory" -}}
{{- end -}}
{{- $reqEph := int64 (include "scheduler.bytesToInt" (dict "field" "scheduler.resources.requests.ephemeralStorage" "value" $res.requests.ephemeralStorage)) -}}
{{- $limEph := int64 (include "scheduler.bytesToInt" (dict "field" "scheduler.resources.limits.ephemeralStorage" "value" $res.limits.ephemeralStorage)) -}}
{{- if gt $reqEph $limEph -}}
  {{- fail "scheduler.resources.requests.ephemeralStorage must be <= limits.ephemeralStorage" -}}
{{- end -}}
{{- end -}}
