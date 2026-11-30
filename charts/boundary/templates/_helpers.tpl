{{/* Feature: WS1c, WS-UX-3a, WS-UX-4a */}}
{{/* Helper templates for charts/boundary (SPEC.md sections 4.2-4.6, 5.1-5.4, 5.10). */}}

{{- define "boundary.hasCore" -}}
{{- $inst := .Values.installation -}}
{{- if not (hasKey $inst "core") -}}
false
{{- else -}}
{{- $core := index $inst "core" -}}
{{- if or (not (kindIs "map" $core)) (empty $core) -}}
{{- fail "installation.core must be omitted or a complete object" -}}
{{- end -}}
{{- range $reqKey := list "kernel" "gateway" "telemetry" "kernelAudience" "trustDomain" "kernelSpiffeId" "controllerSpiffeId" "spiffeTrustBundleConfigMap" "metricsQuery" "usageKinds" -}}
{{- if or (not (hasKey $core $reqKey)) (empty (index $core $reqKey)) -}}
{{- fail (printf "installation.core.%s is required when installation.core is present" $reqKey) -}}
{{- end -}}
{{- end -}}
true
{{- end -}}
{{- end -}}

{{- define "boundary.requireInputs" -}}
{{- if empty .Values.installation -}}
{{- fail "installation values are required" -}}
{{- end -}}
{{- if empty .Values.stream -}}
{{- fail "stream values are required" -}}
{{- end -}}
{{- $streamName := required "stream.name is required" .Values.stream.name -}}
{{- if or (not (kindIs "string" $streamName)) (not (regexMatch "^[a-z]([a-z0-9-]{0,33}[a-z0-9])?$" $streamName)) -}}
{{- fail (printf "stream.name must be an RFC 1035 label of 1..=35 characters (^[a-z]([a-z0-9-]{0,33}[a-z0-9])?$), got %q" $streamName) -}}
{{- end -}}
{{- $instName := required "installation.name is required" .Values.installation.name -}}
{{- include "boundary.validateDnsLabel" (dict "name" "installation.name" "value" $instName) -}}
{{- if and .Values.stream.usesKernel (ne (include "boundary.hasCore" .) "true") -}}
{{- fail (printf "stream %q declares usesKernel: true but installation.core is absent" (.Values.stream.name | default "")) -}}
{{- end -}}
{{- $ctrl := required "installation.controller is required" .Values.installation.controller -}}
{{- if not (kindIs "map" $ctrl) -}}
{{- fail "installation.controller must be a map" -}}
{{- end -}}
{{- $ctrlNs := required "installation.controller.namespace is required" $ctrl.namespace -}}
{{- include "boundary.validateDnsLabel" (dict "name" "installation.controller.namespace" "value" $ctrlNs) -}}
{{- if hasPrefix "stream-" $ctrlNs -}}
{{- fail (printf "installation.controller.namespace %q must not collide with reserved stream-* prefix (W31)" $ctrlNs) -}}
{{- end -}}
{{- $ctrlSa := required "installation.controller.serviceAccount is required" $ctrl.serviceAccount -}}
{{- include "boundary.validateDnsSubdomain" (dict "name" "installation.controller.serviceAccount" "value" $ctrlSa) -}}
{{- end -}}

{{- define "boundary.namespace" -}}
{{- $name := required "stream.name is required" .Values.stream.name -}}
{{- printf "stream-%s" $name -}}
{{- end -}}

{{- define "boundary.releaseName" -}}
{{- $name := required "stream.name is required" .Values.stream.name -}}
{{- printf "vc-%s" $name -}}
{{- end -}}

{{- define "boundary.labelPrefix" -}}
{{- required "installation.labelPrefix is required" .Values.installation.labelPrefix -}}
{{- end -}}

{{- define "boundary.validateDnsLabel" -}}
{{- $name := .name -}}
{{- $val := .value -}}
{{- if not (kindIs "string" $val) -}}
{{- fail (printf "%s must be a string matching an RFC 1123 DNS label, got %v (%T)" $name $val $val) -}}
{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $val) -}}
{{- fail (printf "%s must be a valid RFC 1123 DNS label, got %q" $name $val) -}}
{{- end -}}
{{- end -}}

{{- define "boundary.validateRfc1035Label" -}}
{{- $name := .name -}}
{{- $val := .value -}}
{{- if not (kindIs "string" $val) -}}
{{- fail (printf "%s must be a string matching an RFC 1035 DNS label, got %v (%T)" $name $val $val) -}}
{{- end -}}
{{- if not (regexMatch "^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $val) -}}
{{- fail (printf "%s must be a valid RFC 1035 DNS label, got %q" $name $val) -}}
{{- end -}}
{{- end -}}

{{- define "boundary.validateDnsSubdomain" -}}
{{- $name := .name -}}
{{- $val := .value -}}
{{- if not (kindIs "string" $val) -}}
{{- fail (printf "%s must be a string matching an RFC 1123 DNS subdomain, got %v (%T)" $name $val $val) -}}
{{- end -}}
{{- if or (gt (len $val) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$" $val)) -}}
{{- fail (printf "%s must be a valid RFC 1123 DNS subdomain, got %q" $name $val) -}}
{{- end -}}
{{- end -}}

{{- define "boundary.commonLabels" -}}
{{- $prefix := include "boundary.labelPrefix" . -}}
app.kubernetes.io/part-of: workspace-boundary
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{ $prefix }}/stream: {{ .Values.stream.name | quote }}
{{- end -}}

{{- define "boundary.lifecycle" -}}
{{- $lc := required "stream.lifecycle is required" .Values.stream.lifecycle -}}
{{- if or (eq $lc "active") (eq $lc "draining") (eq $lc "sleeping") (eq $lc "detached") -}}
{{- $lc -}}
{{- else -}}
{{- fail (printf "invalid stream.lifecycle %q (expected active, draining, sleeping, or detached)" $lc) -}}
{{- end -}}
{{- end -}}

{{- define "boundary.replicas" -}}
{{- $lc := include "boundary.lifecycle" . -}}
{{- if or (eq $lc "active") (eq $lc "draining") -}}
1
{{- else -}}
0
{{- end -}}
{{- end -}}

{{- define "boundary.virtualServerUrl" -}}
{{- $ns := include "boundary.namespace" . -}}
{{- $release := include "boundary.releaseName" . -}}
{{- printf "https://%s.%s.svc:443" $release $ns -}}
{{- end -}}

{{- define "boundary.spiffeId" -}}
{{- $name := toString (required "stream.name is required" .Values.stream.name) -}}
{{- if or (contains "/" $name) (contains "*" $name) -}}
{{- fail (printf "invalid stream.name %q for exact 2-segment SPIFFE ID spiffe://<trustDomain>/stream/<name>" $name) -}}
{{- end -}}
{{- $trustDomain := toString (required "installation.core.trustDomain is required" .Values.installation.core.trustDomain) -}}
{{- if not (regexMatch "^[a-z0-9](?:[a-z0-9._-]{0,253}[a-z0-9])?$" $trustDomain) -}}
{{- fail (printf "invalid installation.core.trustDomain %q (must be a bare SPIFFE trust domain without scheme or '/')" $trustDomain) -}}
{{- end -}}
{{- printf "spiffe://%s/stream/%s" $trustDomain $name -}}
{{- end -}}

{{/* Scales a Kubernetes CPU quantity by multiplier with an integer millicore floor (for Karpenter NodePool capacity limits). */}}
{{- define "boundary.scaleCpuWithFloor" -}}
{{- $raw := toString .qty -}}
{{- $mult := int64 .mult -}}
{{- $floorMilli := int64 .floorMilli -}}
{{- $milli := int64 0 -}}
{{- if hasSuffix "m" $raw -}}
  {{- $num := trimSuffix "m" $raw -}}
  {{- if not (regexMatch "^[0-9]+$" $num) -}}
    {{- fail (printf "unsupported CPU quantity %q" $raw) -}}
  {{- end -}}
  {{- $milli = int64 $num -}}
{{- else -}}
  {{- if not (regexMatch "^[0-9]+(?:\\.[0-9]{1,3})?$" $raw) -}}
    {{- fail (printf "unsupported CPU quantity %q" $raw) -}}
  {{- end -}}
  {{- $milli = int64 (round (mulf (float64 $raw) 1000.0) 0) -}}
{{- end -}}
{{- $scaled := mul $milli $mult -}}
{{- if lt $scaled $floorMilli -}}
  {{- $scaled = $floorMilli -}}
{{- end -}}
{{- if eq (mod $scaled 1000) 0 -}}
  {{- printf "%d" (div $scaled 1000) -}}
{{- else -}}
  {{- printf "%dm" $scaled -}}
{{- end -}}
{{- end -}}

{{/* Scales a Kubernetes byte quantity by multiplier with a byte floor (for Karpenter NodePool capacity limits). */}}
{{- define "boundary.scaleByteWithFloor" -}}
{{- $raw := toString .qty -}}
{{- $multFactor := int64 .mult -}}
{{- $floorBytes := int64 .floorBytes -}}
{{- $num := regexFind "^[0-9]+(?:\\.[0-9]+)?" $raw -}}
{{- $suf := trimPrefix $num $raw -}}
{{- $units := dict
  "Ki" 1024
  "Mi" 1048576
  "Gi" 1073741824
  "Ti" 1099511627776
  "Pi" 1125899906842624
  "k" 1000
  "M" 1000000
  "G" 1000000000
  "T" 1000000000000
  "P" 1000000000000000
-}}
{{- if or (empty $num) (not (hasKey $units $suf)) -}}
  {{- fail (printf "unsupported byte quantity %q" $raw) -}}
{{- end -}}
{{- $bytes := int64 (round (mulf (float64 $num) (float64 (index $units $suf))) 0) -}}
{{- $scaled := mul $bytes $multFactor -}}
{{- if lt $scaled $floorBytes -}}
  {{- $scaled = $floorBytes -}}
{{- end -}}
{{- if eq (mod $scaled 1099511627776) 0 -}}
  {{- printf "%dTi" (div $scaled 1099511627776) -}}
{{- else if eq (mod $scaled 1073741824) 0 -}}
  {{- printf "%dGi" (div $scaled 1073741824) -}}
{{- else if eq (mod $scaled 1048576) 0 -}}
  {{- printf "%dMi" (div $scaled 1048576) -}}
{{- else if eq (mod $scaled 1024) 0 -}}
  {{- printf "%dKi" (div $scaled 1024) -}}
{{- else -}}
  {{- printf "%d" $scaled -}}
{{- end -}}
{{- end -}}

{{/* Returns the host namespace part of a `namespace/service` string. */}}
{{- define "boundary.serviceNamespace" -}}
{{- $parts := splitList "/" . -}}
{{- if ne (len $parts) 2 -}}
{{- fail (printf "expected namespace/service reference, got %q" .) -}}
{{- end -}}
{{- index $parts 0 -}}
{{- end -}}

{{/* Extracts the normalized lowercase hostname (without scheme, port, path, or trailing dot) from installation.identity.issuer. */}}
{{- define "boundary.identityHost" -}}
{{- $issuer := required "installation.identity.issuer is required" .Values.installation.identity.issuer -}}
{{- $hostname := get (urlParse $issuer) "hostname" -}}
{{- if not $hostname -}}
{{- fail (printf "cannot extract hostname from installation.identity.issuer %q" $issuer) -}}
{{- end -}}
{{- $clean := trimSuffix "." (lower $hostname) -}}
{{- if or (empty $clean) (gt (len $clean) 253) -}}
{{- fail (printf "installation.identity.issuer hostname must be 1..=253 characters, got %q" $issuer) -}}
{{- end -}}
{{- $clean -}}
{{- end -}}

{{/* Sums two Kubernetes CPU quantities (e.g., 500m + 25m -> 525m, 1 + 25m -> 1025m). */}}
{{- define "boundary.sumCpuQuantities" -}}
{{- $total := int64 0 -}}
{{- range $raw := list (toString .a) (toString .b) -}}
  {{- if regexMatch "^[0-9]+m$" $raw -}}
    {{- $total = add $total (int64 (trimSuffix "m" $raw)) -}}
  {{- else if regexMatch "^[0-9]+(?:\\.[0-9]{1,3})?$" $raw -}}
    {{- $total = add $total (int64 (round (mulf (float64 $raw) 1000.0) 0)) -}}
  {{- else -}}
    {{- fail (printf "unsupported CPU quantity %q" $raw) -}}
  {{- end -}}
{{- end -}}
{{- if eq (mod $total 1000) 0 -}}
{{- printf "%d" (div $total 1000) -}}
{{- else -}}
{{- printf "%dm" $total -}}
{{- end -}}
{{- end -}}

{{/* Sums two Kubernetes byte quantities (e.g., 5Gi + 20Gi -> 25Gi, 500Mi + 2Gi -> 2548Mi). */}}
{{- define "boundary.sumByteQuantities" -}}
{{- $a := toString .a -}}
{{- $b := toString .b -}}
{{- $numA := regexFind "^[0-9]+(?:\\.[0-9]+)?" $a -}}
{{- $sufA := trimPrefix $numA $a -}}
{{- $numB := regexFind "^[0-9]+(?:\\.[0-9]+)?" $b -}}
{{- $sufB := trimPrefix $numB $b -}}
{{- if and (not (contains "." $numA)) (not (contains "." $numB)) (eq $sufA $sufB) -}}
{{- printf "%d%s" (add (int64 $numA) (int64 $numB)) $sufA -}}
{{- else -}}
{{- $mult := dict
  "Ki" 1024
  "Mi" 1048576
  "Gi" 1073741824
  "Ti" 1099511627776
  "Pi" 1125899906842624
  "k" 1000
  "M" 1000000
  "G" 1000000000
  "T" 1000000000000
  "P" 1000000000000000
-}}
{{- if not (hasKey $mult $sufA) -}}
{{- fail (printf "unsupported byte quantity suffix %q in %q" $sufA $a) -}}
{{- end -}}
{{- if not (hasKey $mult $sufB) -}}
{{- fail (printf "unsupported byte quantity suffix %q in %q" $sufB $b) -}}
{{- end -}}
{{- $bytesA := int64 (round (mulf (float64 $numA) (float64 (index $mult $sufA))) 0) -}}
{{- $bytesB := int64 (round (mulf (float64 $numB) (float64 (index $mult $sufB))) 0) -}}
{{- $total := add $bytesA $bytesB -}}
{{- if eq (mod $total 1099511627776) 0 -}}
{{- printf "%dTi" (div $total 1099511627776) -}}
{{- else if eq (mod $total 1073741824) 0 -}}
{{- printf "%dGi" (div $total 1073741824) -}}
{{- else if eq (mod $total 1048576) 0 -}}
{{- printf "%dMi" (div $total 1048576) -}}
{{- else if eq (mod $total 1024) 0 -}}
{{- printf "%dKi" (div $total 1024) -}}
{{- else if eq (mod $total 1000000000) 0 -}}
{{- printf "%dG" (div $total 1000000000) -}}
{{- else if eq (mod $total 1000000) 0 -}}
{{- printf "%dM" (div $total 1000000) -}}
{{- else if eq (mod $total 1000) 0 -}}
{{- printf "%dk" (div $total 1000) -}}
{{- else -}}
{{- printf "%d" $total -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Validates installation.pools.controlPlane (closed keys + optional 1..=8 unique tolerations) and renders YAML list entries when present. */}}
{{- define "boundary.controlPlaneTolerationsYaml" -}}
{{- $inst := .Values.installation -}}
{{- if or (not (hasKey $inst "pools")) (not (kindIs "map" $inst.pools)) -}}
  {{- fail "installation.pools must be a map" -}}
{{- end -}}
{{- if or (not (hasKey $inst.pools "controlPlane")) (not (kindIs "map" $inst.pools.controlPlane)) -}}
  {{- fail "installation.pools.controlPlane must be a map" -}}
{{- end -}}
{{- $cp := $inst.pools.controlPlane -}}
{{- range $cpKey, $_ := $cp -}}
  {{- if and (ne $cpKey "nodeSelector") (ne $cpKey "tolerations") -}}
    {{- fail (printf "unexpected property installation.pools.controlPlane.%s" $cpKey) -}}
  {{- end -}}
{{- end -}}
{{- if hasKey $cp "tolerations" -}}
  {{- $raw := index $cp "tolerations" -}}
  {{- if not (kindIs "slice" $raw) -}}
    {{- fail "installation.pools.controlPlane.tolerations must be a list of 1..=8 toleration objects when present" -}}
  {{- end -}}
  {{- if or (lt (len $raw) 1) (gt (len $raw) 8) -}}
    {{- fail "installation.pools.controlPlane.tolerations must contain between 1 and 8 entries when present" -}}
  {{- end -}}
  {{- $seen := dict -}}
  {{- $lines := list -}}
  {{- range $idx, $tol := $raw -}}
    {{- if not (kindIs "map" $tol) -}}
      {{- fail (printf "installation.pools.controlPlane.tolerations[%d] must be a mapping" $idx) -}}
    {{- end -}}
    {{- range $tk, $_ := $tol -}}
      {{- if not (has $tk (list "key" "operator" "value" "effect")) -}}
        {{- fail (printf "unexpected property installation.pools.controlPlane.tolerations[%d].%s" $idx $tk) -}}
      {{- end -}}
    {{- end -}}
    {{- if not (hasKey $tol "key") -}}
      {{- fail (printf "installation.pools.controlPlane.tolerations[%d].key is required" $idx) -}}
    {{- end -}}
    {{- $tKey := index $tol "key" -}}
    {{- if or (not (kindIs "string" $tKey)) (lt (len $tKey) 1) (gt (len $tKey) 317) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $tKey)) -}}
      {{- fail (printf "installation.pools.controlPlane.tolerations[%d].key must be a non-empty valid Kubernetes taint key, got %v" $idx $tKey) -}}
    {{- end -}}
    {{- $keyParts := splitList "/" $tKey -}}
    {{- if and (eq (len $keyParts) 2) (gt (len (index $keyParts 0)) 253) -}}
      {{- fail (printf "installation.pools.controlPlane.tolerations[%d].key prefix exceeds 253 characters" $idx) -}}
    {{- end -}}
    {{- if not (hasKey $tol "operator") -}}
      {{- fail (printf "installation.pools.controlPlane.tolerations[%d].operator is required" $idx) -}}
    {{- end -}}
    {{- $tOp := index $tol "operator" -}}
    {{- if or (not (kindIs "string" $tOp)) (not (has $tOp (list "Equal" "Exists"))) -}}
      {{- fail (printf "installation.pools.controlPlane.tolerations[%d].operator must be Equal or Exists, got %v" $idx $tOp) -}}
    {{- end -}}
    {{- if not (hasKey $tol "effect") -}}
      {{- fail (printf "installation.pools.controlPlane.tolerations[%d].effect is required" $idx) -}}
    {{- end -}}
    {{- $tEff := index $tol "effect" -}}
    {{- if or (not (kindIs "string" $tEff)) (not (has $tEff (list "NoSchedule" "PreferNoSchedule" "NoExecute"))) -}}
      {{- fail (printf "installation.pools.controlPlane.tolerations[%d].effect must be NoSchedule, PreferNoSchedule, or NoExecute, got %v" $idx $tEff) -}}
    {{- end -}}
    {{- $hasVal := false -}}
    {{- $tVal := "" -}}
    {{- if eq $tOp "Equal" -}}
      {{- if not (hasKey $tol "value") -}}
        {{- fail (printf "installation.pools.controlPlane.tolerations[%d].value is required when operator is Equal" $idx) -}}
      {{- end -}}
      {{- $tVal = index $tol "value" -}}
      {{- if or (not (kindIs "string" $tVal)) (lt (len $tVal) 1) (gt (len $tVal) 63) (not (regexMatch "^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $tVal)) -}}
        {{- fail (printf "installation.pools.controlPlane.tolerations[%d].value must be a non-empty valid Kubernetes taint value, got %v" $idx $tVal) -}}
      {{- end -}}
      {{- $hasVal = true -}}
    {{- else -}}
      {{- if hasKey $tol "value" -}}
        {{- fail (printf "installation.pools.controlPlane.tolerations[%d].value must be omitted when operator is Exists" $idx) -}}
      {{- end -}}
    {{- end -}}
    {{- $dedupKey := toJson $tol -}}
    {{- if hasKey $seen $dedupKey -}}
      {{- fail (printf "installation.pools.controlPlane.tolerations[%d] duplicates an earlier toleration entry" $idx) -}}
    {{- end -}}
    {{- $_ := set $seen $dedupKey true -}}
    {{- $lines = append $lines (printf "- key: %s" ($tKey | quote)) -}}
    {{- $lines = append $lines (printf "  operator: %s" ($tOp | quote)) -}}
    {{- if $hasVal -}}
      {{- $lines = append $lines (printf "  value: %s" ($tVal | quote)) -}}
    {{- end -}}
    {{- $lines = append $lines (printf "  effect: %s" ($tEff | quote)) -}}
  {{- end -}}
  {{- join "\n" $lines -}}
{{- end -}}
{{- end -}}

{{- /*
Render scope selector allowing charts/installation to split per-Stream gateway objects
(HTTPRoute + AgentgatewayPolicy in installation.core.gateway.service's namespace) into a dedicated
gateway-only AppProject (SPEC.md §§4.4, 7.3) while keeping direct chart renders ("all") unchanged.
*/ -}}
{{- define "boundary.renderScope" -}}
{{- $scope := .Values.renderScope | default "all" -}}
{{- if not (or (eq $scope "all") (eq $scope "stream") (eq $scope "gateway")) -}}
  {{- fail (printf "renderScope must be one of all, stream, or gateway, got %q" (toString $scope)) -}}
{{- end -}}
{{- $scope -}}
{{- end -}}

{{- define "boundary.includeStream" -}}
{{- $scope := include "boundary.renderScope" . -}}
{{- if or (eq $scope "all") (eq $scope "stream") -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- define "boundary.includeGateway" -}}
{{- $scope := include "boundary.renderScope" . -}}
{{- if or (eq $scope "all") (eq $scope "gateway") -}}true{{- else -}}false{{- end -}}
{{- end -}}

{{- /*
Feature: WS-ENT-4
Shared fail-closed validator for optional `stream.pushBroker` zero-egress sandboxed isolation profile
(SPEC.md section 8.7). Called before BOTH `networkpolicies.yaml` and `gateway.yaml` so `renderScope: gateway`,
`renderScope: stream`, and `renderScope: all` enforce identical fail-closed semantics on malformed/empty/null
`pushBroker` declarations and field-parity constraints.
Returns "true" when a valid pushBroker profile is configured, "false" when `pushBroker` is omitted.
*/ -}}
{{- define "boundary.validatePushBroker" -}}
{{- $inst := .Values.installation -}}
{{- $stream := .Values.stream -}}
{{- $hasCore := eq (include "boundary.hasCore" .) "true" -}}
{{- if not (hasKey $stream "pushBroker") -}}
false
{{- else -}}
  {{- $rawPb := index $stream "pushBroker" -}}
  {{- if or (not (kindIs "map" $rawPb)) (empty $rawPb) -}}
    {{- fail "stream.pushBroker must be a non-empty mapping when present (SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- range $pbk, $_ := $rawPb -}}
    {{- if not (has $pbk (list "zeroEgress" "ingressPort" "allowedCallerNamespace" "allowedCallerPodSelector" "allowedCallerSpiffeIds")) -}}
      {{- fail (printf "stream.pushBroker contains unexpected property %q (SPEC.md section 8.7)" $pbk) -}}
    {{- end -}}
  {{- end -}}
  {{- if not (and (hasKey $rawPb "zeroEgress") (kindIs "bool" (index $rawPb "zeroEgress")) (eq (index $rawPb "zeroEgress") true)) -}}
    {{- fail "stream.pushBroker.zeroEgress must be true (SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- if ne (toString ($stream.runtime | default "")) "sandboxed" -}}
    {{- fail "stream.pushBroker zero-egress profile requires stream.runtime: sandboxed (SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- if or (not (hasKey $stream "usesKernel")) (not (kindIs "bool" (index $stream "usesKernel"))) (eq (index $stream "usesKernel") true) -}}
    {{- fail "stream.pushBroker zero-egress profile requires stream.usesKernel: false (SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- if not (hasKey $stream "modelTokensPerDay") -}}
    {{- fail "stream.pushBroker zero-egress profile requires stream.modelTokensPerDay: 0 (SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- $rawPbTok := index $stream "modelTokensPerDay" -}}
  {{- if not (or (kindIs "int" $rawPbTok) (kindIs "int64" $rawPbTok) (kindIs "float64" $rawPbTok)) -}}
    {{- fail (printf "stream.pushBroker zero-egress profile requires integer stream.modelTokensPerDay: 0, got %T" $rawPbTok) -}}
  {{- end -}}
  {{- $pbTok := int64 $rawPbTok -}}
  {{- if or (ne (float64 $pbTok) (float64 $rawPbTok)) (ne $pbTok 0) -}}
    {{- fail (printf "stream.pushBroker zero-egress profile requires whole integer stream.modelTokensPerDay: 0, got %v" $rawPbTok) -}}
  {{- end -}}
  {{- if not (hasKey $stream "offers") -}}
    {{- fail "stream.pushBroker zero-egress profile requires stream.offers: [] (SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- $rawOffers := index $stream "offers" -}}
  {{- if or (not (kindIs "slice" $rawOffers)) (gt (len $rawOffers) 0) -}}
    {{- fail "stream.pushBroker zero-egress profile forbids stream.offers (must be empty list []; SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- if not (hasKey $stream "reaches") -}}
    {{- fail "stream.pushBroker zero-egress profile requires stream.reaches: [] (SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- $rawReaches := index $stream "reaches" -}}
  {{- if or (not (kindIs "slice" $rawReaches)) (gt (len $rawReaches) 0) -}}
    {{- fail "stream.pushBroker zero-egress profile forbids stream.reaches (must be empty list []; SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- if hasKey $stream "applications" -}}
    {{- fail "stream.pushBroker zero-egress profile forbids stream.applications (SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- if hasKey $stream "terminal" -}}
    {{- fail "stream.pushBroker zero-egress profile forbids stream.terminal (SPEC.md sections 5.10, 8.7)" -}}
  {{- end -}}
  {{- if not (hasKey $rawPb "ingressPort") -}}
    {{- fail "stream.pushBroker.ingressPort is required (SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- $rawPort := index $rawPb "ingressPort" -}}
  {{- if not (or (kindIs "int" $rawPort) (kindIs "int64" $rawPort) (kindIs "float64" $rawPort)) -}}
    {{- fail (printf "stream.pushBroker.ingressPort must be an integer in 1..65535, got %v" $rawPort) -}}
  {{- end -}}
  {{- $pbIngressPort := int64 $rawPort -}}
  {{- if or (ne (float64 $pbIngressPort) (float64 $rawPort)) (lt $pbIngressPort 1) (gt $pbIngressPort 65535) -}}
    {{- fail (printf "stream.pushBroker.ingressPort must be in 1..65535, got %v" $rawPort) -}}
  {{- end -}}
  {{- if not (hasKey $rawPb "allowedCallerNamespace") -}}
    {{- fail "stream.pushBroker.allowedCallerNamespace is required (SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- $pbCallerNs := index $rawPb "allowedCallerNamespace" -}}
  {{- if not (kindIs "string" $pbCallerNs) -}}
    {{- fail (printf "stream.pushBroker.allowedCallerNamespace must be a string, got %T" $pbCallerNs) -}}
  {{- end -}}
  {{- include "boundary.validateDnsLabel" (dict "name" "stream.pushBroker.allowedCallerNamespace" "value" $pbCallerNs) -}}
  {{- if hasPrefix "stream-" $pbCallerNs -}}
    {{- fail (printf "stream.pushBroker.allowedCallerNamespace %q must not start with stream-" $pbCallerNs) -}}
  {{- end -}}
  {{- if not (hasKey $rawPb "allowedCallerPodSelector") -}}
    {{- fail "stream.pushBroker.allowedCallerPodSelector is required (SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- $pbCallerSel := index $rawPb "allowedCallerPodSelector" -}}
  {{- if or (not (kindIs "map" $pbCallerSel)) (eq (len $pbCallerSel) 0) -}}
    {{- fail "stream.pushBroker.allowedCallerPodSelector must be a non-empty label map" -}}
  {{- end -}}
  {{- range $k, $v := $pbCallerSel -}}
    {{- if or (gt (len $k) 317) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $k)) -}}
      {{- fail (printf "stream.pushBroker.allowedCallerPodSelector contains invalid Kubernetes label key %q" $k) -}}
    {{- end -}}
    {{- $kParts := splitList "/" $k -}}
    {{- if and (eq (len $kParts) 2) (gt (len (index $kParts 0)) 253) -}}
      {{- fail (printf "stream.pushBroker.allowedCallerPodSelector key %q prefix exceeds 253 characters" $k) -}}
    {{- end -}}
    {{- if or (hasPrefix "io.kubernetes." $k) (hasPrefix "io.cilium." $k) -}}
      {{- fail (printf "stream.pushBroker.allowedCallerPodSelector forbids reserved Kubernetes/Cilium identity key %q" $k) -}}
    {{- end -}}
    {{- if or (not (kindIs "string" $v)) (gt (len $v) 63) (not (regexMatch "^([A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?$" $v)) -}}
      {{- fail (printf "stream.pushBroker.allowedCallerPodSelector[%q] contains invalid Kubernetes label value %v" $k $v) -}}
    {{- end -}}
  {{- end -}}
  {{- if not (hasKey $rawPb "allowedCallerSpiffeIds") -}}
    {{- fail "stream.pushBroker.allowedCallerSpiffeIds is required (SPEC.md section 8.7)" -}}
  {{- end -}}
  {{- $rawIds := index $rawPb "allowedCallerSpiffeIds" -}}
  {{- if or (not (kindIs "slice" $rawIds)) (eq (len $rawIds) 0) (gt (len $rawIds) 16) -}}
    {{- fail "stream.pushBroker.allowedCallerSpiffeIds must contain 1..=16 unique SPIFFE IDs" -}}
  {{- end -}}
  {{- $seenIds := dict -}}
  {{- range $idx, $sid := $rawIds -}}
    {{- if or (not (kindIs "string" $sid)) (gt (len $sid) 2048) (not (regexMatch "^spiffe://[a-z0-9]([a-z0-9._-]{0,253}[a-z0-9])?(/[A-Za-z0-9._-]+)+$" $sid)) (regexMatch "/\\.{1,2}(/|$)" $sid) -}}
      {{- fail (printf "stream.pushBroker.allowedCallerSpiffeIds[%d] must be a valid SPIFFE ID (<= 2048 chars, no dot segments), got %v" $idx $sid) -}}
    {{- end -}}
    {{- if $hasCore -}}
      {{- $tdPrefix := printf "spiffe://%s/" $inst.core.trustDomain -}}
      {{- if not (hasPrefix $tdPrefix $sid) -}}
        {{- fail (printf "stream.pushBroker.allowedCallerSpiffeIds[%d] (%q) must lie under %s" $idx $sid $tdPrefix) -}}
      {{- end -}}
    {{- end -}}
    {{- if regexMatch "(?i)^spiffe://[^/]+/stream(/|$)" $sid -}}
      {{- fail (printf "stream.pushBroker.allowedCallerSpiffeIds[%d] (%q) must not name a /stream/* identity" $idx $sid) -}}
    {{- end -}}
    {{- if hasKey $seenIds $sid -}}
      {{- fail (printf "stream.pushBroker.allowedCallerSpiffeIds contains duplicate entry %q" $sid) -}}
    {{- end -}}
    {{- $_ := set $seenIds $sid true -}}
  {{- end -}}
true
{{- end -}}
{{- end -}}

{{- /*
Feature: WS-UX-3a
Shared fail-closed validator for optional `stream.terminal` interactive per-person TUI workbench contract
(SPEC.md sections 4.3, 5.8, 5.9, 5.10). Enforces closed keys, numeric bounds, defaults-aware cross-field
constraints (`maxTotalSessions >= maxSessionsPerUser`, `warmPoolSize <= maxTotalSessions`), mutual
exclusions (`isolatedConfirmationOrigin: true` and `pushBroker`), required `installation.entry.appDomain`,
and non-collision with `applications[]`, `mcp`, `offers[]`, `kube-system`, `mcp-ingress`, and `/oauth2/`.
Returns "true" when a valid `stream.terminal` mapping is present, "false" when omitted.
*/ -}}
{{- define "boundary.validateTerminal" -}}
{{- $inst := .Values.installation -}}
{{- $stream := .Values.stream -}}
{{- if not (hasKey $stream "terminal") -}}
false
{{- else -}}
  {{- $rawTerm := index $stream "terminal" -}}
  {{- if or (not (kindIs "map" $rawTerm)) (empty $rawTerm) -}}
    {{- fail "stream.terminal must be a non-empty mapping when present (SPEC.md section 5.10)" -}}
  {{- end -}}
  {{- if hasKey $stream "pushBroker" -}}
    {{- fail "stream.pushBroker zero-egress profile forbids stream.terminal (SPEC.md sections 5.10, 8.7)" -}}
  {{- end -}}
  {{- if and (hasKey $stream "isolatedConfirmationOrigin") (eq (index $stream "isolatedConfirmationOrigin") true) -}}
    {{- fail "stream.terminal is forbidden when stream.isolatedConfirmationOrigin is true (W5, SPEC.md section 5.10)" -}}
  {{- end -}}
  {{- range $tk, $_ := $rawTerm -}}
    {{- if not (has $tk (list "namespace" "service" "port" "path" "roles" "maxSessionsPerUser" "maxTotalSessions" "warmPoolSize" "idleTimeoutMinutes" "allowNativeAttach" "cockpitSplitPane" "desktop")) -}}
      {{- fail (printf "stream.terminal contains unexpected property %q (SPEC.md section 5.10)" $tk) -}}
    {{- end -}}
  {{- end -}}
  {{- if or (not (hasKey $inst "entry")) (not (kindIs "map" $inst.entry)) (not (hasKey $inst.entry "appDomain")) (empty (index $inst.entry "appDomain")) -}}
    {{- fail "installation.entry.appDomain is required when stream.terminal is declared (SPEC.md section 5.10)" -}}
  {{- end -}}
  {{- if not (hasKey $rawTerm "namespace") -}}
    {{- fail "stream.terminal.namespace is required (SPEC.md section 5.10)" -}}
  {{- end -}}
  {{- $termNs := index $rawTerm "namespace" -}}
  {{- include "boundary.validateDnsLabel" (dict "name" "stream.terminal.namespace" "value" $termNs) -}}
  {{- if eq $termNs "kube-system" -}}
    {{- fail "stream.terminal.namespace must not be \"kube-system\" (SPEC.md section 5.10)" -}}
  {{- end -}}
  {{- if not (hasKey $rawTerm "service") -}}
    {{- fail "stream.terminal.service is required (SPEC.md section 5.10)" -}}
  {{- end -}}
  {{- $termSvc := index $rawTerm "service" -}}
  {{- if or (not (kindIs "string" $termSvc)) (not (regexMatch "^[a-z]([a-z0-9-]{0,57}[a-z0-9])?$" $termSvc)) -}}
    {{- fail (printf "stream.terminal.service %v must be an RFC 1035 label of 1..=59 characters (SPEC.md section 5.10)" $termSvc) -}}
  {{- end -}}
  {{- if eq $termSvc "mcp-ingress" -}}
    {{- fail "stream.terminal.service \"mcp-ingress\" is reserved (SPEC.md section 5.10)" -}}
  {{- end -}}
  {{- if not (hasKey $rawTerm "port") -}}
    {{- fail "stream.terminal.port is required (SPEC.md section 5.10)" -}}
  {{- end -}}
  {{- $rawPort := index $rawTerm "port" -}}
  {{- if not (or (kindIs "int" $rawPort) (kindIs "int64" $rawPort) (kindIs "float64" $rawPort)) -}}
    {{- fail (printf "stream.terminal.port must be an integer in 1..65535, got %v" $rawPort) -}}
  {{- end -}}
  {{- $termPort := int64 $rawPort -}}
  {{- if or (ne (float64 $termPort) (float64 $rawPort)) (lt $termPort 1) (gt $termPort 65535) -}}
    {{- fail (printf "stream.terminal.port must be in 1..65535, got %v" $rawPort) -}}
  {{- end -}}
  {{- $termPath := "/terminal/" -}}
  {{- if hasKey $rawTerm "path" -}}
    {{- $rawPath := index $rawTerm "path" -}}
    {{- if or (not (kindIs "string" $rawPath)) (lt (len $rawPath) 1) (gt (len $rawPath) 256) (not (regexMatch "^/([A-Za-z0-9_~-][A-Za-z0-9._~-]*/)*$" $rawPath)) -}}
      {{- fail (printf "stream.terminal.path %v must start and end with / and hold only URL-safe segments (1..=256 chars)" $rawPath) -}}
    {{- end -}}
    {{- if hasPrefix "/oauth2/" $rawPath -}}
      {{- fail (printf "stream.terminal.path %q must not be under /oauth2/, which the login proxy serves" $rawPath) -}}
    {{- end -}}
    {{- $termPath = $rawPath -}}
  {{- end -}}
  {{- if not (hasKey $rawTerm "roles") -}}
    {{- fail "stream.terminal.roles is required (SPEC.md section 5.10)" -}}
  {{- end -}}
  {{- $rawRoles := index $rawTerm "roles" -}}
  {{- if or (not (kindIs "slice" $rawRoles)) (lt (len $rawRoles) 1) (gt (len $rawRoles) 32) -}}
    {{- fail "stream.terminal.roles must contain 1..=32 unique DNS-label roles (SPEC.md section 5.10)" -}}
  {{- end -}}
  {{- $seenRoles := dict -}}
  {{- range $idx, $role := $rawRoles -}}
    {{- include "boundary.validateDnsLabel" (dict "name" (printf "stream.terminal.roles[%d]" $idx) "value" $role) -}}
    {{- if hasKey $seenRoles $role -}}
      {{- fail (printf "stream.terminal.roles contains duplicate role %q" $role) -}}
    {{- end -}}
    {{- $_ := set $seenRoles $role true -}}
  {{- end -}}
  {{- $maxPerUser := int64 4 -}}
  {{- if hasKey $rawTerm "maxSessionsPerUser" -}}
    {{- $rawVal := index $rawTerm "maxSessionsPerUser" -}}
    {{- if not (or (kindIs "int" $rawVal) (kindIs "int64" $rawVal) (kindIs "float64" $rawVal)) -}}
      {{- fail (printf "stream.terminal.maxSessionsPerUser must be an integer in 1..8, got %v" $rawVal) -}}
    {{- end -}}
    {{- $maxPerUser = int64 $rawVal -}}
    {{- if or (ne (float64 $maxPerUser) (float64 $rawVal)) (lt $maxPerUser 1) (gt $maxPerUser 8) -}}
      {{- fail (printf "stream.terminal.maxSessionsPerUser must be in 1..8, got %v" $rawVal) -}}
    {{- end -}}
  {{- end -}}
  {{- $maxTotal := int64 16 -}}
  {{- if hasKey $rawTerm "maxTotalSessions" -}}
    {{- $rawVal := index $rawTerm "maxTotalSessions" -}}
    {{- if not (or (kindIs "int" $rawVal) (kindIs "int64" $rawVal) (kindIs "float64" $rawVal)) -}}
      {{- fail (printf "stream.terminal.maxTotalSessions must be an integer in 1..64, got %v" $rawVal) -}}
    {{- end -}}
    {{- $maxTotal = int64 $rawVal -}}
    {{- if or (ne (float64 $maxTotal) (float64 $rawVal)) (lt $maxTotal 1) (gt $maxTotal 64) -}}
      {{- fail (printf "stream.terminal.maxTotalSessions must be in 1..64, got %v" $rawVal) -}}
    {{- end -}}
  {{- end -}}
  {{- $warmPool := int64 3 -}}
  {{- if hasKey $rawTerm "warmPoolSize" -}}
    {{- $rawVal := index $rawTerm "warmPoolSize" -}}
    {{- if not (or (kindIs "int" $rawVal) (kindIs "int64" $rawVal) (kindIs "float64" $rawVal)) -}}
      {{- fail (printf "stream.terminal.warmPoolSize must be an integer in 0..8, got %v" $rawVal) -}}
    {{- end -}}
    {{- $warmPool = int64 $rawVal -}}
    {{- if or (ne (float64 $warmPool) (float64 $rawVal)) (lt $warmPool 0) (gt $warmPool 8) -}}
      {{- fail (printf "stream.terminal.warmPoolSize must be in 0..8, got %v" $rawVal) -}}
    {{- end -}}
  {{- end -}}
  {{- $idleMin := int64 60 -}}
  {{- if hasKey $rawTerm "idleTimeoutMinutes" -}}
    {{- $rawVal := index $rawTerm "idleTimeoutMinutes" -}}
    {{- if not (or (kindIs "int" $rawVal) (kindIs "int64" $rawVal) (kindIs "float64" $rawVal)) -}}
      {{- fail (printf "stream.terminal.idleTimeoutMinutes must be an integer in 5..1440, got %v" $rawVal) -}}
    {{- end -}}
    {{- $idleMin = int64 $rawVal -}}
    {{- if or (ne (float64 $idleMin) (float64 $rawVal)) (lt $idleMin 5) (gt $idleMin 1440) -}}
      {{- fail (printf "stream.terminal.idleTimeoutMinutes must be in 5..1440, got %v" $rawVal) -}}
    {{- end -}}
  {{- end -}}
  {{- if lt $maxTotal $maxPerUser -}}
    {{- fail (printf "stream.terminal.maxTotalSessions (%d) must be >= maxSessionsPerUser (%d)" $maxTotal $maxPerUser) -}}
  {{- end -}}
  {{- if gt $warmPool $maxTotal -}}
    {{- fail (printf "stream.terminal.warmPoolSize (%d) must be <= maxTotalSessions (%d)" $warmPool $maxTotal) -}}
  {{- end -}}
  {{- if hasKey $rawTerm "allowNativeAttach" -}}
    {{- if not (kindIs "bool" (index $rawTerm "allowNativeAttach")) -}}
      {{- fail (printf "stream.terminal.allowNativeAttach must be a boolean, got %v" (index $rawTerm "allowNativeAttach")) -}}
    {{- end -}}
  {{- end -}}
  {{- if hasKey $rawTerm "cockpitSplitPane" -}}
    {{- if not (kindIs "bool" (index $rawTerm "cockpitSplitPane")) -}}
      {{- fail (printf "stream.terminal.cockpitSplitPane must be a boolean, got %v" (index $rawTerm "cockpitSplitPane")) -}}
    {{- end -}}
  {{- end -}}
  {{- $hasDesktopObj := false -}}
  {{- $deskPath := "/desktop/" -}}
  {{- if hasKey $rawTerm "desktop" -}}
    {{- $rawDesk := index $rawTerm "desktop" -}}
    {{- if not (kindIs "map" $rawDesk) -}}
      {{- fail "stream.terminal.desktop must be a mapping when present (SPEC.md section 5.10)" -}}
    {{- end -}}
    {{- $hasDesktopObj = true -}}
    {{- range $dk, $_ := $rawDesk -}}
      {{- if not (has $dk (list "enabled" "path" "codexMode" "storageMode" "routingJudge" "workVolume")) -}}
        {{- fail (printf "stream.terminal.desktop contains unexpected property %q (SPEC.md section 5.10)" $dk) -}}
      {{- end -}}
    {{- end -}}
    {{- if hasKey $rawDesk "enabled" -}}
      {{- if not (kindIs "bool" (index $rawDesk "enabled")) -}}
        {{- fail (printf "stream.terminal.desktop.enabled must be a boolean, got %v" (index $rawDesk "enabled")) -}}
      {{- end -}}
    {{- end -}}
    {{- if hasKey $rawDesk "path" -}}
      {{- $rawDeskPath := index $rawDesk "path" -}}
      {{- if or (not (kindIs "string" $rawDeskPath)) (lt (len $rawDeskPath) 3) (gt (len $rawDeskPath) 256) (not (regexMatch "^/(?:[A-Za-z0-9_~-][A-Za-z0-9._~-]*/)+$" $rawDeskPath)) -}}
        {{- fail (printf "stream.terminal.desktop.path %v must be a non-root path starting and ending with / holding only URL-safe segments (3..=256 chars)" $rawDeskPath) -}}
      {{- end -}}
      {{- if hasPrefix "/oauth2/" $rawDeskPath -}}
        {{- fail (printf "stream.terminal.desktop.path %q must not be under /oauth2/, which the login proxy serves" $rawDeskPath) -}}
      {{- end -}}
      {{- $deskPath = $rawDeskPath -}}
    {{- end -}}
    {{- if or (eq $deskPath $termPath) (eq $termPath "/") (hasPrefix $termPath $deskPath) (hasPrefix $deskPath $termPath) -}}
      {{- fail (printf "stream.terminal.desktop.path %q collides or overlaps with stream.terminal.path %q (SPEC.md section 5.10)" $deskPath $termPath) -}}
    {{- end -}}
    {{- if hasKey $rawDesk "codexMode" -}}
      {{- $rawCodexMode := index $rawDesk "codexMode" -}}
      {{- if or (not (kindIs "string" $rawCodexMode)) (not (has $rawCodexMode (list "pod" "tab"))) -}}
        {{- fail (printf "stream.terminal.desktop.codexMode must be pod or tab, got %v" $rawCodexMode) -}}
      {{- end -}}
    {{- end -}}
    {{- $deskStorage := "ephemeral" -}}
    {{- if hasKey $rawDesk "storageMode" -}}
      {{- $rawStorage := index $rawDesk "storageMode" -}}
      {{- if or (not (kindIs "string" $rawStorage)) (not (has $rawStorage (list "ephemeral" "browser-cache"))) -}}
        {{- fail (printf "stream.terminal.desktop.storageMode must be ephemeral or browser-cache, got %v" $rawStorage) -}}
      {{- end -}}
      {{- $deskStorage = $rawStorage -}}
    {{- end -}}
    {{- if eq $deskStorage "browser-cache" -}}
      {{- $dataClasses := $inst.dataClasses | default list -}}
      {{- $clearance := index $inst "hostedModelClearance" | default "" -}}
      {{- $streamDc := index $stream "dataClass" | default "" -}}
      {{- $sIdx := -1 -}}
      {{- $cIdx := -1 -}}
      {{- range $idx, $cls := $dataClasses -}}
        {{- if eq (toString $cls) (toString $streamDc) -}}{{- $sIdx = $idx -}}{{- end -}}
        {{- if eq (toString $cls) (toString $clearance) -}}{{- $cIdx = $idx -}}{{- end -}}
      {{- end -}}
      {{- if or (eq (len $dataClasses) 0) (lt $sIdx 0) (lt $cIdx 0) (gt $sIdx $cIdx) -}}
        {{- fail (printf "stream.terminal.desktop.storageMode \"browser-cache\" is refused fail-closed: stream.dataClass %q exceeds installation.hostedModelClearance %q (W10, SPEC.md section 5.10)" $streamDc $clearance) -}}
      {{- end -}}
    {{- end -}}
    {{- $deskJudge := "table-only" -}}
    {{- if hasKey $rawDesk "routingJudge" -}}
      {{- $rawJudge := index $rawDesk "routingJudge" -}}
      {{- if or (not (kindIs "string" $rawJudge)) (not (has $rawJudge (list "table-only" "gateway-systemone"))) -}}
        {{- fail (printf "stream.terminal.desktop.routingJudge must be table-only or gateway-systemone, got %v" $rawJudge) -}}
      {{- end -}}
      {{- $deskJudge = $rawJudge -}}
    {{- end -}}
    {{- if and (eq $deskJudge "gateway-systemone") (ne (include "boundary.hasCore" .) "true") -}}
      {{- fail "stream.terminal.desktop.routingJudge \"gateway-systemone\" requires installation.core (W20, SPEC.md section 5.10)" -}}
    {{- end -}}
    {{- if hasKey $rawDesk "workVolume" -}}
      {{- $rawWv := index $rawDesk "workVolume" -}}
      {{- if not (kindIs "map" $rawWv) -}}
        {{- fail "stream.terminal.desktop.workVolume must be a mapping when present (SPEC.md section 5.10)" -}}
      {{- end -}}
      {{- range $wk, $_ := $rawWv -}}
        {{- if not (has $wk (list "mode" "size")) -}}
          {{- fail (printf "stream.terminal.desktop.workVolume contains unexpected property %q (SPEC.md section 5.10)" $wk) -}}
        {{- end -}}
      {{- end -}}
      {{- if not (hasKey $rawWv "mode") -}}
        {{- fail "stream.terminal.desktop.workVolume.mode is required when workVolume is declared (SPEC.md section 5.10)" -}}
      {{- end -}}
      {{- $wvMode := index $rawWv "mode" -}}
      {{- if or (not (kindIs "string" $wvMode)) (not (has $wvMode (list "ephemeral" "persistent-per-user"))) -}}
        {{- fail (printf "stream.terminal.desktop.workVolume.mode must be ephemeral or persistent-per-user, got %v" $wvMode) -}}
      {{- end -}}
      {{- if eq $wvMode "persistent-per-user" -}}
        {{- if not (hasKey $rawWv "size") -}}
          {{- fail "stream.terminal.desktop.workVolume.size is required when workVolume.mode is persistent-per-user (SPEC.md section 5.10)" -}}
        {{- end -}}
        {{- $wvSize := index $rawWv "size" -}}
        {{- if or (not (kindIs "string" $wvSize)) (lt (len $wvSize) 2) (gt (len $wvSize) 32) (not (regexMatch "^(?:(?:[1-9][0-9]?(?:\\.[0-9]+)?|100(?:\\.0+)?)Gi|(?:102[4-9]|10[3-9][0-9]|1[1-9][0-9]{2}|[2-9][0-9]{3}|[1-9][0-9]{4}|10[01][0-9]{3}|102[0-3][0-9]{2}|102400)Mi|(?:[2-9]|[1-9][0-9]|10[0-7])G)$" $wvSize)) -}}
          {{- fail (printf "stream.terminal.desktop.workVolume.size %v must be a valid Kubernetes storage quantity bounded between 1Gi and 100Gi inclusive (SPEC.md section 5.10)" $wvSize) -}}
        {{- end -}}
      {{- else -}}
        {{- if hasKey $rawWv "size" -}}
          {{- fail "stream.terminal.desktop.workVolume.size must be omitted when workVolume.mode is ephemeral (SPEC.md section 5.10)" -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- $apps := index $stream "applications" | default list -}}
  {{- if gt (len $apps) 0 -}}
    {{- $appRoles := index $stream "applicationRoles" | default list -}}
    {{- range $tr := $rawRoles -}}
      {{- if not (has $tr $appRoles) -}}
        {{- fail (printf "stream.terminal.roles entry %q must be included in stream.applicationRoles when stream.applications is non-empty (W15, SPEC.md section 5.10)" $tr) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- range $app := $apps -}}
    {{- if eq (toString $app.service) $termSvc -}}
      {{- fail (printf "stream.terminal.service %q collides with stream.applications[].service (host Service app-%s)" $termSvc $termSvc) -}}
    {{- end -}}
    {{- if eq (toString $app.namespace) $termNs -}}
      {{- fail (printf "stream.terminal.namespace %q must be distinct from stream.applications[].namespace (SPEC.md section 5.10)" $termNs) -}}
    {{- end -}}
    {{- $appPath := toString $app.path -}}
    {{- if or (eq $appPath $termPath) (eq $termPath "/") (and (ne $appPath "/") (or (hasPrefix $appPath $termPath) (hasPrefix $termPath $appPath))) -}}
      {{- fail (printf "stream.terminal.path %q collides or overlaps with stream.applications[].path %q (SPEC.md section 5.10)" $termPath $appPath) -}}
    {{- end -}}
    {{- if and $hasDesktopObj (or (eq $appPath $deskPath) (and (ne $appPath "/") (or (hasPrefix $appPath $deskPath) (hasPrefix $deskPath $appPath)))) -}}
      {{- fail (printf "stream.terminal.desktop.path %q collides or overlaps with stream.applications[].path %q (SPEC.md section 5.10)" $deskPath $appPath) -}}
    {{- end -}}
  {{- end -}}
  {{- if and (hasKey $stream "mcp") (kindIs "map" (index $stream "mcp")) (not (empty (index $stream "mcp"))) -}}
    {{- $mcp := index $stream "mcp" -}}
    {{- if eq (toString (index $mcp "service" | default "")) $termSvc -}}
      {{- fail (printf "stream.terminal.service %q collides with stream.mcp.service (host Service app-%s)" $termSvc $termSvc) -}}
    {{- end -}}
    {{- if eq (toString (index $mcp "namespace" | default "")) $termNs -}}
      {{- fail (printf "stream.terminal.namespace %q must be distinct from stream.mcp.namespace (SPEC.md section 5.10)" $termNs) -}}
    {{- end -}}
  {{- end -}}
  {{- range $offer := ($stream.offers | default list) -}}
    {{- if eq (toString $offer.namespace) $termNs -}}
      {{- fail (printf "stream.terminal.namespace %q must be distinct from stream.offers[].namespace (SPEC.md section 5.10)" $termNs) -}}
    {{- end -}}
  {{- end -}}
true
{{- end -}}
{{- end -}}

{{- /* Returns "true" iff stream.terminal.desktop.enabled is true (assumes boundary.validateTerminal passed). */ -}}
{{- define "boundary.terminalDesktopEnabled" -}}
{{- $stream := .Values.stream -}}
{{- if and (hasKey $stream "terminal") (kindIs "map" (index $stream "terminal")) -}}
  {{- $term := index $stream "terminal" -}}
  {{- if and (hasKey $term "desktop") (kindIs "map" (index $term "desktop")) -}}
    {{- $desk := index $term "desktop" -}}
    {{- if and (hasKey $desk "enabled") (eq (index $desk "enabled") true) -}}
true
    {{- else -}}
false
    {{- end -}}
  {{- else -}}
false
  {{- end -}}
{{- else -}}
false
{{- end -}}
{{- end -}}

{{- /* Returns effective stream.terminal.desktop.path (default "/desktop/"). */ -}}
{{- define "boundary.terminalDesktopPath" -}}
{{- $path := "/desktop/" -}}
{{- $stream := .Values.stream -}}
{{- if and (hasKey $stream "terminal") (kindIs "map" (index $stream "terminal")) -}}
  {{- $term := index $stream "terminal" -}}
  {{- if and (hasKey $term "desktop") (kindIs "map" (index $term "desktop")) -}}
    {{- $desk := index $term "desktop" -}}
    {{- if hasKey $desk "path" -}}
      {{- $path = toString (index $desk "path") -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $path -}}
{{- end -}}

{{- /* Emits deterministic JSON for the read-only <labelPrefix>/terminal-json namespace annotation (SPEC.md sections 5.8, 5.10). */ -}}
{{- define "boundary.terminalPortalJson" -}}
{{- $term := index .Values.stream "terminal" -}}
{{- $path := "/terminal/" -}}
{{- if hasKey $term "path" -}}{{- $path = toString (index $term "path") -}}{{- end -}}
{{- $maxPerUser := int64 4 -}}
{{- if hasKey $term "maxSessionsPerUser" -}}{{- $maxPerUser = int64 (index $term "maxSessionsPerUser") -}}{{- end -}}
{{- $maxTotal := int64 16 -}}
{{- if hasKey $term "maxTotalSessions" -}}{{- $maxTotal = int64 (index $term "maxTotalSessions") -}}{{- end -}}
{{- $warmPool := int64 3 -}}
{{- if hasKey $term "warmPoolSize" -}}{{- $warmPool = int64 (index $term "warmPoolSize") -}}{{- end -}}
{{- $idleMin := int64 60 -}}
{{- if hasKey $term "idleTimeoutMinutes" -}}{{- $idleMin = int64 (index $term "idleTimeoutMinutes") -}}{{- end -}}
{{- $allowNative := true -}}
{{- if hasKey $term "allowNativeAttach" -}}{{- $allowNative = index $term "allowNativeAttach" -}}{{- end -}}
{{- $splitPane := true -}}
{{- if hasKey $term "cockpitSplitPane" -}}{{- $splitPane = index $term "cockpitSplitPane" -}}{{- end -}}
{{- $out := dict
  "allowNativeAttach" $allowNative
  "cockpitSplitPane" $splitPane
  "idleTimeoutMinutes" $idleMin
  "maxSessionsPerUser" $maxPerUser
  "maxTotalSessions" $maxTotal
  "path" $path
  "roles" (index $term "roles")
  "service" (toString (index $term "service"))
  "warmPoolSize" $warmPool
-}}
{{- if eq (include "boundary.terminalDesktopEnabled" .) "true" -}}
  {{- $desk := index $term "desktop" -}}
  {{- $deskPath := "/desktop/" -}}
  {{- if hasKey $desk "path" -}}{{- $deskPath = toString (index $desk "path") -}}{{- end -}}
  {{- $deskCodexMode := "pod" -}}
  {{- if hasKey $desk "codexMode" -}}{{- $deskCodexMode = toString (index $desk "codexMode") -}}{{- end -}}
  {{- $deskStorage := "ephemeral" -}}
  {{- if hasKey $desk "storageMode" -}}{{- $deskStorage = toString (index $desk "storageMode") -}}{{- end -}}
  {{- $deskJudge := "table-only" -}}
  {{- if hasKey $desk "routingJudge" -}}{{- $deskJudge = toString (index $desk "routingJudge") -}}{{- end -}}
  {{- $wvOut := dict "mode" "ephemeral" -}}
  {{- if hasKey $desk "workVolume" -}}
    {{- $wv := index $desk "workVolume" -}}
    {{- $wvMode := toString (index $wv "mode") -}}
    {{- $wvOut = dict "mode" $wvMode -}}
    {{- if eq $wvMode "persistent-per-user" -}}
      {{- $_ := set $wvOut "size" (toString (index $wv "size")) -}}
    {{- end -}}
  {{- end -}}
  {{- $deskOut := dict
    "codexMode" $deskCodexMode
    "enabled" true
    "path" $deskPath
    "routingJudge" $deskJudge
    "storageMode" $deskStorage
    "workVolume" $wvOut
  -}}
  {{- $_ := set $out "desktop" $deskOut -}}
{{- end -}}
{{- $out | toJson -}}
{{- end -}}

{{- /*
Validates a hostServices list fail-closed and emits YAML array of entries matching this Stream
(when usesKernel: true and not pushBroker), or empty string when none apply (SPEC.md sections 4.2, 5.2, 5.7).
*/ -}}
{{- define "boundary.validateAndFilterHostServices" -}}
{{- $field := .field -}}
{{- $raw := .items -}}
{{- $inst := .inst -}}
{{- $stream := .stream -}}
{{- $isPushBroker := .isPushBroker -}}
{{- if or (kindIs "invalid" $raw) (not (kindIs "slice" $raw)) -}}
  {{- fail (printf "%s must be a list when present" $field) -}}
{{- end -}}
{{- if gt (len $raw) 16 -}}
  {{- fail (printf "%s must contain at most 16 entries, got %d" $field (len $raw)) -}}
{{- end -}}
{{- $core := index $inst "core" -}}
{{- $kernelAud := toString (index $core "kernelAudience") -}}
{{- $ctrlId := toString (required "installation.controller.identityClientId is required" $inst.controller.identityClientId) -}}
{{- $ctrlNs := toString (required "installation.controller.namespace is required" $inst.controller.namespace) -}}
{{- $delNs := toString (required "installation.delivery.namespace is required" $inst.delivery.namespace) -}}
{{- $forbiddenNs := list "default" $ctrlNs $delNs (toString $inst.entry.dataPlaneNamespace) (toString $inst.host.dns.namespace) (index (splitList "/" (toString $core.kernel.service)) 0) (index (splitList "/" (toString $core.gateway.service)) 0) (index (splitList "/" (toString $core.telemetry.service)) 0) (index (splitList "/" (toString $core.spiffeTrustBundleConfigMap)) 0) -}}
{{- if contains "/" (toString $inst.entry.gateway) -}}
  {{- $forbiddenNs = append $forbiddenNs (index (splitList "/" (toString $inst.entry.gateway)) 0) -}}
{{- end -}}
{{- if and (hasKey $inst.identity "service") (not (kindIs "invalid" (index $inst.identity "service"))) (contains "/" (toString (index $inst.identity "service"))) -}}
  {{- $forbiddenNs = append $forbiddenNs (index (splitList "/" (toString (index $inst.identity "service"))) 0) -}}
{{- end -}}
{{- if and (hasKey $core "adapters") (kindIs "map" (index $core "adapters")) (hasKey (index $core "adapters") "credentialGateway") (kindIs "map" (index (index $core "adapters") "credentialGateway")) (hasKey (index (index $core "adapters") "credentialGateway") "service") -}}
  {{- $cgwSvc := toString (index (index (index $core "adapters") "credentialGateway") "service") -}}
  {{- if contains "/" $cgwSvc -}}
    {{- $forbiddenNs = append $forbiddenNs (index (splitList "/" $cgwSvc) 0) -}}
  {{- end -}}
{{- end -}}
{{- $connectId := "" -}}
{{- $appEntryPort := 0 -}}
{{- if and (hasKey $inst "connect") (kindIs "map" (index $inst "connect")) -}}
  {{- $conn := index $inst "connect" -}}
  {{- if hasKey $conn "clientId" -}}
    {{- $connectId = toString (index $conn "clientId") -}}
  {{- end -}}
  {{- if and (hasKey $conn "entryPort") (not (kindIs "invalid" (index $conn "entryPort"))) -}}
    {{- $appEntryPort = int (index $conn "entryPort") -}}
  {{- end -}}
{{- end -}}
{{- $appDomain := "" -}}
{{- if and (hasKey $inst.entry "appDomain") (not (kindIs "invalid" (index $inst.entry "appDomain"))) -}}
  {{- $appDomain = toString (index $inst.entry "appDomain") -}}
{{- end -}}
{{- $seenAliases := dict -}}
{{- $seenAudiences := dict -}}
{{- $matching := list -}}
{{- range $idx, $hs := $raw -}}
  {{- if not (kindIs "map" $hs) -}}
    {{- fail (printf "%s[%d] must be a mapping" $field $idx) -}}
  {{- end -}}
  {{- range $hk, $_ := $hs -}}
    {{- if not (has $hk (list "alias" "service" "port" "podLabels" "streams" "workloadNamespace" "audience")) -}}
      {{- fail (printf "unexpected key %s[%d].%s" $field $idx $hk) -}}
    {{- end -}}
  {{- end -}}
  {{- if not (hasKey $hs "alias") -}}
    {{- fail (printf "%s[%d].alias is required" $field $idx) -}}
  {{- end -}}
  {{- $alias := index $hs "alias" -}}
  {{- if or (not (kindIs "string" $alias)) (not (regexMatch "^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$" $alias)) -}}
    {{- fail (printf "%s[%d].alias must match ^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$, got %v" $field $idx $alias) -}}
  {{- end -}}
  {{- if has $alias (list "gateway" "telemetry" "kernel") -}}
    {{- fail (printf "%s[%d].alias %q collides with reserved workspace alias" $field $idx $alias) -}}
  {{- end -}}
  {{- if hasKey $seenAliases $alias -}}
    {{- fail (printf "%s contains duplicate alias %q" $field $alias) -}}
  {{- end -}}
  {{- $_ := set $seenAliases $alias true -}}
  {{- if not (hasKey $hs "service") -}}
    {{- fail (printf "%s[%d].service is required" $field $idx) -}}
  {{- end -}}
  {{- $svc := index $hs "service" -}}
  {{- if or (not (kindIs "string" $svc)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $svc)) -}}
    {{- fail (printf "%s[%d].service must be <namespace>/<serviceName> (RFC 1035 service name), got %v" $field $idx $svc) -}}
  {{- end -}}
  {{- $svcNs := index (splitList "/" $svc) 0 -}}
  {{- if or (has $svcNs $forbiddenNs) (hasPrefix "kube-" $svcNs) (hasPrefix "stream-" $svcNs) (hasPrefix "adapter-" $svcNs) (hasPrefix "scheduler-" $svcNs) -}}
    {{- fail (printf "%s[%d].service %q targets a reserved or installation-protected host namespace" $field $idx $svc) -}}
  {{- end -}}
  {{- if not (hasKey $hs "port") -}}
    {{- fail (printf "%s[%d].port is required" $field $idx) -}}
  {{- end -}}
  {{- $rawPort := index $hs "port" -}}
  {{- if or (kindIs "invalid" $rawPort) (kindIs "bool" $rawPort) (kindIs "string" $rawPort) (kindIs "map" $rawPort) (kindIs "slice" $rawPort) -}}
    {{- fail (printf "%s[%d].port must be an integer in 1..65535, got %v" $field $idx $rawPort) -}}
  {{- end -}}
  {{- $port := int64 $rawPort -}}
  {{- if or (ne (float64 $port) (float64 $rawPort)) (lt $port 1) (gt $port 65535) -}}
    {{- fail (printf "%s[%d].port must be in 1..65535, got %v" $field $idx $rawPort) -}}
  {{- end -}}
  {{- if not (hasKey $hs "podLabels") -}}
    {{- fail (printf "%s[%d].podLabels is required" $field $idx) -}}
  {{- end -}}
  {{- $podLabels := index $hs "podLabels" -}}
  {{- if or (not (kindIs "map" $podLabels)) (eq (len $podLabels) 0) -}}
    {{- fail (printf "%s[%d].podLabels must be a non-empty label map" $field $idx) -}}
  {{- end -}}
  {{- range $lk, $lv := $podLabels -}}
    {{- if or (gt (len $lk) 317) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $lk)) -}}
      {{- fail (printf "%s[%d].podLabels contains invalid key %q" $field $idx $lk) -}}
    {{- end -}}
    {{- $lkParts := splitList "/" $lk -}}
    {{- if and (eq (len $lkParts) 2) (gt (len (index $lkParts 0)) 253) -}}
      {{- fail (printf "%s[%d].podLabels key %q prefix exceeds 253 characters" $field $idx $lk) -}}
    {{- end -}}
    {{- if or (not (kindIs "string" $lv)) (gt (len $lv) 63) (not (regexMatch "^([A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?$" $lv)) -}}
      {{- fail (printf "%s[%d].podLabels[%q] contains invalid label value %v" $field $idx $lk $lv) -}}
    {{- end -}}
  {{- end -}}
  {{- $matchesStream := true -}}
  {{- if hasKey $hs "streams" -}}
    {{- $streams := index $hs "streams" -}}
    {{- if or (not (kindIs "slice" $streams)) (eq (len $streams) 0) (gt (len $streams) 64) -}}
      {{- fail (printf "%s[%d].streams must contain 1..=64 unique Stream names" $field $idx) -}}
    {{- end -}}
    {{- $matchesStream = false -}}
    {{- $seenStreams := dict -}}
    {{- range $sIdx, $sn := $streams -}}
      {{- if or (not (kindIs "string" $sn)) (not (regexMatch "^[a-z]([a-z0-9-]{0,33}[a-z0-9])?$" $sn)) -}}
        {{- fail (printf "%s[%d].streams[%d] must be a valid Stream name, got %v" $field $idx $sIdx $sn) -}}
      {{- end -}}
      {{- if hasKey $seenStreams $sn -}}
        {{- fail (printf "%s[%d].streams contains duplicate entry %q" $field $idx $sn) -}}
      {{- end -}}
      {{- $_ := set $seenStreams $sn true -}}
      {{- if eq $sn $stream.name -}}
        {{- $matchesStream = true -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- if hasKey $hs "workloadNamespace" -}}
    {{- $wlNs := index $hs "workloadNamespace" -}}
    {{- if or (not (kindIs "string" $wlNs)) (eq $wlNs "kube-system") (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $wlNs)) -}}
      {{- fail (printf "%s[%d].workloadNamespace must be a valid DNS-1123 label outside kube-system, got %v" $field $idx $wlNs) -}}
    {{- end -}}
  {{- end -}}
  {{- if hasKey $hs "audience" -}}
    {{- $aud := index $hs "audience" -}}
    {{- if or (not (kindIs "string" $aud)) (lt (len $aud) 1) (gt (len $aud) 256) (not (regexMatch "^[!-~]{1,256}$" $aud)) -}}
      {{- fail (printf "%s[%d].audience must be 1..=256 visible ASCII chars, got %v" $field $idx $aud) -}}
    {{- end -}}
    {{- if or (hasPrefix "stream-" $aud) (has $aud (list "forgejo" "account" "account-console" "admin-cli" "broker" "realm-management" "security-admin-console")) (eq $aud $kernelAud) (eq $aud $ctrlId) (and (not (empty $connectId)) (eq $aud $connectId)) -}}
      {{- fail (printf "%s[%d].audience %q violates D19 audience isolation" $field $idx $aud) -}}
    {{- end -}}
    {{- if not (empty $appDomain) -}}
      {{- $escDom := regexReplaceAll "\\." $appDomain "\\." -}}
      {{- $mcpPat := printf "^(?i)https://[a-z]([a-z0-9-]{0,33}[a-z0-9])?-mcp\\.%s/mcp$" $escDom -}}
      {{- $mcpPortPat := "" -}}
      {{- if and (gt $appEntryPort 0) (ne $appEntryPort 443) -}}
        {{- $mcpPortPat = printf "^(?i)https://[a-z]([a-z0-9-]{0,33}[a-z0-9])?-mcp\\.%s:%d/mcp$" $escDom $appEntryPort -}}
      {{- end -}}
      {{- if or (regexMatch $mcpPat $aud) (and (not (empty $mcpPortPat)) (regexMatch $mcpPortPat $aud)) -}}
        {{- fail (printf "%s[%d].audience %q must not match a derived Stream MCP resource URI" $field $idx $aud) -}}
      {{- end -}}
    {{- end -}}
    {{- if hasKey $seenAudiences $aud -}}
      {{- fail (printf "%s contains duplicate audience %q" $field $aud) -}}
    {{- end -}}
    {{- $_ := set $seenAudiences $aud true -}}
  {{- end -}}
  {{- if and (not $isPushBroker) $stream.usesKernel $matchesStream -}}
    {{- range $reach := ($stream.reaches | default list) -}}
      {{- if eq (printf "%s-%s" $reach.stream $reach.service) $alias -}}
        {{- fail (printf "%s[%d].alias %q collides with stream.reaches %s-%s in workspace namespace" $field $idx $alias $reach.stream $reach.service) -}}
      {{- end -}}
    {{- end -}}
    {{- $matching = append $matching $hs -}}
  {{- end -}}
{{- end -}}
{{- if gt (len $matching) 0 -}}
  {{- $matching | toYaml -}}
{{- end -}}
{{- end -}}

{{- /*
Resolves and validates matching hostServices for this Stream exclusively from
installation.core.hostServices (refusing any undeclared top-level values hostServices override).
*/ -}}
{{- define "boundary.matchingHostServicesYaml" -}}
{{- if hasKey .Values "hostServices" -}}
  {{- fail "top-level hostServices value is forbidden; declare host services solely under installation.core.hostServices" -}}
{{- end -}}
{{- $inst := .Values.installation -}}
{{- $stream := .Values.stream -}}
{{- $hasCore := eq (include "boundary.hasCore" .) "true" -}}
{{- $isPushBroker := eq (include "boundary.validatePushBroker" .) "true" -}}
{{- if and $hasCore (hasKey (index $inst "core") "hostServices") -}}
  {{- include "boundary.validateAndFilterHostServices" (dict "field" "installation.core.hostServices" "items" (index (index $inst "core") "hostServices") "inst" $inst "stream" $stream "isPushBroker" $isPushBroker) -}}
{{- end -}}
{{- end -}}
