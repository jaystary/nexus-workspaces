{{/* Feature: WS1c */}}
{{/* Helper templates for charts/boundary (SPEC.md sections 4.2-4.6, 5.1-5.4). */}}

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
