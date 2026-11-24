{{/* Feature: WS1c */}}
{{/* Helper templates for charts/boundary (SPEC.md sections 4.2-4.6, 5.1-5.4). */}}

{{- define "boundary.requireInputs" -}}
{{- if empty .Values.installation -}}
{{- fail "installation values are required" -}}
{{- end -}}
{{- if empty .Values.stream -}}
{{- fail "stream values are required" -}}
{{- end -}}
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
{{- $name := required "stream.name is required" .Values.stream.name -}}
{{- $trustDomain := required "installation.core.trustDomain is required" .Values.installation.core.trustDomain -}}
{{- printf "spiffe://%s/stream/%s" $trustDomain $name -}}
{{- end -}}

{{/* Returns the host namespace part of a `namespace/service` string. */}}
{{- define "boundary.serviceNamespace" -}}
{{- $parts := splitList "/" . -}}
{{- if ne (len $parts) 2 -}}
{{- fail (printf "expected namespace/service reference, got %q" .) -}}
{{- end -}}
{{- index $parts 0 -}}
{{- end -}}

{{/* Extracts the hostname (without scheme, port, or path) from installation.identity.issuer. */}}
{{- define "boundary.identityHost" -}}
{{- $issuer := required "installation.identity.issuer is required" .Values.installation.identity.issuer -}}
{{- $hostname := get (urlParse $issuer) "hostname" -}}
{{- if not $hostname -}}
{{- fail (printf "cannot extract hostname from installation.identity.issuer %q" $issuer) -}}
{{- end -}}
{{- $hostname -}}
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
