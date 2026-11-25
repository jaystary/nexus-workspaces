{{/* Feature: WS1c */}}
{{/* Helper templates for charts/vcluster-values (SPEC.md sections 4.4, 4.6, 5.2, 5.4, 5.6, W24, W32). */}}

{{- define "vclusterValues.hasCore" -}}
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

{{- define "vclusterValues.requireInputs" -}}
{{- if empty .Values.installation -}}
{{- fail "installation values are required" -}}
{{- end -}}
{{- if empty .Values.stream -}}
{{- fail "stream values are required" -}}
{{- end -}}
{{- end -}}

{{- define "vclusterValues.replicas" -}}
{{- $lc := required "stream.lifecycle is required" .Values.stream.lifecycle -}}
{{- if or (eq $lc "active") (eq $lc "draining") -}}
1
{{- else if or (eq $lc "sleeping") (eq $lc "detached") -}}
0
{{- else -}}
{{- fail (printf "invalid stream.lifecycle %q (expected active, draining, sleeping, or detached)" $lc) -}}
{{- end -}}
{{- end -}}

{{/*
Splits a pinned image ref `registry/repository:tag@sha256:<64-hex>` into a vCluster structured
image block (`registry`, `repository`, `tag: "<tag>@sha256:<64-hex>"`) compatible with
vCluster's `vcluster.image` template (`{{ .registry }}/{{ .repository }}:{{ .tag }}`).
*/}}
{{- define "vclusterValues.imageBlock" -}}
{{- $ref := toString . -}}
{{- $atParts := splitList "@" $ref -}}
{{- if ne (len $atParts) 2 -}}
{{- fail (printf "image ref %q must include an immutable @sha256:<64-hex> digest" $ref) -}}
{{- end -}}
{{- $nameTag := index $atParts 0 -}}
{{- $digest := index $atParts 1 -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $digest) -}}
{{- fail (printf "image ref %q has invalid sha256 digest %q" $ref $digest) -}}
{{- end -}}
{{- $slashParts := splitList "/" $nameTag -}}
{{- if lt (len $slashParts) 2 -}}
{{- fail (printf "image ref %q must include registry and repository" $ref) -}}
{{- end -}}
{{- $registry := index $slashParts 0 -}}
{{- $repoAndTag := join "/" (slice $slashParts 1) -}}
{{- $colonParts := splitList ":" $repoAndTag -}}
{{- if ne (len $colonParts) 2 -}}
{{- fail (printf "image ref %q must include an explicit :tag before @sha256 for vCluster image templating" $ref) -}}
{{- end -}}
{{- $repo := index $colonParts 0 -}}
{{- $tag := index $colonParts 1 -}}
registry: {{ $registry | quote }}
repository: {{ $repo | quote }}
tag: {{ printf "%s@%s" $tag $digest | quote }}
{{- end -}}

{{/* Validates installation.pools.controlPlane (closed keys + optional 1..=8 unique tolerations) and renders YAML list entries when present. */}}
{{- define "vclusterValues.controlPlaneTolerationsYaml" -}}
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
