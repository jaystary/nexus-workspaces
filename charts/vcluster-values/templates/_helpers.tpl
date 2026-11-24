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
