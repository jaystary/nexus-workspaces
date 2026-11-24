{{- /* Feature: WS-INST-3 */ -}}
{{- /* Shared label and strict digest-pinning helpers for deploy/throwaway-host. */ -}}

{{- define "throwaway.baseLabels" -}}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{- end -}}

{{- define "throwaway.labels" -}}
app.kubernetes.io/part-of: throwaway-host-base
{{- printf "\n" }}{{- include "throwaway.baseLabels" . }}
{{- end -}}

{{- define "throwaway.pinnedImage" -}}
{{- $name := .name -}}
{{- $ref := required (printf "images.%s is required" $name) .ref -}}
{{- if not (regexMatch "@sha256:[0-9a-f]{64}$" (toString $ref)) -}}
  {{- fail (printf "images.%s (%q) must include an immutable @sha256:<64-hex> digest" $name $ref) -}}
{{- end -}}
{{- if contains "@sha256:0000000000000000000000000000000000000000000000000000000000000000" (toString $ref) -}}
  {{- fail (printf "images.%s (%q) must not use an all-zero placeholder digest" $name $ref) -}}
{{- end -}}
{{- $ref -}}
{{- end -}}

{{- define "throwaway.pgHost" -}}
{{- printf "postgres.%s.svc.cluster.local" .Values.namespaces.db -}}
{{- end -}}
