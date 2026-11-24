{{- /* Feature: WS2c */ -}}
{{- define "throwawayGateway.labels" -}}
app.kubernetes.io/part-of: throwaway-gateway
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "throwawayGateway.pinnedImage" -}}
{{- $name := .name -}}
{{- $ref := required (printf "images.%s is required" $name) .ref -}}
{{- if not (regexMatch "^[^@\\s]+@sha256:[0-9a-f]{64}$" $ref) -}}
{{- fail (printf "images.%s must be pinned by @sha256:<64-hex>, got %q" $name $ref) -}}
{{- end -}}
{{- $ref -}}
{{- end -}}
