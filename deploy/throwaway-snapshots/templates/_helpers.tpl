{{- /* Feature: WS9 */ -}}

{{- define "snapshots.labels" -}}
app.kubernetes.io/part-of: throwaway-snapshots
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{- end -}}

{{- define "snapshots.pinnedImage" -}}
{{- $ref := required (printf "images.%s is required" .name) .ref -}}
{{- if not (regexMatch "@sha256:[0-9a-f]{64}$" (toString $ref)) -}}
  {{- fail (printf "images.%s (%q) must include an immutable @sha256:<64-hex> digest" .name $ref) -}}
{{- end -}}
{{- $ref -}}
{{- end -}}

{{- /* Sidecars that only talk to the plugin socket and the API server: unprivileged, nothing written to the image. */ -}}
{{- define "snapshots.sidecarSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}
