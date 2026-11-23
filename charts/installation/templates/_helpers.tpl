{{/*
Feature: WS1d
Shared Helm template helpers for the host-level installation chart.
*/}}

{{- define "installation.hostProjectName" -}}
{{- dig "hostProjectName" "workspace-host" (.Values.argocd | default dict) -}}
{{- end -}}

{{- define "installation.applicationSetName" -}}
{{- dig "applicationSetName" "workspace-streams" (.Values.argocd | default dict) -}}
{{- end -}}

{{- define "installation.declarationRevision" -}}
{{- dig "declarationRevision" "HEAD" (.Values.argocd | default dict) -}}
{{- end -}}

{{- define "installation.labels" -}}
{{- $prefix := required "installation.labelPrefix is required" .Values.installation.labelPrefix -}}
{{- $name := required "installation.name is required" .Values.installation.name -}}
{{ printf "%s/installation" $prefix | quote }}: {{ $name | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
app.kubernetes.io/part-of: workspace-layer
{{- end -}}

{{- define "installation.registryOciBase" -}}
{{- $raw := required "installation.registry.url is required" .Values.installation.registry.url | trimSuffix "/" -}}
{{- if hasPrefix "oci://" $raw -}}
  {{- $raw -}}
{{- else if hasPrefix "https://" $raw -}}
  {{- printf "oci://%s" (trimPrefix "https://" $raw) -}}
{{- else -}}
  {{- fail (printf "installation.registry.url must start with https:// or oci://, got %q" $raw) -}}
{{- end -}}
{{- end -}}

{{- define "installation.cniPolicyGroup" -}}
{{- $override := dig "cniPolicyGroup" "" (.Values.argocd | default dict) -}}
{{- if $override -}}
  {{- if contains "*" $override -}}
    {{- fail (printf "argocd.cniPolicyGroup must not contain wildcards, got %q" $override) -}}
  {{- end -}}
  {{- $override -}}
{{- else -}}
  {{- $kind := required "installation.host.cniPolicyKind is required" .Values.installation.host.cniPolicyKind -}}
  {{- if eq $kind "CiliumNetworkPolicy" -}}cilium.io
  {{- else if eq $kind "CalicoNetworkPolicy" -}}crd.projectcalico.org
  {{- else if eq $kind "AntreaNetworkPolicy" -}}crd.antrea.io
  {{- else -}}
    {{- fail (printf "unsupported installation.host.cniPolicyKind %q; set argocd.cniPolicyGroup explicitly" $kind) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "installation.hostSourceRepos" -}}
{{- $declRepo := required "installation.git.declarationRepo is required" .Values.installation.git.declarationRepo -}}
{{- if contains "*" $declRepo -}}
  {{- fail (printf "installation.git.declarationRepo must not contain wildcards: %q" $declRepo) -}}
{{- end -}}
{{- $registryBase := include "installation.registryOciBase" . -}}
{{- $registryPrefix := printf "%s/" $registryBase -}}
{{- $placeholderBase := "oci://registry.example.invalid" -}}
{{- $placeholderPrefix := printf "%s/" $placeholderBase -}}
{{- $chartRepos := list -}}
{{- range $ringKey, $ring := .Values.installation.rings -}}
  {{- range $field := list "vclusterChart" "boundaryChart" -}}
    {{- $ref := index $ring $field -}}
    {{- if not $ref -}}
      {{- fail (printf "installation.rings.%s.%s is required" $ringKey $field) -}}
    {{- end -}}
    {{- if and (ne $registryBase $placeholderBase) (hasPrefix $placeholderPrefix $ref) -}}
      {{- /* Ignore untouched values.yaml placeholder ring after Helm map merge. */ -}}
    {{- else -}}
      {{- if not (regexMatch "^oci://.+:[^:/]+@sha256:[0-9a-f]{64}$" $ref) -}}
        {{- fail (printf "installation.rings.%s.%s must be a digest-pinned oci:// chart ref, got %q" $ringKey $field $ref) -}}
      {{- end -}}
      {{- $repoURL := regexReplaceAll ":[^:/]+@sha256:[0-9a-f]{64}$" $ref "" -}}
      {{- if not (hasPrefix $registryPrefix $repoURL) -}}
        {{- fail (printf "installation.rings.%s.%s (%q) must lie under installation.registry.url (%q)" $ringKey $field $repoURL $registryBase) -}}
      {{- end -}}
      {{- if contains "*" $repoURL -}}
        {{- fail (printf "chart repository URL must not contain wildcards: %q" $repoURL) -}}
      {{- end -}}
      {{- $chartRepos = append $chartRepos $repoURL -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $chartRepos = uniq $chartRepos | sortAlpha -}}
{{- if eq (len $chartRepos) 0 -}}
  {{- fail "installation.rings must declare at least one ring under installation.registry.url" -}}
{{- end -}}
{{- $repos := concat (list $declRepo) $chartRepos | uniq -}}
{{- range $idx, $repo := $repos -}}
{{- if $idx }}
{{ end -}}
- {{ $repo | quote }}
{{- end -}}
{{- end -}}
