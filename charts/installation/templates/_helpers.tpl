{{/*
Feature: WS1d
Shared Helm template helpers for the host-level installation chart.
Fixed Argo CD object names and default branch (workspace-host, workspace-streams, HEAD)
are universal chart constants (Vorschlag) with zero unschema'd installation inputs.
*/}}

{{- define "installation.hostProjectName" -}}workspace-host{{- end -}}

{{- define "installation.applicationSetName" -}}workspace-streams{{- end -}}

{{- define "installation.declarationRevision" -}}HEAD{{- end -}}

{{- /*
Returns "true" when installation.core is configured, or "false" in standalone mode
(core omitted or nil).
shortcut: Helm deep-merges the default placeholder core map from values.yaml into -f overlays;
when labelPrefix is overridden and all placeholder sentinel fields remain untouched, treat
installation.core as omitted; replace when Helm CI defaults move to a dedicated ci/values file.
*/ -}}
{{- define "installation.hasCore" -}}
{{- $inst := .Values.installation -}}
{{- if or (not (hasKey $inst "core")) (empty (index $inst "core")) -}}
false
{{- else -}}
  {{- $core := index $inst "core" -}}
  {{- $labelPrefix := toString (index $inst "labelPrefix" | default "") -}}
  {{- $trustDomain := toString (index $core "trustDomain" | default "") -}}
  {{- $metricsQuery := toString (index $core "metricsQuery" | default "") -}}
  {{- $kernelSpiffe := toString (index $core "kernelSpiffeId" | default "") -}}
  {{- $telMap := index $core "telemetry" | default dict -}}
  {{- $telSvc := toString (index $telMap "service" | default "") -}}
  {{- if and (ne $labelPrefix "workspace.example.invalid") (eq $trustDomain "trust.example.invalid") (eq $metricsQuery "https://metrics.example.invalid/api/v1/query") (eq $kernelSpiffe "spiffe://trust.example.invalid/core/kernel") (eq $telSvc "telemetry-system/otel-collector") -}}
false
  {{- else -}}
true
  {{- end -}}
{{- end -}}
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

{{- /*
Version 1 supports CiliumNetworkPolicy only under D8/W32 (SPEC.md §§4.2, 5.2).
*/ -}}
{{- define "installation.cniPolicyGroup" -}}
{{- $kind := required "installation.host.cniPolicyKind is required" .Values.installation.host.cniPolicyKind -}}
{{- if eq $kind "CiliumNetworkPolicy" -}}cilium.io
{{- else -}}
  {{- fail (printf "unsupported installation.host.cniPolicyKind %q (v1 supports CiliumNetworkPolicy only under D8/W32)" $kind) -}}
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

{{/*
Feature: WS3a
Universal chart constants (Vorschlag) and fail-closed input validators for
PriorityClasses, syncer APF, and CEL ValidatingAdmissionPolicies.
*/}}
{{- define "installation.controlPlanePriorityClassName" -}}workspace-control-plane{{- end -}}

{{- define "installation.workloadPriorityClassName" -}}workspace-workload{{- end -}}

{{- define "installation.syncerPriorityLevelName" -}}workspace-syncers{{- end -}}

{{- define "installation.validatedLabelPrefix" -}}
{{- $prefix := required "installation.labelPrefix is required" .Values.installation.labelPrefix -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$" $prefix) -}}
  {{- fail (printf "installation.labelPrefix must be a qualified DNS name, got %q" $prefix) -}}
{{- end -}}
{{- if gt (len $prefix) 253 -}}
  {{- fail (printf "installation.labelPrefix exceeds 253 characters: %q" $prefix) -}}
{{- end -}}
{{- $prefix -}}
{{- end -}}

{{- define "installation.validateDnsLabel" -}}
{{- $name := .name -}}
{{- $val := .value -}}
{{- if or (not (kindIs "string" $val)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $val)) -}}
  {{- fail (printf "%s must be a valid RFC 1123 DNS label, got %q" $name $val) -}}
{{- end -}}
{{- end -}}

{{- define "installation.validateDnsSubdomain" -}}
{{- $name := .name -}}
{{- $val := .value -}}
{{- if or (not (kindIs "string" $val)) (gt (len $val) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$" $val)) -}}
  {{- fail (printf "%s must be a valid RFC 1123 DNS subdomain, got %q" $name $val) -}}
{{- end -}}
{{- end -}}

{{- /*
shortcut: Helm deep-merges default placeholder maps from values.yaml into -f overlays,
so nodeSelector keys prefixed with workspace.example.invalid/ are stripped whenever the
installation overrides labelPrefix or supplies additional keys; replace when Helm CI
defaults move to a dedicated ci/values file or explicit null-clearing is adopted.
*/ -}}
{{- define "installation.nodeSelectorCelCondition" -}}
{{- $fieldName := .name -}}
{{- $selector := .selector -}}
{{- $labelPrefix := .labelPrefix -}}
{{- $mapExpr := .mapExpr -}}
{{- if not (kindIs "map" $selector) -}}
  {{- fail (printf "%s must be a map" $fieldName) -}}
{{- end -}}
{{- $placeholderPrefix := "workspace.example.invalid/" -}}
{{- $stripPlaceholder := or (ne $labelPrefix "workspace.example.invalid") (gt (len $selector) 1) -}}
{{- $effective := dict -}}
{{- range $k, $v := $selector -}}
  {{- if and $stripPlaceholder (hasPrefix $placeholderPrefix $k) -}}
    {{- /* Ignore untouched values.yaml placeholder selector key after Helm map merge. */ -}}
  {{- else -}}
    {{- if or (gt (len $k) 317) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $k)) -}}
      {{- fail (printf "%s contains invalid Kubernetes label key %q" $fieldName $k) -}}
    {{- end -}}
    {{- if or (not (kindIs "string" $v)) (gt (len $v) 63) (not (regexMatch "^([A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?$" $v)) -}}
      {{- fail (printf "%s[%q] contains invalid Kubernetes label value %q" $fieldName $k $v) -}}
    {{- end -}}
    {{- $_ := set $effective $k $v -}}
  {{- end -}}
{{- end -}}
{{- $sortedKeys := keys $effective | sortAlpha -}}
{{- if eq (len $sortedKeys) 0 -}}
  {{- fail (printf "%s must declare at least one label key" $fieldName) -}}
{{- end -}}
{{- $clauses := list -}}
{{- range $k := $sortedKeys -}}
  {{- $v := index $effective $k -}}
  {{- $clauses = append $clauses (printf "(%s in %s && %s[%s] == %s)" ($k | toJson) $mapExpr $mapExpr ($k | toJson) ($v | toJson)) -}}
{{- end -}}
{{- join " && " $clauses -}}
{{- end -}}

{{- define "installation.nodeSelectorHasKey" -}}
{{- $selector := .selector -}}
{{- $labelPrefix := .labelPrefix -}}
{{- $targetKey := .key -}}
{{- $placeholderPrefix := "workspace.example.invalid/" -}}
{{- $stripPlaceholder := or (ne $labelPrefix "workspace.example.invalid") (gt (len $selector) 1) -}}
{{- if and (kindIs "map" $selector) (hasKey $selector $targetKey) (not (and $stripPlaceholder (hasPrefix $placeholderPrefix $targetKey))) -}}
true
{{- end -}}
{{- end -}}

{{- define "installation.validatedAllowedRuntimesCelList" -}}
{{- $allowed := required "installation.runtimes.allowed is required" .Values.installation.runtimes.allowed -}}
{{- if or (not (kindIs "slice" $allowed)) (eq (len $allowed) 0) -}}
  {{- fail "installation.runtimes.allowed must be a non-empty list" -}}
{{- end -}}
{{- $seen := dict -}}
{{- $items := list -}}
{{- range $idx, $rt := $allowed -}}
  {{- include "installation.validateDnsSubdomain" (dict "name" (printf "installation.runtimes.allowed[%d]" $idx) "value" $rt) -}}
  {{- if hasKey $seen $rt -}}
    {{- fail (printf "installation.runtimes.allowed contains duplicate runtime %q" $rt) -}}
  {{- end -}}
  {{- $_ := set $seen $rt true -}}
  {{- $items = append $items ($rt | toJson) -}}
{{- end -}}
[{{ join ", " $items }}]
{{- end -}}
