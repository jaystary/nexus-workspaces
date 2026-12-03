{{/*
Feature: WS1d, WS-ENT-1
Shared Helm template helpers for the host-level installation chart.
Fixed Argo CD object names and default branch (workspace-host, workspace-streams, workspace-adapters, HEAD)
are universal chart constants (Vorschlag) with zero unschema'd installation inputs.
*/}}

{{- define "installation.hostProjectName" -}}workspace-host{{- end -}}

{{- define "installation.gatewayProjectName" -}}workspace-gateway{{- end -}}

{{- define "installation.applicationSetName" -}}workspace-streams{{- end -}}

{{- define "installation.gatewayApplicationSetName" -}}workspace-stream-gateway{{- end -}}

{{- define "installation.adaptersApplicationSetName" -}}workspace-adapters{{- end -}}

{{- define "installation.declarationRevision" -}}HEAD{{- end -}}

{{- /*
Returns "true" when installation.core is configured as a complete object, or "false" when
installation.core is omitted (standalone mode). Fails closed on explicit null, empty {},
non-map values, or partial core objects missing any required key.
*/ -}}
{{- define "installation.hasCore" -}}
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

{{- define "installation.registryHostAndPath" -}}
{{- trimPrefix "oci://" (include "installation.registryOciBase" .) -}}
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
{{- if eq (include "installation.hasAdapters" .) "true" -}}
  {{- $adapterChartRef := .Values.installation.core.adapters.adapterChart -}}
  {{- $adapterRepoURL := regexReplaceAll ":[^:/]+@sha256:[0-9a-f]{64}$" $adapterChartRef "" -}}
  {{- $chartRepos = append $chartRepos $adapterRepoURL -}}
{{- end -}}
{{- if eq (include "installation.hasSchedulerRuntime" .) "true" -}}
  {{- $schedChartRef := .Values.installation.core.schedulerRuntime.schedulerChart -}}
  {{- $schedRepoURL := regexReplaceAll ":[^:/]+@sha256:[0-9a-f]{64}$" $schedChartRef "" -}}
  {{- $chartRepos = append $chartRepos $schedRepoURL -}}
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

{{- /*
Restricted OCI sourceRepos for AppProject/workspace-gateway: admits ONLY the installation's
boundaryChart OCI repository URLs under installation.registry.url (never vclusterChart,
adapterChart, or declarationRepo).
*/ -}}
{{- define "installation.gatewaySourceRepos" -}}
{{- $registryBase := include "installation.registryOciBase" . -}}
{{- $registryPrefix := printf "%s/" $registryBase -}}
{{- $placeholderBase := "oci://registry.example.invalid" -}}
{{- $placeholderPrefix := printf "%s/" $placeholderBase -}}
{{- $chartRepos := list -}}
{{- range $ringKey, $ring := .Values.installation.rings -}}
  {{- $ref := index $ring "boundaryChart" -}}
  {{- if not $ref -}}
    {{- fail (printf "installation.rings.%s.boundaryChart is required" $ringKey) -}}
  {{- end -}}
  {{- if and (ne $registryBase $placeholderBase) (hasPrefix $placeholderPrefix $ref) -}}
    {{- /* Ignore untouched values.yaml placeholder ring after Helm map merge. */ -}}
  {{- else -}}
    {{- if not (regexMatch "^oci://.+:[^:/]+@sha256:[0-9a-f]{64}$" $ref) -}}
      {{- fail (printf "installation.rings.%s.boundaryChart must be a digest-pinned oci:// chart ref, got %q" $ringKey $ref) -}}
    {{- end -}}
    {{- $repoURL := regexReplaceAll ":[^:/]+@sha256:[0-9a-f]{64}$" $ref "" -}}
    {{- if not (hasPrefix $registryPrefix $repoURL) -}}
      {{- fail (printf "installation.rings.%s.boundaryChart (%q) must lie under installation.registry.url (%q)" $ringKey $repoURL $registryBase) -}}
    {{- end -}}
    {{- if contains "*" $repoURL -}}
      {{- fail (printf "chart repository URL must not contain wildcards: %q" $repoURL) -}}
    {{- end -}}
    {{- $chartRepos = append $chartRepos $repoURL -}}
  {{- end -}}
{{- end -}}
{{- $chartRepos = uniq $chartRepos | sortAlpha -}}
{{- if eq (len $chartRepos) 0 -}}
  {{- fail "installation.rings must declare at least one boundaryChart under installation.registry.url" -}}
{{- end -}}
{{- range $idx, $repo := $chartRepos -}}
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

{{- define "installation.adapterPriorityClassName" -}}workspace-binding-adapter{{- end -}}

{{- define "installation.schedulerPriorityClassName" -}}workspace-scheduler{{- end -}}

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

{{- define "installation.validateRfc1035Label" -}}
{{- $name := .name -}}
{{- $val := .value -}}
{{- if or (not (kindIs "string" $val)) (not (regexMatch "^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $val)) -}}
  {{- fail (printf "%s must be a valid RFC 1035 DNS label, got %q" $name $val) -}}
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

{{/*
Feature: WS-INST-1
Fail-closed validation, Helm map-merge stripping, image digest pinning, and URL/SPIFFE
helpers for the workspace-controller Deployment, Service, RBAC, NetworkPolicies, and ClusterSPIFFEID.
*/}}
{{- define "installation.validatePort" -}}
{{- $name := .name -}}
{{- $raw := .value -}}
{{- if or (kindIs "invalid" $raw) (kindIs "bool" $raw) (kindIs "string" $raw) (kindIs "map" $raw) (kindIs "slice" $raw) -}}
  {{- fail (printf "%s must be an integer TCP/UDP port between 1 and 65535, got %v (%T)" $name $raw $raw) -}}
{{- end -}}
{{- $port := int64 $raw -}}
{{- if or (ne (float64 $port) (float64 $raw)) (lt $port 1) (gt $port 65535) -}}
  {{- fail (printf "%s must be an integer port between 1 and 65535, got %v" $name $raw) -}}
{{- end -}}
{{- printf "%d" $port -}}
{{- end -}}

{{- define "installation.validateAbsPath" -}}
{{- $name := .name -}}
{{- $val := .value -}}
{{- if or (not (kindIs "string" $val)) (lt (len $val) 2) (not (regexMatch "^/[A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*$" $val)) -}}
  {{- fail (printf "%s must be a clean non-root absolute path without whitespace, empty segments, query, fragment, or percent-encoding, got %q" $name $val) -}}
{{- end -}}
{{- range $seg := splitList "/" (trimPrefix "/" $val) -}}
  {{- if or (eq $seg ".") (eq $seg "..") -}}
    {{- fail (printf "%s must not contain '.' or '..' path traversal segments, got %q" $name $val) -}}
  {{- end -}}
{{- end -}}
{{- $val -}}
{{- end -}}

{{- define "installation.validateLabelEntry" -}}
{{- $field := .field -}}
{{- $k := .key -}}
{{- $v := .value -}}
{{- if or (gt (len $k) 317) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $k)) -}}
  {{- fail (printf "%s contains invalid Kubernetes label key %q" $field $k) -}}
{{- end -}}
{{- if or (not (kindIs "string" $v)) (gt (len $v) 63) (not (regexMatch "^([A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?$" $v)) -}}
  {{- fail (printf "%s[%q] contains invalid Kubernetes label value %q" $field $k $v) -}}
{{- end -}}
{{- end -}}

{{- /*
Returns "true" only when rendering the raw placeholder `values.yaml` without a real installation
overlay (`name: default-installation` and `registry.url: oci://registry.example.invalid`).
*/ -}}
{{- define "installation.isDefaultPlaceholder" -}}
{{- $inst := .Values.installation | default dict -}}
{{- $reg := $inst.registry | default dict -}}
{{- if and (eq (toString ($inst.name | default "")) "default-installation") (eq (toString ($reg.url | default "")) "oci://registry.example.invalid") -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{- /*
shortcut: Helm deep-merges default controller.podSelector from values.yaml into -f overlays;
strip the untouched values.yaml default key when a real overlay provides another selector key
(even when controller.namespace is "workspace-controller").
*/ -}}
{{- define "installation.effectiveControllerSelectorYaml" -}}
{{- $ctrlNs := required "installation.controller.namespace is required" .Values.installation.controller.namespace -}}
{{- include "installation.validateDnsLabel" (dict "name" "installation.controller.namespace" "value" $ctrlNs) -}}
{{- $rawSel := required "installation.controller.podSelector is required" .Values.installation.controller.podSelector -}}
{{- if not (kindIs "map" $rawSel) -}}
  {{- fail "installation.controller.podSelector must be a map" -}}
{{- end -}}
{{- $isPlaceholder := eq (include "installation.isDefaultPlaceholder" .) "true" -}}
{{- $stripDefault := and (not $isPlaceholder) (gt (len $rawSel) 1) -}}
{{- $effective := dict -}}
{{- range $k, $v := $rawSel -}}
  {{- if and $stripDefault (eq $k "app.kubernetes.io/name") (eq (toString $v) "workspace-controller") -}}
  {{- else -}}
    {{- include "installation.validateLabelEntry" (dict "field" "installation.controller.podSelector" "key" $k "value" $v) -}}
    {{- $_ := set $effective $k $v -}}
  {{- end -}}
{{- end -}}
{{- if eq (len $effective) 0 -}}
  {{- fail "installation.controller.podSelector must declare at least one label matcher" -}}
{{- end -}}
{{- range $idx, $k := (keys $effective | sortAlpha) -}}
{{- if $idx }}
{{ end -}}
{{ $k | quote }}: {{ index $effective $k | quote }}
{{- end -}}
{{- end -}}


{{- define "installation.controllerPodLabelsYaml" -}}
{{- $base := fromYaml (include "installation.labels" .) -}}
{{- $sel := fromYaml (include "installation.effectiveControllerSelectorYaml" .) -}}
{{- $merged := merge (dict) $sel $base -}}
{{- range $idx, $k := (keys $merged | sortAlpha) -}}
{{- if $idx }}
{{ end -}}
{{ $k | quote }}: {{ index $merged $k | quote }}
{{- end -}}
{{- end -}}

{{- /*
shortcut: Helm deep-merges default host.dns.podSelector from values.yaml into -f overlays;
strip the untouched values.yaml default key when a real overlay provides another selector key
(even when host.dns.namespace is "kube-system").
*/ -}}
{{- define "installation.effectiveDnsSelectorYaml" -}}
{{- $dnsNs := required "installation.host.dns.namespace is required" .Values.installation.host.dns.namespace -}}
{{- include "installation.validateDnsLabel" (dict "name" "installation.host.dns.namespace" "value" $dnsNs) -}}
{{- $rawSel := required "installation.host.dns.podSelector is required" .Values.installation.host.dns.podSelector -}}
{{- if not (kindIs "map" $rawSel) -}}
  {{- fail "installation.host.dns.podSelector must be a map" -}}
{{- end -}}
{{- $isPlaceholder := eq (include "installation.isDefaultPlaceholder" .) "true" -}}
{{- $stripDefault := and (not $isPlaceholder) (gt (len $rawSel) 1) -}}
{{- $effective := dict -}}
{{- range $k, $v := $rawSel -}}
  {{- if and $stripDefault (eq $k "k8s-app") (eq (toString $v) "kube-dns") -}}
  {{- else -}}
    {{- include "installation.validateLabelEntry" (dict "field" "installation.host.dns.podSelector" "key" $k "value" $v) -}}
    {{- $_ := set $effective $k $v -}}
  {{- end -}}
{{- end -}}
{{- if eq (len $effective) 0 -}}
  {{- fail "installation.host.dns.podSelector must declare at least one label matcher" -}}
{{- end -}}
{{- range $idx, $k := (keys $effective | sortAlpha) -}}
{{- if $idx }}
{{ end -}}
{{ $k | quote }}: {{ index $effective $k | quote }}
{{- end -}}
{{- end -}}


{{- /*
shortcut: Helm deep-merges default identity.service/podSelector from values.yaml into -f overlays;
when an overlay sets identity.egressCidrs while leaving untouched values.yaml placeholders,
resolve cleanly to "cidrs" mode, while still failing closed if any non-placeholder service or
podSelector conflicts with egressCidrs.
*/ -}}
{{- define "installation.effectiveIdentityMode" -}}
{{- $id := required "installation.identity is required" .Values.installation.identity -}}
{{- $cidrs := $id.egressCidrs | default list -}}
{{- $hasCidrs := gt (len $cidrs) 0 -}}
{{- $svc := $id.service | default "" -}}
{{- $sel := $id.podSelector | default dict -}}
{{- if $hasCidrs -}}
  {{- $nonDefaultSvc := and (not (empty $svc)) (ne $svc "id-system/idp-http") -}}
  {{- $nonDefaultSel := false -}}
  {{- range $k, $v := $sel -}}
    {{- if not (and (eq $k "app.kubernetes.io/name") (eq (toString $v) "idp-core")) -}}
      {{- $nonDefaultSel = true -}}
    {{- end -}}
  {{- end -}}
  {{- if or $nonDefaultSvc $nonDefaultSel -}}
    {{- fail "installation.identity must specify either service+podSelector or egressCidrs, not both" -}}
  {{- end -}}
cidrs
{{- else -}}
  {{- if or (empty $svc) (empty $sel) -}}
    {{- fail "installation.identity must specify either service+podSelector or egressCidrs" -}}
  {{- end -}}
service
{{- end -}}
{{- end -}}

{{- define "installation.effectiveIdentitySelectorYaml" -}}
{{- $id := required "installation.identity is required" .Values.installation.identity -}}
{{- $svc := required "installation.identity.service is required" $id.service -}}
{{- $rawSel := required "installation.identity.podSelector is required" $id.podSelector -}}
{{- if not (kindIs "map" $rawSel) -}}
  {{- fail "installation.identity.podSelector must be a map" -}}
{{- end -}}
{{- $isPlaceholder := eq (include "installation.isDefaultPlaceholder" .) "true" -}}
{{- $stripDefault := and (not $isPlaceholder) (gt (len $rawSel) 1) -}}
{{- $effective := dict -}}
{{- range $k, $v := $rawSel -}}
  {{- if and $stripDefault (eq $k "app.kubernetes.io/name") (eq (toString $v) "idp-core") -}}
  {{- else -}}
    {{- include "installation.validateLabelEntry" (dict "field" "installation.identity.podSelector" "key" $k "value" $v) -}}
    {{- $_ := set $effective $k $v -}}
  {{- end -}}
{{- end -}}
{{- if eq (len $effective) 0 -}}
  {{- fail "installation.identity.podSelector must declare at least one label matcher" -}}
{{- end -}}
{{- range $idx, $k := (keys $effective | sortAlpha) -}}
{{- if $idx }}
{{ end -}}
{{ $k | quote }}: {{ index $effective $k | quote }}
{{- end -}}
{{- end -}}


{{- define "installation.serviceNamespace" -}}
{{- $svc := .value -}}
{{- $name := .name -}}
{{- if or (not (kindIs "string" $svc)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $svc)) -}}
  {{- fail (printf "%s must be a valid namespace/service coordinate, got %q" $name $svc) -}}
{{- end -}}
{{- index (splitList "/" $svc) 0 -}}
{{- end -}}

{{- define "installation.serviceUrl" -}}
{{- $scheme := .scheme -}}
{{- $svc := .service -}}
{{- $port := include "installation.validatePort" (dict "name" (printf "%s.port" .name) "value" .port) -}}
{{- if or (not (kindIs "string" $svc)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $svc)) -}}
  {{- fail (printf "%s.service must be a valid namespace/service coordinate, got %q" .name $svc) -}}
{{- end -}}
{{- $parts := splitList "/" $svc -}}
{{- printf "%s://%s.%s.svc:%s" $scheme (index $parts 1) (index $parts 0) $port -}}
{{- end -}}

{{- define "installation.urlHost" -}}
{{- $url := .value -}}
{{- $name := .name -}}
{{- if or (not (kindIs "string" $url)) (empty $url) -}}
  {{- fail (printf "%s must be a non-empty URL" $name) -}}
{{- end -}}
{{- $parsed := urlParse $url -}}
{{- $hostname := get $parsed "hostname" -}}
{{- if empty $hostname -}}
  {{- fail (printf "cannot extract hostname from %s (%q)" $name $url) -}}
{{- end -}}
{{- $clean := trimSuffix "." (lower $hostname) -}}
{{- if or (empty $clean) (gt (len $clean) 253) -}}
  {{- fail (printf "%s hostname must be 1..=253 characters, got %q" $name $hostname) -}}
{{- end -}}
{{- $clean -}}
{{- end -}}

{{- define "installation.urlPort" -}}
{{- $url := .value -}}
{{- $name := .name -}}
{{- $parsed := urlParse $url -}}
{{- $scheme := get $parsed "scheme" -}}
{{- $host := get $parsed "host" -}}
{{- $hostname := get $parsed "hostname" -}}
{{- if empty $hostname -}}
  {{- fail (printf "cannot extract host from %s (%q)" $name $url) -}}
{{- end -}}
{{- $rawPort := "" -}}
{{- if ne $host $hostname -}}
  {{- $rawPort = regexFind "[0-9]+$" $host -}}
{{- end -}}
{{- if not (empty $rawPort) -}}
  {{- $p := int64 $rawPort -}}
  {{- if or (lt $p 1) (gt $p 65535) -}}
    {{- fail (printf "%s port out of range 1..=65535: %q" $name $rawPort) -}}
  {{- end -}}
  {{- printf "%d" $p -}}
{{- else if eq $scheme "https" -}}
443
{{- else if eq $scheme "http" -}}
80
{{- else -}}
  {{- fail (printf "%s must use http:// or https:// scheme, got %q" $name $url) -}}
{{- end -}}
{{- end -}}

{{- define "installation.k8sServiceFromHost" -}}
{{- $host := trimSuffix "." (lower .) -}}
{{- if regexMatch "^[a-z]([a-z0-9-]{0,61}[a-z0-9])?\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.svc(\\.cluster\\.local)?$" $host -}}
{{- $parts := splitList "." $host -}}
{{- printf "%s/%s" (index $parts 1) (index $parts 0) -}}
{{- end -}}
{{- end -}}

{{- define "installation.validateNetworkPolicyPeers" -}}
{{- $field := .field -}}
{{- $peers := .peers -}}
{{- if not (kindIs "slice" $peers) -}}
  {{- fail (printf "%s must be a list of NetworkPolicyPeer objects" $field) -}}
{{- end -}}
{{- range $idx, $peer := $peers -}}
  {{- if or (not (kindIs "map" $peer)) (eq (len $peer) 0) -}}
    {{- fail (printf "%s[%d] must be a non-empty NetworkPolicyPeer map (empty {} admits all traffic)" $field $idx) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "installation.resolvePinnedImage" -}}
{{- $root := .root -}}
{{- $field := .field -}}
{{- $img := .img | default dict -}}
{{- $defaultName := .defaultName -}}
{{- $digest := $img.digest | default "" -}}
{{- $zeroDigest := "sha256:0000000000000000000000000000000000000000000000000000000000000000" -}}
{{- if or (not (kindIs "string" $digest)) (not (regexMatch "^sha256:[0-9a-f]{64}$" $digest)) (eq $digest $zeroDigest) -}}
  {{- fail (printf "%s.digest must be a non-zero lowercase sha256:<64-hex> digest, got %q" $field $digest) -}}
{{- end -}}
{{- $repo := $img.repository | default "" -}}
{{- if empty $repo -}}
  {{- $regBase := include "installation.registryOciBase" $root -}}
  {{- $repo = printf "%s/%s" (trimPrefix "oci://" $regBase) $defaultName -}}
{{- else -}}
  {{- if or (not (kindIs "string" $repo)) (contains "@" $repo) (contains "://" $repo) (contains "*" $repo) (regexMatch "[[:space:]]" $repo) -}}
    {{- fail (printf "%s.repository must be a valid registry/path without scheme, digest, wildcard, or whitespace, got %q" $field $repo) -}}
  {{- end -}}
  {{- $lastSeg := last (splitList "/" $repo) -}}
  {{- if contains ":" $lastSeg -}}
    {{- fail (printf "%s.repository must not embed a tag (%q); set %s.tag separately" $field $repo $field) -}}
  {{- end -}}
{{- end -}}
{{- $tag := $img.tag | default "" -}}
{{- if not (empty $tag) -}}
  {{- if or (not (kindIs "string" $tag)) (not (regexMatch "^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$" $tag)) -}}
    {{- fail (printf "%s.tag contains invalid characters: %q" $field $tag) -}}
  {{- end -}}
  {{- printf "%s:%s@%s" $repo $tag $digest -}}
{{- else -}}
  {{- printf "%s@%s" $repo $digest -}}
{{- end -}}
{{- end -}}

{{- define "installation.controllerImage" -}}
{{- $ctrl := .Values.controller | default dict -}}
{{- include "installation.resolvePinnedImage" (dict "root" . "field" "controller.image" "img" ($ctrl.image | default dict) "defaultName" "workspace-controller") -}}
{{- end -}}

{{- define "installation.spiffeHelperImage" -}}
{{- $ctrl := .Values.controller | default dict -}}
{{- $spire := $ctrl.spire | default dict -}}
{{- include "installation.resolvePinnedImage" (dict "root" . "field" "controller.spire.helperImage" "img" ($spire.helperImage | default dict) "defaultName" "spiffe-helper") -}}
{{- end -}}

{{- define "installation.controllerReplicas" -}}
{{- $ctrl := .Values.controller | default dict -}}
{{- if not (hasKey $ctrl "replicas") -}}
  {{- fail "controller.replicas is required and must be an integer >= 1" -}}
{{- end -}}
{{- $raw := index $ctrl "replicas" -}}
{{- if or (kindIs "invalid" $raw) (kindIs "bool" $raw) (kindIs "string" $raw) (kindIs "map" $raw) (kindIs "slice" $raw) -}}
  {{- fail (printf "controller.replicas must be an integer >= 1, got %v (%T)" $raw $raw) -}}
{{- end -}}
{{- $reps := int64 $raw -}}
{{- if or (ne (float64 $reps) (float64 $raw)) (lt $reps 1) -}}
  {{- fail (printf "controller.replicas must be an integer >= 1, got %v" $raw) -}}
{{- end -}}
{{- printf "%d" $reps -}}
{{- end -}}

{{- define "installation.controllerLogLevel" -}}
{{- $ctrl := .Values.controller | default dict -}}
{{- $lvl := $ctrl.logLevel | default "info" -}}
{{- if or (not (kindIs "string" $lvl)) (not (has $lvl (list "error" "warn" "info" "debug"))) -}}
  {{- fail (printf "controller.logLevel must be one of error, warn, info, debug; got %q" $lvl) -}}
{{- end -}}
{{- $lvl -}}
{{- end -}}

{{- /*
Validates `controller.topologySpreadConstraints` against Kubernetes core/v1 TopologySpreadConstraint
schema rules (SPEC.md WS-INST-1, #139). Fails closed on non-list values, unknown keys, missing
required fields (`maxSkew`, `topologyKey`, `whenUnsatisfiable`), invalid enums/label keys, or
malformed `labelSelector` / `matchLabelKeys`.
*/ -}}
{{- define "installation.validateControllerTopologySpreadConstraints" -}}
{{- $ctrl := .Values.controller | default dict -}}
{{- if hasKey $ctrl "topologySpreadConstraints" -}}
  {{- $raw := index $ctrl "topologySpreadConstraints" -}}
  {{- if not (kindIs "slice" $raw) -}}
    {{- fail (printf "controller.topologySpreadConstraints must be a list of TopologySpreadConstraint objects, got %T" $raw) -}}
  {{- end -}}
  {{- if gt (len $raw) 8 -}}
    {{- fail (printf "controller.topologySpreadConstraints admits at most 8 constraints, got %d" (len $raw)) -}}
  {{- end -}}
  {{- $allowedKeys := list "maxSkew" "topologyKey" "whenUnsatisfiable" "labelSelector" "minDomains" "nodeAffinityPolicy" "nodeTaintsPolicy" "matchLabelKeys" -}}
  {{- $labelKeyRe := "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" -}}
  {{- range $idx, $item := $raw -}}
    {{- $prefix := printf "controller.topologySpreadConstraints[%d]" $idx -}}
    {{- if not (kindIs "map" $item) -}}
      {{- fail (printf "%s must be a map, got %T" $prefix $item) -}}
    {{- end -}}
    {{- range $k, $_ := $item -}}
      {{- if not (has $k $allowedKeys) -}}
        {{- fail (printf "unexpected key %q in %s" $k $prefix) -}}
      {{- end -}}
    {{- end -}}
    {{- if not (hasKey $item "maxSkew") -}}
      {{- fail (printf "%s.maxSkew is required and must be an integer >= 1" $prefix) -}}
    {{- end -}}
    {{- $skewRaw := index $item "maxSkew" -}}
    {{- if or (kindIs "invalid" $skewRaw) (kindIs "bool" $skewRaw) (kindIs "string" $skewRaw) (kindIs "map" $skewRaw) (kindIs "slice" $skewRaw) -}}
      {{- fail (printf "%s.maxSkew must be an integer >= 1, got %v (%T)" $prefix $skewRaw $skewRaw) -}}
    {{- end -}}
    {{- $skew := int64 $skewRaw -}}
    {{- if or (ne (float64 $skew) (float64 $skewRaw)) (lt $skew 1) -}}
      {{- fail (printf "%s.maxSkew must be an integer >= 1, got %v" $prefix $skewRaw) -}}
    {{- end -}}
    {{- if not (hasKey $item "topologyKey") -}}
      {{- fail (printf "%s.topologyKey is required" $prefix) -}}
    {{- end -}}
    {{- $topKey := index $item "topologyKey" -}}
    {{- if or (not (kindIs "string" $topKey)) (empty $topKey) (gt (len $topKey) 317) (not (regexMatch $labelKeyRe $topKey)) -}}
      {{- fail (printf "%s.topologyKey must be a valid Kubernetes label key, got %v" $prefix $topKey) -}}
    {{- end -}}
    {{- if not (hasKey $item "whenUnsatisfiable") -}}
      {{- fail (printf "%s.whenUnsatisfiable is required (DoNotSchedule or ScheduleAnyway)" $prefix) -}}
    {{- end -}}
    {{- $when := index $item "whenUnsatisfiable" -}}
    {{- if or (not (kindIs "string" $when)) (not (has $when (list "DoNotSchedule" "ScheduleAnyway"))) -}}
      {{- fail (printf "%s.whenUnsatisfiable must be DoNotSchedule or ScheduleAnyway, got %v" $prefix $when) -}}
    {{- end -}}
    {{- if hasKey $item "minDomains" -}}
      {{- if ne $when "DoNotSchedule" -}}
        {{- fail (printf "%s.minDomains is only permitted when whenUnsatisfiable is DoNotSchedule, got %q" $prefix $when) -}}
      {{- end -}}
      {{- $minDomRaw := index $item "minDomains" -}}
      {{- if or (kindIs "invalid" $minDomRaw) (kindIs "bool" $minDomRaw) (kindIs "string" $minDomRaw) (kindIs "map" $minDomRaw) (kindIs "slice" $minDomRaw) -}}
        {{- fail (printf "%s.minDomains must be an integer >= 1, got %v (%T)" $prefix $minDomRaw $minDomRaw) -}}
      {{- end -}}
      {{- $minDom := int64 $minDomRaw -}}
      {{- if or (ne (float64 $minDom) (float64 $minDomRaw)) (lt $minDom 1) -}}
        {{- fail (printf "%s.minDomains must be an integer >= 1, got %v" $prefix $minDomRaw) -}}
      {{- end -}}
    {{- end -}}
    {{- range $polKey := list "nodeAffinityPolicy" "nodeTaintsPolicy" -}}
      {{- if hasKey $item $polKey -}}
        {{- $polVal := index $item $polKey -}}
        {{- if or (not (kindIs "string" $polVal)) (not (has $polVal (list "Honor" "Ignore"))) -}}
          {{- fail (printf "%s.%s must be Honor or Ignore, got %v" $prefix $polKey $polVal) -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
    {{- if hasKey $item "matchLabelKeys" -}}
      {{- $mlk := index $item "matchLabelKeys" -}}
      {{- if or (not (kindIs "slice" $mlk)) (eq (len $mlk) 0) -}}
        {{- fail (printf "%s.matchLabelKeys must be a non-empty list of Kubernetes label keys" $prefix) -}}
      {{- end -}}
      {{- range $kIdx, $lk := $mlk -}}
        {{- if or (not (kindIs "string" $lk)) (empty $lk) (gt (len $lk) 317) (not (regexMatch $labelKeyRe $lk)) -}}
          {{- fail (printf "%s.matchLabelKeys[%d] must be a valid Kubernetes label key, got %v" $prefix $kIdx $lk) -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
    {{- if hasKey $item "labelSelector" -}}
      {{- $ls := index $item "labelSelector" -}}
      {{- if or (not (kindIs "map" $ls)) (eq (len $ls) 0) -}}
        {{- fail (printf "%s.labelSelector must be a non-empty LabelSelector map" $prefix) -}}
      {{- end -}}
      {{- range $lsK, $_ := $ls -}}
        {{- if and (ne $lsK "matchLabels") (ne $lsK "matchExpressions") -}}
          {{- fail (printf "unexpected key %q in %s.labelSelector (only matchLabels and matchExpressions are allowed)" $lsK $prefix) -}}
        {{- end -}}
      {{- end -}}
      {{- if hasKey $ls "matchLabels" -}}
        {{- $ml := index $ls "matchLabels" -}}
        {{- if or (not (kindIs "map" $ml)) (eq (len $ml) 0) -}}
          {{- fail (printf "%s.labelSelector.matchLabels must be a non-empty map" $prefix) -}}
        {{- end -}}
        {{- range $mk, $mv := $ml -}}
          {{- include "installation.validateLabelEntry" (dict "field" (printf "%s.labelSelector.matchLabels" $prefix) "key" $mk "value" $mv) -}}
        {{- end -}}
      {{- end -}}
      {{- if hasKey $ls "matchExpressions" -}}
        {{- $me := index $ls "matchExpressions" -}}
        {{- if or (not (kindIs "slice" $me)) (eq (len $me) 0) -}}
          {{- fail (printf "%s.labelSelector.matchExpressions must be a non-empty list" $prefix) -}}
        {{- end -}}
        {{- range $eIdx, $expr := $me -}}
          {{- $ep := printf "%s.labelSelector.matchExpressions[%d]" $prefix $eIdx -}}
          {{- if not (kindIs "map" $expr) -}}
            {{- fail (printf "%s must be a map" $ep) -}}
          {{- end -}}
          {{- range $ek, $_ := $expr -}}
            {{- if not (has $ek (list "key" "operator" "values")) -}}
              {{- fail (printf "unexpected key %q in %s" $ek $ep) -}}
            {{- end -}}
          {{- end -}}
          {{- $exKey := index $expr "key" -}}
          {{- if or (not (kindIs "string" $exKey)) (empty $exKey) (gt (len $exKey) 317) (not (regexMatch $labelKeyRe $exKey)) -}}
            {{- fail (printf "%s.key must be a valid Kubernetes label key, got %v" $ep $exKey) -}}
          {{- end -}}
          {{- $exOp := index $expr "operator" -}}
          {{- if or (not (kindIs "string" $exOp)) (not (has $exOp (list "In" "NotIn" "Exists" "DoesNotExist"))) -}}
            {{- fail (printf "%s.operator must be In, NotIn, Exists, or DoesNotExist, got %v" $ep $exOp) -}}
          {{- end -}}
          {{- if has $exOp (list "In" "NotIn") -}}
            {{- $exVals := index $expr "values" -}}
            {{- if or (not (kindIs "slice" $exVals)) (eq (len $exVals) 0) -}}
              {{- fail (printf "%s.values must be a non-empty list when operator is %s" $ep $exOp) -}}
            {{- end -}}
            {{- range $vIdx, $ev := $exVals -}}
              {{- include "installation.validateLabelEntry" (dict "field" (printf "%s.values[%d]" $ep $vIdx) "key" $exKey "value" $ev) -}}
            {{- end -}}
          {{- else if and (hasKey $expr "values") (not (empty (index $expr "values"))) -}}
            {{- fail (printf "%s.values must be omitted or empty when operator is %s" $ep $exOp) -}}
          {{- end -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "installation.validatedControllerSpiffeId" -}}
{{- $core := required "installation.core is required" .Values.installation.core -}}
{{- $td := toString (required "installation.core.trustDomain is required" $core.trustDomain) -}}
{{- if not (regexMatch "^[a-z0-9](?:[a-z0-9._-]{0,253}[a-z0-9])?$" $td) -}}
  {{- fail (printf "invalid installation.core.trustDomain %q" $td) -}}
{{- end -}}
{{- $cid := toString (required "installation.core.controllerSpiffeId is required" $core.controllerSpiffeId) -}}
{{- $kid := toString (required "installation.core.kernelSpiffeId is required" $core.kernelSpiffeId) -}}
{{- $prefix := printf "spiffe://%s/" $td -}}
{{- if or (not (hasPrefix $prefix $cid)) (contains "*" $cid) (contains ".." $cid) (contains "?" $cid) (contains "#" $cid) -}}
  {{- fail (printf "installation.core.controllerSpiffeId %q must lie under %s with no wildcards or '..'" $cid $prefix) -}}
{{- end -}}
{{- $cidPath := trimPrefix $prefix $cid -}}
{{- if or (eq $cidPath "stream") (hasPrefix "stream/" $cidPath) (eq $cidPath "adapter") (hasPrefix "adapter/" $cidPath) (eq $cidPath "scheduler") (hasPrefix "scheduler/" $cidPath) -}}
  {{- fail (printf "installation.core.controllerSpiffeId %q must not use reserved /stream, /adapter, or /scheduler path" $cid) -}}
{{- end -}}
{{- if eq $cid $kid -}}
  {{- fail (printf "installation.core.controllerSpiffeId must be distinct from kernelSpiffeId (%q)" $cid) -}}
{{- end -}}
{{- $cid -}}
{{- end -}}

{{- define "installation.validatedKernelSpiffeId" -}}
{{- $core := required "installation.core is required" .Values.installation.core -}}
{{- $td := toString (required "installation.core.trustDomain is required" $core.trustDomain) -}}
{{- $kid := toString (required "installation.core.kernelSpiffeId is required" $core.kernelSpiffeId) -}}
{{- $prefix := printf "spiffe://%s/" $td -}}
{{- if or (not (hasPrefix $prefix $kid)) (not (regexMatch "^spiffe://[a-z0-9]([a-z0-9._-]{0,253}[a-z0-9])?(/[A-Za-z0-9._-]+)+$" $kid)) (contains "*" $kid) (contains ".." $kid) (contains "?" $kid) (contains "#" $kid) (regexMatch "/\\.{1,2}(/|$)" $kid) -}}
  {{- fail (printf "installation.core.kernelSpiffeId %q must be a valid SPIFFE ID under %s with no wildcards or dot segments" $kid $prefix) -}}
{{- end -}}
{{- $kidPath := trimPrefix $prefix $kid -}}
{{- if or (eq $kidPath "stream") (hasPrefix "stream/" $kidPath) (eq $kidPath "adapter") (hasPrefix "adapter/" $kidPath) (eq $kidPath "scheduler") (hasPrefix "scheduler/" $kidPath) -}}
  {{- fail (printf "installation.core.kernelSpiffeId %q must not use reserved /stream, /adapter, or /scheduler path" $kid) -}}
{{- end -}}
{{- $kid -}}
{{- end -}}

{{/*
Feature: WS-INST-2
Validates `installation.core.usageKinds` against the exact canonical integer units emitted by
`workspace-controller` (`mcpu-s`, `mib-s`, `gib-h`, `node-s`; SPEC.md §9) and four distinct
valid usage kind names before emitting `WORKSPACE_CONTROLLER_USAGE_KINDS_JSON`.
*/}}
{{- define "installation.validatedUsageKindsJson" -}}
{{- $core := required "installation.core is required" .Values.installation.core -}}
{{- $uk := required "installation.core.usageKinds is required" $core.usageKinds -}}
{{- if not (kindIs "map" $uk) -}}
  {{- fail "installation.core.usageKinds must be a map" -}}
{{- end -}}
{{- $expected := dict "cpu" "mcpu-s" "memory" "mib-s" "storage" "gib-h" "ownNode" "node-s" -}}
{{- $seenNames := dict -}}
{{- $sanitized := dict -}}
{{- range $kindKey := list "cpu" "memory" "storage" "ownNode" -}}
  {{- $expectedUnit := index $expected $kindKey -}}
  {{- if not (hasKey $uk $kindKey) -}}
    {{- fail (printf "installation.core.usageKinds.%s is required" $kindKey) -}}
  {{- end -}}
  {{- $spec := index $uk $kindKey -}}
  {{- if not (kindIs "map" $spec) -}}
    {{- fail (printf "installation.core.usageKinds.%s must be a map" $kindKey) -}}
  {{- end -}}
  {{- range $childKey, $_ := $spec -}}
    {{- if and (ne $childKey "name") (ne $childKey "unit") -}}
      {{- fail (printf "unexpected key %q in installation.core.usageKinds.%s (only name and unit are allowed; W21)" $childKey $kindKey) -}}
    {{- end -}}
  {{- end -}}
  {{- if not (hasKey $spec "name") -}}
    {{- fail (printf "installation.core.usageKinds.%s.name is required" $kindKey) -}}
  {{- end -}}
  {{- $kName := index $spec "name" -}}
  {{- if not (kindIs "string" $kName) -}}
    {{- fail (printf "installation.core.usageKinds.%s.name must be a string, got %v (%T)" $kindKey $kName $kName) -}}
  {{- end -}}
  {{- if not (regexMatch "^[a-z][a-z0-9._-]{0,63}$" $kName) -}}
    {{- fail (printf "installation.core.usageKinds.%s.name must match ^[a-z][a-z0-9._-]{0,63}$, got %q" $kindKey $kName) -}}
  {{- end -}}
  {{- if hasKey $seenNames $kName -}}
    {{- fail (printf "installation.core.usageKinds must declare four distinct names (duplicate %q)" $kName) -}}
  {{- end -}}
  {{- $_ := set $seenNames $kName true -}}
  {{- if not (hasKey $spec "unit") -}}
    {{- fail (printf "installation.core.usageKinds.%s.unit is required" $kindKey) -}}
  {{- end -}}
  {{- $kUnit := index $spec "unit" -}}
  {{- if not (kindIs "string" $kUnit) -}}
    {{- fail (printf "installation.core.usageKinds.%s.unit must be a string equal to %q, got %v (%T)" $kindKey $expectedUnit $kUnit $kUnit) -}}
  {{- end -}}
  {{- if ne $kUnit $expectedUnit -}}
    {{- fail (printf "installation.core.usageKinds.%s.unit must equal canonical emitted unit %q, got %q (SPEC.md §9)" $kindKey $expectedUnit $kUnit) -}}
  {{- end -}}
  {{- $_ := set $sanitized $kindKey (dict "name" $kName "unit" $kUnit) -}}
{{- end -}}
{{- range $extraKey, $_ := $uk -}}
  {{- if not (hasKey $expected $extraKey) -}}
    {{- fail (printf "unexpected key %q in installation.core.usageKinds" $extraKey) -}}
  {{- end -}}
{{- end -}}
{{- $sanitized | toJson -}}
{{- end -}}

{{/* Fail-closed validation for installation.pools.controlPlane (closed keys + optional 1..=8 unique tolerations). */}}
{{- define "installation.validateControlPlanePool" -}}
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
    {{- if eq $tOp "Equal" -}}
      {{- if not (hasKey $tol "value") -}}
        {{- fail (printf "installation.pools.controlPlane.tolerations[%d].value is required when operator is Equal" $idx) -}}
      {{- end -}}
      {{- $tVal := index $tol "value" -}}
      {{- if or (not (kindIs "string" $tVal)) (lt (len $tVal) 1) (gt (len $tVal) 63) (not (regexMatch "^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $tVal)) -}}
        {{- fail (printf "installation.pools.controlPlane.tolerations[%d].value must be a non-empty valid Kubernetes taint value, got %v" $idx $tVal) -}}
      {{- end -}}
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
  {{- end -}}
{{- end -}}
{{- end -}}


{{/*
Feature: WS-ENT-1
Fail-closed helpers for W1 binding-adapter runtime placement (`installation.core.adapters`,
`SPEC.md` §§5.5 A9, 8.5). Returns "false" cleanly when `installation.core` or
`installation.core.adapters` is omitted (zero standalone or non-adapter diff).
*/}}
{{- define "installation.effectiveNodeSelectorMapJson" -}}
{{- $fieldName := .name -}}
{{- $selector := .selector -}}
{{- $labelPrefix := .labelPrefix -}}
{{- if not (kindIs "map" $selector) -}}
  {{- fail (printf "%s must be a map" $fieldName) -}}
{{- end -}}
{{- $placeholderPrefix := "workspace.example.invalid/" -}}
{{- $stripPlaceholder := or (ne $labelPrefix "workspace.example.invalid") (gt (len $selector) 1) -}}
{{- $effective := dict -}}
{{- range $k, $v := $selector -}}
  {{- if and $stripPlaceholder (hasPrefix $placeholderPrefix $k) -}}
  {{- else -}}
    {{- include "installation.validateLabelEntry" (dict "field" $fieldName "key" $k "value" $v) -}}
    {{- $_ := set $effective $k $v -}}
  {{- end -}}
{{- end -}}
{{- if eq (len $effective) 0 -}}
  {{- fail (printf "%s must declare at least one label key" $fieldName) -}}
{{- end -}}
{{- $effective | toJson -}}
{{- end -}}

{{- define "installation.assertDisjointNodeSelectors" -}}
{{- $aName := .aName -}}
{{- $a := .a -}}
{{- $bName := .bName -}}
{{- $b := .b -}}
{{- $aSubB := true -}}
{{- range $k, $v := $a -}}
  {{- if or (not (hasKey $b $k)) (ne (toString (index $b $k)) (toString $v)) -}}
    {{- $aSubB = false -}}
  {{- end -}}
{{- end -}}
{{- $bSubA := true -}}
{{- range $k, $v := $b -}}
  {{- if or (not (hasKey $a $k)) (ne (toString (index $a $k)) (toString $v)) -}}
    {{- $bSubA = false -}}
  {{- end -}}
{{- end -}}
{{- if or $aSubB $bSubA -}}
  {{- fail (printf "%s must be disjoint from %s (neither equal to, a subset of, nor a superset of it; SPEC.md section 8.5)" $aName $bName) -}}
{{- end -}}
{{- end -}}

{{- define "installation.validateTolerationsList" -}}
{{- $field := .field -}}
{{- $raw := .value -}}
{{- if not (kindIs "slice" $raw) -}}
  {{- fail (printf "%s must be a list of 1..=8 toleration objects when present" $field) -}}
{{- end -}}
{{- if or (lt (len $raw) 1) (gt (len $raw) 8) -}}
  {{- fail (printf "%s must contain between 1 and 8 entries when present" $field) -}}
{{- end -}}
{{- $seen := dict -}}
{{- range $idx, $tol := $raw -}}
  {{- if not (kindIs "map" $tol) -}}
    {{- fail (printf "%s[%d] must be a mapping" $field $idx) -}}
  {{- end -}}
  {{- range $tk, $_ := $tol -}}
    {{- if not (has $tk (list "key" "operator" "value" "effect")) -}}
      {{- fail (printf "unexpected property %s[%d].%s" $field $idx $tk) -}}
    {{- end -}}
  {{- end -}}
  {{- if not (hasKey $tol "key") -}}
    {{- fail (printf "%s[%d].key is required" $field $idx) -}}
  {{- end -}}
  {{- $tKey := index $tol "key" -}}
  {{- if or (not (kindIs "string" $tKey)) (lt (len $tKey) 1) (gt (len $tKey) 317) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $tKey)) -}}
    {{- fail (printf "%s[%d].key must be a non-empty valid Kubernetes taint key, got %v" $field $idx $tKey) -}}
  {{- end -}}
  {{- $keyParts := splitList "/" $tKey -}}
  {{- if and (eq (len $keyParts) 2) (gt (len (index $keyParts 0)) 253) -}}
    {{- fail (printf "%s[%d].key prefix exceeds 253 characters" $field $idx) -}}
  {{- end -}}
  {{- if not (hasKey $tol "operator") -}}
    {{- fail (printf "%s[%d].operator is required" $field $idx) -}}
  {{- end -}}
  {{- $tOp := index $tol "operator" -}}
  {{- if or (not (kindIs "string" $tOp)) (not (has $tOp (list "Equal" "Exists"))) -}}
    {{- fail (printf "%s[%d].operator must be Equal or Exists, got %v" $field $idx $tOp) -}}
  {{- end -}}
  {{- if not (hasKey $tol "effect") -}}
    {{- fail (printf "%s[%d].effect is required" $field $idx) -}}
  {{- end -}}
  {{- $tEff := index $tol "effect" -}}
  {{- if or (not (kindIs "string" $tEff)) (not (has $tEff (list "NoSchedule" "PreferNoSchedule" "NoExecute"))) -}}
    {{- fail (printf "%s[%d].effect must be NoSchedule, PreferNoSchedule, or NoExecute, got %v" $field $idx $tEff) -}}
  {{- end -}}
  {{- if eq $tOp "Equal" -}}
    {{- if not (hasKey $tol "value") -}}
      {{- fail (printf "%s[%d].value is required when operator is Equal" $field $idx) -}}
    {{- end -}}
    {{- $tVal := index $tol "value" -}}
    {{- if or (not (kindIs "string" $tVal)) (lt (len $tVal) 1) (gt (len $tVal) 63) (not (regexMatch "^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $tVal)) -}}
      {{- fail (printf "%s[%d].value must be a non-empty valid Kubernetes taint value, got %v" $field $idx $tVal) -}}
    {{- end -}}
  {{- else -}}
    {{- if hasKey $tol "value" -}}
      {{- fail (printf "%s[%d].value must be omitted when operator is Exists" $field $idx) -}}
    {{- end -}}
  {{- end -}}
  {{- $dedupKey := toJson $tol -}}
  {{- if hasKey $seen $dedupKey -}}
    {{- fail (printf "%s[%d] duplicates an earlier toleration entry" $field $idx) -}}
  {{- end -}}
  {{- $_ := set $seen $dedupKey true -}}
{{- end -}}
{{- end -}}

{{- define "installation.validateNoAdapterSystemNamespaces" -}}
{{- $inst := .Values.installation -}}
{{- $sysNsChecks := list
  (dict "field" "installation.controller.namespace" "ns" $inst.controller.namespace)
  (dict "field" "installation.delivery.namespace" "ns" $inst.delivery.namespace)
  (dict "field" "installation.entry.dataPlaneNamespace" "ns" $inst.entry.dataPlaneNamespace)
  (dict "field" "installation.host.dns.namespace" "ns" $inst.host.dns.namespace)
-}}
{{- if and (hasKey $inst "entry") (kindIs "map" $inst.entry) (hasKey $inst.entry "gateway") (kindIs "string" $inst.entry.gateway) (contains "/" $inst.entry.gateway) -}}
  {{- $sysNsChecks = append $sysNsChecks (dict "field" "installation.entry.gateway" "ns" (index (splitList "/" $inst.entry.gateway) 0)) -}}
{{- end -}}
{{- if eq (include "installation.effectiveIdentityMode" .) "service" -}}
  {{- $idSvc := $inst.identity.service -}}
  {{- if and (kindIs "string" $idSvc) (contains "/" $idSvc) -}}
    {{- $sysNsChecks = append $sysNsChecks (dict "field" "installation.identity.service" "ns" (index (splitList "/" $idSvc) 0)) -}}
  {{- end -}}
{{- end -}}
{{- if eq (include "installation.hasCore" .) "true" -}}
  {{- $core := $inst.core -}}
  {{- $sysNsChecks = append $sysNsChecks (dict "field" "installation.core.kernel.service" "ns" (include "installation.serviceNamespace" (dict "name" "installation.core.kernel.service" "value" $core.kernel.service))) -}}
  {{- $sysNsChecks = append $sysNsChecks (dict "field" "installation.core.gateway.service" "ns" (include "installation.serviceNamespace" (dict "name" "installation.core.gateway.service" "value" $core.gateway.service))) -}}
  {{- $sysNsChecks = append $sysNsChecks (dict "field" "installation.core.telemetry.service" "ns" (include "installation.serviceNamespace" (dict "name" "installation.core.telemetry.service" "value" $core.telemetry.service))) -}}
  {{- if and (kindIs "string" $core.spiffeTrustBundleConfigMap) (contains "/" $core.spiffeTrustBundleConfigMap) -}}
    {{- $sysNsChecks = append $sysNsChecks (dict "field" "installation.core.spiffeTrustBundleConfigMap" "ns" (index (splitList "/" $core.spiffeTrustBundleConfigMap) 0)) -}}
  {{- end -}}
{{- end -}}
{{- if eq (include "installation.hasBudgets" .) "true" -}}
  {{- $sysNsChecks = append $sysNsChecks (dict "field" "installation.budgets.spendConfigMap.namespace" "ns" (include "installation.budgetSpendConfigMapNamespace" .)) -}}
{{- end -}}
{{- range $item := $sysNsChecks -}}
  {{- $ns := toString (index $item "ns") -}}
  {{- if hasPrefix "stream-" $ns -}}
    {{- fail (printf "%s namespace %q must not use reserved stream-* prefix" (index $item "field") $ns) -}}
  {{- end -}}
  {{- if hasPrefix "adapter-" $ns -}}
    {{- fail (printf "%s namespace %q must not use reserved adapter-* prefix (SPEC.md section 8.5)" (index $item "field") $ns) -}}
  {{- end -}}
  {{- if hasPrefix "scheduler-" $ns -}}
    {{- fail (printf "%s namespace %q must not use reserved scheduler-* prefix (SPEC.md section 8.6)" (index $item "field") $ns) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "installation.hasAdapters" -}}
{{- if ne (include "installation.hasCore" .) "true" -}}
false
{{- else -}}
  {{- $inst := .Values.installation -}}
  {{- $core := $inst.core -}}
  {{- if not (hasKey $core "adapters") -}}
false
  {{- else -}}
    {{- $ad := index $core "adapters" -}}
    {{- if or (not (kindIs "map" $ad)) (empty $ad) -}}
      {{- fail "installation.core.adapters must be omitted or a complete object" -}}
    {{- end -}}
    {{- $allowedKeys := list "adapterChart" "spiffeHelperImage" "podSecurityVersion" "declared" "credentialGateway" "nodeSelector" "tolerations" -}}
    {{- range $k, $_ := $ad -}}
      {{- if not (has $k $allowedKeys) -}}
        {{- fail (printf "unexpected key installation.core.adapters.%s" $k) -}}
      {{- end -}}
    {{- end -}}
    {{- range $reqKey := list "adapterChart" "spiffeHelperImage" "podSecurityVersion" "declared" "nodeSelector" -}}
      {{- if not (hasKey $ad $reqKey) -}}
        {{- fail (printf "installation.core.adapters.%s is required when installation.core.adapters is present" $reqKey) -}}
      {{- end -}}
      {{- if kindIs "invalid" (index $ad $reqKey) -}}
        {{- fail (printf "installation.core.adapters.%s must not be null" $reqKey) -}}
      {{- end -}}
    {{- end -}}
    {{- $regOciBase := include "installation.registryOciBase" . -}}
    {{- $regOciPrefix := printf "%s/" $regOciBase -}}
    {{- $regHostPrefix := printf "%s/" (include "installation.registryHostAndPath" .) -}}
    {{- $zeroDigest := "@sha256:0000000000000000000000000000000000000000000000000000000000000000" -}}

    {{- $chartRef := index $ad "adapterChart" -}}
    {{- if or (not (kindIs "string" $chartRef)) (not (regexMatch "^oci://.+:[^:/]+@sha256:[0-9a-f]{64}$" $chartRef)) (hasSuffix $zeroDigest $chartRef) (contains "*" $chartRef) -}}
      {{- fail (printf "installation.core.adapters.adapterChart must be a non-zero digest-pinned oci:// chart ref without wildcards, got %q" $chartRef) -}}
    {{- end -}}
    {{- $chartRepo := regexReplaceAll ":[^:/]+@sha256:[0-9a-f]{64}$" $chartRef "" -}}
    {{- if not (hasPrefix $regOciPrefix $chartRepo) -}}
      {{- fail (printf "installation.core.adapters.adapterChart (%q) must lie under installation.registry.url (%q)" $chartRepo $regOciBase) -}}
    {{- end -}}

    {{- $helperRef := index $ad "spiffeHelperImage" -}}
    {{- if or (not (kindIs "string" $helperRef)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*(:[0-9]{1,5})?(/[a-z0-9]+(([._]|__|[-]+)[a-z0-9]+)*)+(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?@sha256:[0-9a-f]{64}$" $helperRef)) (hasSuffix $zeroDigest $helperRef) -}}
      {{- fail (printf "installation.core.adapters.spiffeHelperImage must be a non-zero digest-pinned image ref, got %q" $helperRef) -}}
    {{- end -}}
    {{- if not (hasPrefix $regHostPrefix $helperRef) -}}
      {{- fail (printf "installation.core.adapters.spiffeHelperImage (%q) must lie under installation.registry.url (%q)" $helperRef $regHostPrefix) -}}
    {{- end -}}

    {{- $psaVer := index $ad "podSecurityVersion" -}}
    {{- if or (not (kindIs "string" $psaVer)) (not (regexMatch "^v1\\.(29|[3-9][0-9])$" $psaVer)) -}}
      {{- fail (printf "installation.core.adapters.podSecurityVersion must match ^v1\\.(29|[3-9][0-9])$, got %q" $psaVer) -}}
    {{- end -}}

    {{- $declared := index $ad "declared" -}}
    {{- if not (kindIs "slice" $declared) -}}
      {{- fail "installation.core.adapters.declared must be a list" -}}
    {{- end -}}
    {{- $seenNames := dict -}}
    {{- range $idx, $item := $declared -}}
      {{- if not (kindIs "map" $item) -}}
        {{- fail (printf "installation.core.adapters.declared[%d] must be an object" $idx) -}}
      {{- end -}}
      {{- range $dk, $_ := $item -}}
        {{- if and (ne $dk "name") (ne $dk "port") (ne $dk "kind") -}}
          {{- fail (printf "unexpected key installation.core.adapters.declared[%d].%s" $idx $dk) -}}
        {{- end -}}
      {{- end -}}
      {{- $dName := required (printf "installation.core.adapters.declared[%d].name is required" $idx) (index $item "name") -}}
      {{- if or (not (kindIs "string" $dName)) (not (regexMatch "^[a-z]([a-z0-9-]{0,43}[a-z0-9])?$" $dName)) -}}
        {{- fail (printf "installation.core.adapters.declared[%d].name must be a 1..=45 char RFC 1035 label, got %q" $idx $dName) -}}
      {{- end -}}
      {{- if hasKey $seenNames $dName -}}
        {{- fail (printf "installation.core.adapters.declared[%d].name %q duplicates an earlier adapter" $idx $dName) -}}
      {{- end -}}
      {{- $_ := set $seenNames $dName true -}}
      {{- $dPort := int64 (include "installation.validatePort" (dict "name" (printf "installation.core.adapters.declared[%d].port" $idx) "value" (index $item "port"))) -}}
      {{- if lt $dPort 1024 -}}
        {{- fail (printf "installation.core.adapters.declared[%d].port must be in 1024..=65535, got %d" $idx $dPort) -}}
      {{- end -}}
      {{- if hasKey $item "kind" -}}
        {{- $dKind := index $item "kind" -}}
        {{- if or (not (kindIs "string" $dKind)) (not (has $dKind (list "reference-pg" "schema-pg" "schema-pg-rds" "gateway"))) -}}
          {{- fail (printf "installation.core.adapters.declared[%d].kind must be one of reference-pg, schema-pg, schema-pg-rds, or gateway, got %v" $idx $dKind) -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}

    {{- $prefix := include "installation.validatedLabelPrefix" . -}}
    {{- $adSel := index $ad "nodeSelector" -}}
    {{- if or (not (kindIs "map" $adSel)) (eq (len $adSel) 0) -}}
      {{- fail "installation.core.adapters.nodeSelector must be a non-empty label map" -}}
    {{- end -}}
    {{- range $k, $v := $adSel -}}
      {{- include "installation.validateLabelEntry" (dict "field" "installation.core.adapters.nodeSelector" "key" $k "value" $v) -}}
    {{- end -}}
    {{- $sharedSel := fromJson (include "installation.effectiveNodeSelectorMapJson" (dict "name" "installation.pools.shared.nodeSelector" "selector" $inst.pools.shared.nodeSelector "labelPrefix" $prefix)) -}}
    {{- $cpSel := fromJson (include "installation.effectiveNodeSelectorMapJson" (dict "name" "installation.pools.controlPlane.nodeSelector" "selector" $inst.pools.controlPlane.nodeSelector "labelPrefix" $prefix)) -}}
    {{- include "installation.assertDisjointNodeSelectors" (dict "aName" "installation.core.adapters.nodeSelector" "a" $adSel "bName" "installation.pools.shared.nodeSelector" "b" $sharedSel) -}}
    {{- include "installation.assertDisjointNodeSelectors" (dict "aName" "installation.core.adapters.nodeSelector" "a" $adSel "bName" "installation.pools.controlPlane.nodeSelector" "b" $cpSel) -}}
    {{- $poolKey := printf "%s/pool" $prefix -}}
    {{- if hasKey $adSel $poolKey -}}
      {{- $adPoolVal := index $adSel $poolKey -}}
      {{- if and (hasKey $sharedSel $poolKey) (eq $adPoolVal (index $sharedSel $poolKey)) -}}
        {{- fail (printf "installation.core.adapters.nodeSelector[%q] must not equal installation.pools.shared.nodeSelector[%q]" $poolKey $poolKey) -}}
      {{- end -}}
      {{- if and (hasKey $cpSel $poolKey) (eq $adPoolVal (index $cpSel $poolKey)) -}}
        {{- fail (printf "installation.core.adapters.nodeSelector[%q] must not equal installation.pools.controlPlane.nodeSelector[%q]" $poolKey $poolKey) -}}
      {{- end -}}
    {{- end -}}

    {{- if hasKey $ad "tolerations" -}}
      {{- include "installation.validateTolerationsList" (dict "field" "installation.core.adapters.tolerations" "value" (index $ad "tolerations")) -}}
    {{- end -}}

    {{- if hasKey $ad "credentialGateway" -}}
      {{- $cgw := index $ad "credentialGateway" -}}
      {{- if or (not (kindIs "map" $cgw)) (empty $cgw) -}}
        {{- fail "installation.core.adapters.credentialGateway must be a non-empty object when present" -}}
      {{- end -}}
      {{- range $ck, $_ := $cgw -}}
        {{- if not (has $ck (list "service" "port" "podSelector" "gatewayName" "spiffeId")) -}}
          {{- fail (printf "unexpected key installation.core.adapters.credentialGateway.%s" $ck) -}}
        {{- end -}}
      {{- end -}}
      {{- $cgwSvc := required "installation.core.adapters.credentialGateway.service is required" (index $cgw "service") -}}
      {{- $cgwNs := include "installation.serviceNamespace" (dict "name" "installation.core.adapters.credentialGateway.service" "value" $cgwSvc) -}}
      {{- $_ := include "installation.validatePort" (dict "name" "installation.core.adapters.credentialGateway.port" "value" (index $cgw "port")) -}}
      {{- $cgwName := required "installation.core.adapters.credentialGateway.gatewayName is required" (index $cgw "gatewayName") -}}
      {{- include "installation.validateRfc1035Label" (dict "name" "installation.core.adapters.credentialGateway.gatewayName" "value" $cgwName) -}}
      {{- $cgwSel := required "installation.core.adapters.credentialGateway.podSelector is required" (index $cgw "podSelector") -}}
      {{- if or (not (kindIs "map" $cgwSel)) (eq (len $cgwSel) 0) -}}
        {{- fail "installation.core.adapters.credentialGateway.podSelector must be a non-empty map" -}}
      {{- end -}}
      {{- range $sk, $sv := $cgwSel -}}
        {{- include "installation.validateLabelEntry" (dict "field" "installation.core.adapters.credentialGateway.podSelector" "key" $sk "value" $sv) -}}
      {{- end -}}
      {{- if eq $cgwName $core.gateway.gatewayName -}}
        {{- fail "installation.core.adapters.credentialGateway.gatewayName must be distinct from installation.core.gateway.gatewayName" -}}
      {{- end -}}
      {{- if eq $cgwSvc $core.gateway.service -}}
        {{- fail "installation.core.adapters.credentialGateway.service must be distinct from installation.core.gateway.service" -}}
      {{- end -}}
      {{- $coreGwNs := include "installation.serviceNamespace" (dict "name" "installation.core.gateway.service" "value" $core.gateway.service) -}}
      {{- if eq $cgwNs $coreGwNs -}}
        {{- $hasConflict := false -}}
        {{- range $sk, $sv := $cgwSel -}}
          {{- if and (hasKey $core.gateway.podSelector $sk) (ne (toString (index $core.gateway.podSelector $sk)) (toString $sv)) -}}
            {{- $hasConflict = true -}}
          {{- end -}}
        {{- end -}}
        {{- if not $hasConflict -}}
          {{- fail "installation.core.adapters.credentialGateway.podSelector must share a conflicting label key with installation.core.gateway.podSelector when sharing a namespace" -}}
        {{- end -}}
      {{- end -}}
      {{- $forbiddenCgwNs := list "default" $inst.controller.namespace $inst.delivery.namespace $inst.entry.dataPlaneNamespace $inst.host.dns.namespace (include "installation.serviceNamespace" (dict "name" "installation.core.kernel.service" "value" $core.kernel.service)) (include "installation.serviceNamespace" (dict "name" "installation.core.telemetry.service" "value" $core.telemetry.service)) (index (splitList "/" $core.spiffeTrustBundleConfigMap) 0) -}}
      {{- if contains "/" $inst.entry.gateway -}}
        {{- $forbiddenCgwNs = append $forbiddenCgwNs (index (splitList "/" $inst.entry.gateway) 0) -}}
      {{- end -}}
      {{- if eq (include "installation.effectiveIdentityMode" .) "service" -}}
        {{- $forbiddenCgwNs = append $forbiddenCgwNs (include "installation.serviceNamespace" (dict "name" "installation.identity.service" "value" $inst.identity.service)) -}}
      {{- end -}}
      {{- if or (hasPrefix "stream-" $cgwNs) (hasPrefix "adapter-" $cgwNs) (hasPrefix "kube-" $cgwNs) (has $cgwNs $forbiddenCgwNs) -}}
        {{- fail (printf "installation.core.adapters.credentialGateway.service namespace %q targets a forbidden system/stream/adapter namespace" $cgwNs) -}}
      {{- end -}}
      {{- if hasKey $cgw "spiffeId" -}}
        {{- $cgwSid := toString (index $cgw "spiffeId") -}}
        {{- $tdPrefix := printf "spiffe://%s/" $core.trustDomain -}}
        {{- if or (not (hasPrefix $tdPrefix $cgwSid)) (contains "*" $cgwSid) (contains ".." $cgwSid) (contains "?" $cgwSid) (contains "#" $cgwSid) -}}
          {{- fail (printf "installation.core.adapters.credentialGateway.spiffeId %q must lie under %s" $cgwSid $tdPrefix) -}}
        {{- end -}}
        {{- $cgwPath := trimPrefix $tdPrefix $cgwSid -}}
        {{- if or (eq $cgwPath "") (hasPrefix "/" $cgwPath) (hasSuffix "/" $cgwPath) (contains "//" $cgwPath) (eq $cgwPath "stream") (hasPrefix "stream/" $cgwPath) (eq $cgwPath "adapter") (hasPrefix "adapter/" $cgwPath) (eq $cgwSid $core.kernelSpiffeId) (eq $cgwSid $core.controllerSpiffeId) -}}
          {{- fail (printf "installation.core.adapters.credentialGateway.spiffeId %q must have a non-empty path outside /stream, /adapter, kernelSpiffeId, and controllerSpiffeId" $cgwSid) -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
true
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "installation.adapterNodeSelectorCelCondition" -}}
{{- $selector := .Values.installation.core.adapters.nodeSelector -}}
{{- $mapExpr := "variables.nodeSelector" -}}
{{- $sortedKeys := keys $selector | sortAlpha -}}
{{- $clauses := list -}}
{{- range $k := $sortedKeys -}}
  {{- $v := index $selector $k -}}
  {{- $clauses = append $clauses (printf "(%s in %s && %s[%s] == %s)" ($k | toJson) $mapExpr $mapExpr ($k | toJson) ($v | toJson)) -}}
{{- end -}}
{{- join " && " $clauses -}}
{{- end -}}

{{/*
Feature: WS-UX-1
Fail-closed validators and helpers for optional `installation.connect` (SPEC.md §5.8).
Returns "false" with zero side effects when `installation.connect` is omitted.
*/}}
{{- define "installation.hasConnect" -}}
{{- $inst := .Values.installation -}}
{{- if not (hasKey $inst "connect") -}}
false
{{- else -}}
  {{- $conn := index $inst "connect" -}}
  {{- if or (not (kindIs "map" $conn)) (empty $conn) -}}
    {{- fail "installation.connect must be omitted or a non-empty mapping" -}}
  {{- end -}}
  {{- range $k, $_ := $conn -}}
    {{- if not (has $k (list "clientId" "hostname" "entryPort" "rightsFile" "identityGroupUrlTemplate" "components")) -}}
      {{- fail (printf "unexpected key %q in installation.connect" $k) -}}
    {{- end -}}
  {{- end -}}
  {{- $cid := $conn.clientId | default "" -}}
  {{- if or (not (kindIs "string" $cid)) (empty $cid) (gt (len $cid) 128) (not (regexMatch "^[A-Za-z0-9._:@/-]+$" $cid)) -}}
    {{- fail (printf "installation.connect.clientId must match ^[A-Za-z0-9._:@/-]{1,128}$, got %q" $cid) -}}
  {{- end -}}
  {{- if eq $cid ($inst.controller.identityClientId | default "") -}}
    {{- fail (printf "installation.connect.clientId (%q) must be distinct from installation.controller.identityClientId" $cid) -}}
  {{- end -}}
  {{- if and (eq (include "installation.hasCore" .) "true") (eq $cid ($inst.core.kernelAudience | default "")) -}}
    {{- fail (printf "installation.connect.clientId (%q) must be distinct from installation.core.kernelAudience (D19)" $cid) -}}
  {{- end -}}
  {{- if hasKey $conn "hostname" -}}
    {{- $h := index $conn "hostname" -}}
    {{- $domain := required "installation.entry.domain is required" $inst.entry.domain -}}
    {{- $suffix := printf ".%s" $domain -}}
    {{- if or (not (kindIs "string" $h)) (gt (len $h) 253) (not (hasSuffix $suffix $h)) -}}
      {{- fail (printf "installation.connect.hostname (%v) must be <dnsLabel>.%s" $h $domain) -}}
    {{- end -}}
    {{- $label := trimSuffix $suffix $h -}}
    {{- include "installation.validateDnsLabel" (dict "name" "installation.connect.hostname label" "value" $label) -}}
  {{- end -}}
  {{- if hasKey $conn "entryPort" -}}
    {{- $_ := include "installation.validatePort" (dict "name" "installation.connect.entryPort" "value" (index $conn "entryPort")) -}}
  {{- end -}}
  {{- if hasKey $conn "rightsFile" -}}
    {{- $rf := index $conn "rightsFile" -}}
    {{- if or (not (kindIs "string" $rf)) (not (regexMatch "^enterprise/[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\\.yaml$" $rf)) -}}
      {{- fail (printf "installation.connect.rightsFile must match enterprise/<enterprise>.yaml, got %v" $rf) -}}
    {{- end -}}
    {{- if ne (include "installation.hasCore" .) "true" -}}
      {{- fail "installation.connect.rightsFile referencing enterprise/ requires installation.core (standalone links directly to streams/<stream>.yaml)" -}}
    {{- end -}}
  {{- end -}}
  {{- if hasKey $conn "identityGroupUrlTemplate" -}}
    {{- $tpl := index $conn "identityGroupUrlTemplate" -}}
    {{- if or (not (kindIs "string" $tpl)) (lt (len $tpl) 9) (gt (len $tpl) 2048) (not (regexMatch "^https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?(?:/(?:[A-Za-z0-9._~:@!$&()*+,;=%/-]|\\{(?:factory|stream|role|group)\\})*)?(?:\\?(?:[A-Za-z0-9._~:@!$&()*+,;=%/?-]|\\{(?:factory|stream|role|group)\\})*)?(?:#(?:[A-Za-z0-9._~:@!$&()*+,;=%/?-]|\\{(?:factory|stream|role|group)\\})*)?$" $tpl)) -}}
      {{- fail (printf "installation.connect.identityGroupUrlTemplate must be a valid https:// URL template, got %v" $tpl) -}}
    {{- end -}}
    {{- $tplNoFrag := index (splitList "#" $tpl) 0 -}}
    {{- $tplNoQuery := index (splitList "?" $tplNoFrag) 0 -}}
    {{- $tplRest := trimPrefix "https://" $tplNoQuery -}}
    {{- $tplAuth := index (splitList "/" $tplRest) 0 -}}
    {{- $tplHost := index (splitList ":" $tplAuth) 0 -}}
    {{- if gt (len $tplHost) 253 -}}
      {{- fail (printf "installation.connect.identityGroupUrlTemplate host exceeds 253 characters: %q" $tplHost) -}}
    {{- end -}}
    {{- if regexMatch "^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$" $tplHost -}}
      {{- fail (printf "installation.connect.identityGroupUrlTemplate must use a DNS hostname rather than a raw IPv4 literal: %q" $tplHost) -}}
    {{- end -}}
    {{- $tplLowerPath := lower $tplNoQuery -}}
    {{- if or (contains "%2f" $tplLowerPath) (contains "%5c" $tplLowerPath) (contains "\\" $tplLowerPath) -}}
      {{- fail (printf "installation.connect.identityGroupUrlTemplate must not contain encoded slashes: %q" $tpl) -}}
    {{- end -}}
    {{- range $seg := (slice (splitList "/" $tplRest) 1) -}}
      {{- $normSeg := replace "%2e" "." (lower $seg) -}}
      {{- if or (eq $normSeg ".") (eq $normSeg "..") -}}
        {{- fail (printf "installation.connect.identityGroupUrlTemplate must not contain . or .. path traversal segments: %q" $tpl) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- if hasKey $conn "components" -}}
    {{- $comps := index $conn "components" -}}
    {{- if or (not (kindIs "slice" $comps)) (gt (len $comps) 16) -}}
      {{- fail "installation.connect.components must be a list of 0..=16 component objects" -}}
    {{- end -}}
    {{- $seenCompIds := dict -}}
    {{- range $idx, $comp := $comps -}}
      {{- if or (not (kindIs "map" $comp)) (empty $comp) -}}
        {{- fail (printf "installation.connect.components[%d] must be a non-empty object" $idx) -}}
      {{- end -}}
      {{- range $ck, $_ := $comp -}}
        {{- if not (has $ck (list "id" "label" "url" "description" "category")) -}}
          {{- fail (printf "unexpected key %q in installation.connect.components[%d]" $ck $idx) -}}
        {{- end -}}
      {{- end -}}
      {{- if not (hasKey $comp "id") -}}
        {{- fail (printf "installation.connect.components[%d].id is required" $idx) -}}
      {{- end -}}
      {{- $cidVal := index $comp "id" -}}
      {{- if or (not (kindIs "string" $cidVal)) (not (regexMatch "^[a-z](?:[a-z0-9-]{0,43}[a-z0-9])?$" $cidVal)) (eq (include "installation.hasForbiddenSecretMarker" $cidVal) "true") -}}
        {{- fail (printf "installation.connect.components[%d].id must be a 1..=45 char lowercase RFC 1035 label free of secret markers, got %v" $idx $cidVal) -}}
      {{- end -}}
      {{- if hasKey $seenCompIds $cidVal -}}
        {{- fail (printf "installation.connect.components[%d].id %q duplicates an earlier component" $idx $cidVal) -}}
      {{- end -}}
      {{- $_ := set $seenCompIds $cidVal true -}}
      {{- if not (hasKey $comp "label") -}}
        {{- fail (printf "installation.connect.components[%d].label is required" $idx) -}}
      {{- end -}}
      {{- $cLbl := index $comp "label" -}}
      {{- if or (not (kindIs "string" $cLbl)) (lt (len $cLbl) 1) (gt (len $cLbl) 64) (not (regexMatch "^[!-~](?:[ -~]{0,62}[!-~])?$" $cLbl)) (eq (include "installation.hasForbiddenSecretMarker" $cLbl) "true") -}}
        {{- fail (printf "installation.connect.components[%d].label must be 1..=64 trimmed printable ASCII chars free of secret markers, got %v" $idx $cLbl) -}}
      {{- end -}}
      {{- if not (hasKey $comp "url") -}}
        {{- fail (printf "installation.connect.components[%d].url is required" $idx) -}}
      {{- end -}}
      {{- $cUrl := index $comp "url" -}}
      {{- if or (not (kindIs "string" $cUrl)) (lt (len $cUrl) 9) (gt (len $cUrl) 2048) (not (regexMatch "^https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?(?:/[A-Za-z0-9._~:@!$&()*+,;=%/-]*)?$" $cUrl)) (eq (include "installation.hasForbiddenSecretMarker" $cUrl) "true") -}}
        {{- fail (printf "installation.connect.components[%d].url must be a valid multi-label DNS https:// URL free of secret markers, got %v" $idx $cUrl) -}}
      {{- end -}}
      {{- $cRest := trimPrefix "https://" $cUrl -}}
      {{- $cAuth := index (splitList "/" $cRest) 0 -}}
      {{- $cHost := index (splitList ":" $cAuth) 0 -}}
      {{- if gt (len $cHost) 253 -}}
        {{- fail (printf "installation.connect.components[%d].url host exceeds 253 characters: %q" $idx $cHost) -}}
      {{- end -}}
      {{- if hasSuffix ".localhost" $cHost -}}
        {{- fail (printf "installation.connect.components[%d].url must not target .localhost: %q" $idx $cHost) -}}
      {{- end -}}
      {{- $cLabels := splitList "." $cHost -}}
      {{- $cLast := index $cLabels (sub (len $cLabels) 1) -}}
      {{- if regexMatch "^(?:[0-9]+|0[xX][0-9a-fA-F]*)$" $cLast -}}
        {{- fail (printf "installation.connect.components[%d].url must use a DNS hostname rather than a numeric IPv4 literal or alias: %q" $idx $cHost) -}}
      {{- end -}}
      {{- if and (eq (len $cLabels) 2) (hasPrefix "stream-" (index $cLabels 1)) -}}
        {{- fail (printf "installation.connect.components[%d].url must not target a Stream namespace service: %q" $idx $cHost) -}}
      {{- end -}}
      {{- range $li, $lbl := $cLabels -}}
        {{- if hasPrefix "stream-" $lbl -}}
          {{- if lt (add $li 1) (len $cLabels) -}}
            {{- if eq (index $cLabels (add $li 1)) "svc" -}}
              {{- fail (printf "installation.connect.components[%d].url must not target a Stream namespace service: %q" $idx $cHost) -}}
            {{- end -}}
          {{- end -}}
        {{- end -}}
      {{- end -}}
      {{- $cLower := lower $cUrl -}}
      {{- if or (contains "%2f" $cLower) (contains "%5c" $cLower) (contains "\\" $cLower) -}}
        {{- fail (printf "installation.connect.components[%d].url must not contain encoded slashes: %q" $idx $cUrl) -}}
      {{- end -}}
      {{- range $seg := (slice (splitList "/" $cRest) 1) -}}
        {{- $normSeg := replace "%2e" "." (lower $seg) -}}
        {{- if or (eq $normSeg ".") (eq $normSeg "..") -}}
          {{- fail (printf "installation.connect.components[%d].url must not contain . or .. path traversal segments: %q" $idx $cUrl) -}}
        {{- end -}}
      {{- end -}}
      {{- if hasKey $comp "description" -}}
        {{- $cDesc := index $comp "description" -}}
        {{- if or (not (kindIs "string" $cDesc)) (lt (len $cDesc) 1) (gt (len $cDesc) 160) (not (regexMatch "^[!-~](?:[ -~]{0,158}[!-~])?$" $cDesc)) (eq (include "installation.hasForbiddenSecretMarker" $cDesc) "true") -}}
          {{- fail (printf "installation.connect.components[%d].description must be 1..=160 trimmed printable ASCII chars free of secret markers, got %v" $idx $cDesc) -}}
        {{- end -}}
      {{- end -}}
      {{- if hasKey $comp "category" -}}
        {{- $cCat := index $comp "category" -}}
        {{- if or (not (kindIs "string" $cCat)) (lt (len $cCat) 1) (gt (len $cCat) 32) (not (regexMatch "^[!-~](?:[ -~]{0,30}[!-~])?$" $cCat)) (eq (include "installation.hasForbiddenSecretMarker" $cCat) "true") -}}
          {{- fail (printf "installation.connect.components[%d].category must be 1..=32 trimmed printable ASCII chars free of secret markers, got %v" $idx $cCat) -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
true
{{- end -}}
{{- end -}}

{{- define "installation.hasForbiddenSecretMarker" -}}
{{- if regexMatch "(?i)(?:private key-----|client-key-data|client-certificate-data|client_secret|access_token|id_token|refresh_token|(?:^|\\s)token:)" . -}}
true
{{- else if regexMatch "eyJ[A-Za-z0-9_-]{5,}\\.eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{8,}" . -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{- define "installation.connectComponentsJson" -}}
{{- $inst := .Values.installation -}}
{{- $conn := $inst.connect | default dict -}}
{{- $comps := index $conn "components" | default list -}}
{{- $out := list -}}
{{- range $comp := $comps -}}
  {{- $entry := dict "id" (index $comp "id") "label" (index $comp "label") "url" (index $comp "url") -}}
  {{- if hasKey $comp "description" -}}
    {{- $_ := set $entry "description" (index $comp "description") -}}
  {{- end -}}
  {{- if hasKey $comp "category" -}}
    {{- $_ := set $entry "category" (index $comp "category") -}}
  {{- end -}}
  {{- $out = append $out $entry -}}
{{- end -}}
{{- toRawJson $out -}}
{{- end -}}

{{- define "installation.connectHostname" -}}
{{- $inst := .Values.installation -}}
{{- $conn := $inst.connect | default dict -}}
{{- if hasKey $conn "hostname" -}}
{{- index $conn "hostname" -}}
{{- else -}}
{{- printf "connect.%s" (required "installation.entry.domain is required" $inst.entry.domain) -}}
{{- end -}}
{{- end -}}

{{- define "installation.connectEntryPort" -}}
{{- $conn := .Values.installation.connect | default dict -}}
{{- if hasKey $conn "entryPort" -}}
{{- include "installation.validatePort" (dict "name" "installation.connect.entryPort" "value" (index $conn "entryPort")) -}}
{{- else -}}
443
{{- end -}}
{{- end -}}

{{- define "installation.connectControllerPort" -}}
{{- $connVals := .Values.connect | default dict -}}
{{- $rawPort := 8082 -}}
{{- if hasKey $connVals "controllerPort" -}}
  {{- $rawPort = index $connVals "controllerPort" -}}
{{- end -}}
{{- include "installation.validatePort" (dict "name" "connect.controllerPort" "value" $rawPort) -}}
{{- end -}}

{{- define "installation.connectProxyPort" -}}
{{- $connVals := .Values.connect | default dict -}}
{{- $rawPort := 4180 -}}
{{- if hasKey $connVals "proxyPort" -}}
  {{- $rawPort = index $connVals "proxyPort" -}}
{{- end -}}
{{- include "installation.validatePort" (dict "name" "connect.proxyPort" "value" $rawPort) -}}
{{- end -}}

{{- define "installation.connectProxyImage" -}}
{{- $connVals := .Values.connect | default dict -}}
{{- $proxyCfg := $connVals.proxy | default dict -}}
{{- include "installation.resolvePinnedImage" (dict "root" . "field" "connect.proxy.image" "img" ($proxyCfg.image | default dict) "defaultName" "oauth2-proxy/oauth2-proxy") -}}
{{- end -}}

{{- /*
Fail-closed validation for chart-level `connect.*` values when `installation.connect` is enabled.
Enforces closed keys, mutual distinctness across all four controller-pod ports (`webhook`, `probes`,
`connect.controllerPort`, `connect.proxyPort`), pinned proxy image & pull policy, bounded cookie
lifetime (`60s..=15m`), optional gateway sectionName, and distinct credentials Secret & keys.
*/ -}}
{{- define "installation.validateConnectChartValues" -}}
{{- $inst := .Values.installation -}}
{{- $ctrlVals := .Values.controller | default dict -}}
{{- $connVals := .Values.connect | default dict -}}
{{- if not (kindIs "map" $connVals) -}}
  {{- fail "connect must be a mapping" -}}
{{- end -}}
{{- range $ck, $_ := $connVals -}}
  {{- if not (has $ck (list "controllerPort" "proxyPort" "proxy" "credentialsSecret")) -}}
    {{- fail (printf "unexpected key %q in connect" $ck) -}}
  {{- end -}}
{{- end -}}
{{- $proxyCfg := $connVals.proxy | default dict -}}
{{- if not (kindIs "map" $proxyCfg) -}}
  {{- fail "connect.proxy must be a mapping" -}}
{{- end -}}
{{- range $pk, $_ := $proxyCfg -}}
  {{- if not (has $pk (list "image" "cookieExpire" "gatewaySectionName" "resources")) -}}
    {{- fail (printf "unexpected key %q in connect.proxy" $pk) -}}
  {{- end -}}
{{- end -}}
{{- $ctrlPorts := $ctrlVals.ports | default dict -}}
{{- $webhookPort := int (include "installation.validatePort" (dict "name" "controller.ports.webhook" "value" ($ctrlPorts.webhook | default 8080))) -}}
{{- $probesPort := int (include "installation.validatePort" (dict "name" "controller.ports.probes" "value" ($ctrlPorts.probes | default 8081))) -}}
{{- $connectPort := int (include "installation.connectControllerPort" .) -}}
{{- $proxyPort := int (include "installation.connectProxyPort" .) -}}
{{- if or (eq $connectPort $webhookPort) (eq $connectPort $probesPort) -}}
  {{- fail (printf "connect.controllerPort (%d) must be distinct from controller.ports.webhook (%d) and controller.ports.probes (%d)" $connectPort $webhookPort $probesPort) -}}
{{- end -}}
{{- if or (eq $proxyPort $webhookPort) (eq $proxyPort $probesPort) (eq $proxyPort $connectPort) -}}
  {{- fail (printf "connect.proxyPort (%d) must be distinct from controller.ports.webhook (%d), controller.ports.probes (%d), and connect.controllerPort (%d)" $proxyPort $webhookPort $probesPort $connectPort) -}}
{{- end -}}
{{- $_ := include "installation.connectProxyImage" . -}}
{{- $proxyImgCfg := $proxyCfg.image | default dict -}}
{{- $proxyPullPolicy := $proxyImgCfg.pullPolicy | default "IfNotPresent" -}}
{{- if not (has $proxyPullPolicy (list "IfNotPresent" "Always" "Never")) -}}
  {{- fail (printf "connect.proxy.image.pullPolicy must be IfNotPresent, Always, or Never; got %q" $proxyPullPolicy) -}}
{{- end -}}
{{- $cookieExpire := "15m" -}}
{{- if hasKey $proxyCfg "cookieExpire" -}}
  {{- $cookieExpire = index $proxyCfg "cookieExpire" -}}
{{- end -}}
{{- if or (not (kindIs "string" $cookieExpire)) (not (regexMatch "^[1-9][0-9]*[smh]$" $cookieExpire)) -}}
  {{- fail (printf "connect.proxy.cookieExpire must match ^[1-9][0-9]*[smh]$, got %v" $cookieExpire) -}}
{{- end -}}
{{- $ceLast := int (sub (len $cookieExpire) 1) -}}
{{- $ceUnit := substr $ceLast (len $cookieExpire) $cookieExpire -}}
{{- $ceNum := atoi (substr 0 $ceLast $cookieExpire) -}}
{{- $ceSecs := $ceNum -}}
{{- if eq $ceUnit "m" -}}{{- $ceSecs = mul $ceNum 60 -}}{{- else if eq $ceUnit "h" -}}{{- $ceSecs = mul $ceNum 3600 -}}{{- end -}}
{{- if or (lt (int64 $ceSecs) (int64 60)) (gt (int64 $ceSecs) (int64 900)) -}}
  {{- fail (printf "connect.proxy.cookieExpire must be between 60s (1m) and 15m (900s), got %q" $cookieExpire) -}}
{{- end -}}
{{- $gwSectionName := $proxyCfg.gatewaySectionName | default "" -}}
{{- if not (empty $gwSectionName) -}}
  {{- include "installation.validateDnsSubdomain" (dict "name" "connect.proxy.gatewaySectionName" "value" $gwSectionName) -}}
{{- end -}}
{{- $credCfg := $connVals.credentialsSecret | default dict -}}
{{- if not (kindIs "map" $credCfg) -}}
  {{- fail "connect.credentialsSecret must be a mapping" -}}
{{- end -}}
{{- range $ck, $_ := $credCfg -}}
  {{- if not (has $ck (list "name" "clientSecretKey" "cookieSecretKey")) -}}
    {{- fail (printf "unexpected key %q in connect.credentialsSecret" $ck) -}}
  {{- end -}}
{{- end -}}
{{- $credSecretName := "" -}}
{{- if hasKey $credCfg "name" -}}
  {{- $credSecretName = index $credCfg "name" -}}
{{- end -}}
{{- if or (not (kindIs "string" $credSecretName)) (empty $credSecretName) -}}
  {{- fail "connect.credentialsSecret.name is required when installation.connect is present" -}}
{{- end -}}
{{- include "installation.validateDnsSubdomain" (dict "name" "connect.credentialsSecret.name" "value" $credSecretName) -}}
{{- $webhookSecret := required "installation.controller.webhookSecretName is required" $inst.controller.webhookSecretName -}}
{{- if eq $credSecretName $webhookSecret -}}
  {{- fail (printf "connect.credentialsSecret.name (%q) must be distinct from installation.controller.webhookSecretName" $credSecretName) -}}
{{- end -}}
{{- $gitTokenSecretName := (($ctrlVals.gitTokenSecret | default dict).name | default "") -}}
{{- if and (not (empty $gitTokenSecretName)) (eq $credSecretName $gitTokenSecretName) -}}
  {{- fail (printf "connect.credentialsSecret.name (%q) must be distinct from controller.gitTokenSecret.name" $credSecretName) -}}
{{- end -}}
{{- $revTokenSecretName := (((($ctrlVals.forgejoRevocation | default dict).tokenSecret) | default dict).name | default "") -}}
{{- if and (not (empty $revTokenSecretName)) (eq $credSecretName $revTokenSecretName) -}}
  {{- fail (printf "connect.credentialsSecret.name (%q) must be distinct from controller.forgejoRevocation.tokenSecret.name" $credSecretName) -}}
{{- end -}}
{{- $clientSecretKey := "client-secret" -}}
{{- if hasKey $credCfg "clientSecretKey" -}}
  {{- $clientSecretKey = index $credCfg "clientSecretKey" -}}
{{- end -}}
{{- $cookieSecretKey := "cookie-secret" -}}
{{- if hasKey $credCfg "cookieSecretKey" -}}
  {{- $cookieSecretKey = index $credCfg "cookieSecretKey" -}}
{{- end -}}
{{- range $pair := list (dict "field" "clientSecretKey" "val" $clientSecretKey) (dict "field" "cookieSecretKey" "val" $cookieSecretKey) -}}
  {{- $kv := $pair.val -}}
  {{- if or (not (kindIs "string" $kv)) (empty $kv) (gt (len $kv) 253) (not (regexMatch "^[A-Za-z0-9._-]+$" $kv)) (contains ".." $kv) (eq $kv ".") -}}
    {{- fail (printf "connect.credentialsSecret.%s must be a valid Kubernetes Secret key, got %v" $pair.field $kv) -}}
  {{- end -}}
{{- end -}}
{{- if eq $clientSecretKey $cookieSecretKey -}}
  {{- fail "connect.credentialsSecret.clientSecretKey and cookieSecretKey must be distinct" -}}
{{- end -}}
{{- end -}}

{{- /*
shortcut: Helm deep-merges default entry.podSelector from values.yaml into -f overlays;
strip the untouched values.yaml placeholder key when a real overlay supplies another selector key.
*/ -}}
{{- define "installation.effectiveEntrySelectorYaml" -}}
{{- $entryNs := required "installation.entry.dataPlaneNamespace is required" .Values.installation.entry.dataPlaneNamespace -}}
{{- include "installation.validateDnsLabel" (dict "name" "installation.entry.dataPlaneNamespace" "value" $entryNs) -}}
{{- $rawSel := required "installation.entry.podSelector is required" .Values.installation.entry.podSelector -}}
{{- if not (kindIs "map" $rawSel) -}}
  {{- fail "installation.entry.podSelector must be a map" -}}
{{- end -}}
{{- $isPlaceholder := eq (include "installation.isDefaultPlaceholder" .) "true" -}}
{{- $stripDefault := and (not $isPlaceholder) (gt (len $rawSel) 1) -}}
{{- $effective := dict -}}
{{- range $k, $v := $rawSel -}}
  {{- if and $stripDefault (eq $k "gateway.networking.k8s.io/gateway-name") (eq (toString $v) "stream-api-gw") -}}
  {{- else -}}
    {{- include "installation.validateLabelEntry" (dict "field" "installation.entry.podSelector" "key" $k "value" $v) -}}
    {{- $_ := set $effective $k $v -}}
  {{- end -}}
{{- end -}}
{{- if eq (len $effective) 0 -}}
  {{- fail "installation.entry.podSelector must declare at least one label matcher" -}}
{{- end -}}
{{- range $idx, $k := (keys $effective | sortAlpha) -}}
{{- if $idx }}
{{ end -}}
{{ $k | quote }}: {{ index $effective $k | quote }}
{{- end -}}
{{- end -}}

{{/*
Feature: WS-COST-6
Fail-closed validators and helpers for optional `installation.budgets` (SPEC.md §§4.2, 5.6, 9.8).
Returns "false" with zero side effects when `installation.budgets` is omitted.
*/}}
{{- define "installation.hasBudgets" -}}
{{- $inst := .Values.installation -}}
{{- if not (hasKey $inst "budgets") -}}
false
{{- else -}}
  {{- $budgets := index $inst "budgets" -}}
  {{- if or (not (kindIs "map" $budgets)) (empty $budgets) -}}
    {{- fail "installation.budgets must be omitted or a non-empty mapping" -}}
  {{- end -}}
  {{- range $k, $_ := $budgets -}}
    {{- if not (has $k (list "required" "spendConfigMap")) -}}
      {{- fail (printf "unexpected key %q in installation.budgets" $k) -}}
    {{- end -}}
  {{- end -}}
  {{- if not (hasKey $budgets "required") -}}
    {{- fail "installation.budgets.required is required when installation.budgets is present" -}}
  {{- end -}}
  {{- $req := index $budgets "required" -}}
  {{- if not (kindIs "bool" $req) -}}
    {{- fail (printf "installation.budgets.required must be a boolean, got %v (%T)" $req $req) -}}
  {{- end -}}
  {{- if hasKey $budgets "spendConfigMap" -}}
    {{- $scm := index $budgets "spendConfigMap" -}}
    {{- if not (kindIs "map" $scm) -}}
      {{- fail "installation.budgets.spendConfigMap must be a mapping when present" -}}
    {{- end -}}
    {{- range $sk, $_ := $scm -}}
      {{- if and (ne $sk "namespace") (ne $sk "name") -}}
        {{- fail (printf "unexpected key %q in installation.budgets.spendConfigMap" $sk) -}}
      {{- end -}}
    {{- end -}}
    {{- if hasKey $scm "namespace" -}}
      {{- $scmNs := index $scm "namespace" -}}
      {{- include "installation.validateDnsLabel" (dict "name" "installation.budgets.spendConfigMap.namespace" "value" $scmNs) -}}
      {{- if or (hasPrefix "stream-" $scmNs) (hasPrefix "adapter-" $scmNs) -}}
        {{- fail (printf "installation.budgets.spendConfigMap.namespace %q must not use reserved stream-* or adapter-* prefix" $scmNs) -}}
      {{- end -}}
    {{- end -}}
    {{- if hasKey $scm "name" -}}
      {{- $scmName := index $scm "name" -}}
      {{- include "installation.validateDnsSubdomain" (dict "name" "installation.budgets.spendConfigMap.name" "value" $scmName) -}}
    {{- end -}}
  {{- end -}}
true
{{- end -}}
{{- end -}}

{{- define "installation.budgetSpendConfigMapNamespace" -}}
{{- $budgets := .Values.installation.budgets | default dict -}}
{{- $scm := $budgets.spendConfigMap | default dict -}}
{{- if hasKey $scm "namespace" -}}
{{- index $scm "namespace" -}}
{{- else -}}
kosten
{{- end -}}
{{- end -}}

{{- define "installation.budgetSpendConfigMapName" -}}
{{- $budgets := .Values.installation.budgets | default dict -}}
{{- $scm := $budgets.spendConfigMap | default dict -}}
{{- if hasKey $scm "name" -}}
{{- index $scm "name" -}}
{{- else -}}
workspace-epic-spend
{{- end -}}
{{- end -}}

{{/*
Feature: WS-ENT-3
Fail-closed helper for optional `installation.core.schedulers[]` (SPEC.md section 8.6).
Returns "false" with zero drift when omitted or empty.
*/}}
{{- define "installation.schedulersApplicationSetName" -}}
workspace-schedulers
{{- end -}}

{{- define "installation.schedulerNodeSelectorCelCondition" -}}
{{- $inst := .Values.installation -}}
{{- $selector := $inst.core.schedulerRuntime.nodeSelector -}}
{{- $mapExpr := "variables.nodeSelector" -}}
{{- $sortedKeys := keys $selector | sortAlpha -}}
{{- $clauses := list -}}
{{- range $k := $sortedKeys -}}
  {{- $v := index $selector $k -}}
  {{- $clauses = append $clauses (printf "(%s in %s && %s[%s] == %s)" ($k | toJson) $mapExpr $mapExpr ($k | toJson) ($v | toJson)) -}}
{{- end -}}
{{- $labelPrefix := toString $inst.labelPrefix -}}
{{- $poolKey := printf "%s/pool" $labelPrefix -}}
{{- $placeholderPrefix := "workspace.example.invalid/" -}}
{{- $rawSharedNs := $inst.pools.shared.nodeSelector -}}
{{- $stripShared := or (ne $labelPrefix "workspace.example.invalid") (gt (len $rawSharedNs) 1) -}}
{{- $sharedNs := dict -}}
{{- range $k, $v := $rawSharedNs -}}
  {{- if not (and $stripShared (hasPrefix $placeholderPrefix $k)) -}}
    {{- $_ := set $sharedNs $k $v -}}
  {{- end -}}
{{- end -}}
{{- $rawCpNs := $inst.pools.controlPlane.nodeSelector -}}
{{- $stripCp := or (ne $labelPrefix "workspace.example.invalid") (gt (len $rawCpNs) 1) -}}
{{- $cpNs := dict -}}
{{- range $k, $v := $rawCpNs -}}
  {{- if not (and $stripCp (hasPrefix $placeholderPrefix $k)) -}}
    {{- $_ := set $cpNs $k $v -}}
  {{- end -}}
{{- end -}}
{{- $antiChecks := list -}}
{{- $hasPoolDoesNotExist := false -}}
{{- if not (hasKey $selector $poolKey) -}}
  {{- $antiChecks = append $antiChecks (printf "t.matchExpressions.exists(e, e.key == %s && e.operator == \"DoesNotExist\")" ($poolKey | toJson)) -}}
  {{- $hasPoolDoesNotExist = true -}}
{{- end -}}
{{- $notInMap := dict -}}
{{- range $poolNs := (list $sharedNs $cpNs) -}}
  {{- $alreadyExcluded := false -}}
  {{- range $k, $v := $poolNs -}}
    {{- if and (hasKey $selector $k) (ne (toString (index $selector $k)) (toString $v)) -}}
      {{- $alreadyExcluded = true -}}
    {{- end -}}
    {{- if and $hasPoolDoesNotExist (eq $k $poolKey) -}}
      {{- $alreadyExcluded = true -}}
    {{- end -}}
  {{- end -}}
  {{- if not $alreadyExcluded -}}
    {{- $pKeys := keys $poolNs | sortAlpha -}}
    {{- $picked := false -}}
    {{- range $k := $pKeys -}}
      {{- if and (not $picked) (not (hasKey $selector $k)) -}}
        {{- $cur := index $notInMap $k | default list -}}
        {{- $cur = append $cur (toString (index $poolNs $k)) | uniq | sortAlpha -}}
        {{- $_ := set $notInMap $k $cur -}}
        {{- $picked = true -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- range $k := keys $notInMap | sortAlpha -}}
  {{- $vals := index $notInMap $k -}}
  {{- $valChecks := list -}}
  {{- range $v := $vals -}}
    {{- $valChecks = append $valChecks (printf "(%s in e.values)" ($v | toJson)) -}}
  {{- end -}}
  {{- $antiChecks = append $antiChecks (printf "t.matchExpressions.exists(e, e.key == %s && e.operator == \"NotIn\" && has(e.values) && %s)" ($k | toJson) (join " && " $valChecks)) -}}
{{- end -}}
{{- if gt (len $antiChecks) 0 -}}
  {{- $clauses = append $clauses (printf "(has(object.spec.affinity) && has(object.spec.affinity.nodeAffinity) && has(object.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution) && has(object.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms) && size(object.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms) > 0 && object.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms.all(t, has(t.matchExpressions) && %s))" (join " && " $antiChecks)) -}}
{{- end -}}
{{- join " && " $clauses -}}
{{- end -}}

{{- define "installation.hasSchedulerRuntime" -}}
{{- if ne (include "installation.hasCore" .) "true" -}}
false
{{- else -}}
  {{- $core := .Values.installation.core -}}
  {{- if not (hasKey $core "schedulerRuntime") -}}
false
  {{- else -}}
    {{- $rt := index $core "schedulerRuntime" -}}
    {{- if or (not (kindIs "map" $rt)) (empty $rt) -}}
      {{- fail "installation.core.schedulerRuntime must be a non-empty mapping when present (SPEC.md section 8.6)" -}}
    {{- end -}}
    {{- $regOci := include "installation.registryOciBase" . -}}
    {{- $regHostPath := include "installation.registryHostAndPath" . -}}
    {{- $zeroDigest := "@sha256:0000000000000000000000000000000000000000000000000000000000000000" -}}
    {{- $sChart := required "installation.core.schedulerRuntime.schedulerChart is required" $rt.schedulerChart -}}
    {{- if or (not (kindIs "string" $sChart)) (not (regexMatch "^oci://.+:[^:/]+@sha256:[0-9a-f]{64}$" $sChart)) (hasSuffix $zeroDigest $sChart) (contains "*" $sChart) -}}
      {{- fail (printf "installation.core.schedulerRuntime.schedulerChart must be a digest-pinned oci:// ref with non-zero sha256, got %q" $sChart) -}}
    {{- end -}}
    {{- $sChartRepo := regexReplaceAll ":[^:/]+@sha256:[0-9a-f]{64}$" $sChart "" -}}
    {{- if not (hasPrefix (printf "%s/" $regOci) $sChartRepo) -}}
      {{- fail (printf "installation.core.schedulerRuntime.schedulerChart (%q) must lie under installation.registry.url (%q)" $sChartRepo $regOci) -}}
    {{- end -}}
    {{- $sHelper := required "installation.core.schedulerRuntime.spiffeHelperImage is required" $rt.spiffeHelperImage -}}
    {{- if or (not (kindIs "string" $sHelper)) (not (regexMatch "^.*@sha256:[0-9a-f]{64}$" $sHelper)) (hasSuffix $zeroDigest $sHelper) (not (hasPrefix (printf "%s/" $regHostPath) $sHelper)) -}}
      {{- fail (printf "installation.core.schedulerRuntime.spiffeHelperImage (%q) must be digest-pinned under installation.registry.url (%q)" $sHelper $regHostPath) -}}
    {{- end -}}
    {{- $sPsa := required "installation.core.schedulerRuntime.podSecurityVersion is required" $rt.podSecurityVersion -}}
    {{- if or (not (kindIs "string" $sPsa)) (not (regexMatch "^v1\\.(29|[3-9][0-9])$" $sPsa)) -}}
      {{- fail (printf "installation.core.schedulerRuntime.podSecurityVersion must match ^v1\\.(29|[3-9][0-9])$, got %q" $sPsa) -}}
    {{- end -}}
    {{- $sNs := required "installation.core.schedulerRuntime.nodeSelector is required" $rt.nodeSelector -}}
    {{- if or (not (kindIs "map" $sNs)) (eq (len $sNs) 0) -}}
      {{- fail "installation.core.schedulerRuntime.nodeSelector must be a non-empty label map" -}}
    {{- end -}}
    {{- $labelPrefix := toString .Values.installation.labelPrefix -}}
    {{- $placeholderPrefix := "workspace.example.invalid/" -}}
    {{- $rawSharedNs := .Values.installation.pools.shared.nodeSelector -}}
    {{- $stripShared := or (ne $labelPrefix "workspace.example.invalid") (gt (len $rawSharedNs) 1) -}}
    {{- $sharedNs := dict -}}
    {{- range $k, $v := $rawSharedNs -}}
      {{- if not (and $stripShared (hasPrefix $placeholderPrefix $k)) -}}
        {{- $_ := set $sharedNs $k $v -}}
      {{- end -}}
    {{- end -}}
    {{- $rawCpNs := .Values.installation.pools.controlPlane.nodeSelector -}}
    {{- $stripCp := or (ne $labelPrefix "workspace.example.invalid") (gt (len $rawCpNs) 1) -}}
    {{- $cpNs := dict -}}
    {{- range $k, $v := $rawCpNs -}}
      {{- if not (and $stripCp (hasPrefix $placeholderPrefix $k)) -}}
        {{- $_ := set $cpNs $k $v -}}
      {{- end -}}
    {{- end -}}
    {{- $sharedSubS := true -}}
    {{- range $k, $v := $sharedNs -}}
      {{- if not (and (hasKey $sNs $k) (eq (toString (index $sNs $k)) (toString $v))) -}}
        {{- $sharedSubS = false -}}
      {{- end -}}
    {{- end -}}
    {{- $sSubShared := true -}}
    {{- range $k, $v := $sNs -}}
      {{- if not (and (hasKey $sharedNs $k) (eq (toString (index $sharedNs $k)) (toString $v))) -}}
        {{- $sSubShared = false -}}
      {{- end -}}
    {{- end -}}
    {{- if or $sharedSubS $sSubShared -}}
      {{- fail "installation.core.schedulerRuntime.nodeSelector must be disjoint from installation.pools.shared.nodeSelector (neither equal, subset, nor superset; SPEC.md section 8.6)" -}}
    {{- end -}}
    {{- $cpSubS := true -}}
    {{- range $k, $v := $cpNs -}}
      {{- if not (and (hasKey $sNs $k) (eq (toString (index $sNs $k)) (toString $v))) -}}
        {{- $cpSubS = false -}}
      {{- end -}}
    {{- end -}}
    {{- $sSubCp := true -}}
    {{- range $k, $v := $sNs -}}
      {{- if not (and (hasKey $cpNs $k) (eq (toString (index $cpNs $k)) (toString $v))) -}}
        {{- $sSubCp = false -}}
      {{- end -}}
    {{- end -}}
    {{- if or $cpSubS $sSubCp -}}
      {{- fail "installation.core.schedulerRuntime.nodeSelector must be disjoint from installation.pools.controlPlane.nodeSelector (neither equal, subset, nor superset; SPEC.md section 8.6)" -}}
    {{- end -}}
    {{- $schedPoolKey := printf "%s/pool" $labelPrefix -}}
    {{- if hasKey $sNs $schedPoolKey -}}
      {{- $sPoolVal := toString (index $sNs $schedPoolKey) -}}
      {{- if and (hasKey $sharedNs $schedPoolKey) (eq (toString (index $sharedNs $schedPoolKey)) $sPoolVal) -}}
        {{- fail (printf "installation.core.schedulerRuntime.nodeSelector[%q] must not equal installation.pools.shared.nodeSelector value (SPEC.md section 8.6)" $schedPoolKey) -}}
      {{- end -}}
      {{- if and (hasKey $cpNs $schedPoolKey) (eq (toString (index $cpNs $schedPoolKey)) $sPoolVal) -}}
        {{- fail (printf "installation.core.schedulerRuntime.nodeSelector[%q] must not equal installation.pools.controlPlane.nodeSelector value (SPEC.md section 8.6)" $schedPoolKey) -}}
      {{- end -}}
    {{- end -}}
true
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "installation.hasSchedulers" -}}
{{- if ne (include "installation.hasCore" .) "true" -}}
false
{{- else -}}
  {{- $core := .Values.installation.core -}}
  {{- if not (hasKey $core "schedulers") -}}
false
  {{- else -}}
    {{- $scheds := index $core "schedulers" -}}
    {{- if not (kindIs "slice" $scheds) -}}
      {{- fail "installation.core.schedulers must be a list when present" -}}
    {{- end -}}
    {{- if eq (len $scheds) 0 -}}
false
    {{- else -}}
      {{- if ne (include "installation.hasSchedulerRuntime" .) "true" -}}
        {{- fail "installation.core.schedulerRuntime is required when installation.core.schedulers is non-empty (SPEC.md section 8.6)" -}}
      {{- end -}}
      {{- $declaredAdapters := dict -}}
      {{- if and (hasKey $core "adapters") (kindIs "map" (index $core "adapters")) (hasKey (index $core "adapters") "declared") (kindIs "slice" (index (index $core "adapters") "declared")) -}}
        {{- range $da := (index (index $core "adapters") "declared") -}}
          {{- if and (kindIs "map" $da) (hasKey $da "name") (hasKey $da "port") -}}
            {{- $_ := set $declaredAdapters (toString $da.name) (int64 $da.port) -}}
          {{- end -}}
        {{- end -}}
      {{- end -}}
      {{- $seen := dict -}}
      {{- range $idx, $sc := $scheds -}}
        {{- if not (kindIs "map" $sc) -}}
          {{- fail (printf "installation.core.schedulers[%d] must be a mapping" $idx) -}}
        {{- end -}}
        {{- $sname := required (printf "installation.core.schedulers[%d].name is required" $idx) $sc.name -}}
        {{- if or (not (kindIs "string" $sname)) (not (regexMatch "^[a-z]([a-z0-9-]{0,43}[a-z0-9])?$" $sname)) -}}
          {{- fail (printf "installation.core.schedulers[%d].name must be a 1..=45 char RFC 1035 label, got %q" $idx $sname) -}}
        {{- end -}}
        {{- if hasKey $seen $sname -}}
          {{- fail (printf "installation.core.schedulers contains duplicate name %q" $sname) -}}
        {{- end -}}
        {{- $_ := set $seen $sname true -}}
        {{- $lc := toString ($sc.lifecycle | default "active") -}}
        {{- if not (has $lc (list "active" "disabled")) -}}
          {{- fail (printf "installation.core.schedulers[%d].lifecycle must be active or disabled, got %q" $idx $lc) -}}
        {{- end -}}
        {{- if hasKey $sc "readBindings" -}}
          {{- $rbs := index $sc "readBindings" -}}
          {{- if or (not (kindIs "slice" $rbs)) (gt (len $rbs) 16) -}}
            {{- fail (printf "installation.core.schedulers[%d].readBindings must be a list of 0..=16 DNS labels" $idx) -}}
          {{- end -}}
          {{- $seenRb := dict -}}
          {{- range $rbIdx, $rb := $rbs -}}
            {{- if or (not (kindIs "string" $rb)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $rb)) -}}
              {{- fail (printf "installation.core.schedulers[%d].readBindings[%d] must be a valid DNS label, got %v" $idx $rbIdx $rb) -}}
            {{- end -}}
            {{- if hasKey $seenRb $rb -}}
              {{- fail (printf "installation.core.schedulers[%d].readBindings contains duplicate entry %q" $idx $rb) -}}
            {{- end -}}
            {{- $_ := set $seenRb $rb true -}}
          {{- end -}}
        {{- end -}}
        {{- if hasKey $sc "projectCapabilities" -}}
          {{- $pcs := index $sc "projectCapabilities" -}}
          {{- if or (not (kindIs "slice" $pcs)) (gt (len $pcs) 16) -}}
            {{- fail (printf "installation.core.schedulers[%d].projectCapabilities must be a list of 0..=16 DNS labels" $idx) -}}
          {{- end -}}
          {{- $seenPc := dict -}}
          {{- range $pcIdx, $pc := $pcs -}}
            {{- if or (not (kindIs "string" $pc)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $pc)) -}}
              {{- fail (printf "installation.core.schedulers[%d].projectCapabilities[%d] must be a valid DNS label, got %v" $idx $pcIdx $pc) -}}
            {{- end -}}
            {{- if hasKey $seenPc $pc -}}
              {{- fail (printf "installation.core.schedulers[%d].projectCapabilities contains duplicate entry %q" $idx $pc) -}}
            {{- end -}}
            {{- $_ := set $seenPc $pc true -}}
          {{- end -}}
        {{- end -}}
        {{- if hasKey $sc "viewObjectTypes" -}}
          {{- $vots := index $sc "viewObjectTypes" -}}
          {{- if or (not (kindIs "slice" $vots)) (gt (len $vots) 16) -}}
            {{- fail (printf "installation.core.schedulers[%d].viewObjectTypes must be a list of 0..=16 domain object types" $idx) -}}
          {{- end -}}
          {{- $seenVot := dict -}}
          {{- range $vIdx, $ot := $vots -}}
            {{- if or (not (kindIs "string" $ot)) (lt (len $ot) 3) (gt (len $ot) 96) (not (regexMatch "^[A-Za-z][A-Za-z0-9_-]*:[A-Za-z][A-Za-z0-9_-]*$" $ot)) -}}
              {{- fail (printf "installation.core.schedulers[%d].viewObjectTypes[%d] must match ^[A-Za-z][A-Za-z0-9_-]*:[A-Za-z][A-Za-z0-9_-]*$ (3..=96 chars), got %v" $idx $vIdx $ot) -}}
            {{- end -}}
            {{- if hasKey $seenVot $ot -}}
              {{- fail (printf "installation.core.schedulers[%d].viewObjectTypes contains duplicate entry %q" $idx $ot) -}}
            {{- end -}}
            {{- $_ := set $seenVot $ot true -}}
          {{- end -}}
        {{- end -}}
        {{- $ads := required (printf "installation.core.schedulers[%d].adapters is required" $idx) $sc.adapters -}}
        {{- if or (not (kindIs "slice" $ads)) (eq (len $ads) 0) -}}
          {{- fail (printf "installation.core.schedulers[%d].adapters must be a non-empty list" $idx) -}}
        {{- end -}}
        {{- range $aIdx, $ad := $ads -}}
          {{- $an := toString (required (printf "installation.core.schedulers[%d].adapters[%d].name is required" $idx $aIdx) $ad.name) -}}
          {{- $ap := int64 (include "installation.validatePort" (dict "name" (printf "installation.core.schedulers[%d].adapters[%d].port" $idx $aIdx) "value" $ad.port)) -}}
          {{- if not (hasKey $declaredAdapters $an) -}}
            {{- fail (printf "installation.core.schedulers[%d].adapters[%d] targets undeclared adapter %q not in installation.core.adapters.declared (SPEC.md section 8.6)" $idx $aIdx $an) -}}
          {{- end -}}
          {{- if ne (int64 (index $declaredAdapters $an)) $ap -}}
            {{- fail (printf "installation.core.schedulers[%d].adapters[%d] port %d mismatches declared port %d for adapter %q" $idx $aIdx $ap (int64 (index $declaredAdapters $an)) $an) -}}
          {{- end -}}
        {{- end -}}
      {{- end -}}
true
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{/*
Feature: WS-ENT-4
Fail-closed helpers for optional `installation.core.gateway.internalGatewayName` (SPEC.md section 8.7).
Returns "false" with zero drift when omitted.
*/}}
{{- define "installation.hasInternalGateway" -}}
{{- if ne (include "installation.hasCore" .) "true" -}}
false
{{- else -}}
  {{- $gw := .Values.installation.core.gateway -}}
  {{- if and (kindIs "map" $gw) (hasKey $gw "internalAccessLogCollector") -}}
    {{- $rawUrl := index $gw "internalAccessLogCollector" -}}
    {{- if or (not (kindIs "string" $rawUrl)) (gt (len $rawUrl) 2048) (not (regexMatch "^https?://[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*(:([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?(/[A-Za-z0-9._~:@!$&'()*+,;=%/-]*)?$" $rawUrl)) -}}
      {{- fail (printf "installation.core.gateway.internalAccessLogCollector must be a valid http:// or https:// URL (<= 2048 chars, port in 1..65535), got %v" $rawUrl) -}}
    {{- end -}}
  {{- end -}}
  {{- if or (not (kindIs "map" $gw)) (not (hasKey $gw "internalGatewayName")) (empty (index $gw "internalGatewayName")) -}}
false
  {{- else -}}
    {{- $igw := toString (index $gw "internalGatewayName") -}}
    {{- include "installation.validateRfc1035Label" (dict "name" "installation.core.gateway.internalGatewayName" "value" $igw) -}}
    {{- if eq $igw (toString ($gw.gatewayName | default "")) -}}
      {{- fail "installation.core.gateway.internalGatewayName must be distinct from installation.core.gateway.gatewayName" -}}
    {{- end -}}
    {{- if hasKey $gw "internalPort" -}}
      {{- $_ := include "installation.validatePort" (dict "name" "installation.core.gateway.internalPort" "value" (index $gw "internalPort")) -}}
    {{- end -}}
    {{- if hasKey $gw "internalMaxRequestBytes" -}}
      {{- $rawMax := index $gw "internalMaxRequestBytes" -}}
      {{- if or (kindIs "invalid" $rawMax) (kindIs "bool" $rawMax) (kindIs "string" $rawMax) (kindIs "map" $rawMax) (kindIs "slice" $rawMax) -}}
        {{- fail (printf "installation.core.gateway.internalMaxRequestBytes must be an integer in 1..=8388608, got %v" $rawMax) -}}
      {{- end -}}
      {{- $maxBytes := int64 $rawMax -}}
      {{- if or (ne (float64 $maxBytes) (float64 $rawMax)) (lt $maxBytes 1) (gt $maxBytes 8388608) -}}
        {{- fail (printf "installation.core.gateway.internalMaxRequestBytes must be in 1..=8388608 (<= 8 MiB), got %v" $rawMax) -}}
      {{- end -}}
    {{- end -}}
true
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "installation.internalGatewayMaxRequestBytes" -}}
{{- $gw := .Values.installation.core.gateway | default dict -}}
{{- if hasKey $gw "internalMaxRequestBytes" -}}
{{- printf "%d" (int64 (index $gw "internalMaxRequestBytes")) -}}
{{- else -}}
8388608
{{- end -}}
{{- end -}}

{{- define "installation.internalGatewayAccessLogOrigin" -}}
{{- $gw := .Values.installation.core.gateway | default dict -}}
{{- if and (hasKey $gw "internalAccessLogCollector") (not (empty (index $gw "internalAccessLogCollector"))) -}}
{{- $raw := toString (index $gw "internalAccessLogCollector") -}}
{{- regexReplaceAll "^(https?://[^/?#]+).*$" $raw "$1" -}}
{{- end -}}
{{- end -}}

{{- define "installation.internalGatewayAccessLogPath" -}}
{{- $gw := .Values.installation.core.gateway | default dict -}}
{{- if and (hasKey $gw "internalAccessLogCollector") (not (empty (index $gw "internalAccessLogCollector"))) -}}
{{- $raw := toString (index $gw "internalAccessLogCollector") -}}
{{- $origin := regexReplaceAll "^(https?://[^/?#]+).*$" $raw "$1" -}}
{{- $tail := trimPrefix $origin $raw -}}
{{- if not (empty $tail) -}}
{{- $tail -}}
{{- else -}}
/v1/logs
{{- end -}}
{{- else -}}
/v1/logs
{{- end -}}
{{- end -}}

{{- /*
Validates optional installation.core.hostServices[] fail-closed (SPEC.md sections 4.2, 5.2, 5.7, 7.1).
No-op with zero drift when installation.core is absent or core.hostServices is omitted/empty.
*/ -}}
{{- define "installation.validateHostServices" -}}
{{- if eq (include "installation.hasCore" .) "true" -}}
  {{- $inst := .Values.installation -}}
  {{- $core := index $inst "core" -}}
  {{- if hasKey $core "hostServices" -}}
    {{- $raw := index $core "hostServices" -}}
    {{- if or (kindIs "invalid" $raw) (not (kindIs "slice" $raw)) -}}
      {{- fail "installation.core.hostServices must be a list when present" -}}
    {{- end -}}
    {{- if gt (len $raw) 16 -}}
      {{- fail (printf "installation.core.hostServices must contain at most 16 entries, got %d" (len $raw)) -}}
    {{- end -}}
    {{- $kernelAud := toString (index $core "kernelAudience") -}}
    {{- $ctrlId := toString (required "installation.controller.identityClientId is required" $inst.controller.identityClientId) -}}
    {{- $ctrlNs := toString (required "installation.controller.namespace is required" $inst.controller.namespace) -}}
    {{- $delNs := toString (required "installation.delivery.namespace is required" $inst.delivery.namespace) -}}
    {{- $forbiddenNs := list "default" $ctrlNs $delNs (toString $inst.entry.dataPlaneNamespace) (toString $inst.host.dns.namespace) (include "installation.serviceNamespace" (dict "name" "installation.core.kernel.service" "value" $core.kernel.service)) (include "installation.serviceNamespace" (dict "name" "installation.core.gateway.service" "value" $core.gateway.service)) (include "installation.serviceNamespace" (dict "name" "installation.core.telemetry.service" "value" $core.telemetry.service)) (index (splitList "/" (toString $core.spiffeTrustBundleConfigMap)) 0) -}}
    {{- if contains "/" (toString $inst.entry.gateway) -}}
      {{- $forbiddenNs = append $forbiddenNs (index (splitList "/" (toString $inst.entry.gateway)) 0) -}}
    {{- end -}}
    {{- if eq (include "installation.effectiveIdentityMode" .) "service" -}}
      {{- $forbiddenNs = append $forbiddenNs (include "installation.serviceNamespace" (dict "name" "installation.identity.service" "value" $inst.identity.service)) -}}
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
    {{- if and (hasKey $inst "entry") (kindIs "map" (index $inst "entry")) (hasKey (index $inst "entry") "appDomain") (not (kindIs "invalid" (index (index $inst "entry") "appDomain"))) -}}
      {{- $appDomain = toString (index (index $inst "entry") "appDomain") -}}
    {{- end -}}
    {{- $seenAliases := dict -}}
    {{- $seenAudiences := dict -}}
    {{- range $idx, $item := $raw -}}
      {{- if not (kindIs "map" $item) -}}
        {{- fail (printf "installation.core.hostServices[%d] must be a mapping" $idx) -}}
      {{- end -}}
      {{- range $k, $_ := $item -}}
        {{- if not (has $k (list "alias" "service" "port" "podLabels" "streams" "workloadNamespace" "audience")) -}}
          {{- fail (printf "unexpected key installation.core.hostServices[%d].%s" $idx $k) -}}
        {{- end -}}
      {{- end -}}
      {{- if not (hasKey $item "alias") -}}
        {{- fail (printf "installation.core.hostServices[%d].alias is required" $idx) -}}
      {{- end -}}
      {{- $alias := index $item "alias" -}}
      {{- if or (not (kindIs "string" $alias)) (not (regexMatch "^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$" $alias)) -}}
        {{- fail (printf "installation.core.hostServices[%d].alias must match ^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$, got %v" $idx $alias) -}}
      {{- end -}}
      {{- if has $alias (list "gateway" "telemetry" "kernel") -}}
        {{- fail (printf "installation.core.hostServices[%d].alias %q collides with reserved workspace alias" $idx $alias) -}}
      {{- end -}}
      {{- if hasKey $seenAliases $alias -}}
        {{- fail (printf "installation.core.hostServices contains duplicate alias %q" $alias) -}}
      {{- end -}}
      {{- $_ := set $seenAliases $alias true -}}
      {{- if not (hasKey $item "service") -}}
        {{- fail (printf "installation.core.hostServices[%d].service is required" $idx) -}}
      {{- end -}}
      {{- $svc := index $item "service" -}}
      {{- if or (not (kindIs "string" $svc)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $svc)) -}}
        {{- fail (printf "installation.core.hostServices[%d].service must be <namespace>/<serviceName> (RFC 1035 service name), got %v" $idx $svc) -}}
      {{- end -}}
      {{- $svcNs := index (splitList "/" $svc) 0 -}}
      {{- if or (has $svcNs $forbiddenNs) (hasPrefix "kube-" $svcNs) (hasPrefix "stream-" $svcNs) (hasPrefix "adapter-" $svcNs) (hasPrefix "scheduler-" $svcNs) -}}
        {{- fail (printf "installation.core.hostServices[%d].service %q targets a reserved or installation-protected host namespace" $idx $svc) -}}
      {{- end -}}
      {{- if not (hasKey $item "port") -}}
        {{- fail (printf "installation.core.hostServices[%d].port is required" $idx) -}}
      {{- end -}}
      {{- $_ := include "installation.validatePort" (dict "name" (printf "installation.core.hostServices[%d].port" $idx) "value" (index $item "port")) -}}
      {{- if not (hasKey $item "podLabels") -}}
        {{- fail (printf "installation.core.hostServices[%d].podLabels is required" $idx) -}}
      {{- end -}}
      {{- $podLabels := index $item "podLabels" -}}
      {{- if or (not (kindIs "map" $podLabels)) (eq (len $podLabels) 0) -}}
        {{- fail (printf "installation.core.hostServices[%d].podLabels must be a non-empty label map" $idx) -}}
      {{- end -}}
      {{- range $lk, $lv := $podLabels -}}
        {{- if or (gt (len $lk) 317) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $lk)) -}}
          {{- fail (printf "installation.core.hostServices[%d].podLabels contains invalid key %q" $idx $lk) -}}
        {{- end -}}
        {{- $lkParts := splitList "/" $lk -}}
        {{- if and (eq (len $lkParts) 2) (gt (len (index $lkParts 0)) 253) -}}
          {{- fail (printf "installation.core.hostServices[%d].podLabels key %q prefix exceeds 253 characters" $idx $lk) -}}
        {{- end -}}
        {{- if or (not (kindIs "string" $lv)) (gt (len $lv) 63) (not (regexMatch "^([A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?$" $lv)) -}}
          {{- fail (printf "installation.core.hostServices[%d].podLabels[%q] contains invalid label value %v" $idx $lk $lv) -}}
        {{- end -}}
      {{- end -}}
      {{- if hasKey $item "streams" -}}
        {{- $streams := index $item "streams" -}}
        {{- if or (not (kindIs "slice" $streams)) (eq (len $streams) 0) (gt (len $streams) 64) -}}
          {{- fail (printf "installation.core.hostServices[%d].streams must contain 1..=64 unique Stream names" $idx) -}}
        {{- end -}}
        {{- $seenStreams := dict -}}
        {{- range $sIdx, $sn := $streams -}}
          {{- if or (not (kindIs "string" $sn)) (not (regexMatch "^[a-z]([a-z0-9-]{0,33}[a-z0-9])?$" $sn)) -}}
            {{- fail (printf "installation.core.hostServices[%d].streams[%d] must be a valid Stream name, got %v" $idx $sIdx $sn) -}}
          {{- end -}}
          {{- if hasKey $seenStreams $sn -}}
            {{- fail (printf "installation.core.hostServices[%d].streams contains duplicate entry %q" $idx $sn) -}}
          {{- end -}}
          {{- $_ := set $seenStreams $sn true -}}
        {{- end -}}
      {{- end -}}
      {{- if hasKey $item "workloadNamespace" -}}
        {{- $wlNs := index $item "workloadNamespace" -}}
        {{- if or (not (kindIs "string" $wlNs)) (eq $wlNs "kube-system") (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $wlNs)) -}}
          {{- fail (printf "installation.core.hostServices[%d].workloadNamespace must be a valid DNS-1123 label outside kube-system, got %v" $idx $wlNs) -}}
        {{- end -}}
      {{- end -}}
      {{- if hasKey $item "audience" -}}
        {{- $aud := index $item "audience" -}}
        {{- if or (not (kindIs "string" $aud)) (lt (len $aud) 1) (gt (len $aud) 256) (not (regexMatch "^[!-~]{1,256}$" $aud)) -}}
          {{- fail (printf "installation.core.hostServices[%d].audience must be 1..=256 visible ASCII chars, got %v" $idx $aud) -}}
        {{- end -}}
        {{- if or (hasPrefix "stream-" $aud) (has $aud (list "forgejo" "account" "account-console" "admin-cli" "broker" "realm-management" "security-admin-console")) (eq $aud $kernelAud) (eq $aud $ctrlId) (and (not (empty $connectId)) (eq $aud $connectId)) -}}
          {{- fail (printf "installation.core.hostServices[%d].audience %q violates D19 audience isolation" $idx $aud) -}}
        {{- end -}}
        {{- if not (empty $appDomain) -}}
          {{- $escDom := regexReplaceAll "\\." $appDomain "\\." -}}
          {{- $mcpPat := printf "^(?i)https://[a-z]([a-z0-9-]{0,33}[a-z0-9])?-mcp\\.%s/mcp$" $escDom -}}
          {{- $mcpPortPat := "" -}}
          {{- if and (gt $appEntryPort 0) (ne $appEntryPort 443) -}}
            {{- $mcpPortPat = printf "^(?i)https://[a-z]([a-z0-9-]{0,33}[a-z0-9])?-mcp\\.%s:%d/mcp$" $escDom $appEntryPort -}}
          {{- end -}}
          {{- if or (regexMatch $mcpPat $aud) (and (not (empty $mcpPortPat)) (regexMatch $mcpPortPat $aud)) -}}
            {{- fail (printf "installation.core.hostServices[%d].audience %q must not match a derived Stream MCP resource URI" $idx $aud) -}}
          {{- end -}}
        {{- end -}}
        {{- if hasKey $seenAudiences $aud -}}
          {{- fail (printf "installation.core.hostServices contains duplicate audience %q" $aud) -}}
        {{- end -}}
        {{- $_ := set $seenAudiences $aud true -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- /*
Emits canonical JSON array of {alias, audience, streams?, workloadNamespace?} for
core.hostServices[] entries that declare an audience, or empty string when none exist (zero drift
on controller-deployment.yaml).
*/ -}}
{{- define "installation.hostServiceAudiencesJson" -}}
{{- $_ := include "installation.validateHostServices" . -}}
{{- if eq (include "installation.hasCore" .) "true" -}}
  {{- $core := index .Values.installation "core" -}}
  {{- if hasKey $core "hostServices" -}}
    {{- $rulesByAlias := dict -}}
    {{- range $item := index $core "hostServices" -}}
      {{- if hasKey $item "audience" -}}
        {{- $entry := dict "alias" (index $item "alias") "audience" (index $item "audience") -}}
        {{- if hasKey $item "streams" -}}
          {{- $_ := set $entry "streams" (index $item "streams") -}}
        {{- end -}}
        {{- if hasKey $item "workloadNamespace" -}}
          {{- $_ := set $entry "workloadNamespace" (index $item "workloadNamespace") -}}
        {{- end -}}
        {{- $_ := set $rulesByAlias (index $item "alias") $entry -}}
      {{- end -}}
    {{- end -}}
    {{- if gt (len $rulesByAlias) 0 -}}
      {{- $out := list -}}
      {{- range $k := keys $rulesByAlias | sortAlpha -}}
        {{- $out = append $out (index $rulesByAlias $k) -}}
      {{- end -}}
      {{- $out | toRawJson -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

