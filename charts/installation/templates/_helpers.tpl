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
{{- if hasPrefix (printf "%sstream/" $prefix) $cid -}}
  {{- fail (printf "installation.core.controllerSpiffeId %q must not use reserved /stream/ path" $cid) -}}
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
{{- if or (not (hasPrefix $prefix $kid)) (contains "*" $kid) (contains ".." $kid) (contains "?" $kid) (contains "#" $kid) -}}
  {{- fail (printf "installation.core.kernelSpiffeId %q must lie under %s with no wildcards or '..'" $kid $prefix) -}}
{{- end -}}
{{- if hasPrefix (printf "%sstream/" $prefix) $kid -}}
  {{- fail (printf "installation.core.kernelSpiffeId %q must not use reserved /stream/ path" $kid) -}}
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
