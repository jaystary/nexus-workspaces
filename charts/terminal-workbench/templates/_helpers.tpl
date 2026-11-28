{{- /* Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173) */ -}}
{{- /* Fail-closed validation helpers and canonical label/image templates for charts/terminal-workbench. */ -}}

{{- define "terminal-workbench.validate" -}}
{{- if .Values.devLogin -}}
{{- fail "devLogin: true is strictly forbidden in cluster Helm deployments (WS-UX-3b)" -}}
{{- end -}}
{{- $factory := trim (toString (.Values.factoryName | default "")) -}}
{{- if eq $factory "" -}}
{{- fail "factoryName is required for exact Stream group matching (H1)" -}}
{{- end -}}
{{- $stream := trim (toString (.Values.streamName | default "")) -}}
{{- if eq $stream "" -}}
{{- fail "streamName is required for exact Stream group matching (H1)" -}}
{{- end -}}
{{- $scheme := trim (toString (.Values.groupScheme | default "")) -}}
{{- if not (and (contains "{factory}" $scheme) (contains "{stream}" $scheme) (contains "{role}" $scheme)) -}}
{{- fail (printf "groupScheme %q must contain {factory}, {stream}, and {role} placeholders (H1)" $scheme) -}}
{{- end -}}
{{- $t := required "terminal configuration block is required" .Values.terminal -}}
{{- $ns := toString (required "terminal.namespace is required" $t.namespace) -}}
{{- if not (regexMatch "^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $ns) -}}
{{- fail (printf "terminal.namespace %q must be a valid RFC 1035 DNS label" $ns) -}}
{{- end -}}
{{- if eq $ns "kube-system" -}}
{{- fail "terminal.namespace must not be kube-system" -}}
{{- end -}}
{{- $svc := toString (required "terminal.service is required" $t.service) -}}
{{- if not (regexMatch "^[a-z]([a-z0-9-]{0,57}[a-z0-9])?$" $svc) -}}
{{- fail (printf "terminal.service %q must be an RFC 1035 label of 1..=59 characters" $svc) -}}
{{- end -}}
{{- if eq $svc "mcp-ingress" -}}
{{- fail "terminal.service \"mcp-ingress\" is reserved" -}}
{{- end -}}
{{- $port := int $t.port -}}
{{- if or (lt $port 1) (gt $port 65535) -}}
{{- fail (printf "terminal.port must be in 1..65535, got %d" $port) -}}
{{- end -}}
{{- $agentPort := int ($t.agentPort | default 7682) -}}
{{- if or (lt $agentPort 1) (gt $agentPort 65535) (eq $agentPort $port) -}}
{{- fail (printf "terminal.agentPort must be in 1..65535 and distinct from terminal.port (%d), got %d" $port $agentPort) -}}
{{- end -}}
{{- $path := toString (required "terminal.path is required" $t.path) -}}
{{- if or (gt (len $path) 256) (not (regexMatch "^/([A-Za-z0-9_~-][A-Za-z0-9._~-]*/)*$" $path)) -}}
{{- fail (printf "terminal.path %q must be <= 256 chars, start and end with /, and contain URL-safe segments" $path) -}}
{{- end -}}
{{- if hasPrefix "/oauth2/" $path -}}
{{- fail (printf "terminal.path %q must not be under /oauth2/" $path) -}}
{{- end -}}
{{- $roles := $t.roles | default list -}}
{{- if or (eq (len $roles) 0) (gt (len $roles) 32) -}}
{{- fail (printf "terminal.roles must contain 1..32 authorized Stream roles, got %d" (len $roles)) -}}
{{- end -}}
{{- $maxUser := int $t.maxSessionsPerUser -}}
{{- $maxTotal := int $t.maxTotalSessions -}}
{{- $warm := int $t.warmPoolSize -}}
{{- $idle := int $t.idleTimeoutMinutes -}}
{{- $maxWsLife := int ($t.maxWsLifetimeSeconds | default 900) -}}
{{- if or (lt $maxUser 1) (gt $maxUser 8) -}}
{{- fail (printf "terminal.maxSessionsPerUser must be in 1..8, got %d" $maxUser) -}}
{{- end -}}
{{- if or (lt $maxTotal 1) (gt $maxTotal 64) (lt $maxTotal $maxUser) -}}
{{- fail (printf "terminal.maxTotalSessions must be in maxSessionsPerUser (%d)..64, got %d" $maxUser $maxTotal) -}}
{{- end -}}
{{- if or (lt $warm 0) (gt $warm 8) (gt $warm $maxTotal) -}}
{{- fail (printf "terminal.warmPoolSize must be in 0..min(8, maxTotalSessions=%d), got %d" $maxTotal $warm) -}}
{{- end -}}
{{- if or (lt $idle 5) (gt $idle 1440) -}}
{{- fail (printf "terminal.idleTimeoutMinutes must be in 5..1440, got %d" $idle) -}}
{{- end -}}
{{- if or (lt $maxWsLife 60) (gt $maxWsLife 900) -}}
{{- fail (printf "terminal.maxWsLifetimeSeconds must be in 60..900 (matching apps-login 15m cookie), got %d" $maxWsLife) -}}
{{- end -}}
{{- $brokerReplicas := int (ternary 1 .Values.broker.replicas (kindIs "invalid" .Values.broker.replicas)) -}}
{{- if ne $brokerReplicas 1 -}}
{{- fail (printf "broker.replicas must be 1 (single active warm-pool & token state owner, H4), got %d" $brokerReplicas) -}}
{{- end -}}
{{- $poolMode := toString (.Values.warmPool.mode | default "broker-managed") -}}
{{- if ne $poolMode "broker-managed" -}}
{{- fail (printf "warmPool.mode must be \"broker-managed\" (ReplicaSet warm pools are forbidden, C2), got %q" $poolMode) -}}
{{- end -}}
{{- $task := toString (.Values.taskLabel | default "") -}}
{{- if ne $task "" -}}
{{- if eq $task "betrieb" -}}
{{- fail "taskLabel must not be \"betrieb\" (reserved for layer-owned control-plane pods under A5)" -}}
{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$" $task) -}}
{{- fail (printf "taskLabel %q must match A5 task label regex" $task) -}}
{{- end -}}
{{- end -}}
{{- $brokerGrace := int (ternary 30 .Values.broker.terminationGracePeriodSeconds (kindIs "invalid" .Values.broker.terminationGracePeriodSeconds)) -}}
{{- $sessGrace := int (ternary 15 .Values.sessionPod.terminationGracePeriodSeconds (kindIs "invalid" .Values.sessionPod.terminationGracePeriodSeconds)) -}}
{{- if or (lt $brokerGrace 0) (gt $brokerGrace 30) -}}
{{- fail (printf "broker.terminationGracePeriodSeconds must be in 0..30 (A7), got %d" $brokerGrace) -}}
{{- end -}}
{{- if or (lt $sessGrace 0) (gt $sessGrace 30) -}}
{{- fail (printf "sessionPod.terminationGracePeriodSeconds must be in 0..30 (A7), got %d" $sessGrace) -}}
{{- end -}}
{{- $sessDeadline := int (.Values.sessionPod.activeDeadlineSeconds | default 28800) -}}
{{- if or (lt $sessDeadline 300) (gt $sessDeadline 86400) -}}
{{- fail (printf "sessionPod.activeDeadlineSeconds must be in 300..86400 (H4), got %d" $sessDeadline) -}}
{{- end -}}
{{- $img := include "terminal-workbench.imageRef" . -}}
{{- if not (regexMatch "@sha256:[0-9a-f]{64}$" $img) -}}
{{- fail (printf "rendered image ref %q must carry an immutable @sha256:<64-hex> digest" $img) -}}
{{- end -}}
{{- if hasSuffix "@sha256:0000000000000000000000000000000000000000000000000000000000000000" $img -}}
{{- fail "image.digest must not be an all-zero placeholder digest" -}}
{{- end -}}
{{- /* H2: Reject the vanilla upstream python:3.14.10-alpine3.24 base digest (lacks /opt/terminal-workbench/). */ -}}
{{- if hasSuffix "@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67" $img -}}
{{- fail "image.digest must reference the built Terminal Workbench OCI image, not the vanilla python base digest (H2)" -}}
{{- end -}}
{{- /* Optional Hybrid Desktop runtime validation (WS-UX-4c, #184; inactive when desktop.enabled is false). */ -}}
{{- $desktop := .Values.desktop | default dict -}}
{{- if eq ($desktop.enabled | default false) true -}}
{{- $dpath := toString ($desktop.path | default "/desktop/") -}}
{{- if or (gt (len $dpath) 256) (eq $dpath "/") (not (regexMatch "^/([A-Za-z0-9_~-][A-Za-z0-9._~-]*/)+$" $dpath)) -}}
{{- fail (printf "desktop.path %q must be a non-root URL-safe path <= 256 chars starting and ending with /" $dpath) -}}
{{- end -}}
{{- if hasPrefix "/oauth2/" $dpath -}}
{{- fail (printf "desktop.path %q must not be under /oauth2/" $dpath) -}}
{{- end -}}
{{- if or (eq $dpath $path) (and (ne $path "/") (or (hasPrefix $path $dpath) (hasPrefix $dpath $path))) -}}
{{- fail (printf "desktop.path %q must not equal or overlap terminal.path %q" $dpath $path) -}}
{{- end -}}
{{- $storageMode := toString ($desktop.storageMode | default "ephemeral") -}}
{{- if not (or (eq $storageMode "ephemeral") (eq $storageMode "browser-cache")) -}}
{{- fail (printf "desktop.storageMode must be \"ephemeral\" or \"browser-cache\", got %q" $storageMode) -}}
{{- end -}}
{{- $routingJudge := toString ($desktop.routingJudge | default "table-only") -}}
{{- if not (or (eq $routingJudge "table-only") (eq $routingJudge "gateway-systemone")) -}}
{{- fail (printf "desktop.routingJudge must be \"table-only\" or \"gateway-systemone\", got %q" $routingJudge) -}}
{{- end -}}
{{- $workDir := trimSuffix "/" (toString ($desktop.workDir | default "/work")) -}}
{{- if or (eq $workDir "") (not (hasPrefix "/" $workDir)) (contains ".." $workDir) (eq $workDir "/tmp") (eq $workDir "/home/nonroot") (eq $workDir "/var/run/nexus-agent") -}}
{{- fail (printf "desktop.workDir %q must be a non-root absolute path distinct from /tmp, /home/nonroot, and /var/run/nexus-agent" ($desktop.workDir | default "")) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "terminal-workbench.imageRef" -}}
{{- $reg := trimSuffix "/" (toString (required "registry is required" .Values.registry)) -}}
{{- $repo := trimPrefix "/" (toString (required "image.repository is required" .Values.image.repository)) -}}
{{- $tag := toString (.Values.image.tag | default "") -}}
{{- $digest := trim (toString (.Values.image.digest | default "")) -}}
{{- if eq $digest "" -}}
{{- fail "image.digest is required (supply built Terminal Workbench OCI @sha256 digest via -f or --set)" -}}
{{- end -}}
{{- if not (hasPrefix "sha256:" $digest) -}}
{{- $digest = printf "sha256:%s" $digest -}}
{{- end -}}
{{- if ne $tag "" -}}
{{- printf "%s/%s:%s@%s" $reg $repo $tag $digest -}}
{{- else -}}
{{- printf "%s/%s@%s" $reg $repo $digest -}}
{{- end -}}
{{- end -}}

{{- define "terminal-workbench.namespace" -}}
{{- .Values.terminal.namespace | toString -}}
{{- end -}}

{{- define "terminal-workbench.commonLabels" -}}
app.kubernetes.io/part-of: terminal-workbench
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- end -}}
