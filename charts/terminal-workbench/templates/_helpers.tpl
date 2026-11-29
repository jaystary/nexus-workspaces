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
{{- $connectUrl := trim (toString (.Values.connectUrl | default "")) -}}
{{- if ne $connectUrl "" -}}
{{- if or (gt (len $connectUrl) 512) (not (regexMatch "^https://[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$" $connectUrl)) -}}
{{- fail (printf "connectUrl %q must be a safe https:// URL with RFC 1123 host labels and no credentials, query, fragment, or whitespace" $connectUrl) -}}
{{- end -}}
{{- $cuNoScheme := trimPrefix "https://" $connectUrl -}}
{{- $cuAuthority := (splitList "/" $cuNoScheme) | first -}}
{{- $cuPath := trimPrefix $cuAuthority $cuNoScheme -}}
{{- if or (contains "/../" (printf "%s/" $cuPath)) (eq $cuPath "/..") -}}
{{- fail (printf "connectUrl %q path must not contain '..' segments" $connectUrl) -}}
{{- end -}}
{{- $cuHostOnly := first (splitList ":" $cuAuthority) -}}
{{- if gt (len $cuHostOnly) 253 -}}
{{- fail (printf "connectUrl %q host exceeds 253 characters" $connectUrl) -}}
{{- end -}}
{{- if contains ":" $cuAuthority -}}
{{- $cuPort := int ((splitList ":" $cuAuthority) | last) -}}
{{- if or (lt $cuPort 1) (gt $cuPort 65535) -}}
{{- fail (printf "connectUrl %q port must be in 1..65535" $connectUrl) -}}
{{- end -}}
{{- end -}}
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
{{- /* H2: Reject vanilla upstream python base digests (3.15.2-alpine3.24 and prior 3.14.10-alpine3.24; lack /opt/terminal-workbench/). */ -}}
{{- if or (hasSuffix "@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd" $img) (hasSuffix "@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67" $img) -}}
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
{{- if or (not (regexMatch "^/work(/[a-z0-9][a-z0-9._-]*)*$" $workDir)) (contains ".." $workDir) -}}
{{- fail (printf "desktop.workDir %q must match ^/work(/[a-z0-9][a-z0-9._-]*)*$ without '..' segments" ($desktop.workDir | default "")) -}}
{{- end -}}
{{- /* WS-UX-4d (#185): codexMode, fail-closed confidential RAM-only storage guard, workVolume PVC bounds, sidecar SPIFFE gateway & Git host. */ -}}
{{- $codexMode := toString ($desktop.codexMode | default "pod") -}}
{{- if not (or (eq $codexMode "pod") (eq $codexMode "tab")) -}}
{{- fail (printf "desktop.codexMode must be \"pod\" or \"tab\", got %q" $codexMode) -}}
{{- end -}}
{{- $dataClasses := $desktop.dataClasses | default (list "public" "normal" "confidential") -}}
{{- if eq (len $dataClasses) 0 -}}
{{- fail "desktop.dataClasses must be a non-empty ordered list" -}}
{{- end -}}
{{- $seenDc := dict -}}
{{- range $dc := $dataClasses -}}
{{- $dcStr := trim (toString $dc) -}}
{{- if eq $dcStr "" -}}
{{- fail "desktop.dataClasses entries must be non-empty strings" -}}
{{- end -}}
{{- if hasKey $seenDc $dcStr -}}
{{- fail (printf "duplicate entry %q in desktop.dataClasses" $dcStr) -}}
{{- end -}}
{{- $_ := set $seenDc $dcStr true -}}
{{- end -}}
{{- $rawDataClass := trim (toString ($desktop.dataClass | default "")) -}}
{{- if eq $rawDataClass "" -}}
{{- if eq $storageMode "browser-cache" -}}
{{- fail "desktop.dataClass must be explicitly declared when desktop.storageMode is \"browser-cache\" (R1-M4)" -}}
{{- end -}}
{{- $rawDataClass = trim (toString (last $dataClasses)) -}}
{{- end -}}
{{- $clearance := "" -}}
{{- if hasKey $desktop "hostedModelClearance" -}}
{{- if not (kindIs "invalid" $desktop.hostedModelClearance) -}}
{{- $clearance = trim (toString $desktop.hostedModelClearance) -}}
{{- end -}}
{{- end -}}
{{- $streamIdx := -1 -}}
{{- $clearIdx := -1 -}}
{{- range $idx, $dc := $dataClasses -}}
{{- $dcStr := trim (toString $dc) -}}
{{- if eq $dcStr $rawDataClass -}}{{- $streamIdx = $idx -}}{{- end -}}
{{- if and (ne $clearance "") (eq $dcStr $clearance) -}}{{- $clearIdx = $idx -}}{{- end -}}
{{- end -}}
{{- if lt $streamIdx 0 -}}
{{- fail (printf "desktop.dataClass %q is not listed in desktop.dataClasses" $rawDataClass) -}}
{{- end -}}
{{- if and (ne $clearance "") (lt $clearIdx 0) -}}
{{- fail (printf "desktop.hostedModelClearance %q is not listed in desktop.dataClasses" $clearance) -}}
{{- end -}}
{{- if eq $storageMode "browser-cache" -}}
{{- if ne $clearance "" -}}
{{- if gt $streamIdx $clearIdx -}}
{{- fail (printf "desktop.storageMode \"browser-cache\" is forbidden fail-closed for elevated dataClass %q above hostedModelClearance %q (RAM-only \"ephemeral\" required)" $rawDataClass $clearance) -}}
{{- end -}}
{{- else -}}
{{- if not (or (eq $rawDataClass "public") (eq $rawDataClass "normal")) -}}
{{- fail (printf "desktop.storageMode \"browser-cache\" is forbidden fail-closed in standalone mode for dataClass %q (RAM-only \"ephemeral\" required)" $rawDataClass) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $wv := $desktop.workVolume | default dict -}}
{{- $wvMode := toString ($wv.mode | default "ephemeral") -}}
{{- $wvSize := trim (toString ($wv.size | default "")) -}}
{{- if not (or (eq $wvMode "ephemeral") (eq $wvMode "persistent-per-user")) -}}
{{- fail (printf "desktop.workVolume.mode must be \"ephemeral\" or \"persistent-per-user\", got %q" $wvMode) -}}
{{- end -}}
{{- if and (eq $wvMode "ephemeral") (ne $wvSize "") -}}
{{- fail "desktop.workVolume.size must be empty/omitted when desktop.workVolume.mode is \"ephemeral\"" -}}
{{- end -}}
{{- if eq $wvMode "persistent-per-user" -}}
{{- if gt $warm 0 -}}
{{- fail (printf "terminal.warmPoolSize must be 0 when desktop.workVolume.mode is \"persistent-per-user\" (R1-M3), got %d" $warm) -}}
{{- end -}}
{{- if gt $maxUser 1 -}}
{{- fail (printf "terminal.maxSessionsPerUser must be 1 when desktop.workVolume.mode is \"persistent-per-user\" (RWO single-attach, R1-M3), got %d" $maxUser) -}}
{{- end -}}
{{- if eq $wvSize "" -}}
{{- fail "desktop.workVolume.size (1Gi..100Gi) is required when desktop.workVolume.mode is \"persistent-per-user\"" -}}
{{- end -}}
{{- if regexMatch "^[1-9][0-9]*Gi$" $wvSize -}}
{{- $giVal := int (trimSuffix "Gi" $wvSize) -}}
{{- if or (lt $giVal 1) (gt $giVal 100) -}}
{{- fail (printf "desktop.workVolume.size %q must be bounded within 1Gi..100Gi" $wvSize) -}}
{{- end -}}
{{- else if regexMatch "^[1-9][0-9]*Mi$" $wvSize -}}
{{- $miVal := int (trimSuffix "Mi" $wvSize) -}}
{{- if or (lt $miVal 1024) (gt $miVal 102400) -}}
{{- fail (printf "desktop.workVolume.size %q must be bounded within 1Gi..100Gi" $wvSize) -}}
{{- end -}}
{{- else -}}
{{- fail (printf "desktop.workVolume.size %q must be a valid Mi/Gi quantity bounded within 1Gi..100Gi" $wvSize) -}}
{{- end -}}
{{- end -}}
{{- $gw := $desktop.gateway | default dict -}}
{{- if eq ($gw.enabled | default false) true -}}
{{- $gwUrl := trim (toString ($gw.url | default "")) -}}
{{- if not (regexMatch "^https://[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*(:[0-9]{1,5})?$" $gwUrl) -}}
{{- fail (printf "desktop.gateway.url %q must be an origin-only https://<host>[:<port>] URL (no path/userinfo/query)" $gwUrl) -}}
{{- end -}}
{{- $gwHostPort := trimPrefix "https://" $gwUrl -}}
{{- if contains ":" $gwHostPort -}}
{{- $gwUrlPort := int (last (splitList ":" $gwHostPort)) -}}
{{- if or (lt $gwUrlPort 1) (gt $gwUrlPort 65535) -}}
{{- fail (printf "desktop.gateway.url %q port must be in 1..65535" $gwUrl) -}}
{{- end -}}
{{- end -}}
{{- $gwPort := int ($gw.loopbackPort | default 18080) -}}
{{- if or (lt $gwPort 1) (gt $gwPort 65535) (eq $gwPort $port) (eq $gwPort $agentPort) -}}
{{- fail (printf "desktop.gateway.loopbackPort must be 1..65535 and distinct from terminal ports, got %d" $gwPort) -}}
{{- end -}}
{{- $gwCtrlPort := int ($gw.controlPort | default 18081) -}}
{{- if or (lt $gwCtrlPort 1) (gt $gwCtrlPort 65535) (eq $gwCtrlPort $port) (eq $gwCtrlPort $agentPort) (eq $gwCtrlPort $gwPort) -}}
{{- fail (printf "desktop.gateway.controlPort must be 1..65535 and distinct from terminal/loopback ports, got %d" $gwCtrlPort) -}}
{{- end -}}
{{- $spiffeImg := trim (toString ($gw.spiffeHelperImage | default "")) -}}
{{- if or (eq $spiffeImg "") (not (regexMatch "@sha256:[0-9a-f]{64}$" $spiffeImg)) (hasSuffix "@sha256:0000000000000000000000000000000000000000000000000000000000000000" $spiffeImg) -}}
{{- fail (printf "desktop.gateway.spiffeHelperImage %q must carry a non-zero @sha256 digest pin when desktop.gateway.enabled is true" $spiffeImg) -}}
{{- end -}}
{{- $spiffeDir := trimSuffix "/" (toString ($gw.spiffeMountPath | default "/var/run/spiffe")) -}}
{{- if or (eq $spiffeDir "") (not (hasPrefix "/" $spiffeDir)) (contains ".." $spiffeDir) (eq $spiffeDir "/tmp") (eq $spiffeDir "/home/nonroot") (eq $spiffeDir "/var/run/nexus-agent") (eq $spiffeDir "/var/run/nexus-gateway") (eq $spiffeDir "/var/run/nexus-actor-key") (eq $spiffeDir "/spiffe-workload-api") (eq $spiffeDir "/etc/spiffe-helper") (eq $spiffeDir $workDir) -}}
{{- fail (printf "desktop.gateway.spiffeMountPath %q must be a non-root absolute path distinct from fixed pod mounts" ($gw.spiffeMountPath | default "")) -}}
{{- end -}}
{{- $td := trim (toString ($gw.trustDomain | default "")) -}}
{{- if eq $td "" -}}
{{- fail "desktop.gateway.trustDomain is required when desktop.gateway.enabled is true" -}}
{{- end -}}
{{- $expSpiffe := trim (toString ($gw.expectedSpiffeId | default "")) -}}
{{- if and (ne $expSpiffe "") (not (hasPrefix "spiffe://" $expSpiffe)) -}}
{{- fail (printf "desktop.gateway.expectedSpiffeId %q must start with spiffe://" $expSpiffe) -}}
{{- end -}}
{{- $actorKeySecret := trim (toString ($gw.delegatedActorKeySecret | default "")) -}}
{{- if or (eq $actorKeySecret "") (gt (len $actorKeySecret) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$" $actorKeySecret)) -}}
{{- fail (printf "desktop.gateway.delegatedActorKeySecret %q is required and must be a valid RFC 1123 DNS subdomain Secret name when desktop.gateway.enabled is true (R2-M1)" $actorKeySecret) -}}
{{- end -}}
{{- $actorAlg := trim (toString ($gw.delegatedActorAlg | default "auto")) -}}
{{- if not (or (eq $actorAlg "auto") (eq $actorAlg "EdDSA") (eq $actorAlg "HS256")) -}}
{{- fail (printf "desktop.gateway.delegatedActorAlg must be \"auto\", \"EdDSA\", or \"HS256\", got %q" $actorAlg) -}}
{{- end -}}
{{- $gwEgressNs := trim (toString ($gw.egressNamespace | default "")) -}}
{{- if and (ne $gwEgressNs "") (not (regexMatch "^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $gwEgressNs)) -}}
{{- fail (printf "desktop.gateway.egressNamespace %q must be a valid RFC 1035 DNS label" $gwEgressNs) -}}
{{- end -}}
{{- range $cidr := ($gw.egressCidrs | default list) -}}
{{- $cStr := trim (toString $cidr) -}}
{{- $cParts := splitList "/" $cStr -}}
{{- if or (ne (len $cParts) 2) (not (regexMatch "^[0-9a-fA-F:.]+$" (index $cParts 0))) (not (regexMatch "^(0|[1-9][0-9]*)$" (index $cParts 1))) -}}
{{- fail (printf "desktop.gateway.egressCidrs entry %q must be a valid CIDR (L1)" $cStr) -}}
{{- end -}}
{{- $cIp := index $cParts 0 -}}
{{- $cPfx := int (index $cParts 1) -}}
{{- if or (and (contains ":" $cIp) (contains "." $cIp)) (regexMatch "(?i)^(:|0+:)+ffff:" $cIp) -}}
{{- fail (printf "desktop.gateway.egressCidrs entry %q must not use IPv4-mapped IPv6 CIDR notation (L1-a)" $cStr) -}}
{{- end -}}
{{- if contains ":" $cIp -}}
{{- if or (lt $cPfx 16) (gt $cPfx 128) -}}
{{- fail (printf "desktop.gateway.egressCidrs IPv6 entry %q prefix must be in 16..128 (broad/wildcard CIDRs forbidden, L1)" $cStr) -}}
{{- end -}}
{{- else -}}
{{- if or (lt $cPfx 8) (gt $cPfx 32) -}}
{{- fail (printf "desktop.gateway.egressCidrs IPv4 entry %q prefix must be in 8..32 (broad/wildcard CIDRs forbidden, L1)" $cStr) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $git := $desktop.git | default dict -}}
{{- $gitHost := trim (toString ($git.allowedHost | default "")) -}}
{{- if ne $gitHost "" -}}
{{- if or (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+(:[0-9]{1,5})?$" $gitHost)) (regexMatch "^[0-9]+(\\.[0-9]+){3}(:[0-9]+)?$" $gitHost) -}}
{{- fail (printf "desktop.git.allowedHost %q must be a valid DNS host[:port] (no scheme, wildcard, or raw IP)" $gitHost) -}}
{{- end -}}
{{- $gitHostOnly := first (splitList ":" $gitHost) -}}
{{- if or (eq $gitHostOnly "localhost") (hasSuffix ".localhost" $gitHostOnly) -}}
{{- fail (printf "desktop.git.allowedHost %q must not target localhost" $gitHost) -}}
{{- end -}}
{{- if contains ":" $gitHost -}}
{{- $gitPort := int (last (splitList ":" $gitHost)) -}}
{{- if or (lt $gitPort 1) (gt $gitPort 65535) -}}
{{- fail (printf "desktop.git.allowedHost %q port must be in 1..65535" $gitHost) -}}
{{- end -}}
{{- end -}}
{{- $gitEgressNs := trim (toString ($git.egressNamespace | default "")) -}}
{{- if and (ne $gitEgressNs "") (not (regexMatch "^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $gitEgressNs)) -}}
{{- fail (printf "desktop.git.egressNamespace %q must be a valid RFC 1035 DNS label" $gitEgressNs) -}}
{{- end -}}
{{- range $cidr := ($git.egressCidrs | default list) -}}
{{- $cStr := trim (toString $cidr) -}}
{{- $cParts := splitList "/" $cStr -}}
{{- if or (ne (len $cParts) 2) (not (regexMatch "^[0-9a-fA-F:.]+$" (index $cParts 0))) (not (regexMatch "^(0|[1-9][0-9]*)$" (index $cParts 1))) -}}
{{- fail (printf "desktop.git.egressCidrs entry %q must be a valid CIDR (L1)" $cStr) -}}
{{- end -}}
{{- $cIp := index $cParts 0 -}}
{{- $cPfx := int (index $cParts 1) -}}
{{- if or (and (contains ":" $cIp) (contains "." $cIp)) (regexMatch "(?i)^(:|0+:)+ffff:" $cIp) -}}
{{- fail (printf "desktop.git.egressCidrs entry %q must not use IPv4-mapped IPv6 CIDR notation (L1-a)" $cStr) -}}
{{- end -}}
{{- if contains ":" $cIp -}}
{{- if or (lt $cPfx 16) (gt $cPfx 128) -}}
{{- fail (printf "desktop.git.egressCidrs IPv6 entry %q prefix must be in 16..128 (broad/wildcard CIDRs forbidden, L1)" $cStr) -}}
{{- end -}}
{{- else -}}
{{- if or (lt $cPfx 8) (gt $cPfx 32) -}}
{{- fail (printf "desktop.git.egressCidrs IPv4 entry %q prefix must be in 8..32 (broad/wildcard CIDRs forbidden, L1)" $cStr) -}}
{{- end -}}
{{- end -}}
{{- end -}}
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
