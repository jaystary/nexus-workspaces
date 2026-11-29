{{/* Feature: WS-ENT-3 */}}
{{/* Fail-closed helpers, quantity arithmetic, and Layer-2 overlay builders for charts/scheduler (SPEC.md section 8.6). */}}

{{- define "scheduler.registryHostPath" -}}
{{- $raw := required "installation.registry.url is required" .Values.installation.registry.url | trimSuffix "/" -}}
{{- if hasPrefix "oci://" $raw -}}
  {{- trimPrefix "oci://" $raw -}}
{{- else if hasPrefix "https://" $raw -}}
  {{- trimPrefix "https://" $raw -}}
{{- else -}}
  {{- fail (printf "installation.registry.url must start with oci:// or https://, got %q" $raw) -}}
{{- end -}}
{{- end -}}

{{- define "scheduler.validatePinnedImage" -}}
{{- $field := .field -}}
{{- $ref := .value -}}
{{- $regPrefix := printf "%s/" .registryHostPath -}}
{{- $zeroDigest := "@sha256:0000000000000000000000000000000000000000000000000000000000000000" -}}
{{- if or (not (kindIs "string" $ref)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*(:[0-9]{1,5})?(/[a-z0-9]+(([._]|__|[-]+)[a-z0-9]+)*)+(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?@sha256:[0-9a-f]{64}$" $ref)) -}}
  {{- fail (printf "%s must be a digest-pinned OCI image ref, got %q" $field $ref) -}}
{{- end -}}
{{- if hasSuffix $zeroDigest $ref -}}
  {{- fail (printf "%s must use a non-zero sha256 digest, got %q" $field $ref) -}}
{{- end -}}
{{- if not (hasPrefix $regPrefix $ref) -}}
  {{- fail (printf "%s (%q) must lie under installation.registry.url (%q)" $field $ref $regPrefix) -}}
{{- end -}}
{{- end -}}

{{- define "scheduler.validateIntRange" -}}
{{- $field := .field -}}
{{- $raw := .value -}}
{{- $min := int64 .min -}}
{{- $max := int64 .max -}}
{{- if or (kindIs "invalid" $raw) (kindIs "bool" $raw) (kindIs "string" $raw) (kindIs "map" $raw) (kindIs "slice" $raw) -}}
  {{- fail (printf "%s must be an integer in %d..=%d, got %v (%T)" $field $min $max $raw $raw) -}}
{{- end -}}
{{- $n := int64 $raw -}}
{{- if or (ne (float64 $n) (float64 $raw)) (lt $n $min) (gt $n $max) -}}
  {{- fail (printf "%s must be an integer in %d..=%d, got %v" $field $min $max $raw) -}}
{{- end -}}
{{- printf "%d" $n -}}
{{- end -}}

{{- define "scheduler.validateDnsSubdomain" -}}
{{- $field := .field -}}
{{- $val := .value -}}
{{- if or (not (kindIs "string" $val)) (lt (len $val) 1) (gt (len $val) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$" $val)) -}}
  {{- fail (printf "%s must be a valid RFC 1123 DNS subdomain, got %q" $field $val) -}}
{{- end -}}
{{- end -}}

{{- define "scheduler.validateQualifiedDnsName" -}}
{{- $field := .field -}}
{{- $val := .value -}}
{{- if or (not (kindIs "string" $val)) (lt (len $val) 3) (gt (len $val) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$" $val)) (regexMatch "^([0-9]{1,3}\\.){3}[0-9]{1,3}$" $val) -}}
  {{- fail (printf "%s must be a valid qualified DNS name (no wildcards or IP literals), got %q" $field $val) -}}
{{- end -}}
{{- end -}}

{{- define "scheduler.validateSecretKey" -}}
{{- $field := .field -}}
{{- $val := .value -}}
{{- if or (not (kindIs "string" $val)) (lt (len $val) 1) (gt (len $val) 253) (not (regexMatch "^[A-Za-z0-9._-]+$" $val)) (eq $val ".") (hasPrefix ".." $val) -}}
  {{- fail (printf "%s must be a valid Kubernetes key (1..=253 chars ^[A-Za-z0-9._-]+$, not . or starting with ..), got %q" $field $val) -}}
{{- end -}}
{{- end -}}

{{- define "scheduler.validateConfigMapKeyRefObj" -}}
{{- $field := .field -}}
{{- $obj := .value -}}
{{- if or (not (kindIs "map" $obj)) (empty $obj) -}}
  {{- fail (printf "%s must be an object with name and key" $field) -}}
{{- end -}}
{{- range $k, $_ := $obj -}}
  {{- if not (has $k (list "name" "key")) -}}
    {{- fail (printf "unexpected key %s.%s" $field $k) -}}
  {{- end -}}
{{- end -}}
{{- include "scheduler.validateDnsSubdomain" (dict "field" (printf "%s.name" $field) "value" $obj.name) -}}
{{- if has $obj.name (list "scheduler-config" "scheduler-spiffe-helper" "kube-root-ca.crt") -}}
  {{- fail (printf "%s.name %q collides with a chart-owned or system ConfigMap (SPEC.md section 8.6)" $field $obj.name) -}}
{{- end -}}
{{- include "scheduler.validateSecretKey" (dict "field" (printf "%s.key" $field) "value" $obj.key) -}}
{{- end -}}

{{- define "scheduler.validatePrivateVpcCidr" -}}
{{- $field := .field -}}
{{- $val := .value -}}
{{- $p10 := "^10\\.((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){2}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])/(3[0-2]|[12][0-9]|[89])$" -}}
{{- $p172 := "^172\\.(1[6-9]|2[0-9]|3[01])\\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])/(3[0-2]|2[0-9]|1[2-9])$" -}}
{{- $p192 := "^192\\.168\\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])/(3[0-2]|2[0-9]|1[6-9])$" -}}
{{- $p100 := "^100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])/(3[0-2]|[12][0-9])$" -}}
{{- $pUla := "^[fF][cCdD][0-9a-fA-F]{2}:(([0-9a-fA-F]{1,4}:){6}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){0,6}:|([0-9a-fA-F]{1,4}:){0,5}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){0,4}:([0-9a-fA-F]{1,4}:)[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){0,3}:([0-9a-fA-F]{1,4}:){2}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){0,2}:([0-9a-fA-F]{1,4}:){3}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){0,1}:([0-9a-fA-F]{1,4}:){4}[0-9a-fA-F]{1,4}|:([0-9a-fA-F]{1,4}:){5}[0-9a-fA-F]{1,4})/(12[0-8]|1[01][0-9]|[1-9][0-9]|[7-9])$" -}}
{{- if or (not (kindIs "string" $val)) (not (or (regexMatch $p10 $val) (regexMatch $p172 $val) (regexMatch $p192 $val) (regexMatch $p100 $val) (regexMatch $pUla $val))) -}}
  {{- fail (printf "%s must be a private VPC CIDR strictly within 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, or fc00::/7, got %q" $field $val) -}}
{{- end -}}
{{- /* Enforce canonical zero host bits (Kubernetes StrictIPCIDRValidation parity). */ -}}
{{- $cidrParts := splitList "/" $val -}}
{{- $ipStr := index $cidrParts 0 -}}
{{- $pfx := int64 (index $cidrParts 1) -}}
{{- if contains "." $ipStr -}}
  {{- $octs := splitList "." $ipStr -}}
  {{- $ipVal := add (mul (int64 (index $octs 0)) 16777216) (add (mul (int64 (index $octs 1)) 65536) (add (mul (int64 (index $octs 2)) 256) (int64 (index $octs 3)))) -}}
  {{- $hostBits := sub (int64 32) $pfx -}}
  {{- if gt $hostBits 0 -}}
    {{- $maskMod := int64 1 -}}
    {{- range $_ := until (int $hostBits) -}}
      {{- $maskMod = mul $maskMod 2 -}}
    {{- end -}}
    {{- if ne (mod $ipVal $maskMod) 0 -}}
      {{- fail (printf "%s %q has non-zero host bits (must be a canonical network CIDR for StrictIPCIDRValidation)" $field $val) -}}
    {{- end -}}
  {{- end -}}
{{- else -}}
  {{- $groups := list -}}
  {{- if contains "::" $ipStr -}}
    {{- $halves := splitList "::" $ipStr -}}
    {{- $left := list -}}
    {{- if ne (index $halves 0) "" -}}{{- $left = splitList ":" (index $halves 0) -}}{{- end -}}
    {{- $right := list -}}
    {{- if ne (index $halves 1) "" -}}{{- $right = splitList ":" (index $halves 1) -}}{{- end -}}
    {{- $missing := sub 8 (add (len $left) (len $right)) -}}
    {{- if lt $missing 1 -}}
      {{- fail (printf "%s %q is not a valid IPv6 CIDR" $field $val) -}}
    {{- end -}}
    {{- range $g := $left -}}{{- $groups = append $groups $g -}}{{- end -}}
    {{- range $_ := until (int $missing) -}}{{- $groups = append $groups "0" -}}{{- end -}}
    {{- range $g := $right -}}{{- $groups = append $groups $g -}}{{- end -}}
  {{- else -}}
    {{- $groups = splitList ":" $ipStr -}}
  {{- end -}}
  {{- if ne (len $groups) 8 -}}
    {{- fail (printf "%s %q is not a valid IPv6 CIDR" $field $val) -}}
  {{- end -}}
  {{- $hexDigits := dict "0" 0 "1" 1 "2" 2 "3" 3 "4" 4 "5" 5 "6" 6 "7" 7 "8" 8 "9" 9 "a" 10 "b" 11 "c" 12 "d" 13 "e" 14 "f" 15 -}}
  {{- range $gi, $gStr := $groups -}}
    {{- $gLow := lower $gStr -}}
    {{- $gVal := int64 0 -}}
    {{- range $ci := until (len $gLow) -}}
      {{- $ch := substr (int $ci) (int (add $ci 1)) $gLow -}}
      {{- $gVal = add (mul $gVal 16) (int64 (index $hexDigits $ch)) -}}
    {{- end -}}
    {{- $bitStart := mul (int64 $gi) 16 -}}
    {{- $bitEnd := add $bitStart 16 -}}
    {{- if le $pfx $bitStart -}}
      {{- if ne $gVal 0 -}}
        {{- fail (printf "%s %q has non-zero host bits (must be a canonical network CIDR for StrictIPCIDRValidation)" $field $val) -}}
      {{- end -}}
    {{- else if lt $pfx $bitEnd -}}
      {{- $hb := sub $bitEnd $pfx -}}
      {{- $maskMod := int64 1 -}}
      {{- range $_ := until (int $hb) -}}
        {{- $maskMod = mul $maskMod 2 -}}
      {{- end -}}
      {{- if ne (mod $gVal $maskMod) 0 -}}
        {{- fail (printf "%s %q has non-zero host bits (must be a canonical network CIDR for StrictIPCIDRValidation)" $field $val) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "scheduler.validateLabelMap" -}}
{{- $field := .field -}}
{{- $sel := .value -}}
{{- if or (not (kindIs "map" $sel)) (eq (len $sel) 0) -}}
  {{- fail (printf "%s must be a non-empty Kubernetes label map" $field) -}}
{{- end -}}
{{- range $k, $v := $sel -}}
  {{- if or (gt (len $k) 317) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $k)) -}}
    {{- fail (printf "%s contains invalid Kubernetes label key %q" $field $k) -}}
  {{- end -}}
  {{- if or (not (kindIs "string" $v)) (gt (len $v) 63) (not (regexMatch "^([A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?$" $v)) -}}
    {{- fail (printf "%s[%q] contains invalid Kubernetes label value %q" $field $k $v) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "scheduler.assertDisjointSelectors" -}}
{{- $aName := .aName -}}
{{- $a := .a -}}
{{- $bName := .bName -}}
{{- $b := .b -}}
{{- $aSubB := true -}}
{{- range $k, $v := $a -}}
  {{- if not (and (hasKey $b $k) (eq (toString (index $b $k)) (toString $v))) -}}
    {{- $aSubB = false -}}
  {{- end -}}
{{- end -}}
{{- $bSubA := true -}}
{{- range $k, $v := $b -}}
  {{- if not (and (hasKey $a $k) (eq (toString (index $a $k)) (toString $v))) -}}
    {{- $bSubA = false -}}
  {{- end -}}
{{- end -}}
{{- if or $aSubB $bSubA -}}
  {{- fail (printf "%s must be disjoint from %s (neither equal, subset, nor superset; SPEC.md section 8.6)" $aName $bName) -}}
{{- end -}}
{{- end -}}

{{- define "scheduler.poolAntiAffinityExprs" -}}
{{- $inst := .Values.installation -}}
{{- $sc := .Values.scheduler -}}
{{- $prefix := toString $inst.labelPrefix -}}
{{- $poolKey := printf "%s/pool" $prefix -}}
{{- $sNs := $sc.nodeSelector -}}
{{- $sharedNs := $inst.pools.shared.nodeSelector -}}
{{- $cpNs := $inst.pools.controlPlane.nodeSelector -}}
{{- $exprs := list -}}
{{- $hasPoolDoesNotExist := false -}}
{{- if not (hasKey $sNs $poolKey) -}}
  {{- $exprs = append $exprs (dict "key" $poolKey "operator" "DoesNotExist") -}}
  {{- $hasPoolDoesNotExist = true -}}
{{- end -}}
{{- $notInMap := dict -}}
{{- range $poolNs := (list $sharedNs $cpNs) -}}
  {{- $alreadyExcluded := false -}}
  {{- range $k, $v := $poolNs -}}
    {{- if and (hasKey $sNs $k) (ne (toString (index $sNs $k)) (toString $v)) -}}
      {{- $alreadyExcluded = true -}}
    {{- end -}}
    {{- if and $hasPoolDoesNotExist (eq $k $poolKey) -}}
      {{- $alreadyExcluded = true -}}
    {{- end -}}
  {{- end -}}
  {{- if not $alreadyExcluded -}}
    {{- $sortedKeys := keys $poolNs | sortAlpha -}}
    {{- $picked := false -}}
    {{- range $k := $sortedKeys -}}
      {{- if and (not $picked) (not (hasKey $sNs $k)) -}}
        {{- $cur := index $notInMap $k | default list -}}
        {{- $cur = append $cur (toString (index $poolNs $k)) | uniq | sortAlpha -}}
        {{- $_ := set $notInMap $k $cur -}}
        {{- $picked = true -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- range $k := keys $notInMap | sortAlpha -}}
  {{- $exprs = append $exprs (dict "key" $k "operator" "NotIn" "values" (index $notInMap $k)) -}}
{{- end -}}
{{- $exprs | toJson -}}
{{- end -}}

{{- define "scheduler.cpuToMilli" -}}
{{- $field := .field -}}
{{- $raw := .value -}}
{{- if or (not (kindIs "string" $raw)) (gt (len $raw) 32) (not (regexMatch "^([1-9][0-9]*m|[1-9][0-9]*(\\.[0-9]{1,3})?|0\\.([1-9][0-9]{0,2}|0[1-9][0-9]?|00[1-9]))$" $raw)) -}}
  {{- fail (printf "%s must be a valid positive CPU quantity (<= 32 chars), got %q" $field $raw) -}}
{{- end -}}
{{- $millis := int64 0 -}}
{{- if hasSuffix "m" $raw -}}
  {{- $digits := trimSuffix "m" $raw -}}
  {{- if gt (len $digits) 10 -}}
    {{- fail (printf "%s exceeds maximum supported CPU quantity (1000000000m), got %q" $field $raw) -}}
  {{- end -}}
  {{- $millis = int64 $digits -}}
{{- else if contains "." $raw -}}
  {{- $parts := splitList "." $raw -}}
  {{- $wholeStr := index $parts 0 -}}
  {{- if gt (len $wholeStr) 7 -}}
    {{- fail (printf "%s exceeds maximum supported CPU quantity (1000000000m), got %q" $field $raw) -}}
  {{- end -}}
  {{- $whole := int64 $wholeStr -}}
  {{- $fracStr := index $parts 1 -}}
  {{- $fracLen := len $fracStr -}}
  {{- $fracNorm := regexReplaceAll "^0+" $fracStr "" | default "0" -}}
  {{- $fracVal := int64 $fracNorm -}}
  {{- $scale := 1 -}}
  {{- if eq $fracLen 1 -}}{{- $scale = 100 -}}{{- else if eq $fracLen 2 -}}{{- $scale = 10 -}}{{- end -}}
  {{- $millis = add (mul $whole 1000) (mul $fracVal $scale) -}}
{{- else -}}
  {{- if gt (len $raw) 7 -}}
    {{- fail (printf "%s exceeds maximum supported CPU quantity (1000000000m), got %q" $field $raw) -}}
  {{- end -}}
  {{- $millis = mul (int64 $raw) 1000 -}}
{{- end -}}
{{- if or (lt $millis 1) (gt $millis 1000000000) -}}
  {{- fail (printf "%s must be in 1m..=1000000000m (prevents int64 quota overflow), got %q" $field $raw) -}}
{{- end -}}
{{- printf "%d" $millis -}}
{{- end -}}

{{- define "scheduler.bytesToInt" -}}
{{- $field := .field -}}
{{- $raw := .value -}}
{{- if or (not (kindIs "string" $raw)) (lt (len $raw) 3) (gt (len $raw) 32) (not (regexMatch "^[1-9][0-9]*(Ki|Mi|Gi)$" $raw)) -}}
  {{- fail (printf "%s must be a whole-integer Ki/Mi/Gi quantity (3..=32 chars), got %q" $field $raw) -}}
{{- end -}}
{{- $unit := regexFind "(Ki|Mi|Gi)$" $raw -}}
{{- $numStr := trimSuffix $unit $raw -}}
{{- if gt (len $numStr) 10 -}}
  {{- fail (printf "%s exceeds maximum supported byte quantity (1024Gi / 1TiB), got %q" $field $raw) -}}
{{- end -}}
{{- $mult := int64 1024 -}}
{{- if eq $unit "Mi" -}}{{- $mult = int64 1048576 -}}
{{- else if eq $unit "Gi" -}}{{- $mult = int64 1073741824 -}}
{{- end -}}
{{- $num := int64 $numStr -}}
{{- $maxBytes := int64 1099511627776 -}}
{{- $maxForUnit := div $maxBytes $mult -}}
{{- if or (lt $num 1) (gt $num $maxForUnit) -}}
  {{- fail (printf "%s exceeds maximum supported byte quantity (1024Gi / 1TiB, prevents int64 quota overflow), got %q" $field $raw) -}}
{{- end -}}
{{- printf "%d" (mul $num $mult) -}}
{{- end -}}

{{- define "scheduler.formatBytes" -}}
{{- $b := int64 . -}}
{{- $gib := int64 1073741824 -}}
{{- $mib := int64 1048576 -}}
{{- $kib := int64 1024 -}}
{{- if eq (mod $b $gib) 0 -}}
  {{- printf "%dGi" (div $b $gib) -}}
{{- else if eq (mod $b $mib) 0 -}}
  {{- printf "%dMi" (div $b $mib) -}}
{{- else if eq (mod $b $kib) 0 -}}
  {{- printf "%dKi" (div $b $kib) -}}
{{- else -}}
  {{- printf "%d" $b -}}
{{- end -}}
{{- end -}}

{{- define "scheduler.namespace" -}}
{{- printf "scheduler-%s" .Values.scheduler.name -}}
{{- end -}}

{{- define "scheduler.spiffeId" -}}
{{- printf "spiffe://%s/scheduler/%s" .Values.installation.core.trustDomain .Values.scheduler.name -}}
{{- end -}}

{{- define "scheduler.hasSchedulesBundle" -}}
{{- $sc := .Values.scheduler -}}
{{- if or (hasKey $sc "schedulesBundleConfigMap") (hasKey $sc "schedulesBundleJson") -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{- define "scheduler.hasDatabase" -}}
{{- $sc := .Values.scheduler -}}
{{- if hasKey $sc "database" -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{- define "scheduler.hasDatabaseCa" -}}
{{- $sc := .Values.scheduler -}}
{{- if and (hasKey $sc "database") (kindIs "map" $sc.database) (hasKey $sc.database "caConfigMap") -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{- define "scheduler.runAsUser" -}}
{{- $raw := 65532 -}}
{{- if hasKey .Values.scheduler "runAsUser" -}}
  {{- $candidate := index .Values.scheduler "runAsUser" -}}
  {{- if not (kindIs "invalid" $candidate) -}}
    {{- $raw = $candidate -}}
  {{- end -}}
{{- end -}}
{{- include "scheduler.validateIntRange" (dict "field" "scheduler.runAsUser" "value" $raw "min" 1 "max" 65535) -}}
{{- end -}}

{{- define "scheduler.priorityClassName" -}}
{{- if hasKey .Values.scheduler "priorityClassName" -}}
  {{- fail "scheduler.priorityClassName is pinned to workspace-scheduler and may not be overridden (SPEC.md section 8.6)" -}}
{{- end -}}
workspace-scheduler
{{- end -}}

{{- define "scheduler.commonLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/scheduler" $prefix | quote }}: {{ .Values.scheduler.name | quote }}
app.kubernetes.io/part-of: workspace-layer
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- end -}}

{{- define "scheduler.podLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
app.kubernetes.io/name: scheduler
app.kubernetes.io/instance: {{ .Values.scheduler.name | quote }}
app.kubernetes.io/component: scheduler
app.kubernetes.io/part-of: workspace-layer
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/scheduler" $prefix | quote }}: {{ .Values.scheduler.name | quote }}
{{ printf "%s/task" $prefix | quote }}: betrieb
{{- end -}}

{{- define "scheduler.spiffeHelperConf" -}}
agent_address = "/spiffe-workload-api/spire-agent.sock"
cert_dir = "/var/run/scheduler/svid"
svid_file_name = "svid.pem"
svid_key_file_name = "svid_key.pem"
svid_bundle_file_name = "svid_bundle.pem"
cert_file_mode = 0644
key_file_mode = 0600
add_intermediates_to_bundle = false
include_federated_domains = false
{{- end -}}

{{- define "scheduler.installationCallsJson" -}}
{{- $sc := .Values.scheduler -}}
{{- $calls := list -}}
{{- if eq $sc.lifecycle "active" -}}
  {{- $spiffeId := include "scheduler.spiffeId" . -}}
  {{- range $b := ($sc.bindings | sortAlpha | uniq) -}}
    {{- $calls = append $calls (dict "subject" $spiffeId "call" "inbound" "capability" "" "object_type" $b) -}}
  {{- end -}}
  {{- $projCaps := list -}}
  {{- if hasKey $sc "projectCapabilities" -}}
    {{- $projCaps = index $sc "projectCapabilities" -}}
  {{- end -}}
  {{- range $c := ($projCaps | sortAlpha | uniq) -}}
    {{- $calls = append $calls (dict "subject" $spiffeId "call" "project" "capability" $c "object_type" "") -}}
  {{- end -}}
  {{- $viewOts := list -}}
  {{- if hasKey $sc "viewObjectTypes" -}}
    {{- $viewOts = index $sc "viewObjectTypes" -}}
  {{- end -}}
  {{- range $ot := ($viewOts | sortAlpha | uniq) -}}
    {{- $calls = append $calls (dict "subject" $spiffeId "call" "view" "capability" "" "object_type" $ot) -}}
  {{- end -}}
{{- end -}}
{{- $calls | toJson -}}
{{- end -}}

{{- /* shortcut: omits installationAuthority.stockView[] for stockOnly views, replace when paired stockViewGrants lands */ -}}
{{- define "scheduler.installationAuthorityJson" -}}
{{- $sc := .Values.scheduler -}}
{{- $starts := list -}}
{{- if eq $sc.lifecycle "active" -}}
  {{- $spiffeId := include "scheduler.spiffeId" . -}}
  {{- range $cap := ($sc.startCapabilities | sortAlpha | uniq) -}}
    {{- $starts = append $starts (dict "subject" $spiffeId "capability" $cap) -}}
  {{- end -}}
{{- end -}}
{{- dict "start" $starts | toJson -}}
{{- end -}}

{{- define "scheduler.configJson" -}}
{{- $inst := .Values.installation -}}
{{- $sc := .Values.scheduler -}}
{{- $kernelParts := splitList "/" $inst.core.kernel.service -}}
{{- $kernelUrl := printf "https://%s.%s.svc.cluster.local:%d" (index $kernelParts 1) (index $kernelParts 0) (int64 $inst.core.kernel.port) -}}
{{- $interval := 60 -}}
{{- if hasKey $sc "intervalSeconds" -}}
  {{- $interval = int64 (index $sc "intervalSeconds") -}}
{{- end -}}
{{- $sortedBindings := $sc.bindings | sortAlpha | uniq -}}
{{- $sortedReadBindings := list -}}
{{- if hasKey $sc "readBindings" -}}
  {{- $sortedReadBindings = (index $sc "readBindings") | sortAlpha | uniq -}}
{{- end -}}
{{- $sortedStartCaps := $sc.startCapabilities | sortAlpha | uniq -}}
{{- $sortedProjCaps := list -}}
{{- if hasKey $sc "projectCapabilities" -}}
  {{- $sortedProjCaps = (index $sc "projectCapabilities") | sortAlpha | uniq -}}
{{- end -}}
{{- $sortedViewObjectTypes := list -}}
{{- if hasKey $sc "viewObjectTypes" -}}
  {{- $sortedViewObjectTypes = (index $sc "viewObjectTypes") | sortAlpha | uniq -}}
{{- end -}}
{{- $cfg := dict "name" $sc.name "spiffeId" (include "scheduler.spiffeId" .) "kernelUrl" $kernelUrl "kernelSpiffeId" $inst.core.kernelSpiffeId "intervalSeconds" $interval "bindings" $sortedBindings "readBindings" $sortedReadBindings "startCapabilities" $sortedStartCaps "projectCapabilities" $sortedProjCaps "viewSource" "kernel" "viewObjectTypes" $sortedViewObjectTypes -}}
{{- if eq (include "scheduler.hasSchedulesBundle" .) "true" -}}
  {{- $_ := set $cfg "schedulesFile" "/etc/scheduler/schedules.json" -}}
{{- end -}}
{{- $cfg | toJson -}}
{{- end -}}

{{- define "scheduler.requireInputs" -}}
{{- $inst := .Values.installation -}}
{{- $sc := .Values.scheduler -}}
{{- if or (not (kindIs "map" $inst)) (empty $inst) -}}
  {{- fail "installation values are required for charts/scheduler" -}}
{{- end -}}
{{- if or (not (kindIs "map" $sc)) (empty $sc) -}}
  {{- fail "scheduler values are required for charts/scheduler" -}}
{{- end -}}
{{- if or (not (hasKey $inst "core")) (not (kindIs "map" $inst.core)) (empty $inst.core) -}}
  {{- fail "installation.core is required for charts/scheduler (standalone installations cannot deploy schedulers)" -}}
{{- end -}}
{{- $instName := required "installation.name is required" $inst.name -}}
{{- if or (not (kindIs "string" $instName)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $instName)) -}}
  {{- fail (printf "installation.name must be a valid DNS label, got %q" $instName) -}}
{{- end -}}
{{- $prefix := required "installation.labelPrefix is required" $inst.labelPrefix -}}
{{- if or (not (kindIs "string" $prefix)) (gt (len $prefix) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$" $prefix)) -}}
  {{- fail (printf "installation.labelPrefix must be a qualified DNS name, got %q" $prefix) -}}
{{- end -}}
{{- $cniKind := required "installation.host.cniPolicyKind is required" $inst.host.cniPolicyKind -}}
{{- if ne $cniKind "CiliumNetworkPolicy" -}}
  {{- fail (printf "unsupported installation.host.cniPolicyKind %q (v1 supports CiliumNetworkPolicy only)" $cniKind) -}}
{{- end -}}
{{- $dns := required "installation.host.dns is required" $inst.host.dns -}}
{{- $dnsNs := required "installation.host.dns.namespace is required" $dns.namespace -}}
{{- if or (not (kindIs "string" $dnsNs)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $dnsNs)) -}}
  {{- fail (printf "installation.host.dns.namespace must be a DNS label, got %q" $dnsNs) -}}
{{- end -}}
{{- include "scheduler.validateLabelMap" (dict "field" "installation.host.dns.podSelector" "value" $dns.podSelector) -}}
{{- $_ := include "scheduler.validateIntRange" (dict "field" "installation.host.dns.port" "value" $dns.port "min" 1 "max" 65535) -}}

{{- $td := required "installation.core.trustDomain is required" $inst.core.trustDomain -}}
{{- if or (not (kindIs "string" $td)) (not (regexMatch "^[a-z0-9]([a-z0-9._-]{0,253}[a-z0-9])?$" $td)) -}}
  {{- fail (printf "installation.core.trustDomain is invalid: %q" $td) -}}
{{- end -}}
{{- $kernelSpiffe := required "installation.core.kernelSpiffeId is required" $inst.core.kernelSpiffeId -}}
{{- if or (not (kindIs "string" $kernelSpiffe)) (not (regexMatch "^spiffe://[a-z0-9]([a-z0-9._-]{0,253}[a-z0-9])?(/[A-Za-z0-9._-]+)+$" $kernelSpiffe)) (not (hasPrefix (printf "spiffe://%s/" $td) $kernelSpiffe)) (regexMatch "/\\.{1,2}(/|$)" $kernelSpiffe) (regexMatch "^spiffe://[^/]+/(stream|scheduler)(/|$)" $kernelSpiffe) -}}
  {{- fail (printf "installation.core.kernelSpiffeId (%q) must be a valid non-stream/non-scheduler SPIFFE ID under spiffe://%s/" $kernelSpiffe $td) -}}
{{- end -}}
{{- $kernelSvc := required "installation.core.kernel.service is required" $inst.core.kernel.service -}}
{{- if or (not (kindIs "string" $kernelSvc)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $kernelSvc)) -}}
  {{- fail (printf "installation.core.kernel.service must be <namespace>/<service>, got %q" $kernelSvc) -}}
{{- end -}}
{{- include "scheduler.validateLabelMap" (dict "field" "installation.core.kernel.podSelector" "value" $inst.core.kernel.podSelector) -}}
{{- $_ := include "scheduler.validateIntRange" (dict "field" "installation.core.kernel.port" "value" $inst.core.kernel.port "min" 1 "max" 65535) -}}

{{- $allowedSchedKeys := list "name" "lifecycle" "image" "spiffeHelperImage" "podSecurityVersion" "replicas" "runAsUser" "intervalSeconds" "nodeSelector" "tolerations" "bindings" "readBindings" "startCapabilities" "projectCapabilities" "viewObjectTypes" "adapters" "schedulesBundleConfigMap" "schedulesBundleJson" "database" "resources" -}}
{{- range $sk, $_ := $sc -}}
  {{- if not (has $sk $allowedSchedKeys) -}}
    {{- fail (printf "unexpected scheduler key %q (SPEC.md section 8.6)" $sk) -}}
  {{- end -}}
{{- end -}}

{{- $name := required "scheduler.name is required" $sc.name -}}
{{- if or (not (kindIs "string" $name)) (not (regexMatch "^[a-z]([a-z0-9-]{0,43}[a-z0-9])?$" $name)) -}}
  {{- fail (printf "scheduler.name must be a 1..=45 char RFC 1035 label, got %q" $name) -}}
{{- end -}}
{{- $lc := required "scheduler.lifecycle is required" $sc.lifecycle -}}
{{- if not (has $lc (list "active" "disabled")) -}}
  {{- fail (printf "scheduler.lifecycle must be active or disabled, got %q" $lc) -}}
{{- end -}}
{{- $psaVer := required "scheduler.podSecurityVersion is required" $sc.podSecurityVersion -}}
{{- if or (not (kindIs "string" $psaVer)) (not (regexMatch "^v1\\.(29|[3-9][0-9])$" $psaVer)) -}}
  {{- fail (printf "scheduler.podSecurityVersion must match ^v1\\.(29|[3-9][0-9])$, got %q" $psaVer) -}}
{{- end -}}
{{- $regHostPath := include "scheduler.registryHostPath" . -}}
{{- include "scheduler.validatePinnedImage" (dict "field" "scheduler.image" "value" $sc.image "registryHostPath" $regHostPath) -}}
{{- include "scheduler.validatePinnedImage" (dict "field" "scheduler.spiffeHelperImage" "value" $sc.spiffeHelperImage "registryHostPath" $regHostPath) -}}
{{- $_ := include "scheduler.validateIntRange" (dict "field" "scheduler.replicas" "value" $sc.replicas "min" 1 "max" 2) -}}
{{- $_ := include "scheduler.runAsUser" . -}}
{{- if hasKey $sc "intervalSeconds" -}}
  {{- $_ := include "scheduler.validateIntRange" (dict "field" "scheduler.intervalSeconds" "value" (index $sc "intervalSeconds") "min" 5 "max" 86400) -}}
{{- end -}}

{{- include "scheduler.validateLabelMap" (dict "field" "scheduler.nodeSelector" "value" $sc.nodeSelector) -}}
{{- include "scheduler.validateLabelMap" (dict "field" "installation.pools.shared.nodeSelector" "value" $inst.pools.shared.nodeSelector) -}}
{{- include "scheduler.validateLabelMap" (dict "field" "installation.pools.controlPlane.nodeSelector" "value" $inst.pools.controlPlane.nodeSelector) -}}
{{- include "scheduler.assertDisjointSelectors" (dict "aName" "scheduler.nodeSelector" "a" $sc.nodeSelector "bName" "installation.pools.shared.nodeSelector" "b" $inst.pools.shared.nodeSelector) -}}
{{- include "scheduler.assertDisjointSelectors" (dict "aName" "scheduler.nodeSelector" "a" $sc.nodeSelector "bName" "installation.pools.controlPlane.nodeSelector" "b" $inst.pools.controlPlane.nodeSelector) -}}

{{- $bindings := required "scheduler.bindings is required" $sc.bindings -}}
{{- if or (not (kindIs "slice" $bindings)) (eq (len $bindings) 0) (gt (len $bindings) 16) -}}
  {{- fail "scheduler.bindings must be a list of 1..=16 DNS labels" -}}
{{- end -}}
{{- $seenBindings := dict -}}
{{- range $idx, $b := $bindings -}}
  {{- if or (not (kindIs "string" $b)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $b)) -}}
    {{- fail (printf "scheduler.bindings[%d] must be a valid DNS label, got %v" $idx $b) -}}
  {{- end -}}
  {{- if hasKey $seenBindings $b -}}
    {{- fail (printf "scheduler.bindings contains duplicate entry %q" $b) -}}
  {{- end -}}
  {{- $_ := set $seenBindings $b true -}}
{{- end -}}

{{- if hasKey $sc "readBindings" -}}
  {{- $rbindings := index $sc "readBindings" -}}
  {{- if or (not (kindIs "slice" $rbindings)) (gt (len $rbindings) 16) -}}
    {{- fail "scheduler.readBindings must be a list of 0..=16 DNS labels" -}}
  {{- end -}}
  {{- $seenReadBindings := dict -}}
  {{- range $idx, $rb := $rbindings -}}
    {{- if or (not (kindIs "string" $rb)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $rb)) -}}
      {{- fail (printf "scheduler.readBindings[%d] must be a valid DNS label, got %v" $idx $rb) -}}
    {{- end -}}
    {{- if hasKey $seenReadBindings $rb -}}
      {{- fail (printf "scheduler.readBindings contains duplicate entry %q" $rb) -}}
    {{- end -}}
    {{- $_ := set $seenReadBindings $rb true -}}
  {{- end -}}
{{- end -}}

{{- $caps := required "scheduler.startCapabilities is required" $sc.startCapabilities -}}
{{- if or (not (kindIs "slice" $caps)) (eq (len $caps) 0) (gt (len $caps) 16) -}}
  {{- fail "scheduler.startCapabilities must be a list of 1..=16 DNS labels" -}}
{{- end -}}
{{- $seenCaps := dict -}}
{{- range $idx, $c := $caps -}}
  {{- if or (not (kindIs "string" $c)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $c)) -}}
    {{- fail (printf "scheduler.startCapabilities[%d] must be a valid DNS label, got %v" $idx $c) -}}
  {{- end -}}
  {{- if hasKey $seenCaps $c -}}
    {{- fail (printf "scheduler.startCapabilities contains duplicate entry %q" $c) -}}
  {{- end -}}
  {{- $_ := set $seenCaps $c true -}}
{{- end -}}

{{- if hasKey $sc "projectCapabilities" -}}
  {{- $pcaps := index $sc "projectCapabilities" -}}
  {{- if or (not (kindIs "slice" $pcaps)) (gt (len $pcaps) 16) -}}
    {{- fail "scheduler.projectCapabilities must be a list of 0..=16 DNS labels" -}}
  {{- end -}}
  {{- $seenProjCaps := dict -}}
  {{- range $idx, $pc := $pcaps -}}
    {{- if or (not (kindIs "string" $pc)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $pc)) -}}
      {{- fail (printf "scheduler.projectCapabilities[%d] must be a valid DNS label, got %v" $idx $pc) -}}
    {{- end -}}
    {{- if hasKey $seenProjCaps $pc -}}
      {{- fail (printf "scheduler.projectCapabilities contains duplicate entry %q" $pc) -}}
    {{- end -}}
    {{- $_ := set $seenProjCaps $pc true -}}
  {{- end -}}
{{- end -}}

{{- if hasKey $sc "viewObjectTypes" -}}
  {{- $vots := index $sc "viewObjectTypes" -}}
  {{- if or (not (kindIs "slice" $vots)) (gt (len $vots) 16) -}}
    {{- fail "scheduler.viewObjectTypes must be a list of 0..=16 domain object types" -}}
  {{- end -}}
  {{- $seenVots := dict -}}
  {{- range $idx, $ot := $vots -}}
    {{- if or (not (kindIs "string" $ot)) (lt (len $ot) 3) (gt (len $ot) 96) (not (regexMatch "^[A-Za-z][A-Za-z0-9_-]*:[A-Za-z][A-Za-z0-9_-]*$" $ot)) -}}
      {{- fail (printf "scheduler.viewObjectTypes[%d] must match ^[A-Za-z][A-Za-z0-9_-]*:[A-Za-z][A-Za-z0-9_-]*$ (3..=96 chars), got %v" $idx $ot) -}}
    {{- end -}}
    {{- if hasKey $seenVots $ot -}}
      {{- fail (printf "scheduler.viewObjectTypes contains duplicate entry %q" $ot) -}}
    {{- end -}}
    {{- $_ := set $seenVots $ot true -}}
  {{- end -}}
{{- end -}}

{{- if hasKey $sc "adapters" -}}
  {{- $adapters := index $sc "adapters" -}}
  {{- if or (not (kindIs "slice" $adapters)) (gt (len $adapters) 32) -}}
    {{- fail "scheduler.adapters must be a list of 0..=32 adapter targets" -}}
  {{- end -}}
  {{- $seenAdapters := dict -}}
  {{- range $idx, $ad := $adapters -}}
    {{- if not (kindIs "map" $ad) -}}
      {{- fail (printf "scheduler.adapters[%d] must be an object" $idx) -}}
    {{- end -}}
    {{- $an := required (printf "scheduler.adapters[%d].name is required" $idx) $ad.name -}}
    {{- if or (not (kindIs "string" $an)) (not (regexMatch "^[a-z]([a-z0-9-]{0,43}[a-z0-9])?$" $an)) -}}
      {{- fail (printf "scheduler.adapters[%d].name must be a 1..=45 char RFC 1035 label, got %q" $idx $an) -}}
    {{- end -}}
    {{- if hasKey $seenAdapters $an -}}
      {{- fail (printf "scheduler.adapters contains duplicate adapter %q" $an) -}}
    {{- end -}}
    {{- $_ := set $seenAdapters $an true -}}
    {{- $_ := include "scheduler.validateIntRange" (dict "field" (printf "scheduler.adapters[%d].port" $idx) "value" $ad.port "min" 1024 "max" 65535) -}}
  {{- end -}}
{{- end -}}

{{- if and (hasKey $sc "schedulesBundleConfigMap") (hasKey $sc "schedulesBundleJson") -}}
  {{- fail "scheduler.schedulesBundleConfigMap and scheduler.schedulesBundleJson are mutually exclusive (SPEC.md section 8.6)" -}}
{{- end -}}
{{- if hasKey $sc "schedulesBundleConfigMap" -}}
  {{- include "scheduler.validateConfigMapKeyRefObj" (dict "field" "scheduler.schedulesBundleConfigMap" "value" (index $sc "schedulesBundleConfigMap")) -}}
{{- end -}}
{{- if hasKey $sc "schedulesBundleJson" -}}
  {{- $rawBundle := index $sc "schedulesBundleJson" -}}
  {{- if or (not (kindIs "string" $rawBundle)) (lt (len $rawBundle) 2) (gt (len $rawBundle) 524288) -}}
    {{- fail "scheduler.schedulesBundleJson must be a non-empty JSON object string (<= 524288 bytes)" -}}
  {{- end -}}
  {{- if contains "PRIVATE KEY-----" $rawBundle -}}
    {{- fail "scheduler.schedulesBundleJson must not contain private key material" -}}
  {{- end -}}
  {{- $parsedBundle := mustFromJson $rawBundle -}}
  {{- if or (not (kindIs "map" $parsedBundle)) (eq (len $parsedBundle) 0) -}}
    {{- fail "scheduler.schedulesBundleJson must decode to a non-empty JSON object" -}}
  {{- end -}}
{{- end -}}

{{- if hasKey $sc "database" -}}
  {{- $db := index $sc "database" -}}
  {{- if or (not (kindIs "map" $db)) (empty $db) -}}
    {{- fail "scheduler.database must be a non-empty object when present (SPEC.md section 8.6)" -}}
  {{- end -}}
  {{- range $dk, $_ := $db -}}
    {{- if not (has $dk (list "secret" "caConfigMap" "target")) -}}
      {{- fail (printf "unexpected key scheduler.database.%s (plaintext credentials are forbidden; use secretKeyRef)" $dk) -}}
    {{- end -}}
  {{- end -}}
  {{- if or (not (hasKey $db "secret")) (not (kindIs "map" $db.secret)) -}}
    {{- fail "scheduler.database.secret is required when scheduler.database is present" -}}
  {{- end -}}
  {{- range $sk, $_ := $db.secret -}}
    {{- if not (has $sk (list "name" "key")) -}}
      {{- fail (printf "unexpected key scheduler.database.secret.%s" $sk) -}}
    {{- end -}}
  {{- end -}}
  {{- include "scheduler.validateDnsSubdomain" (dict "field" "scheduler.database.secret.name" "value" $db.secret.name) -}}
  {{- if or (le (len $db.secret.name) 6) (not (hasSuffix "-pg-db" $db.secret.name)) -}}
    {{- fail (printf "scheduler.database.secret.name %q must end with \"-pg-db\" (SPEC.md section 8.6)" $db.secret.name) -}}
  {{- end -}}
  {{- include "scheduler.validateSecretKey" (dict "field" "scheduler.database.secret.key" "value" $db.secret.key) -}}
  {{- if hasKey $db "caConfigMap" -}}
    {{- include "scheduler.validateConfigMapKeyRefObj" (dict "field" "scheduler.database.caConfigMap" "value" (index $db "caConfigMap")) -}}
    {{- if and (hasKey $sc "schedulesBundleConfigMap") (eq (toString $db.caConfigMap.name) (toString $sc.schedulesBundleConfigMap.name)) -}}
      {{- fail (printf "scheduler.database.caConfigMap.name %q must be distinct from scheduler.schedulesBundleConfigMap.name" $db.caConfigMap.name) -}}
    {{- end -}}
  {{- end -}}
  {{- if or (not (hasKey $db "target")) (not (kindIs "map" $db.target)) -}}
    {{- fail "scheduler.database.target is required when scheduler.database is present" -}}
  {{- end -}}
  {{- $tgt := $db.target -}}
  {{- $hasExt := or (hasKey $tgt "host") (hasKey $tgt "cidrs") -}}
  {{- $hasSvc := or (hasKey $tgt "service") (hasKey $tgt "podSelector") -}}
  {{- if eq $hasExt $hasSvc -}}
    {{- fail "scheduler.database.target must specify either external (host, port, cidrs) or in-cluster (service, port, podSelector), never both or neither" -}}
  {{- end -}}
  {{- if $hasExt -}}
    {{- range $tk, $_ := $tgt -}}
      {{- if not (has $tk (list "host" "port" "cidrs")) -}}
        {{- fail (printf "unexpected key scheduler.database.target.%s" $tk) -}}
      {{- end -}}
    {{- end -}}
    {{- include "scheduler.validateQualifiedDnsName" (dict "field" "scheduler.database.target.host" "value" $tgt.host) -}}
    {{- $_ := include "scheduler.validateIntRange" (dict "field" "scheduler.database.target.port" "value" $tgt.port "min" 1024 "max" 65535) -}}
    {{- if or (not (hasKey $tgt "cidrs")) (not (kindIs "slice" $tgt.cidrs)) (eq (len $tgt.cidrs) 0) (gt (len $tgt.cidrs) 8) -}}
      {{- fail "scheduler.database.target.cidrs must be a list of 1..=8 canonical private VPC CIDRs" -}}
    {{- end -}}
    {{- $seenCidrs := dict -}}
    {{- range $ci, $cidr := $tgt.cidrs -}}
      {{- include "scheduler.validatePrivateVpcCidr" (dict "field" (printf "scheduler.database.target.cidrs[%d]" $ci) "value" $cidr) -}}
      {{- if hasKey $seenCidrs $cidr -}}
        {{- fail (printf "scheduler.database.target.cidrs[%d] duplicates CIDR %q" $ci $cidr) -}}
      {{- end -}}
      {{- $_ := set $seenCidrs $cidr true -}}
    {{- end -}}
  {{- else -}}
    {{- range $tk, $_ := $tgt -}}
      {{- if not (has $tk (list "service" "port" "podSelector")) -}}
        {{- fail (printf "unexpected key scheduler.database.target.%s" $tk) -}}
      {{- end -}}
    {{- end -}}
    {{- $pgSvcRef := required "scheduler.database.target.service is required" $tgt.service -}}
    {{- if or (not (kindIs "string" $pgSvcRef)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $pgSvcRef)) -}}
      {{- fail (printf "scheduler.database.target.service must be <namespace>/<service>, got %q" $pgSvcRef) -}}
    {{- end -}}
    {{- $pgNs := index (splitList "/" $pgSvcRef) 0 -}}
    {{- if or (eq $pgNs "default") (hasPrefix "kube-" $pgNs) (hasPrefix "stream-" $pgNs) (hasPrefix "adapter-" $pgNs) (hasPrefix "scheduler-" $pgNs) -}}
      {{- fail (printf "scheduler.database.target.service namespace %q targets a forbidden system/stream/adapter/scheduler namespace" $pgNs) -}}
    {{- end -}}
    {{- $kernelNs := index (splitList "/" $inst.core.kernel.service) 0 -}}
    {{- if eq $pgNs $kernelNs -}}
      {{- fail (printf "scheduler.database.target.service namespace %q must not target core.kernel namespace (SPEC.md section 8.6)" $pgNs) -}}
    {{- end -}}
    {{- if eq $pgNs (toString $inst.host.dns.namespace) -}}
      {{- fail (printf "scheduler.database.target.service namespace %q must not target host.dns namespace (SPEC.md section 8.6)" $pgNs) -}}
    {{- end -}}
    {{- if and (hasKey $inst.core "gateway") (kindIs "map" $inst.core.gateway) (hasKey $inst.core.gateway "service") (kindIs "string" $inst.core.gateway.service) -}}
      {{- $gwNs := index (splitList "/" $inst.core.gateway.service) 0 -}}
      {{- if eq $pgNs $gwNs -}}
        {{- fail (printf "scheduler.database.target.service namespace %q must not target model-gateway namespace (SPEC.md section 8.6)" $pgNs) -}}
      {{- end -}}
    {{- end -}}
    {{- if and (hasKey $inst.core "telemetry") (kindIs "map" $inst.core.telemetry) (hasKey $inst.core.telemetry "service") (kindIs "string" $inst.core.telemetry.service) -}}
      {{- $telNs := index (splitList "/" $inst.core.telemetry.service) 0 -}}
      {{- if eq $pgNs $telNs -}}
        {{- fail (printf "scheduler.database.target.service namespace %q must not target core.telemetry namespace (SPEC.md section 8.6)" $pgNs) -}}
      {{- end -}}
    {{- end -}}
    {{- if and (hasKey $inst.core "spiffeTrustBundleConfigMap") (kindIs "string" $inst.core.spiffeTrustBundleConfigMap) (contains "/" $inst.core.spiffeTrustBundleConfigMap) -}}
      {{- $spireNs := index (splitList "/" $inst.core.spiffeTrustBundleConfigMap) 0 -}}
      {{- if eq $pgNs $spireNs -}}
        {{- fail (printf "scheduler.database.target.service namespace %q must not target SPIRE trust-bundle namespace (SPEC.md section 8.6)" $pgNs) -}}
      {{- end -}}
    {{- end -}}
    {{- if and (hasKey $inst.core "adapters") (kindIs "map" $inst.core.adapters) (hasKey $inst.core.adapters "credentialGateway") (kindIs "map" $inst.core.adapters.credentialGateway) (hasKey $inst.core.adapters.credentialGateway "service") (kindIs "string" $inst.core.adapters.credentialGateway.service) -}}
      {{- $credGwNs := index (splitList "/" $inst.core.adapters.credentialGateway.service) 0 -}}
      {{- if eq $pgNs $credGwNs -}}
        {{- fail (printf "scheduler.database.target.service namespace %q must not target core.adapters.credentialGateway namespace (SPEC.md section 8.6)" $pgNs) -}}
      {{- end -}}
    {{- end -}}
    {{- if and (hasKey $inst "controller") (kindIs "map" $inst.controller) (hasKey $inst.controller "namespace") (eq $pgNs (toString $inst.controller.namespace)) -}}
      {{- fail (printf "scheduler.database.target.service namespace %q must not target controller namespace" $pgNs) -}}
    {{- end -}}
    {{- if and (hasKey $inst "delivery") (kindIs "map" $inst.delivery) (hasKey $inst.delivery "namespace") (eq $pgNs (toString $inst.delivery.namespace)) -}}
      {{- fail (printf "scheduler.database.target.service namespace %q must not target delivery namespace" $pgNs) -}}
    {{- end -}}
    {{- if and (hasKey $inst "entry") (kindIs "map" $inst.entry) (hasKey $inst.entry "gateway") (kindIs "string" $inst.entry.gateway) (contains "/" $inst.entry.gateway) -}}
      {{- $entryGwNs := index (splitList "/" $inst.entry.gateway) 0 -}}
      {{- if eq $pgNs $entryGwNs -}}
        {{- fail (printf "scheduler.database.target.service namespace %q must not target entry.gateway namespace (SPEC.md section 8.6)" $pgNs) -}}
      {{- end -}}
    {{- end -}}
    {{- if and (hasKey $inst "entry") (kindIs "map" $inst.entry) (hasKey $inst.entry "dataPlaneNamespace") (eq $pgNs (toString $inst.entry.dataPlaneNamespace)) -}}
      {{- fail (printf "scheduler.database.target.service namespace %q must not target entry dataPlaneNamespace" $pgNs) -}}
    {{- end -}}
    {{- if and (hasKey $inst "identity") (kindIs "map" $inst.identity) (hasKey $inst.identity "service") (kindIs "string" $inst.identity.service) -}}
      {{- $idNs := index (splitList "/" $inst.identity.service) 0 -}}
      {{- if eq $pgNs $idNs -}}
        {{- fail (printf "scheduler.database.target.service namespace %q must not target identity namespace" $pgNs) -}}
      {{- end -}}
    {{- end -}}
    {{- $_ := include "scheduler.validateIntRange" (dict "field" "scheduler.database.target.port" "value" $tgt.port "min" 1024 "max" 65535) -}}
    {{- include "scheduler.validateLabelMap" (dict "field" "scheduler.database.target.podSelector" "value" $tgt.podSelector) -}}
    {{- if gt (len $tgt.podSelector) 16 -}}
      {{- fail "scheduler.database.target.podSelector must contain at most 16 labels" -}}
    {{- end -}}
    {{- range $pk, $_ := $tgt.podSelector -}}
      {{- if or (hasPrefix "io.kubernetes." $pk) (hasPrefix "io.cilium." $pk) -}}
        {{- fail (printf "scheduler.database.target.podSelector[%q] must not use reserved io.kubernetes.* or io.cilium.* keys" $pk) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}

{{- $res := required "scheduler.resources is required" $sc.resources -}}
{{- $reqCpu := int64 (include "scheduler.cpuToMilli" (dict "field" "scheduler.resources.requests.cpu" "value" $res.requests.cpu)) -}}
{{- $limCpu := int64 (include "scheduler.cpuToMilli" (dict "field" "scheduler.resources.limits.cpu" "value" $res.limits.cpu)) -}}
{{- if gt $reqCpu $limCpu -}}
  {{- fail "scheduler.resources.requests.cpu must be <= limits.cpu" -}}
{{- end -}}
{{- $reqMem := int64 (include "scheduler.bytesToInt" (dict "field" "scheduler.resources.requests.memory" "value" $res.requests.memory)) -}}
{{- $limMem := int64 (include "scheduler.bytesToInt" (dict "field" "scheduler.resources.limits.memory" "value" $res.limits.memory)) -}}
{{- if gt $reqMem $limMem -}}
  {{- fail "scheduler.resources.requests.memory must be <= limits.memory" -}}
{{- end -}}
{{- $reqEph := int64 (include "scheduler.bytesToInt" (dict "field" "scheduler.resources.requests.ephemeralStorage" "value" $res.requests.ephemeralStorage)) -}}
{{- $limEph := int64 (include "scheduler.bytesToInt" (dict "field" "scheduler.resources.limits.ephemeralStorage" "value" $res.limits.ephemeralStorage)) -}}
{{- if gt $reqEph $limEph -}}
  {{- fail "scheduler.resources.requests.ephemeralStorage must be <= limits.ephemeralStorage" -}}
{{- end -}}
{{- end -}}
