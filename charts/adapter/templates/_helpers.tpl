{{/* Feature: WS-ENT-1 */}}
{{/* Fail-closed helpers, quantity arithmetic, and config builders for charts/adapter (SPEC.md section 8.5). */}}

{{- define "adapter.registryHostPath" -}}
{{- $raw := required "installation.registry.url is required" .Values.installation.registry.url | trimSuffix "/" -}}
{{- if hasPrefix "oci://" $raw -}}
  {{- trimPrefix "oci://" $raw -}}
{{- else if hasPrefix "https://" $raw -}}
  {{- trimPrefix "https://" $raw -}}
{{- else -}}
  {{- fail (printf "installation.registry.url must start with oci:// or https://, got %q" $raw) -}}
{{- end -}}
{{- end -}}

{{- define "adapter.validatePinnedImage" -}}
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

{{- define "adapter.validateIntRange" -}}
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

{{- define "adapter.validateSecretKey" -}}
{{- $field := .field -}}
{{- $val := .value -}}
{{- if or (not (kindIs "string" $val)) (lt (len $val) 1) (gt (len $val) 253) (not (regexMatch "^[A-Za-z0-9._-]+$" $val)) (eq $val ".") (hasPrefix ".." $val) -}}
  {{- fail (printf "%s must be a valid Kubernetes key (1..=253 chars ^[A-Za-z0-9._-]+$, not . or starting with ..), got %q" $field $val) -}}
{{- end -}}
{{- end -}}

{{- define "adapter.assertExactPinnedMapKeys" -}}
{{- $pinObj := .pinObj -}}
{{- $pinPrefix := .pinPrefix -}}
{{- $pinKey := .pinKey -}}
{{- $field := .field -}}
{{- $target := .target -}}
{{- if not (hasKey $pinObj $pinKey) -}}
  {{- fail (printf "%s.%s is required when _pinned is present (valueFile smuggling forbidden)" $pinPrefix $pinKey) -}}
{{- end -}}
{{- $pinList := index $pinObj $pinKey -}}
{{- if not (kindIs "slice" $pinList) -}}
  {{- fail (printf "%s.%s must be a list of strings (valueFile smuggling forbidden)" $pinPrefix $pinKey) -}}
{{- end -}}
{{- $seen := dict -}}
{{- range $idx, $k := $pinList -}}
  {{- if not (kindIs "string" $k) -}}
    {{- fail (printf "%s.%s[%d] must be a string (valueFile smuggling forbidden)" $pinPrefix $pinKey $idx) -}}
  {{- end -}}
  {{- if hasKey $seen $k -}}
    {{- fail (printf "duplicate key %q in %s.%s (valueFile smuggling forbidden)" $k $pinPrefix $pinKey) -}}
  {{- end -}}
  {{- $_ := set $seen $k true -}}
  {{- if not (hasKey $target $k) -}}
    {{- fail (printf "surplus pinned key %q in %s.%s not present in %s (valueFile smuggling forbidden)" $k $pinPrefix $pinKey $field) -}}
  {{- end -}}
{{- end -}}
{{- range $tk, $_ := $target -}}
  {{- if not (hasKey $seen $tk) -}}
    {{- fail (printf "unpinned %s.%s detected (valueFile smuggling forbidden)" $field $tk) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "adapter.validateDnsSubdomain" -}}
{{- $field := .field -}}
{{- $val := .value -}}
{{- if or (not (kindIs "string" $val)) (gt (len $val) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$" $val)) -}}
  {{- fail (printf "%s must be a valid RFC 1123 DNS subdomain, got %q" $field $val) -}}
{{- end -}}
{{- end -}}

{{- define "adapter.validateQualifiedDnsName" -}}
{{- $field := .field -}}
{{- $val := .value -}}
{{- if or (not (kindIs "string" $val)) (lt (len $val) 3) (gt (len $val) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$" $val)) (regexMatch "^([0-9]{1,3}\\.){3}[0-9]{1,3}$" $val) -}}
  {{- fail (printf "%s must be a valid qualified DNS name (no wildcards or IP literals), got %q" $field $val) -}}
{{- end -}}
{{- end -}}

{{- define "adapter.validatePrivateVpcCidr" -}}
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

{{- define "adapter.validateLabelMap" -}}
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

{{- define "adapter.assertDisjointSelectors" -}}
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

{{- /* Parses a CPU quantity (e.g. "50m", "1", "0.25") into positive integer millicores. */ -}}
{{- define "adapter.cpuToMilli" -}}
{{- $field := .field -}}
{{- $raw := .value -}}
{{- if or (not (kindIs "string" $raw)) (not (regexMatch "^([1-9][0-9]*m|[1-9][0-9]*(\\.[0-9]{1,3})?|0\\.([1-9][0-9]{0,2}|0[1-9][0-9]?|00[1-9]))$" $raw)) -}}
  {{- fail (printf "%s must be a valid positive CPU quantity, got %q" $field $raw) -}}
{{- end -}}
{{- if hasSuffix "m" $raw -}}
  {{- $mStr := trimSuffix "m" $raw -}}
  {{- if gt (len $mStr) 18 -}}
    {{- fail (printf "%s (%q) overflows safe int64 millicore range" $field $raw) -}}
  {{- end -}}
  {{- printf "%d" (int64 $mStr) -}}
{{- else if contains "." $raw -}}
  {{- $parts := splitList "." $raw -}}
  {{- $wholeStr := index $parts 0 -}}
  {{- if gt (len $wholeStr) 15 -}}
    {{- fail (printf "%s (%q) overflows safe int64 millicore range" $field $raw) -}}
  {{- end -}}
  {{- $whole := int64 $wholeStr -}}
  {{- $fracStr := index $parts 1 -}}
  {{- $fracLen := len $fracStr -}}
  {{- $fracNorm := regexReplaceAll "^0+" $fracStr "" | default "0" -}}
  {{- $fracVal := int64 $fracNorm -}}
  {{- $scale := 1 -}}
  {{- if eq $fracLen 1 -}}{{- $scale = 100 -}}{{- else if eq $fracLen 2 -}}{{- $scale = 10 -}}{{- end -}}
  {{- printf "%d" (add (mul $whole 1000) (mul $fracVal $scale)) -}}
{{- else -}}
  {{- if or (gt (len $raw) 16) (gt (int64 $raw) (int64 9000000000000000)) -}}
    {{- fail (printf "%s (%q) overflows safe int64 millicore range" $field $raw) -}}
  {{- end -}}
  {{- printf "%d" (mul (int64 $raw) 1000) -}}
{{- end -}}
{{- end -}}

{{- /* Parses a byte quantity (e.g. "64Mi", "1Gi", "500M") into exact positive int64 bytes using pure integer arithmetic (zero float64 rounding or unchecked int64 overflow). */ -}}
{{- define "adapter.bytesToInt" -}}
{{- $field := .field -}}
{{- $raw := .value -}}
{{- if or (not (kindIs "string" $raw)) (not (regexMatch "^([1-9][0-9]*(\\.[0-9]+)?|0\\.0*[1-9][0-9]*)(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E)$" $raw)) -}}
  {{- fail (printf "%s must be a valid positive byte quantity, got %q" $field $raw) -}}
{{- end -}}
{{- $unit := regexFind "(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E)$" $raw -}}
{{- $numStr := trimSuffix $unit $raw -}}
{{- $mult := int64 1 -}}
{{- if eq $unit "Ki" -}}{{- $mult = int64 1024 -}}
{{- else if eq $unit "Mi" -}}{{- $mult = int64 1048576 -}}
{{- else if eq $unit "Gi" -}}{{- $mult = int64 1073741824 -}}
{{- else if eq $unit "Ti" -}}{{- $mult = int64 1099511627776 -}}
{{- else if eq $unit "Pi" -}}{{- $mult = int64 1125899906842624 -}}
{{- else if eq $unit "Ei" -}}{{- $mult = int64 1152921504606846976 -}}
{{- else if eq $unit "k" -}}{{- $mult = int64 1000 -}}
{{- else if eq $unit "M" -}}{{- $mult = int64 1000000 -}}
{{- else if eq $unit "G" -}}{{- $mult = int64 1000000000 -}}
{{- else if eq $unit "T" -}}{{- $mult = int64 1000000000000 -}}
{{- else if eq $unit "P" -}}{{- $mult = int64 1000000000000000 -}}
{{- else if eq $unit "E" -}}{{- $mult = int64 1000000000000000000 -}}
{{- end -}}
{{- $maxInt64 := int64 9223372036854775807 -}}
{{- $maxWhole := div $maxInt64 $mult -}}
{{- $parts := splitList "." $numStr -}}
{{- $wholeStr := regexReplaceAll "^0+" (index $parts 0) "" | default "0" -}}
{{- if gt (len $wholeStr) 18 -}}
  {{- fail (printf "%s (%q) overflows int64 byte range" $field $raw) -}}
{{- end -}}
{{- $whole := int64 $wholeStr -}}
{{- if gt $whole $maxWhole -}}
  {{- fail (printf "%s (%q) overflows int64 byte range" $field $raw) -}}
{{- end -}}
{{- $wholeBytes := mul $whole $mult -}}
{{- $fracCeil := int64 0 -}}
{{- if gt (len $parts) 1 -}}
  {{- $fracTrim := regexReplaceAll "0+$" (index $parts 1) "" -}}
  {{- if gt (len $fracTrim) 0 -}}
    {{- $mQuot := div $mult 10 -}}
    {{- $mRem := mod $mult 10 -}}
    {{- $q := int64 0 -}}
    {{- $hasRem := false -}}
    {{- $flen := len $fracTrim -}}
    {{- range $rev := until $flen -}}
      {{- $idx := sub (sub $flen 1) $rev -}}
      {{- $d := int64 (substr (int $idx) (int (add $idx 1)) $fracTrim) -}}
      {{- $t := add (mul $d $mRem) $q -}}
      {{- if gt (mod $t 10) 0 -}}{{- $hasRem = true -}}{{- end -}}
      {{- $q = add (mul $d $mQuot) (div $t 10) -}}
    {{- end -}}
    {{- $fracCeil = $q -}}
    {{- if $hasRem -}}{{- $fracCeil = add $fracCeil 1 -}}{{- end -}}
  {{- end -}}
{{- end -}}
{{- if gt $fracCeil (sub $maxInt64 $wholeBytes) -}}
  {{- fail (printf "%s (%q) overflows int64 byte range" $field $raw) -}}
{{- end -}}
{{- printf "%d" (add $wholeBytes $fracCeil) -}}
{{- end -}}

{{- define "adapter.formatBytes" -}}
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

{{- define "adapter.namespace" -}}
{{- printf "adapter-%s" .Values.adapter.name -}}
{{- end -}}

{{- define "adapter.dbServiceName" -}}
{{- index (splitList "/" .Values.adapter.databaseTarget.service) 1 -}}
{{- end -}}

{{- define "adapter.runAsUser" -}}
{{- $raw := 65532 -}}
{{- if hasKey .Values.adapter "runAsUser" -}}
  {{- $candidate := index .Values.adapter "runAsUser" -}}
  {{- if not (kindIs "invalid" $candidate) -}}
    {{- $raw = $candidate -}}
  {{- end -}}
{{- end -}}
{{- include "adapter.validateIntRange" (dict "field" "adapter.runAsUser" "value" $raw "min" 1 "max" 65535) -}}
{{- end -}}

{{- define "adapter.hooksEnabled" -}}
{{- $ad := .Values.adapter -}}
{{- if or (eq $ad.kind "reference-pg") (eq $ad.kind "gateway") -}}
false
{{- else -}}
  {{- $default := eq $ad.kind "schema-pg" -}}
  {{- if and (hasKey $ad "hooks") (kindIs "map" $ad.hooks) (hasKey $ad.hooks "enabled") -}}
    {{- $en := index $ad.hooks "enabled" -}}
    {{- if not (kindIs "bool" $en) -}}
      {{- fail "adapter.hooks.enabled must be a boolean" -}}
    {{- end -}}
    {{- if $en }}true{{ else }}false{{ end -}}
  {{- else -}}
    {{- if $default }}true{{ else }}false{{ end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "adapter.migrationDeadline" -}}
{{- $ad := .Values.adapter -}}
{{- $val := 240 -}}
{{- if and (hasKey $ad "hooks") (kindIs "map" $ad.hooks) (hasKey $ad.hooks "migrationDeadlineSeconds") -}}
  {{- $val = index $ad.hooks "migrationDeadlineSeconds" -}}
{{- end -}}
{{- include "adapter.validateIntRange" (dict "field" "adapter.hooks.migrationDeadlineSeconds" "value" $val "min" 30 "max" 540) -}}
{{- end -}}

{{- define "adapter.catalogSyncDeadline" -}}
{{- $ad := .Values.adapter -}}
{{- $val := 240 -}}
{{- if and (hasKey $ad "hooks") (kindIs "map" $ad.hooks) (hasKey $ad.hooks "catalogSyncDeadlineSeconds") -}}
  {{- $val = index $ad.hooks "catalogSyncDeadlineSeconds" -}}
{{- end -}}
{{- include "adapter.validateIntRange" (dict "field" "adapter.hooks.catalogSyncDeadlineSeconds" "value" $val "min" 30 "max" 540) -}}
{{- end -}}

{{- define "adapter.rolesPrebootstrapped" -}}
{{- $ad := .Values.adapter -}}
{{- if or (eq $ad.kind "reference-pg") (eq $ad.kind "gateway") -}}
false
{{- else -}}
  {{- $default := eq $ad.kind "schema-pg-rds" -}}
  {{- if and (hasKey $ad "hooks") (kindIs "map" $ad.hooks) (hasKey $ad.hooks "rolesPrebootstrapped") -}}
    {{- $rp := index $ad.hooks "rolesPrebootstrapped" -}}
    {{- if not (kindIs "bool" $rp) -}}
      {{- fail "adapter.hooks.rolesPrebootstrapped must be a boolean" -}}
    {{- end -}}
    {{- if $rp }}true{{ else }}false{{ end -}}
  {{- else -}}
    {{- if $default }}true{{ else }}false{{ end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "adapter.spiffeId" -}}
{{- printf "spiffe://%s/adapter/%s" .Values.installation.core.trustDomain .Values.adapter.name -}}
{{- end -}}

{{- define "adapter.extraCallerSpiffeIds" -}}
{{- $ids := list -}}
{{- range $caller := (.Values.adapter.extraCallers | default list) -}}
  {{- if and (hasKey $caller "spiffeId") (not (empty $caller.spiffeId)) -}}
    {{- $ids = append $ids $caller.spiffeId -}}
  {{- end -}}
{{- end -}}
{{- join "," $ids -}}
{{- end -}}

{{- define "adapter.commonLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/adapter" $prefix | quote }}: {{ .Values.adapter.name | quote }}
app.kubernetes.io/part-of: workspace-layer
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- end -}}

{{- define "adapter.bindingPodLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
app.kubernetes.io/name: binding-adapter
app.kubernetes.io/instance: {{ .Values.adapter.name | quote }}
app.kubernetes.io/component: binding-adapter
app.kubernetes.io/part-of: workspace-layer
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/adapter" $prefix | quote }}: {{ .Values.adapter.name | quote }}
{{ printf "%s/task" $prefix | quote }}: betrieb
{{- end -}}

{{- define "adapter.dbPodLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
app.kubernetes.io/name: reference-pg-db
app.kubernetes.io/instance: {{ .Values.adapter.name | quote }}
app.kubernetes.io/component: reference-pg-db
app.kubernetes.io/part-of: workspace-layer
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/adapter" $prefix | quote }}: {{ .Values.adapter.name | quote }}
{{ printf "%s/task" $prefix | quote }}: betrieb
{{- end -}}

{{- define "adapter.schemaPgDbPodLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
app.kubernetes.io/name: schema-pg-db
app.kubernetes.io/instance: {{ .Values.adapter.name | quote }}
app.kubernetes.io/component: schema-pg-db
app.kubernetes.io/part-of: workspace-layer
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/adapter" $prefix | quote }}: {{ .Values.adapter.name | quote }}
{{ printf "%s/task" $prefix | quote }}: betrieb
{{- end -}}

{{- define "adapter.schemaMigratePodLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
app.kubernetes.io/name: schema-migrate
app.kubernetes.io/instance: {{ .Values.adapter.name | quote }}
app.kubernetes.io/component: schema-migrate
app.kubernetes.io/part-of: workspace-layer
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/adapter" $prefix | quote }}: {{ .Values.adapter.name | quote }}
{{ printf "%s/task" $prefix | quote }}: betrieb
{{- end -}}

{{- define "adapter.catalogSyncPodLabels" -}}
{{- $prefix := .Values.installation.labelPrefix -}}
app.kubernetes.io/name: catalog-sync
app.kubernetes.io/instance: {{ .Values.adapter.name | quote }}
app.kubernetes.io/component: catalog-sync
app.kubernetes.io/part-of: workspace-layer
{{ printf "%s/installation" $prefix | quote }}: {{ .Values.installation.name | quote }}
{{ printf "%s/adapter" $prefix | quote }}: {{ .Values.adapter.name | quote }}
{{ printf "%s/task" $prefix | quote }}: betrieb
{{- end -}}

{{- define "adapter.bindingJson" -}}
{{- pick .Values "name" "system" "level" "backends" "types" "failure" "contract" | toJson -}}
{{- end -}}

{{- define "adapter.keysJson" -}}
{{- pick .Values "keys" | toJson -}}
{{- end -}}

{{- define "adapter.spiffeHelperConf" -}}
agent_address = "/spiffe-workload-api/spire-agent.sock"
cert_dir = "/var/run/adapter/svid"
svid_file_name = "svid.pem"
svid_key_file_name = "svid_key.pem"
svid_bundle_file_name = "svid_bundle.pem"
cert_file_mode = 0644
key_file_mode = 0600
add_intermediates_to_bundle = false
include_federated_domains = false
{{- end -}}

{{- define "adapter.referencePgInitScript" -}}
#!/bin/sh
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
CREATE SCHEMA IF NOT EXISTS "{{ .Values.adapter.schema }}";
EOSQL

cat > "$PGDATA/pg_hba.conf" <<'EOF'
local   all             postgres                                peer
local   all             all                                     scram-sha-256
hostssl all             all             0.0.0.0/0               scram-sha-256
hostssl all             all             ::/0                    scram-sha-256
EOF
{{- end -}}

{{- define "adapter.schemaPgInitScript" -}}
#!/bin/sh
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
CREATE EXTENSION IF NOT EXISTS btree_gist WITH SCHEMA public;
EOSQL

cat > "$PGDATA/pg_hba.conf" <<'EOF'
local   all             postgres                                peer
local   all             all                                     scram-sha-256
hostssl all             all             0.0.0.0/0               scram-sha-256
hostssl all             all             ::/0                    scram-sha-256
EOF
{{- end -}}

{{- define "adapter.validateSecretKeyRefObj" -}}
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
{{- include "adapter.validateDnsSubdomain" (dict "field" (printf "%s.name" $field) "value" $obj.name) -}}
{{- include "adapter.validateSecretKey" (dict "field" (printf "%s.key" $field) "value" $obj.key) -}}
{{- end -}}

{{- define "adapter.validateConfigMapKeyRefObj" -}}
{{- $field := .field -}}
{{- $obj := .value -}}
{{- $requireKey := true -}}
{{- if hasKey . "requireKey" -}}
  {{- $requireKey = .requireKey -}}
{{- end -}}
{{- if or (not (kindIs "map" $obj)) (empty $obj) -}}
  {{- fail (printf "%s must be an object with name%s" $field (ternary " and key" " (and optional key)" $requireKey)) -}}
{{- end -}}
{{- range $k, $_ := $obj -}}
  {{- if not (has $k (list "name" "key")) -}}
    {{- fail (printf "unexpected key %s.%s" $field $k) -}}
  {{- end -}}
{{- end -}}
{{- include "adapter.validateDnsSubdomain" (dict "field" (printf "%s.name" $field) "value" $obj.name) -}}
{{- if has $obj.name (list "adapter-config" "adapter-spiffe-helper" "reference-pg-init" "schema-pg-init" "kube-root-ca.crt") -}}
  {{- fail (printf "%s.name %q collides with a chart-owned or system ConfigMap (W6)" $field $obj.name) -}}
{{- end -}}
{{- if or $requireKey (hasKey $obj "key") -}}
  {{- include "adapter.validateSecretKey" (dict "field" (printf "%s.key" $field) "value" (index $obj "key")) -}}
{{- end -}}
{{- end -}}

{{- define "adapter.requireInputs" -}}
{{- if or (not (kindIs "map" .Values.installation)) (empty .Values.installation) -}}
  {{- fail "installation values are required" -}}
{{- end -}}
{{- if or (not (kindIs "map" .Values.adapter)) (empty .Values.adapter) -}}
  {{- fail "adapter values are required" -}}
{{- end -}}
{{- $inst := .Values.installation -}}
{{- $ad := .Values.adapter -}}

{{- $instName := required "installation.name is required" $inst.name -}}
{{- if or (not (kindIs "string" $instName)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $instName)) -}}
  {{- fail (printf "installation.name must be an RFC 1123 DNS label, got %q" $instName) -}}
{{- end -}}
{{- $prefix := required "installation.labelPrefix is required" $inst.labelPrefix -}}
{{- if or (not (kindIs "string" $prefix)) (gt (len $prefix) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$" $prefix)) -}}
  {{- fail (printf "installation.labelPrefix must be a qualified DNS name, got %q" $prefix) -}}
{{- end -}}
{{- $regHostPath := include "adapter.registryHostPath" . -}}

{{- if or (not (hasKey $inst "core")) (not (kindIs "map" $inst.core)) (empty $inst.core) -}}
  {{- fail "installation.core is required for charts/adapter" -}}
{{- end -}}
{{- $core := $inst.core -}}
{{- if or (not (hasKey $core "adapters")) (not (kindIs "map" $core.adapters)) (empty $core.adapters) -}}
  {{- fail "installation.core.adapters is required for charts/adapter" -}}
{{- end -}}
{{- $coreAdapters := $core.adapters -}}

{{- $td := toString (required "installation.core.trustDomain is required" $core.trustDomain) -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9._-]{0,253}[a-z0-9])?$" $td) -}}
  {{- fail (printf "invalid installation.core.trustDomain %q" $td) -}}
{{- end -}}
{{- $kid := toString (required "installation.core.kernelSpiffeId is required" $core.kernelSpiffeId) -}}
{{- $tdPrefix := printf "spiffe://%s/" $td -}}
{{- if or (not (hasPrefix $tdPrefix $kid)) (contains "*" $kid) (contains ".." $kid) -}}
  {{- fail (printf "installation.core.kernelSpiffeId %q must lie under %s" $kid $tdPrefix) -}}
{{- end -}}
{{- $kidPath := trimPrefix $tdPrefix $kid -}}
{{- if or (eq $kidPath "") (hasPrefix "/" $kidPath) (hasSuffix "/" $kidPath) (contains "//" $kidPath) (eq $kidPath "stream") (hasPrefix "stream/" $kidPath) (eq $kidPath "adapter") (hasPrefix "adapter/" $kidPath) -}}
  {{- fail (printf "installation.core.kernelSpiffeId %q must have a non-empty non-reserved path outside /stream and /adapter" $kid) -}}
{{- end -}}

{{- if or (not (hasKey $core "kernel")) (not (kindIs "map" $core.kernel)) -}}
  {{- fail "installation.core.kernel is required" -}}
{{- end -}}
{{- $kernelSvc := required "installation.core.kernel.service is required" $core.kernel.service -}}
{{- if or (not (kindIs "string" $kernelSvc)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $kernelSvc)) -}}
  {{- fail (printf "installation.core.kernel.service must be namespace/service, got %q" $kernelSvc) -}}
{{- end -}}
{{- $kernelNs := index (splitList "/" $kernelSvc) 0 -}}
{{- if or (hasPrefix "stream-" $kernelNs) (hasPrefix "adapter-" $kernelNs) -}}
  {{- fail (printf "installation.core.kernel.service namespace %q must not use reserved stream-* or adapter-* prefix" $kernelNs) -}}
{{- end -}}
{{- include "adapter.validateLabelMap" (dict "field" "installation.core.kernel.podSelector" "value" $core.kernel.podSelector) -}}

{{- if or (not (hasKey $inst "host")) (not (kindIs "map" $inst.host)) -}}
  {{- fail "installation.host is required" -}}
{{- end -}}
{{- $cniKind := required "installation.host.cniPolicyKind is required" $inst.host.cniPolicyKind -}}
{{- if ne $cniKind "CiliumNetworkPolicy" -}}
  {{- fail (printf "unsupported installation.host.cniPolicyKind %q (v1 supports CiliumNetworkPolicy only)" $cniKind) -}}
{{- end -}}
{{- if or (not (hasKey $inst.host "dns")) (not (kindIs "map" $inst.host.dns)) -}}
  {{- fail "installation.host.dns is required" -}}
{{- end -}}
{{- $dnsNs := required "installation.host.dns.namespace is required" $inst.host.dns.namespace -}}
{{- if or (not (kindIs "string" $dnsNs)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $dnsNs)) -}}
  {{- fail (printf "installation.host.dns.namespace must be an RFC 1123 DNS label, got %q" $dnsNs) -}}
{{- end -}}
{{- include "adapter.validateLabelMap" (dict "field" "installation.host.dns.podSelector" "value" $inst.host.dns.podSelector) -}}
{{- $_ := include "adapter.validateIntRange" (dict "field" "installation.host.dns.port" "value" $inst.host.dns.port "min" 1 "max" 65535) -}}

{{- $psaVer := required "installation.core.adapters.podSecurityVersion is required" $coreAdapters.podSecurityVersion -}}
{{- if or (not (kindIs "string" $psaVer)) (not (regexMatch "^v1\\.(29|[3-9][0-9])$" $psaVer)) -}}
  {{- fail (printf "installation.core.adapters.podSecurityVersion must match ^v1\\.(29|[3-9][0-9])$, got %q" $psaVer) -}}
{{- end -}}
{{- include "adapter.validatePinnedImage" (dict "field" "installation.core.adapters.spiffeHelperImage" "value" $coreAdapters.spiffeHelperImage "registryHostPath" $regHostPath) -}}
{{- include "adapter.validateLabelMap" (dict "field" "installation.core.adapters.nodeSelector" "value" $coreAdapters.nodeSelector) -}}
{{- if and (hasKey $inst "pools") (kindIs "map" $inst.pools) -}}
  {{- if and (hasKey $inst.pools "shared") (kindIs "map" $inst.pools.shared) (hasKey $inst.pools.shared "nodeSelector") (kindIs "map" $inst.pools.shared.nodeSelector) (gt (len $inst.pools.shared.nodeSelector) 0) -}}
    {{- include "adapter.assertDisjointSelectors" (dict "aName" "installation.core.adapters.nodeSelector" "a" $coreAdapters.nodeSelector "bName" "installation.pools.shared.nodeSelector" "b" $inst.pools.shared.nodeSelector) -}}
  {{- end -}}
  {{- if and (hasKey $inst.pools "controlPlane") (kindIs "map" $inst.pools.controlPlane) (hasKey $inst.pools.controlPlane "nodeSelector") (kindIs "map" $inst.pools.controlPlane.nodeSelector) (gt (len $inst.pools.controlPlane.nodeSelector) 0) -}}
    {{- include "adapter.assertDisjointSelectors" (dict "aName" "installation.core.adapters.nodeSelector" "a" $coreAdapters.nodeSelector "bName" "installation.pools.controlPlane.nodeSelector" "b" $inst.pools.controlPlane.nodeSelector) -}}
  {{- end -}}
{{- end -}}
{{- if hasKey $coreAdapters "tolerations" -}}
  {{- $tols := index $coreAdapters "tolerations" -}}
  {{- if not (kindIs "slice" $tols) -}}
    {{- fail "installation.core.adapters.tolerations must be a list when present" -}}
  {{- end -}}
  {{- if gt (len $tols) 8 -}}
    {{- fail "installation.core.adapters.tolerations must contain at most 8 entries" -}}
  {{- end -}}
  {{- range $tIdx, $tol := $tols -}}
    {{- if not (kindIs "map" $tol) -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d] must be an object" $tIdx) -}}
    {{- end -}}
    {{- range $tk, $_ := $tol -}}
      {{- if not (has $tk (list "key" "operator" "value" "effect")) -}}
        {{- fail (printf "unexpected key installation.core.adapters.tolerations[%d].%s" $tIdx $tk) -}}
      {{- end -}}
    {{- end -}}
    {{- if not (hasKey $tol "key") -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].key is required" $tIdx) -}}
    {{- end -}}
    {{- $tKey := index $tol "key" -}}
    {{- if or (not (kindIs "string" $tKey)) (lt (len $tKey) 1) (gt (len $tKey) 317) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $tKey)) -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].key must be a non-empty valid Kubernetes taint key, got %v" $tIdx $tKey) -}}
    {{- end -}}
    {{- $tKeyParts := splitList "/" $tKey -}}
    {{- if and (eq (len $tKeyParts) 2) (gt (len (index $tKeyParts 0)) 253) -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].key prefix exceeds 253 characters" $tIdx) -}}
    {{- end -}}
    {{- if not (hasKey $tol "operator") -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].operator is required" $tIdx) -}}
    {{- end -}}
    {{- $tOp := index $tol "operator" -}}
    {{- if or (not (kindIs "string" $tOp)) (and (ne $tOp "Equal") (ne $tOp "Exists")) -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].operator must be Equal or Exists, got %v" $tIdx $tOp) -}}
    {{- end -}}
    {{- if not (hasKey $tol "effect") -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].effect is required" $tIdx) -}}
    {{- end -}}
    {{- $tEff := index $tol "effect" -}}
    {{- if or (not (kindIs "string" $tEff)) (and (ne $tEff "NoSchedule") (ne $tEff "PreferNoSchedule") (ne $tEff "NoExecute")) -}}
      {{- fail (printf "installation.core.adapters.tolerations[%d].effect must be NoSchedule, PreferNoSchedule, or NoExecute, got %v" $tIdx $tEff) -}}
    {{- end -}}
    {{- if eq $tOp "Equal" -}}
      {{- if not (hasKey $tol "value") -}}
        {{- fail (printf "installation.core.adapters.tolerations[%d].value is required when operator is Equal" $tIdx) -}}
      {{- end -}}
      {{- $tVal := index $tol "value" -}}
      {{- if or (not (kindIs "string" $tVal)) (lt (len $tVal) 1) (gt (len $tVal) 63) (not (regexMatch "^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$" $tVal)) -}}
        {{- fail (printf "installation.core.adapters.tolerations[%d].value must be a non-empty valid Kubernetes taint value, got %v" $tIdx $tVal) -}}
      {{- end -}}
    {{- else -}}
      {{- if hasKey $tol "value" -}}
        {{- fail (printf "installation.core.adapters.tolerations[%d].value must be omitted when operator is Exists" $tIdx) -}}
      {{- end -}}
    {{- end -}}
    {{- range $prevIdx, $prevTol := $tols -}}
      {{- if and (lt $prevIdx $tIdx) (eq (toJson $prevTol) (toJson $tol)) -}}
        {{- fail (printf "installation.core.adapters.tolerations[%d] duplicates entry [%d]" $tIdx $prevIdx) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}

{{- /* Validate adapter declaration fields strictly across the four admitted kinds. */ -}}
{{- $adName := required "adapter.name is required" $ad.name -}}
{{- if or (not (kindIs "string" $adName)) (not (regexMatch "^[a-z]([a-z0-9-]{0,43}[a-z0-9])?$" $adName)) -}}
  {{- fail (printf "adapter.name must be a 1..=45 char RFC 1035 label, got %q" $adName) -}}
{{- end -}}
{{- $lc := required "adapter.lifecycle is required" $ad.lifecycle -}}
{{- if not (has $lc (list "active" "disabled")) -}}
  {{- fail (printf "adapter.lifecycle must be active or disabled, got %q" $lc) -}}
{{- end -}}
{{- $kind := required "adapter.kind is required" $ad.kind -}}
{{- if not (has $kind (list "reference-pg" "schema-pg" "schema-pg-rds" "gateway")) -}}
  {{- fail (printf "adapter.kind %q is refused fail-closed: admitted kinds are reference-pg, schema-pg, schema-pg-rds, and gateway (SPEC.md section 8.5)" $kind) -}}
{{- end -}}

{{- $commonKeys := list "name" "lifecycle" "kind" "image" "port" "replicas" "runAsUser" "resources" "extraCallers" -}}
{{- $allowedKeys := $commonKeys -}}
{{- if eq $kind "reference-pg" -}}
  {{- $allowedKeys = concat $commonKeys (list "schema" "databaseImage" "databaseTarget" "databaseSecret" "databaseTlsSecret" "databaseCaConfigMap") -}}
{{- else if eq $kind "schema-pg" -}}
  {{- $allowedKeys = concat $commonKeys (list "databaseImage" "databaseTarget" "databaseStorage" "databaseSecret" "databaseTlsSecret" "databaseCaConfigMap" "schemaBundleConfigMap" "catalogBundleConfigMap" "sealSecret" "assertionKeysSecret" "migrationSecret" "catalogSecret" "hooks") -}}
{{- else if eq $kind "schema-pg-rds" -}}
  {{- $allowedKeys = concat $commonKeys (list "rdsTarget" "databaseSecret" "databaseCaConfigMap" "schemaBundleConfigMap" "catalogBundleConfigMap" "sealSecret" "assertionKeysSecret" "migrationSecret" "catalogSecret" "hooks") -}}
{{- else if eq $kind "gateway" -}}
  {{- $allowedKeys = concat $commonKeys (list "env") -}}
{{- end -}}
{{- range $ak, $_ := $ad -}}
  {{- if not (has $ak $allowedKeys) -}}
    {{- fail (printf "unexpected or forbidden key adapter.%s for kind %q" $ak $kind) -}}
  {{- end -}}
{{- end -}}

{{- include "adapter.validatePinnedImage" (dict "field" "adapter.image" "value" $ad.image "registryHostPath" $regHostPath) -}}
{{- $adPort := int64 (include "adapter.validateIntRange" (dict "field" "adapter.port" "value" $ad.port "min" 1024 "max" 65535)) -}}
{{- $_ := include "adapter.validateIntRange" (dict "field" "adapter.replicas" "value" $ad.replicas "min" 1 "max" 4) -}}
{{- $_ := include "adapter.runAsUser" . -}}

{{- /* SF1: enforce installation.core.adapters.declared[] parity (name, port, optional kind) unconditionally. */ -}}
{{- if or (not (hasKey $coreAdapters "declared")) (not (kindIs "slice" (index $coreAdapters "declared"))) -}}
  {{- fail "installation.core.adapters.declared is required and must be a list (SPEC.md section 8.5)" -}}
{{- end -}}
{{- $declaredList := index $coreAdapters "declared" -}}
{{- $declMatched := false -}}
{{- range $declEntry := $declaredList -}}
  {{- if and (kindIs "map" $declEntry) (hasKey $declEntry "name") (eq (toString $declEntry.name) $adName) -}}
    {{- $declMatched = true -}}
    {{- $declPort := int64 (include "adapter.validateIntRange" (dict "field" "installation.core.adapters.declared[].port" "value" $declEntry.port "min" 1024 "max" 65535)) -}}
    {{- if ne $declPort $adPort -}}
      {{- fail (printf "adapter.port (%d) must match installation.core.adapters.declared[%q].port (%d)" $adPort $adName $declPort) -}}
    {{- end -}}
    {{- if hasKey $declEntry "kind" -}}
      {{- if ne (toString $declEntry.kind) $kind -}}
        {{- fail (printf "adapter.kind (%q) must match installation.core.adapters.declared[%q].kind (%q)" $kind $adName (toString $declEntry.kind)) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if not $declMatched -}}
  {{- fail (printf "adapter.name %q is not listed in installation.core.adapters.declared[]" $adName) -}}
{{- end -}}

{{- /* M6: when rendered via Argo CD ApplicationSet valuesObject (_pinned present, non-null across StrategicMergePatch),
       fail closed if lower-precedence valueFiles (binding.json/keys.json) inject any unpinned installation.* or adapter.* key,
       including sibling keys inside free-form selector maps. */ -}}
{{- if hasKey .Values "_pinned" -}}
  {{- $pinned := index .Values "_pinned" -}}
  {{- if not (kindIs "map" $pinned) -}}
    {{- fail "_pinned must be an object" -}}
  {{- end -}}
  {{- range $pk, $_ := $pinned -}}
    {{- if not (has $pk (list "installation" "adapter")) -}}
      {{- fail (printf "unexpected key _pinned.%s" $pk) -}}
    {{- end -}}
  {{- end -}}
  {{- $pinInst := index $pinned "installation" -}}
  {{- $pinAd := index $pinned "adapter" -}}
  {{- if or (not (kindIs "map" $pinInst)) (not (kindIs "map" $pinAd)) -}}
    {{- fail "_pinned.installation and _pinned.adapter must be objects" -}}
  {{- end -}}
  {{- range $pik, $_ := $pinInst -}}
    {{- if not (has $pik (list "controller" "delivery" "entryGateway" "entryDataPlane" "identity" "coreGateway" "coreTelemetry" "spiffeTrustBundleConfigMap" "credentialGateway" "credentialGatewaySpiffeId" "dnsPodSelectorKeys" "controlPlaneNodeSelectorKeys" "sharedNodeSelectorKeys" "kernelPodSelectorKeys" "adapterNodeSelectorKeys" "credentialGatewayPodSelectorKeys")) -}}
      {{- fail (printf "unexpected key _pinned.installation.%s" $pik) -}}
    {{- end -}}
  {{- end -}}
  {{- range $pak, $_ := $pinAd -}}
    {{- if not (has $pak (list "databaseStorageClassName" "catalogBundleConfigMap" "catalogSecret" "migrationSecret" "hooks" "hooksEnabled" "hooksMigrationDeadline" "hooksCatalogSyncDeadline" "hooksRolesPrebootstrapped" "env" "envKeys" "extraCallersCount")) -}}
      {{- fail (printf "unexpected key _pinned.adapter.%s" $pak) -}}
    {{- end -}}
  {{- end -}}
  {{- $allowedInstKeys := list "name" "factory" "labelPrefix" "registry" "host" "pools" "core" -}}
  {{- if index $pinInst "controller" -}}{{- $allowedInstKeys = append $allowedInstKeys "controller" -}}{{- end -}}
  {{- if index $pinInst "delivery" -}}{{- $allowedInstKeys = append $allowedInstKeys "delivery" -}}{{- end -}}
  {{- if or (index $pinInst "entryGateway") (index $pinInst "entryDataPlane") -}}{{- $allowedInstKeys = append $allowedInstKeys "entry" -}}{{- end -}}
  {{- if index $pinInst "identity" -}}{{- $allowedInstKeys = append $allowedInstKeys "identity" -}}{{- end -}}
  {{- range $ik, $_ := $inst -}}
    {{- if not (has $ik $allowedInstKeys) -}}
      {{- fail (printf "unpinned installation.%s detected (valueFile smuggling forbidden)" $ik) -}}
    {{- end -}}
  {{- end -}}
  {{- if hasKey $inst "entry" -}}
    {{- range $ek, $_ := $inst.entry -}}
      {{- if and (eq $ek "gateway") (not (index $pinInst "entryGateway")) -}}
        {{- fail "unpinned installation.entry.gateway detected (valueFile smuggling forbidden)" -}}
      {{- else if and (eq $ek "dataPlaneNamespace") (not (index $pinInst "entryDataPlane")) -}}
        {{- fail "unpinned installation.entry.dataPlaneNamespace detected (valueFile smuggling forbidden)" -}}
      {{- else if not (has $ek (list "gateway" "dataPlaneNamespace")) -}}
        {{- fail (printf "unpinned installation.entry.%s detected (valueFile smuggling forbidden)" $ek) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- $allowedCoreKeys := list "kernel" "trustDomain" "kernelSpiffeId" "controllerSpiffeId" "adapters" -}}
  {{- if index $pinInst "coreGateway" -}}{{- $allowedCoreKeys = append $allowedCoreKeys "gateway" -}}{{- end -}}
  {{- if index $pinInst "coreTelemetry" -}}{{- $allowedCoreKeys = append $allowedCoreKeys "telemetry" -}}{{- end -}}
  {{- if index $pinInst "spiffeTrustBundleConfigMap" -}}{{- $allowedCoreKeys = append $allowedCoreKeys "spiffeTrustBundleConfigMap" -}}{{- end -}}
  {{- $pinSchedNames := list -}}
  {{- if hasKey .Values "_pinnedCoreSchedulers" -}}
    {{- $rawPinScheds := index .Values "_pinnedCoreSchedulers" -}}
    {{- if not (kindIs "slice" $rawPinScheds) -}}
      {{- fail "_pinnedCoreSchedulers must be a list of scheduler names" -}}
    {{- end -}}
    {{- if gt (len $rawPinScheds) 32 -}}
      {{- fail "_pinnedCoreSchedulers must contain at most 32 entries" -}}
    {{- end -}}
    {{- $seenPinSched := dict -}}
    {{- range $psIdx, $psName := $rawPinScheds -}}
      {{- if or (not (kindIs "string" $psName)) (not (regexMatch "^[a-z]([a-z0-9-]{0,43}[a-z0-9])?$" $psName)) -}}
        {{- fail (printf "_pinnedCoreSchedulers[%d] must be a valid scheduler name, got %v" $psIdx $psName) -}}
      {{- end -}}
      {{- if hasKey $seenPinSched $psName -}}
        {{- fail (printf "_pinnedCoreSchedulers contains duplicate entry %q" $psName) -}}
      {{- end -}}
      {{- $_ := set $seenPinSched $psName true -}}
      {{- $pinSchedNames = append $pinSchedNames $psName -}}
    {{- end -}}
  {{- end -}}
  {{- if gt (len $pinSchedNames) 0 -}}{{- $allowedCoreKeys = append $allowedCoreKeys "schedulers" -}}{{- end -}}
  {{- range $ck, $_ := $core -}}
    {{- if not (has $ck $allowedCoreKeys) -}}
      {{- fail (printf "unpinned installation.core.%s detected (valueFile smuggling forbidden)" $ck) -}}
    {{- end -}}
  {{- end -}}
  {{- if gt (len $pinSchedNames) 0 -}}
    {{- if or (not (hasKey $core "schedulers")) (not (kindIs "slice" (index $core "schedulers"))) -}}
      {{- fail "installation.core.schedulers must be a non-empty list when _pinnedCoreSchedulers is non-empty" -}}
    {{- end -}}
    {{- $actualScheds := index $core "schedulers" -}}
    {{- if or (gt (len $actualScheds) 32) (ne (len $actualScheds) (len $pinSchedNames)) -}}
      {{- fail "unpinned installation.core.schedulers length mismatch or exceeds 32 entries (valueFile smuggling forbidden)" -}}
    {{- end -}}
    {{- range $sIdx, $sc := $actualScheds -}}
      {{- if or (not (kindIs "map" $sc)) (not (hasKey $sc "name")) (ne (toString (index $sc "name")) (index $pinSchedNames $sIdx)) -}}
        {{- fail (printf "unpinned installation.core.schedulers[%d] does not match _pinnedCoreSchedulers (valueFile smuggling forbidden)" $sIdx) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- $allowedCoreAdKeys := list "adapterChart" "spiffeHelperImage" "podSecurityVersion" "declared" "nodeSelector" "tolerations" -}}
  {{- if index $pinInst "credentialGateway" -}}{{- $allowedCoreAdKeys = append $allowedCoreAdKeys "credentialGateway" -}}{{- end -}}
  {{- range $cak, $_ := $coreAdapters -}}
    {{- if not (has $cak $allowedCoreAdKeys) -}}
      {{- fail (printf "unpinned installation.core.adapters.%s detected (valueFile smuggling forbidden)" $cak) -}}
    {{- end -}}
  {{- end -}}
  {{- if and (hasKey $coreAdapters "credentialGateway") (kindIs "map" $coreAdapters.credentialGateway) (hasKey $coreAdapters.credentialGateway "spiffeId") (not (index $pinInst "credentialGatewaySpiffeId")) -}}
    {{- fail "unpinned installation.core.adapters.credentialGateway.spiffeId detected (valueFile smuggling forbidden)" -}}
  {{- end -}}
  {{- include "adapter.assertExactPinnedMapKeys" (dict "pinObj" $pinInst "pinPrefix" "_pinned.installation" "pinKey" "dnsPodSelectorKeys" "field" "installation.host.dns.podSelector" "target" $inst.host.dns.podSelector) -}}
  {{- $cpSel := dict -}}
  {{- if and (hasKey $inst "pools") (kindIs "map" $inst.pools) (hasKey $inst.pools "controlPlane") (kindIs "map" $inst.pools.controlPlane) (hasKey $inst.pools.controlPlane "nodeSelector") (kindIs "map" $inst.pools.controlPlane.nodeSelector) -}}
    {{- $cpSel = $inst.pools.controlPlane.nodeSelector -}}
  {{- end -}}
  {{- include "adapter.assertExactPinnedMapKeys" (dict "pinObj" $pinInst "pinPrefix" "_pinned.installation" "pinKey" "controlPlaneNodeSelectorKeys" "field" "installation.pools.controlPlane.nodeSelector" "target" $cpSel) -}}
  {{- $shSel := dict -}}
  {{- if and (hasKey $inst "pools") (kindIs "map" $inst.pools) (hasKey $inst.pools "shared") (kindIs "map" $inst.pools.shared) (hasKey $inst.pools.shared "nodeSelector") (kindIs "map" $inst.pools.shared.nodeSelector) -}}
    {{- $shSel = $inst.pools.shared.nodeSelector -}}
  {{- end -}}
  {{- include "adapter.assertExactPinnedMapKeys" (dict "pinObj" $pinInst "pinPrefix" "_pinned.installation" "pinKey" "sharedNodeSelectorKeys" "field" "installation.pools.shared.nodeSelector" "target" $shSel) -}}
  {{- include "adapter.assertExactPinnedMapKeys" (dict "pinObj" $pinInst "pinPrefix" "_pinned.installation" "pinKey" "kernelPodSelectorKeys" "field" "installation.core.kernel.podSelector" "target" $core.kernel.podSelector) -}}
  {{- include "adapter.assertExactPinnedMapKeys" (dict "pinObj" $pinInst "pinPrefix" "_pinned.installation" "pinKey" "adapterNodeSelectorKeys" "field" "installation.core.adapters.nodeSelector" "target" $coreAdapters.nodeSelector) -}}
  {{- $cgwSel := dict -}}
  {{- if and (hasKey $coreAdapters "credentialGateway") (kindIs "map" $coreAdapters.credentialGateway) (hasKey $coreAdapters.credentialGateway "podSelector") (kindIs "map" $coreAdapters.credentialGateway.podSelector) -}}
    {{- $cgwSel = $coreAdapters.credentialGateway.podSelector -}}
  {{- end -}}
  {{- include "adapter.assertExactPinnedMapKeys" (dict "pinObj" $pinInst "pinPrefix" "_pinned.installation" "pinKey" "credentialGatewayPodSelectorKeys" "field" "installation.core.adapters.credentialGateway.podSelector" "target" $cgwSel) -}}
  {{- if and (hasKey $ad "databaseStorage") (kindIs "map" $ad.databaseStorage) (hasKey $ad.databaseStorage "storageClassName") (not (index $pinAd "databaseStorageClassName")) -}}
    {{- fail "unpinned adapter.databaseStorage.storageClassName detected (valueFile smuggling forbidden)" -}}
  {{- end -}}
  {{- if and (hasKey $ad "catalogBundleConfigMap") (not (index $pinAd "catalogBundleConfigMap")) -}}
    {{- fail "unpinned adapter.catalogBundleConfigMap detected (valueFile smuggling forbidden)" -}}
  {{- end -}}
  {{- if and (hasKey $ad "catalogSecret") (not (index $pinAd "catalogSecret")) -}}
    {{- fail "unpinned adapter.catalogSecret detected (valueFile smuggling forbidden)" -}}
  {{- end -}}
  {{- if and (hasKey $ad "migrationSecret") (not (index $pinAd "migrationSecret")) -}}
    {{- fail "unpinned adapter.migrationSecret detected (valueFile smuggling forbidden)" -}}
  {{- end -}}
  {{- if and (hasKey $ad "hooks") (not (index $pinAd "hooks")) -}}
    {{- fail "unpinned adapter.hooks detected (valueFile smuggling forbidden)" -}}
  {{- end -}}
  {{- if and (hasKey $ad "hooks") (kindIs "map" $ad.hooks) -}}
    {{- if and (hasKey $ad.hooks "enabled") (not (index $pinAd "hooksEnabled")) -}}
      {{- fail "unpinned adapter.hooks.enabled detected (valueFile smuggling forbidden)" -}}
    {{- end -}}
    {{- if and (hasKey $ad.hooks "migrationDeadlineSeconds") (not (index $pinAd "hooksMigrationDeadline")) -}}
      {{- fail "unpinned adapter.hooks.migrationDeadlineSeconds detected (valueFile smuggling forbidden)" -}}
    {{- end -}}
    {{- if and (hasKey $ad.hooks "catalogSyncDeadlineSeconds") (not (index $pinAd "hooksCatalogSyncDeadline")) -}}
      {{- fail "unpinned adapter.hooks.catalogSyncDeadlineSeconds detected (valueFile smuggling forbidden)" -}}
    {{- end -}}
    {{- if and (hasKey $ad.hooks "rolesPrebootstrapped") (not (index $pinAd "hooksRolesPrebootstrapped")) -}}
      {{- fail "unpinned adapter.hooks.rolesPrebootstrapped detected (valueFile smuggling forbidden)" -}}
    {{- end -}}
  {{- end -}}
  {{- if and (hasKey $ad "env") (not (index $pinAd "env")) -}}
    {{- fail "unpinned adapter.env detected (valueFile smuggling forbidden)" -}}
  {{- end -}}
  {{- $envSel := dict -}}
  {{- if and (hasKey $ad "env") (kindIs "map" $ad.env) -}}
    {{- $envSel = $ad.env -}}
  {{- end -}}
  {{- include "adapter.assertExactPinnedMapKeys" (dict "pinObj" $pinAd "pinPrefix" "_pinned.adapter" "pinKey" "envKeys" "field" "adapter.env" "target" $envSel) -}}
  {{- if ne (int64 (len ($ad.extraCallers | default list))) (int64 (index $pinAd "extraCallersCount")) -}}
    {{- fail "unpinned adapter.extraCallers length mismatch (valueFile smuggling forbidden)" -}}
  {{- end -}}
{{- end -}}
{{- /* shortcut: _pinnedCatalogBundleKey is checked only when present to preserve mixed-pair compatibility with older charts/installation releases; upgrade charts/installation before omitting adapter.catalogBundleConfigMap.key in any adapter.yaml (SPEC.md §8.5). */ -}}
{{- if hasKey .Values "_pinnedCatalogBundleKey" -}}
  {{- $pinCatKey := index .Values "_pinnedCatalogBundleKey" -}}
  {{- if not (kindIs "bool" $pinCatKey) -}}
    {{- fail "_pinnedCatalogBundleKey must be a boolean" -}}
  {{- end -}}
  {{- if and (hasKey $ad "catalogBundleConfigMap") (kindIs "map" $ad.catalogBundleConfigMap) (hasKey $ad.catalogBundleConfigMap "key") (not $pinCatKey) -}}
    {{- fail "unpinned adapter.catalogBundleConfigMap.key detected (valueFile smuggling forbidden)" -}}
  {{- end -}}
{{- end -}}

{{- if hasKey $core "schedulers" -}}
  {{- $rawCoreScheds := index $core "schedulers" -}}
  {{- if not (kindIs "slice" $rawCoreScheds) -}}
    {{- fail "installation.core.schedulers must be a list when present" -}}
  {{- end -}}
  {{- if gt (len $rawCoreScheds) 32 -}}
    {{- fail "installation.core.schedulers must contain at most 32 entries" -}}
  {{- end -}}
{{- end -}}

{{- if or (not (hasKey $ad "resources")) (not (kindIs "map" $ad.resources)) (not (hasKey $ad.resources "requests")) (not (hasKey $ad.resources "limits")) -}}
  {{- fail "adapter.resources.{requests,limits} are required" -}}
{{- end -}}
{{- $reqCpu := int64 (include "adapter.cpuToMilli" (dict "field" "adapter.resources.requests.cpu" "value" $ad.resources.requests.cpu)) -}}
{{- $limCpu := int64 (include "adapter.cpuToMilli" (dict "field" "adapter.resources.limits.cpu" "value" $ad.resources.limits.cpu)) -}}
{{- if gt $reqCpu $limCpu -}}
  {{- fail "adapter.resources.requests.cpu must not exceed adapter.resources.limits.cpu" -}}
{{- end -}}
{{- $reqMem := int64 (include "adapter.bytesToInt" (dict "field" "adapter.resources.requests.memory" "value" $ad.resources.requests.memory)) -}}
{{- $limMem := int64 (include "adapter.bytesToInt" (dict "field" "adapter.resources.limits.memory" "value" $ad.resources.limits.memory)) -}}
{{- if gt $reqMem $limMem -}}
  {{- fail "adapter.resources.requests.memory must not exceed adapter.resources.limits.memory" -}}
{{- end -}}
{{- $reqEph := int64 (include "adapter.bytesToInt" (dict "field" "adapter.resources.requests.ephemeralStorage" "value" $ad.resources.requests.ephemeralStorage)) -}}
{{- $limEph := int64 (include "adapter.bytesToInt" (dict "field" "adapter.resources.limits.ephemeralStorage" "value" $ad.resources.limits.ephemeralStorage)) -}}
{{- if gt $reqEph $limEph -}}
  {{- fail "adapter.resources.requests.ephemeralStorage must not exceed adapter.resources.limits.ephemeralStorage" -}}
{{- end -}}

{{- /* Optional extraCallers[] validation (non-stream, non-system host callers; full parity with workspace-model). */ -}}
{{- if hasKey $ad "extraCallers" -}}
  {{- $callers := index $ad "extraCallers" -}}
  {{- if not (kindIs "slice" $callers) -}}
    {{- fail "adapter.extraCallers must be a list when present" -}}
  {{- end -}}
  {{- if gt (len $callers) 8 -}}
    {{- fail "adapter.extraCallers must contain at most 8 entries" -}}
  {{- end -}}
  {{- $forbiddenCallerNs := dict "default" true $dnsNs true -}}
  {{- if and (hasKey $inst "controller") (kindIs "map" $inst.controller) (hasKey $inst.controller "namespace") -}}
    {{- $_ := set $forbiddenCallerNs (toString $inst.controller.namespace) true -}}
  {{- end -}}
  {{- if and (hasKey $inst "delivery") (kindIs "map" $inst.delivery) (hasKey $inst.delivery "namespace") -}}
    {{- $_ := set $forbiddenCallerNs (toString $inst.delivery.namespace) true -}}
  {{- end -}}
  {{- if and (hasKey $inst "entry") (kindIs "map" $inst.entry) -}}
    {{- if hasKey $inst.entry "gateway" -}}
      {{- $_ := set $forbiddenCallerNs (index (splitList "/" (toString $inst.entry.gateway)) 0) true -}}
    {{- end -}}
    {{- if hasKey $inst.entry "dataPlaneNamespace" -}}
      {{- $_ := set $forbiddenCallerNs (toString $inst.entry.dataPlaneNamespace) true -}}
    {{- end -}}
  {{- end -}}
  {{- if and (hasKey $inst "identity") (kindIs "map" $inst.identity) (hasKey $inst.identity "service") -}}
    {{- $_ := set $forbiddenCallerNs (index (splitList "/" (toString $inst.identity.service)) 0) true -}}
  {{- end -}}
  {{- if and (hasKey $core "gateway") (kindIs "map" $core.gateway) (hasKey $core.gateway "service") -}}
    {{- $_ := set $forbiddenCallerNs (index (splitList "/" (toString $core.gateway.service)) 0) true -}}
  {{- end -}}
  {{- if and (hasKey $core "telemetry") (kindIs "map" $core.telemetry) (hasKey $core.telemetry "service") -}}
    {{- $_ := set $forbiddenCallerNs (index (splitList "/" (toString $core.telemetry.service)) 0) true -}}
  {{- end -}}
  {{- if hasKey $core "spiffeTrustBundleConfigMap" -}}
    {{- $_ := set $forbiddenCallerNs (index (splitList "/" (toString $core.spiffeTrustBundleConfigMap)) 0) true -}}
  {{- end -}}
  {{- $ctrlSid := toString ($core.controllerSpiffeId | default "") -}}
  {{- range $cIdx, $caller := $callers -}}
    {{- if not (kindIs "map" $caller) -}}
      {{- fail (printf "adapter.extraCallers[%d] must be an object" $cIdx) -}}
    {{- end -}}
    {{- range $ck, $_ := $caller -}}
      {{- if not (has $ck (list "namespace" "podSelector" "spiffeId")) -}}
        {{- fail (printf "unexpected key adapter.extraCallers[%d].%s" $cIdx $ck) -}}
      {{- end -}}
    {{- end -}}
    {{- $cNs := required (printf "adapter.extraCallers[%d].namespace is required" $cIdx) $caller.namespace -}}
    {{- if or (not (kindIs "string" $cNs)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $cNs)) -}}
      {{- fail (printf "adapter.extraCallers[%d].namespace must be an RFC 1123 DNS label, got %q" $cIdx $cNs) -}}
    {{- end -}}
    {{- if or (hasPrefix "stream-" $cNs) (hasPrefix "adapter-" $cNs) (hasPrefix "scheduler-" $cNs) (hasPrefix "kube-" $cNs) (hasKey $forbiddenCallerNs $cNs) -}}
      {{- fail (printf "adapter.extraCallers[%d].namespace %q targets a forbidden stream/adapter/scheduler/system namespace" $cIdx $cNs) -}}
    {{- end -}}
    {{- include "adapter.validateLabelMap" (dict "field" (printf "adapter.extraCallers[%d].podSelector" $cIdx) "value" $caller.podSelector) -}}
    {{- if hasKey $caller "spiffeId" -}}
      {{- $rawSid := index $caller "spiffeId" -}}
      {{- if not (kindIs "string" $rawSid) -}}
        {{- fail (printf "adapter.extraCallers[%d].spiffeId must be a string, got %T" $cIdx $rawSid) -}}
      {{- end -}}
      {{- $cSid := $rawSid -}}
      {{- if or (not (regexMatch "^spiffe://[a-z0-9]([a-z0-9._-]{0,253}[a-z0-9])?(/([A-Za-z0-9_-][A-Za-z0-9._-]*|\\.[A-Za-z0-9_-][A-Za-z0-9._-]*))+$" $cSid)) (gt (len $cSid) 2048) (not (hasPrefix $tdPrefix $cSid)) (eq $cSid $kid) (and (ne $ctrlSid "") (eq $cSid $ctrlSid)) -}}
        {{- fail (printf "adapter.extraCallers[%d].spiffeId %q must be a valid SPIFFE ID under %s and must not equal kernel/controller SPIFFE IDs" $cIdx $cSid $tdPrefix) -}}
      {{- end -}}
      {{- $cSidPath := trimPrefix $tdPrefix $cSid -}}
      {{- $cSidPathLower := lower $cSidPath -}}
      {{- if or (eq $cSidPath "") (hasPrefix "/" $cSidPath) (hasSuffix "/" $cSidPath) (contains "//" $cSidPath) (eq $cSidPathLower "stream") (hasPrefix "stream/" $cSidPathLower) (eq $cSidPathLower "adapter") (hasPrefix "adapter/" $cSidPathLower) (eq $cSidPathLower "scheduler") (hasPrefix "scheduler/" $cSidPathLower) -}}
        {{- fail (printf "adapter.extraCallers[%d].spiffeId %q must not use reserved /stream, /adapter, or /scheduler paths" $cIdx $cSid) -}}
      {{- end -}}
    {{- end -}}
    {{- range $prevIdx, $prevCaller := $callers -}}
      {{- if and (lt $prevIdx $cIdx) (eq (toJson $prevCaller) (toJson $caller)) -}}
        {{- fail (printf "adapter.extraCallers[%d] duplicates entry [%d]" $cIdx $prevIdx) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}

{{- $expectedNs := printf "adapter-%s" $adName -}}

{{- /* Per-kind validation. */ -}}
{{- if eq $kind "reference-pg" -}}
  {{- $schema := required "adapter.schema is required for kind: reference-pg" $ad.schema -}}
  {{- if or (not (kindIs "string" $schema)) (not (regexMatch "^[a-z_][a-z0-9_]{0,62}$" $schema)) -}}
    {{- fail (printf "adapter.schema must match ^[a-z_][a-z0-9_]{0,62}$, got %q" $schema) -}}
  {{- end -}}
  {{- include "adapter.validatePinnedImage" (dict "field" "adapter.databaseImage" "value" $ad.databaseImage "registryHostPath" $regHostPath) -}}
  {{- if or (not (hasKey $ad "databaseTarget")) (not (kindIs "map" $ad.databaseTarget)) -}}
    {{- fail "adapter.databaseTarget is required for kind: reference-pg" -}}
  {{- end -}}
  {{- $dbSvcFull := required "adapter.databaseTarget.service is required" $ad.databaseTarget.service -}}
  {{- if or (not (kindIs "string" $dbSvcFull)) (not (regexMatch "^adapter-[a-z]([a-z0-9-]{0,43}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $dbSvcFull)) -}}
    {{- fail (printf "adapter.databaseTarget.service must be adapter-<name>/<dbService>, got %q" $dbSvcFull) -}}
  {{- end -}}
  {{- $dbParts := splitList "/" $dbSvcFull -}}
  {{- if ne (index $dbParts 0) $expectedNs -}}
    {{- fail (printf "adapter.databaseTarget.service namespace %q must equal %q (zero cross-namespace egress for reference-pg)" (index $dbParts 0) $expectedNs) -}}
  {{- end -}}
  {{- if eq (index $dbParts 1) "adapter" -}}
    {{- fail "adapter.databaseTarget.service name must not equal \"adapter\" (collides with Service/adapter)" -}}
  {{- end -}}
  {{- $_ := include "adapter.validateIntRange" (dict "field" "adapter.databaseTarget.port" "value" $ad.databaseTarget.port "min" 1024 "max" 65535) -}}

  {{- if or (not (hasKey $ad "databaseSecret")) (not (kindIs "map" $ad.databaseSecret)) -}}
    {{- fail "adapter.databaseSecret is required for kind: reference-pg" -}}
  {{- end -}}
  {{- include "adapter.validateDnsSubdomain" (dict "field" "adapter.databaseSecret.name" "value" $ad.databaseSecret.name) -}}
  {{- if or (hasSuffix "-tls" $ad.databaseSecret.name) (hasSuffix "-owner-db" $ad.databaseSecret.name) (hasSuffix "-migration-db" $ad.databaseSecret.name) (eq $ad.databaseSecret.name "catalog-writer-db") (hasSuffix "-catalog-writer-db" $ad.databaseSecret.name) (hasSuffix "-catalog-db" $ad.databaseSecret.name) (hasSuffix "-seal-key" $ad.databaseSecret.name) (hasSuffix "-assertion-keys" $ad.databaseSecret.name) -}}
    {{- fail (printf "adapter.databaseSecret.name %q must not use a reserved TLS, migration, catalog, seal, or assertion-keys Secret suffix" $ad.databaseSecret.name) -}}
  {{- end -}}
  {{- include "adapter.validateSecretKey" (dict "field" "adapter.databaseSecret.key" "value" $ad.databaseSecret.key) -}}
  {{- include "adapter.validateSecretKey" (dict "field" "adapter.databaseSecret.passwordKey" "value" $ad.databaseSecret.passwordKey) -}}
  {{- if eq $ad.databaseSecret.key $ad.databaseSecret.passwordKey -}}
    {{- fail "adapter.databaseSecret.key and adapter.databaseSecret.passwordKey must be distinct" -}}
  {{- end -}}

  {{- if or (not (hasKey $ad "databaseTlsSecret")) (not (kindIs "map" $ad.databaseTlsSecret)) -}}
    {{- fail "adapter.databaseTlsSecret is required for kind: reference-pg" -}}
  {{- end -}}
  {{- include "adapter.validateDnsSubdomain" (dict "field" "adapter.databaseTlsSecret.name" "value" $ad.databaseTlsSecret.name) -}}
  {{- if not (regexMatch "^[a-z0-9].*-tls$" $ad.databaseTlsSecret.name) -}}
    {{- fail (printf "adapter.databaseTlsSecret.name %q must end with \"-tls\" (SPEC.md section 8.5, A9)" $ad.databaseTlsSecret.name) -}}
  {{- end -}}
  {{- if eq $ad.databaseTlsSecret.name $ad.databaseSecret.name -}}
    {{- fail "adapter.databaseTlsSecret.name must be distinct from adapter.databaseSecret.name" -}}
  {{- end -}}

  {{- if or (not (hasKey $ad "databaseCaConfigMap")) (not (kindIs "map" $ad.databaseCaConfigMap)) -}}
    {{- fail "adapter.databaseCaConfigMap is required for kind: reference-pg" -}}
  {{- end -}}
  {{- include "adapter.validateConfigMapKeyRefObj" (dict "field" "adapter.databaseCaConfigMap" "value" $ad.databaseCaConfigMap) -}}

{{- else if eq $kind "schema-pg" -}}
  {{- include "adapter.validatePinnedImage" (dict "field" "adapter.databaseImage" "value" $ad.databaseImage "registryHostPath" $regHostPath) -}}
  {{- if or (not (hasKey $ad "databaseTarget")) (not (kindIs "map" $ad.databaseTarget)) -}}
    {{- fail "adapter.databaseTarget is required for kind: schema-pg" -}}
  {{- end -}}
  {{- $dbSvcFull := required "adapter.databaseTarget.service is required" $ad.databaseTarget.service -}}
  {{- if or (not (kindIs "string" $dbSvcFull)) (not (regexMatch "^adapter-[a-z]([a-z0-9-]{0,43}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $dbSvcFull)) -}}
    {{- fail (printf "adapter.databaseTarget.service must be adapter-<name>/<dbService>, got %q" $dbSvcFull) -}}
  {{- end -}}
  {{- $dbParts := splitList "/" $dbSvcFull -}}
  {{- if ne (index $dbParts 0) $expectedNs -}}
    {{- fail (printf "adapter.databaseTarget.service namespace %q must equal %q (zero cross-namespace egress for schema-pg)" (index $dbParts 0) $expectedNs) -}}
  {{- end -}}
  {{- if eq (index $dbParts 1) "adapter" -}}
    {{- fail "adapter.databaseTarget.service name must not equal \"adapter\" (collides with Service/adapter)" -}}
  {{- end -}}
  {{- $_ := include "adapter.validateIntRange" (dict "field" "adapter.databaseTarget.port" "value" $ad.databaseTarget.port "min" 1024 "max" 65535) -}}

  {{- if or (not (hasKey $ad "databaseStorage")) (not (kindIs "map" $ad.databaseStorage)) -}}
    {{- fail "adapter.databaseStorage is required for kind: schema-pg" -}}
  {{- end -}}
  {{- range $sk, $_ := $ad.databaseStorage -}}
    {{- if not (has $sk (list "size" "storageClassName")) -}}
      {{- fail (printf "unexpected key adapter.databaseStorage.%s" $sk) -}}
    {{- end -}}
  {{- end -}}
  {{- $pvcBytes := int64 (include "adapter.bytesToInt" (dict "field" "adapter.databaseStorage.size" "value" $ad.databaseStorage.size)) -}}
  {{- $maxPvcBytes := int64 53687091200 -}}
  {{- if or (le $pvcBytes 0) (gt $pvcBytes $maxPvcBytes) -}}
    {{- fail (printf "adapter.databaseStorage.size (%q) must be strictly > 0 and <= 50Gi (53687091200 bytes)" $ad.databaseStorage.size) -}}
  {{- end -}}
  {{- if hasKey $ad.databaseStorage "storageClassName" -}}
    {{- include "adapter.validateDnsSubdomain" (dict "field" "adapter.databaseStorage.storageClassName" "value" $ad.databaseStorage.storageClassName) -}}
  {{- end -}}

  {{- if or (not (hasKey $ad "databaseSecret")) (not (kindIs "map" $ad.databaseSecret)) -}}
    {{- fail "adapter.databaseSecret is required for kind: schema-pg" -}}
  {{- end -}}
  {{- if hasKey $ad.databaseSecret "passwordKey" -}}
    {{- fail "adapter.databaseSecret.passwordKey is forbidden for kind: schema-pg (superuser password belongs on adapter.migrationSecret.passwordKey; SPEC.md section 8.5)" -}}
  {{- end -}}
  {{- include "adapter.validateSecretKeyRefObj" (dict "field" "adapter.databaseSecret" "value" $ad.databaseSecret) -}}
  {{- if not (regexMatch "^[a-z0-9].*-api-db$" $ad.databaseSecret.name) -}}
    {{- fail (printf "adapter.databaseSecret.name %q must end with \"-api-db\" for kind: schema-pg (SPEC.md section 8.5, A9)" $ad.databaseSecret.name) -}}
  {{- end -}}

  {{- if or (not (hasKey $ad "databaseTlsSecret")) (not (kindIs "map" $ad.databaseTlsSecret)) -}}
    {{- fail "adapter.databaseTlsSecret is required for kind: schema-pg" -}}
  {{- end -}}
  {{- include "adapter.validateDnsSubdomain" (dict "field" "adapter.databaseTlsSecret.name" "value" $ad.databaseTlsSecret.name) -}}
  {{- if not (regexMatch "^[a-z0-9].*-tls$" $ad.databaseTlsSecret.name) -}}
    {{- fail (printf "adapter.databaseTlsSecret.name %q must end with \"-tls\" (SPEC.md section 8.5, A9)" $ad.databaseTlsSecret.name) -}}
  {{- end -}}

  {{- include "adapter.validateConfigMapKeyRefObj" (dict "field" "adapter.databaseCaConfigMap" "value" $ad.databaseCaConfigMap) -}}
  {{- include "adapter.validateConfigMapKeyRefObj" (dict "field" "adapter.schemaBundleConfigMap" "value" $ad.schemaBundleConfigMap) -}}
  {{- include "adapter.validateSecretKeyRefObj" (dict "field" "adapter.sealSecret" "value" $ad.sealSecret) -}}
  {{- if not (regexMatch "^[a-z0-9].*-seal-key$" $ad.sealSecret.name) -}}
    {{- fail (printf "adapter.sealSecret.name %q must end with \"-seal-key\" (SPEC.md section 8.5, A9)" $ad.sealSecret.name) -}}
  {{- end -}}
  {{- include "adapter.validateSecretKeyRefObj" (dict "field" "adapter.assertionKeysSecret" "value" $ad.assertionKeysSecret) -}}
  {{- if not (regexMatch "^[a-z0-9].*-assertion-keys$" $ad.assertionKeysSecret.name) -}}
    {{- fail (printf "adapter.assertionKeysSecret.name %q must end with \"-assertion-keys\" (SPEC.md section 8.5, A9)" $ad.assertionKeysSecret.name) -}}
  {{- end -}}

  {{- if or (not (hasKey $ad "migrationSecret")) (not (kindIs "map" $ad.migrationSecret)) -}}
    {{- fail "adapter.migrationSecret is required for kind: schema-pg" -}}
  {{- end -}}
  {{- range $mk, $_ := $ad.migrationSecret -}}
    {{- if not (has $mk (list "name" "key" "passwordKey")) -}}
      {{- fail (printf "unexpected key adapter.migrationSecret.%s" $mk) -}}
    {{- end -}}
  {{- end -}}
  {{- include "adapter.validateDnsSubdomain" (dict "field" "adapter.migrationSecret.name" "value" $ad.migrationSecret.name) -}}
  {{- if not (regexMatch "^[a-z0-9].*-(owner|migration)-db$" $ad.migrationSecret.name) -}}
    {{- fail (printf "adapter.migrationSecret.name %q must end with \"-owner-db\" or \"-migration-db\" (SPEC.md section 8.5, A9)" $ad.migrationSecret.name) -}}
  {{- end -}}
  {{- include "adapter.validateSecretKey" (dict "field" "adapter.migrationSecret.key" "value" $ad.migrationSecret.key) -}}
  {{- include "adapter.validateSecretKey" (dict "field" "adapter.migrationSecret.passwordKey" "value" $ad.migrationSecret.passwordKey) -}}
  {{- if eq $ad.migrationSecret.key $ad.migrationSecret.passwordKey -}}
    {{- fail "adapter.migrationSecret.key and adapter.migrationSecret.passwordKey must be distinct" -}}
  {{- end -}}

  {{- $hasCatCm := and (hasKey $ad "catalogBundleConfigMap") (not (kindIs "invalid" $ad.catalogBundleConfigMap)) -}}
  {{- $hasCatSec := and (hasKey $ad "catalogSecret") (not (kindIs "invalid" $ad.catalogSecret)) -}}
  {{- if ne $hasCatCm $hasCatSec -}}
    {{- fail "adapter.catalogBundleConfigMap and adapter.catalogSecret must either both be set or both be omitted" -}}
  {{- end -}}
  {{- if $hasCatCm -}}
    {{- include "adapter.validateConfigMapKeyRefObj" (dict "field" "adapter.catalogBundleConfigMap" "value" $ad.catalogBundleConfigMap "requireKey" false) -}}
    {{- include "adapter.validateSecretKeyRefObj" (dict "field" "adapter.catalogSecret" "value" $ad.catalogSecret) -}}
    {{- if not (regexMatch "^(catalog-writer-db|[a-z0-9].*-(catalog-writer|catalog)-db)$" $ad.catalogSecret.name) -}}
      {{- fail (printf "adapter.catalogSecret.name %q must equal \"catalog-writer-db\" or end with \"-catalog-writer-db\" / \"-catalog-db\" (SPEC.md section 8.5, A9)" $ad.catalogSecret.name) -}}
    {{- end -}}
  {{- end -}}

  {{- /* Enforce pairwise distinct Secret names so runtime, TLS, seal, assertion, migration, and catalog credentials never share a Secret. */ -}}
  {{- $secretNames := dict -}}
  {{- $secretPairs := list
    (dict "field" "databaseSecret" "name" $ad.databaseSecret.name)
    (dict "field" "databaseTlsSecret" "name" $ad.databaseTlsSecret.name)
    (dict "field" "sealSecret" "name" $ad.sealSecret.name)
    (dict "field" "assertionKeysSecret" "name" $ad.assertionKeysSecret.name)
    (dict "field" "migrationSecret" "name" $ad.migrationSecret.name)
  -}}
  {{- if $hasCatSec -}}
    {{- $secretPairs = append $secretPairs (dict "field" "catalogSecret" "name" $ad.catalogSecret.name) -}}
  {{- end -}}
  {{- range $sp := $secretPairs -}}
    {{- if hasKey $secretNames $sp.name -}}
      {{- fail (printf "adapter.%s.name (%q) collides with adapter.%s.name (Secrets must be pairwise distinct)" $sp.field $sp.name (index $secretNames $sp.name)) -}}
    {{- end -}}
    {{- $_ := set $secretNames $sp.name $sp.field -}}
  {{- end -}}
  {{- if hasKey $ad "hooks" -}}
    {{- if not (kindIs "map" $ad.hooks) -}}
      {{- fail "adapter.hooks must be an object" -}}
    {{- end -}}
    {{- range $hk, $_ := $ad.hooks -}}
      {{- if not (has $hk (list "enabled" "migrationDeadlineSeconds" "catalogSyncDeadlineSeconds" "rolesPrebootstrapped")) -}}
        {{- fail (printf "unexpected key adapter.hooks.%s" $hk) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- $hooksEn := include "adapter.hooksEnabled" . -}}
  {{- $_ := include "adapter.rolesPrebootstrapped" . -}}
  {{- $migD := int64 (include "adapter.migrationDeadline" .) -}}
  {{- $catD := int64 (include "adapter.catalogSyncDeadline" .) -}}
  {{- if and (eq $hooksEn "true") $hasCatCm (gt (add $migD $catD) 540) -}}
    {{- fail (printf "adapter.hooks migrationDeadlineSeconds (%d) + catalogSyncDeadlineSeconds (%d) exceeds 540s budget" $migD $catD) -}}
  {{- end -}}

{{- else if eq $kind "schema-pg-rds" -}}
  {{- if or (not (hasKey $ad "rdsTarget")) (not (kindIs "map" $ad.rdsTarget)) -}}
    {{- fail "adapter.rdsTarget is required for kind: schema-pg-rds" -}}
  {{- end -}}
  {{- range $rk, $_ := $ad.rdsTarget -}}
    {{- if not (has $rk (list "host" "port" "cidrs")) -}}
      {{- fail (printf "unexpected key adapter.rdsTarget.%s" $rk) -}}
    {{- end -}}
  {{- end -}}
  {{- include "adapter.validateQualifiedDnsName" (dict "field" "adapter.rdsTarget.host" "value" $ad.rdsTarget.host) -}}
  {{- $rdsPort := int64 (include "adapter.validateIntRange" (dict "field" "adapter.rdsTarget.port" "value" $ad.rdsTarget.port "min" 5432 "max" 5432)) -}}
  {{- if ne $rdsPort 5432 -}}
    {{- fail (printf "adapter.rdsTarget.port must be 5432, got %d" $rdsPort) -}}
  {{- end -}}
  {{- if or (not (hasKey $ad.rdsTarget "cidrs")) (not (kindIs "slice" $ad.rdsTarget.cidrs)) (lt (len $ad.rdsTarget.cidrs) 1) (gt (len $ad.rdsTarget.cidrs) 8) -}}
    {{- fail "adapter.rdsTarget.cidrs must be a non-empty list of 1..=8 private VPC CIDRs" -}}
  {{- end -}}
  {{- $seenCidrs := dict -}}
  {{- range $ci, $cidr := $ad.rdsTarget.cidrs -}}
    {{- include "adapter.validatePrivateVpcCidr" (dict "field" (printf "adapter.rdsTarget.cidrs[%d]" $ci) "value" $cidr) -}}
    {{- if hasKey $seenCidrs $cidr -}}
      {{- fail (printf "adapter.rdsTarget.cidrs[%d] duplicates CIDR %q" $ci $cidr) -}}
    {{- end -}}
    {{- $_ := set $seenCidrs $cidr true -}}
  {{- end -}}

  {{- if or (not (hasKey $ad "databaseSecret")) (not (kindIs "map" $ad.databaseSecret)) -}}
    {{- fail "adapter.databaseSecret is required for kind: schema-pg-rds" -}}
  {{- end -}}
  {{- if hasKey $ad.databaseSecret "passwordKey" -}}
    {{- fail "adapter.databaseSecret.passwordKey is forbidden for kind: schema-pg-rds (no in-namespace DB pod)" -}}
  {{- end -}}
  {{- include "adapter.validateSecretKeyRefObj" (dict "field" "adapter.databaseSecret" "value" $ad.databaseSecret) -}}
  {{- if not (regexMatch "^[a-z0-9].*-api-db$" $ad.databaseSecret.name) -}}
    {{- fail (printf "adapter.databaseSecret.name %q must end with \"-api-db\" for kind: schema-pg-rds (SPEC.md section 8.5, A9)" $ad.databaseSecret.name) -}}
  {{- end -}}
  {{- include "adapter.validateConfigMapKeyRefObj" (dict "field" "adapter.databaseCaConfigMap" "value" $ad.databaseCaConfigMap) -}}
  {{- include "adapter.validateConfigMapKeyRefObj" (dict "field" "adapter.schemaBundleConfigMap" "value" $ad.schemaBundleConfigMap) -}}
  {{- include "adapter.validateSecretKeyRefObj" (dict "field" "adapter.sealSecret" "value" $ad.sealSecret) -}}
  {{- if not (regexMatch "^[a-z0-9].*-seal-key$" $ad.sealSecret.name) -}}
    {{- fail (printf "adapter.sealSecret.name %q must end with \"-seal-key\" (SPEC.md section 8.5, A9)" $ad.sealSecret.name) -}}
  {{- end -}}
  {{- include "adapter.validateSecretKeyRefObj" (dict "field" "adapter.assertionKeysSecret" "value" $ad.assertionKeysSecret) -}}
  {{- if not (regexMatch "^[a-z0-9].*-assertion-keys$" $ad.assertionKeysSecret.name) -}}
    {{- fail (printf "adapter.assertionKeysSecret.name %q must end with \"-assertion-keys\" (SPEC.md section 8.5, A9)" $ad.assertionKeysSecret.name) -}}
  {{- end -}}

  {{- $hooksEn := include "adapter.hooksEnabled" . -}}
  {{- $hasMigSec := and (hasKey $ad "migrationSecret") (not (kindIs "invalid" $ad.migrationSecret)) -}}
  {{- if and (eq $hooksEn "true") (not $hasMigSec) -}}
    {{- fail "adapter.migrationSecret is required when adapter.hooks.enabled is true for kind: schema-pg-rds" -}}
  {{- end -}}
  {{- if $hasMigSec -}}
    {{- if hasKey $ad.migrationSecret "passwordKey" -}}
      {{- fail "adapter.migrationSecret.passwordKey is forbidden for kind: schema-pg-rds (no in-namespace DB pod)" -}}
    {{- end -}}
    {{- include "adapter.validateSecretKeyRefObj" (dict "field" "adapter.migrationSecret" "value" $ad.migrationSecret) -}}
    {{- if not (regexMatch "^[a-z0-9].*-(owner|migration)-db$" $ad.migrationSecret.name) -}}
      {{- fail (printf "adapter.migrationSecret.name %q must end with \"-owner-db\" or \"-migration-db\" (SPEC.md section 8.5, A9)" $ad.migrationSecret.name) -}}
    {{- end -}}
  {{- end -}}
  {{- $hasCatCm := and (hasKey $ad "catalogBundleConfigMap") (not (kindIs "invalid" $ad.catalogBundleConfigMap)) -}}
  {{- $hasCatSec := and (hasKey $ad "catalogSecret") (not (kindIs "invalid" $ad.catalogSecret)) -}}
  {{- if ne $hasCatCm $hasCatSec -}}
    {{- fail "adapter.catalogBundleConfigMap and adapter.catalogSecret must either both be set or both be omitted" -}}
  {{- end -}}
  {{- if $hasCatCm -}}
    {{- include "adapter.validateConfigMapKeyRefObj" (dict "field" "adapter.catalogBundleConfigMap" "value" $ad.catalogBundleConfigMap "requireKey" false) -}}
    {{- include "adapter.validateSecretKeyRefObj" (dict "field" "adapter.catalogSecret" "value" $ad.catalogSecret) -}}
    {{- if not (regexMatch "^(catalog-writer-db|[a-z0-9].*-(catalog-writer|catalog)-db)$" $ad.catalogSecret.name) -}}
      {{- fail (printf "adapter.catalogSecret.name %q must equal \"catalog-writer-db\" or end with \"-catalog-writer-db\" / \"-catalog-db\" (SPEC.md section 8.5, A9)" $ad.catalogSecret.name) -}}
    {{- end -}}
  {{- end -}}

  {{- $secretNames := dict -}}
  {{- $secretPairs := list
    (dict "field" "databaseSecret" "name" $ad.databaseSecret.name)
    (dict "field" "sealSecret" "name" $ad.sealSecret.name)
    (dict "field" "assertionKeysSecret" "name" $ad.assertionKeysSecret.name)
  -}}
  {{- if $hasMigSec -}}
    {{- $secretPairs = append $secretPairs (dict "field" "migrationSecret" "name" $ad.migrationSecret.name) -}}
  {{- end -}}
  {{- if $hasCatSec -}}
    {{- $secretPairs = append $secretPairs (dict "field" "catalogSecret" "name" $ad.catalogSecret.name) -}}
  {{- end -}}
  {{- range $sp := $secretPairs -}}
    {{- if hasKey $secretNames $sp.name -}}
      {{- fail (printf "adapter.%s.name (%q) collides with adapter.%s.name (Secrets must be pairwise distinct)" $sp.field $sp.name (index $secretNames $sp.name)) -}}
    {{- end -}}
    {{- $_ := set $secretNames $sp.name $sp.field -}}
  {{- end -}}
  {{- if hasKey $ad "hooks" -}}
    {{- if not (kindIs "map" $ad.hooks) -}}
      {{- fail "adapter.hooks must be an object" -}}
    {{- end -}}
    {{- range $hk, $_ := $ad.hooks -}}
      {{- if not (has $hk (list "enabled" "migrationDeadlineSeconds" "catalogSyncDeadlineSeconds" "rolesPrebootstrapped")) -}}
        {{- fail (printf "unexpected key adapter.hooks.%s" $hk) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- $_ := include "adapter.rolesPrebootstrapped" . -}}
  {{- $migD := int64 (include "adapter.migrationDeadline" .) -}}
  {{- $catD := int64 (include "adapter.catalogSyncDeadline" .) -}}
  {{- if and (eq $hooksEn "true") $hasCatCm (gt (add $migD $catD) 540) -}}
    {{- fail (printf "adapter.hooks migrationDeadlineSeconds (%d) + catalogSyncDeadlineSeconds (%d) exceeds 540s budget" $migD $catD) -}}
  {{- end -}}

{{- else if eq $kind "gateway" -}}
  {{- if or (not (hasKey $coreAdapters "credentialGateway")) (not (kindIs "map" $coreAdapters.credentialGateway)) (empty $coreAdapters.credentialGateway) -}}
    {{- fail "installation.core.adapters.credentialGateway is required for kind: gateway (SPEC.md section 8.5, Invariant 3)" -}}
  {{- end -}}
  {{- $cgw := $coreAdapters.credentialGateway -}}
  {{- $cgwSvc := required "installation.core.adapters.credentialGateway.service is required" $cgw.service -}}
  {{- if or (not (kindIs "string" $cgwSvc)) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $cgwSvc)) -}}
    {{- fail (printf "installation.core.adapters.credentialGateway.service must be namespace/service, got %q" $cgwSvc) -}}
  {{- end -}}
  {{- $cgwNs := index (splitList "/" $cgwSvc) 0 -}}
  {{- if or (eq $cgwNs "default") (hasPrefix "stream-" $cgwNs) (hasPrefix "adapter-" $cgwNs) (hasPrefix "kube-" $cgwNs) (eq $cgwNs $dnsNs) (eq $cgwNs $kernelNs) -}}
    {{- fail (printf "installation.core.adapters.credentialGateway.service namespace %q targets a forbidden namespace" $cgwNs) -}}
  {{- end -}}
  {{- $_ := include "adapter.validateIntRange" (dict "field" "installation.core.adapters.credentialGateway.port" "value" $cgw.port "min" 1 "max" 65535) -}}
  {{- include "adapter.validateLabelMap" (dict "field" "installation.core.adapters.credentialGateway.podSelector" "value" $cgw.podSelector) -}}
  {{- if hasKey $cgw "spiffeId" -}}
    {{- $cgwSid := toString $cgw.spiffeId -}}
    {{- if or (not (hasPrefix $tdPrefix $cgwSid)) (contains "*" $cgwSid) (contains ".." $cgwSid) (eq $cgwSid $kid) -}}
      {{- fail (printf "installation.core.adapters.credentialGateway.spiffeId %q must lie under %s" $cgwSid $tdPrefix) -}}
    {{- end -}}
    {{- $cgwPath := trimPrefix $tdPrefix $cgwSid -}}
    {{- if or (eq $cgwPath "") (eq $cgwPath "stream") (hasPrefix "stream/" $cgwPath) (eq $cgwPath "adapter") (hasPrefix "adapter/" $cgwPath) -}}
      {{- fail (printf "installation.core.adapters.credentialGateway.spiffeId %q must not use reserved /stream or /adapter paths" $cgwSid) -}}
    {{- end -}}
  {{- end -}}
  {{- if and (hasKey $ad "env") (not (kindIs "invalid" $ad.env)) -}}
    {{- $envMap := index $ad "env" -}}
    {{- if not (kindIs "map" $envMap) -}}
      {{- fail "adapter.env must be a map of plain strings" -}}
    {{- end -}}
    {{- if or (lt (len $envMap) 1) (gt (len $envMap) 16) -}}
      {{- fail "adapter.env must contain between 1 and 16 entries" -}}
    {{- end -}}
    {{- range $ek, $ev := $envMap -}}
      {{- if or (not (regexMatch "^[A-Z][A-Z0-9_]{0,63}$" $ek)) (hasPrefix "ADAPTER_" $ek) (hasPrefix "PG" $ek) (regexMatch "(SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE|CREDENTIAL|API_KEY|AUTH_KEY)" $ek) -}}
        {{- fail (printf "adapter.env key %q is forbidden (must match ^[A-Z][A-Z0-9_]{0,63}$ and never carry ADAPTER_*, PG*, or secret-like names)" $ek) -}}
      {{- end -}}
      {{- if or (not (kindIs "string" $ev)) (gt (len $ev) 256) -}}
        {{- fail (printf "adapter.env[%q] must be a string of at most 256 characters" $ek) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}

{{- /* Explicit numeric checks on binding.json / keys.json (never Sprig empty/required on 0-admitting fields). */ -}}
{{- $rawLevel := index .Values "level" -}}
{{- if or (kindIs "invalid" $rawLevel) (kindIs "bool" $rawLevel) (kindIs "string" $rawLevel) (kindIs "map" $rawLevel) (kindIs "slice" $rawLevel) -}}
  {{- fail (printf "binding.json level must be an integer, got %v (%T)" $rawLevel $rawLevel) -}}
{{- end -}}
{{- $lvl := int64 $rawLevel -}}
{{- if ne (float64 $lvl) (float64 $rawLevel) -}}
  {{- fail (printf "binding.json level must be an integer, got %v" $rawLevel) -}}
{{- end -}}
{{- $bindingSupplied := or (ne (toString (.Values.name | default "")) "") (ne (toString (.Values.system | default "")) "") (ne $lvl -1) (gt (len (.Values.backends | default list)) 0) (gt (len (.Values.types | default list)) 0) (gt (len (.Values.failure | default dict)) 0) (ne (toString (.Values.contract | default "")) "") -}}

{{- if and $bindingSupplied (or (lt $lvl 0) (gt $lvl 3)) -}}
  {{- fail (printf "binding.json level must be in 0..=3, got %d" $lvl) -}}
{{- end -}}
{{- if and $bindingSupplied (eq $kind "reference-pg") (ne $lvl 0) -}}
  {{- fail (printf "kind: reference-pg requires binding.json level == 0 (simulated store only; got level %d; level >= 1 requires schema-pg, schema-pg-rds, or gateway)" $lvl) -}}
{{- end -}}

{{- if eq $lc "active" -}}
  {{- if not $bindingSupplied -}}
    {{- fail "lifecycle: active requires binding.json to be supplied" -}}
  {{- end -}}
  {{- if or (not (kindIs "string" .Values.name)) (eq .Values.name "") -}}
    {{- fail "binding.json name is required when lifecycle is active" -}}
  {{- end -}}
  {{- if or (not (kindIs "string" .Values.system)) (eq .Values.system "") -}}
    {{- fail "binding.json system is required when lifecycle is active" -}}
  {{- end -}}
  {{- if or (lt $lvl 0) (gt $lvl 3) -}}
    {{- fail (printf "binding.json level must be in 0..=3 when lifecycle is active, got %d" $lvl) -}}
  {{- end -}}
  {{- if and (eq $kind "reference-pg") (ne $lvl 0) -}}
    {{- fail (printf "kind: reference-pg requires binding.json level == 0, got %d" $lvl) -}}
  {{- end -}}
  {{- if or (not (kindIs "slice" .Values.backends)) (lt (len .Values.backends) 1) (gt (len .Values.backends) 4) -}}
    {{- fail "binding.json backends must contain 1..=4 entries when lifecycle is active" -}}
  {{- end -}}
  {{- $matchesAdapter := false -}}
  {{- $seenLevels := dict -}}
  {{- $hasExactLevel := false -}}
  {{- range $bi, $b := .Values.backends -}}
    {{- if or (not (kindIs "map" $b)) (not (hasKey $b "level")) (not (hasKey $b "adapter")) -}}
      {{- fail (printf "binding.json backends[%d] must be an object with level and adapter" $bi) -}}
    {{- end -}}
    {{- $bLvlStr := include "adapter.validateIntRange" (dict "field" (printf "binding.json backends[%d].level" $bi) "value" (index $b "level") "min" 0 "max" 3) -}}
    {{- $bLvl := int64 $bLvlStr -}}
    {{- if gt $bLvl $lvl -}}
      {{- fail (printf "binding.json backends[%d].level (%d) exceeds binding level (%d)" $bi $bLvl $lvl) -}}
    {{- end -}}
    {{- if hasKey $seenLevels $bLvlStr -}}
      {{- fail (printf "binding.json backends[%d].level (%d) duplicates an earlier backend level" $bi $bLvl) -}}
    {{- end -}}
    {{- $_ := set $seenLevels $bLvlStr true -}}
    {{- if eq $bLvl $lvl -}}{{- $hasExactLevel = true -}}{{- end -}}
    {{- if eq (toString (index $b "adapter")) $adName -}}{{- $matchesAdapter = true -}}{{- end -}}
  {{- end -}}
  {{- if not $hasExactLevel -}}
    {{- fail (printf "binding.json backends must include an entry at level %d" $lvl) -}}
  {{- end -}}
  {{- if not $matchesAdapter -}}
    {{- fail (printf "binding.json backends must name adapter %q" $adName) -}}
  {{- end -}}
  {{- if or (not (kindIs "slice" .Values.types)) (lt (len .Values.types) 1) -}}
    {{- fail "binding.json types must be a non-empty array when lifecycle is active" -}}
  {{- end -}}
  {{- if or (not (kindIs "map" .Values.failure)) (not (hasKey .Values.failure "timeout")) (not (hasKey .Values.failure "retry")) (not (kindIs "map" (index .Values.failure "retry"))) (not (hasKey (index .Values.failure "retry") "max")) -}}
    {{- fail "binding.json failure.{timeout,retry.max} are required when lifecycle is active" -}}
  {{- end -}}
  {{- $failTimeout := int64 (include "adapter.validateIntRange" (dict "field" "binding.json failure.timeout" "value" (index .Values.failure "timeout") "min" 1 "max" 4503599627370496)) -}}
  {{- $failRetryMax := int64 (include "adapter.validateIntRange" (dict "field" "binding.json failure.retry.max" "value" (index (index .Values.failure "retry") "max") "min" 0 "max" 4503599627370495)) -}}
  {{- if gt $failTimeout (div (int64 4503599627370496) (add $failRetryMax 1)) -}}
    {{- fail (printf "binding.json (failure.retry.max + 1) * failure.timeout exceeds SPAN_MAX (4503599627370496)") -}}
  {{- end -}}
  {{- if or (not (kindIs "string" .Values.contract)) (not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.contract)) -}}
    {{- fail (printf "binding.json contract must match ^sha256:[0-9a-f]{64}$, got %q" (.Values.contract | default "")) -}}
  {{- end -}}

  {{- if or (not (kindIs "slice" .Values.keys)) (lt (len .Values.keys) 1) (gt (len .Values.keys) 64) -}}
    {{- fail "keys.json keys must contain between 1 and 64 entries when lifecycle is active" -}}
  {{- end -}}
  {{- $hasGateKey := false -}}
  {{- $seenKeyIds := dict -}}
  {{- range $ki, $k := .Values.keys -}}
    {{- if not (kindIs "map" $k) -}}
      {{- fail (printf "keys.json keys[%d] must be an object" $ki) -}}
    {{- end -}}
    {{- $kidVal := toString ($k.id | default "") -}}
    {{- if or (eq $kidVal "") (hasPrefix "example-" $kidVal) (hasKey $seenKeyIds $kidVal) -}}
      {{- fail (printf "keys.json keys[%d].id must be non-empty, unique, and not prefixed with example-, got %q" $ki $kidVal) -}}
    {{- end -}}
    {{- $_ := set $seenKeyIds $kidVal true -}}
    {{- if ne (toString ($k.scheme | default "")) "ed25519" -}}
      {{- fail (printf "keys.json keys[%d].scheme must be ed25519" $ki) -}}
    {{- end -}}
    {{- if not (regexMatch "^[0-9a-f]{64}$" (toString ($k.public | default ""))) -}}
      {{- fail (printf "keys.json keys[%d].public must be 64 lowercase hex characters" $ki) -}}
    {{- end -}}
    {{- if or (not (kindIs "slice" $k.kinds)) (lt (len $k.kinds) 1) -}}
      {{- fail (printf "keys.json keys[%d].kinds must be a non-empty list" $ki) -}}
    {{- end -}}
    {{- if has "gate" $k.kinds -}}{{- $hasGateKey = true -}}{{- end -}}
  {{- end -}}
  {{- if not $hasGateKey -}}
    {{- fail "keys.json must include at least one key authorized for kind \"gate\"" -}}
  {{- end -}}
{{- end -}}
{{- end -}}
