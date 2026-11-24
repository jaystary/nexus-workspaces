//! Exact resource quantities, numeric Kubernetes semver, and schema-equivalent string validators.
//!
//! Feature: WS4b
//!
//! All resource calculations use checked integer arithmetic (`u128`) with zero floating-point
//! conversions so capacity sums never suffer precision drift or silent wrap-around.

use core::fmt;

use crate::domain::{validate_dns_label, validate_rfc1035_label};
use crate::{
    MAX_DNS_LABEL_LEN, MAX_FACTORY_NAME_LEN, MAX_OFFER_SERVICE_NAME_LEN, MAX_STREAM_NAME_LEN,
};

/// Maximum safe integer allowed by the Draft 2020-12 schemas for `modelTokensPerDay` (`2^53 - 1`).
pub const MAX_SAFE_MODEL_TOKENS: u64 = 9_007_199_254_740_991;

/// Exact positive CPU quantity in integer millicores (`SPEC.md` §4.2, `installation.schema.json`).
///
/// `shortcut: CPU and byte quantities are bounded to u128 rather than arbitrary-precision
/// decimals; widen only if an installation ever declares quantities above 2^128.`
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CpuMillicores(u128);

impl CpuMillicores {
    /// Zero CPU millicores (identity element for capacity summation).
    pub const ZERO: Self = Self(0);

    /// Returns the raw integer millicore value.
    #[must_use]
    pub const fn as_millicores(self) -> u128 {
        self.0
    }

    /// Checked addition returning `None` on `u128` overflow.
    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }

    /// Parses a positive CPU quantity matching `installation.schema.json` `$defs/cpuQuantity`:
    /// `^(?:[1-9][0-9]*m|[1-9][0-9]*(?:\.[0-9]{1,3})?|0\.(?:[1-9][0-9]{0,2}|0[1-9][0-9]?|00[1-9]))$`.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        if raw.is_empty() || raw.len() > 32 {
            return Err("CPU quantity must be 1..=32 characters");
        }
        if let Some(milli_part) = raw.strip_suffix('m') {
            if !is_positive_canonical_uint(milli_part) {
                return Err(
                    "millicore CPU quantity must be a positive integer without leading zeros",
                );
            }
            let val = milli_part
                .parse::<u128>()
                .map_err(|_| "CPU quantity overflows supported integer range")?;
            return Ok(Self(val));
        }

        if let Some((int_part, frac_part)) = raw.split_once('.') {
            if frac_part.is_empty()
                || frac_part.len() > 3
                || !frac_part.bytes().all(|b| b.is_ascii_digit())
            {
                return Err("fractional CPU quantity must have 1 to 3 decimal digits");
            }
            let int_val = if int_part == "0" {
                if !frac_part.bytes().any(|b| b != b'0') {
                    return Err("CPU quantity must be strictly positive");
                }
                0u128
            } else if is_positive_canonical_uint(int_part) {
                int_part
                    .parse::<u128>()
                    .map_err(|_| "CPU quantity overflows supported integer range")?
            } else {
                return Err("CPU quantity integer part must not have leading zeros");
            };

            let mut scaled_frac = frac_part
                .parse::<u128>()
                .map_err(|_| "invalid fractional CPU quantity")?;
            for _ in frac_part.len()..3 {
                scaled_frac = scaled_frac
                    .checked_mul(10)
                    .ok_or("CPU quantity overflows supported integer range")?;
            }
            let whole_m = int_val
                .checked_mul(1000)
                .ok_or("CPU quantity overflows supported integer range")?;
            let total = whole_m
                .checked_add(scaled_frac)
                .ok_or("CPU quantity overflows supported integer range")?;
            return Ok(Self(total));
        }

        if !is_positive_canonical_uint(raw) {
            return Err("CPU quantity must be a positive number with optional `m` suffix");
        }
        let cores = raw
            .parse::<u128>()
            .map_err(|_| "CPU quantity overflows supported integer range")?;
        let millis = cores
            .checked_mul(1000)
            .ok_or("CPU quantity overflows supported integer range")?;
        Ok(Self(millis))
    }
}

impl fmt::Display for CpuMillicores {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}m", self.0)
    }
}

/// Exact non-negative byte quantity in whole bytes, rounding fractional inputs up to the next
/// whole byte to match Kubernetes `resource.Quantity.Value()` quota accounting.
///
/// `shortcut: Byte quantities are bounded to u128 whole bytes rather than arbitrary-precision
/// decimals; widen only if an installation ever declares quantities above 2^128 bytes.`
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ExactBytes(u128);

impl ExactBytes {
    /// Zero bytes (identity element for capacity summation).
    pub const ZERO: Self = Self(0);

    /// Whole byte value (ceiling-rounded on parse to match Kubernetes `resource.Quantity`).
    #[must_use]
    pub const fn whole_bytes(self) -> u128 {
        self.0
    }

    /// Checked addition returning `None` on `u128` overflow.
    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }

    /// Parses a positive byte quantity matching `installation.schema.json` `$defs/byteQuantity`:
    /// `^(?:[1-9][0-9]*(?:\.[0-9]+)?|0\.0*[1-9][0-9]*)(?:Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E)$`.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        if raw.len() < 2 || raw.len() > 32 {
            return Err("byte quantity must be 2..=32 characters");
        }
        let (num_str, multiplier) = split_byte_suffix(raw)
            .ok_or("byte quantity must end with a Kubernetes unit suffix (Ki..Ei or k..E)")?;

        let (int_str, frac_str) = match num_str.split_once('.') {
            Some((i, f)) => {
                if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("byte quantity fractional part must contain only ASCII digits");
                }
                (i, Some(f))
            }
            None => (num_str, None),
        };

        let int_val = if int_str == "0" {
            let Some(f) = frac_str else {
                return Err("byte quantity must be strictly positive");
            };
            if !f.bytes().any(|b| b != b'0') {
                return Err("byte quantity must be strictly positive");
            }
            0u128
        } else if is_positive_canonical_uint(int_str) {
            int_str
                .parse::<u128>()
                .map_err(|_| "byte quantity overflows supported integer range")?
        } else {
            return Err("byte quantity integer part must not have leading zeros");
        };

        let whole_from_int = int_val
            .checked_mul(multiplier)
            .ok_or("byte quantity overflows supported integer range")?;

        let Some(raw_frac) = frac_str else {
            return Ok(Self(whole_from_int));
        };

        let trimmed_frac = raw_frac.trim_end_matches('0');
        if trimmed_frac.is_empty() {
            return Ok(Self(whole_from_int));
        }

        // Right-to-left Horner evaluation of `ceil((0.<frac>) * multiplier)` in exact `u128`.
        // Maximum intermediate term is `9 * Ei + Ei < 1.2e19 << u128::MAX (3.4e38)`.
        let mut cur_q = 0u128;
        let mut has_remainder = false;
        for byte in trimmed_frac.bytes().rev() {
            let digit = u128::from(byte - b'0');
            let numerator = digit
                .checked_mul(multiplier)
                .and_then(|v| v.checked_add(cur_q))
                .ok_or("byte quantity fractional calculation overflow")?;
            if !numerator.is_multiple_of(10) {
                has_remainder = true;
            }
            cur_q = numerator / 10;
        }

        let extra_whole = if has_remainder {
            cur_q
                .checked_add(1)
                .ok_or("byte quantity overflows supported integer range")?
        } else {
            cur_q
        };
        let total_whole = whole_from_int
            .checked_add(extra_whole)
            .ok_or("byte quantity overflows supported integer range")?;

        Ok(Self(total_whole))
    }
}

impl fmt::Display for ExactBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}B", self.0)
    }
}

fn split_byte_suffix(raw: &str) -> Option<(&str, u128)> {
    const BINARY_SUFFIXES: [(&str, u128); 6] = [
        ("Ki", 1u128 << 10),
        ("Mi", 1u128 << 20),
        ("Gi", 1u128 << 30),
        ("Ti", 1u128 << 40),
        ("Pi", 1u128 << 50),
        ("Ei", 1u128 << 60),
    ];
    for (suffix, mult) in BINARY_SUFFIXES {
        if let Some(num) = raw.strip_suffix(suffix) {
            return Some((num, mult));
        }
    }
    const DECIMAL_SUFFIXES: [(&str, u128); 6] = [
        ("k", 1_000),
        ("M", 1_000_000),
        ("G", 1_000_000_000),
        ("T", 1_000_000_000_000),
        ("P", 1_000_000_000_000_000),
        ("E", 1_000_000_000_000_000_000),
    ];
    for (suffix, mult) in DECIMAL_SUFFIXES {
        if let Some(num) = raw.strip_suffix(suffix) {
            return Some((num, mult));
        }
    }
    None
}

/// Parsed three-part numeric Kubernetes version (`MAJOR.MINOR.PATCH`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct K8sVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl K8sVersion {
    /// Parses a strict `MAJOR.MINOR.PATCH` string without leading zeros
    /// (`^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$`).
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut parts = raw.split('.');
        let (Some(maj_s), Some(min_s), Some(pat_s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("kubernetesVersion must have exact MAJOR.MINOR.PATCH form");
        };
        let major = parse_canonical_u64(maj_s)?;
        let minor = parse_canonical_u64(min_s)?;
        let patch = parse_canonical_u64(pat_s)?;
        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    /// Returns the `(major, minor)` pair used for U18 compatibility matrix lookup.
    #[must_use]
    pub const fn minor_pair(self) -> (u64, u64) {
        (self.major, self.minor)
    }
}

impl fmt::Display for K8sVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Parses a `MAJOR.MINOR` Kubernetes minor version string without leading zeros.
pub fn parse_k8s_minor(raw: &str) -> Result<(u64, u64), &'static str> {
    let Some((maj_s, min_s)) = raw.split_once('.') else {
        return Err("Kubernetes minor version must have MAJOR.MINOR form");
    };
    if min_s.contains('.') {
        return Err("Kubernetes minor version must have exactly two components (MAJOR.MINOR)");
    }
    let major = parse_canonical_u64(maj_s)?;
    let minor = parse_canonical_u64(min_s)?;
    Ok((major, minor))
}

fn parse_canonical_u64(raw: &str) -> Result<u64, &'static str> {
    if !is_canonical_uint(raw) {
        return Err("integer component must be canonical base-10 without leading zeros");
    }
    raw.parse::<u64>()
        .map_err(|_| "integer component overflows u64")
}

/// Returns `true` for `0` or `[1-9][0-9]*`.
#[must_use]
pub fn is_canonical_uint(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return false;
    }
    bytes.len() == 1 || bytes[0] != b'0'
}

fn is_positive_canonical_uint(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty() && bytes[0] != b'0' && bytes.iter().all(u8::is_ascii_digit)
}

/// Validates RFC 1123 DNS label (`1..=63`).
#[must_use]
pub fn is_dns_label(raw: &str) -> bool {
    validate_dns_label(raw, MAX_DNS_LABEL_LEN).is_ok()
}

/// Validates Factory name (`1..=30` lowercase RFC 1123 DNS label: `[a-z0-9-]`, never `.`).
///
/// Forbidding `.` in both Factory and Stream names guarantees that dot-delimited K3 single-segment
/// usage keys (`host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z`) parse unambiguously and stay
/// injective across Factories and Streams.
#[must_use]
pub fn is_factory_name(raw: &str) -> bool {
    !raw.contains('.') && validate_dns_label(raw, MAX_FACTORY_NAME_LEN).is_ok()
}

/// Validates Stream name (`1..=35` lowercase RFC 1035 DNS label starting with `[a-z]`, never `.`).
#[must_use]
pub fn is_stream_name(raw: &str) -> bool {
    !raw.contains('.') && validate_rfc1035_label(raw, MAX_STREAM_NAME_LEN).is_ok()
}

/// Validates offered/reached Service name (`1..=57` RFC 1035 label starting with `[a-z]`).
#[must_use]
pub fn is_offer_service_name(raw: &str) -> bool {
    validate_rfc1035_label(raw, MAX_OFFER_SERVICE_NAME_LEN).is_ok()
}

/// Validates a canonical non-negative integer ring key (`^(?:0|[1-9][0-9]*)$`).
pub fn parse_ring_key(raw: &str) -> Result<u64, &'static str> {
    parse_canonical_u64(raw)
}

/// Validates an RFC 1123 DNS subdomain (`1..=253`, one or more dot-separated `dnsLabel`s).
#[must_use]
pub fn is_dns_subdomain(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 253 && raw.split('.').all(is_dns_label)
}

/// Validates a multi-label qualified DNS name (`3..=253`, at least two `dnsLabel`s).
#[must_use]
pub fn is_qualified_dns_name(raw: &str) -> bool {
    raw.len() >= 3 && raw.len() <= 253 && raw.contains('.') && raw.split('.').all(is_dns_label)
}

/// Validates `entry.domain` (`3..=214`, at least two `dnsLabel`s so `sa.<35>.<domain>` <= 253).
#[must_use]
pub fn is_entry_domain(raw: &str) -> bool {
    raw.len() >= 3 && raw.len() <= 214 && raw.contains('.') && raw.split('.').all(is_dns_label)
}

/// Validates `namespace/name` where both sides are RFC 1123 `dnsLabel`s (`3..=127`).
#[must_use]
pub fn is_namespaced_dns_label(raw: &str) -> bool {
    if raw.len() < 3 || raw.len() > 127 {
        return false;
    }
    let Some((ns, name)) = raw.split_once('/') else {
        return false;
    };
    !name.contains('/') && is_dns_label(ns) && is_dns_label(name)
}

/// Validates an RFC 1035 Kubernetes Service name (`1..=63`, starts with `[a-z]`).
#[must_use]
pub fn is_rfc1035_service_name(raw: &str) -> bool {
    validate_rfc1035_label(raw, MAX_DNS_LABEL_LEN).is_ok()
}

/// Validates `namespace/service` where namespace is RFC 1123 and service is RFC 1035 (`3..=127`).
#[must_use]
pub fn is_namespaced_service_name(raw: &str) -> bool {
    if raw.len() < 3 || raw.len() > 127 {
        return false;
    }
    let Some((ns, svc)) = raw.split_once('/') else {
        return false;
    };
    !svc.contains('/') && is_dns_label(ns) && validate_rfc1035_label(svc, MAX_DNS_LABEL_LEN).is_ok()
}

/// Validates `namespace/subdomain` (`3..=317`).
#[must_use]
pub fn is_namespaced_subdomain(raw: &str) -> bool {
    if raw.len() < 3 || raw.len() > 317 {
        return false;
    }
    let Some((ns, sub)) = raw.split_once('/') else {
        return false;
    };
    !sub.contains('/') && is_dns_label(ns) && is_dns_subdomain(sub)
}

/// Validates `git.provider` (`^[a-z][a-z0-9-]{0,31}$`).
#[must_use]
pub fn is_provider_name(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    (1..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Validates `git.statusContext` (`^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$`).
#[must_use]
pub fn is_status_context(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let is_end = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let is_mid = |b: u8| is_end(b) || matches!(b, b'.' | b'_' | b'-');
    is_end(bytes[0]) && is_end(bytes[bytes.len() - 1]) && bytes.iter().all(|b| is_mid(*b))
}

/// Validates `identity.workloadSubject`: `system:serviceaccount:<namespace>:<name>` with a DNS
/// label namespace other than `kube-system` and a DNS subdomain name (`SPEC.md` §5.7).
#[must_use]
pub fn is_workload_subject(raw: &str) -> bool {
    let Some((namespace, name)) = raw
        .strip_prefix("system:serviceaccount:")
        .and_then(|rest| rest.split_once(':'))
    else {
        return false;
    };
    namespace != "kube-system" && is_dns_label(namespace) && is_dns_subdomain(name)
}

/// Validates `identity.groupClaim` (`^[A-Za-z0-9_.:-]+$`, 1..=128).
#[must_use]
pub fn is_group_claim(raw: &str) -> bool {
    (1..=128).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Validates `identity.groupScheme` (`1..=256`, allowed chars + `{factory}`, `{stream}`, `{role}`).
#[must_use]
pub fn is_group_scheme(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 256 {
        return false;
    }
    if !(raw.contains("{factory}") && raw.contains("{stream}") && raw.contains("{role}")) {
        return false;
    }
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'{' {
            let rest = &raw[i..];
            if rest.starts_with("{factory}") {
                i += "{factory}".len();
            } else if rest.starts_with("{stream}") {
                i += "{stream}".len();
            } else if rest.starts_with("{role}") {
                i += "{role}".len();
            } else {
                return false;
            }
        } else if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'-') {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// Validates `controller.identityClientId` (`^[A-Za-z0-9._:@/-]+$`, 1..=128).
#[must_use]
pub fn is_identity_client_id(raw: &str) -> bool {
    (1..=128).contains(&raw.len()) && is_token_ident_chars(raw)
}

/// Validates `core.kernelAudience` (`^[A-Za-z0-9._:@/-]+$`, 1..=256).
#[must_use]
pub fn is_kernel_audience(raw: &str) -> bool {
    (1..=256).contains(&raw.len()) && is_token_ident_chars(raw)
}

fn is_token_ident_chars(raw: &str) -> bool {
    raw.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'-'))
}

/// Validates `core.trustDomain` (`^[a-z0-9](?:[a-z0-9._-]{0,253}[a-z0-9])?$`, 1..=255).
#[must_use]
pub fn is_trust_domain(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return false;
    }
    let is_end = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let is_mid = |b: u8| is_end(b) || matches!(b, b'.' | b'_' | b'-');
    is_end(bytes[0]) && is_end(bytes[bytes.len() - 1]) && bytes.iter().all(|b| is_mid(*b))
}

/// Validates `host.cniPolicyKind` (`^[A-Z][A-Za-z0-9]{1,62}$`, 2..=63).
#[must_use]
pub fn is_cni_policy_kind(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    (2..=63).contains(&bytes.len())
        && bytes[0].is_ascii_uppercase()
        && bytes[1..].iter().all(u8::is_ascii_alphanumeric)
}

/// Validates `core.usageKinds.*.name` (`^[a-z][a-z0-9._-]{0,63}$`, 1..=64).
#[must_use]
pub fn is_usage_kind_name(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Permitted URL scheme families matching `installation.schema.json` and `stream.schema.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlSchemeKind {
    HttpsOnly,
    HttpOrHttps,
    HttpsOrOci,
}

/// Validates a declaration URL against the schema's exact scheme, host, port, and path grammar.
#[must_use]
pub fn is_valid_url(raw: &str, kind: UrlSchemeKind) -> bool {
    let (min_len, after_scheme) = match kind {
        UrlSchemeKind::HttpsOnly => (9usize, raw.strip_prefix("https://")),
        UrlSchemeKind::HttpOrHttps => (
            8usize,
            raw.strip_prefix("https://")
                .or_else(|| raw.strip_prefix("http://")),
        ),
        UrlSchemeKind::HttpsOrOci => (
            7usize,
            raw.strip_prefix("https://")
                .or_else(|| raw.strip_prefix("oci://")),
        ),
    };
    if raw.len() < min_len || raw.len() > 2048 {
        return false;
    }
    let Some(rest) = after_scheme else {
        return false;
    };
    let (authority, path_opt) = match rest.split_once('/') {
        Some((auth, path)) => (auth, Some(path)),
        None => (rest, None),
    };
    if !is_valid_host_optional_port(authority) {
        return false;
    }
    if let Some(path) = path_opt
        && !path.bytes().all(is_allowed_url_path_byte)
    {
        return false;
    }
    true
}

fn is_valid_host_optional_port(authority: &str) -> bool {
    if authority.is_empty() {
        return false;
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty() || !host.split('.').all(is_dns_label) {
        return false;
    }
    if let Some(port_str) = port_opt {
        if !is_positive_canonical_uint(port_str) {
            return false;
        }
        let Ok(port) = port_str.parse::<u16>() else {
            return false;
        };
        if port == 0 {
            return false;
        }
    }
    true
}

fn is_allowed_url_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'.' | b'_'
                | b'~'
                | b':'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
                | b'/'
                | b'-'
        )
}

/// Extracts the `host[:port]` authority from a validated `scheme://authority[/path]` URL.
#[must_use]
pub fn url_authority(raw: &str) -> Option<&str> {
    let (_, rest) = raw.split_once("://")?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        None
    } else {
        Some(authority)
    }
}

/// Extracts just the lowercase hostname (without port) from a validated URL.
#[must_use]
pub fn url_host(raw: &str) -> Option<&str> {
    let authority = url_authority(raw)?;
    Some(authority.split(':').next().unwrap_or(authority))
}

/// Extracts the trimmed path prefix (without leading or trailing `/`) from a URL, or `""` if none.
#[must_use]
pub fn url_path_prefix(raw: &str) -> &str {
    let Some((_, rest)) = raw.split_once("://") else {
        return "";
    };
    match rest.split_once('/') {
        Some((_, path)) => path.trim_matches('/'),
        None => "",
    }
}

/// Returns `true` when `host` is a dotted 4-octet all-digit IPv4 literal (e.g. `10.96.0.12`).
#[must_use]
pub fn is_ipv4_literal_host(host: &str) -> bool {
    let mut count = 0usize;
    for seg in host.split('.') {
        count += 1;
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    count == 4
}

/// Returns `true` if a URL's path portion contains `.` or `..` traversal segments (including
/// percent-encoded `%2e`/`%2f`/`%5c` separator or dot tricks).
#[must_use]
pub fn url_has_path_traversal(raw: &str) -> bool {
    let path = match raw.split_once("://") {
        Some((_, rest)) => match rest.split_once('/') {
            Some((_, p)) => p,
            None => return false,
        },
        None => raw,
    };
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") || lower.contains('\\') {
        return true;
    }
    path.split('/').any(is_dot_or_encoded_dot_segment)
}

fn is_dot_or_encoded_dot_segment(seg: &str) -> bool {
    if seg == "." || seg == ".." {
        return true;
    }
    // Check percent-encoded `.` (`%2e` / `%2E`) variants like `%2e%2e`, `.%2e`, `%2e.`.
    let lower = seg.to_ascii_lowercase();
    let decoded = lower.replace("%2e", ".");
    decoded == "." || decoded == ".."
}

/// Validates `identity.tokenProxyPath` (`^/(?:[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*)$`, 2..=512).
#[must_use]
pub fn is_url_path(raw: &str) -> bool {
    if raw.len() < 2 || raw.len() > 512 {
        return false;
    }
    let Some(rest) = raw.strip_prefix('/') else {
        return false;
    };
    rest.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
    })
}

/// Validates a SPIFFE ID matching `installation.schema.json` `$defs/spiffeId`.
#[must_use]
pub fn is_spiffe_id(raw: &str) -> bool {
    if raw.len() < 12 || raw.len() > 2048 {
        return false;
    }
    let Some(rest) = raw.strip_prefix("spiffe://") else {
        return false;
    };
    let Some((td, path)) = rest.split_once('/') else {
        return false;
    };
    if !is_trust_domain(td) || path.is_empty() {
        return false;
    }
    path.split('/').all(is_spiffe_path_segment)
}

fn is_spiffe_path_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let is_seg_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    let is_non_dot = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    if !bytes.iter().all(|b| is_seg_char(*b)) {
        return false;
    }
    if bytes[0] == b'.' {
        bytes.len() >= 2 && is_non_dot(bytes[1])
    } else {
        is_non_dot(bytes[0])
    }
}

/// Extracts the trust domain component from a validated SPIFFE ID.
#[must_use]
pub fn spiffe_trust_domain(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix("spiffe://")?;
    let (td, _) = rest.split_once('/')?;
    Some(td)
}

/// Extracts the `/...` workload path from a validated SPIFFE ID.
#[must_use]
pub fn spiffe_path(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix("spiffe://")?;
    let idx = rest.find('/')?;
    Some(&rest[idx..])
}

/// Validates an IPv4 or IPv6 CIDR matching `installation.schema.json` `$defs/cidr`.
#[must_use]
pub fn is_cidr(raw: &str) -> bool {
    let Some((addr, prefix_str)) = raw.split_once('/') else {
        return false;
    };
    if !is_canonical_uint(prefix_str) {
        return false;
    }
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    if addr.contains('.') {
        prefix <= 32 && is_ipv4_addr(addr)
    } else if addr.contains(':') {
        prefix <= 128 && is_pure_ipv6_addr(addr)
    } else {
        false
    }
}

fn is_ipv4_addr(addr: &str) -> bool {
    let mut parts = addr.split('.');
    let mut count = 0usize;
    for part in &mut parts {
        count += 1;
        if count > 4 || !is_canonical_uint(part) {
            return false;
        }
        if part.parse::<u8>().is_err() {
            return false;
        }
    }
    count == 4
}

fn is_pure_ipv6_addr(addr: &str) -> bool {
    let is_hextet =
        |s: &str| (1..=4).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit());

    if let Some((left, right)) = addr.split_once("::") {
        if right.contains("::") {
            return false;
        }
        let left_count = if left.is_empty() {
            0usize
        } else {
            let mut n = 0usize;
            for seg in left.split(':') {
                if !is_hextet(seg) {
                    return false;
                }
                n += 1;
            }
            n
        };
        let right_count = if right.is_empty() {
            0usize
        } else {
            let mut n = 0usize;
            for seg in right.split(':') {
                if !is_hextet(seg) {
                    return false;
                }
                n += 1;
            }
            n
        };
        left_count + right_count <= 7
    } else {
        let mut count = 0usize;
        for seg in addr.split(':') {
            if !is_hextet(seg) {
                return false;
            }
            count += 1;
        }
        count == 8
    }
}

/// Validates a Kubernetes label key (`installation.schema.json` `$defs/k8sLabelMap`).
///
/// `shortcut: Enforces Kubernetes's 253-character DNS subdomain cap on the optional prefix in
/// addition to the 317-character overall schema bound; matches Kubernetes API server validation.`
#[must_use]
pub fn is_k8s_label_key(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 317 {
        return false;
    }
    match raw.split_once('/') {
        Some((prefix, name)) => {
            !name.contains('/') && is_dns_subdomain(prefix) && is_k8s_label_segment(name)
        }
        None => is_k8s_label_segment(raw),
    }
}

/// Validates a Kubernetes label value (empty string or `^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$`).
#[must_use]
pub fn is_k8s_label_value(raw: &str) -> bool {
    raw.is_empty() || is_k8s_label_segment(raw)
}

fn is_k8s_label_segment(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let is_end = |b: u8| b.is_ascii_alphanumeric();
    let is_mid = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    is_end(bytes[0]) && is_end(bytes[bytes.len() - 1]) && bytes.iter().all(|b| is_mid(*b))
}

/// Validates an OCI chart reference matching `installation.schema.json` `$defs/ociChartRef`.
#[must_use]
pub fn is_oci_chart_ref(raw: &str) -> bool {
    if raw.len() < 84 || raw.len() > 1024 {
        return false;
    }
    let Some(rest) = raw.strip_prefix("oci://") else {
        return false;
    };
    let Some((before_digest, digest)) = rest.split_once("@sha256:") else {
        return false;
    };
    if !is_hex64(digest) {
        return false;
    }
    let Some((authority, repo_and_ver)) = before_digest.split_once('/') else {
        return false;
    };
    if !is_valid_host_optional_port(authority) {
        return false;
    }
    let Some((repo, version)) = repo_and_ver.rsplit_once(':') else {
        return false;
    };
    is_oci_repo_path(repo) && is_chart_semver(version)
}

/// Extracts `host[:port]` from a validated `oci://host[:port]/...` chart reference.
#[must_use]
pub fn oci_chart_authority(raw: &str) -> Option<&str> {
    url_authority(raw)
}

/// Extracts the repository path (between `oci://host[:port]/` and `:<semver>@sha256:...`) from a
/// validated OCI chart reference.
#[must_use]
pub fn oci_chart_repo_path(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix("oci://")?;
    let (before_digest, _) = rest.split_once("@sha256:")?;
    let (_, repo_and_ver) = before_digest.split_once('/')?;
    let (repo, _) = repo_and_ver.rsplit_once(':')?;
    Some(repo)
}

/// Extracts the explicit semver chart version from a validated OCI chart reference.
#[must_use]
pub fn oci_chart_version(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix("oci://")?;
    let (before_digest, _) = rest.split_once("@sha256:")?;
    let (_, repo_and_ver) = before_digest.split_once('/')?;
    let (_, version) = repo_and_ver.rsplit_once(':')?;
    Some(version)
}

/// Validates a digest-pinned container image reference matching `installation.schema.json` `$defs/pinnedImageRef`.
#[must_use]
pub fn is_pinned_image_ref(raw: &str) -> bool {
    if raw.len() < 75 || raw.len() > 1024 {
        return false;
    }
    let Some((before_digest, digest)) = raw.split_once("@sha256:") else {
        return false;
    };
    if !is_hex64(digest) {
        return false;
    }
    let Some((authority, repo_and_tag)) = before_digest.split_once('/') else {
        return false;
    };
    if !is_valid_host_optional_port(authority) {
        return false;
    }
    match repo_and_tag.rsplit_once(':') {
        Some((repo, tag)) => is_oci_repo_path(repo) && is_image_tag(tag),
        None => is_oci_repo_path(repo_and_tag),
    }
}

/// Extracts `host[:port]` from a validated `<host[:port]>/<repo>@sha256:...` image reference.
#[must_use]
pub fn pinned_image_authority(raw: &str) -> Option<&str> {
    let (authority, _) = raw.split_once('/')?;
    if authority.is_empty() {
        None
    } else {
        Some(authority)
    }
}

/// Extracts the repository path (between `<host[:port]>/` and `[:tag]@sha256:...`) from a
/// validated pinned image reference.
#[must_use]
pub fn pinned_image_repo_path(raw: &str) -> Option<&str> {
    let (before_digest, _) = raw.split_once("@sha256:")?;
    let (_, repo_and_tag) = before_digest.split_once('/')?;
    match repo_and_tag.rsplit_once(':') {
        Some((repo, _)) => Some(repo),
        None => Some(repo_and_tag),
    }
}

/// Extracts the optional explicit tag (without leading `:`) from a validated pinned image reference.
#[must_use]
pub fn pinned_image_tag(raw: &str) -> Option<&str> {
    let (before_digest, _) = raw.split_once("@sha256:")?;
    let (_, repo_and_tag) = before_digest.split_once('/')?;
    repo_and_tag.rsplit_once(':').map(|(_, tag)| tag)
}

/// Checks whether an OCI chart/image repository path lies under `registry_prefix` on a segment
/// boundary (`""` permits any path on the mirrored registry host).
#[must_use]
pub fn repo_matches_registry_prefix(repo_path: &str, registry_prefix: &str) -> bool {
    if registry_prefix.is_empty() {
        return true;
    }
    if repo_path == registry_prefix {
        return true;
    }
    repo_path
        .strip_prefix(registry_prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_oci_repo_path(repo: &str) -> bool {
    !repo.is_empty() && repo.split('/').all(is_oci_repo_segment)
}

/// Matches `[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*`.
fn is_oci_repo_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let mut i = 0;
    if !is_alnum(bytes[i]) {
        return false;
    }
    while i < bytes.len() && is_alnum(bytes[i]) {
        i += 1;
    }
    while i < bytes.len() {
        match bytes[i] {
            b'.' => i += 1,
            b'_' => {
                i += 1;
                if i < bytes.len() && bytes[i] == b'_' {
                    i += 1;
                }
            }
            b'-' => {
                while i < bytes.len() && bytes[i] == b'-' {
                    i += 1;
                }
            }
            _ => return false,
        }
        if i >= bytes.len() || !is_alnum(bytes[i]) {
            return false;
        }
        while i < bytes.len() && is_alnum(bytes[i]) {
            i += 1;
        }
    }
    true
}

/// Matches `(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?`.
fn is_chart_semver(ver: &str) -> bool {
    let (core, pre_opt) = match ver.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (ver, None),
    };
    if K8sVersion::parse(core).is_err() {
        return false;
    }
    if let Some(pre) = pre_opt {
        return !pre.is_empty()
            && pre
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    }
    true
}

/// Matches `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`.
fn is_image_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    (1..=128).contains(&bytes.len())
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates `stream.delivery.path` matching `stream.schema.json` `$defs/relativeRepoPath`.
#[must_use]
pub fn is_relative_repo_path(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 512 {
        return false;
    }
    if raw == "." {
        return true;
    }
    raw.split('/').all(is_relative_repo_segment)
}

fn is_relative_repo_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let is_body = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    if !bytes.iter().all(|b| is_body(*b)) {
        return false;
    }
    if bytes[0] == b'.' {
        bytes.len() >= 2 && (bytes[1].is_ascii_alphanumeric() || matches!(bytes[1], b'_' | b'-'))
    } else {
        bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_'
    }
}

/// Validates `stream.delivery.revision` matching `stream.schema.json`.
///
/// Pattern: `^[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*(?:/[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*)*$`
#[must_use]
pub fn is_git_revision(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 256 {
        return false;
    }
    raw.split('/').all(is_git_revision_segment)
}

fn is_git_revision_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    let is_part = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let mut parts = seg.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    if !first.bytes().all(is_part) {
        return false;
    }
    for part in parts {
        if part.is_empty() || !part.bytes().all(is_part) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workload_subject_is_one_service_account_outside_kube_system() {
        assert!(is_workload_subject(
            "system:serviceaccount:default:workload"
        ));
        assert!(is_workload_subject(
            "system:serviceaccount:lager:lager-api.v2"
        ));
        for bad in [
            "system:serviceaccount:kube-system:coredns",
            "system:serviceaccount:default",
            "system:serviceaccount:default:*",
            "system:serviceaccount:Default:workload",
            "system:serviceaccount:default:work:load",
            "system:node:default:workload",
            "",
        ] {
            assert!(!is_workload_subject(bad), "{bad}");
        }
    }

    #[test]
    fn cpu_millicores_parses_exact_forms_and_rejects_invalid() {
        assert_eq!(CpuMillicores::parse("500m").unwrap().as_millicores(), 500);
        assert_eq!(CpuMillicores::parse("1m").unwrap().as_millicores(), 1);
        assert_eq!(CpuMillicores::parse("2").unwrap().as_millicores(), 2000);
        assert_eq!(CpuMillicores::parse("64").unwrap().as_millicores(), 64_000);
        assert_eq!(CpuMillicores::parse("1.5").unwrap().as_millicores(), 1500);
        assert_eq!(CpuMillicores::parse("0.50").unwrap().as_millicores(), 500);
        assert_eq!(CpuMillicores::parse("0.001").unwrap().as_millicores(), 1);

        for bad in [
            "", "0", "0m", "0.0", "0.000", "05m", "01", "1.2345", "-1", "1Gi",
        ] {
            assert!(
                CpuMillicores::parse(bad).is_err(),
                "expected {bad:?} to fail"
            );
        }
    }

    #[test]
    fn byte_quantities_compute_exact_checked_values_without_float_drift() {
        let g15 = ExactBytes::parse("1.5Gi").unwrap();
        assert_eq!(g15.whole_bytes(), 1_610_612_736);

        let g3 = g15.checked_add(g15).unwrap();
        assert_eq!(g3, ExactBytes::parse("3Gi").unwrap());

        // Kubernetes `resource.Quantity.Value()` rounds fractional bytes up (0.3Ki = 307.2 -> 308B).
        let frac_ki = ExactBytes::parse("0.3Ki").unwrap();
        assert_eq!(frac_ki.whole_bytes(), 308);
        let ten_frac = (0..10).fold(ExactBytes::ZERO, |acc, _| acc.checked_add(frac_ki).unwrap());
        assert_eq!(ten_frac.whole_bytes(), 3080);

        // Even tiny positive fractions never truncate down to 0 bytes.
        assert_eq!(
            ExactBytes::parse("0.0000000001Ki").unwrap().whole_bytes(),
            1
        );

        assert_eq!(ExactBytes::parse("100k").unwrap().whole_bytes(), 100_000);
        assert_eq!(
            ExactBytes::parse("128Gi").unwrap().whole_bytes(),
            128 * (1u128 << 30)
        );

        for bad in ["", "0Gi", "0.0Gi", "100", "05Gi", "-2Gi", "1.Gi", "1Bi"] {
            assert!(ExactBytes::parse(bad).is_err(), "expected {bad:?} to fail");
        }
    }

    #[test]
    fn k8s_version_orders_numerically_not_lexicographically() {
        let v1359 = K8sVersion::parse("1.35.9").unwrap();
        let v13510 = K8sVersion::parse("1.35.10").unwrap();
        let v1360 = K8sVersion::parse("1.36.0").unwrap();
        assert!(v1359 < v13510);
        assert!(v13510 < v1360);
        assert_eq!(v13510.minor_pair(), (1, 35));

        for bad in ["1.35", "v1.35.10", "1.035.10", "1.35.10-rc1", "1.35.10\n"] {
            assert!(K8sVersion::parse(bad).is_err(), "expected {bad:?} to fail");
        }
    }

    #[test]
    fn cidr_and_spiffe_and_oci_validators_match_schemas() {
        assert!(is_cidr("198.51.100.0/24"));
        assert!(is_cidr("192.0.2.10/32"));
        assert!(is_cidr("2001:db8:42::/48"));
        assert!(is_cidr("::1/128"));
        assert!(is_cidr("::/0"));
        for bad in [
            "256.0.0.1/24",
            "192.0.2.1/33",
            "01.2.3.4/24",
            "2001:db8::/129",
            "2001::db8::1/64",
            "192.0.2.1",
        ] {
            assert!(!is_cidr(bad), "expected bad CIDR {bad:?}");
        }

        assert!(is_spiffe_id("spiffe://trust.example.org/core/kernel"));
        assert!(!is_spiffe_id("spiffe://trust.example.org"));
        assert!(!is_spiffe_id("spiffe://trust.example.org/../escape"));
        assert!(!is_spiffe_id("https://trust.example.org/core/kernel"));

        let sha = "a".repeat(64);
        assert!(is_oci_chart_ref(&format!(
            "oci://reg.example.org/charts/vcluster:0.37.7@sha256:{sha}"
        )));
        assert!(!is_oci_chart_ref(&format!(
            "oci://reg.example.org/charts/vcluster@sha256:{sha}"
        )));
        assert!(!is_oci_chart_ref(
            "oci://reg.example.org/charts/vcluster:0.37.7"
        ));

        assert!(is_pinned_image_ref(&format!(
            "reg.example.org/mirror/loft-sh/vcluster-oss:0.37.7@sha256:{sha}"
        )));
        assert!(is_pinned_image_ref(&format!(
            "reg.example.org/mirror/loft-sh/vcluster-oss@sha256:{sha}"
        )));
        assert!(!is_pinned_image_ref(
            "reg.example.org/mirror/loft-sh/vcluster-oss:0.37.7"
        ));

        assert!(is_relative_repo_path("."));
        assert!(is_relative_repo_path("manifests/prod"));
        assert!(is_relative_repo_path(".config/deploy"));
        assert!(!is_relative_repo_path("../escape"));
        assert!(!is_relative_repo_path("a/../b"));
        assert!(!is_relative_repo_path("/abs/path"));

        assert!(is_git_revision("main"));
        assert!(is_git_revision("release/v2.4"));
        assert!(!is_git_revision("release/v2..4"));
        assert!(!is_git_revision(".hidden"));

        assert!(url_has_path_traversal(
            "https://git.example.org/org/../other.git"
        ));
        assert!(url_has_path_traversal(
            "https://git.example.org/org/%2e%2e/other.git"
        ));
        assert!(url_has_path_traversal(
            "https://git.example.org/org/..%2fother.git"
        ));
        assert!(url_has_path_traversal(
            "https://git.example.org/org/..%5cother.git"
        ));
        assert!(!url_has_path_traversal(
            "https://git.example.org/org/repo.git"
        ));
        assert!(is_ipv4_literal_host("10.96.0.12"));
        assert!(!is_ipv4_literal_host("git.example.org"));
        assert!(repo_matches_registry_prefix(
            "library/charts/vcluster",
            "library"
        ));
        assert!(!repo_matches_registry_prefix(
            "library-evil/charts/vcluster",
            "library"
        ));
        assert!(repo_matches_registry_prefix("any/path", ""));

        // Factory and Stream names strictly forbid `.` (and `/`) so dot-delimited K3 usage keys
        // (`host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z`) can never be ambiguous.
        assert!(is_factory_name("fac-a"));
        assert!(!is_factory_name("fac.a"));
        assert!(!is_factory_name("a.b"));
        assert!(!is_factory_name("fac/a"));
        assert!(!is_factory_name("."));
        assert!(!is_factory_name(".."));
        assert!(is_stream_name("stream-a"));
        assert!(!is_stream_name("stream.a"));
        assert!(!is_stream_name("a.b"));
        assert!(!is_stream_name("stream/a"));
    }
}
