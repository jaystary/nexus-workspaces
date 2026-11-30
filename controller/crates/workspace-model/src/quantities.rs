//! Exact resource quantities, numeric Kubernetes semver, and schema-equivalent string validators.
//!
//! Feature: WS4b, WS-ENT-1, WS-UX-4a
//!
//! All resource calculations use checked integer arithmetic (`u128`) with zero floating-point
//! conversions so capacity sums never suffer precision drift or silent wrap-around.

use core::fmt;

use crate::domain::{validate_dns_label, validate_rfc1035_label};
use crate::{
    MAX_ADAPTER_NAME_LEN, MAX_DESKTOP_WORK_VOLUME_BYTES, MAX_DNS_LABEL_LEN, MAX_FACTORY_NAME_LEN,
    MAX_OFFER_SERVICE_NAME_LEN, MAX_STREAM_NAME_LEN, MIN_DESKTOP_WORK_VOLUME_BYTES,
};

/// Maximum safe integer allowed by the Draft 2020-12 schemas for `modelTokensPerDay` (`2^53 - 1`).
pub const MAX_SAFE_MODEL_TOKENS: u64 = 9_007_199_254_740_991;

/// Largest `stream.boardItem` (`SPEC.md` §4.3): an issue number, bounded by the schemas' largest safe integer.
pub const MAX_BOARD_ITEM: u64 = 9_007_199_254_740_991;

/// Maximum byte length of `installation.identity.certificateAuthority` (`installation.schema.json`).
pub const MAX_CA_BUNDLE_BYTES: usize = 65_536;

/// Maximum number of entries in `installation.identity.loginRedirectUris` (`installation.schema.json`).
pub const MAX_LOGIN_REDIRECT_URIS: usize = 16;

/// Maximum number of entries in `installation.pools.own.sandboxedInstanceFamilies` (`installation.schema.json`).
pub const MAX_SANDBOXED_INSTANCE_FAMILIES: usize = 16;

/// Maximum number of entries in `installation.pools.controlPlane.tolerations` (`installation.schema.json`).
pub const MAX_CONTROL_PLANE_TOLERATIONS: usize = 8;

/// Maximum number of entries in `installation.core.hostServices` (`installation.schema.json`).
pub const MAX_CORE_HOST_SERVICES: usize = 16;

/// Maximum length of `installation.core.hostServices[].alias` (`installation.schema.json`).
pub const MAX_CORE_HOST_SERVICE_ALIAS_LEN: usize = 32;

/// Maximum number of Stream names in `installation.core.hostServices[].streams` (`installation.schema.json`).
pub const MAX_CORE_HOST_SERVICE_STREAMS: usize = 64;

/// Reserved virtual `workspace/*` aliases that `installation.core.hostServices[].alias` may never reuse.
pub const RESERVED_HOST_SERVICE_ALIASES: &[&str] = &["gateway", "telemetry", "kernel"];

/// Reserved host namespace prefixes that `installation.core.hostServices[].service` may never target
/// (in addition to `default` and all installation-specific system/core namespaces).
pub const RESERVED_HOST_SERVICE_NAMESPACE_PREFIXES: &[&str] =
    &["kube-", "stream-", "adapter-", "scheduler-"];

/// Default virtual ServiceAccount subject for a Stream's workload `federated-jwt` client
/// (`installation.identity.workloadSubject`, `SPEC.md` §5.7).
pub const DEFAULT_WORKLOAD_SUBJECT: &str = "system:serviceaccount:default:workload";

/// Default virtual ServiceAccount subject for a Stream's kernel RFC 8693 token-exchange client
/// (`installation.identity.kernelExchangeSubject`, `SPEC.md` §5.7).
pub const DEFAULT_KERNEL_EXCHANGE_SUBJECT: &str = "system:serviceaccount:default:kernel-exchange";

/// Default virtual ServiceAccount subject for a Stream's MCP/CLI RFC 8693 token-exchange client
/// (`installation.identity.mcpExchangeSubject`, `SPEC.md` §5.7).
pub const DEFAULT_MCP_EXCHANGE_SUBJECT: &str = "system:serviceaccount:default:mcp-exchange";

/// Reserved built-in identity / Git client IDs that `installation.core.hostServices[].audience`
/// may never target (`D19`).
pub const RESERVED_HOST_SERVICE_AUDIENCES: &[&str] = &[
    "forgejo",
    "account",
    "account-console",
    "admin-cli",
    "broker",
    "realm-management",
    "security-admin-console",
];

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

/// Validates `stream.terminal.desktop.workVolume.size` (`SPEC.md` §§4.3, 5.10, `WS-UX-4a`):
/// valid Kubernetes storage quantity strictly bounded in `1Gi..=100Gi` matching
/// `schemas/stream.schema.json` `$defs/desktopWorkVolumeSize` (`Gi` with optional fraction,
/// integer `Mi` `1024Mi..=102400Mi`, or integer `G` `2G..=107G`, rejecting leading `0`/`+`
/// and trailing `.`).
#[must_use]
pub fn is_desktop_work_volume_size(raw: &str) -> bool {
    if raw.len() < 2 || raw.len() > 32 {
        return false;
    }
    let bytes_slice = raw.as_bytes();
    if !matches!(bytes_slice[0], b'1'..=b'9') {
        return false;
    }
    if let Some(num) = raw.strip_suffix("Gi") {
        let (int_part, frac_part) = match num.split_once('.') {
            Some((i, f)) => {
                if i.is_empty() || f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                    return false;
                }
                (i, Some(f))
            }
            None => (num, None),
        };
        if !int_part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(int_val) = int_part.parse::<u64>() else {
            return false;
        };
        if int_val == 100 {
            if let Some(frac) = frac_part
                && !frac.bytes().all(|b| b == b'0')
            {
                return false;
            }
        } else if !(1..=99).contains(&int_val) {
            return false;
        }
    } else if let Some(num) = raw.strip_suffix("Mi") {
        if !num.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(val) = num.parse::<u64>() else {
            return false;
        };
        if !(1024..=102_400).contains(&val) {
            return false;
        }
    } else if let Some(num) = raw.strip_suffix('G') {
        if !num.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(val) = num.parse::<u64>() else {
            return false;
        };
        if !(2..=107).contains(&val) {
            return false;
        }
    } else {
        return false;
    }
    let Ok(parsed) = ExactBytes::parse(raw) else {
        return false;
    };
    let bytes = parsed.whole_bytes();
    (MIN_DESKTOP_WORK_VOLUME_BYTES..=MAX_DESKTOP_WORK_VOLUME_BYTES).contains(&bytes)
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

/// Validates an EC2 instance family name (`installation.pools.own.sandboxedInstanceFamilies`,
/// `^[a-z][a-z0-9]{1,15}$`).
#[must_use]
pub fn is_ec2_instance_family(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    (2..=16).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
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

/// Validates `core.hostServices[].alias` (`^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`, 1..=32,
/// distinct from reserved `gateway`, `telemetry`, and `kernel`).
#[must_use]
pub fn is_host_service_alias(raw: &str) -> bool {
    validate_rfc1035_label(raw, MAX_CORE_HOST_SERVICE_ALIAS_LEN).is_ok()
        && !RESERVED_HOST_SERVICE_ALIASES.contains(&raw)
}

/// Returns true when `ns` is `default` or uses a reserved platform namespace prefix
/// (`kube-*`, `stream-*`, `adapter-*`, `scheduler-*`).
/// Installation-specific system and core namespaces are additionally enforced dynamically against
/// `InstallationSpec` in `validate.rs`.
#[must_use]
pub fn is_reserved_host_service_namespace(ns: &str) -> bool {
    ns == "default"
        || RESERVED_HOST_SERVICE_NAMESPACE_PREFIXES
            .iter()
            .any(|prefix| ns.starts_with(prefix))
}

/// Validates `core.hostServices[].service` (`<namespace>/<serviceName>`: DNS-1123 namespace and
/// RFC 1035 service name starting with a lowercase letter, refusing `default` and reserved prefixes).
#[must_use]
pub fn is_host_service_ref(raw: &str) -> bool {
    let Some((ns, svc)) = raw.split_once('/') else {
        return false;
    };
    !svc.contains('/')
        && is_dns_label(ns)
        && validate_rfc1035_label(svc, 63).is_ok()
        && !is_reserved_host_service_namespace(ns)
}

/// Validates `core.hostServices[].audience` (1..=256 visible ASCII `0x21..=0x7e`, never starting
/// with `stream-` and never `"forgejo"` or a Keycloak built-in client ID, `D19`).
#[must_use]
pub fn is_host_service_audience(raw: &str) -> bool {
    (1..=256).contains(&raw.len())
        && raw.bytes().all(|b| (b'!'..=b'~').contains(&b))
        && !raw.starts_with("stream-")
        && !RESERVED_HOST_SERVICE_AUDIENCES.contains(&raw)
}

/// Returns `true` when `audience` matches the derived Stream MCP OAuth 2.1 resource URI syntax
/// `https://<valid-stream-name>-mcp.<app_domain>[:<port>]/mcp` (case-insensitive scheme/authority),
/// shared between `check` (`validate.rs`) and `serve` (`keycloak.rs`) so they never disagree (`D19`).
#[must_use]
pub fn is_derived_mcp_resource_uri_for_app_domain(
    audience: &str,
    app_domain: &str,
    app_entry_port: Option<u16>,
) -> bool {
    let lower = audience.to_ascii_lowercase();
    let dom = app_domain.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("https://") else {
        return false;
    };
    let portless_suffix = format!("-mcp.{dom}/mcp");
    let candidate = rest.strip_suffix(&portless_suffix).or_else(|| {
        app_entry_port
            .filter(|&p| p != 443)
            .and_then(|p| rest.strip_suffix(&format!("-mcp.{dom}:{p}/mcp")))
    });
    candidate.is_some_and(is_stream_name)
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
    if host.is_empty() || host.len() > 253 || !host.split('.').all(is_dns_label) {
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

/// Extracts the `host[:port]` authority from a validated `scheme://authority[/path][?query][#fragment]` URL.
#[must_use]
pub fn url_authority(raw: &str) -> Option<&str> {
    let (_, rest) = raw.split_once("://")?;
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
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
    let before_frag = raw.split('#').next().unwrap_or(raw);
    let before_query = before_frag.split('?').next().unwrap_or(before_frag);
    let path = match before_query.split_once("://") {
        Some((_, rest)) => match rest.split_once('/') {
            Some((_, p)) => p,
            None => return false,
        },
        None => before_query,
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

/// Validates an OAuth 2.0 redirect URI for per-Stream public PKCE login clients
/// (`installation.identity.loginRedirectUris`, `SPEC.md` §§4.2, 5.7).
///
/// Permits only `https://<valid-host>[:port][/path]` or loopback `http://` (`localhost`,
/// `127.0.0.1`, or `[::1]`) with optional port and clean path; strictly forbids wildcards (`*`),
/// userinfo (`@`), query parameters (`?`), fragments (`#`), path traversal (`.`/`..`), and
/// non-loopback `http://`.
#[must_use]
pub fn is_login_redirect_uri(raw: &str) -> bool {
    if raw.len() < 9 || raw.len() > 2048 {
        return false;
    }
    if raw.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'*' | b'?' | b'#' | b'@' | b'\\' | b'%')
    }) {
        return false;
    }

    let (authority, path_opt) = if let Some(rest) = raw.strip_prefix("https://") {
        let (auth, path) = split_authority_and_path(rest);
        if !is_valid_host_optional_port(auth) {
            return false;
        }
        (auth, path)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        let (auth, path) = split_authority_and_path(rest);
        if !is_loopback_authority(auth) {
            return false;
        }
        (auth, path)
    } else {
        return false;
    };

    if authority.is_empty() {
        return false;
    }

    if let Some(path) = path_opt {
        if path.starts_with('/') {
            return false;
        }
        let trimmed_trailing = path.strip_suffix('/').unwrap_or(path);
        if !trimmed_trailing.is_empty() {
            for seg in trimmed_trailing.split('/') {
                if seg.is_empty()
                    || seg == "."
                    || seg == ".."
                    || !seg.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'.' | b'_' | b'~' | b':' | b'+' | b'-')
                    })
                {
                    return false;
                }
            }
        }
    }

    true
}

/// Validates an HTTPS-only OAuth 2.1 redirect URI (`stream.mcp.cloudConnectors[].redirectUris`,
/// `SPEC.md` §§4.3, 5.7, `UX-1a`): strictly `https://` with valid non-loopback, non-numeric DNS
/// host, optional port, and clean path (zero `http://`, zero loopback/IPv4/numeric aliases such as
/// `127.1`, `2130706433`, `0177.0.0.1`, `0.0.0.0`, `0x7f000001`, zero wildcards/userinfo/query/fragment/traversal).
#[must_use]
pub fn is_https_redirect_uri(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    if !is_login_redirect_uri(raw) {
        return false;
    }
    let (authority, _) = split_authority_and_path(rest);
    !is_disallowed_https_redirect_authority(authority)
}

fn is_disallowed_https_redirect_authority(authority: &str) -> bool {
    if authority.starts_with("[::1]") {
        return true;
    }
    let host = authority.split(':').next().unwrap_or(authority);
    host == "localhost" || host.ends_with(".localhost") || host_ends_in_ipv4_number(host)
}

/// WHATWG URL standard "ends in a number" check: rejects bare/dotted decimal, octal, and `0x`
/// hex IPv4 numeric hosts (`127.0.0.1`, `127.1`, `127.0.1`, `0177.0.0.1`, `2130706433`, `0.0.0.0`,
/// `0`, `0x7f000001`, etc.) while preserving legitimate DNS names like `localhost.example.org`.
#[must_use]
pub fn is_numeric_ipv4_host(host: &str) -> bool {
    host_ends_in_ipv4_number(host)
}

fn host_ends_in_ipv4_number(host: &str) -> bool {
    let Some(last) = host.rsplit('.').next() else {
        return true;
    };
    if last.is_empty() {
        return true;
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"))
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    false
}

/// Validates an MCP cloud-connector vendor name (`stream.mcp.cloudConnectors[].vendor`,
/// `1..=20` lowercase RFC 1035 label starting with `[a-z]`).
#[must_use]
pub fn is_mcp_vendor_name(raw: &str) -> bool {
    !raw.contains('.') && validate_rfc1035_label(raw, crate::MAX_MCP_VENDOR_NAME_LEN).is_ok()
}

/// Validates an optional MCP operation scope (`stream.mcp.allowedScopes[]`, `UX-1a`).
#[must_use]
pub fn is_mcp_scope(raw: &str) -> bool {
    crate::MCP_ALLOWED_SCOPES.contains(&raw)
}

/// Validates a required non-blank X.509 client-certificate subject DN
/// (`stream.mcp.managedClient.subjectDn`, `^[A-Za-z0-9=, ._:/@+-]+$`, `1..=256`, non-blank).
#[must_use]
pub fn is_mcp_subject_dn(raw: &str) -> bool {
    (1..=256).contains(&raw.len())
        && !raw.trim().is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'=' | b',' | b' ' | b'.' | b'_' | b':' | b'/' | b'@' | b'+' | b'-'
                )
        })
}

/// Maximum number of optional installation components declared under `installation.connect.components` (`SPEC.md` §5.8, `#194`).
pub const MAX_CONNECT_COMPONENTS: usize = 16;

/// Maximum length of `installation.connect.components[].id` (RFC 1035 lowercase label).
pub const MAX_CONNECT_COMPONENT_ID_LEN: usize = 45;

/// Maximum length of `installation.connect.components[].label`.
pub const MAX_CONNECT_COMPONENT_LABEL_LEN: usize = 64;

/// Maximum length of `installation.connect.components[].description`.
pub const MAX_CONNECT_COMPONENT_DESCRIPTION_LEN: usize = 160;

/// Maximum length of `installation.connect.components[].category`.
pub const MAX_CONNECT_COMPONENT_CATEGORY_LEN: usize = 32;

/// Checks whether `text` contains any private-key, static-credential, or bearer-token marker
/// forbidden in Connect Portal HTML and downloaded kubeconfig responses (`SPEC.md` §5.8).
#[must_use]
pub fn contains_forbidden_secret_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let markers = [
        "private key-----",
        "client-key-data",
        "client-certificate-data",
        "client_secret",
        "access_token",
        "id_token",
        "refresh_token",
        "\ntoken:",
        " token:",
    ];
    markers.iter().any(|m| lower.contains(m)) || contains_jwt_like_token(text)
}

/// Checks whether a standalone component field value (`id`, `label`, `url`, `description`, or
/// `category`) would trip [`contains_forbidden_secret_marker`] either on its own or when
/// interpolated after a space (for example in `aria-label="Open <label>"`).
#[must_use]
pub fn has_forbidden_connect_component_marker(raw: &str) -> bool {
    contains_forbidden_secret_marker(raw) || raw.to_ascii_lowercase().starts_with("token:")
}

fn contains_jwt_like_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if &bytes[i..i + 3] == b"eyJ" {
            let mut end = i + 3;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_' | b'.'))
            {
                end += 1;
            }
            let candidate = &text[i..end];
            let mut segs = candidate.split('.');
            if let (Some(h), Some(p), Some(s), None) =
                (segs.next(), segs.next(), segs.next(), segs.next())
                && h.len() >= 8
                && p.len() >= 8
                && s.len() >= 8
                && p.starts_with("eyJ")
            {
                return true;
            }
            i = end;
        } else {
            i += 1;
        }
    }
    false
}

/// Validates `installation.connect.components[].id` (`^[a-z](?:[a-z0-9-]{0,43}[a-z0-9])?$`,
/// `SPEC.md` §§4.2, 5.8, `#194`), refusing zero-secret guard markers.
#[must_use]
pub fn is_connect_component_id(raw: &str) -> bool {
    !raw.contains('.')
        && validate_rfc1035_label(raw, MAX_CONNECT_COMPONENT_ID_LEN).is_ok()
        && !has_forbidden_connect_component_marker(raw)
}

/// Validates a trimmed printable ASCII text field on `installation.connect.components[]`
/// (`label`, `description`, `category`; 1..=`max_len`, matching `^[!-~](?:[ -~]{0,N-2}[!-~])?$`),
/// refusing zero-secret guard markers so declared copy can never trip Connect's output guard.
#[must_use]
pub fn is_connect_component_text(raw: &str, max_len: usize) -> bool {
    let b = raw.as_bytes();
    (1..=max_len).contains(&b.len())
        && b.iter().all(|c| (b' '..=b'~').contains(c))
        && b[0] != b' '
        && b[b.len() - 1] != b' '
        && !has_forbidden_connect_component_marker(raw)
}

/// Returns `true` if `raw`'s hostname targets an in-cluster Stream namespace Service
/// (`<svc>.stream-<name>` or `<svc>.stream-<name>.svc[.cluster.local]`).
#[must_use]
pub fn is_stream_cluster_service_url(raw: &str) -> bool {
    let Some(host) = url_host(raw) else {
        return false;
    };
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() == 2 && labels[1].starts_with(crate::STREAM_NAMESPACE_PREFIX) {
        return true;
    }
    labels
        .windows(2)
        .any(|w| w[0].starts_with(crate::STREAM_NAMESPACE_PREFIX) && w[1] == "svc")
}

/// Validates the schema-level URL grammar for `installation.connect.components[].url`
/// (`SPEC.md` §§4.2, 5.8, `#194`): strictly `https://` with a multi-label lowercase DNS host
/// (`<= 253` chars), optional canonical port `1..=65535`, and optional clean path free of `'`, `?`,
/// `#`, whitespace, control characters, userinfo, and zero-secret guard markers.
#[must_use]
pub fn is_connect_component_url_syntax(raw: &str) -> bool {
    is_valid_url(raw, UrlSchemeKind::HttpsOnly)
        && !raw.contains('\'')
        && url_host(raw).is_some_and(|h| h.contains('.'))
        && !has_forbidden_connect_component_marker(raw)
}

/// Full fail-closed runtime validator for `installation.connect.components[].url` (`SPEC.md` §5.8,
/// `#194`): enforces [`is_connect_component_url_syntax`] plus rejects `.localhost`, numeric IPv4
/// literals/aliases, in-cluster Stream services (`*.stream-*`), and `.`/`..`/`%2e`/`%2f`/`%5c`
/// path traversal.
#[must_use]
pub fn is_safe_connect_component_url(raw: &str) -> bool {
    if !is_connect_component_url_syntax(raw) || url_has_path_traversal(raw) {
        return false;
    }
    if is_stream_cluster_service_url(raw) {
        return false;
    }
    url_host(raw).is_some_and(|h| !h.ends_with(".localhost") && !is_numeric_ipv4_host(h))
}

/// Validates `installation.connect.rightsFile` (`^enterprise/[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\.yaml$`,
/// `SPEC.md` §§4.2, 5.8, 8.4).
#[must_use]
pub fn is_connect_rights_file(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("enterprise/") else {
        return false;
    };
    let Some(stem) = rest.strip_suffix(".yaml") else {
        return false;
    };
    is_rfc1035_service_name(stem)
}

/// One segment of a repository's `owner/name` (`SPEC.md` §4.2): 1..=128 ASCII letters, digits,
/// `_`, `.` and `-`, not exactly `.` or `..`. The same rule holds for `git.declarationRepo` and
/// `installation.board.repo`, so the default board repository always passes it.
#[must_use]
pub fn is_repo_segment(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// Validates `installation.board.repo` (`SPEC.md` §4.2): `owner/name`, two segments of
/// [`is_repo_segment`], neither of which can hold `/` or `%`, so it is safe in an API path.
#[must_use]
pub fn is_board_repo(raw: &str) -> bool {
    raw.split_once('/')
        .is_some_and(|(owner, name)| is_repo_segment(owner) && is_repo_segment(name))
}

/// Validates `installation.board.epicLabel` and `taskLabel` (`SPEC.md` §4.2): 1..=64 printable
/// ASCII characters without leading or trailing space.
#[must_use]
pub fn is_board_label(raw: &str) -> bool {
    let b = raw.as_bytes();
    (1..=64).contains(&b.len())
        && b.iter().all(|c| (b' '..=b'~').contains(c))
        && b[0] != b' '
        && b[b.len() - 1] != b' '
}

/// Validates `installation.connect.identityGroupUrlTemplate` (`SPEC.md` §§4.2, 5.8, `W18`).
///
/// Permits only `https://<valid-host>[:port][/path][?query][#fragment]` with optional `{factory}`,
/// `{stream}`, `{role}`, and `{group}` placeholders in path/query/fragment; forbids userinfo,
/// unknown placeholders, whitespace, and control characters.
#[must_use]
pub fn is_identity_group_url_template(raw: &str) -> bool {
    if raw.len() < 9 || raw.len() > 2048 {
        return false;
    }
    let Some(after_scheme) = raw.strip_prefix("https://") else {
        return false;
    };
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    if !is_valid_host_optional_port(authority) {
        return false;
    }
    let tail = &after_scheme[auth_end..];
    let (before_frag, fragment) = match tail.split_once('#') {
        Some((p, f)) => (p, Some(f)),
        None => (tail, None),
    };
    let (path, query) = match before_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (before_frag, None),
    };
    if !path.is_empty() && (!path.starts_with('/') || !is_valid_group_url_segment(path, false)) {
        return false;
    }
    if let Some(q) = query
        && !is_valid_group_url_segment(q, true)
    {
        return false;
    }
    if let Some(frag) = fragment
        && !is_valid_group_url_segment(frag, true)
    {
        return false;
    }
    true
}

fn is_valid_group_url_segment(seg: &str, allow_question: bool) -> bool {
    let bytes = seg.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'{' {
            let rest = &seg[i..];
            if rest.starts_with("{factory}") {
                i += "{factory}".len();
            } else if rest.starts_with("{stream}") {
                i += "{stream}".len();
            } else if rest.starts_with("{role}") {
                i += "{role}".len();
            } else if rest.starts_with("{group}") {
                i += "{group}".len();
            } else {
                return false;
            }
        } else if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'_'
                    | b'~'
                    | b':'
                    | b'@'
                    | b'!'
                    | b'$'
                    | b'&'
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
            || (allow_question && b == b'?')
        {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

fn split_authority_and_path(rest: &str) -> (&str, Option<&str>) {
    match rest.split_once('/') {
        Some((auth, path)) => (auth, Some(path)),
        None => (rest, None),
    }
}

fn is_valid_port_str(port_str: &str) -> bool {
    is_positive_canonical_uint(port_str) && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

fn is_loopback_authority(authority: &str) -> bool {
    if let Some(after_v6) = authority.strip_prefix("[::1]") {
        if after_v6.is_empty() {
            return true;
        }
        return after_v6.strip_prefix(':').is_some_and(is_valid_port_str);
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host != "localhost" && host != "127.0.0.1" {
        return false;
    }
    port_opt.is_none_or(is_valid_port_str)
}

/// Strictly parses and validates an inline PEM-encoded X.509 CA certificate bundle
/// (`installation.identity.certificateAuthority`, `SPEC.md` §§4.2, 5.7).
///
/// Enforces fail-closed:
/// - non-empty after trim and at most [`MAX_CA_BUNDLE_BYTES`] (65,536 bytes),
/// - zero private-key markers (case-insensitive) and zero non-`CERTIFICATE` PEM headers,
/// - zero non-whitespace content outside `-----BEGIN CERTIFICATE-----` / `-----END CERTIFICATE-----` blocks,
/// - canonical RFC 4648 base64 inside every block,
/// - at least one structurally valid RFC 5280 ASN.1 DER X.509 `Certificate`.
pub fn parse_pem_ca_bundle(raw: &str) -> Result<Vec<Vec<u8>>, &'static str> {
    parse_pem_ca_bundle_with_limit(raw, MAX_CA_BUNDLE_BYTES)
}

/// Strictly parses and validates a PEM-encoded X.509 CA certificate bundle up to `max_bytes`.
pub fn parse_pem_ca_bundle_with_limit(
    raw: &str,
    max_bytes: usize,
) -> Result<Vec<Vec<u8>>, &'static str> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err("CA certificate bundle must not be empty");
    }
    if raw.len() > max_bytes {
        return Err("CA certificate bundle exceeds maximum allowed byte size");
    }
    if contains_private_key_marker(raw) {
        return Err("CA certificate bundle must not contain private key material");
    }

    const BEGIN_CERT: &str = "-----BEGIN CERTIFICATE-----";
    const END_CERT: &str = "-----END CERTIFICATE-----";

    let mut certs = Vec::new();
    let mut in_block = false;
    let mut b64_buf = Vec::new();

    for raw_line in raw.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if !in_block {
            if line.trim().is_empty() {
                continue;
            }
            if line == BEGIN_CERT {
                in_block = true;
                b64_buf.clear();
                continue;
            }
            if line.starts_with("-----BEGIN ") || line.starts_with("-----END ") {
                return Err("CA certificate bundle may contain only CERTIFICATE PEM blocks");
            }
            return Err("unexpected non-PEM content outside CERTIFICATE blocks");
        }

        if line == END_CERT {
            let der = decode_strict_base64(&b64_buf)?;
            validate_x509_der_certificate(&der)?;
            certs.push(der);
            in_block = false;
            b64_buf.clear();
            continue;
        }

        if line.is_empty()
            || !line
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            return Err("invalid base64 line inside PEM CERTIFICATE block");
        }
        b64_buf.extend_from_slice(line.as_bytes());
    }

    if in_block {
        return Err("unterminated PEM CERTIFICATE block");
    }
    if certs.is_empty() {
        return Err("CA certificate bundle contains zero CERTIFICATE blocks");
    }
    Ok(certs)
}

/// Returns `true` when `raw` is a strictly valid PEM-encoded X.509 CA certificate bundle.
#[must_use]
pub fn is_valid_pem_ca_bundle(raw: &str) -> bool {
    parse_pem_ca_bundle(raw).is_ok()
}

fn contains_private_key_marker(raw: &str) -> bool {
    let upper = raw.to_ascii_uppercase();
    let mut rest = upper.as_str();
    while let Some(idx) = rest.find("PRIVATE") {
        let after = &rest[idx + "PRIVATE".len()..];
        let trimmed = after.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '_');
        if trimmed.len() < after.len() && trimmed.starts_with("KEY") {
            return true;
        }
        rest = after;
    }
    false
}

/// Decodes a standard RFC 4648 base64 string (ignoring ASCII whitespace) strictly, verifying
/// canonical padding and non-zero trailing padding bits.
pub fn decode_standard_base64(raw: &str) -> Result<Vec<u8>, &'static str> {
    let clean: Vec<u8> = raw.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    decode_strict_base64(&clean)
}

fn decode_strict_base64(clean: &[u8]) -> Result<Vec<u8>, &'static str> {
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return Err("invalid base64 length inside PEM certificate");
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (idx, chunk) in clean.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        let a = b64_std_val(chunk[0])?;
        let b = b64_std_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0F) != 0 {
                return Err("invalid base64 padding inside PEM certificate");
            }
            break;
        }
        let c = b64_std_val(chunk[2])?;
        out.push((b << 4) | (c >> 2));

        if chunk[3] == b'=' {
            if !is_last || (c & 0x03) != 0 {
                return Err("invalid base64 padding inside PEM certificate");
            }
            break;
        }
        let d = b64_std_val(chunk[3])?;
        out.push((c << 6) | d);
    }
    if out.is_empty() {
        return Err("empty PEM certificate block");
    }
    Ok(out)
}

fn b64_std_val(byte: u8) -> Result<u8, &'static str> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err("invalid base64 character inside PEM certificate"),
    }
}

/// Reads one strict ASN.1 DER tag-length-value element, rejecting high-tag-number bytes,
/// indefinite lengths, or non-minimal lengths.
fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    let (&tag, after_tag) = input
        .split_first()
        .ok_or("truncated ASN.1 DER structure in X.509 certificate")?;
    if (tag & 0x1F) == 0x1F {
        return Err("unsupported high-tag-number ASN.1 DER tag in X.509 certificate");
    }
    let (&first_len, after_first_len) = after_tag
        .split_first()
        .ok_or("truncated ASN.1 DER length in X.509 certificate")?;

    let (len, body_and_rest) = if first_len < 0x80 {
        (usize::from(first_len), after_first_len)
    } else if first_len == 0x80 {
        return Err("indefinite ASN.1 length is forbidden in DER X.509 certificate");
    } else {
        let num_octets = usize::from(first_len & 0x7F);
        if num_octets == 0 || num_octets > 4 || after_first_len.len() < num_octets {
            return Err("invalid ASN.1 DER long-form length in X.509 certificate");
        }
        let (len_bytes, rest) = after_first_len.split_at(num_octets);
        if len_bytes.first() == Some(&0) {
            return Err("non-minimal ASN.1 DER length (leading zero) in X.509 certificate");
        }
        let mut val = 0usize;
        for &b in len_bytes {
            val = (val << 8) | usize::from(b);
        }
        if val < 0x80 {
            return Err("non-minimal ASN.1 DER length in X.509 certificate");
        }
        (val, rest)
    };

    if body_and_rest.len() < len {
        return Err("ASN.1 DER value truncated in X.509 certificate");
    }
    let (value, trailing) = body_and_rest.split_at(len);
    Ok((tag, value, trailing))
}

fn validate_der_algorithm_identifier(alg_bytes: &[u8]) -> Result<(), &'static str> {
    let (oid_tag, oid_val, rest) = read_der_tlv(alg_bytes)?;
    if oid_tag != 0x06 || oid_val.is_empty() {
        return Err("X.509 AlgorithmIdentifier must start with an OID");
    }
    if !rest.is_empty() {
        let (_, _, trailing) = read_der_tlv(rest)?;
        if !trailing.is_empty() {
            return Err("X.509 AlgorithmIdentifier may carry at most one parameter TLV");
        }
    }
    Ok(())
}

fn validate_der_bit_string(
    bit_string_val: &[u8],
    err_msg: &'static str,
) -> Result<(), &'static str> {
    let (&unused, payload) = bit_string_val.split_first().ok_or(err_msg)?;
    if unused > 7 || payload.is_empty() {
        return Err(err_msg);
    }
    if unused > 0 {
        let mask = (1u8 << unused) - 1;
        if payload.last().is_none_or(|&last| (last & mask) != 0) {
            return Err(err_msg);
        }
    }
    Ok(())
}

fn validate_der_minimal_integer(int_val: &[u8]) -> Result<(), &'static str> {
    if int_val.is_empty() {
        return Err("X.509 DER INTEGER must be non-empty");
    }
    if int_val.len() >= 2 {
        let first = int_val[0];
        let second = int_val[1];
        if (first == 0x00 && (second & 0x80) == 0) || (first == 0xFF && (second & 0x80) != 0) {
            return Err("X.509 DER INTEGER is not minimally encoded");
        }
    }
    Ok(())
}

fn validate_x509_der_time(tag: u8, val: &[u8]) -> Result<(), &'static str> {
    let expected_len = match tag {
        0x17 => 13, // UTCTime: YYMMDDHHMMSSZ
        0x18 => 15, // GeneralizedTime: YYYYMMDDHHMMSSZ
        _ => return Err("X.509 tbsCertificate validity must contain two DER Time values"),
    };
    if val.len() != expected_len
        || val.last() != Some(&b'Z')
        || !val[..expected_len - 1].iter().all(u8::is_ascii_digit)
    {
        return Err("X.509 tbsCertificate validity carries malformed DER Time syntax");
    }
    let (month_off, day_off, hour_off, min_off, sec_off) = if tag == 0x17 {
        (2, 4, 6, 8, 10)
    } else {
        (4, 6, 8, 10, 12)
    };
    let two_digits = |off: usize| -> u8 { (val[off] - b'0') * 10 + (val[off + 1] - b'0') };
    let month = two_digits(month_off);
    let day = two_digits(day_off);
    let hour = two_digits(hour_off);
    let minute = two_digits(min_off);
    let second = two_digits(sec_off);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err("X.509 tbsCertificate validity carries out-of-range DER Time fields");
    }
    Ok(())
}

/// Validates RFC 5280 ASN.1 DER `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }`.
fn validate_x509_der_certificate(der: &[u8]) -> Result<(), &'static str> {
    let (cert_tag, cert_body, trailing) = read_der_tlv(der)?;
    if cert_tag != 0x30 || !trailing.is_empty() {
        return Err("X.509 certificate DER must be a single SEQUENCE with no trailing bytes");
    }

    // 1. tbsCertificate SEQUENCE
    let (tbs_tag, mut tbs, rest) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 || tbs.is_empty() {
        return Err("X.509 certificate missing tbsCertificate SEQUENCE");
    }

    // Optional [0] EXPLICIT Version (v1=0, v2=1, v3=2)
    if tbs.first() == Some(&0xA0) {
        let (_, ver_wrapper, next) = read_der_tlv(tbs)?;
        let (ver_tag, ver_val, ver_trailing) = read_der_tlv(ver_wrapper)?;
        if ver_tag != 0x02
            || ver_val.len() != 1
            || ver_val.first().is_none_or(|&v| v > 2)
            || !ver_trailing.is_empty()
        {
            return Err("invalid X.509 tbsCertificate version");
        }
        tbs = next;
    }

    // serialNumber INTEGER
    let (serial_tag, serial_val, tbs) = read_der_tlv(tbs)?;
    if serial_tag != 0x02 {
        return Err("X.509 tbsCertificate missing serialNumber INTEGER");
    }
    validate_der_minimal_integer(serial_val)?;

    // signature AlgorithmIdentifier SEQUENCE
    let (tbs_sig_tag, tbs_sig_val, tbs) = read_der_tlv(tbs)?;
    if tbs_sig_tag != 0x30 {
        return Err("X.509 tbsCertificate missing signature AlgorithmIdentifier");
    }
    validate_der_algorithm_identifier(tbs_sig_val)?;

    // issuer Name SEQUENCE
    let (issuer_tag, _, tbs) = read_der_tlv(tbs)?;
    if issuer_tag != 0x30 {
        return Err("X.509 tbsCertificate missing issuer Name SEQUENCE");
    }

    // validity Validity SEQUENCE { notBefore Time, notAfter Time }
    let (val_tag, val_body, tbs) = read_der_tlv(tbs)?;
    if val_tag != 0x30 {
        return Err("X.509 tbsCertificate missing validity SEQUENCE");
    }
    let (nb_tag, nb_val, val_rest) = read_der_tlv(val_body)?;
    let (na_tag, na_val, val_trailing) = read_der_tlv(val_rest)?;
    if !val_trailing.is_empty() {
        return Err("X.509 tbsCertificate validity must contain two DER Time values");
    }
    validate_x509_der_time(nb_tag, nb_val)?;
    validate_x509_der_time(na_tag, na_val)?;

    // subject Name SEQUENCE
    let (subj_tag, _, tbs) = read_der_tlv(tbs)?;
    if subj_tag != 0x30 {
        return Err("X.509 tbsCertificate missing subject Name SEQUENCE");
    }

    // subjectPublicKeyInfo SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    let (spki_tag, spki_body, mut tbs_rest) = read_der_tlv(tbs)?;
    if spki_tag != 0x30 {
        return Err("X.509 tbsCertificate missing subjectPublicKeyInfo SEQUENCE");
    }
    let (pk_alg_tag, pk_alg_val, spki_rest) = read_der_tlv(spki_body)?;
    if pk_alg_tag != 0x30 {
        return Err("X.509 subjectPublicKeyInfo missing algorithm SEQUENCE");
    }
    validate_der_algorithm_identifier(pk_alg_val)?;
    let (pk_bits_tag, pk_bits_val, spki_trailing) = read_der_tlv(spki_rest)?;
    if pk_bits_tag != 0x03 || !spki_trailing.is_empty() {
        return Err("X.509 subjectPublicKeyInfo missing valid subjectPublicKey BIT STRING");
    }
    validate_der_bit_string(
        pk_bits_val,
        "X.509 subjectPublicKeyInfo missing valid subjectPublicKey BIT STRING",
    )?;

    // Strictly validate optional trailing tbsCertificate fields in RFC 5280 tag order:
    // [1] IMPLICIT issuerUniqueID (0x81), [2] IMPLICIT subjectUniqueID (0x82), [3] EXPLICIT extensions (0xA3).
    let mut last_opt_order = 0u8;
    while !tbs_rest.is_empty() {
        let (opt_tag, opt_val, next) = read_der_tlv(tbs_rest)?;
        let order = match opt_tag {
            0x81 => {
                validate_der_bit_string(opt_val, "invalid X.509 issuerUniqueID BIT STRING")?;
                1
            }
            0x82 => {
                validate_der_bit_string(opt_val, "invalid X.509 subjectUniqueID BIT STRING")?;
                2
            }
            0xA3 => {
                let (ext_seq_tag, _, ext_trailing) = read_der_tlv(opt_val)?;
                if ext_seq_tag != 0x30 || !ext_trailing.is_empty() {
                    return Err("X.509 tbsCertificate extensions must wrap a single SEQUENCE");
                }
                3
            }
            _ => return Err("unexpected trailing field tag in X.509 tbsCertificate"),
        };
        if order <= last_opt_order {
            return Err("out-of-order or duplicate optional field in X.509 tbsCertificate");
        }
        last_opt_order = order;
        tbs_rest = next;
    }

    // 2. signatureAlgorithm SEQUENCE (RFC 5280 §4.1.1.2: MUST match tbsCertificate.signature)
    let (sig_alg_tag, sig_alg_val, rest) = read_der_tlv(rest)?;
    if sig_alg_tag != 0x30 {
        return Err("X.509 certificate missing signatureAlgorithm SEQUENCE");
    }
    validate_der_algorithm_identifier(sig_alg_val)?;
    if sig_alg_val != tbs_sig_val {
        return Err("X.509 certificate signatureAlgorithm does not match tbsCertificate.signature");
    }

    // 3. signatureValue BIT STRING
    let (sig_val_tag, sig_val, rest) = read_der_tlv(rest)?;
    if sig_val_tag != 0x03 || !rest.is_empty() {
        return Err("X.509 certificate missing valid signatureValue BIT STRING");
    }
    validate_der_bit_string(
        sig_val,
        "X.509 certificate missing valid signatureValue BIT STRING",
    )?;

    Ok(())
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

/// Validates a private/non-routable VPC IPv4 or IPv6 CIDR strictly contained within:
/// - RFC 1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
/// - RFC 6598 `100.64.0.0/10`
/// - RFC 4193 IPv6 ULA `fc00::/7`
///
/// Rejects `/0` catch-alls as well as public ranges and public-internet splits such as
/// `0.0.0.0/1` + `128.0.0.0/1`.
#[must_use]
pub fn is_private_vpc_cidr(raw: &str) -> bool {
    if !is_cidr(raw) {
        return false;
    }
    let Some((addr, prefix_str)) = raw.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    if let Ok(v4) = addr.parse::<std::net::Ipv4Addr>() {
        let oct = v4.octets();
        let in_private = (oct[0] == 10 && prefix >= 8)
            || (oct[0] == 172 && (16..=31).contains(&oct[1]) && prefix >= 12)
            || (oct[0] == 192 && oct[1] == 168 && prefix >= 16)
            || (oct[0] == 100 && (64..=127).contains(&oct[1]) && prefix >= 10);
        if !in_private {
            return false;
        }
        let host_bits = 32_u32.saturating_sub(u32::from(prefix));
        let mask: u32 = if host_bits == 32 {
            0
        } else {
            !0_u32 << host_bits
        };
        (u32::from(v4) & !mask) == 0
    } else if let Ok(v6) = addr.parse::<std::net::Ipv6Addr>() {
        let seg0 = v6.segments()[0];
        if (seg0 & 0xfe00) != 0xfc00 || prefix < 7 {
            return false;
        }
        let host_bits = 128_u32.saturating_sub(u32::from(prefix));
        let mask: u128 = if host_bits == 128 {
            0
        } else {
            !0_u128 << host_bits
        };
        (u128::from(v6) & !mask) == 0
    } else {
        false
    }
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

/// Validates a non-empty Kubernetes taint/toleration value (`^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$`).
#[must_use]
pub fn is_k8s_taint_value(raw: &str) -> bool {
    is_k8s_label_segment(raw)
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

/// Returns `true` when `raw` ends with a non-zero `@sha256:<64-lower-hex>` digest (`SPEC.md` §8.5).
#[must_use]
pub fn has_non_zero_sha256_digest(raw: &str) -> bool {
    let Some((_, digest)) = raw.split_once("@sha256:") else {
        return false;
    };
    is_hex64(digest) && digest.bytes().any(|b| b != b'0')
}

/// Validates a W1 binding adapter name (RFC 1035 DNS label, 1..=45 characters, `SPEC.md` §8.5).
#[must_use]
pub fn is_adapter_name(raw: &str) -> bool {
    validate_rfc1035_label(raw, MAX_ADAPTER_NAME_LEN).is_ok()
}

/// Validates a dedicated non-stream scheduler name (RFC 1035 DNS label, 1..=45 characters, `SPEC.md` §8.6).
#[must_use]
pub fn is_scheduler_name(raw: &str) -> bool {
    validate_rfc1035_label(raw, crate::MAX_SCHEDULER_NAME_LEN).is_ok()
}

/// Validates a pinned Kubernetes Pod Security Admission version (`^v1\.(?:29|[3-9][0-9])$`,
/// matching Kubernetes `>= 1.29` for native sidecars with no leading zeros, `SPEC.md` §8.5).
#[must_use]
pub fn is_pod_security_version(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("v1.") else {
        return false;
    };
    let b = rest.as_bytes();
    if b.len() != 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return false;
    }
    let minor = (b[0] - b'0') * 10 + (b[1] - b'0');
    minor >= 29
}

/// Validates a PostgreSQL schema identifier (`^[a-z_][a-z0-9_]{0,62}$`, `SPEC.md` §8.5).
#[must_use]
pub fn is_pg_schema_name(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Validates a Kubernetes Secret / ConfigMap key (`1..=253`, `^[A-Za-z0-9._-]+$`, not `.` or starting with `..`).
#[must_use]
pub fn is_k8s_secret_key(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 253 || raw == "." || raw.starts_with("..") {
        return false;
    }
    raw.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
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

    #[test]
    fn pem_ca_bundle_validates_x509_der_and_rejects_private_keys_and_malformed_inputs() {
        const VALID_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBnjCCAUSgAwIBAgIUExel+ntbpzNpVhh9sgrZTpmszqIwCgYIKoZIzj0EAwIw
LTEZMBcGA1UEAwwQVGVzdCBJbnRlcm5hbCBDQTEQMA4GA1UECgwHRXhhbXBsZTAe
Fw0yNjExMjQyMTExNDdaFw0zNjExMjEyMTExNDdaMC0xGTAXBgNVBAMMEFRlc3Qg
SW50ZXJuYWwgQ0ExEDAOBgNVBAoMB0V4YW1wbGUwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASmuPJvKoXmpoEVANXMJwtxvAkzrcjVRDa2fBIS3uU+TxHmQXYJxf+r
qVfa7tJV2tBoIzQTPbsOCjG7bx27hkcSo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4G
A1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUO/Oq4X5vv5qM9yHR8wnZrrpiqRkwCgYI
KoZIzj0EAwIDSAAwRQIhAIS+vYcZoZkfUzeO+Y6hOW/Bq8TTjqMGQXEj5TGtyfPX
AiBxrNxUCO3Glx6iPwD/3li9HoZ+R75Y24Ijm/G+HCBhoQ==
-----END CERTIFICATE-----
";
        let single = parse_pem_ca_bundle(VALID_CA_PEM).unwrap();
        assert_eq!(single.len(), 1);
        assert!(is_valid_pem_ca_bundle(VALID_CA_PEM));

        // Chained bundle (2 certs) with CRLF line endings accepted.
        let chained = format!("{VALID_CA_PEM}\n{VALID_CA_PEM}").replace('\n', "\r\n");
        let parsed_chain = parse_pem_ca_bundle(&chained).unwrap();
        assert_eq!(parsed_chain.len(), 2);

        // Private keys (all casings / algorithms) refused fail-closed.
        let pkcs8_hdr = concat!("-----BEGIN ", "PRIVATE KEY-----");
        let pkcs8_ftr = concat!("-----END ", "PRIVATE KEY-----");
        let rsa_hdr = concat!("-----BEGIN RSA ", "PRIVATE KEY-----");
        let rsa_ftr = concat!("-----END RSA ", "PRIVATE KEY-----");
        let lower_hdr = concat!("-----begin ec ", "private key-----");
        let lower_ftr = concat!("-----end ec ", "private key-----");
        for bad in [
            format!("{pkcs8_hdr}\nMIIBVQ==\n{pkcs8_ftr}\n"),
            format!("{VALID_CA_PEM}\n{rsa_hdr}\nMIIBVQ==\n{rsa_ftr}\n"),
            format!("{lower_hdr}\nMIIBVQ==\n{lower_ftr}\n"),
            // Non-CERTIFICATE label
            "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n".to_owned(),
            // Empty / whitespace
            String::new(),
            "   \n\t\n".to_owned(),
            // Non-PEM text / trailing junk
            "not a certificate".to_owned(),
            format!("{VALID_CA_PEM}\ntrailing-junk\n"),
            format!("leading-junk\n{VALID_CA_PEM}"),
            // Unterminated block
            "-----BEGIN CERTIFICATE-----\nMIIBnjCCAUSg\n".to_owned(),
            // Invalid base64
            "-----BEGIN CERTIFICATE-----\n***invalid***\n-----END CERTIFICATE-----\n".to_owned(),
            // Valid base64 but fake non-X.509 DER (SEQUENCE { BOOLEAN TRUE })
            "-----BEGIN CERTIFICATE-----\nMAMBAf8=\n-----END CERTIFICATE-----\n".to_owned(),
            // Oversized (> 65,536 bytes)
            VALID_CA_PEM.repeat(120),
        ] {
            assert!(
                parse_pem_ca_bundle(&bad).is_err(),
                "expected CA bundle rejection for: {}",
                &bad[..bad.len().min(80)]
            );
        }
    }

    #[test]
    fn login_redirect_uri_allows_https_and_loopback_http_only() {
        for good in [
            "http://localhost:8000",
            "http://localhost:18000",
            "http://localhost",
            "http://localhost:8000/callback",
            "http://127.0.0.1:8000",
            "http://127.0.0.1:18000/oidc/cb",
            "http://[::1]:8000",
            "http://[::1]/callback",
            "https://connect.example.org/callback",
            "https://connect.example.org:8443/auth/oidc/callback",
        ] {
            assert!(
                is_login_redirect_uri(good),
                "expected valid redirect URI: {good}"
            );
        }

        for bad in [
            "",
            "http://localhost:*",
            "https://connect.example.org/*",
            "*",
            "http://connect.example.org/callback",
            "http://192.168.1.10:8000/callback",
            "http://127.0.0.2:8000",
            "http://localhost.evil.example:8000",
            "https://user:pass@connect.example.org/callback",
            "https://connect.example.org/callback?next=/",
            "https://connect.example.org/callback#frag",
            "https://connect.example.org/a/../b",
            "https://connect.example.org:0/callback",
            "https://connect.example.org:65536/callback",
            "http://localhost:0",
            "http://[::1]:65536",
            "https://connect.example.org/callback\n",
            "ftp://connect.example.org/callback",
        ] {
            assert!(
                !is_login_redirect_uri(bad),
                "expected invalid redirect URI: {bad}"
            );
        }
    }

    #[test]
    fn ec2_instance_family_enforces_exact_schema_bounds() {
        for good in [
            "m5",
            "c5",
            "t3",
            "m7i",
            "c7i",
            "r7i",
            "i3en",
            "m6idn",
            "hpc7a",
            "a123456789012345",
        ] {
            assert!(
                is_ec2_instance_family(good),
                "expected valid EC2 instance family: {good}"
            );
        }

        for bad in [
            "",
            "m",
            "a1234567890123456",
            "M7i",
            "7i",
            "m7i.xlarge",
            "m7i.metal-24xl",
            "m7i-flex",
            "m7i_a",
            "m7i\n",
            " m7i",
            "m7i ",
            "m7i/x",
        ] {
            assert!(
                !is_ec2_instance_family(bad),
                "expected invalid EC2 instance family: {bad:?}"
            );
        }
    }

    #[test]
    fn desktop_work_volume_size_matches_schema_and_rejects_edge_cases() {
        for good in [
            "1Gi", "1.5Gi", "20Gi", "99.99Gi", "100Gi", "100.0Gi", "100.00Gi", "1024Mi",
            "102400Mi", "2G", "107G",
        ] {
            assert!(
                is_desktop_work_volume_size(good),
                "expected valid desktop workVolume.size: {good}"
            );
        }

        for bad in [
            "",
            "0Gi",
            "0.9999999999Gi",
            "010Gi",
            "+10Gi",
            "10.Gi",
            "100.0000000001Gi",
            "100.5Gi",
            "101Gi",
            "01024Mi",
            "+1024Mi",
            "1023Mi",
            "102401Mi",
            "1024.0Mi",
            "02G",
            "+2G",
            "1G",
            "108G",
            "2.5G",
            "1Ti",
            "1073741824",
        ] {
            assert!(
                !is_desktop_work_volume_size(bad),
                "expected invalid desktop workVolume.size: {bad:?}"
            );
        }
    }

    #[test]
    fn connect_component_validators_enforce_schema_and_runtime_guards() {
        for good_id in ["a", "catalog", "rules-v2", &"a".repeat(45)] {
            assert!(
                is_connect_component_id(good_id),
                "expected valid component id: {good_id}"
            );
        }
        for bad_id in [
            "",
            "1abc",
            "Catalog",
            "bad_id",
            "bad.id",
            "-a",
            "a-",
            "client-key-data",
            "client-certificate-data",
            &"a".repeat(46),
        ] {
            assert!(
                !is_connect_component_id(bad_id),
                "expected invalid component id: {bad_id:?}"
            );
        }

        assert!(is_connect_component_text("X", 64));
        assert!(is_connect_component_text("Rules & Standards Catalog", 64));
        assert!(!is_connect_component_text("", 64));
        assert!(!is_connect_component_text(" leading", 64));
        assert!(!is_connect_component_text("trailing ", 64));
        assert!(!is_connect_component_text("line1\nline2", 64));
        assert!(!is_connect_component_text("tab\there", 64));
        assert!(!is_connect_component_text("Rotate API token: monthly", 64));
        assert!(!is_connect_component_text("token: monthly", 64));
        assert!(!is_connect_component_text("Uses access_token", 64));
        assert!(!is_connect_component_text(
            "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig12345678",
            64
        ));
        assert!(!is_connect_component_text(&"a".repeat(65), 64));

        for good_url in [
            "https://catalog.example.org",
            "https://catalog.example.org/",
            "https://portal.apps.kestrel.example.org/catalog/",
            "https://portal.apps.kestrel.example.org:8443/v1/catalog",
        ] {
            assert!(
                is_safe_connect_component_url(good_url),
                "expected valid component url: {good_url}"
            );
        }

        for bad_url in [
            "http://catalog.example.org/",
            "javascript:alert(1)",
            "https://localhost/catalog",
            "https://app.localhost/catalog",
            "https://169.254.169.254/latest",
            "https://127.0.0.1/",
            "https://127.1/",
            "https://a.0x/",
            "https://0177.0.0.1/",
            "https://0x7f000001/",
            "https://user:pass@catalog.example.org/",
            "https://catalog.example.org/'quote'",
            "https://catalog.example.org/?q=1",
            "https://catalog.example.org/#frag",
            "https://catalog.example.org/a/../b",
            "https://catalog.example.org/%2e%2e/secret",
            "https://catalog.example.org/%2fsecret",
            "https://catalog.example.org/%5csecret",
            "https://catalog.example.org/id_token/callback",
            "https://catalog.example.org/eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig12345678",
            "https://svc.stream-alpha.svc/ui",
            "https://svc.stream-alpha/ui",
        ] {
            assert!(
                !is_safe_connect_component_url(bad_url),
                "expected invalid component url: {bad_url:?}"
            );
        }
    }
}
