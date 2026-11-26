//! W1 isolated binding-adapter declaration validators (`SPEC.md` §8.5, `WS-ENT-1`).
//!
//! Feature: WS-ENT-1
//!
//! Pure offline parsers and validators for:
//! - `adapters/<adapter>/adapter.yaml` (`schemas/adapter.schema.json`; `kind: reference-pg` ONLY
//!   in `#104` — `kind: gateway` refused fail-closed),
//! - `adapters/<adapter>/binding.json` (`nexus_v2` `kernel-load/src/binding.rs` `SystemBinding`),
//! - `adapters/<adapter>/keys.json` (`nexus_v2` `kernel-keys` `CellKeyList`, `<= 256 KiB`, `1..=64`
//!   keys, non-weak Ed25519 public keys, RFC 3339 validity windows, at least one `"gate"` key).

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::canonical::{canonical_json_bytes, parse_canonical_json};
use crate::declarations::{TreeSide, ValidationFinding};
use crate::quantities::{
    CpuMillicores, ExactBytes, has_non_zero_sha256_digest, is_adapter_name, is_dns_subdomain,
    is_k8s_secret_key, is_namespaced_service_name, is_pg_schema_name, is_pinned_image_ref,
};
use crate::strict_yaml::{SpanMap, join_index, join_pointer};
use crate::{ADAPTER_NAMESPACE_PREFIX, WORKSPACE_SCHEMA_VERSION};

/// Fixed filename for an adapter's runtime declaration inside `adapters/<adapter>/`.
pub const ADAPTER_YAML_FILENAME: &str = "adapter.yaml";

/// Fixed filename for an adapter's `bind`-generated `SystemBinding` inside `adapters/<adapter>/`.
pub const ADAPTER_BINDING_FILENAME: &str = "binding.json";

/// Fixed filename for an adapter's `bind`-generated Ed25519 `KeyList` inside `adapters/<adapter>/`.
pub const ADAPTER_KEYS_FILENAME: &str = "keys.json";

/// Fixed Gate `objects` literal emitted when any `adapters/<adapter>/adapter.yaml` changes (`SPEC.md` §8.5).
pub const ADAPTER_YAML_GATE_OBJECT_KEY: &str = "adapters/*/adapter.yaml";

/// Fixed Gate `objects` literal emitted when any `adapters/<adapter>/binding.json` changes (`SPEC.md` §8.5).
pub const ADAPTER_BINDING_GATE_OBJECT_KEY: &str = "adapters/*/binding.json";

/// Fixed Gate `objects` literal emitted when any `adapters/<adapter>/keys.json` changes (`SPEC.md` §8.5).
pub const ADAPTER_KEYS_GATE_OBJECT_KEY: &str = "adapters/*/keys.json";

/// Maximum permitted file size for `adapters/<adapter>/keys.json` (`SPEC.md` §8.5, 256 KiB).
pub const MAX_ADAPTER_KEYS_FILE_BYTES: u64 = 256 * 1024;

/// Maximum permitted number of key entries in `adapters/<adapter>/keys.json` (`SPEC.md` §8.5).
pub const MAX_ADAPTER_KEYS_COUNT: usize = 64;

/// Default non-root UID/GID/fsGroup for `Deployment/binding-adapter` (`SPEC.md` §8.5).
pub const DEFAULT_ADAPTER_RUN_AS_USER: u16 = 65532;

/// Maximum permitted total retry span `(retry.max + 1) * timeout` in milliseconds, matching
/// `nexus_v2` `kernel-load/src/binding.rs::SPAN_MAX` (`Int::MAX / 2 = 2^52`).
pub const BINDING_SPAN_MAX: u64 = 1_u64 << 52;

/// Reserved chart-owned and system ConfigMap names that `databaseCaConfigMap.name` must not collide with (`W6`).
pub const RESERVED_ADAPTER_CONFIGMAPS: &[&str] = &[
    "adapter-config",
    "adapter-spiffe-helper",
    "reference-pg-init",
    "kube-root-ca.crt",
];

/// Valid `keys[].kinds[]` values matching `nexus_v2` `kernel-keys::Kind` (including `rule-release`
/// from `nexus_v2#238` for DSSE-signed rule-set verification).
pub const VALID_ADAPTER_KEY_KINDS: &[&str] = &[
    "gate",
    "fact-block",
    "checkpoint",
    "report",
    "statement",
    "rule-release",
];

/// Canonical encodings of the eight small-order (torsion) points on Ed25519 (order 1, 2, 4, 8)
/// rejected by `ed25519_dalek::VerifyingKey::is_weak()` (RFC 8032 / `curve25519-dalek` `EIGHT_TORSION`).
const ED25519_WEAK_POINTS: [[u8; 32]; 8] = [
    // Identity (0, 1)
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // Order 2: (0, -1)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // Order 4 (+sqrt(-1), 0)
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // Order 4 (-sqrt(-1), 0)
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0x80,
    ],
    // Order 8 points (4 encodings)
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
];

/// Lifecycle state of a W1 binding adapter (`SPEC.md` §8.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterLifecycle {
    Active,
    Disabled,
}

/// Supported binding-adapter runtime mode (`SPEC.md` §8.5).
///
/// Strictly `ReferencePg` in `#104`; `kind: gateway` is refused fail-closed until implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterKind {
    ReferencePg,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterResourceSpec {
    pub cpu: CpuMillicores,
    pub memory: ExactBytes,
    pub ephemeral_storage: ExactBytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterResourcesSpec {
    pub requests: AdapterResourceSpec,
    pub limits: AdapterResourceSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseTargetSpec {
    pub service: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseSecretSpec {
    pub name: String,
    pub key: String,
    pub password_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseTlsSecretSpec {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseCaConfigMapSpec {
    pub name: String,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterSpec {
    pub name: String,
    pub lifecycle: AdapterLifecycle,
    pub kind: AdapterKind,
    pub image: String,
    pub port: u16,
    pub replicas: u8,
    pub run_as_user: u16,
    pub resources: AdapterResourcesSpec,
    pub schema: String,
    pub database_image: String,
    pub database_target: DatabaseTargetSpec,
    pub database_secret: DatabaseSecretSpec,
    pub database_tls_secret: DatabaseTlsSecretSpec,
    pub database_ca_config_map: DatabaseCaConfigMapSpec,
}

/// Validated `adapters/<adapter>/adapter.yaml` document (`SPEC.md` §8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterFile {
    pub adapter: AdapterSpec,
}

/// One validated `backends[]` entry inside `binding.json` or `declarations.bindings[]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterBindingBackend {
    pub level: u8,
    pub adapter: String,
}

/// Validated `adapters/<adapter>/binding.json` document (`SPEC.md` §8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterBindingFile {
    pub name: String,
    pub system: String,
    pub level: u8,
    pub backends: Vec<AdapterBindingBackend>,
    /// Exact RFC 8785 canonical JSON bytes for byte-for-byte parity with `declarations.bindings[]`.
    pub canonical_bytes: Vec<u8>,
}

/// One validated Ed25519 key entry inside `adapters/<adapter>/keys.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterKeyEntry {
    pub id: String,
    pub public: [u8; 32],
    pub kinds: BTreeSet<String>,
    pub from: String,
    pub until: Option<String>,
}

/// Validated `adapters/<adapter>/keys.json` document (`SPEC.md` §8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterKeysFile {
    pub keys: Vec<AdapterKeyEntry>,
}

/// Returns `true` when `raw` matches `^sha256:[0-9a-f]{64}$` (all-zero allowed for Level 0 contracts).
#[must_use]
pub fn is_sha256_contract_digest(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Decodes a 64-character lowercase hexadecimal string into 32 bytes.
#[must_use]
pub fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (chunks, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    for (idx, chunk) in chunks.iter().enumerate() {
        let hi = hex_nibble_lower(chunk[0])?;
        let lo = hex_nibble_lower(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Returns `true` when `bytes` equals one of the eight canonical small-order Ed25519 torsion points.
#[must_use]
pub fn is_known_weak_ed25519_point(bytes: &[u8; 32]) -> bool {
    ED25519_WEAK_POINTS.contains(bytes)
}

/// Parses a strict RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)`) into UTC
/// nanoseconds relative to Unix epoch (strictly enforcing calendar and offset bounds).
#[must_use]
pub fn parse_rfc3339_utc_nanos(raw: &str) -> Option<i128> {
    let b = raw.as_bytes();
    if b.len() < 20 {
        return None;
    }
    let year = parse_u32_fixed(&b[0..4])?;
    if b[4] != b'-' {
        return None;
    }
    let month = parse_u32_fixed(&b[5..7])?;
    if b[7] != b'-' {
        return None;
    }
    let day = parse_u32_fixed(&b[8..10])?;
    if !matches!(b[10], b'T' | b't') {
        return None;
    }
    let hour = parse_u32_fixed(&b[11..13])?;
    if b[13] != b':' {
        return None;
    }
    let minute = parse_u32_fixed(&b[14..16])?;
    if b[16] != b':' {
        return None;
    }
    let second = parse_u32_fixed(&b[17..19])?;

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day < 1 || day > max_day {
        return None;
    }

    let mut pos = 19usize;
    let mut nanos: i128 = 0;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        let mut scale: i128 = 100_000_000;
        while let Some(&d) = b.get(pos) {
            if !d.is_ascii_digit() {
                break;
            }
            if scale > 0 {
                nanos += i128::from(d - b'0') * scale;
                scale /= 10;
            }
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
    }

    let tz_offset_secs: i128 = match b.get(pos) {
        Some(b'Z' | b'z') => {
            pos += 1;
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            if b.len() < pos + 6 || b[pos + 3] != b':' {
                return None;
            }
            let oh = parse_u32_fixed(&b[pos + 1..pos + 3])?;
            let om = parse_u32_fixed(&b[pos + 4..pos + 6])?;
            if oh > 23 || om > 59 {
                return None;
            }
            pos += 6;
            let secs = i128::from(oh) * 3600 + i128::from(om) * 60;
            if *sign == b'+' { secs } else { -secs }
        }
        _ => return None,
    };

    if pos != b.len() {
        return None;
    }

    let days = days_from_civil(i64::from(year), month, day);
    let total_secs = i128::from(days) * 86_400
        + i128::from(hour) * 3600
        + i128::from(minute) * 60
        + i128::from(second)
        - tz_offset_secs;
    Some(total_secs * 1_000_000_000 + nanos)
}

fn parse_u32_fixed(bytes: &[u8]) -> Option<u32> {
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> Option<u32> {
    Some(match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => return None,
    })
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

struct AdapterCtx<'a> {
    file_path: &'a str,
    side: TreeSide,
    spans: &'a SpanMap,
    findings: Vec<ValidationFinding>,
}

impl<'a> AdapterCtx<'a> {
    fn new(file_path: &'a str, side: TreeSide, spans: &'a SpanMap) -> Self {
        Self {
            file_path,
            side,
            spans,
            findings: Vec::new(),
        }
    }

    fn err_val(&mut self, pointer: &str, code: &str, rule_ref: &str, msg: impl Into<String>) {
        let (line, column) = self.spans.value_span(pointer);
        self.findings.push(ValidationFinding::new(
            code,
            self.side,
            self.file_path,
            line,
            column,
            rule_ref,
            msg,
        ));
    }

    fn err_key(&mut self, pointer: &str, code: &str, rule_ref: &str, msg: impl Into<String>) {
        let (line, column) = self.spans.key_span(pointer);
        self.findings.push(ValidationFinding::new(
            code,
            self.side,
            self.file_path,
            line,
            column,
            rule_ref,
            msg,
        ));
    }

    fn check_no_deep_null(&mut self, val: &Value, pointer: &str) {
        match val {
            Value::Null => {
                self.err_val(
                    pointer,
                    "adapter-null-forbidden",
                    "W6",
                    format!(
                        "`null` is forbidden at `{}` (`SPEC.md` §8.5)",
                        display_ptr(pointer)
                    ),
                );
            }
            Value::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    self.check_no_deep_null(item, &join_index(pointer, idx));
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    self.check_no_deep_null(v, &join_pointer(pointer, k));
                }
            }
            _ => {}
        }
    }

    fn require_object<'v>(
        &mut self,
        val: &'v Value,
        pointer: &str,
    ) -> Option<&'v Map<String, Value>> {
        match val.as_object() {
            Some(map) => Some(map),
            None => {
                self.err_val(
                    pointer,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be an object", display_ptr(pointer)),
                );
                None
            }
        }
    }

    fn check_closed_keys(&mut self, obj: &Map<String, Value>, pointer: &str, allowed: &[&str]) {
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                let kp = join_pointer(pointer, key);
                self.err_key(
                    &kp,
                    "schema-unknown-field",
                    "schema",
                    format!(
                        "unexpected field `{}` at `{}` (`SPEC.md` §8.5)",
                        key,
                        display_ptr(pointer)
                    ),
                );
            }
        }
    }

    fn require_field<'v>(
        &mut self,
        obj: &'v Map<String, Value>,
        pointer: &str,
        key: &str,
    ) -> Option<&'v Value> {
        match obj.get(key) {
            Some(v) => Some(v),
            None => {
                self.err_key(
                    pointer,
                    "schema-missing-field",
                    "schema",
                    format!("missing required field `{}`", join_pointer(pointer, key)),
                );
                None
            }
        }
    }

    fn require_string(
        &mut self,
        obj: &Map<String, Value>,
        pointer: &str,
        key: &str,
    ) -> Option<String> {
        let val = self.require_field(obj, pointer, key)?;
        let fp = join_pointer(pointer, key);
        match val.as_str() {
            Some(s) => Some(s.to_owned()),
            None => {
                self.err_val(
                    &fp,
                    "schema-invalid-type",
                    "schema",
                    format!("`{fp}` must be a string"),
                );
                None
            }
        }
    }

    fn require_u64_range(
        &mut self,
        obj: &Map<String, Value>,
        pointer: &str,
        key: &str,
        min: u64,
        max: u64,
    ) -> Option<u64> {
        let val = self.require_field(obj, pointer, key)?;
        let fp = join_pointer(pointer, key);
        match val.as_u64() {
            Some(n) if (min..=max).contains(&n) => Some(n),
            Some(n) => {
                self.err_val(
                    &fp,
                    "schema-out-of-range",
                    "schema",
                    format!("`{fp}` must be an integer in {min}..={max}, got {n}"),
                );
                None
            }
            None => {
                self.err_val(
                    &fp,
                    "schema-invalid-type",
                    "schema",
                    format!("`{fp}` must be an integer in {min}..={max}"),
                );
                None
            }
        }
    }
}

fn display_ptr(ptr: &str) -> &str {
    if ptr.is_empty() { "$" } else { ptr }
}

/// Validates a parsed `adapters/<expected_dir_name>/adapter.yaml` document against
/// `schemas/adapter.schema.json` and `SPEC.md` §8.5 (refusing `kind: gateway` fail-closed in `#104`).
#[must_use]
pub fn validate_adapter_yaml_value(
    expected_dir_name: &str,
    value: &Value,
    spans: &SpanMap,
    file_path: &str,
    side: TreeSide,
) -> (Option<AdapterFile>, Vec<ValidationFinding>) {
    let mut ctx = AdapterCtx::new(file_path, side, spans);
    ctx.check_no_deep_null(value, "");

    let Some(root) = ctx.require_object(value, "") else {
        return (None, ctx.findings);
    };
    ctx.check_closed_keys(root, "", &["schema", "adapter"]);

    let schema_ok = match ctx.require_string(root, "", "schema") {
        Some(s) if s == WORKSPACE_SCHEMA_VERSION => true,
        Some(s) => {
            ctx.err_val(
                "/schema",
                "schema-invalid-const",
                "schema",
                format!("`/schema` must equal `{WORKSPACE_SCHEMA_VERSION}`, got `{s}`"),
            );
            false
        }
        None => false,
    };

    let Some(ad_val) = ctx.require_field(root, "", "adapter") else {
        return (None, ctx.findings);
    };
    let Some(ad) = ctx.require_object(ad_val, "/adapter") else {
        return (None, ctx.findings);
    };

    const ADAPTER_KEYS: [&str; 14] = [
        "name",
        "lifecycle",
        "kind",
        "image",
        "port",
        "replicas",
        "runAsUser",
        "resources",
        "schema",
        "databaseImage",
        "databaseTarget",
        "databaseSecret",
        "databaseTlsSecret",
        "databaseCaConfigMap",
    ];
    ctx.check_closed_keys(ad, "/adapter", &ADAPTER_KEYS);

    let name = ctx.require_string(ad, "/adapter", "name").and_then(|s| {
        if !is_adapter_name(&s) {
            ctx.err_val(
                "/adapter/name",
                "schema-invalid-format",
                "W2",
                "`/adapter/name` must be a 1..=45 character RFC 1035 label (`SPEC.md` §8.5)",
            );
            return None;
        }
        if s != expected_dir_name {
            ctx.err_val(
                "/adapter/name",
                "adapter-name-directory-mismatch",
                "W2",
                format!(
                    "`/adapter/name` (`{s}`) must match its directory `adapters/{expected_dir_name}/` (`SPEC.md` §8.5)"
                ),
            );
            return None;
        }
        Some(s)
    });

    let lifecycle = ctx
        .require_string(ad, "/adapter", "lifecycle")
        .and_then(|s| match s.as_str() {
            "active" => Some(AdapterLifecycle::Active),
            "disabled" => Some(AdapterLifecycle::Disabled),
            _ => {
                ctx.err_val(
                    "/adapter/lifecycle",
                    "schema-invalid-enum",
                    "schema",
                    "`/adapter/lifecycle` must be `active` or `disabled` (`SPEC.md` §8.5)",
                );
                None
            }
        });

    let kind = ctx
        .require_string(ad, "/adapter", "kind")
        .and_then(|s| match s.as_str() {
            "reference-pg" => Some(AdapterKind::ReferencePg),
            "gateway" => {
                ctx.err_val(
                    "/adapter/kind",
                    "adapter-kind-not-implemented",
                    "W6",
                    "`adapter.kind: gateway` is refused fail-closed in W1 (#104); only `kind: reference-pg` is implemented (`SPEC.md` §8.5)",
                );
                None
            }
            _ => {
                ctx.err_val(
                    "/adapter/kind",
                    "schema-invalid-enum",
                    "schema",
                    "`/adapter/kind` must be `reference-pg` (`SPEC.md` §8.5)",
                );
                None
            }
        });

    let image = ctx.require_string(ad, "/adapter", "image").and_then(|s| {
        if !is_pinned_image_ref(&s) || !has_non_zero_sha256_digest(&s) {
            ctx.err_val(
                "/adapter/image",
                "adapter-image-invalid",
                "W31",
                "`/adapter/image` must be a non-zero `@sha256:` digest-pinned OCI image reference (`SPEC.md` §8.5)",
            );
            None
        } else {
            Some(s)
        }
    });

    let port = ctx
        .require_u64_range(ad, "/adapter", "port", 1024, 65535)
        .and_then(|n| u16::try_from(n).ok());

    let replicas = ctx
        .require_u64_range(ad, "/adapter", "replicas", 1, 4)
        .and_then(|n| u8::try_from(n).ok());

    let run_as_user = match ad.get("runAsUser") {
        Some(v) => match v.as_u64() {
            Some(n) if (1..=65535).contains(&n) => u16::try_from(n).ok(),
            _ => {
                ctx.err_val(
                    "/adapter/runAsUser",
                    "schema-out-of-range",
                    "schema",
                    "`/adapter/runAsUser` must be an integer in 1..=65535",
                );
                None
            }
        },
        None => Some(DEFAULT_ADAPTER_RUN_AS_USER),
    };

    let resources = ctx
        .require_field(ad, "/adapter", "resources")
        .and_then(|v| validate_adapter_resources(&mut ctx, v));

    let pg_schema = ctx.require_string(ad, "/adapter", "schema").and_then(|s| {
        if !is_pg_schema_name(&s) {
            ctx.err_val(
                "/adapter/schema",
                "schema-invalid-format",
                "schema",
                "`/adapter/schema` must match `^[a-z_][a-z0-9_]{0,62}$` (`SPEC.md` §8.5)",
            );
            None
        } else {
            Some(s)
        }
    });

    let database_image = ctx
        .require_string(ad, "/adapter", "databaseImage")
        .and_then(|s| {
            if !is_pinned_image_ref(&s) || !has_non_zero_sha256_digest(&s) {
                ctx.err_val(
                    "/adapter/databaseImage",
                    "adapter-database-image-invalid",
                    "W31",
                    "`/adapter/databaseImage` must be a non-zero `@sha256:` digest-pinned OCI image reference (`SPEC.md` §8.5)",
                );
                None
            } else {
                Some(s)
            }
        });

    let expected_ns = format!("{ADAPTER_NAMESPACE_PREFIX}{expected_dir_name}");
    let database_target = ctx
        .require_field(ad, "/adapter", "databaseTarget")
        .and_then(|v| validate_database_target(&mut ctx, v, &expected_ns));

    let database_secret = ctx
        .require_field(ad, "/adapter", "databaseSecret")
        .and_then(|v| validate_database_secret(&mut ctx, v));

    let database_tls_secret = ctx
        .require_field(ad, "/adapter", "databaseTlsSecret")
        .and_then(|v| {
            validate_database_tls_secret(
                &mut ctx,
                v,
                database_secret.as_ref().map(|ds| ds.name.as_str()),
            )
        });

    let database_ca_config_map = ctx
        .require_field(ad, "/adapter", "databaseCaConfigMap")
        .and_then(|v| validate_database_ca_config_map(&mut ctx, v));

    let doc = if schema_ok && ctx.findings.is_empty() {
        match (
            name,
            lifecycle,
            kind,
            image,
            port,
            replicas,
            run_as_user,
            resources,
            pg_schema,
            database_image,
            database_target,
            database_secret,
            database_tls_secret,
            database_ca_config_map,
        ) {
            (
                Some(name),
                Some(lifecycle),
                Some(kind),
                Some(image),
                Some(port),
                Some(replicas),
                Some(run_as_user),
                Some(resources),
                Some(schema),
                Some(database_image),
                Some(database_target),
                Some(database_secret),
                Some(database_tls_secret),
                Some(database_ca_config_map),
            ) => Some(AdapterFile {
                adapter: AdapterSpec {
                    name,
                    lifecycle,
                    kind,
                    image,
                    port,
                    replicas,
                    run_as_user,
                    resources,
                    schema,
                    database_image,
                    database_target,
                    database_secret,
                    database_tls_secret,
                    database_ca_config_map,
                },
            }),
            _ => None,
        }
    } else {
        None
    };

    (doc, ctx.findings)
}

fn validate_adapter_resources(
    ctx: &mut AdapterCtx<'_>,
    val: &Value,
) -> Option<AdapterResourcesSpec> {
    let p = "/adapter/resources";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["requests", "limits"]);
    let requests = ctx
        .require_field(obj, p, "requests")
        .and_then(|v| validate_resource_triple(ctx, v, "/adapter/resources/requests"));
    let limits = ctx
        .require_field(obj, p, "limits")
        .and_then(|v| validate_resource_triple(ctx, v, "/adapter/resources/limits"));

    let (req, lim) = (requests?, limits?);
    let mut ok = true;
    if req.cpu > lim.cpu {
        ctx.err_val(
            "/adapter/resources/requests/cpu",
            "adapter-resources-exceed-limits",
            "W38",
            "`/adapter/resources/requests/cpu` must not exceed `/adapter/resources/limits/cpu`",
        );
        ok = false;
    }
    if req.memory > lim.memory {
        ctx.err_val(
            "/adapter/resources/requests/memory",
            "adapter-resources-exceed-limits",
            "W38",
            "`/adapter/resources/requests/memory` must not exceed `/adapter/resources/limits/memory`",
        );
        ok = false;
    }
    if req.ephemeral_storage > lim.ephemeral_storage {
        ctx.err_val(
            "/adapter/resources/requests/ephemeralStorage",
            "adapter-resources-exceed-limits",
            "W38",
            "`/adapter/resources/requests/ephemeralStorage` must not exceed `/adapter/resources/limits/ephemeralStorage`",
        );
        ok = false;
    }
    if ok {
        Some(AdapterResourcesSpec {
            requests: req,
            limits: lim,
        })
    } else {
        None
    }
}

fn validate_resource_triple(
    ctx: &mut AdapterCtx<'_>,
    val: &Value,
    ptr: &str,
) -> Option<AdapterResourceSpec> {
    let obj = ctx.require_object(val, ptr)?;
    ctx.check_closed_keys(obj, ptr, &["cpu", "memory", "ephemeralStorage"]);
    let cpu = ctx.require_string(obj, ptr, "cpu").and_then(|s| {
        CpuMillicores::parse(&s)
            .map_err(|msg| {
                ctx.err_val(
                    &join_pointer(ptr, "cpu"),
                    "schema-invalid-format",
                    "schema",
                    msg,
                );
            })
            .ok()
    });
    let memory = ctx.require_string(obj, ptr, "memory").and_then(|s| {
        ExactBytes::parse(&s)
            .map_err(|msg| {
                ctx.err_val(
                    &join_pointer(ptr, "memory"),
                    "schema-invalid-format",
                    "schema",
                    msg,
                );
            })
            .ok()
    });
    let ephemeral_storage = ctx
        .require_string(obj, ptr, "ephemeralStorage")
        .and_then(|s| {
            ExactBytes::parse(&s)
                .map_err(|msg| {
                    ctx.err_val(
                        &join_pointer(ptr, "ephemeralStorage"),
                        "schema-invalid-format",
                        "schema",
                        msg,
                    );
                })
                .ok()
        });
    Some(AdapterResourceSpec {
        cpu: cpu?,
        memory: memory?,
        ephemeral_storage: ephemeral_storage?,
    })
}

fn validate_database_target(
    ctx: &mut AdapterCtx<'_>,
    val: &Value,
    expected_ns: &str,
) -> Option<DatabaseTargetSpec> {
    let p = "/adapter/databaseTarget";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["service", "port"]);
    let service = ctx.require_string(obj, p, "service").and_then(|s| {
        if !is_namespaced_service_name(&s) {
            ctx.err_val(
                "/adapter/databaseTarget/service",
                "schema-invalid-format",
                "schema",
                "`/adapter/databaseTarget/service` must have `<namespace>/<rfc1035-service>` form",
            );
            return None;
        }
        let (ns, svc) = s.split_once('/')?;
        if ns != expected_ns {
            ctx.err_val(
                "/adapter/databaseTarget/service",
                "adapter-database-target-foreign-namespace",
                "W6",
                format!(
                    "`/adapter/databaseTarget/service` namespace `{ns}` must equal `{expected_ns}` (`SPEC.md` §8.5: zero cross-namespace egress for `kind: reference-pg`)"
                ),
            );
            return None;
        }
        if svc == "adapter" {
            ctx.err_val(
                "/adapter/databaseTarget/service",
                "adapter-database-service-collision",
                "W6",
                "`/adapter/databaseTarget/service` name must not equal `adapter` (collides with `Service/adapter`, `SPEC.md` §8.5)",
            );
            return None;
        }
        Some(s)
    });
    let port = ctx
        .require_u64_range(obj, p, "port", 1024, 65535)
        .and_then(|n| u16::try_from(n).ok());
    Some(DatabaseTargetSpec {
        service: service?,
        port: port?,
    })
}

fn validate_database_secret(ctx: &mut AdapterCtx<'_>, val: &Value) -> Option<DatabaseSecretSpec> {
    let p = "/adapter/databaseSecret";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["name", "key", "passwordKey"]);
    let name = ctx.require_string(obj, p, "name").and_then(|s| {
        if !is_dns_subdomain(&s) {
            ctx.err_val(
                "/adapter/databaseSecret/name",
                "schema-invalid-format",
                "schema",
                "`/adapter/databaseSecret/name` must be a valid DNS subdomain (1..=253)",
            );
            None
        } else {
            Some(s)
        }
    });
    let key = ctx.require_string(obj, p, "key").and_then(|s| {
        if !is_k8s_secret_key(&s) {
            ctx.err_val(
                "/adapter/databaseSecret/key",
                "schema-invalid-format",
                "schema",
                "`/adapter/databaseSecret/key` must match `^[A-Za-z0-9._-]+$` (1..=253, not `.` or `..`)",
            );
            None
        } else {
            Some(s)
        }
    });
    let password_key = ctx.require_string(obj, p, "passwordKey").and_then(|s| {
        if !is_k8s_secret_key(&s) {
            ctx.err_val(
                "/adapter/databaseSecret/passwordKey",
                "schema-invalid-format",
                "schema",
                "`/adapter/databaseSecret/passwordKey` must match `^[A-Za-z0-9._-]+$` (1..=253, not `.` or `..`)",
            );
            None
        } else {
            Some(s)
        }
    });
    if let (Some(k), Some(pk)) = (key.as_deref(), password_key.as_deref())
        && k == pk
    {
        ctx.err_val(
            "/adapter/databaseSecret/passwordKey",
            "adapter-database-secret-key-collision",
            "W6",
            "`/adapter/databaseSecret/key` and `/adapter/databaseSecret/passwordKey` must be distinct (`SPEC.md` §8.5)",
        );
        return None;
    }
    Some(DatabaseSecretSpec {
        name: name?,
        key: key?,
        password_key: password_key?,
    })
}

fn validate_database_tls_secret(
    ctx: &mut AdapterCtx<'_>,
    val: &Value,
    db_secret_name: Option<&str>,
) -> Option<DatabaseTlsSecretSpec> {
    let p = "/adapter/databaseTlsSecret";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["name"]);
    let name = ctx.require_string(obj, p, "name").and_then(|s| {
        if !is_dns_subdomain(&s) {
            ctx.err_val(
                "/adapter/databaseTlsSecret/name",
                "schema-invalid-format",
                "schema",
                "`/adapter/databaseTlsSecret/name` must be a valid DNS subdomain (1..=253)",
            );
            return None;
        }
        if db_secret_name == Some(s.as_str()) {
            ctx.err_val(
                "/adapter/databaseTlsSecret/name",
                "adapter-database-tls-secret-collision",
                "W6",
                "`/adapter/databaseTlsSecret/name` must be distinct from `/adapter/databaseSecret/name` (`SPEC.md` §8.5)",
            );
            return None;
        }
        Some(s)
    });
    Some(DatabaseTlsSecretSpec { name: name? })
}

fn validate_database_ca_config_map(
    ctx: &mut AdapterCtx<'_>,
    val: &Value,
) -> Option<DatabaseCaConfigMapSpec> {
    let p = "/adapter/databaseCaConfigMap";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["name", "key"]);
    let name = ctx.require_string(obj, p, "name").and_then(|s| {
        if !is_dns_subdomain(&s) {
            ctx.err_val(
                "/adapter/databaseCaConfigMap/name",
                "schema-invalid-format",
                "schema",
                "`/adapter/databaseCaConfigMap/name` must be a valid DNS subdomain (1..=253)",
            );
            return None;
        }
        if RESERVED_ADAPTER_CONFIGMAPS.contains(&s.as_str()) {
            ctx.err_val(
                "/adapter/databaseCaConfigMap/name",
                "adapter-database-ca-configmap-collision",
                "W6",
                format!(
                    "`/adapter/databaseCaConfigMap/name` (`{s}`) collides with a chart-owned or system ConfigMap (`SPEC.md` §8.5, `W6`)"
                ),
            );
            return None;
        }
        Some(s)
    });
    let key = ctx.require_string(obj, p, "key").and_then(|s| {
        if !is_k8s_secret_key(&s) {
            ctx.err_val(
                "/adapter/databaseCaConfigMap/key",
                "schema-invalid-format",
                "schema",
                "`/adapter/databaseCaConfigMap/key` must match `^[A-Za-z0-9._-]+$` (1..=253, not `.` or `..`)",
            );
            None
        } else {
            Some(s)
        }
    });
    Some(DatabaseCaConfigMapSpec {
        name: name?,
        key: key?,
    })
}

/// Validates a `adapters/<expected_adapter>/binding.json` document (`SPEC.md` §8.5, matching
/// `nexus_v2` `kernel-load/src/binding.rs`).
#[must_use]
pub fn validate_adapter_binding_json(
    expected_adapter: &str,
    raw_bytes: &[u8],
    file_path: &str,
    side: TreeSide,
) -> (Option<AdapterBindingFile>, Vec<ValidationFinding>) {
    let mut findings = Vec::new();
    let value = match parse_canonical_json(raw_bytes) {
        Ok(v) => v,
        Err(err) => {
            findings.push(ValidationFinding::new(
                "adapter-binding-invalid-json",
                side,
                file_path,
                1,
                1,
                "W6",
                format!("`{file_path}` is not valid canonical JSON: {err}"),
            ));
            return (None, findings);
        }
    };

    let (parsed, val_findings) =
        validate_binding_value(&value, Some(expected_adapter), file_path, side);
    findings.extend(val_findings);
    (parsed, findings)
}

/// Validates a `SystemBinding` JSON value (shared between `adapters/<adapter>/binding.json` and
/// `declarations.bindings[]` inspection in `kernel/enterprise.generated.yaml`).
#[must_use]
pub fn validate_binding_value(
    value: &Value,
    expected_adapter: Option<&str>,
    file_path: &str,
    side: TreeSide,
) -> (Option<AdapterBindingFile>, Vec<ValidationFinding>) {
    let mut findings = Vec::new();
    let mut push = |code: &str, rule_ref: &str, msg: String| {
        findings.push(ValidationFinding::new(
            code, side, file_path, 1, 1, rule_ref, msg,
        ));
    };

    let Some(obj) = value.as_object() else {
        push(
            "adapter-binding-invalid-type",
            "W6",
            "binding declaration must be a JSON object".to_owned(),
        );
        return (None, findings);
    };

    const TOP_KEYS: [&str; 7] = [
        "name", "system", "level", "backends", "types", "failure", "contract",
    ];
    for key in obj.keys() {
        if !TOP_KEYS.contains(&key.as_str()) {
            push(
                "adapter-binding-unknown-field",
                "W6",
                format!(
                    "unexpected top-level key `{key}` in binding.json (only `name`, `system`, `level`, `backends`, `types`, `failure`, `contract` are permitted; `SPEC.md` §8.5)"
                ),
            );
        }
    }

    // Forbid `null` everywhere outside `types[].acts[].input` JSON Schemas (`SPEC.md` §8.5).
    check_binding_nulls(value, "", &mut |ptr| {
        push(
            "adapter-binding-null-forbidden",
            "W6",
            format!(
                "JSON `null` is forbidden at `{ptr}` in binding.json (admitted only inside `types[].acts[].input`; `SPEC.md` §8.5)"
            ),
        );
    });

    let name = match obj.get("name").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Some(s.to_owned()),
        _ => {
            push(
                "adapter-binding-invalid-field",
                "W6",
                "binding.json `name` must be a non-empty string".to_owned(),
            );
            None
        }
    };
    let system = match obj.get("system").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Some(s.to_owned()),
        _ => {
            push(
                "adapter-binding-invalid-field",
                "W6",
                "binding.json `system` must be a non-empty string".to_owned(),
            );
            None
        }
    };
    let level = match obj.get("level").and_then(Value::as_u64) {
        Some(n) if n <= 3 => u8::try_from(n).ok(),
        _ => {
            push(
                "adapter-binding-invalid-level",
                "W6",
                "binding.json `level` must be an integer in 0..=3".to_owned(),
            );
            None
        }
    };

    let mut backends = Vec::new();
    match obj.get("backends").and_then(Value::as_array) {
        Some(arr) if (1..=4).contains(&arr.len()) => {
            let mut seen_levels = BTreeSet::new();
            for (idx, item) in arr.iter().enumerate() {
                let Some(b_obj) = item.as_object() else {
                    push(
                        "adapter-binding-invalid-backend",
                        "W6",
                        format!("binding.json `backends[{idx}]` must be an object"),
                    );
                    continue;
                };
                for k in b_obj.keys() {
                    if k != "level" && k != "adapter" {
                        push(
                            "adapter-binding-unknown-field",
                            "W6",
                            format!("unexpected key `{k}` in binding.json `backends[{idx}]`"),
                        );
                    }
                }
                let b_level = match b_obj.get("level").and_then(Value::as_u64) {
                    Some(n) if n <= 3 => u8::try_from(n).ok(),
                    _ => {
                        push(
                            "adapter-binding-invalid-backend",
                            "W6",
                            format!(
                                "binding.json `backends[{idx}].level` must be an integer in 0..=3"
                            ),
                        );
                        None
                    }
                };
                let b_adapter = match b_obj.get("adapter").and_then(Value::as_str) {
                    Some(s) if !s.is_empty() => Some(s.to_owned()),
                    _ => {
                        push(
                            "adapter-binding-invalid-backend",
                            "W6",
                            format!(
                                "binding.json `backends[{idx}].adapter` must be a non-empty string"
                            ),
                        );
                        None
                    }
                };
                if let (Some(bl), Some(ba)) = (b_level, b_adapter) {
                    if let Some(max_lvl) = level
                        && bl > max_lvl
                    {
                        push(
                            "adapter-binding-backend-level-exceeds-binding",
                            "W6",
                            format!(
                                "binding.json `backends[{idx}].level` ({bl}) exceeds binding `level` ({max_lvl})"
                            ),
                        );
                    }
                    if !seen_levels.insert(bl) {
                        push(
                            "adapter-binding-duplicate-backend-level",
                            "W6",
                            format!(
                                "binding.json `backends[{idx}].level` ({bl}) duplicates an earlier backend level"
                            ),
                        );
                    }
                    backends.push(AdapterBindingBackend {
                        level: bl,
                        adapter: ba,
                    });
                }
            }
            if let Some(lvl) = level
                && !backends.iter().any(|b| b.level == lvl)
            {
                push(
                    "adapter-binding-missing-level-backend",
                    "W6",
                    format!("binding.json `backends` must include an entry at `level` {lvl}"),
                );
            }
            if let Some(exp) = expected_adapter
                && !backends.iter().any(|b| b.adapter == exp)
            {
                push(
                    "adapter-binding-missing-adapter-backend",
                    "W6",
                    format!(
                        "binding.json `backends` must reference adapter `{exp}` in `backends[].adapter` (`SPEC.md` §8.5)"
                    ),
                );
            }
        }
        _ => {
            push(
                "adapter-binding-invalid-backend",
                "W6",
                "binding.json `backends` must be an array of 1..=4 entries".to_owned(),
            );
        }
    }

    // Validate `types` (non-empty array, closed type/act fields, unique type and action names).
    match obj.get("types").and_then(Value::as_array) {
        Some(arr) if !arr.is_empty() => {
            let mut seen_types = BTreeSet::new();
            let mut seen_actions = BTreeSet::new();
            for (idx, item) in arr.iter().enumerate() {
                let Some(t_obj) = item.as_object() else {
                    push(
                        "adapter-binding-invalid-type-entry",
                        "W6",
                        format!("binding.json `types[{idx}]` must be an object"),
                    );
                    continue;
                };
                const TYPE_KEYS: [&str; 7] = [
                    "type", "class", "read", "readAll", "acts", "events", "triggers",
                ];
                for k in t_obj.keys() {
                    if !TYPE_KEYS.contains(&k.as_str()) {
                        push(
                            "adapter-binding-unknown-field",
                            "W6",
                            format!("unexpected key `{k}` in binding.json `types[{idx}]`"),
                        );
                    }
                }
                match t_obj.get("type").and_then(Value::as_str) {
                    Some(t_name) if !t_name.is_empty() => {
                        if !seen_types.insert(t_name.to_owned()) {
                            push(
                                "adapter-binding-duplicate-type",
                                "W6",
                                format!("binding.json duplicates object type `{t_name}`"),
                            );
                        }
                    }
                    _ => push(
                        "adapter-binding-invalid-type-entry",
                        "W6",
                        format!("binding.json `types[{idx}].type` must be a non-empty string"),
                    ),
                }
                if !t_obj
                    .get("class")
                    .and_then(Value::as_u64)
                    .is_some_and(|c| c <= 3)
                {
                    push(
                        "adapter-binding-invalid-type-entry",
                        "W6",
                        format!("binding.json `types[{idx}].class` must be an integer in 0..=3"),
                    );
                }
                for bool_field in ["read", "readAll"] {
                    if let Some(bv) = t_obj.get(bool_field)
                        && !bv.is_boolean()
                    {
                        push(
                            "adapter-binding-invalid-type-entry",
                            "W6",
                            format!("binding.json `types[{idx}].{bool_field}` must be a boolean"),
                        );
                    }
                }
                if let Some(acts_val) = t_obj.get("acts") {
                    match acts_val.as_array() {
                        Some(acts) => {
                            for (aidx, act) in acts.iter().enumerate() {
                                let Some(a_obj) = act.as_object() else {
                                    push(
                                        "adapter-binding-invalid-act",
                                        "W6",
                                        format!(
                                            "binding.json `types[{idx}].acts[{aidx}]` must be an object"
                                        ),
                                    );
                                    continue;
                                };
                                const ACT_KEYS: [&str; 7] = [
                                    "action",
                                    "idempotency",
                                    "reconcile",
                                    "reversible",
                                    "amount",
                                    "ceiling",
                                    "input",
                                ];
                                for k in a_obj.keys() {
                                    if !ACT_KEYS.contains(&k.as_str()) {
                                        push(
                                            "adapter-binding-unknown-field",
                                            "W6",
                                            format!(
                                                "unexpected key `{k}` in binding.json `types[{idx}].acts[{aidx}]`"
                                            ),
                                        );
                                    }
                                }
                                match a_obj.get("action").and_then(Value::as_str) {
                                    Some(act_name) if !act_name.is_empty() => {
                                        if !seen_actions.insert(act_name.to_owned()) {
                                            push(
                                                "adapter-binding-duplicate-action",
                                                "W6",
                                                format!(
                                                    "binding.json duplicates action `{act_name}`"
                                                ),
                                            );
                                        }
                                    }
                                    _ => push(
                                        "adapter-binding-invalid-act",
                                        "W6",
                                        format!(
                                            "binding.json `types[{idx}].acts[{aidx}].action` must be a non-empty string"
                                        ),
                                    ),
                                }
                                match a_obj.get("idempotency").and_then(Value::as_str) {
                                    Some("natural-key" | "key-header" | "none") => {}
                                    _ => push(
                                        "adapter-binding-invalid-act",
                                        "W6",
                                        format!(
                                            "binding.json `types[{idx}].acts[{aidx}].idempotency` must be `natural-key`, `key-header`, or `none`"
                                        ),
                                    ),
                                }
                                for bf in ["reconcile", "reversible"] {
                                    if let Some(bv) = a_obj.get(bf)
                                        && !bv.is_boolean()
                                    {
                                        push(
                                            "adapter-binding-invalid-act",
                                            "W6",
                                            format!(
                                                "binding.json `types[{idx}].acts[{aidx}].{bf}` must be a boolean"
                                            ),
                                        );
                                    }
                                }
                                if let Some(iv) = a_obj.get("input")
                                    && !iv.is_object()
                                {
                                    push(
                                        "adapter-binding-invalid-act",
                                        "W6",
                                        format!(
                                            "binding.json `types[{idx}].acts[{aidx}].input` must be a JSON Schema object when present"
                                        ),
                                    );
                                }
                            }
                        }
                        None => push(
                            "adapter-binding-invalid-act",
                            "W6",
                            format!("binding.json `types[{idx}].acts` must be an array"),
                        ),
                    }
                }
            }
        }
        _ => {
            push(
                "adapter-binding-empty-types",
                "W6",
                "binding.json `types` must be a non-empty array".to_owned(),
            );
        }
    }

    // Validate `failure`: `{timeout >= 1, retry: {max >= 0}}` and `(retry.max + 1) * timeout <= SPAN_MAX`.
    match obj.get("failure").and_then(Value::as_object) {
        Some(f_obj) => {
            for k in f_obj.keys() {
                if k != "timeout" && k != "retry" {
                    push(
                        "adapter-binding-unknown-field",
                        "W6",
                        format!("unexpected key `{k}` in binding.json `failure`"),
                    );
                }
            }
            let timeout = match f_obj.get("timeout").and_then(Value::as_u64) {
                Some(t) if t >= 1 => Some(t),
                _ => {
                    push(
                        "adapter-binding-invalid-failure",
                        "W6",
                        "binding.json `failure.timeout` must be an integer >= 1".to_owned(),
                    );
                    None
                }
            };
            let retry_max = match f_obj.get("retry").and_then(Value::as_object) {
                Some(r_obj) => {
                    for k in r_obj.keys() {
                        if k != "max" {
                            push(
                                "adapter-binding-unknown-field",
                                "W6",
                                format!("unexpected key `{k}` in binding.json `failure.retry`"),
                            );
                        }
                    }
                    match r_obj.get("max").and_then(Value::as_u64) {
                        Some(m) => Some(m),
                        None => {
                            push(
                                "adapter-binding-invalid-failure",
                                "W6",
                                "binding.json `failure.retry.max` must be a non-negative integer"
                                    .to_owned(),
                            );
                            None
                        }
                    }
                }
                None => {
                    push(
                        "adapter-binding-invalid-failure",
                        "W6",
                        "binding.json `failure.retry` must be an object with integer `max`"
                            .to_owned(),
                    );
                    None
                }
            };
            if let (Some(t), Some(m)) = (timeout, retry_max) {
                let span = m
                    .checked_add(1)
                    .and_then(|attempts| attempts.checked_mul(t));
                if span.is_none_or(|s| s > BINDING_SPAN_MAX) {
                    push(
                        "adapter-binding-span-exceeds-max",
                        "W6",
                        format!(
                            "binding.json `(failure.retry.max + 1) * failure.timeout` exceeds `SPAN_MAX` ({BINDING_SPAN_MAX}; `SPEC.md` §8.5)"
                        ),
                    );
                }
            }
        }
        None => {
            push(
                "adapter-binding-invalid-failure",
                "W6",
                "binding.json `failure` must be an object".to_owned(),
            );
        }
    }

    match obj.get("contract").and_then(Value::as_str) {
        Some(c) if is_sha256_contract_digest(c) => {}
        _ => {
            push(
                "adapter-binding-invalid-contract",
                "W6",
                "binding.json `contract` must match `^sha256:[0-9a-f]{64}$` (`SPEC.md` §8.5)"
                    .to_owned(),
            );
        }
    }

    let canonical_bytes = match canonical_json_bytes(value) {
        Ok(b) => Some(b),
        Err(err) => {
            push(
                "adapter-binding-non-canonical",
                "W6",
                format!("binding.json is not canonicalizable: {err}"),
            );
            None
        }
    };

    if findings.is_empty()
        && let (Some(name), Some(system), Some(level), Some(canonical_bytes)) =
            (name, system, level, canonical_bytes)
    {
        (
            Some(AdapterBindingFile {
                name,
                system,
                level,
                backends,
                canonical_bytes,
            }),
            findings,
        )
    } else {
        (None, findings)
    }
}

fn check_binding_nulls<F>(val: &Value, ptr: &str, on_null: &mut F)
where
    F: FnMut(&str),
{
    match val {
        Value::Null => on_null(if ptr.is_empty() { "$" } else { ptr }),
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                check_binding_nulls(item, &join_index(ptr, idx), on_null);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let child = join_pointer(ptr, k);
                // JSON `null` is admitted strictly *inside* `types[].acts[].input` JSON Schema objects (`SPEC.md` §8.5),
                // never as a bare `"input": null` value.
                if is_binding_act_input_pointer(&child) && v.is_object() {
                    continue;
                }
                check_binding_nulls(v, &child, on_null);
            }
        }
        _ => {}
    }
}

fn is_binding_act_input_pointer(ptr: &str) -> bool {
    let mut parts = ptr.split('/').skip(1);
    let Some("types") = parts.next() else {
        return false;
    };
    let Some(t_idx) = parts.next() else {
        return false;
    };
    if t_idx.is_empty() || !t_idx.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some("acts") = parts.next() else {
        return false;
    };
    let Some(a_idx) = parts.next() else {
        return false;
    };
    if a_idx.is_empty() || !a_idx.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!((parts.next(), parts.next()), (Some("input"), None))
}

/// Validates a `adapters/<adapter>/keys.json` document (`SPEC.md` §8.5, `CellKeyList` parity).
///
/// Note: `workspace-model` has no cryptography crate dependency; this function enforces structural,
/// hex, RFC 3339, `until > from`, `"gate"` kind, `example-*`, and known small-order torsion point
/// checks, and callers in `workspace-controller` (`check` and `PrGatePipeline`) additionally invoke
/// `ed25519_dalek::VerifyingKey::from_bytes` + `!is_weak()` on every decoded 32-byte public key.
#[must_use]
pub fn validate_adapter_keys_json(
    raw_bytes: &[u8],
    file_path: &str,
    side: TreeSide,
) -> (Option<AdapterKeysFile>, Vec<ValidationFinding>) {
    let mut findings = Vec::new();
    let mut push = |code: &str, rule_ref: &str, msg: String| {
        findings.push(ValidationFinding::new(
            code, side, file_path, 1, 1, rule_ref, msg,
        ));
    };

    if raw_bytes.len() as u64 > MAX_ADAPTER_KEYS_FILE_BYTES {
        push(
            "adapter-keys-too-large",
            "W6",
            format!(
                "`{file_path}` exceeds maximum size of {MAX_ADAPTER_KEYS_FILE_BYTES} bytes (`SPEC.md` §8.5)"
            ),
        );
        return (None, findings);
    }

    let value = match parse_canonical_json(raw_bytes) {
        Ok(v) => v,
        Err(err) => {
            push(
                "adapter-keys-invalid-json",
                "W6",
                format!("`{file_path}` is not valid canonical JSON: {err}"),
            );
            return (None, findings);
        }
    };

    check_deep_null_json(&value, "", &mut |ptr| {
        push(
            "adapter-keys-null-forbidden",
            "W6",
            format!(
                "JSON `null` is forbidden at `{ptr}` in keys.json (including `\"until\": null`; `SPEC.md` §8.5)"
            ),
        );
    });

    let Some(root) = value.as_object() else {
        push(
            "adapter-keys-invalid-type",
            "W6",
            "keys.json must be a JSON object with a single `keys` array".to_owned(),
        );
        return (None, findings);
    };

    for k in root.keys() {
        if k != "keys" {
            push(
                "adapter-keys-unknown-field",
                "W6",
                format!(
                    "unexpected top-level key `{k}` in keys.json (only `keys` is permitted; `SPEC.md` §8.5)"
                ),
            );
        }
    }

    let Some(arr) = root.get("keys").and_then(Value::as_array) else {
        push(
            "adapter-keys-invalid-type",
            "W6",
            "keys.json must declare a `keys` array".to_owned(),
        );
        return (None, findings);
    };

    if arr.is_empty() || arr.len() > MAX_ADAPTER_KEYS_COUNT {
        push(
            "adapter-keys-count-out-of-range",
            "W6",
            format!(
                "keys.json `keys` must contain between 1 and {MAX_ADAPTER_KEYS_COUNT} entries (`SPEC.md` §8.5)"
            ),
        );
        return (None, findings);
    }

    let mut seen_ids = BTreeSet::new();
    let mut has_gate_key = false;
    let mut entries = Vec::with_capacity(arr.len());

    for (idx, item) in arr.iter().enumerate() {
        let Some(k_obj) = item.as_object() else {
            push(
                "adapter-keys-invalid-entry",
                "W6",
                format!("keys.json `keys[{idx}]` must be an object"),
            );
            continue;
        };
        const KEY_FIELDS: [&str; 6] = ["id", "scheme", "public", "kinds", "from", "until"];
        for k in k_obj.keys() {
            if !KEY_FIELDS.contains(&k.as_str()) {
                push(
                    "adapter-keys-unknown-field",
                    "W6",
                    format!("unexpected key `{k}` in keys.json `keys[{idx}]`"),
                );
            }
        }

        let id = match k_obj.get("id").and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() && !s.bytes().any(|b| b.is_ascii_control()) => {
                if s.starts_with("example-") {
                    push(
                        "adapter-keys-example-id-forbidden",
                        "W6",
                        format!(
                            "keys.json `keys[{idx}].id` (`{s}`) must not use reserved `example-*` placeholder prefix (`SPEC.md` §8.5)"
                        ),
                    );
                    None
                } else if !seen_ids.insert(s.to_owned()) {
                    push(
                        "adapter-keys-duplicate-id",
                        "W6",
                        format!("keys.json `keys[{idx}].id` (`{s}`) duplicates an earlier key id"),
                    );
                    None
                } else {
                    Some(s.to_owned())
                }
            }
            _ => {
                push(
                    "adapter-keys-invalid-entry",
                    "W6",
                    format!(
                        "keys.json `keys[{idx}].id` must be a non-empty string without control characters"
                    ),
                );
                None
            }
        };

        if k_obj.get("scheme").and_then(Value::as_str) != Some("ed25519") {
            push(
                "adapter-keys-invalid-scheme",
                "W6",
                format!("keys.json `keys[{idx}].scheme` must equal `ed25519`"),
            );
        }

        let public = match k_obj.get("public").and_then(Value::as_str) {
            Some(hex) => match decode_hex_32(hex) {
                Some(bytes) if !is_known_weak_ed25519_point(&bytes) => Some(bytes),
                Some(_) => {
                    push(
                        "adapter-keys-weak-public-key",
                        "W6",
                        format!(
                            "keys.json `keys[{idx}].public` is a weak small-order Ed25519 point (`SPEC.md` §8.5)"
                        ),
                    );
                    None
                }
                None => {
                    push(
                        "adapter-keys-invalid-public-key",
                        "W6",
                        format!(
                            "keys.json `keys[{idx}].public` must be 64 lowercase hexadecimal characters"
                        ),
                    );
                    None
                }
            },
            None => {
                push(
                    "adapter-keys-invalid-public-key",
                    "W6",
                    format!("keys.json `keys[{idx}].public` is required"),
                );
                None
            }
        };

        let mut kinds = BTreeSet::new();
        match k_obj.get("kinds").and_then(Value::as_array) {
            Some(k_arr) if !k_arr.is_empty() => {
                for (ki, kv) in k_arr.iter().enumerate() {
                    match kv.as_str() {
                        Some(ks) if VALID_ADAPTER_KEY_KINDS.contains(&ks) => {
                            if !kinds.insert(ks.to_owned()) {
                                push(
                                    "adapter-keys-duplicate-kind",
                                    "W6",
                                    format!(
                                        "keys.json `keys[{idx}].kinds[{ki}]` duplicates `{ks}`"
                                    ),
                                );
                            }
                            if ks == "gate" {
                                has_gate_key = true;
                            }
                        }
                        _ => push(
                            "adapter-keys-invalid-kind",
                            "W6",
                            format!(
                                "keys.json `keys[{idx}].kinds[{ki}]` must be one of `gate`, `fact-block`, `checkpoint`, `report`, `statement`, `rule-release`"
                            ),
                        ),
                    }
                }
            }
            _ => push(
                "adapter-keys-invalid-kind",
                "W6",
                format!("keys.json `keys[{idx}].kinds` must be a non-empty array"),
            ),
        }

        let from = match k_obj.get("from").and_then(Value::as_str) {
            Some(s) => match parse_rfc3339_utc_nanos(s) {
                Some(ts) => Some((s.to_owned(), ts)),
                None => {
                    push(
                        "adapter-keys-invalid-timestamp",
                        "W6",
                        format!("keys.json `keys[{idx}].from` must be a valid RFC 3339 timestamp"),
                    );
                    None
                }
            },
            None => {
                push(
                    "adapter-keys-invalid-timestamp",
                    "W6",
                    format!("keys.json `keys[{idx}].from` is required"),
                );
                None
            }
        };

        let until = match k_obj.get("until") {
            None => Some(None),
            Some(v) => match v.as_str() {
                Some(s) => match parse_rfc3339_utc_nanos(s) {
                    Some(u_ts) => {
                        if let Some((_, f_ts)) = from
                            && u_ts <= f_ts
                        {
                            push(
                                "adapter-keys-invalid-window",
                                "W6",
                                format!(
                                    "keys.json `keys[{idx}].until` must be strictly later than `from` (`SPEC.md` §8.5)"
                                ),
                            );
                            None
                        } else {
                            Some(Some(s.to_owned()))
                        }
                    }
                    None => {
                        push(
                            "adapter-keys-invalid-timestamp",
                            "W6",
                            format!(
                                "keys.json `keys[{idx}].until` must be a valid RFC 3339 timestamp"
                            ),
                        );
                        None
                    }
                },
                None => {
                    push(
                        "adapter-keys-invalid-timestamp",
                        "W6",
                        format!("keys.json `keys[{idx}].until` must be a string when present"),
                    );
                    None
                }
            },
        };

        if let (Some(id), Some(public), Some((from_str, _)), Some(until_opt)) =
            (id, public, from, until)
        {
            entries.push(AdapterKeyEntry {
                id,
                public,
                kinds,
                from: from_str,
                until: until_opt,
            });
        }
    }

    if !has_gate_key {
        push(
            "adapter-keys-missing-gate-key",
            "W6",
            "keys.json must include at least one key carrying kind `gate` (`SPEC.md` §8.5)"
                .to_owned(),
        );
    }

    if findings.is_empty() {
        (Some(AdapterKeysFile { keys: entries }), findings)
    } else {
        (None, findings)
    }
}

fn check_deep_null_json<F>(val: &Value, ptr: &str, on_null: &mut F)
where
    F: FnMut(&str),
{
    match val {
        Value::Null => on_null(if ptr.is_empty() { "$" } else { ptr }),
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                check_deep_null_json(item, &join_index(ptr, idx), on_null);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                check_deep_null_json(v, &join_pointer(ptr, k), on_null);
            }
        }
        _ => {}
    }
}
