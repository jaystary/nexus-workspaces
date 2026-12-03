//! Feature: WS8a, WS-ENT-2
//!
//! Pull-request `Gate` (`kind: "code"` and `kind: "authority"`) and authority blob publishing
//! (`POST /v1/publish`) kernel client aligned to `nexus_v2` (`openapi.json` pinned in
//! `fixtures/kernel-contract/kernel-pin.json` plus `nexus_v2#206`/`#207`), backed by the shared
//! TLS 1.3 SPIFFE X.509-SVID mTLS [`HttpKernelTransport`] with mandatory receipt request-key
//! binding (`parsed.key == request.canonical_request_key(caller)`) and mandatory strict Ed25519
//! Cell `KeyList` signature verification (`SPEC.md` §§8.1–8.4; `K2`, `K6`, `K7`, `W35`).
//!
//! Request `body` identifies ONLY the change (`repository`, `pull_request`, `base_sha`, `head_sha`,
//! plus `before`/`after` canonical authority digests on `kind: "authority"`, with zero `author`
//! field) preserving exact repository casing so `nexus_v2` matches its configured forge allowlist
//! and reads approvals, signatures, changed paths, and check statuses directly from Git without
//! taking caller-claimed `evidence` from the request.

use core::fmt;
use core::future::Future;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use ed25519_dalek::{Signature as DalekSignature, VerifyingKey as DalekVerifyingKey};
use k8s_openapi::jiff::Timestamp;
use serde::{Deserialize, Serialize};
use workspace_model::canonical::{MAX_CANONICAL_AUTHORITY_BYTES, parse_canonical_json};
use workspace_model::error::ErrorClass;

use crate::gate::mtls::{MtlsError, ReloadingSpiffeClientConfig};
use crate::kernel_transport::{
    HttpKernelTransport, KernelErrorEnvelope, KernelTransport, KernelTransportConfig,
    KernelTransportError, KernelWireRequest, MAX_CANONICAL_INT, MAX_KERNEL_RESPONSE_BYTES,
    canonical_json_bytes, classify_kernel_refusal, decode_lowercase_hex, encode_lowercase_hex,
    parse_kernel_error_envelope, sanitize_wire_snippet,
};

/// Fixed change kind for declaration repository pull requests (`SPEC.md` §8.1).
pub const GATE_KIND_CODE: &str = "code";

/// Fixed change kind for `declarations.authority` pull requests (`SPEC.md` §8.4, `nexus_v2#207`).
pub const GATE_KIND_AUTHORITY: &str = "authority";

/// Kernel Client API route segment for Gate evaluation (`POST /v1/gate`).
pub const GATE_ROUTE_NAME: &str = "gate";

/// Kernel Client API route path for Gate evaluation (`SPEC.md` §§8.1, 8.3, 8.4).
pub const GATE_ENDPOINT_PATH: &str = "/v1/gate";

/// Kernel Client API route segment for content-addressed blob publishing (`POST /v1/publish`).
pub const PUBLISH_ROUTE_NAME: &str = "publish";

/// Kernel Client API route path for content-addressed blob publishing (`SPEC.md` §8.4, `N58a`).
pub const PUBLISH_ENDPOINT_PATH: &str = "/v1/publish";

/// Default kernel Gate HTTP request timeout.
pub const DEFAULT_KERNEL_GATE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum permitted response body size from `POST /v1/gate` (256 KiB).
pub const MAX_KERNEL_GATE_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum permitted number of keys in a Cell `KeyList` (matches `nexus_v2` `kernel-keys`).
const MAX_CELL_KEYS: usize = 64;

/// Maximum permitted file size for a Cell `KeyList` JSON document read from disk (256 KiB).
pub const MAX_KEY_LIST_FILE_BYTES: u64 = 256 * 1024;

/// Maximum length of a `reason_code()` excerpt propagated to Git commit status descriptions.
const MAX_GATE_REASON_BYTES: usize = 200;

/// Maximum permitted length of a `chain`, `key`, `rule`, or `outcome` identifier on the wire.
const MAX_WIRE_IDENT_LEN: usize = 256;

/// Markdown code-fence info string carrying a signed one-time authority genesis attestation block
/// in a pull-request description (`SPEC.md` §8.4, `nexus_v2#350` `N13i`).
pub const GENESIS_ATTESTATION_FENCE: &str = "nexus-authority-genesis-v1";

/// Markdown code-fence info string carrying a signed `B3A` statutory partition co-signature
/// attestation block in a pull-request description (`SPEC.md` §8.4, `MF-7`, `SF-8`).
pub const PARTITION_COSIGN_ATTESTATION_FENCE: &str = "nexus-partition-cosign-v1";

/// Domain-separation prefix for `B3A` statutory partition co-signature Ed25519 signing bytes
/// (`SPEC.md` §8.4, `MF-7`, `SF-8`).
pub const PARTITION_COSIGN_DOMAIN_PREFIX: &[u8] = b"nexus-b3a-partition-cosign-v1\n";

/// Maximum permitted raw JSON payload size of a PR-body `genesis` attestation block (64 KiB).
const MAX_GENESIS_BLOCK_BYTES: usize = 64 * 1024;

/// Maximum permitted signature entries in `body.genesis.signatures[]` (matches `MAX_CELL_KEYS`).
const MAX_GENESIS_SIGNATURES: usize = 64;

/// Maximum permitted raw JSON payload size of a single `nexus-partition-cosign-v1` block (64 KiB).
const MAX_PARTITION_COSIGN_BLOCK_BYTES: usize = 64 * 1024;

/// Maximum permitted `nexus-partition-cosign-v1` blocks in one pull-request description.
const MAX_PARTITION_COSIGN_BLOCKS: usize = 16;

/// Maximum permitted signature entries per `nexus-partition-cosign-v1` block.
const MAX_PARTITION_COSIGN_SIGNATURES: usize = 64;

/// Change identification payload carried inside `POST /v1/gate` `body` (`nexus_v2#140`).
///
/// Carries ONLY change-identification metadata — zero self-asserted approvals, check outcomes,
/// or risk classes:
/// - `repository`: exact `<owner>/<name>` slug (no URL scheme or `.git` suffix)
/// - `pull_request`: integer `>= 1`
/// - `base_sha`, `head_sha`: 40- or 64-character lowercase hex Git commit SHAs
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeChangeBody {
    pub repository: String,
    pub pull_request: u64,
    pub base_sha: String,
    pub head_sha: String,
}

impl CodeChangeBody {
    /// Normalizes either an `<owner>/<name>` slug or a canonical `https://.../<owner>/<name>[.git]`
    /// declaration repository URL into the exact `<owner>/<name>` format required by `nexus_v2#140`.
    pub fn from_declaration_repo(
        declaration_repo: &str,
        pull_request: u64,
        base_sha: impl Into<String>,
        head_sha: impl Into<String>,
    ) -> Result<Self, KernelGateError> {
        let repository = normalize_repository_slug(declaration_repo)?;
        let body = Self {
            repository,
            pull_request,
            base_sha: base_sha.into(),
            head_sha: head_sha.into(),
        };
        body.validate()?;
        Ok(body)
    }

    /// Validates exact `nexus_v2#140` change-identification invariants.
    pub fn validate(&self) -> Result<(), KernelGateError> {
        if !is_valid_repository_slug(&self.repository) {
            return Err(KernelGateError::InvalidConfig {
                field: "body.repository",
                reason: "must have exact `<owner>/<name>` slug form without scheme or `.git` suffix",
            });
        }
        if self.pull_request == 0 || self.pull_request > MAX_CANONICAL_INT {
            return Err(KernelGateError::InvalidConfig {
                field: "body.pull_request",
                reason: "pull_request must be in 1..=2^53-1",
            });
        }
        if !is_valid_commit_sha_hex(&self.base_sha) {
            return Err(KernelGateError::InvalidConfig {
                field: "body.base_sha",
                reason: "base_sha must be 40 or 64 lowercase hexadecimal characters",
            });
        }
        if !is_valid_commit_sha_hex(&self.head_sha) {
            return Err(KernelGateError::InvalidConfig {
                field: "body.head_sha",
                reason: "head_sha must be 40 or 64 lowercase hexadecimal characters",
            });
        }
        Ok(())
    }
}

/// Normalizes either an `<owner>/<name>` slug or a declaration repository URL into `<owner>/<name>`,
/// preserving exact character casing verbatim (never lowercasing) so the slug matches Forgejo and
/// `nexus_v2#140`'s `forge` repository allowlist exactly.
pub fn normalize_repository_slug(raw: &str) -> Result<String, KernelGateError> {
    if is_valid_repository_slug(raw) {
        return Ok(raw.to_owned());
    }
    let (owner, name) = crate::git::adapter::parse_repo_owner_and_name(raw).map_err(|_| {
        KernelGateError::InvalidConfig {
            field: "body.repository",
            reason: "must be `<owner>/<name>` or a valid `<owner>/<name>[.git]` repository URL",
        }
    })?;
    let slug = format!("{owner}/{name}");
    if !is_valid_repository_slug(&slug) {
        return Err(KernelGateError::InvalidConfig {
            field: "body.repository",
            reason: "normalized repository slug is invalid",
        });
    }
    Ok(slug)
}

/// Request payload submitted to live `nexus_v2` `POST /v1/gate` with `kind: "code"`
/// (`openapi.json` `Gate` = `Change` + `kind`).
///
/// Strictly change-only per `nexus_v2#140` (`N51d`): carries zero caller-claimed `evidence`
/// because `kernel-node` fetches Git approvals, commit signatures, changed paths, and check
/// statuses directly from the configured forge repository into `evidenz.code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeGateRequest {
    pub kind: String,
    pub factory: String,
    pub stream: String,
    pub task: String,
    pub objects: Vec<String>,
    pub body: CodeChangeBody,
    pub time: u64,
}

impl CodeGateRequest {
    /// Builds a strictly change-only `kind: "code"` Gate request payload (`nexus_v2#140`).
    #[must_use]
    pub fn new(
        factory: impl Into<String>,
        stream: impl Into<String>,
        task: impl Into<String>,
        objects: Vec<String>,
        body: CodeChangeBody,
        time: u64,
    ) -> Self {
        Self {
            kind: GATE_KIND_CODE.to_owned(),
            factory: factory.into(),
            stream: stream.into(),
            task: task.into(),
            objects,
            body,
            time,
        }
    }

    /// Validates all live `nexus_v2` `POST /v1/gate` wire constraints before sending.
    pub fn validate(&self) -> Result<(), KernelGateError> {
        if self.kind != GATE_KIND_CODE {
            return Err(KernelGateError::InvalidConfig {
                field: "kind",
                reason: "PR Gate requests must use kind `code`",
            });
        }
        if self.factory.contains('.') || !is_valid_segment(&self.factory) {
            return Err(KernelGateError::InvalidConfig {
                field: "factory",
                reason: "must be a non-empty single path segment without `/` or `.`",
            });
        }
        if self.stream.contains('.') || !is_valid_segment(&self.stream) {
            return Err(KernelGateError::InvalidConfig {
                field: "stream",
                reason: "must be a non-empty single path segment without `/` or `.`",
            });
        }
        if self.task.is_empty()
            || self.task.len() > MAX_WIRE_IDENT_LEN
            || self.task.bytes().any(|b| b.is_ascii_control())
        {
            return Err(KernelGateError::InvalidConfig {
                field: "task",
                reason: "must be non-empty without ASCII control characters",
            });
        }
        if self.time > MAX_CANONICAL_INT {
            return Err(KernelGateError::InvalidConfig {
                field: "time",
                reason: "millisecond timestamp exceeds RFC 8785 safe integer bound (2^53 - 1)",
            });
        }
        self.body.validate()?;
        for obj in &self.objects {
            if obj.is_empty() || obj.bytes().any(|b| b.is_ascii_control()) {
                return Err(KernelGateError::InvalidConfig {
                    field: "objects",
                    reason: "object path must be non-empty without control characters",
                });
            }
        }
        Ok(())
    }

    /// Computes the exact evidence-chain request `key` (`sha256:<64-lower-hex>`) derived by
    /// `nexus_v2` `kernel-shell::gate::key_of` from the authenticated `caller` subject plus the
    /// canonicalized request fields (`body`, `caller`, `evidence: {}`, `factory`, `kind`,
    /// `objects`, `stream`, `task`, `time`).
    pub fn canonical_request_key(&self, caller: &str) -> Result<String, KernelGateError> {
        self.validate()?;
        if caller.trim().is_empty() || caller.bytes().any(|b| b.is_ascii_control()) {
            return Err(KernelGateError::InvalidConfig {
                field: "caller",
                reason: "caller subject must be non-empty without control characters",
            });
        }
        let body_val =
            serde_json::to_value(&self.body).map_err(|_| KernelGateError::InvalidConfig {
                field: "body",
                reason: "failed to encode CodeChangeBody",
            })?;
        // `nexus_v2` `kernel-shell::gate::key_of` always includes `"evidence": {}` in the
        // canonical object even though `kind: "code"` omits `evidence` on the wire (`#140`).
        let mut map = serde_json::Map::with_capacity(9);
        map.insert("body".to_owned(), body_val);
        map.insert(
            "caller".to_owned(),
            serde_json::Value::String(caller.to_owned()),
        );
        map.insert(
            "evidence".to_owned(),
            serde_json::Value::Object(serde_json::Map::new()),
        );
        map.insert(
            "factory".to_owned(),
            serde_json::Value::String(self.factory.clone()),
        );
        map.insert(
            "kind".to_owned(),
            serde_json::Value::String(self.kind.clone()),
        );
        map.insert(
            "objects".to_owned(),
            serde_json::Value::Array(
                self.objects
                    .iter()
                    .map(|o| serde_json::Value::String(o.clone()))
                    .collect(),
            ),
        );
        map.insert(
            "stream".to_owned(),
            serde_json::Value::String(self.stream.clone()),
        );
        map.insert(
            "task".to_owned(),
            serde_json::Value::String(self.task.clone()),
        );
        map.insert("time".to_owned(), serde_json::Value::from(self.time));

        let canonical = canonical_json_bytes(&serde_json::Value::Object(map)).map_err(|_| {
            KernelGateError::InvalidConfig {
                field: "request",
                reason: "request contains non-canonical JSON values",
            }
        })?;
        let d = digest::digest(&digest::SHA256, &canonical);
        Ok(format!("sha256:{}", encode_lowercase_hex(d.as_ref())))
    }
}

/// Computes `sha256:<64-lowercase-hex>` over raw bytes (`SPEC.md` §8.4).
#[must_use]
pub fn sha256_prefixed_hex(bytes: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, bytes);
    format!("sha256:{}", encode_lowercase_hex(d.as_ref()))
}

/// Encodes `input` into standard padded RFC 4648 base64 (`POST /v1/publish` `bytes` wire format,
/// `SPEC.md` §8.4, `N58a`).
#[must_use]
pub fn encode_standard_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
        out.push(char::from(TABLE[(n & 0x3f) as usize]));
    }
    match remainder {
        [] => {}
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Request payload submitted to `POST /v1/publish` (`SPEC.md` §8.4, `nexus_v2` `N58a`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishRequest {
    /// Standard padded RFC 4648 base64 of the canonical `declarations.authority` JSON bytes.
    pub bytes: String,
}

/// Response payload returned by `POST /v1/publish` (`200 OK`, `SPEC.md` §8.4, `nexus_v2` `N58a`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishResponse {
    /// Content digest `sha256:<64-lowercase-hex>` verified by the caller against the local digest.
    pub digest: String,
}

impl PublishResponse {
    /// Validates `sha256:<64-lowercase-hex>` syntax fail-closed.
    pub fn validate(&self) -> Result<(), KernelGateError> {
        if !is_valid_sha256_prefixed(&self.digest) {
            return Err(KernelGateError::MalformedResponse {
                reason: "publish response `digest` must match `sha256:<64-lowercase-hex>`",
            });
        }
        Ok(())
    }
}

/// One hardware `Kind::KeyAuthority` Ed25519 signature carried inside `body.genesis.signatures[]`
/// (`SPEC.md` §8.4, `nexus_v2#350` `N13i`, `kernel-shell/src/gate.rs::parse_genesis_signatures`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityGenesisSignature {
    pub key: String,
    pub sig: String,
}

/// Signed one-time identity genesis attestation forwarded in `AuthorityChangeBody.genesis`
/// (`SPEC.md` §8.4, `nexus_v2#350` `N13i`, `kernel-shell/src/gate.rs::parse_genesis_signatures`).
///
/// Cryptographic verification of the hardware-backed distinct-team `Kind::KeyAuthority` quorum
/// happens strictly inside `kernel-node`; `workspace-controller` validates only structural wire
/// bounds and fails closed on malformed attestations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityGenesisAttestation {
    pub expires_at: u64,
    pub signatures: Vec<AuthorityGenesisSignature>,
}

impl AuthorityGenesisAttestation {
    /// Validates exact `nexus_v2` `parse_genesis_signatures` wire invariants.
    pub fn validate(&self) -> Result<(), KernelGateError> {
        if self.expires_at == 0 || self.expires_at > MAX_CANONICAL_INT {
            return Err(KernelGateError::InvalidConfig {
                field: "body.genesis.expires_at",
                reason: "expires_at must be in 1..=2^53-1",
            });
        }
        if self.signatures.is_empty() || self.signatures.len() > MAX_GENESIS_SIGNATURES {
            return Err(KernelGateError::InvalidConfig {
                field: "body.genesis.signatures",
                reason: "signatures must contain 1..=64 entries",
            });
        }
        let mut seen_keys = BTreeSet::new();
        for entry in &self.signatures {
            if entry.key.is_empty()
                || entry.key != entry.key.trim()
                || entry.key.len() > MAX_WIRE_IDENT_LEN
                || entry.key.bytes().any(|b| b.is_ascii_control())
            {
                return Err(KernelGateError::InvalidConfig {
                    field: "body.genesis.signatures[].key",
                    reason: "key must be a trimmed non-empty printable identifier",
                });
            }
            if !seen_keys.insert(entry.key.as_str()) {
                return Err(KernelGateError::InvalidConfig {
                    field: "body.genesis.signatures[].key",
                    reason: "duplicate key id in genesis signatures",
                });
            }
            if !is_valid_ed25519_sig_hex(&entry.sig) {
                return Err(KernelGateError::InvalidConfig {
                    field: "body.genesis.signatures[].sig",
                    reason: "sig must be 128 lowercase hexadecimal characters",
                });
            }
        }
        Ok(())
    }
}

/// Extracts an optional signed `body.genesis` attestation block from a pull-request description
/// (`SPEC.md` §8.4, `nexus_v2#350` `N13i`):
///
/// - Primary format: a single fenced ```` ```nexus-authority-genesis-v1 ```` JSON block containing
///   strict canonical JSON `{"expires_at": <int>, "signatures": [{"key": <str>, "sig": <128-hex>}]}`.
/// - Secondary format (mirroring `kernel-node/src/forge.rs`): a standalone raw JSON object PR body
///   carrying `{"expires_at": ..., "signatures": [...]}` or `{"genesis": {"expires_at": ..., "signatures": [...]}}`.
/// - Normal PR descriptions — including `nexus-authority-approval-v1` fenced blocks and raw
///   `author_approval` JSON bodies (`{"account", "key", "expires_at", "sig"}`) read directly by
///   `kernel-node` — return `Ok(None)`.
/// - Any malformed, duplicate, unterminated, oversized, duplicate-key, or schema-invalid genesis
///   attestation fails closed with [`KernelGateError::InvalidGenesisAttestation`].
pub fn parse_genesis_attestation_from_pr_body(
    body: &str,
) -> Result<Option<AuthorityGenesisAttestation>, KernelGateError> {
    if let Some(fenced_payload) = extract_fenced_genesis_payload(body)? {
        let att = parse_genesis_json_str(&fenced_payload)?;
        return Ok(Some(att));
    }

    let trimmed = body.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        let looks_like_genesis =
            trimmed.contains("\"signatures\"") || trimmed.contains("\"genesis\"");
        if trimmed.len() > MAX_GENESIS_BLOCK_BYTES {
            if looks_like_genesis {
                return Err(KernelGateError::InvalidGenesisAttestation {
                    reason: "raw genesis attestation PR body exceeds 64 KiB size bound",
                });
            }
            return Ok(None);
        }
        match parse_canonical_json(trimmed.as_bytes()) {
            Ok(serde_json::Value::Object(map)) => {
                if map.contains_key("genesis") {
                    if map.len() != 1 {
                        return Err(KernelGateError::InvalidGenesisAttestation {
                            reason: "raw genesis wrapper object must contain only `genesis`",
                        });
                    }
                    let inner =
                        map.get("genesis")
                            .ok_or(KernelGateError::InvalidGenesisAttestation {
                                reason: "missing `genesis` field",
                            })?;
                    return parse_genesis_json_value(inner).map(Some);
                }
                if map.contains_key("signatures") {
                    return parse_genesis_json_value(&serde_json::Value::Object(map)).map(Some);
                }
                // Unrelated JSON object (e.g. raw `author_approval` JSON body for `forge.rs`).
                return Ok(None);
            }
            Ok(_) => return Ok(None),
            Err(_) => {
                if looks_like_genesis {
                    return Err(KernelGateError::InvalidGenesisAttestation {
                        reason: "malformed or non-canonical JSON in raw genesis attestation PR body",
                    });
                }
                return Ok(None);
            }
        }
    }

    Ok(None)
}

fn extract_fenced_genesis_payload(body: &str) -> Result<Option<String>, KernelGateError> {
    let mut in_other_fence: Option<(char, usize)> = None;
    let mut in_genesis_fence: Option<usize> = None;
    let mut genesis_buf = String::new();
    let mut found_payload: Option<String> = None;

    for raw_line in body.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let indent_len = line.bytes().take(4).take_while(|&b| b == b' ').count();
        let rest = if indent_len <= 3 {
            &line[indent_len..]
        } else {
            ""
        };

        if let Some(open_ticks) = in_genesis_fence {
            let close_ticks = rest.bytes().take_while(|&b| b == b'`').count();
            if close_ticks >= open_ticks
                && rest[close_ticks..].bytes().all(|b| b == b' ' || b == b'\t')
            {
                found_payload = Some(std::mem::take(&mut genesis_buf));
                in_genesis_fence = None;
            } else {
                let extra = line
                    .len()
                    .saturating_add(usize::from(!genesis_buf.is_empty()));
                if genesis_buf.len().saturating_add(extra) > MAX_GENESIS_BLOCK_BYTES {
                    return Err(KernelGateError::InvalidGenesisAttestation {
                        reason: "genesis attestation block exceeds 64 KiB size bound",
                    });
                }
                if !genesis_buf.is_empty() {
                    genesis_buf.push('\n');
                }
                genesis_buf.push_str(line);
            }
            continue;
        }

        if let Some((fence_ch, open_len)) = in_other_fence {
            let close_len = rest.bytes().take_while(|&b| b == fence_ch as u8).count();
            if close_len >= open_len && rest[close_len..].bytes().all(|b| b == b' ' || b == b'\t') {
                in_other_fence = None;
            }
            continue;
        }

        if rest.starts_with("```") {
            let ticks = rest.bytes().take_while(|&b| b == b'`').count();
            let info = rest[ticks..].trim();
            if info == GENESIS_ATTESTATION_FENCE {
                if found_payload.is_some() {
                    return Err(KernelGateError::InvalidGenesisAttestation {
                        reason: "PR description contains multiple nexus-authority-genesis-v1 blocks",
                    });
                }
                in_genesis_fence = Some(ticks);
            } else if info.starts_with("nexus-authority-genesis") {
                // Intentionally checked before `!info.contains('`')`: a single-line malformed
                // fence such as ```` ```nexus-authority-genesis-v1 {...}``` ```` or a version typo
                // fails closed rather than silently dropping `body.genesis`.
                return Err(KernelGateError::InvalidGenesisAttestation {
                    reason: "malformed or unsupported nexus-authority-genesis fence header",
                });
            } else if !info.contains('`') {
                in_other_fence = Some(('`', ticks));
            }
        } else if rest.starts_with("~~~") {
            let tildes = rest.bytes().take_while(|&b| b == b'~').count();
            let info = rest[tildes..].trim();
            if info.starts_with("nexus-authority-genesis") {
                return Err(KernelGateError::InvalidGenesisAttestation {
                    reason: "genesis attestation must use backtick fence nexus-authority-genesis-v1",
                });
            }
            in_other_fence = Some(('~', tildes));
        }
    }

    if in_genesis_fence.is_some() {
        return Err(KernelGateError::InvalidGenesisAttestation {
            reason: "unterminated nexus-authority-genesis-v1 block",
        });
    }

    Ok(found_payload)
}

fn parse_genesis_json_str(payload: &str) -> Result<AuthorityGenesisAttestation, KernelGateError> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Err(KernelGateError::InvalidGenesisAttestation {
            reason: "genesis attestation block is empty",
        });
    }
    if trimmed.len() > MAX_GENESIS_BLOCK_BYTES {
        return Err(KernelGateError::InvalidGenesisAttestation {
            reason: "genesis attestation block exceeds 64 KiB size bound",
        });
    }
    let parsed = parse_canonical_json(trimmed.as_bytes()).map_err(|_| {
        KernelGateError::InvalidGenesisAttestation {
            reason: "malformed or non-canonical JSON in genesis attestation block",
        }
    })?;
    parse_genesis_json_value(&parsed)
}

fn parse_genesis_json_value(
    value: &serde_json::Value,
) -> Result<AuthorityGenesisAttestation, KernelGateError> {
    let Some(obj) = value.as_object() else {
        return Err(KernelGateError::InvalidGenesisAttestation {
            reason: "genesis attestation must be a JSON object",
        });
    };
    if obj.len() != 2 || !obj.contains_key("expires_at") || !obj.contains_key("signatures") {
        return Err(KernelGateError::InvalidGenesisAttestation {
            reason: "genesis attestation must contain strictly `expires_at` and `signatures`",
        });
    }
    let Some(expires_at) = obj.get("expires_at").and_then(serde_json::Value::as_u64) else {
        return Err(KernelGateError::InvalidGenesisAttestation {
            reason: "genesis `expires_at` must be a non-negative integer",
        });
    };
    let Some(sig_items) = obj.get("signatures").and_then(serde_json::Value::as_array) else {
        return Err(KernelGateError::InvalidGenesisAttestation {
            reason: "genesis `signatures` must be a JSON array",
        });
    };
    if sig_items.is_empty() || sig_items.len() > MAX_GENESIS_SIGNATURES {
        return Err(KernelGateError::InvalidGenesisAttestation {
            reason: "genesis `signatures` must contain 1..=64 entries",
        });
    }
    let mut signatures = Vec::with_capacity(sig_items.len());
    for item in sig_items {
        let Some(sig_obj) = item.as_object() else {
            return Err(KernelGateError::InvalidGenesisAttestation {
                reason: "each genesis signature entry must be a JSON object",
            });
        };
        if sig_obj.len() != 2 || !sig_obj.contains_key("key") || !sig_obj.contains_key("sig") {
            return Err(KernelGateError::InvalidGenesisAttestation {
                reason: "each genesis signature entry must contain strictly `key` and `sig`",
            });
        }
        let Some(key) = sig_obj.get("key").and_then(serde_json::Value::as_str) else {
            return Err(KernelGateError::InvalidGenesisAttestation {
                reason: "genesis signature `key` must be a string",
            });
        };
        let Some(sig) = sig_obj.get("sig").and_then(serde_json::Value::as_str) else {
            return Err(KernelGateError::InvalidGenesisAttestation {
                reason: "genesis signature `sig` must be a string",
            });
        };
        signatures.push(AuthorityGenesisSignature {
            key: key.to_owned(),
            sig: sig.to_owned(),
        });
    }
    let att = AuthorityGenesisAttestation {
        expires_at,
        signatures,
    };
    att.validate().map_err(|err| match err {
        KernelGateError::InvalidConfig { reason, .. } => {
            KernelGateError::InvalidGenesisAttestation { reason }
        }
        other => other,
    })?;
    Ok(att)
}

/// One Ed25519 partition co-signature carried inside a `nexus-partition-cosign-v1` attestation
/// block (`SPEC.md` §8.4, `MF-7`, `SF-8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionCosignSignature {
    pub key: String,
    pub sig: String,
}

/// Signed `B3A` statutory partition co-signature attestation carried in a pull-request description
/// (`SPEC.md` §8.4, `MF-7`, `SF-8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionCosignAttestation {
    pub partition: String,
    pub before: String,
    pub after: String,
    pub expires_at: u64,
    pub signatures: Vec<PartitionCosignSignature>,
}

impl PartitionCosignAttestation {
    /// Validates structural wire bounds of a partition co-signature attestation fail-closed.
    pub fn validate(&self) -> Result<(), KernelGateError> {
        if !workspace_model::enterprise::is_valid_unit_id(&self.partition) {
            return Err(KernelGateError::InvalidPartitionCosign {
                reason: "partition must be a valid statutory partition identifier",
            });
        }
        if !is_valid_sha256_prefixed(&self.before) {
            return Err(KernelGateError::InvalidPartitionCosign {
                reason: "before digest must match `sha256:<64-lowercase-hex>`",
            });
        }
        if !is_valid_sha256_prefixed(&self.after) {
            return Err(KernelGateError::InvalidPartitionCosign {
                reason: "after digest must match `sha256:<64-lowercase-hex>`",
            });
        }
        if self.expires_at == 0 || self.expires_at > MAX_CANONICAL_INT {
            return Err(KernelGateError::InvalidPartitionCosign {
                reason: "expires_at must be in 1..=2^53-1",
            });
        }
        if self.signatures.is_empty() || self.signatures.len() > MAX_PARTITION_COSIGN_SIGNATURES {
            return Err(KernelGateError::InvalidPartitionCosign {
                reason: "signatures must contain 1..=64 entries",
            });
        }
        let mut seen_keys = BTreeSet::new();
        for entry in &self.signatures {
            if entry.key.is_empty()
                || entry.key != entry.key.trim()
                || entry.key.len() > MAX_WIRE_IDENT_LEN
                || entry.key.bytes().any(|b| b.is_ascii_control())
            {
                return Err(KernelGateError::InvalidPartitionCosign {
                    reason: "signature key must be a trimmed non-empty printable identifier",
                });
            }
            if !seen_keys.insert(entry.key.as_str()) {
                return Err(KernelGateError::InvalidPartitionCosign {
                    reason: "duplicate key id in partition co-signature attestation",
                });
            }
            if !is_valid_ed25519_sig_hex(&entry.sig) {
                return Err(KernelGateError::InvalidPartitionCosign {
                    reason: "signature sig must be 128 lowercase hexadecimal characters",
                });
            }
        }
        Ok(())
    }
}

/// Computes the deterministic S2 policy digest (`sha256:<64-lower-hex>`) committing to BOTH
/// canonical `enterprise/<enterprise>.yaml` and canonical `declarations.authority` bytes
/// (`SPEC.md` §8.4, `MF-7`).
///
/// Any edit to either file changes the digest and invalidates prior partition co-signatures.
#[must_use]
pub fn compute_s2_policy_digest(
    enterprise_canonical: Option<&[u8]>,
    authority_canonical: Option<&[u8]>,
) -> String {
    let mut map = serde_json::Map::with_capacity(2);
    map.insert(
        "authority".to_owned(),
        serde_json::Value::String(
            authority_canonical
                .map(sha256_prefixed_hex)
                .unwrap_or_default(),
        ),
    );
    map.insert(
        "enterprise".to_owned(),
        serde_json::Value::String(
            enterprise_canonical
                .map(sha256_prefixed_hex)
                .unwrap_or_default(),
        ),
    );
    let value = serde_json::Value::Object(map);
    let canonical = canonical_json_bytes(&value)
        .unwrap_or_else(|_| serde_json::to_vec(&value).unwrap_or_default());
    sha256_prefixed_hex(&canonical)
}

/// Computes the exact domain-separated signing bytes (`PARTITION_COSIGN_DOMAIN_PREFIX || SHA-256(
/// RFC-8785({after, before, expires_at, factory, partition}))`) verified by Ed25519
/// `verify_strict` (`SPEC.md` §8.4, `MF-7`, `SF-8`).
pub fn partition_cosign_signing_bytes(
    factory: &str,
    partition: &str,
    before: &str,
    after: &str,
    expires_at: u64,
) -> Result<Vec<u8>, KernelGateError> {
    if factory.is_empty() || factory.bytes().any(|b| b.is_ascii_control()) {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "factory must be non-empty without control characters",
        });
    }
    if !workspace_model::enterprise::is_valid_unit_id(partition)
        || !is_valid_sha256_prefixed(before)
        || !is_valid_sha256_prefixed(after)
        || expires_at == 0
        || expires_at > MAX_CANONICAL_INT
    {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "invalid fields for partition co-signature signing payload",
        });
    }
    let mut map = serde_json::Map::with_capacity(5);
    map.insert(
        "after".to_owned(),
        serde_json::Value::String(after.to_owned()),
    );
    map.insert(
        "before".to_owned(),
        serde_json::Value::String(before.to_owned()),
    );
    map.insert("expires_at".to_owned(), serde_json::Value::from(expires_at));
    map.insert(
        "factory".to_owned(),
        serde_json::Value::String(factory.to_owned()),
    );
    map.insert(
        "partition".to_owned(),
        serde_json::Value::String(partition.to_owned()),
    );
    let canonical = canonical_json_bytes(&serde_json::Value::Object(map)).map_err(|_| {
        KernelGateError::InvalidPartitionCosign {
            reason: "failed to canonicalize partition co-signature payload",
        }
    })?;
    let payload_hash = digest::digest(&digest::SHA256, &canonical);
    let mut out =
        Vec::with_capacity(PARTITION_COSIGN_DOMAIN_PREFIX.len() + payload_hash.as_ref().len());
    out.extend_from_slice(PARTITION_COSIGN_DOMAIN_PREFIX);
    out.extend_from_slice(payload_hash.as_ref());
    Ok(out)
}

/// Extracts zero or more `nexus-partition-cosign-v1` attestation blocks from a pull-request
/// description (`SPEC.md` §8.4, `MF-7`, `SF-8`).
///
/// Supports:
/// - Primary format: one or more backtick-fenced ```` ```nexus-partition-cosign-v1 ```` JSON
///   blocks (at most one per distinct `partition` ID, up to 16 blocks).
/// - Secondary format: a standalone raw JSON object `{"partition_cosign": <obj | [obj, ...]>}`.
///
/// Fails closed on malformed headers, tilde fences, unterminated blocks, oversized blocks
/// (`> 64 KiB`), duplicate partition IDs, non-canonical JSON, extra keys, duplicate signature
/// key IDs, or malformed hex signatures.
pub fn parse_partition_cosign_attestations_from_pr_body(
    body: &str,
) -> Result<Vec<PartitionCosignAttestation>, KernelGateError> {
    let fenced_payloads = extract_fenced_partition_cosign_payloads(body)?;
    if !fenced_payloads.is_empty() {
        let mut out = Vec::with_capacity(fenced_payloads.len());
        let mut seen_partitions = BTreeSet::new();
        for payload in fenced_payloads {
            let att = parse_partition_cosign_json_str(&payload)?;
            if !seen_partitions.insert(att.partition.clone()) {
                return Err(KernelGateError::InvalidPartitionCosign {
                    reason: "PR description contains duplicate nexus-partition-cosign-v1 blocks for the same partition",
                });
            }
            out.push(att);
        }
        return Ok(out);
    }

    let trimmed = body.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        let looks_like_cosign = trimmed.contains("\"partition_cosign\"");
        if trimmed.len() > MAX_PARTITION_COSIGN_BLOCK_BYTES {
            if looks_like_cosign {
                return Err(KernelGateError::InvalidPartitionCosign {
                    reason: "raw partition co-signature PR body exceeds 64 KiB size bound",
                });
            }
            return Ok(Vec::new());
        }
        match parse_canonical_json(trimmed.as_bytes()) {
            Ok(serde_json::Value::Object(map)) if map.contains_key("partition_cosign") => {
                if map.len() != 1 {
                    return Err(KernelGateError::InvalidPartitionCosign {
                        reason: "raw partition_cosign wrapper object must contain only `partition_cosign`",
                    });
                }
                let inner =
                    map.get("partition_cosign")
                        .ok_or(KernelGateError::InvalidPartitionCosign {
                            reason: "missing `partition_cosign` field",
                        })?;
                match inner {
                    serde_json::Value::Object(_) => {
                        return Ok(vec![parse_partition_cosign_json_value(inner)?]);
                    }
                    serde_json::Value::Array(items) => {
                        if items.is_empty() || items.len() > MAX_PARTITION_COSIGN_BLOCKS {
                            return Err(KernelGateError::InvalidPartitionCosign {
                                reason: "partition_cosign array must contain 1..=16 attestations",
                            });
                        }
                        let mut out = Vec::with_capacity(items.len());
                        let mut seen = BTreeSet::new();
                        for item in items {
                            let att = parse_partition_cosign_json_value(item)?;
                            if !seen.insert(att.partition.clone()) {
                                return Err(KernelGateError::InvalidPartitionCosign {
                                    reason: "duplicate partition in partition_cosign array",
                                });
                            }
                            out.push(att);
                        }
                        return Ok(out);
                    }
                    _ => {
                        return Err(KernelGateError::InvalidPartitionCosign {
                            reason: "`partition_cosign` must be a JSON object or array of objects",
                        });
                    }
                }
            }
            Ok(_) => return Ok(Vec::new()),
            Err(_) => {
                if looks_like_cosign {
                    return Err(KernelGateError::InvalidPartitionCosign {
                        reason: "malformed or non-canonical JSON in raw partition_cosign PR body",
                    });
                }
                return Ok(Vec::new());
            }
        }
    }

    Ok(Vec::new())
}

fn extract_fenced_partition_cosign_payloads(body: &str) -> Result<Vec<String>, KernelGateError> {
    let mut in_other_fence: Option<(char, usize)> = None;
    let mut in_cosign_fence: Option<usize> = None;
    let mut cosign_buf = String::new();
    let mut found_payloads: Vec<String> = Vec::new();

    for raw_line in body.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let indent_len = line.bytes().take(4).take_while(|&b| b == b' ').count();
        let rest = if indent_len <= 3 {
            &line[indent_len..]
        } else {
            ""
        };

        if let Some(open_ticks) = in_cosign_fence {
            let close_ticks = rest.bytes().take_while(|&b| b == b'`').count();
            if close_ticks >= open_ticks
                && rest[close_ticks..].bytes().all(|b| b == b' ' || b == b'\t')
            {
                found_payloads.push(std::mem::take(&mut cosign_buf));
                in_cosign_fence = None;
            } else {
                let extra = line
                    .len()
                    .saturating_add(usize::from(!cosign_buf.is_empty()));
                if cosign_buf.len().saturating_add(extra) > MAX_PARTITION_COSIGN_BLOCK_BYTES {
                    return Err(KernelGateError::InvalidPartitionCosign {
                        reason: "partition co-signature block exceeds 64 KiB size bound",
                    });
                }
                if !cosign_buf.is_empty() {
                    cosign_buf.push('\n');
                }
                cosign_buf.push_str(line);
            }
            continue;
        }

        if let Some((fence_ch, open_len)) = in_other_fence {
            let close_len = rest.bytes().take_while(|&b| b == fence_ch as u8).count();
            if close_len >= open_len && rest[close_len..].bytes().all(|b| b == b' ' || b == b'\t') {
                in_other_fence = None;
            }
            continue;
        }

        if rest.starts_with("```") {
            let ticks = rest.bytes().take_while(|&b| b == b'`').count();
            let info = rest[ticks..].trim();
            if info == PARTITION_COSIGN_ATTESTATION_FENCE {
                if found_payloads.len() >= MAX_PARTITION_COSIGN_BLOCKS {
                    return Err(KernelGateError::InvalidPartitionCosign {
                        reason: "PR description exceeds maximum 16 nexus-partition-cosign-v1 blocks",
                    });
                }
                in_cosign_fence = Some(ticks);
            } else if info.starts_with("nexus-partition-cosign") {
                return Err(KernelGateError::InvalidPartitionCosign {
                    reason: "malformed or unsupported nexus-partition-cosign fence header",
                });
            } else if !info.contains('`') {
                in_other_fence = Some(('`', ticks));
            }
        } else if rest.starts_with("~~~") {
            let tildes = rest.bytes().take_while(|&b| b == b'~').count();
            let info = rest[tildes..].trim();
            if info.starts_with("nexus-partition-cosign") {
                return Err(KernelGateError::InvalidPartitionCosign {
                    reason: "partition co-signature must use backtick fence nexus-partition-cosign-v1",
                });
            }
            in_other_fence = Some(('~', tildes));
        }
    }

    if in_cosign_fence.is_some() {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "unterminated nexus-partition-cosign-v1 block",
        });
    }

    Ok(found_payloads)
}

fn parse_partition_cosign_json_str(
    payload: &str,
) -> Result<PartitionCosignAttestation, KernelGateError> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "partition co-signature block is empty",
        });
    }
    if trimmed.len() > MAX_PARTITION_COSIGN_BLOCK_BYTES {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "partition co-signature block exceeds 64 KiB size bound",
        });
    }
    let parsed = parse_canonical_json(trimmed.as_bytes()).map_err(|_| {
        KernelGateError::InvalidPartitionCosign {
            reason: "malformed or non-canonical JSON in partition co-signature block",
        }
    })?;
    parse_partition_cosign_json_value(&parsed)
}

fn parse_partition_cosign_json_value(
    value: &serde_json::Value,
) -> Result<PartitionCosignAttestation, KernelGateError> {
    let Some(obj) = value.as_object() else {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "partition co-signature attestation must be a JSON object",
        });
    };
    if obj.len() != 5
        || !obj.contains_key("partition")
        || !obj.contains_key("before")
        || !obj.contains_key("after")
        || !obj.contains_key("expires_at")
        || !obj.contains_key("signatures")
    {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "partition co-signature attestation must contain strictly `partition`, `before`, `after`, `expires_at`, and `signatures`",
        });
    }
    let Some(partition) = obj.get("partition").and_then(serde_json::Value::as_str) else {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "partition co-signature `partition` must be a string",
        });
    };
    let Some(before) = obj.get("before").and_then(serde_json::Value::as_str) else {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "partition co-signature `before` must be a string",
        });
    };
    let Some(after) = obj.get("after").and_then(serde_json::Value::as_str) else {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "partition co-signature `after` must be a string",
        });
    };
    let Some(expires_at) = obj.get("expires_at").and_then(serde_json::Value::as_u64) else {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "partition co-signature `expires_at` must be a non-negative integer",
        });
    };
    let Some(sig_items) = obj.get("signatures").and_then(serde_json::Value::as_array) else {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "partition co-signature `signatures` must be a JSON array",
        });
    };
    if sig_items.is_empty() || sig_items.len() > MAX_PARTITION_COSIGN_SIGNATURES {
        return Err(KernelGateError::InvalidPartitionCosign {
            reason: "partition co-signature `signatures` must contain 1..=64 entries",
        });
    }
    let mut signatures = Vec::with_capacity(sig_items.len());
    for item in sig_items {
        let Some(sig_obj) = item.as_object() else {
            return Err(KernelGateError::InvalidPartitionCosign {
                reason: "each partition co-signature entry must be a JSON object",
            });
        };
        if sig_obj.len() != 2 || !sig_obj.contains_key("key") || !sig_obj.contains_key("sig") {
            return Err(KernelGateError::InvalidPartitionCosign {
                reason: "each partition co-signature entry must contain strictly `key` and `sig`",
            });
        }
        let Some(key) = sig_obj.get("key").and_then(serde_json::Value::as_str) else {
            return Err(KernelGateError::InvalidPartitionCosign {
                reason: "partition co-signature `key` must be a string",
            });
        };
        let Some(sig) = sig_obj.get("sig").and_then(serde_json::Value::as_str) else {
            return Err(KernelGateError::InvalidPartitionCosign {
                reason: "partition co-signature `sig` must be a string",
            });
        };
        signatures.push(PartitionCosignSignature {
            key: key.to_owned(),
            sig: sig.to_owned(),
        });
    }
    let att = PartitionCosignAttestation {
        partition: partition.to_owned(),
        before: before.to_owned(),
        after: after.to_owned(),
        expires_at,
        signatures,
    };
    att.validate()?;
    Ok(att)
}

/// Cryptographic verification outcome for PR-body `nexus-partition-cosign-v1` attestations
/// (`SPEC.md` §8.4, `MF-7`, `SF-8`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartitionCosignVerificationOutcome {
    pub verified_partitions: BTreeSet<String>,
    pub findings: Vec<workspace_model::declarations::ValidationFinding>,
}

/// Cryptographically verifies `nexus-partition-cosign-v1` attestations STRICTLY against merge
/// `base`'s declared `B3A` partition `cosign_keys` using strict Ed25519 verification
/// (`VerifyingKey::from_bytes` + `!is_weak()` + `verify_strict`).
///
/// Public keys from `head` are NEVER trusted. Any expired, digest-mismatched, unknown-key,
/// weak-key, forged, or under-quorum attestation fails closed with a typed finding.
#[must_use]
pub fn verify_partition_cosign_attestations(
    attestations: &[PartitionCosignAttestation],
    factory: &str,
    before_s2_digest: &str,
    after_s2_digest: &str,
    base_partitions: &BTreeMap<String, workspace_model::validate::BaseB3aPartitionPolicy>,
    eval_time_ms: u64,
    enterprise_file_path: &str,
) -> PartitionCosignVerificationOutcome {
    use workspace_model::declarations::{TreeSide, ValidationFinding};

    let mut out = PartitionCosignVerificationOutcome::default();
    let push_finding = |findings: &mut Vec<ValidationFinding>, code: &str, msg: String| {
        findings.push(ValidationFinding::new(
            code,
            TreeSide::Head,
            enterprise_file_path,
            1,
            1,
            "MF-7",
            msg,
        ));
    };

    for att in attestations {
        let Some(policy) = base_partitions.get(&att.partition) else {
            push_finding(
                &mut out.findings,
                "b3a-partition-cosign-invalid",
                format!(
                    "partition co-signature targets `{}` which is not a merge-`base` `B3A` statutory partition (`SPEC.md` §8.4, `MF-7`)",
                    att.partition
                ),
            );
            continue;
        };
        if policy.cosign_keys.is_empty() {
            push_finding(
                &mut out.findings,
                "b3a-partition-keys-missing",
                format!(
                    "merge-`base` `B3A` statutory partition `{}` declares no trusted `cosign_keys`; failing closed (`SPEC.md` §8.4, `MF-7`)",
                    att.partition
                ),
            );
            continue;
        }
        if att.expires_at <= eval_time_ms {
            push_finding(
                &mut out.findings,
                "b3a-partition-cosign-expired",
                format!(
                    "partition co-signature for `{}` expired (`expires_at={}` <= `eval_time_ms={}`; `SPEC.md` §8.4, `MF-7`)",
                    att.partition, att.expires_at, eval_time_ms
                ),
            );
            continue;
        }
        if att.before != before_s2_digest || att.after != after_s2_digest {
            push_finding(
                &mut out.findings,
                "b3a-partition-cosign-invalid",
                format!(
                    "partition co-signature for `{}` does not match authoritative `before`/`after` S2 policy digests (`SPEC.md` §8.4, `MF-7`)",
                    att.partition
                ),
            );
            continue;
        }
        let signing_bytes = match partition_cosign_signing_bytes(
            factory,
            &att.partition,
            &att.before,
            &att.after,
            att.expires_at,
        ) {
            Ok(b) => b,
            Err(err) => {
                push_finding(
                    &mut out.findings,
                    "b3a-partition-cosign-invalid",
                    format!(
                        "failed to build signing payload for partition `{}`: {err}",
                        att.partition
                    ),
                );
                continue;
            }
        };

        let mut verified_pubkeys: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut sig_failed = false;
        for sig_entry in &att.signatures {
            let Some(base_key) = policy.cosign_keys.iter().find(|k| k.id == sig_entry.key) else {
                sig_failed = true;
                push_finding(
                    &mut out.findings,
                    "b3a-partition-cosign-invalid",
                    format!(
                        "partition co-signature key `{}` is not a trusted merge-`base` key of `B3A` partition `{}` (`SPEC.md` §8.4, `MF-7`)",
                        sig_entry.key, att.partition
                    ),
                );
                continue;
            };
            let Some(sig_bytes) = decode_lowercase_hex(&sig_entry.sig) else {
                sig_failed = true;
                push_finding(
                    &mut out.findings,
                    "b3a-partition-cosign-invalid",
                    format!(
                        "partition co-signature hex decoding failed for key `{}` on partition `{}`",
                        sig_entry.key, att.partition
                    ),
                );
                continue;
            };
            let Ok(sig) = DalekSignature::from_slice(&sig_bytes) else {
                sig_failed = true;
                push_finding(
                    &mut out.findings,
                    "b3a-partition-cosign-invalid",
                    format!(
                        "malformed Ed25519 signature length for key `{}` on partition `{}`",
                        sig_entry.key, att.partition
                    ),
                );
                continue;
            };
            let Ok(vk) = DalekVerifyingKey::from_bytes(&base_key.public) else {
                sig_failed = true;
                push_finding(
                    &mut out.findings,
                    "b3a-partition-cosign-invalid",
                    format!(
                        "merge-`base` partition key `{}` on `{}` is not a valid Ed25519 curve point",
                        sig_entry.key, att.partition
                    ),
                );
                continue;
            };
            if vk.is_weak() || vk.verify_strict(&signing_bytes, &sig).is_err() {
                sig_failed = true;
                push_finding(
                    &mut out.findings,
                    "b3a-partition-cosign-invalid",
                    format!(
                        "Ed25519 strict signature verification failed for key `{}` on `B3A` partition `{}` (`SPEC.md` §8.4, `MF-7`)",
                        sig_entry.key, att.partition
                    ),
                );
                continue;
            }
            verified_pubkeys.insert(base_key.public);
        }

        let required = policy.min_signatures.max(1);
        if (verified_pubkeys.len() as u64) < required {
            push_finding(
                &mut out.findings,
                "b3a-partition-cosign-invalid",
                format!(
                    "`B3A` partition `{}` requires at least {required} distinct verified merge-`base` co-signature(s), got {} (`SPEC.md` §8.4, `MF-7`)",
                    att.partition,
                    verified_pubkeys.len()
                ),
            );
            continue;
        }
        if !sig_failed {
            out.verified_partitions.insert(att.partition.clone());
        }
    }

    out
}

/// Change identification payload carried inside `POST /v1/gate` with `kind: "authority"`
/// (`SPEC.md` §8.4, `nexus_v2#207`, `nexus_v2#350`).
///
/// Carries strictly `{before, after, repository, pull_request, base_sha, head_sha}` plus optional
/// `genesis` (for one-time audited hardware-quorum identity genesis) — intentionally ZERO `author`
/// field because `kernel-node` derives `author` and `merger` exclusively from forge pull-request
/// facts mapped via `accounts[].forge` and `accounts[].approval_keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityChangeBody {
    pub before: String,
    pub after: String,
    pub repository: String,
    pub pull_request: u64,
    pub base_sha: String,
    pub head_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis: Option<AuthorityGenesisAttestation>,
}

impl AuthorityChangeBody {
    /// Constructs and validates an [`AuthorityChangeBody`] normalizing the declaration repo slug
    /// with exact character casing preserved verbatim.
    pub fn from_declaration_repo(
        before: impl Into<String>,
        after: impl Into<String>,
        declaration_repo: &str,
        pull_request: u64,
        base_sha: impl Into<String>,
        head_sha: impl Into<String>,
    ) -> Result<Self, KernelGateError> {
        let repository = normalize_repository_slug(declaration_repo)?;
        let body = Self {
            before: before.into(),
            after: after.into(),
            repository,
            pull_request,
            base_sha: base_sha.into(),
            head_sha: head_sha.into(),
            genesis: None,
        };
        body.validate()?;
        Ok(body)
    }

    /// Attaches and validates an optional signed [`AuthorityGenesisAttestation`] (`nexus_v2#350`).
    pub fn with_optional_genesis(
        mut self,
        genesis: Option<AuthorityGenesisAttestation>,
    ) -> Result<Self, KernelGateError> {
        self.genesis = genesis;
        self.validate()?;
        Ok(self)
    }

    /// Validates exact `SPEC.md` §8.4 and `nexus_v2#207`/`#350` `authority` body invariants.
    pub fn validate(&self) -> Result<(), KernelGateError> {
        if !is_valid_sha256_prefixed(&self.before) {
            return Err(KernelGateError::InvalidConfig {
                field: "body.before",
                reason: "before must match `sha256:<64-lowercase-hex>`",
            });
        }
        if !is_valid_sha256_prefixed(&self.after) {
            return Err(KernelGateError::InvalidConfig {
                field: "body.after",
                reason: "after must match `sha256:<64-lowercase-hex>`",
            });
        }
        if !is_valid_repository_slug(&self.repository) {
            return Err(KernelGateError::InvalidConfig {
                field: "body.repository",
                reason: "must have exact `<owner>/<name>` slug form without scheme or `.git` suffix",
            });
        }
        if self.pull_request == 0 || self.pull_request > MAX_CANONICAL_INT {
            return Err(KernelGateError::InvalidConfig {
                field: "body.pull_request",
                reason: "pull_request must be in 1..=2^53-1",
            });
        }
        if !is_valid_commit_sha_hex(&self.base_sha) {
            return Err(KernelGateError::InvalidConfig {
                field: "body.base_sha",
                reason: "base_sha must be 40 or 64 lowercase hexadecimal characters",
            });
        }
        if !is_valid_commit_sha_hex(&self.head_sha) {
            return Err(KernelGateError::InvalidConfig {
                field: "body.head_sha",
                reason: "head_sha must be 40 or 64 lowercase hexadecimal characters",
            });
        }
        if let Some(ref genesis) = self.genesis {
            genesis.validate()?;
        }
        Ok(())
    }
}

/// Request payload submitted to `POST /v1/gate` with `kind: "authority"` (`SPEC.md` §8.4,
/// `nexus_v2#207`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityGateRequest {
    pub kind: String,
    pub factory: String,
    pub stream: String,
    pub task: String,
    pub objects: Vec<String>,
    pub body: AuthorityChangeBody,
    pub time: u64,
}

impl AuthorityGateRequest {
    /// Builds a strictly change-only `kind: "authority"` Gate request payload (`SPEC.md` §8.4).
    #[must_use]
    pub fn new(
        factory: impl Into<String>,
        stream: impl Into<String>,
        task: impl Into<String>,
        objects: Vec<String>,
        body: AuthorityChangeBody,
        time: u64,
    ) -> Self {
        Self {
            kind: GATE_KIND_AUTHORITY.to_owned(),
            factory: factory.into(),
            stream: stream.into(),
            task: task.into(),
            objects,
            body,
            time,
        }
    }

    /// Validates all `POST /v1/gate` (`kind: "authority"`) wire constraints before sending.
    pub fn validate(&self) -> Result<(), KernelGateError> {
        if self.kind != GATE_KIND_AUTHORITY {
            return Err(KernelGateError::InvalidConfig {
                field: "kind",
                reason: "authority Gate requests must use kind `authority`",
            });
        }
        if self.factory.contains('.') || !is_valid_segment(&self.factory) {
            return Err(KernelGateError::InvalidConfig {
                field: "factory",
                reason: "must be a non-empty single path segment without `/` or `.`",
            });
        }
        if self.stream.contains('.') || !is_valid_segment(&self.stream) {
            return Err(KernelGateError::InvalidConfig {
                field: "stream",
                reason: "must be a non-empty single path segment without `/` or `.`",
            });
        }
        if self.task.is_empty()
            || self.task.len() > MAX_WIRE_IDENT_LEN
            || self.task.bytes().any(|b| b.is_ascii_control())
        {
            return Err(KernelGateError::InvalidConfig {
                field: "task",
                reason: "must be non-empty without ASCII control characters",
            });
        }
        if self.time > MAX_CANONICAL_INT {
            return Err(KernelGateError::InvalidConfig {
                field: "time",
                reason: "millisecond timestamp exceeds RFC 8785 safe integer bound (2^53 - 1)",
            });
        }
        self.body.validate()?;
        if self.objects.is_empty() {
            return Err(KernelGateError::InvalidConfig {
                field: "objects",
                reason: "authority Gate request must specify at least one object path",
            });
        }
        for obj in &self.objects {
            if obj.is_empty() || obj.bytes().any(|b| b.is_ascii_control()) {
                return Err(KernelGateError::InvalidConfig {
                    field: "objects",
                    reason: "object path must be non-empty without control characters",
                });
            }
        }
        Ok(())
    }

    /// Computes the exact evidence-chain request `key` (`sha256:<64-lower-hex>`) derived by
    /// `nexus_v2` `kernel-shell::gate::key_of` from the authenticated `caller` subject plus the
    /// canonicalized request fields (`body`, `caller`, `evidence: {}`, `factory`, `kind`,
    /// `objects`, `stream`, `task`, `time`).
    pub fn canonical_request_key(&self, caller: &str) -> Result<String, KernelGateError> {
        self.validate()?;
        if caller.trim().is_empty() || caller.bytes().any(|b| b.is_ascii_control()) {
            return Err(KernelGateError::InvalidConfig {
                field: "caller",
                reason: "caller subject must be non-empty without control characters",
            });
        }
        let body_val =
            serde_json::to_value(&self.body).map_err(|_| KernelGateError::InvalidConfig {
                field: "body",
                reason: "failed to encode AuthorityChangeBody",
            })?;
        let mut map = serde_json::Map::with_capacity(9);
        map.insert("body".to_owned(), body_val);
        map.insert(
            "caller".to_owned(),
            serde_json::Value::String(caller.to_owned()),
        );
        map.insert(
            "evidence".to_owned(),
            serde_json::Value::Object(serde_json::Map::new()),
        );
        map.insert(
            "factory".to_owned(),
            serde_json::Value::String(self.factory.clone()),
        );
        map.insert(
            "kind".to_owned(),
            serde_json::Value::String(self.kind.clone()),
        );
        map.insert(
            "objects".to_owned(),
            serde_json::Value::Array(
                self.objects
                    .iter()
                    .map(|o| serde_json::Value::String(o.clone()))
                    .collect(),
            ),
        );
        map.insert(
            "stream".to_owned(),
            serde_json::Value::String(self.stream.clone()),
        );
        map.insert(
            "task".to_owned(),
            serde_json::Value::String(self.task.clone()),
        );
        map.insert("time".to_owned(), serde_json::Value::from(self.time));

        let canonical = canonical_json_bytes(&serde_json::Value::Object(map)).map_err(|_| {
            KernelGateError::InvalidConfig {
                field: "request",
                reason: "request contains non-canonical JSON values",
            }
        })?;
        Ok(sha256_prefixed_hex(&canonical))
    }
}

/// Single CEL rule outcome returned in live `nexus_v2` `POST /v1/gate` `results[]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateRuleResult {
    pub rule: String,
    pub outcome: String,
    #[serde(default)]
    pub message: String,
}

/// Live `nexus_v2` `POST /v1/gate` `200` judgement response (`openapi.json` `Judged`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGateResponse {
    pub open: bool,
    pub class: u8,
    pub results: Vec<GateRuleResult>,
    pub chain: String,
    pub chain_seq: u64,
    pub key: String,
    pub digest: String,
    pub sig: String,
}

impl CodeGateResponse {
    /// Validates every mandatory `Judged` field so malformed, truncated, or out-of-range JSON
    /// fails closed (`class` allows `0..=3` per `openapi.json` and `kernel-core/src/gate.rs`).
    pub fn validate(&self) -> Result<(), KernelGateError> {
        if self.class > 3 {
            return Err(KernelGateError::MalformedResponse {
                reason: "response `class` must be within 0..=3",
            });
        }
        if self.chain.trim().is_empty()
            || self.chain.len() > MAX_WIRE_IDENT_LEN
            || self.chain.bytes().any(|b| b.is_ascii_control())
        {
            return Err(KernelGateError::MalformedResponse {
                reason: "response `chain` is empty or invalid",
            });
        }
        if self.chain_seq == 0 || self.chain_seq > MAX_CANONICAL_INT {
            return Err(KernelGateError::MalformedResponse {
                reason: "response `chain_seq` must be in 1..=2^53-1",
            });
        }
        if self.key.trim().is_empty()
            || self.key.len() > MAX_WIRE_IDENT_LEN
            || self.key.bytes().any(|b| b.is_ascii_control())
        {
            return Err(KernelGateError::MalformedResponse {
                reason: "response `key` is empty or invalid",
            });
        }
        let _ = self.digest_bytes()?;
        let _ = self.sig_bytes()?;
        for item in &self.results {
            if item.rule.trim().is_empty()
                || item.rule.len() > MAX_WIRE_IDENT_LEN
                || item.rule.bytes().any(|b| b.is_ascii_control())
            {
                return Err(KernelGateError::MalformedResponse {
                    reason: "response `results[].rule` is empty or invalid",
                });
            }
            if item.outcome.trim().is_empty()
                || item.outcome.len() > MAX_WIRE_IDENT_LEN
                || item.outcome.bytes().any(|b| b.is_ascii_control())
            {
                return Err(KernelGateError::MalformedResponse {
                    reason: "response `results[].outcome` is empty or invalid",
                });
            }
            if item.message.bytes().any(|b| b.is_ascii_control()) {
                return Err(KernelGateError::MalformedResponse {
                    reason: "response `results[].message` contains control characters",
                });
            }
        }
        // Fail closed on self-contradictory verdicts: an `open: true` response MUST carry at least
        // one evaluated rule and ZERO violated (`verletzt`) rules.
        if self.open {
            if self.results.is_empty() {
                return Err(KernelGateError::MalformedResponse {
                    reason: "response claims `open: true` with empty `results`",
                });
            }
            if self.results.iter().any(|r| r.outcome == "verletzt") {
                return Err(KernelGateError::MalformedResponse {
                    reason: "response claims `open: true` despite a `verletzt` rule outcome",
                });
            }
        }
        Ok(())
    }

    /// Decodes the raw 32-byte record digest from `sha256:<64-lowercase-hex>`.
    pub fn digest_bytes(&self) -> Result<[u8; 32], KernelGateError> {
        let Some(hex_part) = self.digest.strip_prefix("sha256:") else {
            return Err(KernelGateError::MalformedResponse {
                reason: "response `digest` must start with `sha256:`",
            });
        };
        let bytes = decode_lowercase_hex(hex_part).ok_or(KernelGateError::MalformedResponse {
            reason: "response `digest` must be 64 lowercase hex characters",
        })?;
        <[u8; 32]>::try_from(bytes).map_err(|_| KernelGateError::MalformedResponse {
            reason: "response `digest` must decode to exactly 32 bytes",
        })
    }

    /// Decodes the raw 64-byte Ed25519 signature from `sig` (128 lowercase hex characters).
    pub fn sig_bytes(&self) -> Result<[u8; 64], KernelGateError> {
        let bytes = decode_lowercase_hex(&self.sig).ok_or(KernelGateError::MalformedResponse {
            reason: "response `sig` must be 128 lowercase hex characters",
        })?;
        <[u8; 64]>::try_from(bytes).map_err(|_| KernelGateError::MalformedResponse {
            reason: "response `sig` must decode to exactly 64 bytes",
        })
    }

    /// Strictly verifies that `sig` is a valid RFC 8032 §5.1.7 Ed25519 signature over the raw 32
    /// bytes of `digest` under a Cell [`CellKeyList`] key authorized for [`CellKeyKind::Gate`] at
    /// `at_ms` (Unix ms), matching `nexus_v2` `kernel-keys::Key::verifies`.
    ///
    /// Cryptographic scope:
    /// - `digest` and `sig` prove that a valid Cell `gate` key signed the returned journal record
    ///   digest (which covers `prev` and record data, so it is not independently recomputable from
    ///   the response alone without reading the record back via `/v1/records`).
    /// - `HttpKernelGateClient::evaluate_code_gate` additionally enforces
    ///   `parsed.key == request.canonical_request_key(caller_subject)` so a stored receipt for
    ///   change A cannot be replayed unchanged as the answer to change B.
    /// - `key`, `open`, `class`, and `results` are protected in transit only by the authenticated
    ///   TLS 1.3 SPIFFE mTLS channel (`core.kernelSpiffeId`).
    pub fn verify_signature(
        &self,
        key_list: &CellKeyList,
        at_ms: u64,
    ) -> Result<String, KernelGateError> {
        let digest_raw = self.digest_bytes()?;
        let sig_raw = self.sig_bytes()?;
        key_list
            .verify(CellKeyKind::Gate, None, &digest_raw, &sig_raw, at_ms)
            .map(str::to_owned)
            .map_err(|reason| KernelGateError::SignatureInvalid { reason })
    }

    /// Stable receipt identifier (`key` on the evidence chain, e.g. `sha256:...`).
    #[must_use]
    pub fn decision_id(&self) -> &str {
        &self.key
    }

    /// Computed Risk Class (`0..=3`, `D21`).
    #[must_use]
    pub const fn risk_class(&self) -> u8 {
        self.class
    }

    /// Selects the primary refusal/decision finding from `results[]`, prioritizing `nexus_v2`'s
    /// kernel system refusal entries appended at the end of `results[]` (`rule` `"befugnis"` /
    /// `"code"`, or typed refusal messages such as `gate-authority-behind`,
    /// `gate-authority-unpublished`, `gate-authority-invalid`, `gate-facts-moved`) before falling
    /// back to the first generic `outcome == "verletzt"` bundle rule (`SPEC.md` §8.4, `nexus_v2#207`).
    fn select_primary_finding(&self) -> Option<&GateRuleResult> {
        if let Some(system_refusal) = self.results.iter().rfind(|r| {
            if r.outcome != "verletzt" {
                return false;
            }
            let msg = r.message.trim();
            matches!(r.rule.as_str(), "befugnis" | "code")
                || is_kernel_system_refusal_code(msg)
                || is_kernel_system_refusal_code(r.rule.trim())
        }) {
            return Some(system_refusal);
        }
        if let Some(violated) = self.results.iter().find(|r| r.outcome == "verletzt") {
            return Some(violated);
        }
        if !self.open {
            return self.results.first();
        }
        None
    }

    /// Concise, UTF-8-bounded deterministic summary reason derived from `results[]` for Git commit
    /// statuses and structured logs (bounded to `MAX_GATE_REASON_BYTES` so descriptions stay well
    /// below Forgejo's `MAX_STATUS_DESCRIPTION_BYTES`).
    #[must_use]
    pub fn reason_code(&self) -> &str {
        if let Some(primary) = self.select_primary_finding() {
            let raw = if !primary.message.trim().is_empty() {
                primary.message.as_str()
            } else {
                primary.rule.as_str()
            };
            return truncate_utf8_bytes(raw, MAX_GATE_REASON_BYTES);
        }
        if self.open { "open" } else { "gate_closed" }
    }

    /// Detailed UTF-8-bounded reason preserving both the rule/typed refusal identifier (e.g.
    /// `gate-authority-behind`, `gate-authority-unpublished`, `gate-authority-invalid`,
    /// `gate-facts-moved`) and any explanatory message for `<statusContext>/gate` descriptions.
    #[must_use]
    pub fn detailed_reason(&self) -> String {
        if let Some(primary) = self.select_primary_finding() {
            let msg = primary.message.trim();
            let combined = if msg.is_empty() {
                primary.rule.clone()
            } else if msg.contains(&primary.rule) {
                msg.to_owned()
            } else {
                format!("{}: {msg}", primary.rule)
            };
            return truncate_utf8_bytes(&combined, MAX_GATE_REASON_BYTES).to_owned();
        }
        if self.open {
            "open".to_owned()
        } else {
            "gate_closed".to_owned()
        }
    }
}

fn is_kernel_system_refusal_code(code: &str) -> bool {
    code.starts_with("gate-authority-")
        || code.starts_with("gate-facts-")
        || code.starts_with("gate-code-")
        || code == "gate-nothing-required"
        || code.starts_with("facts-")
}

/// Authorized key usage kinds matching `nexus_v2` `kernel-keys::Kind` (including `rule-release`
/// from `nexus_v2#238` and `witness` from `nexus_v2#279`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CellKeyKind {
    Gate,
    FactBlock,
    Checkpoint,
    Report,
    Statement,
    RuleRelease,
    Witness,
    Epoch,
    ParamRelease,
    TemplateRegistration,
    KeyAuthority,
}

impl CellKeyKind {
    /// Parses the canonical lowercase kind name from `nexus_v2` `KeyList`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "gate" => Some(Self::Gate),
            "fact-block" => Some(Self::FactBlock),
            "checkpoint" => Some(Self::Checkpoint),
            "report" => Some(Self::Report),
            "statement" => Some(Self::Statement),
            "rule-release" => Some(Self::RuleRelease),
            "witness" => Some(Self::Witness),
            "epoch" => Some(Self::Epoch),
            "param-release" => Some(Self::ParamRelease),
            "template-registration" => Some(Self::TemplateRegistration),
            "key-authority" => Some(Self::KeyAuthority),
            _ => None,
        }
    }
}

/// One validated Ed25519 public key entry from a `nexus_v2` Cell `KeyList`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellKeyEntry {
    pub id: String,
    pub public: [u8; 32],
    verifying_key: DalekVerifyingKey,
    pub kinds: BTreeSet<CellKeyKind>,
    /// Inclusive validity start in Unix epoch milliseconds.
    pub from_ms: i64,
    /// Optional exclusive validity end in Unix epoch milliseconds.
    pub until_ms: Option<i64>,
    /// Optional KRL revocation cutoff in Unix epoch milliseconds (`>= from_ms`, `nexus_v2#279`):
    /// signatures attested strictly before `revoked_after_ms` remain valid for historical replay;
    /// signatures at or after `revoked_after_ms` are refused with `key-revoked`.
    pub revoked_after_ms: Option<i64>,
}

impl CellKeyEntry {
    /// Constructs a validated [`CellKeyEntry`], refusing invalid curve points and all eight
    /// small-order Ed25519 torsion point encodings (`VerifyingKey::is_weak()`, matching
    /// `nexus_v2` `kernel-keys/src/lib.rs:178`).
    pub fn new(
        id: impl Into<String>,
        public: [u8; 32],
        kinds: BTreeSet<CellKeyKind>,
        from_ms: i64,
        until_ms: Option<i64>,
    ) -> Result<Self, KernelGateError> {
        Self::new_with_revocation(id, public, kinds, from_ms, until_ms, None)
    }

    /// Constructs a validated [`CellKeyEntry`] with an optional `revokedAfter` KRL cutoff (`>= from_ms`).
    pub fn new_with_revocation(
        id: impl Into<String>,
        public: [u8; 32],
        kinds: BTreeSet<CellKeyKind>,
        from_ms: i64,
        until_ms: Option<i64>,
        revoked_after_ms: Option<i64>,
    ) -> Result<Self, KernelGateError> {
        let id = id.into();
        if id.trim().is_empty() || id.bytes().any(|b| b.is_ascii_control()) {
            return Err(KernelGateError::InvalidConfig {
                field: "cellKeyList.id",
                reason: "key id must be non-empty without control characters",
            });
        }
        if kinds.is_empty() {
            return Err(KernelGateError::InvalidConfig {
                field: "cellKeyList.kinds",
                reason: "each key must declare at least one kind",
            });
        }
        if until_ms.is_some_and(|until| until <= from_ms) {
            return Err(KernelGateError::InvalidConfig {
                field: "cellKeyList.until",
                reason: "`until` must be strictly later than `from`",
            });
        }
        if revoked_after_ms.is_some_and(|revoked| revoked < from_ms) {
            return Err(KernelGateError::InvalidConfig {
                field: "cellKeyList.revokedAfter",
                reason: "`revokedAfter` must be at or after `from`",
            });
        }
        let verifying_key = DalekVerifyingKey::from_bytes(&public)
            .ok()
            .filter(|k| !k.is_weak())
            .ok_or(KernelGateError::InvalidConfig {
                field: "cellKeyList.public",
                reason: "invalid or weak small-order Ed25519 public key is forbidden",
            })?;
        Ok(Self {
            id,
            public,
            verifying_key,
            kinds,
            from_ms,
            until_ms,
            revoked_after_ms,
        })
    }

    /// Returns `true` iff this key is authorized for `kind`.
    #[must_use]
    pub fn signs(&self, kind: CellKeyKind) -> bool {
        self.kinds.contains(&kind)
    }

    /// Returns `true` iff `at_ms` falls at or after the key's `revokedAfter` KRL cutoff (`nexus_v2#279`).
    #[must_use]
    pub fn is_revoked_at(&self, at_ms: u64) -> bool {
        self.revoked_after_ms
            .is_some_and(|r| i64::try_from(at_ms).map_or(true, |a| a >= r))
    }

    /// Returns `true` iff this key is valid at attested/recorded admission time `at_ms`:
    /// inside `[from, until)` and strictly before any `revokedAfter` KRL cutoff (`nexus_v2#279`).
    #[must_use]
    pub fn counts_at(&self, at_ms: u64) -> bool {
        i64::try_from(at_ms).is_ok_and(|at| {
            self.from_ms <= at
                && self.until_ms.is_none_or(|until| at < until)
                && self.revoked_after_ms.is_none_or(|revoked| at < revoked)
        })
    }

    /// Strictly verifies an Ed25519 signature over `message` under this public key (RFC 8032
    /// §5.1.7: rejects weak/small-order keys, non-canonical `S`, and small-order `R`, matching
    /// `nexus_v2` `kernel-keys/src/lib.rs:130`).
    #[must_use]
    pub fn verifies(&self, message: &[u8], sig: &[u8]) -> bool {
        DalekSignature::from_slice(sig)
            .is_ok_and(|s| self.verifying_key.verify_strict(message, &s).is_ok())
    }
}

/// Validated Cell Ed25519 key list matching `nexus_v2` `kernel-keys::KeyList` (`N19a`, `N62a`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellKeyList {
    keys: Vec<CellKeyEntry>,
}

fn deserialize_non_null_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

fn deserialize_non_null_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bool::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCellKeyList {
    keys: Vec<RawCellKeyEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCellKeyEntry {
    id: String,
    scheme: String,
    public: String,
    kinds: Vec<String>,
    from: String,
    #[serde(default, deserialize_with = "deserialize_non_null_string")]
    until: Option<String>,
    #[serde(
        default,
        rename = "revokedAfter",
        deserialize_with = "deserialize_non_null_string"
    )]
    revoked_after: Option<String>,
    #[serde(
        default,
        rename = "ownerRole",
        deserialize_with = "deserialize_non_null_string"
    )]
    owner_role: Option<String>,
    #[serde(
        default,
        rename = "ownerTeam",
        deserialize_with = "deserialize_non_null_string"
    )]
    owner_team: Option<String>,
    #[serde(
        default,
        rename = "hardwareBacked",
        deserialize_with = "deserialize_non_null_bool"
    )]
    hardware_backed: Option<bool>,
}

impl CellKeyList {
    /// Reads and validates a `nexus_v2` Cell `KeyList` JSON file with a strict
    /// [`MAX_KEY_LIST_FILE_BYTES`] upper bound (never performing an unbounded read).
    pub fn from_file(path: &Path) -> Result<Self, KernelGateError> {
        let file = File::open(path).map_err(|_| KernelGateError::InvalidConfig {
            field: "cellKeyListFile",
            reason: "failed to open Cell KeyList JSON file",
        })?;
        let mut buf = Vec::new();
        file.take(MAX_KEY_LIST_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|_| KernelGateError::InvalidConfig {
                field: "cellKeyListFile",
                reason: "failed to read Cell KeyList JSON file",
            })?;
        if (buf.len() as u64) > MAX_KEY_LIST_FILE_BYTES {
            return Err(KernelGateError::InvalidConfig {
                field: "cellKeyListFile",
                reason: "Cell KeyList JSON file exceeds 256 KiB bound",
            });
        }
        Self::from_json_bytes(&buf)
    }

    /// Parses and validates a `nexus_v2` Cell `KeyList` JSON document (`{"keys":[...]}`).
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, KernelGateError> {
        let raw: RawCellKeyList =
            serde_json::from_slice(bytes).map_err(|_| KernelGateError::InvalidConfig {
                field: "cellKeyList",
                reason: "must be valid nexus_v2 KeyList JSON",
            })?;
        if raw.keys.is_empty() || raw.keys.len() > MAX_CELL_KEYS {
            return Err(KernelGateError::InvalidConfig {
                field: "cellKeyList",
                reason: "KeyList must contain between 1 and 64 keys",
            });
        }

        let mut seen_ids = BTreeSet::new();
        let mut keys = Vec::with_capacity(raw.keys.len());
        for entry in raw.keys {
            if entry.id.trim().is_empty()
                || entry.id.bytes().any(|b| b.is_ascii_control())
                || !seen_ids.insert(entry.id.clone())
            {
                return Err(KernelGateError::InvalidConfig {
                    field: "cellKeyList.id",
                    reason: "key id must be non-empty and unique",
                });
            }
            // shortcut: ed25519-only, replace when the Cell key list carries ml-dsa-44 witness keys
            if entry.scheme != "ed25519" {
                return Err(KernelGateError::InvalidConfig {
                    field: "cellKeyList.scheme",
                    reason: "only `ed25519` keys are permitted",
                });
            }
            let pub_vec =
                decode_lowercase_hex(&entry.public).ok_or(KernelGateError::InvalidConfig {
                    field: "cellKeyList.public",
                    reason: "public key must be 64 lowercase hex characters",
                })?;
            let public =
                <[u8; 32]>::try_from(pub_vec).map_err(|_| KernelGateError::InvalidConfig {
                    field: "cellKeyList.public",
                    reason: "public key must be exactly 32 bytes",
                })?;
            if entry.kinds.is_empty() {
                return Err(KernelGateError::InvalidConfig {
                    field: "cellKeyList.kinds",
                    reason: "each key must declare at least one kind",
                });
            }
            let mut kinds = BTreeSet::new();
            for raw_kind in &entry.kinds {
                let kind =
                    CellKeyKind::from_name(raw_kind).ok_or(KernelGateError::InvalidConfig {
                        field: "cellKeyList.kinds",
                        reason: "unknown key kind",
                    })?;
                if !kinds.insert(kind) {
                    return Err(KernelGateError::InvalidConfig {
                        field: "cellKeyList.kinds",
                        reason: "duplicate key kind",
                    });
                }
            }
            let from_ms = parse_utc_rfc3339_ms(&entry.from, "cellKeyList.from")?;
            let until_ms = match entry.until.as_deref() {
                Some(raw_until) => {
                    let ms = parse_utc_rfc3339_ms(raw_until, "cellKeyList.until")?;
                    if ms <= from_ms {
                        return Err(KernelGateError::InvalidConfig {
                            field: "cellKeyList.until",
                            reason: "`until` must be strictly later than `from`",
                        });
                    }
                    Some(ms)
                }
                None => None,
            };
            let revoked_after_ms = match entry.revoked_after.as_deref() {
                Some(raw_revoked) => {
                    let ms = parse_utc_rfc3339_ms(raw_revoked, "cellKeyList.revokedAfter")?;
                    if ms < from_ms {
                        return Err(KernelGateError::InvalidConfig {
                            field: "cellKeyList.revokedAfter",
                            reason: "`revokedAfter` must be at or after `from`",
                        });
                    }
                    Some(ms)
                }
                None => None,
            };
            if let Some(ref role) = entry.owner_role
                && (role.is_empty()
                    || role.trim() != role
                    || role.bytes().any(|b| b.is_ascii_control()))
            {
                return Err(KernelGateError::InvalidConfig {
                    field: "cellKeyList.ownerRole",
                    reason: "`ownerRole` must be a trimmed non-empty printable string",
                });
            }
            if let Some(ref team) = entry.owner_team
                && (team.is_empty()
                    || team.trim() != team
                    || team.bytes().any(|b| b.is_ascii_control()))
            {
                return Err(KernelGateError::InvalidConfig {
                    field: "cellKeyList.ownerTeam",
                    reason: "`ownerTeam` must be a trimmed non-empty printable string",
                });
            }
            let _ = entry.hardware_backed;
            keys.push(CellKeyEntry::new_with_revocation(
                entry.id,
                public,
                kinds,
                from_ms,
                until_ms,
                revoked_after_ms,
            )?);
        }
        Ok(Self { keys })
    }

    /// Builds a single-key [`CellKeyList`] valid across `[0, +inf)` (convenient for tests).
    pub fn from_entries(keys: Vec<CellKeyEntry>) -> Result<Self, KernelGateError> {
        if keys.is_empty() || keys.len() > MAX_CELL_KEYS {
            return Err(KernelGateError::InvalidConfig {
                field: "cellKeyList",
                reason: "KeyList must contain between 1 and 64 keys",
            });
        }
        Ok(Self { keys })
    }

    /// Verifies `sig` over `message` under a key permitted for `kind` at `at_ms` (inside
    /// `[from, until)` and strictly before any `revokedAfter` KRL cutoff, `nexus_v2#279`).
    ///
    /// When `key_id` is `Some(id)`, verifies strictly under that named key; when `None`, searches
    /// all keys permitted for `kind` and valid at `at_ms` (matching `kernel-keys::KeyList::verify`).
    pub fn verify(
        &self,
        kind: CellKeyKind,
        key_id: Option<&str>,
        message: &[u8],
        sig: &[u8],
        at_ms: u64,
    ) -> Result<&str, &'static str> {
        if let Some(id) = key_id {
            let key = self.keys.iter().find(|k| k.id == id).ok_or("key-unknown")?;
            if !key.signs(kind) {
                return Err("key-kind");
            }
            if key.is_revoked_at(at_ms) {
                return Err("key-revoked");
            }
            if !key.counts_at(at_ms) {
                return Err("key-time");
            }
            if !key.verifies(message, sig) {
                return Err("signature-invalid");
            }
            return Ok(key.id.as_str());
        }

        let mut saw_kind = false;
        let mut saw_time = false;
        for key in &self.keys {
            if !key.signs(kind) {
                continue;
            }
            saw_kind = true;
            if !key.counts_at(at_ms) {
                continue;
            }
            saw_time = true;
            if key.verifies(message, sig) {
                return Ok(key.id.as_str());
            }
        }
        if !saw_kind {
            Err("key-kind")
        } else if self
            .keys
            .iter()
            .any(|k| k.signs(kind) && k.is_revoked_at(at_ms) && k.verifies(message, sig))
        {
            Err("key-revoked")
        } else if !saw_time {
            Err("key-time")
        } else {
            Err("signature-invalid")
        }
    }
}

/// Typed error returned by [`KernelGateClient`] (`REPORT.md` §3.10).
///
/// Every error fails closed in the PR Gate pipeline (Invariant 4, `W35`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelGateError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    AuthModeConflict,
    Mtls(MtlsError),
    Transport {
        detail: &'static str,
    },
    Timeout,
    /// `401` / `403` structured refusal returned by `kernel-node` (`{"refused":"..."}`).
    Refused {
        status_code: u16,
        refused: String,
    },
    /// `400` / `408` / `413` / `503` structured error returned by `kernel-node` (`{"code","class"}`).
    KernelFailure {
        status_code: u16,
        code: String,
        class: String,
    },
    /// Non-200 response whose body did not match `Refusal` or `Failure`.
    HttpStatus {
        status_code: u16,
    },
    ResponseTooLarge {
        limit_bytes: usize,
    },
    MalformedResponse {
        reason: &'static str,
    },
    /// Receipt `key` did not match `request.canonical_request_key(caller_subject)` (prevents
    /// replaying a signed receipt from change A as the answer to change B).
    ReceiptKeyMismatch,
    /// Receipt Ed25519 signature failed strict verification against the configured Cell `KeyList`.
    SignatureInvalid {
        reason: &'static str,
    },
    /// `POST /v1/publish` returned a `digest` that does not equal `sha256(canonical_bytes)` (`SPEC.md` §8.4).
    PublishDigestMismatch {
        expected: String,
        actual: String,
    },
    /// PR description contained a malformed, duplicate, unterminated, or schema-invalid
    /// `nexus-authority-genesis-v1` attestation block (`SPEC.md` §8.4, `nexus_v2#350`).
    InvalidGenesisAttestation {
        reason: &'static str,
    },
    /// PR description contained a malformed, duplicate, unterminated, or schema-invalid
    /// `nexus-partition-cosign-v1` `B3A` partition co-signature block (`SPEC.md` §8.4, `MF-7`).
    InvalidPartitionCosign {
        reason: &'static str,
    },
}

impl KernelGateError {
    /// Stable machine-readable error code for structured logs and commit statuses.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "kernel-gate-invalid-config",
            Self::AuthModeConflict => "kernel-gate-auth-conflict",
            Self::Mtls(err) => err.code(),
            Self::Transport { .. } => "kernel-gate-transport",
            Self::Timeout => "kernel-gate-timeout",
            Self::Refused { .. } => "kernel-gate-refused",
            Self::KernelFailure { .. } => "kernel-gate-failure",
            Self::HttpStatus { .. } => "kernel-gate-http-status",
            Self::ResponseTooLarge { .. } => "kernel-gate-response-too-large",
            Self::MalformedResponse { .. } => "kernel-gate-malformed-response",
            Self::ReceiptKeyMismatch => "kernel-gate-receipt-key-mismatch",
            Self::SignatureInvalid { .. } => "kernel-gate-signature-invalid",
            Self::PublishDigestMismatch { .. } => "kernel-publish-digest-mismatch",
            Self::InvalidGenesisAttestation { .. } => "gate-authority-genesis-invalid",
            Self::InvalidPartitionCosign { .. } => "b3a-partition-cosign-invalid",
        }
    }

    /// Optional sanitized wire-level kernel refusal or typed failure code (e.g.
    /// `gate-authority-behind`, `gate-authority-unpublished`, `gate-authority-invalid`,
    /// `gate-facts-moved`, `publish-denied`) surfaced in commit status descriptions (`SPEC.md` §8.4).
    #[must_use]
    pub fn wire_code(&self) -> Option<String> {
        match self {
            Self::Refused { refused, .. } if !refused.trim().is_empty() => {
                Some(sanitize_wire_snippet(refused))
            }
            Self::KernelFailure { code, .. } if !code.trim().is_empty() => {
                Some(sanitize_wire_snippet(code))
            }
            _ => None,
        }
    }

    /// Error class separating static config/4xx rejections from retryable kernel outages.
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfig { .. }
            | Self::AuthModeConflict
            | Self::ReceiptKeyMismatch
            | Self::SignatureInvalid { .. }
            | Self::PublishDigestMismatch { .. }
            | Self::InvalidGenesisAttestation { .. }
            | Self::InvalidPartitionCosign { .. } => ErrorClass::Invalid,
            Self::Refused {
                status_code,
                refused,
            } => classify_kernel_refusal(*status_code, refused),
            Self::KernelFailure {
                status_code, class, ..
            } => {
                if class == "invalid" || matches!(status_code, 400 | 413 | 422) {
                    ErrorClass::Invalid
                } else {
                    ErrorClass::Unavailable
                }
            }
            Self::Mtls(err) => err.class(),
            Self::HttpStatus {
                status_code: 400 | 401 | 403 | 413 | 422,
            } => ErrorClass::Invalid,
            Self::Transport { .. }
            | Self::Timeout
            | Self::HttpStatus { .. }
            | Self::ResponseTooLarge { .. }
            | Self::MalformedResponse { .. } => ErrorClass::Unavailable,
        }
    }
}

impl From<MtlsError> for KernelGateError {
    fn from(value: MtlsError) -> Self {
        Self::Mtls(value)
    }
}

impl From<KernelTransportError> for KernelGateError {
    fn from(err: KernelTransportError) -> Self {
        match err {
            KernelTransportError::InvalidConfig { field, reason } => {
                Self::InvalidConfig { field, reason }
            }
            KernelTransportError::AuthModeConflict => Self::AuthModeConflict,
            KernelTransportError::RequestTooLarge { .. } => Self::InvalidConfig {
                field: "requestBody",
                reason: "POST /v1/gate request body exceeds 1 MiB kernel BODY_MAX",
            },
            KernelTransportError::Mtls(e) => Self::Mtls(e),
            KernelTransportError::ConnectFailed => Self::Transport {
                detail: "connection to kernel API failed",
            },
            KernelTransportError::TlsHandshakeFailed => Self::Transport {
                detail: "TLS / SPIFFE mTLS handshake rejected",
            },
            KernelTransportError::Timeout => Self::Timeout,
            KernelTransportError::Io => Self::Transport {
                detail: "kernel transport I/O error",
            },
            KernelTransportError::ResponseTooLarge { limit_bytes } => {
                Self::ResponseTooLarge { limit_bytes }
            }
            KernelTransportError::MalformedResponse { reason } => {
                Self::MalformedResponse { reason }
            }
        }
    }
}

impl fmt::Display for KernelGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid kernel Gate client config `{field}`: {reason}")
            }
            Self::AuthModeConflict => f.write_str(
                "kernel Bearer token or non-SPIFFE CA bundle configuration is retired; kernel Gate requires TLS 1.3 SPIFFE X.509-SVID mTLS exclusively (K2)",
            ),
            Self::Mtls(err) => err.fmt(f),
            Self::Transport { detail } => {
                write!(f, "kernel Gate transport failed: {detail}")
            }
            Self::Timeout => f.write_str("kernel Gate request timed out"),
            Self::Refused {
                status_code,
                refused,
            } => write!(
                f,
                "kernel Gate refused call (HTTP {status_code}: `{refused}`)"
            ),
            Self::KernelFailure {
                status_code,
                code,
                class,
            } => write!(
                f,
                "kernel Gate returned HTTP {status_code} ({class}: `{code}`)"
            ),
            Self::HttpStatus { status_code } => {
                write!(f, "kernel Gate endpoint returned HTTP {status_code}")
            }
            Self::ResponseTooLarge { limit_bytes } => {
                write!(
                    f,
                    "kernel Gate response exceeded {limit_bytes} byte size bound"
                )
            }
            Self::MalformedResponse { reason } => {
                write!(f, "malformed kernel Gate response: {reason}")
            }
            Self::ReceiptKeyMismatch => f.write_str(
                "kernel Gate receipt `key` does not match canonical request key for caller",
            ),
            Self::SignatureInvalid { reason } => {
                write!(f, "kernel Gate receipt signature invalid: {reason}")
            }
            Self::PublishDigestMismatch { expected, actual } => {
                write!(
                    f,
                    "kernel publish response digest mismatch (expected `{expected}`, got `{actual}`)"
                )
            }
            Self::InvalidGenesisAttestation { reason } => {
                write!(f, "invalid authority genesis attestation: {reason}")
            }
            Self::InvalidPartitionCosign { reason } => {
                write!(f, "invalid B3A partition co-signature attestation: {reason}")
            }
        }
    }
}

impl core::error::Error for KernelGateError {}

/// Kernel pull-request Gate & authority blob publish client boundary (`SPEC.md` §§8.1–8.4, `K2`,
/// `K6`, `K7`, `W35`).
pub trait KernelGateClient: Send + Sync {
    /// Submits a `Gate` (`kind: "code"`) evaluation request to `POST /v1/gate`.
    fn evaluate_code_gate(
        &self,
        request: &CodeGateRequest,
    ) -> impl Future<Output = Result<CodeGateResponse, KernelGateError>> + Send;

    /// Publishes canonical `declarations.authority` JSON bytes via `POST /v1/publish` (`N58a`,
    /// single named write exception to `W35` per `SPEC.md` §8.4) and verifies
    /// `response.digest == sha256(raw_bytes)` fail-closed.
    fn publish_blob(
        &self,
        raw_bytes: &[u8],
    ) -> impl Future<Output = Result<PublishResponse, KernelGateError>> + Send;

    /// Submits a `Gate` (`kind: "authority"`) evaluation request to `POST /v1/gate` (`SPEC.md` §8.4,
    /// `nexus_v2#207`).
    fn evaluate_authority_gate(
        &self,
        request: &AuthorityGateRequest,
    ) -> impl Future<Output = Result<CodeGateResponse, KernelGateError>> + Send;
}

/// Real [`KernelGateClient`] calling live `nexus_v2` `POST /v1/gate` over the shared TLS 1.3
/// SPIFFE X.509-SVID mTLS [`HttpKernelTransport`].
///
/// Every `200` Gate response is unconditionally bound to the submitted request and caller via
/// `parsed.key == request.canonical_request_key(caller_subject)` AND strictly verified against the
/// required Cell [`CellKeyList`] (`ed25519-dalek` `verify_strict`).
#[derive(Clone)]
pub struct HttpKernelGateClient {
    transport: HttpKernelTransport,
    caller_subject: String,
    key_list: Arc<CellKeyList>,
}

/// Backward-compatible alias preserving the `WS8a` SPIFFE mTLS client name.
pub type MtlsHttpKernelGateClient = HttpKernelGateClient;

impl HttpKernelGateClient {
    /// Constructs a primary production SPIFFE X.509-SVID mTLS [`HttpKernelGateClient`] with a
    /// mandatory Cell [`CellKeyList`].
    ///
    /// Strictly requires `https://` for `kernel_base_url` (plain `http://` is never permitted,
    /// even on loopback), and binds receipt `key` verification to
    /// `mtls.expected_client_spiffe_id()`.
    pub fn new(
        kernel_base_url: &str,
        mtls: Arc<ReloadingSpiffeClientConfig>,
        key_list: Arc<CellKeyList>,
        timeout: Duration,
    ) -> Result<Self, KernelGateError> {
        Self::new_spiffe_mtls(kernel_base_url, mtls, key_list, timeout)
    }

    /// Constructs a primary production SPIFFE X.509-SVID mTLS [`HttpKernelGateClient`] with a
    /// mandatory Cell [`CellKeyList`].
    pub fn new_spiffe_mtls(
        kernel_base_url: &str,
        mtls: Arc<ReloadingSpiffeClientConfig>,
        key_list: Arc<CellKeyList>,
        timeout: Duration,
    ) -> Result<Self, KernelGateError> {
        let caller_subject = mtls.expected_client_spiffe_id().to_owned();
        validate_caller_subject(&caller_subject)?;
        let transport = HttpKernelTransport::spiffe_mtls(kernel_base_url, mtls, timeout)?
            .with_max_response_bytes(MAX_KERNEL_GATE_RESPONSE_BYTES)?;
        Ok(Self {
            transport,
            caller_subject,
            key_list,
        })
    }

    /// Wraps an already-constructed shared TLS 1.3 SPIFFE mTLS [`HttpKernelTransport`] with a
    /// mandatory Cell [`CellKeyList`], deriving `caller_subject` from the pinned controller
    /// SPIFFE ID.
    pub fn from_transport(
        transport: HttpKernelTransport,
        key_list: Arc<CellKeyList>,
    ) -> Result<Self, KernelGateError> {
        let caller_subject = transport.caller_subject().to_owned();
        validate_caller_subject(&caller_subject)?;
        let bounded = transport.with_max_response_bytes(
            MAX_KERNEL_GATE_RESPONSE_BYTES.min(MAX_KERNEL_RESPONSE_BYTES),
        )?;
        Ok(Self {
            transport: bounded,
            caller_subject,
            key_list,
        })
    }

    /// Constructs a client from a validated SPIFFE mTLS [`KernelTransportConfig`] and a mandatory
    /// Cell [`CellKeyList`].
    pub fn from_transport_config(
        config: &KernelTransportConfig,
        key_list: Arc<CellKeyList>,
    ) -> Result<Self, KernelGateError> {
        let transport = HttpKernelTransport::from_config(config)?;
        Self::from_transport(transport, key_list)
    }

    /// Returns the authenticated controller SPIFFE ID used to verify
    /// `parsed.key == canonical_request_key`.
    #[must_use]
    pub fn caller_subject(&self) -> &str {
        &self.caller_subject
    }

    /// Borrows the underlying file-reloading SPIFFE mTLS provider.
    #[must_use]
    pub fn mtls(&self) -> &ReloadingSpiffeClientConfig {
        self.transport.spiffe_mtls_loader()
    }
}

impl HttpKernelGateClient {
    async fn post_and_verify_gate(
        &self,
        body: Vec<u8>,
        expected_key: &str,
        request_time_ms: u64,
    ) -> Result<CodeGateResponse, KernelGateError> {
        let wire_req = KernelWireRequest::new(GATE_ROUTE_NAME, body)?;
        let response = self.transport.post_v1(wire_req).await?;

        if response.status != 200 {
            return Err(map_non_200_kernel_error(response.status, &response.body));
        }

        let parsed: CodeGateResponse = serde_json::from_slice(&response.body).map_err(|_| {
            KernelGateError::MalformedResponse {
                reason: "kernel Gate response body is not valid CodeGateResponse JSON",
            }
        })?;
        parsed.validate()?;

        // Bind the receipt key to this exact request + caller subject so a stored open receipt
        // for change A cannot be replayed unchanged as the answer to change B (like `open`,
        // `class`, and `results`, `parsed.key` is protected in transit by the authenticated TLS
        // 1.3 SPIFFE mTLS channel while `digest`/`sig` verify the Cell `gate` key signature).
        if parsed.key != expected_key {
            return Err(KernelGateError::ReceiptKeyMismatch);
        }

        // Unconditionally verify the Ed25519 journal record signature against the Cell KeyList.
        let _ = parsed.verify_signature(&self.key_list, request_time_ms)?;

        Ok(parsed)
    }
}

fn map_non_200_kernel_error(status: u16, body: &[u8]) -> KernelGateError {
    match parse_kernel_error_envelope(status, body) {
        KernelErrorEnvelope::Refused { refused } => KernelGateError::Refused {
            status_code: status,
            refused,
        },
        KernelErrorEnvelope::Failure { code, class } => KernelGateError::KernelFailure {
            status_code: status,
            code,
            class,
        },
        KernelErrorEnvelope::Opaque { status, .. } => KernelGateError::HttpStatus {
            status_code: status,
        },
    }
}

impl KernelGateClient for HttpKernelGateClient {
    async fn evaluate_code_gate(
        &self,
        request: &CodeGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        request.validate()?;
        let expected_key = request.canonical_request_key(&self.caller_subject)?;

        let body = serde_json::to_vec(request).map_err(|_| KernelGateError::MalformedResponse {
            reason: "failed to serialize CodeGateRequest JSON",
        })?;
        self.post_and_verify_gate(body, &expected_key, request.time)
            .await
    }

    async fn publish_blob(&self, raw_bytes: &[u8]) -> Result<PublishResponse, KernelGateError> {
        if raw_bytes.len() > MAX_CANONICAL_AUTHORITY_BYTES {
            return Err(KernelGateError::InvalidConfig {
                field: "publish.bytes",
                reason: "canonical authority JSON exceeds 786,423 byte publish ceiling (SPEC.md §8.4)",
            });
        }
        let expected_digest = sha256_prefixed_hex(raw_bytes);
        let payload = PublishRequest {
            bytes: encode_standard_base64(raw_bytes),
        };
        let body =
            serde_json::to_vec(&payload).map_err(|_| KernelGateError::MalformedResponse {
                reason: "failed to serialize PublishRequest JSON",
            })?;
        let wire_req = KernelWireRequest::new(PUBLISH_ROUTE_NAME, body)?;
        let response = self.transport.post_v1(wire_req).await?;

        if response.status != 200 {
            return Err(map_non_200_kernel_error(response.status, &response.body));
        }

        let parsed: PublishResponse = serde_json::from_slice(&response.body).map_err(|_| {
            KernelGateError::MalformedResponse {
                reason: "kernel publish response body is not valid PublishResponse JSON",
            }
        })?;
        parsed.validate()?;
        if parsed.digest != expected_digest {
            return Err(KernelGateError::PublishDigestMismatch {
                expected: expected_digest,
                actual: parsed.digest,
            });
        }
        Ok(parsed)
    }

    async fn evaluate_authority_gate(
        &self,
        request: &AuthorityGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        request.validate()?;
        let expected_key = request.canonical_request_key(&self.caller_subject)?;

        let body = serde_json::to_vec(request).map_err(|_| KernelGateError::MalformedResponse {
            reason: "failed to serialize AuthorityGateRequest JSON",
        })?;
        self.post_and_verify_gate(body, &expected_key, request.time)
            .await
    }
}

fn is_valid_sha256_prefixed(raw: &str) -> bool {
    raw.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn validate_caller_subject(raw: &str) -> Result<(), KernelGateError> {
    if raw.is_empty()
        || raw.len() > MAX_WIRE_IDENT_LEN
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(KernelGateError::InvalidConfig {
            field: "callerSubject",
            reason: "callerSubject must be 1..=256 printable non-whitespace characters",
        });
    }
    Ok(())
}

fn is_valid_segment(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_WIRE_IDENT_LEN
        && raw != "."
        && raw != ".."
        && !raw.contains('/')
        && !raw.bytes().any(|b| b.is_ascii_control())
}

fn is_valid_repository_slug(raw: &str) -> bool {
    let Some((owner, name)) = raw.split_once('/') else {
        return false;
    };
    if name.contains('/') || name.ends_with(".git") {
        return false;
    }
    let is_safe = |seg: &str| {
        !seg.is_empty()
            && seg.len() <= 128
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    is_safe(owner) && is_safe(name)
}

fn is_valid_commit_sha_hex(raw: &str) -> bool {
    (raw.len() == 40 || raw.len() == 64)
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_ed25519_sig_hex(raw: &str) -> bool {
    raw.len() == 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> &str {
    if raw.len() <= max_bytes {
        return raw;
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    &raw[..end]
}

fn parse_utc_rfc3339_ms(raw: &str, field: &'static str) -> Result<i64, KernelGateError> {
    if !raw.ends_with('Z') {
        return Err(KernelGateError::InvalidConfig {
            field,
            reason: "KeyList timestamp must end with UTC `Z`",
        });
    }
    let ts: Timestamp = raw.parse().map_err(|_| KernelGateError::InvalidConfig {
        field,
        reason: "invalid RFC 3339 UTC timestamp in KeyList",
    })?;
    Ok(ts.as_millisecond())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::mtls::SpiffeMtlsConfig;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use std::path::PathBuf;

    fn sample_response(class: u8) -> CodeGateResponse {
        CodeGateResponse {
            open: true,
            class,
            results: vec![GateRuleResult {
                rule: "ws-check".to_owned(),
                outcome: "erfuellt".to_owned(),
                message: String::new(),
            }],
            chain: "evidenz/acme".to_owned(),
            chain_seq: 1,
            key: format!("sha256:{}", "a".repeat(64)),
            digest: format!("sha256:{}", "b".repeat(64)),
            sig: "c".repeat(128),
        }
    }

    #[test]
    fn code_gate_response_validation_accepts_class_0_to_3_and_rejects_malformed() {
        for cls in 0..=3 {
            let valid = sample_response(cls);
            assert!(valid.validate().is_ok(), "class {cls} must be accepted");
            assert_eq!(valid.risk_class(), cls);
            assert_eq!(valid.reason_code(), "open");
        }

        assert!(sample_response(4).validate().is_err());

        let mut bad_digest = sample_response(2);
        bad_digest.digest = "sha256:NOT-HEX".to_owned();
        assert!(bad_digest.validate().is_err());

        let mut bad_sig = sample_response(2);
        bad_sig.sig = "C".repeat(128); // uppercase rejected
        assert!(bad_sig.validate().is_err());

        let mut zero_seq = sample_response(2);
        zero_seq.chain_seq = 0;
        assert!(zero_seq.validate().is_err());
    }

    #[test]
    fn receipt_key_list_verify_roundtrip_and_change_only_serialization() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = encode_lowercase_hex(kp.public_key().as_ref());

        // Confirm `CodeGateRequest` serializes strictly change-only without any `evidence` field.
        let req = CodeGateRequest::new(
            "acme",
            "payments",
            "betrieb/payments",
            vec!["streams/payments.yaml".to_owned()],
            CodeChangeBody {
                repository: "Acme/Declarations".to_owned(),
                pull_request: 7,
                base_sha: "a".repeat(40),
                head_sha: "b".repeat(40),
            },
            1_760_000_000_000,
        );
        let req_json = serde_json::to_value(&req).unwrap();
        assert!(!req_json.as_object().unwrap().contains_key("evidence"));

        // Sign a Gate receipt digest and verify through CellKeyList.
        let mut resp = sample_response(0);
        let d_raw = resp.digest_bytes().unwrap();
        resp.sig = encode_lowercase_hex(kp.sign(&d_raw).as_ref());

        let key_list_json = serde_json::json!({
            "keys": [{
                "id": "node-1",
                "scheme": "ed25519",
                "public": pub_hex,
                "kinds": ["gate"],
                "from": "2020-01-01T00:00:00Z",
                "until": "2030-01-01T00:00:00Z"
            }]
        });
        let key_list =
            CellKeyList::from_json_bytes(&serde_json::to_vec(&key_list_json).unwrap()).unwrap();
        let verified_id = resp.verify_signature(&key_list, 1_760_000_000_000).unwrap();
        assert_eq!(verified_id, "node-1");

        // Outside key validity window fails closed.
        assert!(resp.verify_signature(&key_list, 1_000).is_err());

        // A valid Ed25519 signature made by a `fact-block`-only key MUST be rejected for Gate
        // receipts (both when `fact-block` is the only key and when mixed with a `gate` key).
        let fb_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let fb_kp = Ed25519KeyPair::from_pkcs8(fb_pkcs8.as_ref()).unwrap();
        let fb_pub_hex = encode_lowercase_hex(fb_kp.public_key().as_ref());
        let mut fb_signed_resp = sample_response(0);
        let fb_d_raw = fb_signed_resp.digest_bytes().unwrap();
        fb_signed_resp.sig = encode_lowercase_hex(fb_kp.sign(&fb_d_raw).as_ref());

        let fb_only_json = serde_json::json!({
            "keys": [{
                "id": "fact-block-only-1",
                "scheme": "ed25519",
                "public": fb_pub_hex,
                "kinds": ["fact-block"],
                "from": "2020-01-01T00:00:00Z"
            }]
        });
        let fb_only_list =
            CellKeyList::from_json_bytes(&serde_json::to_vec(&fb_only_json).unwrap()).unwrap();
        assert_eq!(
            fb_signed_resp.verify_signature(&fb_only_list, 1_760_000_000_000),
            Err(KernelGateError::SignatureInvalid { reason: "key-kind" })
        );

        let mixed_json = serde_json::json!({
            "keys": [
                {
                    "id": "node-1",
                    "scheme": "ed25519",
                    "public": pub_hex,
                    "kinds": ["gate"],
                    "from": "2020-01-01T00:00:00Z"
                },
                {
                    "id": "fact-block-only-1",
                    "scheme": "ed25519",
                    "public": fb_pub_hex,
                    "kinds": ["fact-block"],
                    "from": "2020-01-01T00:00:00Z"
                }
            ]
        });
        let mixed_list =
            CellKeyList::from_json_bytes(&serde_json::to_vec(&mixed_json).unwrap()).unwrap();
        assert_eq!(
            fb_signed_resp.verify_signature(&mixed_list, 1_760_000_000_000),
            Err(KernelGateError::SignatureInvalid {
                reason: "signature-invalid"
            })
        );
    }

    #[test]
    fn mtls_client_refuses_plain_http_even_on_loopback() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_arr: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        let key_list = Arc::new(
            CellKeyList::from_entries(vec![
                CellKeyEntry::new(
                    "gate-1",
                    pub_arr,
                    BTreeSet::from([CellKeyKind::Gate]),
                    0,
                    None,
                )
                .unwrap(),
            ])
            .unwrap(),
        );
        let mtls = Arc::new(ReloadingSpiffeClientConfig::new_lazy(
            SpiffeMtlsConfig::new(
                PathBuf::from("svid.pem"),
                PathBuf::from("svid.key"),
                PathBuf::from("bundle.pem"),
                "spiffe://trust.example.org/workspace-controller",
                "spiffe://trust.example.org/core/kernel",
            )
            .unwrap(),
        ));
        assert!(
            MtlsHttpKernelGateClient::new(
                "http://127.0.0.1:8443",
                Arc::clone(&mtls),
                Arc::clone(&key_list),
                Duration::from_secs(5)
            )
            .is_err()
        );
        let ok = MtlsHttpKernelGateClient::new(
            "https://127.0.0.1:8443",
            mtls,
            key_list,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            ok.caller_subject(),
            "spiffe://trust.example.org/workspace-controller"
        );
    }

    #[test]
    fn key_list_rejects_all_eight_small_order_ed25519_points_and_non_canonical_signatures() {
        // Canonical encodings of the 8 small-order torsion points on Curve25519 / Ed25519
        // (matching `curve25519_dalek::constants::EIGHT_TORSION` / `VerifyingKey::is_weak`).
        const EIGHT_SMALL_ORDER_KEYS: [&str; 8] = [
            // 1. Identity (0, 1)
            "0100000000000000000000000000000000000000000000000000000000000000",
            // 2. Order 2: (0, -1)
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            // 3. Order 4 (positive)
            "0000000000000000000000000000000000000000000000000000000000000000",
            // 4. Order 4 (negative)
            "0000000000000000000000000000000000000000000000000000000000000080",
            // 5. Order 8
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            // 6. Order 8 (negated x)
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            // 7. Order 8
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            // 8. Order 8 (negated x)
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        ];

        for (idx, weak_hex) in EIGHT_SMALL_ORDER_KEYS.iter().enumerate() {
            let doc = serde_json::json!({
                "keys": [{
                    "id": format!("weak-{idx}"),
                    "scheme": "ed25519",
                    "public": weak_hex,
                    "kinds": ["gate"],
                    "from": "2020-01-01T00:00:00Z"
                }]
            });
            let res = CellKeyList::from_json_bytes(&serde_json::to_vec(&doc).unwrap());
            assert!(
                res.is_err(),
                "small-order Ed25519 public key #{idx} ({weak_hex}) MUST be rejected at key-list load time"
            );
        }

        // Verify non-canonical signature scalar S >= L is rejected by `verify_strict`, and
        // malleable R = small-order point is rejected.
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_arr: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        let entry = CellKeyEntry::new(
            "gate-strict",
            pub_arr,
            BTreeSet::from([CellKeyKind::Gate]),
            0,
            None,
        )
        .unwrap();

        let msg = [0x42_u8; 32];
        let valid_sig = kp.sign(&msg);
        assert!(entry.verifies(&msg, valid_sig.as_ref()));

        // Add Ed25519 group order L (little-endian) to S so S_bad = S + L >= L (non-canonical).
        const ED25519_L_LE: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut malleable_sig = [0u8; 64];
        malleable_sig.copy_from_slice(valid_sig.as_ref());
        let mut carry: u16 = 0;
        for i in 0..32 {
            let sum = u16::from(malleable_sig[32 + i]) + u16::from(ED25519_L_LE[i]) + carry;
            malleable_sig[32 + i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        assert!(
            !entry.verifies(&msg, &malleable_sig),
            "non-canonical Ed25519 signature S + L MUST be rejected by strict verification"
        );
    }

    #[test]
    fn repository_slug_preserves_exact_mixed_case_verbatim() {
        let slug = normalize_repository_slug("Acme-Org/Cluster.Declarations").unwrap();
        assert_eq!(slug, "Acme-Org/Cluster.Declarations");

        let from_url =
            normalize_repository_slug("https://Git.Example.Org/Acme-Org/Cluster.Declarations.git")
                .unwrap();
        assert_eq!(from_url, "Acme-Org/Cluster.Declarations");

        let body = CodeChangeBody::from_declaration_repo(
            "https://git.example.org/Acme-Org/Cluster.Declarations.git",
            7,
            "a".repeat(40),
            "b".repeat(40),
        )
        .unwrap();
        assert_eq!(body.repository, "Acme-Org/Cluster.Declarations");
    }

    #[test]
    fn reason_and_detailed_reason_prioritize_appended_kernel_system_refusal_over_bundle_cel() {
        // Real `nexus_v2#207` `kernel-shell/src/gate.rs` evaluates bundle CEL rules first (which
        // fail when `evidenz.befugnis` is absent) and appends the kernel system refusal at the end
        // of `results[]`. Both `reason_code()` and `detailed_reason()` must surface the root-cause
        // kernel refusal rather than letting `results[0]` swallow it.
        let resp = CodeGateResponse {
            open: false,
            class: 2,
            results: vec![
                GateRuleResult {
                    rule: "authority-no-escalation".to_owned(),
                    outcome: "verletzt".to_owned(),
                    message: "evidenz.befugnis missing".to_owned(),
                },
                GateRuleResult {
                    rule: "authority-approved".to_owned(),
                    outcome: "verletzt".to_owned(),
                    message: "requires merger".to_owned(),
                },
                GateRuleResult {
                    rule: "befugnis".to_owned(),
                    outcome: "verletzt".to_owned(),
                    message: "gate-authority-behind".to_owned(),
                },
            ],
            chain: "evidenz/factory-a".to_owned(),
            chain_seq: 9,
            key: format!("sha256:{}", "a".repeat(64)),
            digest: format!("sha256:{}", "b".repeat(64)),
            sig: "c".repeat(128),
        };
        assert_eq!(resp.reason_code(), "gate-authority-behind");
        assert!(
            resp.detailed_reason().contains("gate-authority-behind"),
            "detailed_reason must surface `gate-authority-behind`, got `{}`",
            resp.detailed_reason()
        );
    }

    #[test]
    fn cell_key_list_admits_rule_release_keys_but_refuses_them_for_gate_receipts() {
        let rng = SystemRandom::new();
        let gate_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let gate_kp = Ed25519KeyPair::from_pkcs8(gate_pkcs8.as_ref()).unwrap();
        let gate_pub_hex: String = gate_kp
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let rr_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let rr_kp = Ed25519KeyPair::from_pkcs8(rr_pkcs8.as_ref()).unwrap();
        let rr_pub_hex: String = rr_kp
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let raw_json = format!(
            r#"{{
              "keys": [
                {{
                  "id": "node-1",
                  "scheme": "ed25519",
                  "public": "{gate_pub_hex}",
                  "kinds": ["gate", "checkpoint", "report"],
                  "from": "2026-01-01T00:00:00Z"
                }},
                {{
                  "id": "key:regelautor/team-a-1",
                  "scheme": "ed25519",
                  "public": "{rr_pub_hex}",
                  "kinds": ["rule-release"],
                  "from": "2026-01-01T00:00:00Z",
                  "until": "2028-01-01T00:00:00Z"
                }}
              ]
            }}"#
        );

        let key_list = CellKeyList::from_json_bytes(raw_json.as_bytes())
            .expect("mixed gate + rule-release CellKeyList must load cleanly");
        assert_eq!(key_list.keys.len(), 2);
        assert!(key_list.keys[1].kinds.contains(&CellKeyKind::RuleRelease));
        assert!(!key_list.keys[1].signs(CellKeyKind::Gate));

        let now_ms: u64 = 1_780_000_000_000;
        let msg = [0x5a_u8; 32];
        let gate_sig = gate_kp.sign(&msg);
        let rr_sig = rr_kp.sign(&msg);

        assert_eq!(
            key_list
                .verify(CellKeyKind::Gate, None, &msg, gate_sig.as_ref(), now_ms)
                .unwrap(),
            "node-1"
        );
        assert_eq!(
            key_list
                .verify(
                    CellKeyKind::RuleRelease,
                    None,
                    &msg,
                    rr_sig.as_ref(),
                    now_ms
                )
                .unwrap(),
            "key:regelautor/team-a-1"
        );
        // A Gate receipt signed by a rule-release-only key MUST be refused (named and unnamed).
        assert_eq!(
            key_list.verify(
                CellKeyKind::Gate,
                Some("key:regelautor/team-a-1"),
                &msg,
                rr_sig.as_ref(),
                now_ms,
            ),
            Err("key-kind")
        );
        assert!(
            key_list
                .verify(CellKeyKind::Gate, None, &msg, rr_sig.as_ref(), now_ms)
                .is_err(),
            "rule-release-only key must never verify a Gate receipt"
        );
    }

    #[test]
    fn cell_key_list_admits_witness_kind_and_enforces_revoked_after_cutoff() {
        let rng = SystemRandom::new();
        let active_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let active_kp = Ed25519KeyPair::from_pkcs8(active_pkcs8.as_ref()).unwrap();
        let active_pub_hex: String = active_kp
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let rev_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let rev_kp = Ed25519KeyPair::from_pkcs8(rev_pkcs8.as_ref()).unwrap();
        let rev_pub_hex: String = rev_kp
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let wit_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let wit_kp = Ed25519KeyPair::from_pkcs8(wit_pkcs8.as_ref()).unwrap();
        let wit_pub_hex: String = wit_kp
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        // 2026-06-01T00:00:00Z == 1_780_272_000_000 ms
        let cutoff_ms: u64 =
            u64::try_from(parse_utc_rfc3339_ms("2026-06-01T00:00:00Z", "t").unwrap()).unwrap();
        let raw_json = format!(
            r#"{{
              "keys": [
                {{
                  "id": "node-active",
                  "scheme": "ed25519",
                  "public": "{active_pub_hex}",
                  "kinds": ["gate"],
                  "from": "2026-01-01T00:00:00Z"
                }},
                {{
                  "id": "node-revoked",
                  "scheme": "ed25519",
                  "public": "{rev_pub_hex}",
                  "kinds": ["gate", "rule-release"],
                  "from": "2026-01-01T00:00:00Z",
                  "until": "2028-01-01T00:00:00Z",
                  "revokedAfter": "2026-06-01T00:00:00Z"
                }},
                {{
                  "id": "witness-1",
                  "scheme": "ed25519",
                  "public": "{wit_pub_hex}",
                  "kinds": ["witness"],
                  "from": "2026-01-01T00:00:00Z",
                  "revokedAfter": "2026-01-01T00:00:00Z"
                }}
              ]
            }}"#
        );
        let key_list = CellKeyList::from_json_bytes(raw_json.as_bytes())
            .expect("KeyList with witness kind and revokedAfter >= from must load cleanly");
        assert!(key_list.keys[2].signs(CellKeyKind::Witness));
        assert!(!key_list.keys[2].signs(CellKeyKind::Gate));

        let msg = [0x33_u8; 32];
        let rev_sig = rev_kp.sign(&msg);
        let wit_sig = wit_kp.sign(&msg);

        // Strictly before `revokedAfter` (historical replay) -> STILL VALID.
        assert_eq!(
            key_list
                .verify(
                    CellKeyKind::Gate,
                    Some("node-revoked"),
                    &msg,
                    rev_sig.as_ref(),
                    cutoff_ms - 1,
                )
                .unwrap(),
            "node-revoked"
        );
        assert_eq!(
            key_list
                .verify(
                    CellKeyKind::Gate,
                    None,
                    &msg,
                    rev_sig.as_ref(),
                    cutoff_ms - 1,
                )
                .unwrap(),
            "node-revoked"
        );

        // At or after `revokedAfter` -> REFUSED with `key-revoked` (both named and unnamed, even
        // when another active `gate` key exists in the list).
        for at in [cutoff_ms, cutoff_ms + 1] {
            assert_eq!(
                key_list.verify(
                    CellKeyKind::Gate,
                    Some("node-revoked"),
                    &msg,
                    rev_sig.as_ref(),
                    at,
                ),
                Err("key-revoked")
            );
            assert_eq!(
                key_list.verify(CellKeyKind::Gate, None, &msg, rev_sig.as_ref(), at),
                Err("key-revoked")
            );
        }

        // `witness-1` has `revokedAfter == from` -> revoked immediately at `from` and forbidden for Gate.
        let from_ms =
            u64::try_from(parse_utc_rfc3339_ms("2026-01-01T00:00:00Z", "t").unwrap()).unwrap();
        assert_eq!(
            key_list.verify(
                CellKeyKind::Witness,
                Some("witness-1"),
                &msg,
                wit_sig.as_ref(),
                from_ms,
            ),
            Err("key-revoked")
        );
        assert_eq!(
            key_list.verify(
                CellKeyKind::Gate,
                Some("witness-1"),
                &msg,
                wit_sig.as_ref(),
                from_ms,
            ),
            Err("key-kind")
        );

        // Negative load checks: `revokedAfter < from`, `"revokedAfter": null`, `"until": null`,
        // and unknown kind `"witnes"` all fail closed.
        for bad in [
            format!(
                r#"{{"keys":[{{"id":"k1","scheme":"ed25519","public":"{active_pub_hex}","kinds":["gate"],"from":"2026-06-01T00:00:00Z","revokedAfter":"2026-05-31T23:59:59Z"}}]}}"#
            ),
            format!(
                r#"{{"keys":[{{"id":"k1","scheme":"ed25519","public":"{active_pub_hex}","kinds":["gate"],"from":"2026-06-01T00:00:00Z","revokedAfter":null}}]}}"#
            ),
            format!(
                r#"{{"keys":[{{"id":"k1","scheme":"ed25519","public":"{active_pub_hex}","kinds":["gate"],"from":"2026-06-01T00:00:00Z","until":null}}]}}"#
            ),
            format!(
                r#"{{"keys":[{{"id":"k1","scheme":"ed25519","public":"{active_pub_hex}","kinds":["witnes"],"from":"2026-06-01T00:00:00Z"}}]}}"#
            ),
        ] {
            assert!(
                CellKeyList::from_json_bytes(bad.as_bytes()).is_err(),
                "invalid KeyList must fail closed: {bad}"
            );
        }

        // Unnamed lookup must NOT claim `key-revoked` when a foreign key signed a list that only
        // contains a revoked key (matches `kernel-keys` Refusal::KeyRevoked precision).
        let revoked_only_json = format!(
            r#"{{"keys":[{{"id":"only-rev","scheme":"ed25519","public":"{rev_pub_hex}","kinds":["gate"],"from":"2026-01-01T00:00:00Z","until":"2026-05-01T00:00:00Z","revokedAfter":"2026-06-01T00:00:00Z"}}]}}"#
        );
        let revoked_only = CellKeyList::from_json_bytes(revoked_only_json.as_bytes()).unwrap();
        let foreign_sig = active_kp.sign(&msg);
        assert_ne!(
            revoked_only.verify(
                CellKeyKind::Gate,
                None,
                &msg,
                foreign_sig.as_ref(),
                cutoff_ms
            ),
            Err("key-revoked"),
            "foreign signature must not be misdiagnosed as key-revoked"
        );
        // `revokedAfter > until`: `[until, revokedAfter)` returns `key-time`, while `>= revokedAfter`
        // and `u64::MAX` return `key-revoked`.
        let until_ms =
            u64::try_from(parse_utc_rfc3339_ms("2026-05-01T00:00:00Z", "t").unwrap()).unwrap();
        assert_eq!(
            revoked_only.verify(
                CellKeyKind::Gate,
                Some("only-rev"),
                &msg,
                rev_sig.as_ref(),
                until_ms
            ),
            Err("key-time")
        );
        assert_eq!(
            revoked_only.verify(CellKeyKind::Gate, None, &msg, rev_sig.as_ref(), until_ms),
            Err("key-time")
        );
        assert_eq!(
            revoked_only.verify(
                CellKeyKind::Gate,
                Some("only-rev"),
                &msg,
                rev_sig.as_ref(),
                cutoff_ms
            ),
            Err("key-revoked")
        );
        assert_eq!(
            revoked_only.verify(CellKeyKind::Gate, None, &msg, rev_sig.as_ref(), u64::MAX),
            Err("key-revoked")
        );
        assert_eq!(
            key_list.verify(
                CellKeyKind::Gate,
                Some("node-active"),
                &msg,
                foreign_sig.as_ref(),
                u64::MAX
            ),
            Err("key-time")
        );
    }

    #[test]
    fn key_list_admits_n62c_key_authority_and_custody_metadata_fail_closed() {
        let rng = SystemRandom::new();
        let gate_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let gate_kp = Ed25519KeyPair::from_pkcs8(gate_pkcs8.as_ref()).unwrap();
        let gate_pub = encode_lowercase_hex(gate_kp.public_key().as_ref());

        let ka_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ka_kp = Ed25519KeyPair::from_pkcs8(ka_pkcs8.as_ref()).unwrap();
        let ka_pub = encode_lowercase_hex(ka_kp.public_key().as_ref());

        let gov_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let gov_kp = Ed25519KeyPair::from_pkcs8(gov_pkcs8.as_ref()).unwrap();
        let gov_pub = encode_lowercase_hex(gov_kp.public_key().as_ref());

        // `ka-sec-1` keeps `kinds: ["key-authority"]` strictly isolated per kernel `KeyIsolation`
        // (`kernel-shell/src/epoch.rs`), while `gov-rel-1` exercises the remaining N62c kinds.
        let valid_json = format!(
            r#"{{
              "keys": [
                {{
                  "id": "node-gate-1",
                  "scheme": "ed25519",
                  "public": "{gate_pub}",
                  "kinds": ["gate", "epoch"],
                  "from": "2026-01-01T00:00:00Z"
                }},
                {{
                  "id": "ka-sec-1",
                  "scheme": "ed25519",
                  "public": "{ka_pub}",
                  "kinds": ["key-authority"],
                  "from": "2026-01-01T00:00:00Z",
                  "ownerRole": "tier0-custodian",
                  "ownerTeam": "security",
                  "hardwareBacked": true
                }},
                {{
                  "id": "gov-rel-1",
                  "scheme": "ed25519",
                  "public": "{gov_pub}",
                  "kinds": ["param-release", "template-registration"],
                  "from": "2026-01-01T00:00:00Z",
                  "ownerRole": "release-custodian",
                  "ownerTeam": "platform",
                  "hardwareBacked": true
                }}
              ]
            }}"#
        );
        let list = CellKeyList::from_json_bytes(valid_json.as_bytes()).unwrap();
        assert_eq!(list.keys.len(), 3);
        assert!(list.keys[0].signs(CellKeyKind::Gate));
        assert!(list.keys[0].signs(CellKeyKind::Epoch));
        assert!(list.keys[1].signs(CellKeyKind::KeyAuthority));
        assert!(!list.keys[1].signs(CellKeyKind::Gate));
        assert!(list.keys[2].signs(CellKeyKind::ParamRelease));
        assert!(list.keys[2].signs(CellKeyKind::TemplateRegistration));
        assert!(!list.keys[2].signs(CellKeyKind::KeyAuthority));

        // KeyAuthority-only key cannot verify a Gate receipt.
        let now_ms =
            u64::try_from(parse_utc_rfc3339_ms("2026-06-01T00:00:00Z", "t").unwrap()).unwrap();
        let msg = [0x42u8; 32];
        let ka_sig = ka_kp.sign(&msg);
        assert_eq!(
            list.verify(
                CellKeyKind::Gate,
                Some("ka-sec-1"),
                &msg,
                ka_sig.as_ref(),
                now_ms
            ),
            Err("key-kind")
        );

        // Adapter `keys.json` validator accepts the identical N62c KeyList document too.
        let (adapter_keys, adapter_findings) = workspace_model::adapter::validate_adapter_keys_json(
            valid_json.as_bytes(),
            "adapters/ref/keys.json",
            workspace_model::declarations::TreeSide::Head,
        );
        assert!(
            adapter_findings.is_empty(),
            "adapter keys.json must admit N62c key-authority + custody metadata: {adapter_findings:?}"
        );
        assert_eq!(adapter_keys.unwrap().keys.len(), 3);

        // Malformed/null custody metadata and non-ed25519 scheme fail closed in BOTH validators.
        for bad in [
            format!(
                r#"{{"keys":[{{"id":"k1","scheme":"ed25519","public":"{gate_pub}","kinds":["gate"],"from":"2026-01-01T00:00:00Z","ownerTeam":null}}]}}"#
            ),
            format!(
                r#"{{"keys":[{{"id":"k1","scheme":"ed25519","public":"{gate_pub}","kinds":["gate"],"from":"2026-01-01T00:00:00Z","ownerTeam":""}}]}}"#
            ),
            format!(
                r#"{{"keys":[{{"id":"k1","scheme":"ed25519","public":"{gate_pub}","kinds":["gate"],"from":"2026-01-01T00:00:00Z","ownerRole":" leading"}}]}}"#
            ),
            format!(
                r#"{{"keys":[{{"id":"k1","scheme":"ed25519","public":"{gate_pub}","kinds":["gate"],"from":"2026-01-01T00:00:00Z","hardwareBacked":null}}]}}"#
            ),
            format!(
                r#"{{"keys":[{{"id":"k1","scheme":"ed25519","public":"{gate_pub}","kinds":["gate"],"from":"2026-01-01T00:00:00Z","hardwareBacked":"yes"}}]}}"#
            ),
            format!(
                r#"{{"keys":[{{"id":"k1","scheme":"ml-dsa-44","public":"{gate_pub}","kinds":["witness"],"from":"2026-01-01T00:00:00Z","ownerTeam":"sec"}}]}}"#
            ),
        ] {
            assert!(
                CellKeyList::from_json_bytes(bad.as_bytes()).is_err(),
                "CellKeyList must fail closed: {bad}"
            );
            let (ak, af) = workspace_model::adapter::validate_adapter_keys_json(
                bad.as_bytes(),
                "adapters/ref/keys.json",
                workspace_model::declarations::TreeSide::Head,
            );
            assert!(
                ak.is_none() && !af.is_empty(),
                "adapter keys.json must fail closed: {bad}"
            );
        }
    }
}
