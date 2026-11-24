//! Feature: WS8a
//!
//! Pull-request `Gate` (`kind: "code"`) kernel client aligned to live `nexus_v2` `POST /v1/gate`
//! (`openapi.json` pinned in `fixtures/kernel-contract/kernel-pin.json`), backed by the shared
//! [`HttpKernelTransport`] (`SpiffeMtls` primary, opt-in loopback `BearerHttp` pre-`N51a`) with
//! mandatory receipt request-key binding (`parsed.key == request.canonical_request_key(caller)`)
//! and mandatory strict Ed25519 Cell `KeyList` signature verification (`SPEC.md` §§8.1–8.3; `K2`,
//! `K6`, `K7`, `W35`).
//!
//! Request `body` identifies ONLY the change (`repository`, `pull_request`, `base_sha`, `head_sha`)
//! preserving exact repository casing so `nexus_v2#140` (`N51d`) matches its configured forge
//! allowlist and reads approvals, signatures, changed paths, and check statuses directly from Git
//! without taking claims from the request. Production `PrGatePipeline` intentionally sends zero
//! `evidence` blocks (so production Gates stay fail-closed until `#140` merges onto `nexus_v2@main`).
//!
//! shortcut: drop optional pre-`#140` `evidence` signed fact-block test helpers once `nexus_v2#140`
//! (`N51d`) merges the Git `Facts` port, and swap underlying transport framing to `nexus-client`
//! once `WS-INT-4` lands.

use core::fmt;
use core::future::Future;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use aws_lc_rs::signature::Ed25519KeyPair;
use ed25519_dalek::{Signature as DalekSignature, VerifyingKey as DalekVerifyingKey};
use k8s_openapi::jiff::Timestamp;
use serde::{Deserialize, Serialize};
use workspace_model::error::ErrorClass;

use crate::gate::mtls::{MtlsError, ReloadingSpiffeClientConfig};
use crate::kernel_transport::{
    BearerTokenSource, HttpKernelTransport, KernelErrorEnvelope, KernelTransport,
    KernelTransportConfig, KernelTransportError, KernelWireRequest, MAX_CANONICAL_INT,
    MAX_KERNEL_RESPONSE_BYTES, canonical_json_bytes, classify_kernel_refusal, decode_lowercase_hex,
    encode_lowercase_hex, parse_kernel_error_envelope,
};

/// Fixed change kind for declaration repository pull requests (`SPEC.md` §8.1).
pub const GATE_KIND_CODE: &str = "code";

/// Kernel Client API route segment for Gate evaluation (`POST /v1/gate`).
pub const GATE_ROUTE_NAME: &str = "gate";

/// Kernel Client API route path for Gate evaluation (`SPEC.md` §§8.1, 8.3).
pub const GATE_ENDPOINT_PATH: &str = "/v1/gate";

/// Domain separation prefix hashed before canonical JSON for `Kind::FactBlock` signatures
/// (exact match to `nexus_v2` `kernel-shell::gate::block_digest`).
pub const FACT_BLOCK_DOMAIN: &[u8] = b"nexus/fact-block/1\n";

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

/// Cryptographically signed interim `Kind::FactBlock` entry carried inside `POST /v1/gate`
/// `evidence.<name>` prior to `nexus_v2#140` (`N51d`).
///
/// `sig` is the 128-character lowercase hex Ed25519 signature over
/// `SHA256(b"nexus/fact-block/1\n" || canonical({"block": name, "factory": factory, "facts": facts, "key": key}))`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedFactBlock {
    pub key: String,
    pub facts: serde_json::Map<String, serde_json::Value>,
    pub sig: String,
}

/// Request payload submitted to live `nexus_v2` `POST /v1/gate` with `kind: "code"`
/// (`openapi.json` `Gate` = `Change` + `kind`).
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub evidence: BTreeMap<String, SignedFactBlock>,
}

impl CodeGateRequest {
    /// Builds a `kind: "code"` Gate request payload whose `body` identifies ONLY the change
    /// (`#140`), with empty `evidence` (omitted on the wire unless a signed fact block is attached).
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
            evidence: BTreeMap::new(),
        }
    }

    /// Attaches an interim Ed25519-signed fact block under `evidence.<block_name>` (pre-`#140`).
    ///
    /// shortcut: retire interim controller-signed evidence blocks once `nexus_v2#140` (`N51d`)
    /// reads Git facts directly from `git.apiUrl`.
    pub fn with_fact_block(
        mut self,
        block_name: impl Into<String>,
        block: SignedFactBlock,
    ) -> Result<Self, KernelGateError> {
        let name = block_name.into();
        validate_fact_block_entry(&name, &block)?;
        self.evidence.insert(name, block);
        Ok(self)
    }

    /// Signs `facts` with `signer` using `nexus/fact-block/1\n` domain separation and attaches the
    /// resulting [`SignedFactBlock`] under `evidence.<block_name>` (pre-`#140`).
    pub fn with_signed_fact_block(
        self,
        block_name: &str,
        key_id: &str,
        facts: serde_json::Map<String, serde_json::Value>,
        signer: &Ed25519KeyPair,
    ) -> Result<Self, KernelGateError> {
        let block = sign_fact_block(block_name, &self.factory, key_id, facts, signer)?;
        self.with_fact_block(block_name, block)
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
        for (block_name, block) in &self.evidence {
            validate_fact_block_entry(block_name, block)?;
        }
        Ok(())
    }

    /// Computes the exact evidence-chain request `key` (`sha256:<64-lower-hex>`) derived by
    /// `nexus_v2` `kernel-shell::gate::key_of` from the authenticated `caller` subject plus the
    /// canonicalized request fields (`body`, `caller`, `evidence`, `factory`, `kind`, `objects`,
    /// `stream`, `task`, `time`).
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
        let evidence_val =
            serde_json::to_value(&self.evidence).map_err(|_| KernelGateError::InvalidConfig {
                field: "evidence",
                reason: "failed to encode evidence map",
            })?;
        let mut map = serde_json::Map::with_capacity(9);
        map.insert("body".to_owned(), body_val);
        map.insert(
            "caller".to_owned(),
            serde_json::Value::String(caller.to_owned()),
        );
        map.insert("evidence".to_owned(), evidence_val);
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

/// Computes the exact 32-byte `block_digest` signed by Ed25519 for a `nexus_v2` `Kind::FactBlock`
/// (`kernel-shell/src/gate.rs:86-94`):
/// `SHA256(b"nexus/fact-block/1\n" || canonical({"block": block, "factory": factory, "facts": facts, "key": key}))`.
pub fn compute_fact_block_digest(
    block: &str,
    factory: &str,
    key: &str,
    facts: &serde_json::Map<String, serde_json::Value>,
) -> Result<[u8; 32], KernelGateError> {
    if block.is_empty() || block.contains('.') || block.bytes().any(|b| b.is_ascii_control()) {
        return Err(KernelGateError::InvalidConfig {
            field: "evidence.block",
            reason: "fact block name must be a non-empty single segment without `.`",
        });
    }
    if !is_valid_segment(factory) {
        return Err(KernelGateError::InvalidConfig {
            field: "factory",
            reason: "must be a non-empty single segment",
        });
    }
    if key.is_empty() || key.bytes().any(|b| b.is_ascii_control()) {
        return Err(KernelGateError::InvalidConfig {
            field: "evidence.key",
            reason: "fact block key id must be non-empty",
        });
    }

    let mut signed_obj = serde_json::Map::with_capacity(4);
    signed_obj.insert(
        "block".to_owned(),
        serde_json::Value::String(block.to_owned()),
    );
    signed_obj.insert(
        "factory".to_owned(),
        serde_json::Value::String(factory.to_owned()),
    );
    signed_obj.insert("facts".to_owned(), serde_json::Value::Object(facts.clone()));
    signed_obj.insert("key".to_owned(), serde_json::Value::String(key.to_owned()));

    let canonical = canonical_json_bytes(&serde_json::Value::Object(signed_obj)).map_err(|_| {
        KernelGateError::InvalidConfig {
            field: "evidence.facts",
            reason: "facts contain non-canonical JSON values (floats or out-of-range integers)",
        }
    })?;

    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(FACT_BLOCK_DOMAIN);
    ctx.update(&canonical);
    let finished = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(finished.as_ref());
    Ok(out)
}

/// Signs a `Kind::FactBlock` over its raw 32-byte `block_digest` using Ed25519 and encodes `sig`
/// as 128 lowercase hexadecimal characters (matching `nexus_v2` `kernel-keys`).
pub fn sign_fact_block(
    block: &str,
    factory: &str,
    key_id: &str,
    facts: serde_json::Map<String, serde_json::Value>,
    signer: &Ed25519KeyPair,
) -> Result<SignedFactBlock, KernelGateError> {
    let digest_bytes = compute_fact_block_digest(block, factory, key_id, &facts)?;
    let sig = signer.sign(&digest_bytes);
    Ok(SignedFactBlock {
        key: key_id.to_owned(),
        facts,
        sig: encode_lowercase_hex(sig.as_ref()),
    })
}

/// Strictly verifies a [`SignedFactBlock`] Ed25519 signature against a 32-byte public key,
/// rejecting weak/small-order public keys and non-canonical signatures (matching `kernel-keys`).
pub fn verify_fact_block_signature(
    block: &str,
    factory: &str,
    fact_block: &SignedFactBlock,
    public_key: &[u8; 32],
) -> Result<(), KernelGateError> {
    validate_fact_block_entry(block, fact_block)?;
    let vk = DalekVerifyingKey::from_bytes(public_key)
        .ok()
        .filter(|k| !k.is_weak())
        .ok_or(KernelGateError::SignatureInvalid {
            reason: "weak or invalid Ed25519 public key",
        })?;
    let digest_bytes =
        compute_fact_block_digest(block, factory, &fact_block.key, &fact_block.facts)?;
    let sig_bytes = decode_lowercase_hex(&fact_block.sig)
        .filter(|b| b.len() == 64)
        .ok_or(KernelGateError::SignatureInvalid {
            reason: "fact block signature must be 128 lowercase hex characters",
        })?;
    let sig =
        DalekSignature::from_slice(&sig_bytes).map_err(|_| KernelGateError::SignatureInvalid {
            reason: "fact block signature is not 64 bytes",
        })?;
    vk.verify_strict(&digest_bytes, &sig)
        .map_err(|_| KernelGateError::SignatureInvalid {
            reason: "Ed25519 fact block strict signature verification failed",
        })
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

    /// Concise, UTF-8-bounded deterministic summary reason derived from `results[]` for Git commit
    /// statuses and structured logs (bounded to `MAX_GATE_REASON_BYTES` so descriptions stay well
    /// below Forgejo's `MAX_STATUS_DESCRIPTION_BYTES`).
    #[must_use]
    pub fn reason_code(&self) -> &str {
        if let Some(violated) = self.results.iter().find(|r| r.outcome == "verletzt") {
            let raw = if !violated.message.trim().is_empty() {
                violated.message.as_str()
            } else {
                violated.rule.as_str()
            };
            return truncate_utf8_bytes(raw, MAX_GATE_REASON_BYTES);
        }
        if self.open { "open" } else { "gate_closed" }
    }
}

/// Authorized key usage kinds matching `nexus_v2` `kernel-keys::Kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CellKeyKind {
    Gate,
    FactBlock,
    Checkpoint,
    Report,
    Statement,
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
        })
    }

    /// Returns `true` iff this key is authorized for `kind`.
    #[must_use]
    pub fn signs(&self, kind: CellKeyKind) -> bool {
        self.kinds.contains(&kind)
    }

    /// Returns `true` iff this key is valid at `at_ms` (`from <= at < until`).
    #[must_use]
    pub fn counts_at(&self, at_ms: u64) -> bool {
        i64::try_from(at_ms)
            .is_ok_and(|at| self.from_ms <= at && self.until_ms.is_none_or(|until| at < until))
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

/// Validated Cell Ed25519 key list matching `nexus_v2` `kernel-keys::KeyList` (`N19a`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellKeyList {
    keys: Vec<CellKeyEntry>,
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
    #[serde(default)]
    until: Option<String>,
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
            keys.push(CellKeyEntry::new(
                entry.id, public, kinds, from_ms, until_ms,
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

    /// Verifies `sig` over `message` under a key permitted for `kind` at `at_ms`.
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
        }
    }

    /// Error class separating static config/4xx rejections from retryable kernel outages.
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfig { .. }
            | Self::AuthModeConflict
            | Self::ReceiptKeyMismatch
            | Self::SignatureInvalid { .. } => ErrorClass::Invalid,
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
            KernelTransportError::BearerTokenUnavailable { reason } => {
                Self::Transport { detail: reason }
            }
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
            Self::AuthModeConflict => {
                f.write_str("kernel Gate transport cannot combine SPIFFE mTLS and Bearer token")
            }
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
        }
    }
}

impl core::error::Error for KernelGateError {}

/// Read-only kernel pull-request Gate client boundary (`SPEC.md` §§8.1–8.3, `K2`, `K6`, `K7`).
pub trait KernelGateClient: Send + Sync {
    /// Submits a `Gate` (`kind: "code"`) evaluation request to `POST /v1/gate`.
    fn evaluate_code_gate(
        &self,
        request: &CodeGateRequest,
    ) -> impl Future<Output = Result<CodeGateResponse, KernelGateError>> + Send;
}

/// Real [`KernelGateClient`] calling live `nexus_v2` `POST /v1/gate` over the shared
/// [`HttpKernelTransport`] (`SpiffeMtls` primary; opt-in loopback `BearerHttp` pre-`N51a`).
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
    /// even on loopback, in `SpiffeMtls` mode), and binds receipt `key` verification to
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
        let transport = HttpKernelTransport::spiffe_mtls(kernel_base_url, mtls, timeout)?
            .with_max_response_bytes(MAX_KERNEL_GATE_RESPONSE_BYTES)?;
        Ok(Self {
            transport,
            caller_subject,
            key_list,
        })
    }

    /// Constructs an explicit opt-in loopback-only pre-`N51a` / live-verification
    /// [`HttpKernelGateClient`] sending `Authorization: Bearer <jwt>` over numeric loopback plain
    /// `http://127.0.0.1` / `http://[::1]`, with mandatory `caller_subject` (matching the edge JWT
    /// `sub` claim) and mandatory Cell [`CellKeyList`].
    pub fn new_bearer_http(
        kernel_base_url: &str,
        token_source: BearerTokenSource,
        caller_subject: impl Into<String>,
        key_list: Arc<CellKeyList>,
        timeout: Duration,
    ) -> Result<Self, KernelGateError> {
        let caller_subject = caller_subject.into();
        validate_caller_subject(&caller_subject)?;
        let transport = HttpKernelTransport::bearer_http(
            kernel_base_url,
            token_source,
            Some(caller_subject.clone()),
            timeout,
        )?
        .with_max_response_bytes(MAX_KERNEL_GATE_RESPONSE_BYTES)?;
        Ok(Self {
            transport,
            caller_subject,
            key_list,
        })
    }

    /// Wraps an already-constructed shared [`HttpKernelTransport`] with a mandatory Cell
    /// [`CellKeyList`]. Derives `caller_subject` from `transport.caller_subject()` (the pinned
    /// controller SPIFFE ID in `SpiffeMtls` mode, or explicit `caller_subject` in loopback
    /// `BearerHttp` mode) and fails closed if missing.
    pub fn from_transport(
        transport: HttpKernelTransport,
        key_list: Arc<CellKeyList>,
    ) -> Result<Self, KernelGateError> {
        let caller_subject = transport
            .caller_subject()
            .ok_or(KernelGateError::InvalidConfig {
                field: "callerSubject",
                reason: "callerSubject is required to bind Gate receipts to requests",
            })?
            .to_owned();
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

    /// Constructs a client from a validated [`KernelTransportConfig`] (`SpiffeMtls` primary or
    /// opt-in loopback `BearerHttp`) and a mandatory Cell [`CellKeyList`].
    pub fn from_transport_config(
        config: &KernelTransportConfig,
        key_list: Arc<CellKeyList>,
    ) -> Result<Self, KernelGateError> {
        let transport = HttpKernelTransport::from_config(config)?;
        Self::from_transport(transport, key_list)
    }

    /// Returns the authenticated caller subject used to verify `parsed.key == canonical_request_key`.
    #[must_use]
    pub fn caller_subject(&self) -> &str {
        &self.caller_subject
    }

    /// Borrows the underlying file-reloading SPIFFE mTLS provider when operating in `SpiffeMtls`
    /// mode.
    #[must_use]
    pub fn mtls(&self) -> Option<&ReloadingSpiffeClientConfig> {
        self.transport.spiffe_mtls_loader()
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
        let wire_req = KernelWireRequest::new(GATE_ROUTE_NAME, body)?;
        let response = self.transport.post_v1(wire_req).await?;

        if response.status != 200 {
            return Err(
                match parse_kernel_error_envelope(response.status, &response.body) {
                    KernelErrorEnvelope::Refused { refused } => KernelGateError::Refused {
                        status_code: response.status,
                        refused,
                    },
                    KernelErrorEnvelope::Failure { code, class } => {
                        KernelGateError::KernelFailure {
                            status_code: response.status,
                            code,
                            class,
                        }
                    }
                    KernelErrorEnvelope::Opaque { status, .. } => KernelGateError::HttpStatus {
                        status_code: status,
                    },
                },
            );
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
        let _ = parsed.verify_signature(&self.key_list, request.time)?;

        Ok(parsed)
    }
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

fn validate_fact_block_entry(
    block_name: &str,
    block: &SignedFactBlock,
) -> Result<(), KernelGateError> {
    if block_name.is_empty()
        || block_name.contains('.')
        || block_name.bytes().any(|b| b.is_ascii_control())
    {
        return Err(KernelGateError::InvalidConfig {
            field: "evidence",
            reason: "fact block name must be a non-empty single segment without `.`",
        });
    }
    if block.key.is_empty() || block.key.bytes().any(|b| b.is_ascii_control()) {
        return Err(KernelGateError::InvalidConfig {
            field: "evidence.key",
            reason: "fact block key id must be non-empty without control characters",
        });
    }
    if decode_lowercase_hex(&block.sig).is_none_or(|b| b.len() != 64) {
        return Err(KernelGateError::InvalidConfig {
            field: "evidence.sig",
            reason: "fact block signature must be 128 lowercase hex characters",
        });
    }
    let _ =
        canonical_json_bytes(&serde_json::Value::Object(block.facts.clone())).map_err(|_| {
            KernelGateError::InvalidConfig {
                field: "evidence.facts",
                reason: "fact block facts must be valid canonical JSON without floats",
            }
        })?;
    Ok(())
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
    use aws_lc_rs::signature::KeyPair;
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
    fn fact_block_digest_sign_and_receipt_key_list_verify_roundtrip() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = encode_lowercase_hex(kp.public_key().as_ref());

        let mut facts = serde_json::Map::new();
        facts.insert("ok".to_owned(), serde_json::Value::Bool(true));
        let signed = sign_fact_block("check", "acme", "ws-check-1", facts, &kp).unwrap();
        let pub_arr: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        assert!(verify_fact_block_signature("check", "acme", &signed, &pub_arr).is_ok());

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
}
