//! Kernel `K3` (`nexus_v2` `N51b` `#138`) metering client trait, wire DTOs, and shared
//! [`HttpKernelTransport`] adapter (`SPEC.md` §§8.1, 8.3 `K3`, 9, 12 `W14`/`W21`).
//!
//! Feature: WS8c
//!
//! Aligned to the merged `nexus_v2#138` (`N51b`, PR `#161`, `1f31601`) wire contract:
//! - `POST /v1/usage-append` `{factory, stream, task, key, from, to, used: {<kind>: <u64>}}`
//!   (`from < to` Unix ms, single-segment `key` `host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z`
//!   without `/`, non-empty `used`, NO `Idempotency-Key` HTTP header!)
//!   -> `200 {chain, chain_seq, key}` on both first write and idempotent replay.
//! - Errors:
//!   - `400` or `409` `{"code":"journal-key-conflict-digest","class":"invalid"}` -> [`MeteringError::IdempotencyConflict`] (drops conflicting retry so first committed value stands)
//!   - `400 {"code":"usage-kind-unknown"|"node-request-invalid","class":"invalid"}` -> [`MeteringError::KernelRejected`] (drops permanently)
//!   - `401 {"refused":"*-expired"|"*-early"}` -> [`MeteringError::KernelUnavailable`] (buffered)
//!   - Any other `401` refusal AND any `403` refusal (`usage-denied`, `stream-denied`, etc.) -> [`MeteringError::AuthConfigError`] (buffered + operator metric & `/readyz` 503 degraded; never drops an hour silently on missing kernel rights)
//!   - Every other unrecognized `400`/`409` (`node-call-unknown`, `journal-stale`, `usage-overflow`, opaque `409`, etc.), `3xx`, `404`, `408`, `413`, `429`, `5xx` -> [`MeteringError::KernelUnavailable`] (never drops a completed hour on an unknown answer)
//! - No `/v1/stream-tasks` endpoint exists in `nexus_v2#138`; task-lookup filtering is strictly
//!   optional and defaults to booking all host pod/PVC/own-pool-node usage kinds under
//!   `betrieb/<stream>`.
//!
//! shortcut: reconcile against final merged `nexus_v2#138` `openapi.json` once `N51b` lands on
//! `nexus_v2@main` and swap transport framing onto `nexus-client` in `WS-INT-4`; revisit optional
//! task-lookup filtering once the owner decides on host-vs-run usage kinds.

use core::future::Future;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use workspace_model::domain::StreamName;
use workspace_model::quantities::{is_factory_name, is_usage_kind_name};

use crate::gate::mtls::ReloadingSpiffeClientConfig;
use crate::kernel_transport::{
    BearerTokenSource, HttpKernelTransport, KernelErrorEnvelope, KernelTransport,
    KernelTransportConfig, KernelTransportError, KernelWireRequest, MAX_CANONICAL_INT,
    parse_kernel_error_envelope,
};
use crate::metering::MeteringError;
use crate::metering::buffer::{UtcHourBucket, parse_idempotency_key};

/// Kernel Client API route segment for outside-a-run usage append (`POST /v1/usage-append`).
pub const ROUTE_NAME_USAGE_APPEND: &str = "usage-append";

/// Default per-request HTTP timeout for kernel and metrics calls *(Vorschlag)*.
pub const DEFAULT_METERING_HTTP_TIMEOUT_SECS: u64 = 10;

/// Maximum permitted HTTP timeout in seconds *(Vorschlag)*.
pub const MAX_METERING_HTTP_TIMEOUT_SECS: u64 = 60;

/// Maximum accepted response body size for Prometheus queries (4 MiB *(Vorschlag)*).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted response body size for kernel `usage-append` responses (256 KiB).
pub const MAX_KERNEL_METERING_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum accepted HTTP response header block size for Prometheus queries (64 KiB *(Vorschlag)*).
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

/// Maximum length of a `chain` or `key` string accepted in `usage-append` receipts.
const MAX_RECEIPT_IDENT_LEN: usize = 256;

/// Single integer usage quantity keyed by a declared `installation.core.usageKinds.*.name`
/// (`SPEC.md` §§4.2, 9; `W7`, `W21`).
///
/// Structurally carries zero price, cost, rate, or currency fields (`W21`, `D14`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageEntry {
    pub kind: String,
    pub quantity: u64,
}

/// Kernel `K3` (`nexus_v2#138`) outside-a-run hourly usage append request
/// (`POST /v1/usage-append`).
///
/// Books host usage strictly under `betrieb/<stream>` using deterministic single-segment UTC-hour
/// key `host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z` (no `/`), non-empty millisecond window
/// `[from, to)` (`from < to`), and map `used: {<declared kind>: <u64>}`. Structurally holds zero
/// price or currency fields (`W21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageAppendRequest {
    pub factory: String,
    pub stream: StreamName,
    pub task: String,
    pub key: String,
    pub from: u64,
    pub to: u64,
    pub used: BTreeMap<String, u64>,
}

impl UsageAppendRequest {
    /// Builds and validates a canonical [`UsageAppendRequest`] for `(factory, stream, bucket)`.
    ///
    /// Automatically derives `task = "betrieb/<stream>"`,
    /// `key = "host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z"`, and half-open UTC hour window
    /// `[from, to)` in Unix milliseconds (`from = hour_start_ms`, `to = hour_end_ms = from + 3_600_000`,
    /// satisfying `from < to` per `nexus_v2#138`).
    /// Rejects empty entries, zero quantities, or duplicate usage kind names.
    pub fn new(
        factory: impl Into<String>,
        stream: StreamName,
        bucket: UtcHourBucket,
        entries: Vec<UsageEntry>,
    ) -> Result<Self, MeteringError> {
        let from_secs =
            u64::try_from(bucket.start_unix_secs()).map_err(|_| MeteringError::InvalidUtcHour {
                reason: "UTC hour bucket precedes Unix epoch",
            })?;
        let to_secs =
            u64::try_from(bucket.end_unix_secs()).map_err(|_| MeteringError::InvalidUtcHour {
                reason: "UTC hour bucket end precedes Unix epoch",
            })?;
        let from = from_secs
            .checked_mul(1_000)
            .ok_or(MeteringError::InvalidUtcHour {
                reason: "UTC hour start millisecond overflow",
            })?;
        let to = to_secs
            .checked_mul(1_000)
            .ok_or(MeteringError::InvalidUtcHour {
                reason: "UTC hour end millisecond overflow",
            })?;

        let mut used = BTreeMap::new();
        for entry in entries {
            if entry.quantity == 0 {
                return Err(MeteringError::InvalidRequest {
                    field: "used",
                    reason: "every submitted usage entry must have quantity > 0",
                });
            }
            if used.insert(entry.kind, entry.quantity).is_some() {
                return Err(MeteringError::InvalidRequest {
                    field: "used",
                    reason: "duplicate usage kind within a single usage-append request",
                });
            }
        }

        let factory = factory.into();
        let key = bucket.try_idempotency_key(&factory, &stream).map_err(|_| {
            MeteringError::InvalidRequest {
                field: "factory",
                reason: "must be a valid lowercase RFC 1123 DNS label (1..=30 characters, no `.`)",
            }
        })?;
        let req = Self {
            key,
            factory,
            task: stream.standing_task(),
            stream,
            from,
            to,
            used,
        };
        req.validate()?;
        Ok(req)
    }

    /// Deterministic single-segment idempotency key
    /// `host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z` (no `/`, per `nexus_v2#138`).
    #[must_use]
    pub fn idempotency_key(&self) -> &str {
        &self.key
    }

    /// Number of usage kind entries included in this request.
    #[must_use]
    pub fn entries_len(&self) -> usize {
        self.used.len()
    }

    /// Validates every `nexus_v2#138` contract invariant before sending over the wire (`W14`, `W21`):
    /// - `factory` is a valid non-empty Factory DNS label (`1..=30` chars),
    /// - `stream` is a valid Stream name (`1..=35` RFC 1035 label),
    /// - `task` equals exact `betrieb/<stream>`,
    /// - `key` parses as canonical single-segment `host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z`
    ///   matching `factory` and `stream` (free of `/`, `{`, `}`, `@`, `%`),
    /// - `from < to <= MAX_CANONICAL_INT` and matches `[bucket.start_ms, bucket.end_ms]`,
    /// - `used` is non-empty, contains only valid declared usage kind names, and every quantity
    ///   is in `1..=MAX_CANONICAL_INT`.
    pub fn validate(&self) -> Result<(), MeteringError> {
        if self.factory.contains('.') || !is_factory_name(&self.factory) {
            return Err(MeteringError::InvalidRequest {
                field: "factory",
                reason: "must be a valid lowercase RFC 1123 DNS label (1..=30 characters, no `.`)",
            });
        }
        if self.stream.as_str().contains('.') || StreamName::parse(self.stream.as_str()).is_err() {
            return Err(MeteringError::InvalidRequest {
                field: "stream",
                reason: "must be a valid RFC 1035 Stream name (1..=35 characters, no `.`)",
            });
        }
        let expected_task = self.stream.standing_task();
        if self.task != expected_task {
            return Err(MeteringError::InvalidRequest {
                field: "task",
                reason: "must equal `betrieb/<stream>`",
            });
        }
        let (key_factory, key_stream, key_bucket) =
            parse_idempotency_key(&self.key).map_err(|_| MeteringError::InvalidRequest {
                field: "key",
                reason: "must use deterministic single-segment format `host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z`",
            })?;
        if key_factory != self.factory {
            return Err(MeteringError::InvalidRequest {
                field: "key",
                reason: "key factory segment does not match request factory",
            });
        }
        if key_stream != self.stream {
            return Err(MeteringError::InvalidRequest {
                field: "key",
                reason: "key stream segment does not match request stream",
            });
        }
        if self.from >= self.to || self.to > MAX_CANONICAL_INT {
            return Err(MeteringError::InvalidRequest {
                field: "from",
                reason: "must satisfy `from < to <= 2^53 - 1` (non-empty Unix millisecond period)",
            });
        }
        let expected_from = u64::try_from(key_bucket.start_unix_secs())
            .ok()
            .and_then(|s| s.checked_mul(1_000));
        let expected_to = u64::try_from(key_bucket.end_unix_secs())
            .ok()
            .and_then(|s| s.checked_mul(1_000));
        if expected_from != Some(self.from) || expected_to != Some(self.to) {
            return Err(MeteringError::InvalidRequest {
                field: "from",
                reason: "`from`/`to` milliseconds must match the UTC hour named in `key`",
            });
        }
        if self.used.is_empty() {
            return Err(MeteringError::InvalidRequest {
                field: "used",
                reason: "must contain at least one positive usage kind",
            });
        }
        for (kind, &quantity) in &self.used {
            if !is_usage_kind_name(kind) {
                return Err(MeteringError::InvalidRequest {
                    field: "used",
                    reason: "usage kind name must match `^[a-z][a-z0-9._-]{0,63}$`",
                });
            }
            if quantity == 0 || quantity > MAX_CANONICAL_INT {
                return Err(MeteringError::InvalidRequest {
                    field: "used",
                    reason: "every usage quantity must be within 1..=2^53-1",
                });
            }
        }
        Ok(())
    }
}

/// Journal receipt returned by `nexus_v2#138` `POST /v1/usage-append` (`200 {chain, chain_seq, key}`)
/// on both initial write and idempotent replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageAppendReceipt {
    pub chain: String,
    pub chain_seq: u64,
    pub key: String,
}

impl UsageAppendReceipt {
    /// Validates receipt fields against the submitted request key (accepting either `<key>` or
    /// `<key>/verbrauch.ausserhalb` per `nexus_v2#138`).
    pub fn validate_for_request(&self, expected_key: &str) -> Result<(), MeteringError> {
        if self.chain.trim().is_empty()
            || self.chain.len() > MAX_RECEIPT_IDENT_LEN
            || self.chain.bytes().any(|b| b.is_ascii_control())
        {
            return Err(MeteringError::KernelInvalidResponse {
                operation: "usage_append",
                reason: "response `chain` is empty or invalid",
            });
        }
        if self.chain_seq == 0 || self.chain_seq > MAX_CANONICAL_INT {
            return Err(MeteringError::KernelInvalidResponse {
                operation: "usage_append",
                reason: "response `chain_seq` must be within 1..=2^53-1",
            });
        }
        let record_key = format!("{expected_key}/verbrauch.ausserhalb");
        if self.key != expected_key && self.key != record_key {
            return Err(MeteringError::KernelInvalidResponse {
                operation: "usage_append",
                reason: "response `key` does not match submitted usage-append key",
            });
        }
        Ok(())
    }
}

/// Converged outcome of a kernel `K3` `usage-append` call (`SPEC.md` §§8.3, 9; `nexus_v2#138`).
///
/// `nexus_v2#138` returns the exact same `200 {chain, chain_seq, key}` receipt on both initial
/// append and idempotent replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsageAppendOutcome {
    /// Recorded or idempotently replayed on the Task's reservation chain (`200 {chain, chain_seq, key}`).
    Recorded(UsageAppendReceipt),
}

impl UsageAppendOutcome {
    /// Stable lowercase label for structured logs and span attributes.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Recorded(_) => "recorded",
        }
    }

    /// Borrows the underlying journal receipt.
    #[must_use]
    pub const fn receipt(&self) -> &UsageAppendReceipt {
        match self {
            Self::Recorded(r) => r,
        }
    }
}

/// Abstract kernel `K3` (`N51b` `#138`) metering boundary (`SPEC.md` §§8.1, 8.3, 9).
pub trait KernelMeteringClient: Send + Sync {
    /// Optional task-lookup hook returning verified application Task IDs for `(factory, stream, bucket)`.
    ///
    /// Defaults to `Ok(None)` because `nexus_v2#138` provides no `/v1/stream-tasks` endpoint:
    /// when `None`, all host pod/PVC/own-pool-node usage kinds are booked under `betrieb/<stream>`.
    ///
    /// shortcut: default to booking all host pod/PVC/node usage kinds under `betrieb/<stream>`
    /// without calling `/v1/stream-tasks` until the owner decides on host-vs-run usage kind
    /// separation (2026-11-24 kernel coordinator note on `#138`).
    fn optional_stream_tasks(
        &self,
        _factory: &str,
        _stream: &StreamName,
        _bucket: UtcHourBucket,
    ) -> impl Future<Output = Result<Option<BTreeSet<String>>, MeteringError>> + Send {
        async { Ok(None) }
    }

    /// Appends an hourly outside-a-run host usage batch under `betrieb/<stream>` via K3
    /// `POST /v1/usage-append` (`SPEC.md` §§8.1, 8.3, 9, `D18`, `nexus_v2#138`).
    fn usage_append(
        &self,
        request: &UsageAppendRequest,
    ) -> impl Future<Output = Result<UsageAppendOutcome, MeteringError>> + Send;
}

/// Kernel `K3` (`nexus_v2#138`) Client API adapter backed by the shared [`HttpKernelTransport`]
/// (`SpiffeMtls` primary, opt-in `BearerHttp` pre-`N51a`).
///
/// Never calls a nonexistent `/v1/stream-tasks` endpoint and never sends a custom
/// `Idempotency-Key` HTTP header (`key` is carried strictly inside the JSON body per `#138`).
///
/// shortcut: align against final merged `nexus_v2#138` `openapi.json` once `N51b` merges onto
/// `nexus_v2@main` and swap transport framing onto `nexus-client` in `WS-INT-4`.
#[derive(Clone)]
pub struct HttpKernelMeteringClient {
    transport: HttpKernelTransport,
}

impl HttpKernelMeteringClient {
    /// Constructs a primary production SPIFFE X.509-SVID mTLS [`HttpKernelMeteringClient`]
    /// (`K2`, strictly requiring `https://` and zero `Authorization` header).
    pub fn new_spiffe_mtls(
        base_url: &str,
        mtls: Arc<ReloadingSpiffeClientConfig>,
        timeout: Duration,
    ) -> Result<Self, MeteringError> {
        validate_http_timeout(timeout)?;
        let transport = HttpKernelTransport::spiffe_mtls(base_url, mtls, timeout)
            .map_err(map_config_transport_err)?
            .with_max_response_bytes(MAX_KERNEL_METERING_RESPONSE_BYTES)
            .map_err(map_config_transport_err)?;
        Ok(Self { transport })
    }

    /// Constructs an explicit opt-in loopback-only pre-`N51a` / test [`HttpKernelMeteringClient`]
    /// sending `Authorization: Bearer <jwt>` over numeric loopback `http://127.0.0.1` / `http://[::1]`.
    pub fn new_bearer_http(
        base_url: &str,
        token_source: BearerTokenSource,
        timeout: Duration,
    ) -> Result<Self, MeteringError> {
        validate_http_timeout(timeout)?;
        let transport = HttpKernelTransport::bearer_http(base_url, token_source, None, timeout)
            .map_err(map_config_transport_err)?
            .with_max_response_bytes(MAX_KERNEL_METERING_RESPONSE_BYTES)
            .map_err(map_config_transport_err)?;
        Ok(Self { transport })
    }

    /// Wraps a shared [`HttpKernelTransport`] (e.g. shared across `WS8a`, `WS8b`, and `WS8c`).
    pub fn from_transport(transport: HttpKernelTransport) -> Result<Self, MeteringError> {
        let bounded = transport
            .with_max_response_bytes(MAX_KERNEL_METERING_RESPONSE_BYTES)
            .map_err(map_config_transport_err)?;
        Ok(Self { transport: bounded })
    }

    /// Constructs a client from a validated [`KernelTransportConfig`].
    pub fn from_transport_config(config: &KernelTransportConfig) -> Result<Self, MeteringError> {
        let transport = HttpKernelTransport::from_config(config)
            .map_err(map_config_transport_err)?
            .with_max_response_bytes(MAX_KERNEL_METERING_RESPONSE_BYTES)
            .map_err(map_config_transport_err)?;
        Ok(Self { transport })
    }

    /// Returns the validated base URL string without credentials.
    #[must_use]
    pub fn base_url(&self) -> String {
        self.transport.base_url()
    }
}

impl KernelMeteringClient for HttpKernelMeteringClient {
    async fn usage_append(
        &self,
        request: &UsageAppendRequest,
    ) -> Result<UsageAppendOutcome, MeteringError> {
        request.validate()?;

        let body = serde_json::to_vec(request).map_err(|_| MeteringError::InvalidRequest {
            field: "usage_append",
            reason: "failed to serialize usage-append request body",
        })?;
        let wire_req = KernelWireRequest::new(ROUTE_NAME_USAGE_APPEND, body)
            .map_err(map_runtime_transport_err)?;
        let resp = self
            .transport
            .post_v1(wire_req)
            .await
            .map_err(map_runtime_transport_err)?;

        if resp.status == 200 {
            let receipt: UsageAppendReceipt = serde_json::from_slice(&resp.body).map_err(|_| {
                MeteringError::KernelInvalidResponse {
                    operation: "usage_append",
                    reason: "200 usage-append response must be `{chain, chain_seq, key}` JSON",
                }
            })?;
            receipt.validate_for_request(&request.key)?;
            return Ok(UsageAppendOutcome::Recorded(receipt));
        }

        Err(classify_usage_append_error(
            resp.status,
            &resp.body,
            &request.key,
        ))
    }
}

/// Returns `true` when an HTTP 401 refusal code reflects transient clock skew or credential
/// rotation (`*-expired` / `*-early`) rather than a persistent credential configuration mismatch.
fn is_transient_auth_refusal(refused: &str) -> bool {
    refused.ends_with("-expired") || refused.ends_with("-early")
}

fn classify_usage_append_error(status: u16, body: &[u8], request_key: &str) -> MeteringError {
    match parse_kernel_error_envelope(status, body) {
        KernelErrorEnvelope::Failure { code, .. } => {
            if matches!(status, 400 | 409) && code == "journal-key-conflict-digest" {
                return MeteringError::IdempotencyConflict {
                    idempotency_key: request_key.to_owned(),
                    detail: code,
                };
            }
            // Drop the hour ONLY on explicit payload contract rejections (`usage-kind-unknown`,
            // `node-request-invalid`). Keep every other 400/409 (including `node-call-unknown`
            // before `#138` merges, `journal-stale`, `usage-overflow`) and all 408/413/503
            // responses buffered!
            if status == 400
                && matches!(code.as_str(), "usage-kind-unknown" | "node-request-invalid")
            {
                return MeteringError::KernelRejected {
                    operation: "usage_append",
                    status_code: status,
                    reason: code,
                };
            }
            MeteringError::KernelUnavailable {
                operation: "usage_append",
                status_code: Some(status),
            }
        }
        KernelErrorEnvelope::Refused { refused } => {
            // Every HTTP 401 and 403 refusal keeps the completed UTC hour buffered so billing
            // data is never dropped silently on misconfigured credentials or missing kernel rights
            // (`usage-denied`, `stream-denied`, etc.). Only transient `401 *-expired`/`*-early`
            // rotation codes stay `KernelUnavailable`; every other `401` and ALL `403` refusals
            // surface an operator-visible `AuthConfigError` (Prometheus metric + `/readyz` 503).
            if status == 401 && is_transient_auth_refusal(&refused) {
                MeteringError::KernelUnavailable {
                    operation: "usage_append",
                    status_code: Some(status),
                }
            } else {
                MeteringError::AuthConfigError {
                    operation: "usage_append",
                    status_code: status,
                    refused,
                }
            }
        }
        KernelErrorEnvelope::Opaque { status, snippet } => {
            if matches!(status, 401 | 403) {
                return MeteringError::AuthConfigError {
                    operation: "usage_append",
                    status_code: status,
                    refused: if snippet.is_empty() {
                        if status == 401 {
                            "http-401-opaque".to_owned()
                        } else {
                            "http-403-opaque".to_owned()
                        }
                    } else {
                        snippet
                    },
                };
            }
            // Never drop a completed UTC hour on an unrecognized answer (3xx redirects such as 307,
            // proxy 404, 408, opaque 409, 413, 429, 5xx, or opaque 400): keep buffered for retry.
            MeteringError::KernelUnavailable {
                operation: "usage_append",
                status_code: Some(status),
            }
        }
    }
}

pub(crate) fn map_config_transport_err(err: KernelTransportError) -> MeteringError {
    match err {
        KernelTransportError::InvalidConfig { field, reason } => {
            MeteringError::InvalidConfig { field, reason }
        }
        KernelTransportError::AuthModeConflict => MeteringError::InvalidConfig {
            field: "kernelAuth",
            reason: "cannot combine SPIFFE mTLS and Bearer token (K2 XOR)",
        },
        KernelTransportError::Mtls(_) => MeteringError::InvalidConfig {
            field: "spiffeMtls",
            reason: "invalid SPIFFE mTLS configuration",
        },
        _ => MeteringError::InvalidConfig {
            field: "kernelTransport",
            reason: "invalid kernel transport configuration",
        },
    }
}

fn map_runtime_transport_err(err: KernelTransportError) -> MeteringError {
    match err {
        KernelTransportError::InvalidConfig { field, reason } => {
            MeteringError::InvalidConfig { field, reason }
        }
        KernelTransportError::AuthModeConflict => MeteringError::InvalidConfig {
            field: "kernelAuth",
            reason: "cannot combine SPIFFE mTLS and Bearer token (K2 XOR)",
        },
        KernelTransportError::RequestTooLarge { .. } => MeteringError::InvalidRequest {
            field: "usage_append",
            reason: "usage-append request body exceeds 1 MiB kernel BODY_MAX",
        },
        KernelTransportError::ResponseTooLarge { .. }
        | KernelTransportError::MalformedResponse { .. }
        | KernelTransportError::Mtls(_)
        | KernelTransportError::BearerTokenUnavailable { .. }
        | KernelTransportError::ConnectFailed
        | KernelTransportError::TlsHandshakeFailed
        | KernelTransportError::Timeout
        | KernelTransportError::Io => MeteringError::KernelUnavailable {
            operation: "usage_append",
            status_code: None,
        },
    }
}

pub(crate) fn validate_http_timeout(timeout: Duration) -> Result<(), MeteringError> {
    if timeout.is_zero() || timeout > Duration::from_secs(MAX_METERING_HTTP_TIMEOUT_SECS) {
        return Err(MeteringError::InvalidConfig {
            field: "httpTimeout",
            reason: "must be greater than 0 and at most 60 seconds",
        });
    }
    Ok(())
}

/// Minimal hardened HTTP/1.1 + HTTPS (TLS via `rustls` + `aws-lc-rs`) client retained strictly for
/// `PrometheusKubeMetricsSource` (`GET /api/v1/query`). Kernel calls use `crate::kernel_transport`.
pub(crate) mod http1 {
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::ClientConfig;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use crate::gate::mtls::{Http1Error, http1_roundtrip_tls};
    use crate::metering::MeteringError;
    use crate::metering::client::{MAX_HTTP_HEADER_BYTES, MAX_HTTP_RESPONSE_BYTES};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct ParsedHttpEndpoint {
        is_https: bool,
        host: String,
        base_path: String,
        host_header: String,
        connect_addr: String,
    }

    impl ParsedHttpEndpoint {
        /// Parses a strict `http://host[:port][/path]` or `https://host[:port][/path]` Prometheus
        /// endpoint.
        ///
        /// Refuses non-HTTP schemes with [`MeteringError::UnsupportedTransport`] and refuses
        /// embedded userinfo credentials, query strings, fragments, and control characters.
        pub(crate) fn parse_base_url(
            raw: &str,
            field: &'static str,
        ) -> Result<Self, MeteringError> {
            if raw.is_empty()
                || raw.len() > 2048
                || raw.bytes().any(|b| b.is_ascii_control() || b == b' ')
            {
                return Err(MeteringError::InvalidConfig {
                    field,
                    reason: "URL must be non-empty, <= 2048 bytes, and free of whitespace or control chars",
                });
            }
            let (is_https, default_port, rest) = if let Some(r) = raw.strip_prefix("https://") {
                (true, 443_u16, r)
            } else if let Some(r) = raw.strip_prefix("http://") {
                (false, 80_u16, r)
            } else if let Some((scheme, _)) = raw.split_once("://") {
                let unsupported = match scheme {
                    "grpc" => "grpc",
                    "grpcs" => "grpcs",
                    "ws" => "ws",
                    "wss" => "wss",
                    "ftp" => "ftp",
                    "file" => "file",
                    _ => "non-http",
                };
                return Err(MeteringError::UnsupportedTransport {
                    field,
                    scheme: unsupported,
                    reason: "Prometheus HTTP/HTTPS adapter requires http:// or https://",
                });
            } else {
                return Err(MeteringError::InvalidConfig {
                    field,
                    reason: "URL must start with http:// or https://",
                });
            };
            if rest.contains('?') || rest.contains('#') {
                return Err(MeteringError::InvalidConfig {
                    field,
                    reason: "base endpoint URL must not include query string or fragment",
                });
            }
            let (authority, raw_path) = match rest.split_once('/') {
                Some((auth, path)) => (auth, format!("/{}", path.trim_end_matches('/'))),
                None => (rest, String::new()),
            };
            if authority.is_empty() || authority.contains('@') {
                return Err(MeteringError::InvalidConfig {
                    field,
                    reason: "URL authority must be non-empty and contain no embedded userinfo credentials",
                });
            }

            let (host, host_header, connect_addr) =
                if let Some(after_open) = authority.strip_prefix('[') {
                    let Some((ipv6_host, after_close)) = after_open.split_once(']') else {
                        return Err(MeteringError::InvalidConfig {
                            field,
                            reason: "unclosed IPv6 bracket in URL authority",
                        });
                    };
                    if ipv6_host.is_empty()
                        || !ipv6_host
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
                    {
                        return Err(MeteringError::InvalidConfig {
                            field,
                            reason: "invalid IPv6 literal in URL authority",
                        });
                    }
                    let port = parse_optional_port(after_close, default_port, field)?;
                    let hdr = if port == default_port {
                        format!("[{ipv6_host}]")
                    } else {
                        format!("[{ipv6_host}]:{port}")
                    };
                    (ipv6_host.to_owned(), hdr, format!("[{ipv6_host}]:{port}"))
                } else {
                    let (h, port_suffix) = match authority.split_once(':') {
                        Some((h, p)) => (h, Some(p)),
                        None => (authority, None),
                    };
                    if h.is_empty()
                        || !h
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                    {
                        return Err(MeteringError::InvalidConfig {
                            field,
                            reason: "invalid host in URL authority",
                        });
                    }
                    let port = match port_suffix {
                        Some(p) => parse_port_digits(p, field)?,
                        None => default_port,
                    };
                    let hdr = if port == default_port {
                        h.to_owned()
                    } else {
                        format!("{h}:{port}")
                    };
                    (h.to_owned(), hdr, format!("{h}:{port}"))
                };

            if is_https && ServerName::try_from(host.clone()).is_err() {
                return Err(MeteringError::InvalidConfig {
                    field,
                    reason: "host is not a valid TLS ServerName",
                });
            }

            let base_path = if raw_path == "/" {
                String::new()
            } else {
                raw_path
            };

            Ok(Self {
                is_https,
                host,
                base_path,
                host_header,
                connect_addr,
            })
        }

        #[must_use]
        pub(crate) const fn is_https(&self) -> bool {
            self.is_https
        }

        #[must_use]
        pub(crate) fn base_path(&self) -> &str {
            if self.base_path.is_empty() {
                "/"
            } else {
                &self.base_path
            }
        }

        #[cfg(test)]
        #[must_use]
        pub(crate) fn connect_addr(&self) -> &str {
            &self.connect_addr
        }
    }

    fn parse_optional_port(
        after_close: &str,
        default_port: u16,
        field: &'static str,
    ) -> Result<u16, MeteringError> {
        if after_close.is_empty() {
            return Ok(default_port);
        }
        let Some(p) = after_close.strip_prefix(':') else {
            return Err(MeteringError::InvalidConfig {
                field,
                reason: "unexpected characters after IPv6 host",
            });
        };
        parse_port_digits(p, field)
    }

    fn parse_port_digits(p: &str, field: &'static str) -> Result<u16, MeteringError> {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(MeteringError::InvalidConfig {
                field,
                reason: "invalid TCP port in URL",
            });
        }
        let port = p.parse::<u16>().map_err(|_| MeteringError::InvalidConfig {
            field,
            reason: "TCP port out of range 1..=65535",
        })?;
        if port == 0 {
            return Err(MeteringError::InvalidConfig {
                field,
                reason: "TCP port must be between 1 and 65535",
            });
        }
        Ok(port)
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct HttpResponse {
        pub(crate) status: u16,
        pub(crate) body: Vec<u8>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum HttpTransportError {
        Timeout,
        Connect,
        Tls,
        Io,
        InvalidHeaderValue,
        MalformedResponse,
        ResponseTooLarge,
    }

    /// Sends one HTTP/1.1 request over TCP or TLS (`rustls` + `aws-lc-rs`) with
    /// `Connection: close` and bounded timeout/memory.
    pub(crate) async fn send_request(
        endpoint: &ParsedHttpEndpoint,
        method: &str,
        request_target: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        timeout: Duration,
        tls_config: Option<&Arc<ClientConfig>>,
    ) -> Result<HttpResponse, HttpTransportError> {
        if request_target.is_empty()
            || !request_target.starts_with('/')
            || request_target
                .bytes()
                .any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err(HttpTransportError::InvalidHeaderValue);
        }
        for &(name, value) in headers {
            if name.is_empty()
                || name.bytes().any(|b| b.is_ascii_control() || b == b':')
                || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                return Err(HttpTransportError::InvalidHeaderValue);
            }
        }

        let mut wire = Vec::with_capacity(256 + body.len());
        wire.extend_from_slice(method.as_bytes());
        wire.push(b' ');
        wire.extend_from_slice(request_target.as_bytes());
        wire.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        wire.extend_from_slice(endpoint.host_header.as_bytes());
        wire.extend_from_slice(b"\r\nConnection: close\r\n");
        if !body.is_empty() || method == "POST" {
            wire.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        for &(name, value) in headers {
            wire.extend_from_slice(name.as_bytes());
            wire.extend_from_slice(b": ");
            wire.extend_from_slice(value.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(body);

        if endpoint.is_https {
            let Some(tls) = tls_config else {
                return Err(HttpTransportError::Tls);
            };
            let server_name =
                ServerName::try_from(endpoint.host.clone()).map_err(|_| HttpTransportError::Tls)?;
            let resp = http1_roundtrip_tls(
                &endpoint.connect_addr,
                Arc::clone(tls),
                server_name,
                &wire,
                timeout,
                MAX_HTTP_RESPONSE_BYTES,
            )
            .await
            .map_err(|err| match err {
                Http1Error::Timeout => HttpTransportError::Timeout,
                Http1Error::ConnectFailed => HttpTransportError::Connect,
                Http1Error::TlsHandshakeFailed => HttpTransportError::Tls,
                Http1Error::Io => HttpTransportError::Io,
                Http1Error::MalformedResponse(_) => HttpTransportError::MalformedResponse,
                Http1Error::ResponseTooLarge { .. } => HttpTransportError::ResponseTooLarge,
            })?;
            return Ok(HttpResponse {
                status: resp.status_code,
                body: resp.body,
            });
        }

        let result = tokio::time::timeout(timeout, async {
            let mut stream = TcpStream::connect(&endpoint.connect_addr)
                .await
                .map_err(|_| HttpTransportError::Connect)?;
            stream
                .write_all(&wire)
                .await
                .map_err(|_| HttpTransportError::Io)?;
            stream.flush().await.map_err(|_| HttpTransportError::Io)?;

            read_and_parse_http_response(&mut stream).await
        })
        .await;

        match result {
            Ok(inner) => inner,
            Err(_) => Err(HttpTransportError::Timeout),
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum BodyFraming {
        NoBody,
        ContentLength(usize),
        Chunked,
        UntilEof,
    }

    async fn read_and_parse_http_response(
        stream: &mut TcpStream,
    ) -> Result<HttpResponse, HttpTransportError> {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0_u8; 8192];

        let header_end = loop {
            if let Some(pos) = find_crlf_crlf(&buf) {
                if pos > MAX_HTTP_HEADER_BYTES {
                    return Err(HttpTransportError::ResponseTooLarge);
                }
                break pos;
            }
            if buf.len() > MAX_HTTP_HEADER_BYTES + 4 {
                return Err(HttpTransportError::ResponseTooLarge);
            }
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|_| HttpTransportError::Io)?;
            if n == 0 {
                return Err(HttpTransportError::MalformedResponse);
            }
            buf.extend_from_slice(&chunk[..n]);
        };

        let (status, framing) = parse_response_headers(&buf[..header_end])?;
        let body_start = header_end + 4;

        match framing {
            BodyFraming::NoBody => Ok(HttpResponse {
                status,
                body: Vec::new(),
            }),
            BodyFraming::ContentLength(len) => {
                if len > MAX_HTTP_RESPONSE_BYTES {
                    return Err(HttpTransportError::ResponseTooLarge);
                }
                let target_total = body_start
                    .checked_add(len)
                    .ok_or(HttpTransportError::ResponseTooLarge)?;
                while buf.len() < target_total {
                    let n = stream
                        .read(&mut chunk)
                        .await
                        .map_err(|_| HttpTransportError::Io)?;
                    if n == 0 {
                        return Err(HttpTransportError::MalformedResponse);
                    }
                    let remaining_cap = target_total.saturating_sub(buf.len());
                    buf.extend_from_slice(&chunk[..n.min(remaining_cap)]);
                }
                Ok(HttpResponse {
                    status,
                    body: buf[body_start..target_total].to_vec(),
                })
            }
            BodyFraming::Chunked => {
                let cap = body_start + MAX_HTTP_RESPONSE_BYTES + 65_536;
                loop {
                    match try_decode_chunked_body(&buf[body_start..])? {
                        ChunkDecode::Complete(decoded) => {
                            return Ok(HttpResponse {
                                status,
                                body: decoded,
                            });
                        }
                        ChunkDecode::Incomplete => {
                            if buf.len() >= cap {
                                return Err(HttpTransportError::ResponseTooLarge);
                            }
                            let n = stream
                                .read(&mut chunk)
                                .await
                                .map_err(|_| HttpTransportError::Io)?;
                            if n == 0 {
                                return Err(HttpTransportError::MalformedResponse);
                            }
                            if buf.len().saturating_add(n) > cap {
                                return Err(HttpTransportError::ResponseTooLarge);
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
            }
            BodyFraming::UntilEof => {
                let cap = body_start + MAX_HTTP_RESPONSE_BYTES;
                if buf.len() > cap {
                    return Err(HttpTransportError::ResponseTooLarge);
                }
                loop {
                    let n = stream
                        .read(&mut chunk)
                        .await
                        .map_err(|_| HttpTransportError::Io)?;
                    if n == 0 {
                        break;
                    }
                    if buf.len().saturating_add(n) > cap {
                        return Err(HttpTransportError::ResponseTooLarge);
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Ok(HttpResponse {
                    status,
                    body: buf[body_start..].to_vec(),
                })
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, HttpTransportError> {
        let Some(header_end) = find_crlf_crlf(raw) else {
            return Err(HttpTransportError::MalformedResponse);
        };
        if header_end > MAX_HTTP_HEADER_BYTES {
            return Err(HttpTransportError::ResponseTooLarge);
        }
        let (status, framing) = parse_response_headers(&raw[..header_end])?;
        let body_bytes = &raw[header_end + 4..];

        let decoded = match framing {
            BodyFraming::NoBody => Vec::new(),
            BodyFraming::Chunked => match try_decode_chunked_body(body_bytes)? {
                ChunkDecode::Complete(d) => d,
                ChunkDecode::Incomplete => return Err(HttpTransportError::MalformedResponse),
            },
            BodyFraming::ContentLength(len) => {
                if len > MAX_HTTP_RESPONSE_BYTES {
                    return Err(HttpTransportError::ResponseTooLarge);
                }
                if body_bytes.len() < len {
                    return Err(HttpTransportError::MalformedResponse);
                }
                body_bytes[..len].to_vec()
            }
            BodyFraming::UntilEof => {
                if body_bytes.len() > MAX_HTTP_RESPONSE_BYTES {
                    return Err(HttpTransportError::ResponseTooLarge);
                }
                body_bytes.to_vec()
            }
        };

        Ok(HttpResponse {
            status,
            body: decoded,
        })
    }

    fn parse_response_headers(
        header_bytes: &[u8],
    ) -> Result<(u16, BodyFraming), HttpTransportError> {
        let header_text = core::str::from_utf8(header_bytes)
            .map_err(|_| HttpTransportError::MalformedResponse)?;
        let mut lines = header_text.split("\r\n");
        let status_line = lines.next().ok_or(HttpTransportError::MalformedResponse)?;
        let mut status_parts = status_line.split_whitespace();
        let version = status_parts
            .next()
            .ok_or(HttpTransportError::MalformedResponse)?;
        if version != "HTTP/1.1" && version != "HTTP/1.0" {
            return Err(HttpTransportError::MalformedResponse);
        }
        let status_str = status_parts
            .next()
            .ok_or(HttpTransportError::MalformedResponse)?;
        if status_str.len() != 3 || !status_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpTransportError::MalformedResponse);
        }
        let status = status_str
            .parse::<u16>()
            .map_err(|_| HttpTransportError::MalformedResponse)?;

        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let Some((name, value)) = line.split_once(':') else {
                return Err(HttpTransportError::MalformedResponse);
            };
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trimmed = value.trim();
            if name_lower == "content-length" {
                if val_trimmed.is_empty() || !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(HttpTransportError::MalformedResponse);
                }
                let parsed = val_trimmed
                    .parse::<usize>()
                    .map_err(|_| HttpTransportError::MalformedResponse)?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(HttpTransportError::MalformedResponse);
                }
                content_length = Some(parsed);
            } else if name_lower == "transfer-encoding" {
                let codings: Vec<&str> = val_trimmed
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if codings.len() == 1 && codings[0].eq_ignore_ascii_case("chunked") && !is_chunked {
                    is_chunked = true;
                } else {
                    return Err(HttpTransportError::MalformedResponse);
                }
            }
        }

        if is_chunked && content_length.is_some() {
            return Err(HttpTransportError::MalformedResponse);
        }

        let framing = if status == 204 || status == 304 {
            BodyFraming::NoBody
        } else if is_chunked {
            BodyFraming::Chunked
        } else if let Some(len) = content_length {
            BodyFraming::ContentLength(len)
        } else {
            BodyFraming::UntilEof
        };

        Ok((status, framing))
    }

    fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n")
    }

    fn find_crlf(buf: &[u8]) -> Option<usize> {
        buf.windows(2).position(|w| w == b"\r\n")
    }

    enum ChunkDecode {
        Complete(Vec<u8>),
        Incomplete,
    }

    fn try_decode_chunked_body(mut rest: &[u8]) -> Result<ChunkDecode, HttpTransportError> {
        let mut out = Vec::new();
        loop {
            let Some(line_end) = find_crlf(rest) else {
                return Ok(ChunkDecode::Incomplete);
            };
            let size_line = core::str::from_utf8(&rest[..line_end])
                .map_err(|_| HttpTransportError::MalformedResponse)?;
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(HttpTransportError::MalformedResponse);
            }
            let chunk_size = usize::from_str_radix(size_hex, 16)
                .map_err(|_| HttpTransportError::MalformedResponse)?;
            rest = &rest[line_end + 2..];
            if chunk_size == 0 {
                if rest.starts_with(b"\r\n") || find_crlf_crlf(rest).is_some() {
                    return Ok(ChunkDecode::Complete(out));
                }
                return Ok(ChunkDecode::Incomplete);
            }
            if out.len().saturating_add(chunk_size) > MAX_HTTP_RESPONSE_BYTES {
                return Err(HttpTransportError::ResponseTooLarge);
            }
            if rest.len() < chunk_size + 2 {
                return Ok(ChunkDecode::Incomplete);
            }
            out.extend_from_slice(&rest[..chunk_size]);
            if &rest[chunk_size..chunk_size + 2] != b"\r\n" {
                return Err(HttpTransportError::MalformedResponse);
            }
            rest = &rest[chunk_size + 2..];
        }
    }

    /// RFC 3986 percent-encoding for URL query parameter values.
    #[must_use]
    pub(crate) fn percent_encode_query_component(raw: &str) -> String {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = String::with_capacity(raw.len() * 2);
        for &b in raw.as_bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(char::from(b));
            } else {
                out.push('%');
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 0x0f)]));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_append_request_matches_wire_138_and_rejects_invalid_fields() {
        let stream = StreamName::parse("kern").unwrap();
        let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();
        let valid_entries = vec![UsageEntry {
            kind: "cpu_ms".to_owned(),
            quantity: 1200,
        }];

        let valid =
            UsageAppendRequest::new("acme", stream.clone(), bucket, valid_entries.clone()).unwrap();
        assert_eq!(valid.task, "betrieb/kern");
        assert_eq!(valid.key, "host-usage.acme.kern.2026-11-23T14Z");
        assert_eq!(
            valid.from,
            u64::try_from(bucket.start_unix_secs()).unwrap() * 1000
        );
        assert_eq!(
            valid.to,
            u64::try_from(bucket.end_unix_secs()).unwrap() * 1000
        );
        assert!(valid.from <= valid.to);
        assert_eq!(valid.used.get("cpu_ms"), Some(&1200));

        // Exact wire JSON keys: factory, stream, task, key, from, to, used.
        let wire: serde_json::Value = serde_json::to_value(&valid).unwrap();
        let keys: BTreeSet<&str> = wire
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from(["factory", "from", "key", "stream", "task", "to", "used"])
        );

        // Empty / invalid factory rejected.
        assert!(
            UsageAppendRequest::new("", stream.clone(), bucket, valid_entries.clone()).is_err()
        );
        assert!(
            UsageAppendRequest::new("BadFactory", stream.clone(), bucket, valid_entries.clone())
                .is_err()
        );

        // Mismatched task rejected.
        let mut wrong_task = valid.clone();
        wrong_task.task = "betrieb/other".to_owned();
        assert!(wrong_task.validate().is_err());

        // Non-deterministic / random key rejected.
        let mut random_key = valid.clone();
        random_key.key = "host-usage.kern.550e8400-e29b-41d4-a716-446655440000".to_owned();
        assert!(random_key.validate().is_err());

        // Reversed from > to rejected.
        let mut reversed = valid.clone();
        reversed.from = valid.to + 1;
        assert!(reversed.validate().is_err());

        // Empty entries, zero quantity, and duplicate kind rejected.
        assert!(UsageAppendRequest::new("acme", stream.clone(), bucket, vec![]).is_err());
        assert!(
            UsageAppendRequest::new(
                "acme",
                stream.clone(),
                bucket,
                vec![UsageEntry {
                    kind: "cpu_ms".to_owned(),
                    quantity: 0,
                }]
            )
            .is_err()
        );
        assert!(
            UsageAppendRequest::new(
                "acme",
                stream,
                bucket,
                vec![
                    UsageEntry {
                        kind: "cpu_ms".to_owned(),
                        quantity: 1,
                    },
                    UsageEntry {
                        kind: "cpu_ms".to_owned(),
                        quantity: 2,
                    },
                ]
            )
            .is_err()
        );
    }

    #[test]
    fn classifies_wire_138_conflict_refusal_auth_config_and_unknown_buffered_errors() {
        let key = "host-usage.acme.kern.2026-11-23T14Z";
        let conflict = classify_usage_append_error(
            400,
            br#"{"code":"journal-key-conflict-digest","class":"invalid"}"#,
            key,
        );
        assert_eq!(
            conflict,
            MeteringError::IdempotencyConflict {
                idempotency_key: key.to_owned(),
                detail: "journal-key-conflict-digest".to_owned(),
            }
        );

        // ONLY `400 usage-kind-unknown` and `400 node-request-invalid` reject permanently (`KernelRejected`).
        for permanent_code in ["usage-kind-unknown", "node-request-invalid"] {
            let body = format!(r#"{{"code":"{permanent_code}","class":"invalid"}}"#);
            assert_eq!(
                classify_usage_append_error(400, body.as_bytes(), key),
                MeteringError::KernelRejected {
                    operation: "usage_append",
                    status_code: 400,
                    reason: permanent_code.to_owned(),
                }
            );
        }
        // ALL 403 refusals (`usage-denied`, `stream-denied`, etc.) point at missing rights in node
        // configuration: keep buffered and surface `AuthConfigError` (metric + `/readyz` 503).
        for denied_code in ["usage-denied", "stream-denied"] {
            let body = format!(r#"{{"refused":"{denied_code}"}}"#);
            assert_eq!(
                classify_usage_append_error(403, body.as_bytes(), key),
                MeteringError::AuthConfigError {
                    operation: "usage_append",
                    status_code: 403,
                    refused: denied_code.to_owned(),
                }
            );
        }

        // Unrecognized 400 codes (`node-call-unknown` against 9bc016e, `journal-stale`, etc.),
        // redirects (`307`), proxy `404`, and `503` MUST remain buffered as `KernelUnavailable`.
        for (status, body) in [
            (
                400_u16,
                br#"{"code":"node-call-unknown","class":"invalid"}"#.as_slice(),
            ),
            (
                400_u16,
                br#"{"code":"journal-stale","class":"invalid"}"#.as_slice(),
            ),
            (
                400_u16,
                br#"{"code":"future-error-code","class":"invalid"}"#.as_slice(),
            ),
            (404_u16, br#"Not Found"#.as_slice()),
            (307_u16, br#"Temporary Redirect"#.as_slice()),
            (
                503_u16,
                br#"{"code":"journal-unavailable","class":"unavailable"}"#.as_slice(),
            ),
        ] {
            assert_eq!(
                classify_usage_append_error(status, body, key),
                MeteringError::KernelUnavailable {
                    operation: "usage_append",
                    status_code: Some(status),
                },
                "HTTP {status} must stay buffered as KernelUnavailable"
            );
        }

        // Transient 401 rotation/clock-skew codes (`*-expired`, `*-early`) stay `KernelUnavailable`.
        for transient in [
            "token-expired",
            "token-early",
            "workload-expired",
            "workload-early",
            "cert-expired",
            "cert-early",
        ] {
            let body = format!(r#"{{"refused":"{transient}"}}"#);
            assert_eq!(
                classify_usage_append_error(401, body.as_bytes(), key),
                MeteringError::KernelUnavailable {
                    operation: "usage_append",
                    status_code: Some(401),
                }
            );
        }

        // Persistent 401 credential/configuration codes surface `AuthConfigError` (buffered + readiness/metric).
        for config_code in [
            "token-audience",
            "token-missing",
            "workload-chain",
            "workload-id",
            "caller-both",
        ] {
            let body = format!(r#"{{"refused":"{config_code}"}}"#);
            assert_eq!(
                classify_usage_append_error(401, body.as_bytes(), key),
                MeteringError::AuthConfigError {
                    operation: "usage_append",
                    status_code: 401,
                    refused: config_code.to_owned(),
                }
            );
        }

        // Cross-factory/stream conflict returns 409 `journal-key-conflict-digest` (`#138` review).
        assert_eq!(
            classify_usage_append_error(
                409,
                br#"{"code":"journal-key-conflict-digest","class":"invalid"}"#,
                key,
            ),
            MeteringError::IdempotencyConflict {
                idempotency_key: key.to_owned(),
                detail: "journal-key-conflict-digest".to_owned(),
            }
        );

        // `usage-overflow` and opaque non-kernel 409 keep the hour buffered (`KernelUnavailable`).
        assert_eq!(
            classify_usage_append_error(
                400,
                br#"{"code":"usage-overflow","class":"invalid"}"#,
                key,
            ),
            MeteringError::KernelUnavailable {
                operation: "usage_append",
                status_code: Some(400),
            }
        );
        assert_eq!(
            classify_usage_append_error(409, br#"{"code":"already_exists"}"#, key),
            MeteringError::KernelUnavailable {
                operation: "usage_append",
                status_code: Some(409),
            }
        );
    }

    #[test]
    fn usage_append_request_rejects_empty_period_from_equal_to() {
        let bucket = UtcHourBucket::new(2026, 11, 24, 14).unwrap();
        let stream = StreamName::parse("kern").unwrap();
        let mut req = UsageAppendRequest::new(
            "fac-a",
            stream,
            bucket,
            vec![UsageEntry {
                kind: "host_cpu".to_owned(),
                quantity: 10,
            }],
        )
        .unwrap();
        req.to = req.from;
        assert!(matches!(
            req.validate(),
            Err(MeteringError::InvalidRequest { field: "from", .. })
        ));
    }

    #[test]
    fn usage_append_request_rejects_dotted_factory_and_ambiguous_keys() {
        let bucket = UtcHourBucket::new(2026, 11, 24, 14).unwrap();
        let stream = StreamName::parse("kern").unwrap();
        let err = UsageAppendRequest::new(
            "fac.a",
            stream.clone(),
            bucket,
            vec![UsageEntry {
                kind: "host_cpu".to_owned(),
                quantity: 10,
            }],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            MeteringError::InvalidRequest {
                field: "factory",
                ..
            }
        ));

        let mut req = UsageAppendRequest::new(
            "fac-a",
            stream,
            bucket,
            vec![UsageEntry {
                kind: "host_cpu".to_owned(),
                quantity: 10,
            }],
        )
        .unwrap();
        req.factory = "a.b".to_owned();
        req.key = "host-usage.a.b.kern.2026-11-24T14Z".to_owned();
        assert!(matches!(
            req.validate(),
            Err(MeteringError::InvalidRequest {
                field: "factory",
                ..
            })
        ));
    }

    #[test]
    fn prometheus_http_endpoint_and_response_parser_hardening_holds() {
        let ep =
            http1::ParsedHttpEndpoint::parse_base_url("http://127.0.0.1:9090/api/", "url").unwrap();
        assert_eq!(ep.connect_addr(), "127.0.0.1:9090");

        let raw_chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n2\r\n1}\r\n0\r\n\r\n";
        let resp = http1::parse_http_response(raw_chunked).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, br#"{"a":1}"#);

        let smuggled =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
        assert!(http1::parse_http_response(smuggled).is_err());
    }
}
