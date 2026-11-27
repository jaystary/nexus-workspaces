//! Kernel `K4`/`K5` quiesce and open-activity client boundary aligned to the merged
//! `nexus_v2#139` (`N51c`, PR `#161`, pinned in `fixtures/kernel-contract/kernel-pin.json`) wire
//! contract and backed by the shared TLS 1.3 SPIFFE X.509-SVID mTLS [`HttpKernelTransport`]
//! (`SPEC.md` §§8.1, 8.3; `K2`, `K4`, `K5`, `W34`).
//!
//! Feature: WS8b
//!
//! Wire contract (`nexus_v2#139`):
//! - `POST /v1/stream-open` `{factory, stream}` ->
//!   `200 {quiesced, runs: [chain], holds: [{hold, run}], timers: [{run, due}], seq}`
//!   (`403 {"refused":"stream-open-denied"}`)
//! - `POST /v1/stream-quiesce` `{factory, stream, task}` ->
//!   `200 {chain, chain_seq}` (`403 {"refused":"stream-quiesce-denied"}`)
//! - `POST /v1/stream-resume` `{factory, stream, task}` ->
//!   `200 {chain, chain_seq}` (`403 {"refused":"stream-resume-denied"}`)
//!
//! Structurally exposes ZERO `Stop`, `Begin`, or `SetMode` operations (`SPEC.md` §8.1).

use core::fmt;
use core::future::Future;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use workspace_model::domain::StreamName;
use workspace_model::error::ErrorClass;
use workspace_model::quantities::is_factory_name;

use crate::gate::mtls::ReloadingSpiffeClientConfig;
use crate::kernel_transport::{
    HttpKernelTransport, KernelErrorEnvelope, KernelTransport, KernelTransportConfig,
    KernelTransportError, KernelWireRequest, MAX_CANONICAL_INT, classify_kernel_refusal,
    parse_kernel_error_envelope,
};

/// `K4` read-only open-activity query route name (`POST /v1/stream-open`, `nexus_v2#139`).
pub const ROUTE_NAME_STREAM_OPEN: &str = "stream-open";

/// `K5` idempotent quiesce route name (`POST /v1/stream-quiesce`, `nexus_v2#139`).
pub const ROUTE_NAME_STREAM_QUIESCE: &str = "stream-quiesce";

/// `K5` idempotent resume route name (`POST /v1/stream-resume`, `nexus_v2#139`).
pub const ROUTE_NAME_STREAM_RESUME: &str = "stream-resume";

/// `K4` read-only open-activity query route path (`nexus_v2#139` `N51c`).
pub const ROUTE_STREAM_OPEN: &str = "/v1/stream-open";

/// `K5` idempotent quiesce route path (`nexus_v2#139` `N51c`).
pub const ROUTE_STREAM_QUIESCE: &str = "/v1/stream-quiesce";

/// `K5` idempotent resume route path (`nexus_v2#139` `N51c`).
pub const ROUTE_STREAM_RESUME: &str = "/v1/stream-resume";

/// Default per-call kernel request timeout in seconds *(Vorschlag)*.
pub const DEFAULT_KERNEL_TIMEOUT_SECS: u64 = 5;

/// Minimum permitted kernel request timeout in milliseconds *(Vorschlag)*.
pub const MIN_KERNEL_TIMEOUT_MS: u64 = 50;

/// Maximum permitted kernel request timeout in seconds *(Vorschlag)*.
pub const MAX_KERNEL_TIMEOUT_SECS: u64 = 60;

/// Maximum HTTP response body size accepted from `K4`/`K5` calls (1 MiB, matching `kernel-node`
/// `BODY_MAX` and [`crate::kernel_transport::MAX_KERNEL_RESPONSE_BYTES`]).
///
/// Fail-closed behavior on overflow: if a Stream accumulates so many open runs/holds/timers that
/// `POST /v1/stream-open` exceeds 1 MiB, the transport rejects the response with
/// [`QuiesceError::ProtocolError`] (`response-too-large`), which fails closed in the PR Gate K4
/// pre-check and blocks `draining -> sleeping|detached` until open runs drain below the bound (or
/// the Stream is split). `POST /v1/stream-quiesce` itself remains unaffected because its response
/// is a fixed-size `{chain, chain_seq}` journal receipt, so quiescing continues preventing new runs
/// from starting while the backlog drains.
pub const MAX_KERNEL_RESPONSE_BYTES: usize = crate::kernel_transport::MAX_KERNEL_RESPONSE_BYTES;

/// Maximum length of chain/hold/run identifiers accepted in `K4`/`K5` responses.
const MAX_WIRE_IDENT_LEN: usize = 256;

/// Wire request body for `K4` `POST /v1/stream-open` (`nexus_v2#139` `N51c`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamIdentityRequest {
    pub factory: String,
    pub stream: String,
}

/// Wire request body for `K5` `POST /v1/stream-quiesce` and `POST /v1/stream-resume`
/// (`nexus_v2#139` `N51c`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamQuiesceRequest {
    pub factory: String,
    pub stream: String,
    pub task: String,
}

/// Open Hold reference returned inside `POST /v1/stream-open` `holds[]` (`nexus_v2#139`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenHoldRef {
    pub hold: String,
    pub run: String,
}

/// Pending Timer reference returned inside `POST /v1/stream-open` `timers[]` (`nexus_v2#139`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenTimerRef {
    pub run: String,
    pub due: u64,
}

/// Wire response returned by read-only `K4` `POST /v1/stream-open` (`nexus_v2#139` `N51c`).
///
/// Every field is mandatory on the wire (zero implicit defaults) so partial or truncated kernel
/// payloads fail closed during deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamOpenStatus {
    pub quiesced: bool,
    pub runs: Vec<String>,
    pub holds: Vec<OpenHoldRef>,
    pub timers: Vec<OpenTimerRef>,
    pub seq: u64,
}

impl StreamOpenStatus {
    /// Number of open runs (including forks) reported by `stream-open`.
    #[must_use]
    pub fn runs_count(&self) -> u64 {
        u64::try_from(self.runs.len()).unwrap_or(u64::MAX)
    }

    /// Number of open Holds reported by `stream-open`.
    #[must_use]
    pub fn holds_count(&self) -> u64 {
        u64::try_from(self.holds.len()).unwrap_or(u64::MAX)
    }

    /// Number of pending Timers reported by `stream-open`.
    #[must_use]
    pub fn timers_count(&self) -> u64 {
        u64::try_from(self.timers.len()).unwrap_or(u64::MAX)
    }

    /// Returns `true` iff quiesce is confirmed active (`B-05`) AND zero runs, holds, and timers
    /// remain open (`SPEC.md` §§4.6, 8.3 `K4`, `W34`).
    #[must_use]
    pub fn is_drained_and_quiesced(&self) -> bool {
        self.quiesced && self.runs.is_empty() && self.holds.is_empty() && self.timers.is_empty()
    }

    /// Validates wire bounds and non-empty identifiers so malformed responses fail closed.
    pub fn validate(&self) -> Result<(), QuiesceError> {
        if self.seq > MAX_CANONICAL_INT {
            return Err(QuiesceError::MalformedResponse {
                operation: "stream_open",
            });
        }
        for run in &self.runs {
            if !is_valid_wire_ident(run) {
                return Err(QuiesceError::MalformedResponse {
                    operation: "stream_open",
                });
            }
        }
        for h in &self.holds {
            if !is_valid_wire_ident(&h.hold) || !is_valid_wire_ident(&h.run) {
                return Err(QuiesceError::MalformedResponse {
                    operation: "stream_open",
                });
            }
        }
        for t in &self.timers {
            if !is_valid_wire_ident(&t.run) || t.due > MAX_CANONICAL_INT {
                return Err(QuiesceError::MalformedResponse {
                    operation: "stream_open",
                });
            }
        }
        Ok(())
    }
}

/// Operation discriminant for [`QuiesceAck::validate`], avoiding stringly-typed dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuiesceAckOperation {
    StreamQuiesce,
    StreamResume,
}

impl QuiesceAckOperation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StreamQuiesce => "stream_quiesce",
            Self::StreamResume => "stream_resume",
        }
    }

    pub const fn min_seq(self) -> u64 {
        match self {
            Self::StreamQuiesce => 1,
            Self::StreamResume => 0,
        }
    }
}

/// Wire response returned by idempotent `K5` `POST /v1/stream-quiesce` and
/// `POST /v1/stream-resume` (`nexus_v2#139` `N51c`): `200 {chain, chain_seq}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuiesceAck {
    pub chain: String,
    pub chain_seq: u64,
}

impl QuiesceAck {
    /// Validates mandatory journal receipt fields on `stream-quiesce` / `stream-resume`.
    ///
    /// Note: `POST /v1/stream-quiesce` always appends at least sequence `1` on an empty Stream
    /// chain, whereas idempotent `POST /v1/stream-resume` on an un-quiesced Stream chain appends
    /// nothing and validly returns `chain_seq == 0` (`openapi.json` `Count` minimum `0`).
    pub fn validate(&self, op: QuiesceAckOperation) -> Result<(), QuiesceError> {
        if !is_valid_wire_ident(&self.chain)
            || self.chain_seq < op.min_seq()
            || self.chain_seq > MAX_CANONICAL_INT
        {
            return Err(QuiesceError::MalformedResponse {
                operation: op.as_str(),
            });
        }
        Ok(())
    }
}

/// Typed error for `K4`/`K5` kernel quiesce calls and Stream lifecycle discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuiesceError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    InvalidInput {
        field: &'static str,
        reason: &'static str,
    },
    Timeout {
        operation: &'static str,
    },
    Transport {
        operation: &'static str,
    },
    ProtocolError {
        operation: &'static str,
        reason: &'static str,
    },
    KernelRejected {
        operation: &'static str,
        status_code: u16,
        reason: Option<String>,
    },
    KernelUnavailable {
        operation: &'static str,
        status_code: Option<u16>,
    },
    MalformedResponse {
        operation: &'static str,
    },
    DiscoveryRejected {
        operation: &'static str,
        status_code: u16,
        reason: String,
    },
    DiscoveryUnavailable {
        operation: &'static str,
        status_code: Option<u16>,
    },
}

impl QuiesceError {
    /// Stable machine-readable error code for structured logs.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "quiesce-config-invalid",
            Self::InvalidInput { .. } => "quiesce-input-invalid",
            Self::Timeout { .. } => "quiesce-kernel-timeout",
            Self::Transport { .. } => "quiesce-kernel-transport",
            Self::ProtocolError { .. } => "quiesce-kernel-protocol",
            Self::KernelRejected { .. } => "quiesce-kernel-rejected",
            Self::KernelUnavailable { .. } => "quiesce-kernel-unavailable",
            Self::MalformedResponse { .. } => "quiesce-kernel-malformed-response",
            Self::DiscoveryRejected { .. } => "quiesce-discovery-rejected",
            Self::DiscoveryUnavailable { .. } => "quiesce-discovery-unavailable",
        }
    }

    /// Classifies non-retryable input/config/RBAC rejections (`Invalid`) vs transient failures
    /// (`Unavailable`).
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfig { .. }
            | Self::InvalidInput { .. }
            | Self::KernelRejected { .. }
            | Self::DiscoveryRejected { .. } => ErrorClass::Invalid,
            Self::Timeout { .. }
            | Self::Transport { .. }
            | Self::ProtocolError { .. }
            | Self::KernelUnavailable { .. }
            | Self::MalformedResponse { .. }
            | Self::DiscoveryUnavailable { .. } => ErrorClass::Unavailable,
        }
    }
}

impl fmt::Display for QuiesceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid quiesce configuration `{field}`: {reason}")
            }
            Self::InvalidInput { field, reason } => {
                write!(f, "invalid kernel request `{field}`: {reason}")
            }
            Self::Timeout { operation } => {
                write!(f, "kernel `{operation}` request timed out")
            }
            Self::Transport { operation } => {
                write!(f, "kernel `{operation}` transport connection failed")
            }
            Self::ProtocolError { operation, reason } => {
                write!(f, "kernel `{operation}` HTTP protocol error: {reason}")
            }
            Self::KernelRejected {
                operation,
                status_code,
                reason: Some(code),
            } => write!(
                f,
                "kernel `{operation}` rejected request (HTTP {status_code}: `{code}`)"
            ),
            Self::KernelRejected {
                operation,
                status_code,
                reason: None,
            } => write!(
                f,
                "kernel `{operation}` rejected request (HTTP {status_code})"
            ),
            Self::KernelUnavailable {
                operation,
                status_code: Some(code),
            } => write!(f, "kernel `{operation}` unavailable (HTTP {code})"),
            Self::KernelUnavailable {
                operation,
                status_code: None,
            } => write!(f, "kernel `{operation}` unavailable"),
            Self::MalformedResponse { operation } => {
                write!(f, "kernel `{operation}` returned malformed JSON payload")
            }
            Self::DiscoveryRejected {
                operation,
                status_code,
                reason,
            } => write!(
                f,
                "Kubernetes quiesce discovery `{operation}` rejected ({status_code} {reason})"
            ),
            Self::DiscoveryUnavailable {
                operation,
                status_code: Some(code),
            } => write!(
                f,
                "Kubernetes quiesce discovery `{operation}` unavailable (HTTP {code})"
            ),
            Self::DiscoveryUnavailable {
                operation,
                status_code: None,
            } => write!(f, "Kubernetes quiesce discovery `{operation}` unavailable"),
        }
    }
}

impl core::error::Error for QuiesceError {}

/// Validates a Factory identifier against `SPEC.md` §4.2 / `installation.schema.json`
/// (`1..=30` lowercase RFC 1123 DNS label).
pub fn validate_factory_name(factory: &str) -> Result<(), QuiesceError> {
    if !is_factory_name(factory) {
        return Err(QuiesceError::InvalidInput {
            field: "factory",
            reason: "must be a non-empty lowercase DNS label of 1..=30 characters",
        });
    }
    Ok(())
}

/// Validates both `(factory, stream)` before issuing any `K4`/`K5` call.
pub fn validate_factory_and_stream(
    factory: &str,
    stream: &str,
) -> Result<StreamName, QuiesceError> {
    validate_factory_name(factory)?;
    StreamName::parse(stream).map_err(|_| QuiesceError::InvalidInput {
        field: "stream",
        reason: "must be a valid lowercase RFC 1035 Stream name (1..=35 characters)",
    })
}

/// Abstract kernel Client API boundary for `K4` (`stream-open`) and `K5` (`stream-quiesce`,
/// `stream-resume`).
///
/// Structurally exposes ONLY these three operations (`SPEC.md` §8.1): the workspace layer never
/// calls `Stop`, `Begin`, or `SetMode`.
pub trait KernelQuiesceClient: Send + Sync {
    /// Read-only `K4` query reporting `quiesced` and open runs/holds/timers for `(factory, stream)`.
    fn stream_open(
        &self,
        factory: &str,
        stream: &str,
    ) -> impl Future<Output = Result<StreamOpenStatus, QuiesceError>> + Send;

    /// Idempotent `K5` call quiescing `(factory, stream)` under its standing Task `betrieb/<stream>`
    /// so new `Begin` and `Fork` calls are refused.
    fn stream_quiesce(
        &self,
        factory: &str,
        stream: &str,
    ) -> impl Future<Output = Result<QuiesceAck, QuiesceError>> + Send;

    /// Idempotent `K5` call resuming `(factory, stream)` under its standing Task `betrieb/<stream>`
    /// so new runs are admitted again.
    fn stream_resume(
        &self,
        factory: &str,
        stream: &str,
    ) -> impl Future<Output = Result<QuiesceAck, QuiesceError>> + Send;
}

/// Kernel `K4`/`K5` Client API adapter over the shared TLS 1.3 SPIFFE X.509-SVID mTLS
/// [`HttpKernelTransport`].
///
/// Structurally omits any `Stop`, `Begin`, or `SetMode` method (`SPEC.md` §8.1).
#[derive(Clone)]
pub struct HttpKernelQuiesceClient {
    transport: HttpKernelTransport,
}

impl HttpKernelQuiesceClient {
    /// Constructs a primary production SPIFFE X.509-SVID mTLS [`HttpKernelQuiesceClient`]
    /// (`K2`, strictly enforcing `https://` and zero `Authorization` header).
    pub fn new_spiffe_mtls(
        base_url: impl AsRef<str>,
        mtls: Arc<ReloadingSpiffeClientConfig>,
        timeout: Duration,
    ) -> Result<Self, QuiesceError> {
        validate_timeout(timeout)?;
        let transport = HttpKernelTransport::spiffe_mtls(base_url.as_ref(), mtls, timeout)
            .map_err(map_config_transport_err)?
            .with_max_response_bytes(MAX_KERNEL_RESPONSE_BYTES)
            .map_err(map_config_transport_err)?;
        Ok(Self { transport })
    }

    /// Wraps a shared [`HttpKernelTransport`] (e.g. shared across `WS8a`, `WS8b`, and `WS8c`).
    pub fn from_transport(transport: HttpKernelTransport) -> Result<Self, QuiesceError> {
        let bounded = transport
            .with_max_response_bytes(MAX_KERNEL_RESPONSE_BYTES)
            .map_err(map_config_transport_err)?;
        Ok(Self { transport: bounded })
    }

    /// Constructs a client from a validated [`KernelTransportConfig`].
    pub fn from_transport_config(config: &KernelTransportConfig) -> Result<Self, QuiesceError> {
        let transport = HttpKernelTransport::from_config(config)
            .map_err(map_config_transport_err)?
            .with_max_response_bytes(MAX_KERNEL_RESPONSE_BYTES)
            .map_err(map_config_transport_err)?;
        Ok(Self { transport })
    }

    /// Returns the normalized base URL (never containing embedded credentials).
    #[must_use]
    pub fn base_url(&self) -> String {
        self.transport.base_url()
    }

    async fn post_v1_json<Req, Resp>(
        &self,
        operation: &'static str,
        route: &'static str,
        payload: &Req,
    ) -> Result<Resp, QuiesceError>
    where
        Req: Serialize,
        Resp: for<'de> Deserialize<'de>,
    {
        let body_bytes = serde_json::to_vec(payload).map_err(|_| QuiesceError::ProtocolError {
            operation,
            reason: "failed to serialize JSON request payload",
        })?;
        let wire_req = KernelWireRequest::new(route, body_bytes)
            .map_err(|err| map_runtime_transport_err(operation, err))?;
        let response = self
            .transport
            .post_v1(wire_req)
            .await
            .map_err(|err| map_runtime_transport_err(operation, err))?;

        if response.status != 200 {
            return Err(classify_non_200(operation, response.status, &response.body));
        }

        serde_json::from_slice::<Resp>(&response.body)
            .map_err(|_| QuiesceError::MalformedResponse { operation })
    }
}

impl KernelQuiesceClient for HttpKernelQuiesceClient {
    async fn stream_open(
        &self,
        factory: &str,
        stream: &str,
    ) -> Result<StreamOpenStatus, QuiesceError> {
        let stream_name = validate_factory_and_stream(factory, stream)?;
        let payload = StreamIdentityRequest {
            factory: factory.to_owned(),
            stream: stream_name.as_str().to_owned(),
        };
        let status: StreamOpenStatus = self
            .post_v1_json("stream_open", ROUTE_NAME_STREAM_OPEN, &payload)
            .await?;
        status.validate()?;
        Ok(status)
    }

    async fn stream_quiesce(
        &self,
        factory: &str,
        stream: &str,
    ) -> Result<QuiesceAck, QuiesceError> {
        let stream_name = validate_factory_and_stream(factory, stream)?;
        let payload = StreamQuiesceRequest {
            factory: factory.to_owned(),
            stream: stream_name.as_str().to_owned(),
            task: stream_name.standing_task(),
        };
        let ack: QuiesceAck = self
            .post_v1_json("stream_quiesce", ROUTE_NAME_STREAM_QUIESCE, &payload)
            .await?;
        ack.validate(QuiesceAckOperation::StreamQuiesce)?;
        Ok(ack)
    }

    async fn stream_resume(&self, factory: &str, stream: &str) -> Result<QuiesceAck, QuiesceError> {
        let stream_name = validate_factory_and_stream(factory, stream)?;
        let payload = StreamQuiesceRequest {
            factory: factory.to_owned(),
            stream: stream_name.as_str().to_owned(),
            task: stream_name.standing_task(),
        };
        let ack: QuiesceAck = self
            .post_v1_json("stream_resume", ROUTE_NAME_STREAM_RESUME, &payload)
            .await?;
        ack.validate(QuiesceAckOperation::StreamResume)?;
        Ok(ack)
    }
}

fn classify_non_200(operation: &'static str, status: u16, body: &[u8]) -> QuiesceError {
    match parse_kernel_error_envelope(status, body) {
        KernelErrorEnvelope::Refused { refused } => {
            if classify_kernel_refusal(status, &refused) == ErrorClass::Unavailable {
                QuiesceError::KernelUnavailable {
                    operation,
                    status_code: Some(status),
                }
            } else {
                QuiesceError::KernelRejected {
                    operation,
                    status_code: status,
                    reason: Some(refused),
                }
            }
        }
        KernelErrorEnvelope::Failure { code, class } => {
            if class == "invalid" || matches!(status, 400 | 413 | 422) {
                QuiesceError::KernelRejected {
                    operation,
                    status_code: status,
                    reason: Some(code),
                }
            } else {
                QuiesceError::KernelUnavailable {
                    operation,
                    status_code: Some(status),
                }
            }
        }
        KernelErrorEnvelope::Opaque { status, .. } => {
            if matches!(status, 400 | 401 | 403 | 404 | 405 | 413 | 422) {
                QuiesceError::KernelRejected {
                    operation,
                    status_code: status,
                    reason: None,
                }
            } else {
                QuiesceError::KernelUnavailable {
                    operation,
                    status_code: Some(status),
                }
            }
        }
    }
}

fn validate_timeout(timeout: Duration) -> Result<(), QuiesceError> {
    let min_timeout = Duration::from_millis(MIN_KERNEL_TIMEOUT_MS);
    let max_timeout = Duration::from_secs(MAX_KERNEL_TIMEOUT_SECS);
    if timeout < min_timeout || timeout > max_timeout {
        return Err(QuiesceError::InvalidConfig {
            field: "kernelTimeout",
            reason: "must be between 50ms and 60s",
        });
    }
    Ok(())
}

fn is_valid_wire_ident(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_WIRE_IDENT_LEN {
        return false;
    }
    // Single-pass UTF-8 check for ASCII control bytes and Unicode `White_Space` (exact parity with
    // `!raw.trim().is_empty() && !raw.bytes().any(|b| b.is_ascii_control())`, proven exhaustively
    // over all Unicode scalar values in unit tests while avoiding `str::trim()`'s bidirectional
    // `MultiCharEqSearcher` and lookup tables during Kani bounded model checking).
    let mut has_non_whitespace = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_control() {
            return false;
        }
        if b == b' ' {
            i += 1;
        } else if b == 0xC2 && i + 1 < bytes.len() && matches!(bytes[i + 1], 0x85 | 0xA0) {
            i += 2;
        } else if i + 2 < bytes.len()
            && ((b == 0xE1 && bytes[i + 1] == 0x9A && bytes[i + 2] == 0x80)
                || (b == 0xE2
                    && ((bytes[i + 1] == 0x80
                        && matches!(bytes[i + 2], 0x80..=0x8A | 0xA8 | 0xA9 | 0xAF))
                        || (bytes[i + 1] == 0x81 && bytes[i + 2] == 0x9F)))
                || (b == 0xE3 && bytes[i + 1] == 0x80 && bytes[i + 2] == 0x80))
        {
            i += 3;
        } else {
            has_non_whitespace = true;
            i += 1;
        }
    }
    has_non_whitespace
}

pub(crate) fn map_config_transport_err(err: KernelTransportError) -> QuiesceError {
    match err {
        KernelTransportError::InvalidConfig { field, reason } => {
            QuiesceError::InvalidConfig { field, reason }
        }
        KernelTransportError::AuthModeConflict => QuiesceError::InvalidConfig {
            field: "kernelAuth",
            reason: "kernel Bearer token or non-SPIFFE CA bundle configuration is retired (K2 requires SPIFFE mTLS)",
        },
        KernelTransportError::Mtls(_) => QuiesceError::InvalidConfig {
            field: "spiffeMtls",
            reason: "invalid SPIFFE mTLS configuration",
        },
        _ => QuiesceError::InvalidConfig {
            field: "kernelTransport",
            reason: "invalid kernel transport configuration",
        },
    }
}

fn map_runtime_transport_err(operation: &'static str, err: KernelTransportError) -> QuiesceError {
    match err {
        KernelTransportError::Timeout => QuiesceError::Timeout { operation },
        KernelTransportError::ConnectFailed
        | KernelTransportError::TlsHandshakeFailed
        | KernelTransportError::Io
        | KernelTransportError::Mtls(_) => QuiesceError::Transport { operation },
        KernelTransportError::ResponseTooLarge { .. } => QuiesceError::ProtocolError {
            operation,
            reason: "response exceeded maximum permitted size",
        },
        KernelTransportError::MalformedResponse { reason } => {
            QuiesceError::ProtocolError { operation, reason }
        }
        KernelTransportError::InvalidConfig { field, reason } => {
            QuiesceError::InvalidConfig { field, reason }
        }
        KernelTransportError::AuthModeConflict => QuiesceError::InvalidConfig {
            field: "kernelAuth",
            reason: "kernel Bearer token or non-SPIFFE CA bundle configuration is retired (K2 requires SPIFFE mTLS)",
        },
        KernelTransportError::RequestTooLarge { .. } => QuiesceError::ProtocolError {
            operation,
            reason: "request exceeded 1 MiB kernel BODY_MAX",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::mtls::SpiffeMtlsConfig;
    use std::path::PathBuf;

    #[test]
    fn validates_factory_and_stream_identifiers_strictly() {
        assert!(validate_factory_and_stream("kestrel", "harbor").is_ok());
        assert!(validate_factory_and_stream("f-01", "a-1").is_ok());

        assert_eq!(
            validate_factory_and_stream("", "harbor")
                .unwrap_err()
                .code(),
            "quiesce-input-invalid"
        );
        assert_eq!(
            validate_factory_and_stream("Upper", "harbor")
                .unwrap_err()
                .code(),
            "quiesce-input-invalid"
        );
        assert_eq!(
            validate_factory_and_stream(&"f".repeat(31), "harbor")
                .unwrap_err()
                .code(),
            "quiesce-input-invalid"
        );
        assert_eq!(
            validate_factory_and_stream("kestrel", "1leading-digit")
                .unwrap_err()
                .code(),
            "quiesce-input-invalid"
        );
        assert_eq!(
            validate_factory_and_stream("kestrel", &"s".repeat(36))
                .unwrap_err()
                .code(),
            "quiesce-input-invalid"
        );
    }

    #[test]
    fn spiffe_constructor_enforces_https_only_transport_rules() {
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

        // SPIFFE mTLS requires https:// and refuses http:// even on loopback.
        assert!(
            HttpKernelQuiesceClient::new_spiffe_mtls(
                "http://127.0.0.1:8080",
                Arc::clone(&mtls),
                Duration::from_secs(2)
            )
            .is_err()
        );
        assert!(
            HttpKernelQuiesceClient::new_spiffe_mtls(
                "http://[::1]:8080",
                Arc::clone(&mtls),
                Duration::from_secs(2)
            )
            .is_err()
        );
        assert!(
            HttpKernelQuiesceClient::new_spiffe_mtls(
                "https://127.0.0.1:8443",
                mtls,
                Duration::from_secs(2)
            )
            .is_ok()
        );
    }

    #[test]
    fn stream_open_status_and_quiesce_ack_match_wire_139() {
        let ok = StreamOpenStatus {
            quiesced: true,
            runs: Vec::new(),
            holds: Vec::new(),
            timers: Vec::new(),
            seq: 7,
        };
        assert!(ok.validate().is_ok());
        assert!(ok.is_drained_and_quiesced());
        assert_eq!(ok.runs_count(), 0);
        assert_eq!(ok.holds_count(), 0);
        assert_eq!(ok.timers_count(), 0);

        assert!(
            !StreamOpenStatus {
                quiesced: false,
                ..ok.clone()
            }
            .is_drained_and_quiesced()
        );
        assert!(
            !StreamOpenStatus {
                runs: vec!["ausfuehrung/acme/harbor/cap/r1".to_owned()],
                ..ok.clone()
            }
            .is_drained_and_quiesced()
        );
        assert!(
            !StreamOpenStatus {
                holds: vec![OpenHoldRef {
                    hold: "hold/acme/h1".to_owned(),
                    run: "ausfuehrung/acme/harbor/cap/r1".to_owned(),
                }],
                ..ok.clone()
            }
            .is_drained_and_quiesced()
        );
        assert!(
            !StreamOpenStatus {
                timers: vec![OpenTimerRef {
                    run: "ausfuehrung/acme/harbor/cap/r1".to_owned(),
                    due: 1_760_000_000_000,
                }],
                ..ok
            }
            .is_drained_and_quiesced()
        );

        let ack = QuiesceAck {
            chain: "stream/acme/harbor".to_owned(),
            chain_seq: 1,
        };
        assert!(ack.validate(QuiesceAckOperation::StreamQuiesce).is_ok());
        assert!(
            QuiesceAck {
                chain: String::new(),
                chain_seq: 1
            }
            .validate(QuiesceAckOperation::StreamQuiesce)
            .is_err()
        );
        assert!(
            QuiesceAck {
                chain: "stream/acme/harbor".to_owned(),
                chain_seq: 0
            }
            .validate(QuiesceAckOperation::StreamQuiesce)
            .is_err()
        );
        // Idempotent stream-resume on an un-quiesced Stream returns chain_seq: 0 (openapi Count).
        assert!(
            QuiesceAck {
                chain: "stream/acme/harbor".to_owned(),
                chain_seq: 0
            }
            .validate(QuiesceAckOperation::StreamResume)
            .is_ok()
        );
    }

    #[test]
    fn classifies_403_refusals_and_503_unavailable_cleanly() {
        let denied = classify_non_200(
            "stream_quiesce",
            403,
            br#"{"refused":"stream-quiesce-denied"}"#,
        );
        assert_eq!(
            denied,
            QuiesceError::KernelRejected {
                operation: "stream_quiesce",
                status_code: 403,
                reason: Some("stream-quiesce-denied".to_owned()),
            }
        );

        let unavail = classify_non_200(
            "stream_open",
            503,
            br#"{"code":"journal-unavailable","class":"unavailable"}"#,
        );
        assert_eq!(
            unavail,
            QuiesceError::KernelUnavailable {
                operation: "stream_open",
                status_code: Some(503),
            }
        );
    }

    #[test]
    fn wire_ident_validation_preserves_utf8_and_rejects_blank_and_control_bytes() {
        assert!(is_valid_wire_ident("r1"));
        assert!(is_valid_wire_ident("stream/acme/harbor"));
        assert!(is_valid_wire_ident(" r1 "));
        assert!(is_valid_wire_ident("run/café"));
        assert!(is_valid_wire_ident("ä"));

        assert!(!is_valid_wire_ident(""));
        assert!(!is_valid_wire_ident("   "));
        assert!(!is_valid_wire_ident("\t"));
        assert!(!is_valid_wire_ident("r1\n"));
        assert!(!is_valid_wire_ident("run/café\n"));
        assert!(!is_valid_wire_ident("r1\x0b"));
        assert!(!is_valid_wire_ident("r1\x7f"));
        assert!(!is_valid_wire_ident("\u{00A0}"));
        assert!(!is_valid_wire_ident("\u{2003}"));
        assert!(!is_valid_wire_ident("\u{3000} \u{0085}\u{202F}"));
        assert!(!is_valid_wire_ident(&"a".repeat(MAX_WIRE_IDENT_LEN + 1)));
        assert!(is_valid_wire_ident(&"a".repeat(MAX_WIRE_IDENT_LEN)));

        // Exhaustive parity proof against `str::trim()` + ASCII control rejection across every
        // Unicode scalar value (`U+0000..=U+10FFFF`).
        let mut buf = [0_u8; 4];
        for c in '\u{0}'..=char::MAX {
            let s = c.encode_utf8(&mut buf);
            let expected = !s.trim().is_empty() && !s.bytes().any(|b| b.is_ascii_control());
            assert_eq!(
                is_valid_wire_ident(s),
                expected,
                "wire ident parity mismatch for U+{:04X}",
                u32::from(c)
            );
        }
    }
}
