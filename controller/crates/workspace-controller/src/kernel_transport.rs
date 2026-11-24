//! Feature: WS8a, WS8b, WS8c
//!
//! Shared kernel Client API HTTP/1 transport, RFC 8785 canonical JSON encoder, and error-envelope
//! parser used across `WS8a` (`POST /v1/gate`), `WS8b` (`POST /v1/stream-open`,
//! `/v1/stream-quiesce`, `/v1/stream-resume`), and `WS8c` (`POST /v1/usage-append`)
//! (`SPEC.md` §§8.1–8.3; `K2`, `K3`, `K4`, `K5`, `K7`).
//!
//! Transport semantics follow `nexus_v2` `kernel/tools/client` (`exchange()`):
//! - Every call is `POST <base_path>/v1/<route>` over HTTP/1.1 with `Content-Type: application/json`,
//!   optional W3C `traceparent`, 1 MiB body limit, and zero custom headers ignored by `kernel-node`.
//! - Authentication strictly enforces client-certificate XOR Bearer token (`nexus_v2#137` `N51a`):
//!   - [`HttpKernelTransport::SpiffeMtls`] (primary production mode): TLS 1.3 mutual SPIFFE
//!     X.509-SVID over `https://` using [`ReloadingSpiffeClientConfig`], NEVER sending an
//!     `Authorization` header.
//!   - [`HttpKernelTransport::BearerHttp`] (explicit opt-in loopback-only pre-`N51a` / test mode):
//!     sends `Authorization: Bearer <jwt>` with zero TLS client certificate, allowing ONLY numeric
//!     loopback plain `http://127.0.0.1` / `http://[::1]` and refusing `https://`, `http://localhost`,
//!     and all non-loopback hosts. Environment configuration requires BOTH
//!     `WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE=bearer-loopback` AND a numeric loopback `http://` URL
//!     so production deployments can never silently fall back from SPIFFE mTLS into Bearer mode.
//! - Configuring both SPIFFE mTLS and a Bearer token simultaneously is refused fail-closed with
//!   [`KernelTransportError::AuthModeConflict`].
//!
//! shortcut: replace raw HTTP/1 framing with `nexus_v2` `nexus-client::exchange()` once private Git
//! dependency credentials are approved for CI (`WS-INT-4`), and retire `BearerHttp` once
//! `nexus_v2#137` (`N51a`) merges SPIFFE mTLS onto `nexus_v2@main`.

use core::fmt;
use core::future::Future;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use opentelemetry::trace::TraceContextExt;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use workspace_model::error::{ErrorClass, Redacted};

use crate::gate::mtls::{
    Http1Error, MtlsError, ReloadingSpiffeClientConfig, SpiffeMtlsConfig, build_http1_request,
    http1_roundtrip_plain, http1_roundtrip_tls,
};
use crate::git::adapter::ParsedHttpUrl;

/// Environment variable selecting explicit kernel authentication mode (`spiffe-mtls` default;
/// `bearer-loopback` opt-in for numeric loopback `http://127.0.0.1` / `http://[::1]` test harnesses).
pub const KERNEL_AUTH_MODE_ENV: &str = "WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE";

/// Maximum outbound request body accepted by `nexus_v2` `kernel-node` (`BODY_MAX` = 1 MiB).
pub const MAX_KERNEL_REQUEST_BYTES: usize = 1 << 20;

/// Maximum inbound response body read by [`KernelTransport`] (1 MiB).
pub const MAX_KERNEL_RESPONSE_BYTES: usize = 1 << 20;

/// Maximum canonical JSON integer value permitted by `nexus_v2` `openapi.json` `Count` (`2^53 - 1`).
pub const MAX_CANONICAL_INT: u64 = 9_007_199_254_740_991;

/// Minimum signed integer permitted by `nexus_v2` `kernel-core::Int` (`-2^53`).
pub const MIN_CANONICAL_SIGNED_INT: i64 = -(1_i64 << 53);

/// Maximum signed integer permitted by `nexus_v2` `kernel-core::Int` (`2^53`).
pub const MAX_CANONICAL_SIGNED_INT: i64 = 1_i64 << 53;

/// Maximum recursion depth for RFC 8785 canonical JSON encoding (matches `kernel-core::canonical`).
const MAX_CANONICAL_DEPTH: usize = 128;

/// Maximum size of a mounted Bearer JWT file (64 KiB).
const MAX_BEARER_TOKEN_FILE_BYTES: u64 = 64 * 1024;

/// Maximum length of sanitized error snippets extracted from peer responses.
const MAX_WIRE_SNIPPET_LEN: usize = 128;

/// Maximum permitted length of a single `/v1/<route>` segment.
const MAX_ROUTE_SEGMENT_LEN: usize = 64;

/// Default per-call kernel Client API timeout.
pub const DEFAULT_KERNEL_API_TIMEOUT: Duration = Duration::from_secs(10);

/// Minimum permitted per-call kernel Client API timeout.
pub const MIN_KERNEL_API_TIMEOUT: Duration = Duration::from_millis(50);

/// Maximum permitted per-call kernel Client API timeout.
pub const MAX_KERNEL_API_TIMEOUT: Duration = Duration::from_secs(60);

/// Wire request passed to [`KernelTransport::post_v1`] (mirrors `nexus-client::Request`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelWireRequest {
    /// Route name without leading `/v1/` (e.g. `"gate"`, `"stream-open"`, `"usage-append"`).
    pub route: String,
    /// Optional W3C `traceparent` header propagated to `kernel-node`.
    pub traceparent: Option<String>,
    /// JSON request payload (must not exceed [`MAX_KERNEL_REQUEST_BYTES`]).
    pub body: Vec<u8>,
}

impl KernelWireRequest {
    /// Builds a validated `POST /v1/<route>` request, attaching active OpenTelemetry `traceparent`
    /// if a valid span context is active.
    pub fn new(route: impl Into<String>, body: Vec<u8>) -> Result<Self, KernelTransportError> {
        let route = route.into();
        validate_route_segment(&route)?;
        if body.len() > MAX_KERNEL_REQUEST_BYTES {
            return Err(KernelTransportError::RequestTooLarge {
                limit_bytes: MAX_KERNEL_REQUEST_BYTES,
            });
        }
        Ok(Self {
            route,
            traceparent: current_traceparent(),
            body,
        })
    }

    /// Overrides the outbound W3C `traceparent` header.
    pub fn with_traceparent(
        mut self,
        traceparent: Option<String>,
    ) -> Result<Self, KernelTransportError> {
        if let Some(ref tp) = traceparent {
            validate_header_value(tp, "traceparent")?;
        }
        self.traceparent = traceparent;
        Ok(self)
    }
}

/// Wire response returned by [`KernelTransport::post_v1`] (mirrors `nexus-client::Response`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelWireResponse {
    pub status: u16,
    pub traceparent: Option<String>,
    pub body: Vec<u8>,
}

/// Typed `nexus_v2` HTTP error envelope decoded from non-200 responses (`openapi.json` `Refusal`
/// and `Failure`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelErrorEnvelope {
    /// `401` or `403` refusal: `{"refused": "<code>"}`.
    Refused { refused: String },
    /// `400`, `408`, `413`, or `503` error: `{"code": "<code>", "class": "invalid"|"unavailable"}`.
    Failure { code: String, class: String },
    /// Non-standard or non-JSON error body (bounded sanitized snippet).
    Opaque { status: u16, snippet: String },
}

#[derive(Debug, Deserialize)]
struct RawRefusalEnvelope {
    refused: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFailureEnvelope {
    code: String,
    class: String,
}

/// Decodes a non-200 `nexus_v2` `kernel-node` error response into [`KernelErrorEnvelope`].
///
/// Strictly ties status codes to OpenAPI schemas:
/// - `401` / `403` -> `Refusal` (`{"refused":"..."}`)
/// - `400` / `408` / `409` / `413` / `503` -> `Failure` (`{"code":"...","class":"invalid"|"unavailable"}`,
///   `additionalProperties: false`; includes `409 journal-key-conflict-digest` on `usage-append`
///   and `503 journal-unavailable` on `stream-open`)
/// - Any other status or mismatched body -> [`KernelErrorEnvelope::Opaque`].
///
/// Sanitizes control characters and bounds string lengths so untrusted peer payloads cannot forge
/// structured logs.
#[must_use]
pub fn parse_kernel_error_envelope(status: u16, body: &[u8]) -> KernelErrorEnvelope {
    if matches!(status, 401 | 403) {
        if let Ok(parsed) = serde_json::from_slice::<RawRefusalEnvelope>(body) {
            let refused = sanitize_wire_snippet(&parsed.refused);
            if !refused.is_empty() {
                return KernelErrorEnvelope::Refused { refused };
            }
        }
    } else if matches!(status, 400 | 408 | 409 | 413 | 503)
        && let Ok(parsed) = serde_json::from_slice::<RawFailureEnvelope>(body)
    {
        let code = sanitize_wire_snippet(&parsed.code);
        let class = sanitize_wire_snippet(&parsed.class);
        if !code.is_empty() && matches!(class.as_str(), "invalid" | "unavailable") {
            return KernelErrorEnvelope::Failure { code, class };
        }
    }
    let snippet = match core::str::from_utf8(body) {
        Ok(text) => sanitize_wire_snippet(text),
        Err(_) => "non-utf8 error body".to_owned(),
    };
    KernelErrorEnvelope::Opaque { status, snippet }
}

/// Unified `401`/`403` refusal classification shared across `WS8a`, `WS8b`, and `WS8c` (`#137`).
///
/// - Transient `401` credential-window codes (`token-expired`, `token-early`, `workload-expired`,
///   `workload-early`) classify as [`ErrorClass::Unavailable`] so controllers retry after reloading
///   rotated SVIDs/tokens.
/// - All other `401`/`403` refusals (`caller-both`, `token-missing`, `token-audience`,
///   `workload-chain`, `workload-id`, `workload-trust-domain`, `gate-denied`,
///   `stream-open-denied`, `stream-quiesce-denied`, `stream-resume-denied`, `usage-denied`,
///   `stream-denied`) classify as [`ErrorClass::Invalid`].
#[must_use]
pub fn classify_kernel_refusal(status: u16, refused: &str) -> ErrorClass {
    if status == 401
        && matches!(
            refused,
            "token-expired" | "token-early" | "workload-expired" | "workload-early"
        )
    {
        ErrorClass::Unavailable
    } else {
        ErrorClass::Invalid
    }
}

fn is_numeric_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "::1"
}

/// Typed error returned by [`KernelTransport`] implementations (`REPORT.md` §3.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelTransportError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    /// Attempted to configure or send both a SPIFFE client certificate and an OIDC Bearer token
    /// (`nexus_v2#137` strictly enforces client cert XOR Bearer).
    AuthModeConflict,
    RequestTooLarge {
        limit_bytes: usize,
    },
    Mtls(MtlsError),
    BearerTokenUnavailable {
        reason: &'static str,
    },
    ConnectFailed,
    TlsHandshakeFailed,
    Timeout,
    Io,
    ResponseTooLarge {
        limit_bytes: usize,
    },
    MalformedResponse {
        reason: &'static str,
    },
}

impl KernelTransportError {
    /// Stable machine-readable error code for structured JSON logs and OTel spans.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "kernel-transport-invalid-config",
            Self::AuthModeConflict => "kernel-transport-auth-conflict",
            Self::RequestTooLarge { .. } => "kernel-transport-request-too-large",
            Self::Mtls(err) => err.code(),
            Self::BearerTokenUnavailable { .. } => "kernel-transport-bearer-unavailable",
            Self::ConnectFailed => "kernel-transport-connect-failed",
            Self::TlsHandshakeFailed => "kernel-transport-tls-handshake-failed",
            Self::Timeout => "kernel-transport-timeout",
            Self::Io => "kernel-transport-io",
            Self::ResponseTooLarge { .. } => "kernel-transport-response-too-large",
            Self::MalformedResponse { .. } => "kernel-transport-malformed-response",
        }
    }

    /// Separates permanent config/request errors (`Invalid`) from transient outages (`Unavailable`).
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfig { .. } | Self::AuthModeConflict | Self::RequestTooLarge { .. } => {
                ErrorClass::Invalid
            }
            Self::Mtls(err) => err.class(),
            Self::BearerTokenUnavailable { .. }
            | Self::ConnectFailed
            | Self::TlsHandshakeFailed
            | Self::Timeout
            | Self::Io
            | Self::ResponseTooLarge { .. }
            | Self::MalformedResponse { .. } => ErrorClass::Unavailable,
        }
    }
}

impl From<MtlsError> for KernelTransportError {
    fn from(value: MtlsError) -> Self {
        Self::Mtls(value)
    }
}

impl fmt::Display for KernelTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid kernel transport config `{field}`: {reason}")
            }
            Self::AuthModeConflict => f.write_str(
                "cannot combine SPIFFE mTLS client certificate and Bearer Authorization token (K2 enforces client cert XOR Bearer)",
            ),
            Self::RequestTooLarge { limit_bytes } => {
                write!(
                    f,
                    "kernel request body exceeds {limit_bytes} byte size bound"
                )
            }
            Self::Mtls(err) => err.fmt(f),
            Self::BearerTokenUnavailable { reason } => {
                write!(f, "kernel Bearer token unavailable: {reason}")
            }
            Self::ConnectFailed => f.write_str("connection to kernel Client API failed"),
            Self::TlsHandshakeFailed => f.write_str("kernel Client API TLS handshake rejected"),
            Self::Timeout => f.write_str("kernel Client API request timed out"),
            Self::Io => f.write_str("kernel Client API I/O error"),
            Self::ResponseTooLarge { limit_bytes } => {
                write!(
                    f,
                    "kernel Client API response exceeded {limit_bytes} byte size bound"
                )
            }
            Self::MalformedResponse { reason } => {
                write!(f, "malformed kernel Client API response: {reason}")
            }
        }
    }
}

impl core::error::Error for KernelTransportError {}

/// Shared kernel Client API transport trait (`SPEC.md` §§8.1–8.3; `K2`, `K7`).
///
/// Compatible with `nexus_v2` `nexus-client::Transport`: every call is `POST /v1/<route>` with
/// JSON body, optional `traceparent`, bounded 1 MiB payload, and strict client-cert XOR Bearer
/// authentication.
pub trait KernelTransport: Send + Sync {
    /// Executes one `POST /v1/<route>` exchange against `kernel-node`.
    fn post_v1(
        &self,
        request: KernelWireRequest,
    ) -> impl Future<Output = Result<KernelWireResponse, KernelTransportError>> + Send;
}

/// Primary production `K2` transport: TLS 1.3 mutual SPIFFE X.509-SVID authentication over
/// `https://` backed by [`ReloadingSpiffeClientConfig`], with structurally zero `Authorization`
/// header (`nexus_v2#137` `N51a`).
#[derive(Clone)]
pub struct SpiffeMtlsTransport {
    base_url: ParsedHttpUrl,
    server_name: ServerName<'static>,
    mtls: Arc<ReloadingSpiffeClientConfig>,
    timeout: Duration,
    max_response_bytes: usize,
}

impl SpiffeMtlsTransport {
    /// Constructs a validated SPIFFE mTLS transport.
    ///
    /// Strictly requires `https://` (plain `http://` is refused even on loopback).
    pub fn new(
        kernel_base_url: &str,
        mtls: Arc<ReloadingSpiffeClientConfig>,
        timeout: Duration,
    ) -> Result<Self, KernelTransportError> {
        validate_timeout(timeout)?;
        let base_url = ParsedHttpUrl::parse(kernel_base_url, "kernelBaseUrl", false).map_err(
            |_| KernelTransportError::InvalidConfig {
                field: "kernelBaseUrl",
                reason: "SPIFFE mTLS transport requires a valid https:// URL without credentials",
            },
        )?;
        let server_name = ServerName::try_from(base_url.host.clone()).map_err(|_| {
            KernelTransportError::InvalidConfig {
                field: "kernelBaseUrl",
                reason: "host is not a valid TLS ServerName",
            }
        })?;
        Ok(Self {
            base_url,
            server_name,
            mtls,
            timeout,
            max_response_bytes: MAX_KERNEL_RESPONSE_BYTES,
        })
    }

    /// Overrides the inbound response byte limit (clamped to `1..=MAX_KERNEL_RESPONSE_BYTES`).
    pub fn with_max_response_bytes(
        mut self,
        max_bytes: usize,
    ) -> Result<Self, KernelTransportError> {
        if max_bytes == 0 || max_bytes > MAX_KERNEL_RESPONSE_BYTES {
            return Err(KernelTransportError::InvalidConfig {
                field: "maxResponseBytes",
                reason: "must be between 1 byte and 1 MiB",
            });
        }
        self.max_response_bytes = max_bytes;
        Ok(self)
    }

    /// Borrows the underlying file-reloading SPIFFE mTLS provider.
    #[must_use]
    pub fn mtls(&self) -> &ReloadingSpiffeClientConfig {
        self.mtls.as_ref()
    }

    /// Normalized base URL (never containing credentials).
    #[must_use]
    pub fn base_url(&self) -> String {
        format_base_url(&self.base_url)
    }
}

impl KernelTransport for SpiffeMtlsTransport {
    async fn post_v1(
        &self,
        request: KernelWireRequest,
    ) -> Result<KernelWireResponse, KernelTransportError> {
        validate_route_segment(&request.route)?;
        if request.body.len() > MAX_KERNEL_REQUEST_BYTES {
            return Err(KernelTransportError::RequestTooLarge {
                limit_bytes: MAX_KERNEL_REQUEST_BYTES,
            });
        }
        if let Some(ref tp) = request.traceparent {
            validate_header_value(tp, "traceparent")?;
        }

        let tls_config = self.mtls.client_config()?;
        let path = format!("{}/v1/{}", self.base_url.base_path, request.route);
        let host_header = self.base_url.host_header();

        // K2 (#137): authenticate strictly via SPIFFE X.509-SVID client certificate — NEVER attach
        // an Authorization header, and omit custom headers ignored by kernel-node.
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(2);
        headers.push(("Content-Type", "application/json"));
        if let Some(ref tp) = request.traceparent {
            headers.push(("traceparent", tp.as_str()));
        }

        let raw_request =
            build_http1_request("POST", &path, &host_header, &headers, Some(&request.body))
                .map_err(map_http1_error)?;
        let connect_addr = self.base_url.connect_addr();

        let response = http1_roundtrip_tls(
            &connect_addr,
            tls_config,
            self.server_name.clone(),
            &raw_request,
            self.timeout,
            self.max_response_bytes,
        )
        .await
        .map_err(map_http1_error)?;

        Ok(KernelWireResponse {
            status: response.status_code,
            traceparent: response.traceparent,
            body: response.body,
        })
    }
}

/// Source supplying an OIDC `Authorization: Bearer <jwt>` token for explicit opt-in pre-`N51a`
/// [`BearerHttpTransport`] (`shortcut: remove once nexus_v2#137 merges SPIFFE mTLS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BearerTokenSource {
    /// Mounted token file re-read on each call (supports projected JWT rotation).
    File(PathBuf),
    /// In-memory ephemeral Bearer JWT (used by offline & live loopback verification tests).
    Static(Redacted<String>),
}

impl BearerTokenSource {
    /// Reads and validates the Bearer token, rejecting empty strings and header-injection bytes.
    pub fn load_token(&self) -> Result<Redacted<String>, KernelTransportError> {
        let raw = match self {
            Self::Static(token) => token.expose().to_owned(),
            Self::File(path) => {
                let file =
                    File::open(path).map_err(|_| KernelTransportError::BearerTokenUnavailable {
                        reason: "failed to open kernel Bearer token file",
                    })?;
                let meta =
                    file.metadata()
                        .map_err(|_| KernelTransportError::BearerTokenUnavailable {
                            reason: "failed to stat kernel Bearer token file",
                        })?;
                if !meta.file_type().is_file() {
                    return Err(KernelTransportError::BearerTokenUnavailable {
                        reason: "kernel Bearer token path must be a regular file",
                    });
                }
                if meta.len() > MAX_BEARER_TOKEN_FILE_BYTES {
                    return Err(KernelTransportError::BearerTokenUnavailable {
                        reason: "kernel Bearer token file exceeds 64 KiB bound",
                    });
                }
                let mut text = String::new();
                file.take(MAX_BEARER_TOKEN_FILE_BYTES.saturating_add(1))
                    .read_to_string(&mut text)
                    .map_err(|_| KernelTransportError::BearerTokenUnavailable {
                        reason: "failed to read UTF-8 kernel Bearer token file",
                    })?;
                if text.len() as u64 > MAX_BEARER_TOKEN_FILE_BYTES {
                    return Err(KernelTransportError::BearerTokenUnavailable {
                        reason: "kernel Bearer token file exceeds 64 KiB bound",
                    });
                }
                text
            }
        };
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(KernelTransportError::BearerTokenUnavailable {
                reason: "kernel Bearer token is empty or contains whitespace/control characters",
            });
        }
        Ok(Redacted::new(trimmed.to_owned()))
    }
}

/// Explicit opt-in loopback-only pre-`N51a` / test kernel transport sending
/// `Authorization: Bearer <jwt>` with zero TLS client certificate (`nexus_v2#137` client cert XOR
/// Bearer).
///
/// Permits ONLY numeric loopback plain `http://127.0.0.1:<port>` and `http://[::1]:<port>` for
/// live local verification against `nexus_v2@main` before `#137` adds SPIFFE mTLS. Strictly
/// refuses `https://` (preventing hostname-only TLS without SPIFFE ID pinning), `http://localhost`,
/// and every non-loopback host.
///
/// shortcut: retire BearerHttpTransport once nexus_v2 #137 (N51a) merges SPIFFE mTLS onto nexus_v2 main
#[derive(Clone)]
pub struct BearerHttpTransport {
    base_url: ParsedHttpUrl,
    token_source: BearerTokenSource,
    caller_subject: Option<String>,
    timeout: Duration,
    max_response_bytes: usize,
}

impl BearerHttpTransport {
    /// Constructs a validated opt-in loopback-only `BearerHttp` transport.
    ///
    /// Permits ONLY numeric loopback plain `http://127.0.0.1:<port>` and `http://[::1]:<port>`.
    /// Refuses `https://`, `http://localhost`, and all non-loopback hosts.
    pub fn new(
        kernel_base_url: &str,
        token_source: BearerTokenSource,
        caller_subject: Option<String>,
        timeout: Duration,
    ) -> Result<Self, KernelTransportError> {
        validate_timeout(timeout)?;
        let base_url =
            ParsedHttpUrl::parse(kernel_base_url, "kernelBaseUrl", true).map_err(|_| {
                KernelTransportError::InvalidConfig {
                    field: "kernelBaseUrl",
                    reason: "BearerHttp requires numeric loopback http://127.0.0.1 or http://[::1] without credentials",
                }
            })?;
        if base_url.is_https || !is_numeric_loopback_host(&base_url.host) {
            return Err(KernelTransportError::InvalidConfig {
                field: "kernelBaseUrl",
                reason: "BearerHttp permits only numeric loopback plain http://127.0.0.1 or http://[::1] (production https:// requires SPIFFE mTLS)",
            });
        }
        if let Some(ref subj) = caller_subject
            && !is_valid_caller_subject(subj)
        {
            return Err(KernelTransportError::InvalidConfig {
                field: "callerSubject",
                reason: "callerSubject must be 1..=256 printable non-whitespace characters",
            });
        }

        Ok(Self {
            base_url,
            token_source,
            caller_subject,
            timeout,
            max_response_bytes: MAX_KERNEL_RESPONSE_BYTES,
        })
    }

    /// Overrides the inbound response byte limit (clamped to `1..=MAX_KERNEL_RESPONSE_BYTES`).
    pub fn with_max_response_bytes(
        mut self,
        max_bytes: usize,
    ) -> Result<Self, KernelTransportError> {
        if max_bytes == 0 || max_bytes > MAX_KERNEL_RESPONSE_BYTES {
            return Err(KernelTransportError::InvalidConfig {
                field: "maxResponseBytes",
                reason: "must be between 1 byte and 1 MiB",
            });
        }
        self.max_response_bytes = max_bytes;
        Ok(self)
    }

    /// Normalized base URL (never containing credentials).
    #[must_use]
    pub fn base_url(&self) -> String {
        format_base_url(&self.base_url)
    }

    /// Optional explicit caller subject (`sub` claim of the test edge JWT) for Gate receipt binding.
    #[must_use]
    pub fn caller_subject(&self) -> Option<&str> {
        self.caller_subject.as_deref()
    }
}

impl KernelTransport for BearerHttpTransport {
    async fn post_v1(
        &self,
        request: KernelWireRequest,
    ) -> Result<KernelWireResponse, KernelTransportError> {
        validate_route_segment(&request.route)?;
        if request.body.len() > MAX_KERNEL_REQUEST_BYTES {
            return Err(KernelTransportError::RequestTooLarge {
                limit_bytes: MAX_KERNEL_REQUEST_BYTES,
            });
        }
        if let Some(ref tp) = request.traceparent {
            validate_header_value(tp, "traceparent")?;
        }

        let token = self.token_source.load_token()?;
        let auth_header = format!("Bearer {}", token.expose());
        let path = format!("{}/v1/{}", self.base_url.base_path, request.route);
        let host_header = self.base_url.host_header();

        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(3);
        headers.push(("Content-Type", "application/json"));
        headers.push(("Authorization", auth_header.as_str()));
        if let Some(ref tp) = request.traceparent {
            headers.push(("traceparent", tp.as_str()));
        }

        let raw_request =
            build_http1_request("POST", &path, &host_header, &headers, Some(&request.body))
                .map_err(map_http1_error)?;
        let connect_addr = self.base_url.connect_addr();

        let response = http1_roundtrip_plain(
            &connect_addr,
            &raw_request,
            self.timeout,
            self.max_response_bytes,
        )
        .await
        .map_err(map_http1_error)?;

        Ok(KernelWireResponse {
            status: response.status_code,
            traceparent: response.traceparent,
            body: response.body,
        })
    }
}

/// Unified concrete kernel transport shared by `WS8a`, `WS8b`, and `WS8c`.
#[derive(Clone)]
pub enum HttpKernelTransport {
    /// Primary production `K2` mode: TLS 1.3 SPIFFE X.509-SVID mTLS over `https://` (zero Bearer).
    SpiffeMtls(SpiffeMtlsTransport),
    /// Explicit opt-in loopback-only pre-`N51a` / test mode: `Authorization: Bearer <jwt>` over
    /// numeric loopback `http://127.0.0.1` / `http://[::1]` (zero client cert).
    BearerHttp(BearerHttpTransport),
}

impl HttpKernelTransport {
    /// Builds the primary production `SpiffeMtls` transport.
    pub fn spiffe_mtls(
        kernel_base_url: &str,
        mtls: Arc<ReloadingSpiffeClientConfig>,
        timeout: Duration,
    ) -> Result<Self, KernelTransportError> {
        Ok(Self::SpiffeMtls(SpiffeMtlsTransport::new(
            kernel_base_url,
            mtls,
            timeout,
        )?))
    }

    /// Builds the explicit opt-in loopback-only `BearerHttp` transport.
    pub fn bearer_http(
        kernel_base_url: &str,
        token_source: BearerTokenSource,
        caller_subject: Option<String>,
        timeout: Duration,
    ) -> Result<Self, KernelTransportError> {
        Ok(Self::BearerHttp(BearerHttpTransport::new(
            kernel_base_url,
            token_source,
            caller_subject,
            timeout,
        )?))
    }

    /// Builds an [`HttpKernelTransport`] from a validated [`KernelTransportConfig`], lazily loading
    /// SPIFFE mTLS credentials so container CSI mount races do not crash-loop startup.
    pub fn from_config(config: &KernelTransportConfig) -> Result<Self, KernelTransportError> {
        match &config.auth {
            KernelAuthConfig::SpiffeMtls(spiffe) => {
                let mtls = Arc::new(ReloadingSpiffeClientConfig::new_lazy(spiffe.clone()));
                Self::spiffe_mtls(&config.base_url, mtls, config.timeout)
            }
            KernelAuthConfig::BearerHttp {
                token_source,
                caller_subject,
            } => Self::bearer_http(
                &config.base_url,
                token_source.clone(),
                caller_subject.clone(),
                config.timeout,
            ),
        }
    }

    /// Overrides the inbound response byte limit (clamped to `1..=MAX_KERNEL_RESPONSE_BYTES`).
    pub fn with_max_response_bytes(self, max_bytes: usize) -> Result<Self, KernelTransportError> {
        match self {
            Self::SpiffeMtls(t) => Ok(Self::SpiffeMtls(t.with_max_response_bytes(max_bytes)?)),
            Self::BearerHttp(t) => Ok(Self::BearerHttp(t.with_max_response_bytes(max_bytes)?)),
        }
    }

    /// Returns the underlying SPIFFE mTLS config loader when operating in `SpiffeMtls` mode.
    #[must_use]
    pub fn spiffe_mtls_loader(&self) -> Option<&ReloadingSpiffeClientConfig> {
        match self {
            Self::SpiffeMtls(t) => Some(t.mtls()),
            Self::BearerHttp(_) => None,
        }
    }

    /// Returns the authenticated caller subject used by `kernel-node` to derive the Gate record
    /// key (`expected_client_spiffe_id` in `SpiffeMtls` mode, or explicit test subject in
    /// `BearerHttp` mode).
    #[must_use]
    pub fn caller_subject(&self) -> Option<&str> {
        match self {
            Self::SpiffeMtls(t) => Some(t.mtls().expected_client_spiffe_id()),
            Self::BearerHttp(t) => t.caller_subject(),
        }
    }

    /// Normalized base URL (never containing credentials).
    #[must_use]
    pub fn base_url(&self) -> String {
        match self {
            Self::SpiffeMtls(t) => t.base_url(),
            Self::BearerHttp(t) => t.base_url(),
        }
    }

    /// Returns `true` iff operating in primary production `SpiffeMtls` mode.
    #[must_use]
    pub const fn is_spiffe_mtls(&self) -> bool {
        matches!(self, Self::SpiffeMtls(_))
    }
}

impl KernelTransport for HttpKernelTransport {
    async fn post_v1(
        &self,
        request: KernelWireRequest,
    ) -> Result<KernelWireResponse, KernelTransportError> {
        match self {
            Self::SpiffeMtls(t) => t.post_v1(request).await,
            Self::BearerHttp(t) => t.post_v1(request).await,
        }
    }
}

/// Exclusive authentication mode for connecting to `kernel-node` (`nexus_v2#137` XOR invariant).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelAuthConfig {
    /// Primary production `K2` mode: SPIFFE X.509-SVID mTLS over `https://`.
    SpiffeMtls(SpiffeMtlsConfig),
    /// Explicit opt-in loopback-only pre-`N51a` / test mode: OIDC `Authorization: Bearer <jwt>`
    /// over numeric loopback plain `http://127.0.0.1` / `http://[::1]` only.
    BearerHttp {
        token_source: BearerTokenSource,
        caller_subject: Option<String>,
    },
}

/// Validated kernel Client API transport configuration shared by `WS8a`, `WS8b`, and `WS8c`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelTransportConfig {
    pub base_url: String,
    pub timeout: Duration,
    pub auth: KernelAuthConfig,
}

impl KernelTransportConfig {
    /// Constructs a primary production SPIFFE X.509-SVID mTLS [`KernelTransportConfig`].
    pub fn spiffe_mtls(
        kernel_base_url: impl AsRef<str>,
        spiffe: SpiffeMtlsConfig,
        timeout: Duration,
    ) -> Result<Self, KernelTransportError> {
        Self::from_exclusive_auth(kernel_base_url.as_ref(), timeout, Some(spiffe), None)
    }

    /// Constructs an explicit opt-in loopback-only pre-`N51a` / test [`KernelTransportConfig`]
    /// using Bearer JWT auth over numeric loopback plain `http://127.0.0.1` / `http://[::1]`.
    pub fn bearer_http(
        kernel_base_url: impl AsRef<str>,
        token_source: BearerTokenSource,
        caller_subject: Option<String>,
        timeout: Duration,
    ) -> Result<Self, KernelTransportError> {
        Self::from_exclusive_auth(
            kernel_base_url.as_ref(),
            timeout,
            None,
            Some((token_source, caller_subject)),
        )
    }

    /// Returns the authenticated caller subject (`expected_client_spiffe_id` in `SpiffeMtls` mode,
    /// or explicit test subject in `BearerHttp` mode).
    #[must_use]
    pub fn caller_subject(&self) -> Option<&str> {
        match &self.auth {
            KernelAuthConfig::SpiffeMtls(s) => Some(&s.expected_client_spiffe_id),
            KernelAuthConfig::BearerHttp { caller_subject, .. } => caller_subject.as_deref(),
        }
    }

    /// Constructs a validated [`KernelTransportConfig`] enforcing strict client-cert XOR Bearer:
    /// passing both `Some(spiffe)` and `Some(bearer)` fails closed with
    /// [`KernelTransportError::AuthModeConflict`], and passing neither fails closed with
    /// [`KernelTransportError::InvalidConfig`].
    pub fn from_exclusive_auth(
        kernel_base_url: &str,
        timeout: Duration,
        spiffe: Option<SpiffeMtlsConfig>,
        bearer: Option<(BearerTokenSource, Option<String>)>,
    ) -> Result<Self, KernelTransportError> {
        validate_timeout(timeout)?;
        match (spiffe, bearer) {
            (Some(_), Some(_)) => Err(KernelTransportError::AuthModeConflict),
            (None, None) => Err(KernelTransportError::InvalidConfig {
                field: "kernelAuth",
                reason: "must configure either SPIFFE mTLS or explicit opt-in loopback BearerHttp (never neither)",
            }),
            (Some(spiffe_cfg), None) => {
                let parsed = ParsedHttpUrl::parse(kernel_base_url, "kernelBaseUrl", false)
                    .map_err(|_| KernelTransportError::InvalidConfig {
                        field: "kernelBaseUrl",
                        reason: "SPIFFE mTLS requires a valid https:// URL without credentials",
                    })?;
                let _ = ServerName::try_from(parsed.host.clone()).map_err(|_| {
                    KernelTransportError::InvalidConfig {
                        field: "kernelBaseUrl",
                        reason: "host is not a valid TLS ServerName",
                    }
                })?;
                Ok(Self {
                    base_url: format_base_url(&parsed),
                    timeout,
                    auth: KernelAuthConfig::SpiffeMtls(spiffe_cfg),
                })
            }
            (None, Some((token_source, caller_subject))) => {
                let parsed = ParsedHttpUrl::parse(kernel_base_url, "kernelBaseUrl", true)
                    .map_err(|_| KernelTransportError::InvalidConfig {
                        field: "kernelBaseUrl",
                        reason: "BearerHttp requires numeric loopback plain http://127.0.0.1 or http://[::1] without credentials",
                    })?;
                if parsed.is_https || !is_numeric_loopback_host(&parsed.host) {
                    return Err(KernelTransportError::InvalidConfig {
                        field: "kernelBaseUrl",
                        reason: "BearerHttp permits only numeric loopback plain http://127.0.0.1 or http://[::1] (production https:// requires SPIFFE mTLS)",
                    });
                }
                if let Some(ref subj) = caller_subject
                    && !is_valid_caller_subject(subj)
                {
                    return Err(KernelTransportError::InvalidConfig {
                        field: "callerSubject",
                        reason: "callerSubject must be 1..=256 printable non-whitespace characters",
                    });
                }
                Ok(Self {
                    base_url: format_base_url(&parsed),
                    timeout,
                    auth: KernelAuthConfig::BearerHttp {
                        token_source,
                        caller_subject,
                    },
                })
            }
        }
    }

    /// Loads exclusive kernel authentication from environment variables shared across `WS8a`,
    /// `WS8b`, and `WS8c`:
    /// - Default (`WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE` unset or `"spiffe-mtls"`): **SPIFFE mTLS
    ///   ONLY** over `https://` (`WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE`,
    ///   `WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE`, `WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE`,
    ///   `WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID`, `WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID`).
    ///   Never falls back to Bearer mode; configuring `WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE`
    ///   or `WORKSPACE_CONTROLLER_KERNEL_CA_BUNDLE_FILE` fails closed with
    ///   [`KernelTransportError::AuthModeConflict`].
    /// - Explicit test opt-in (`WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE=bearer-loopback`): permits
    ///   ONLY numeric loopback plain `http://127.0.0.1` / `http://[::1]` with
    ///   `WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE` (and optional
    ///   `WORKSPACE_CONTROLLER_KERNEL_CALLER_SUBJECT`), refusing any SPIFFE env var, any CA bundle
    ///   env var, and any `https://` or non-loopback URL.
    pub fn from_env_exclusive<F>(
        kernel_base_url: &str,
        timeout: Duration,
        env_lookup: F,
    ) -> Result<Self, KernelTransportError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |key: &str| -> Option<String> {
            env_lookup(key).and_then(|raw| {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            })
        };

        let raw_mode = non_empty(KERNEL_AUTH_MODE_ENV);
        let svid_cert = non_empty("WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE");
        let svid_key = non_empty("WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE");
        let trust_bundle = non_empty("WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE");
        let controller_id = non_empty("WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID");
        let kernel_id = non_empty("WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID");
        let any_spiffe = svid_cert.is_some()
            || svid_key.is_some()
            || trust_bundle.is_some()
            || controller_id.is_some()
            || kernel_id.is_some();

        let bearer_file = non_empty("WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE");
        let ca_bundle = non_empty("WORKSPACE_CONTROLLER_KERNEL_CA_BUNDLE_FILE");
        let caller_subject = non_empty("WORKSPACE_CONTROLLER_KERNEL_CALLER_SUBJECT");

        if any_spiffe && (bearer_file.is_some() || ca_bundle.is_some()) {
            return Err(KernelTransportError::AuthModeConflict);
        }

        match raw_mode.as_deref() {
            None | Some("spiffe-mtls") => {
                if bearer_file.is_some() || ca_bundle.is_some() {
                    return Err(KernelTransportError::AuthModeConflict);
                }
                let spiffe = SpiffeMtlsConfig::new(
                    PathBuf::from(svid_cert.ok_or(KernelTransportError::InvalidConfig {
                        field: "spiffeSvidCertFile",
                        reason: "must be configured when SPIFFE mTLS is enabled",
                    })?),
                    PathBuf::from(svid_key.ok_or(KernelTransportError::InvalidConfig {
                        field: "spiffeSvidKeyFile",
                        reason: "must be configured when SPIFFE mTLS is enabled",
                    })?),
                    PathBuf::from(trust_bundle.ok_or(KernelTransportError::InvalidConfig {
                        field: "spiffeTrustBundleFile",
                        reason: "must be configured when SPIFFE mTLS is enabled",
                    })?),
                    controller_id.ok_or(KernelTransportError::InvalidConfig {
                        field: "controllerSpiffeId",
                        reason: "must be configured via core.controllerSpiffeId (W7)",
                    })?,
                    kernel_id.ok_or(KernelTransportError::InvalidConfig {
                        field: "kernelSpiffeId",
                        reason: "must be configured via core.kernelSpiffeId (W7)",
                    })?,
                )?;
                Self::from_exclusive_auth(kernel_base_url, timeout, Some(spiffe), None)
            }
            Some("bearer-loopback") => {
                if any_spiffe {
                    return Err(KernelTransportError::AuthModeConflict);
                }
                if ca_bundle.is_some() {
                    return Err(KernelTransportError::InvalidConfig {
                        field: "kernelCaBundleFile",
                        reason: "bearer-loopback permits only numeric loopback plain http:// (CA bundle / https:// is forbidden)",
                    });
                }
                let token_path = bearer_file.ok_or(KernelTransportError::InvalidConfig {
                    field: "kernelBearerTokenFile",
                    reason: "WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE is required when WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE=bearer-loopback",
                })?;
                Self::from_exclusive_auth(
                    kernel_base_url,
                    timeout,
                    None,
                    Some((
                        BearerTokenSource::File(PathBuf::from(token_path)),
                        caller_subject,
                    )),
                )
            }
            Some(_) => Err(KernelTransportError::InvalidConfig {
                field: "kernelAuthMode",
                reason: "WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE must be `spiffe-mtls` or `bearer-loopback`",
            }),
        }
    }
}

fn is_valid_caller_subject(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 256
        && !raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

/// Returns the active OpenTelemetry span context formatted as W3C `traceparent`
/// (`00-<trace_id>-<span_id>-<flags>`), or `None` when no valid span is active.
#[must_use]
pub fn current_traceparent() -> Option<String> {
    let cx = opentelemetry::Context::current();
    let span = cx.span();
    let sc = span.span_context();
    if !sc.is_valid() {
        return None;
    }
    Some(format!(
        "00-{}-{}-{:02x}",
        sc.trace_id(),
        sc.span_id(),
        sc.trace_flags().to_u8()
    ))
}

/// Encodes `value` into exact RFC 8785 canonical JSON matching `nexus_v2` `kernel-core::canonical`:
/// - Object keys ordered by UTF-16 code units (RFC 8785 §3.2.3).
/// - Integers strictly within `-2^53..=2^53` (floats and out-of-range integers refused).
/// - Bounded recursion depth (128).
/// - Exact RFC 8785 string escapes (`\"`, `\\`, `\b`, `\t`, `\n`, `\f`, `\r`, `\u00xx`).
pub fn canonical_json_bytes(value: &serde_json::Value) -> Result<Vec<u8>, &'static str> {
    let mut out = String::new();
    write_canonical_value(value, 0, &mut out)?;
    Ok(out.into_bytes())
}

fn write_canonical_value(
    value: &serde_json::Value,
    depth: usize,
    out: &mut String,
) -> Result<(), &'static str> {
    if depth > MAX_CANONICAL_DEPTH {
        return Err("JSON nesting exceeds maximum canonical depth");
    }
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(true) => out.push_str("true"),
        serde_json::Value::Bool(false) => out.push_str("false"),
        serde_json::Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                if !(MIN_CANONICAL_SIGNED_INT..=MAX_CANONICAL_SIGNED_INT).contains(&i) {
                    return Err("JSON integer outside RFC 8785 ±2^53 range");
                }
                out.push_str(&i.to_string());
            } else if let Some(u) = num.as_u64() {
                let max_u64 = u64::try_from(MAX_CANONICAL_SIGNED_INT).unwrap_or(1_u64 << 53);
                if u > max_u64 {
                    return Err("JSON integer outside RFC 8785 ±2^53 range");
                }
                out.push_str(&u.to_string());
            } else {
                return Err("floating-point JSON numbers are forbidden by nexus_v2 canonical JSON");
            }
        }
        serde_json::Value::String(s) => write_canonical_string(s, out),
        serde_json::Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, depth + 1, out)?;
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut sorted: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            sorted.sort_unstable_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_string(k, out);
                out.push(':');
                write_canonical_value(v, depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_canonical_string(s: &str, out: &mut String) {
    use core::fmt::Write as _;
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\0'..='\u{1f}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            _ => out.push(c),
        }
    }
    out.push('"');
}

/// Encodes raw bytes as strict lowercase hexadecimal (matching `nexus_v2` `kernel-keys`).
#[must_use]
pub fn encode_lowercase_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Decodes strict lowercase hexadecimal bytes (rejecting uppercase hex, odd lengths, and any
/// non-hex character, matching `nexus_v2` `kernel_keys::unhex`).
#[must_use]
pub fn decode_lowercase_hex(raw: &str) -> Option<Vec<u8>> {
    let bytes = raw.as_bytes();
    let (chunks, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for pair in chunks {
        let hi = decode_lower_nibble(pair[0])?;
        let lo = decode_lower_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn decode_lower_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Sanitizes untrusted peer text into a bounded single-line printable string.
#[must_use]
pub fn sanitize_wire_snippet(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_WIRE_SNIPPET_LEN)
        .collect()
}

fn validate_timeout(timeout: Duration) -> Result<(), KernelTransportError> {
    if timeout < MIN_KERNEL_API_TIMEOUT || timeout > MAX_KERNEL_API_TIMEOUT {
        return Err(KernelTransportError::InvalidConfig {
            field: "kernelTimeout",
            reason: "must be between 50ms and 60s",
        });
    }
    Ok(())
}

fn validate_route_segment(route: &str) -> Result<(), KernelTransportError> {
    if route.is_empty()
        || route.len() > MAX_ROUTE_SEGMENT_LEN
        || !route
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(KernelTransportError::InvalidConfig {
            field: "route",
            reason: "route must be a single lowercase kebab-case segment (1..=64 chars)",
        });
    }
    Ok(())
}

fn validate_header_value(val: &str, field: &'static str) -> Result<(), KernelTransportError> {
    if val.is_empty() || val.len() > 256 || val.bytes().any(|b| b.is_ascii_control() || b == b'\0')
    {
        return Err(KernelTransportError::InvalidConfig {
            field,
            reason: "header value is empty, too long, or contains control characters",
        });
    }
    Ok(())
}

fn format_base_url(parsed: &ParsedHttpUrl) -> String {
    let scheme = if parsed.is_https { "https" } else { "http" };
    format!("{scheme}://{}{}", parsed.host_header(), parsed.base_path)
}

fn map_http1_error(err: Http1Error) -> KernelTransportError {
    match err {
        Http1Error::ConnectFailed => KernelTransportError::ConnectFailed,
        Http1Error::TlsHandshakeFailed => KernelTransportError::TlsHandshakeFailed,
        Http1Error::Timeout => KernelTransportError::Timeout,
        Http1Error::Io => KernelTransportError::Io,
        Http1Error::ResponseTooLarge { limit_bytes } => {
            KernelTransportError::ResponseTooLarge { limit_bytes }
        }
        Http1Error::MalformedResponse(reason) => KernelTransportError::MalformedResponse { reason },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn exclusive_auth_config_rejects_both_spiffe_and_bearer_or_neither() {
        let spiffe = SpiffeMtlsConfig::new(
            PathBuf::from("svid.pem"),
            PathBuf::from("svid.key"),
            PathBuf::from("bundle.pem"),
            "spiffe://trust.example.org/workspace-controller",
            "spiffe://trust.example.org/core/kernel",
        )
        .unwrap();
        let bearer = (
            BearerTokenSource::Static(Redacted::new("jwt.payload.sig".to_owned())),
            None,
        );

        let conflict = KernelTransportConfig::from_exclusive_auth(
            "https://127.0.0.1:8443",
            Duration::from_secs(5),
            Some(spiffe.clone()),
            Some(bearer.clone()),
        );
        assert_eq!(
            conflict.unwrap_err(),
            KernelTransportError::AuthModeConflict
        );

        let neither = KernelTransportConfig::from_exclusive_auth(
            "https://127.0.0.1:8443",
            Duration::from_secs(5),
            None,
            None,
        );
        assert_eq!(
            neither.unwrap_err().code(),
            "kernel-transport-invalid-config"
        );

        // SpiffeMtls strictly rejects http:// even on loopback.
        assert!(
            KernelTransportConfig::from_exclusive_auth(
                "http://127.0.0.1:8080",
                Duration::from_secs(5),
                Some(spiffe.clone()),
                None,
            )
            .is_err()
        );
        assert!(
            KernelTransportConfig::from_exclusive_auth(
                "https://127.0.0.1:8443",
                Duration::from_secs(5),
                Some(spiffe),
                None,
            )
            .is_ok()
        );

        // BearerHttp allows ONLY numeric loopback plain http:// (refuses https://, localhost, and remote http://).
        assert!(
            KernelTransportConfig::from_exclusive_auth(
                "http://127.0.0.1:8080",
                Duration::from_secs(5),
                None,
                Some(bearer.clone()),
            )
            .is_ok()
        );
        assert!(
            KernelTransportConfig::from_exclusive_auth(
                "http://[::1]:8080",
                Duration::from_secs(5),
                None,
                Some(bearer.clone()),
            )
            .is_ok()
        );
        assert!(
            KernelTransportConfig::from_exclusive_auth(
                "https://127.0.0.1:8443",
                Duration::from_secs(5),
                None,
                Some(bearer.clone()),
            )
            .is_err()
        );
        assert!(
            KernelTransportConfig::from_exclusive_auth(
                "http://localhost:8080",
                Duration::from_secs(5),
                None,
                Some(bearer.clone()),
            )
            .is_err()
        );
        assert!(
            KernelTransportConfig::from_exclusive_auth(
                "http://kernel.internal:8080",
                Duration::from_secs(5),
                None,
                Some(bearer),
            )
            .is_err()
        );
    }

    #[test]
    fn env_exclusive_blocks_silent_bearer_fallback_and_enforces_loopback_opt_in() {
        // 1. Mixed SPIFFE + Bearer -> AuthModeConflict.
        let mut mixed = BTreeMap::new();
        mixed.insert(
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE".to_owned(),
            "svid.pem".to_owned(),
        );
        mixed.insert(
            "WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE".to_owned(),
            "token.jwt".to_owned(),
        );
        assert_eq!(
            KernelTransportConfig::from_env_exclusive(
                "https://127.0.0.1:8443",
                Duration::from_secs(5),
                |k| mixed.get(k).cloned(),
            )
            .unwrap_err(),
            KernelTransportError::AuthModeConflict
        );

        // 2. Missing SPIFFE env vars + Bearer token WITHOUT explicit bearer-loopback mode
        //    MUST fail closed (never silently falling into Bearer mode in production).
        let mut silent_bearer = BTreeMap::new();
        silent_bearer.insert(
            "WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE".to_owned(),
            "token.jwt".to_owned(),
        );
        assert_eq!(
            KernelTransportConfig::from_env_exclusive(
                "https://kernel.internal:8443",
                Duration::from_secs(5),
                |k| silent_bearer.get(k).cloned(),
            )
            .unwrap_err(),
            KernelTransportError::AuthModeConflict
        );
        assert_eq!(
            KernelTransportConfig::from_env_exclusive(
                "http://127.0.0.1:8080",
                Duration::from_secs(5),
                |k| silent_bearer.get(k).cloned(),
            )
            .unwrap_err(),
            KernelTransportError::AuthModeConflict
        );

        // 3. Explicit WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE=bearer-loopback rejects https://
        //    and non-loopback hosts, and accepts ONLY numeric loopback http://127.0.0.1 / [::1].
        let mut explicit_loopback = BTreeMap::new();
        explicit_loopback.insert(
            KERNEL_AUTH_MODE_ENV.to_owned(),
            "bearer-loopback".to_owned(),
        );
        explicit_loopback.insert(
            "WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE".to_owned(),
            "token.jwt".to_owned(),
        );
        explicit_loopback.insert(
            "WORKSPACE_CONTROLLER_KERNEL_CALLER_SUBJECT".to_owned(),
            "workspace-controller".to_owned(),
        );
        assert!(
            KernelTransportConfig::from_env_exclusive(
                "https://kernel.internal:8443",
                Duration::from_secs(5),
                |k| explicit_loopback.get(k).cloned(),
            )
            .is_err()
        );
        assert!(
            KernelTransportConfig::from_env_exclusive(
                "https://127.0.0.1:8443",
                Duration::from_secs(5),
                |k| explicit_loopback.get(k).cloned(),
            )
            .is_err()
        );
        let ok_loopback = KernelTransportConfig::from_env_exclusive(
            "http://127.0.0.1:8080",
            Duration::from_secs(5),
            |k| explicit_loopback.get(k).cloned(),
        )
        .unwrap();
        assert_eq!(ok_loopback.caller_subject(), Some("workspace-controller"));

        // 4. Unknown auth mode fails closed.
        let mut bad_mode = explicit_loopback;
        bad_mode.insert(KERNEL_AUTH_MODE_ENV.to_owned(), "bearer-https".to_owned());
        assert!(
            KernelTransportConfig::from_env_exclusive(
                "http://127.0.0.1:8080",
                Duration::from_secs(5),
                |k| bad_mode.get(k).cloned(),
            )
            .is_err()
        );
    }

    #[test]
    fn canonical_json_matches_rfc8785_and_rejects_floats_and_out_of_range_ints() {
        let val = serde_json::json!({
            "key": "ws-1",
            "facts": {"ok": true, "n": 42},
            "factory": "acme",
            "block": "check"
        });
        let encoded = canonical_json_bytes(&val).unwrap();
        assert_eq!(
            core::str::from_utf8(&encoded).unwrap(),
            r#"{"block":"check","factory":"acme","facts":{"n":42,"ok":true},"key":"ws-1"}"#
        );

        // UTF-16 code unit ordering: U+E000 (0xE000) sorts AFTER U+10000 (surrogate 0xD800).
        let utf16_val = serde_json::json!({
            "\u{E000}": 1,
            "\u{10000}": 2
        });
        let utf16_encoded = canonical_json_bytes(&utf16_val).unwrap();
        assert_eq!(
            core::str::from_utf8(&utf16_encoded).unwrap(),
            "{\"\u{10000}\":2,\"\u{E000}\":1}"
        );

        // Floats and integers above 2^53 are rejected.
        assert!(canonical_json_bytes(&serde_json::json!({"t": 1.5})).is_err());
        assert!(
            canonical_json_bytes(&serde_json::json!({"t": 9_007_199_254_740_993_u64})).is_err()
        );
    }

    #[test]
    fn error_envelope_parser_decodes_refusals_and_failures() {
        assert_eq!(
            parse_kernel_error_envelope(403, br#"{"refused":"gate-denied"}"#),
            KernelErrorEnvelope::Refused {
                refused: "gate-denied".to_owned(),
            }
        );
        assert_eq!(
            parse_kernel_error_envelope(401, br#"{"refused":"token-audience"}"#),
            KernelErrorEnvelope::Refused {
                refused: "token-audience".to_owned(),
            }
        );
        assert_eq!(
            parse_kernel_error_envelope(
                400,
                br#"{"code":"journal-key-conflict-digest","class":"invalid"}"#
            ),
            KernelErrorEnvelope::Failure {
                code: "journal-key-conflict-digest".to_owned(),
                class: "invalid".to_owned(),
            }
        );
        assert_eq!(
            parse_kernel_error_envelope(
                409,
                br#"{"code":"journal-key-conflict-digest","class":"invalid"}"#
            ),
            KernelErrorEnvelope::Failure {
                code: "journal-key-conflict-digest".to_owned(),
                class: "invalid".to_owned(),
            }
        );
        assert_eq!(
            parse_kernel_error_envelope(
                503,
                br#"{"code":"journal-unavailable","class":"unavailable"}"#
            ),
            KernelErrorEnvelope::Failure {
                code: "journal-unavailable".to_owned(),
                class: "unavailable".to_owned(),
            }
        );
        assert_eq!(
            parse_kernel_error_envelope(
                503,
                br#"{"code":"signer-unavailable","class":"unavailable"}"#
            ),
            KernelErrorEnvelope::Failure {
                code: "signer-unavailable".to_owned(),
                class: "unavailable".to_owned(),
            }
        );
    }

    #[test]
    fn hex_codec_enforces_strict_lowercase() {
        assert_eq!(encode_lowercase_hex(&[0x0a, 0xff]), "0aff");
        assert_eq!(decode_lowercase_hex("0aff"), Some(vec![0x0a, 0xff]));
        assert_eq!(decode_lowercase_hex("0AFF"), None);
        assert_eq!(decode_lowercase_hex("abc"), None);
    }
}
