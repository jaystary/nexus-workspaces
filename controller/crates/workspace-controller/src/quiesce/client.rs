//! Kernel `K4`/`K5` quiesce and open-activity client boundary (`SPEC.md` §§8.1, 8.3; `W34`).
//!
//! Feature: WS8b
//!
//! Built against the `nexus_v2` PR `#143` baseline (`200f7619ed95b8ecd6c28bc06d0c49fecab6ae54`),
//! matching the `N51c` (`nexus_v2#139`) `stream-open`, `stream-quiesce`, and `stream-resume`
//! contracts. Structurally exposes ZERO `Stop`, `Begin`, or `SetMode` operations (`SPEC.md` §8.1).

use core::fmt;
use core::future::Future;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use workspace_model::domain::StreamName;
use workspace_model::error::ErrorClass;
use workspace_model::quantities::is_factory_name;

/// `K4` read-only open-activity query route *(unverified)* (`SPEC.md` §8.3, pending `nexus_v2#139` `N51c`).
pub const ROUTE_STREAM_OPEN: &str = "/v1/stream-open";

/// `K5` idempotent quiesce route *(unverified)* (`SPEC.md` §8.3, pending `nexus_v2#139` `N51c`).
pub const ROUTE_STREAM_QUIESCE: &str = "/v1/stream-quiesce";

/// `K5` idempotent resume route *(unverified)* (`SPEC.md` §8.3, pending `nexus_v2#139` `N51c`).
pub const ROUTE_STREAM_RESUME: &str = "/v1/stream-resume";

/// Default per-call kernel request timeout in seconds *(Vorschlag)*.
pub const DEFAULT_KERNEL_TIMEOUT_SECS: u64 = 5;

/// Minimum permitted kernel request timeout in milliseconds *(Vorschlag)*.
pub const MIN_KERNEL_TIMEOUT_MS: u64 = 50;

/// Maximum permitted kernel request timeout in seconds *(Vorschlag)*.
pub const MAX_KERNEL_TIMEOUT_SECS: u64 = 60;

/// Maximum HTTP response header block size accepted from the kernel (16 KiB).
pub const MAX_KERNEL_HEADER_BYTES: usize = 16 * 1024;

/// Maximum HTTP response body size accepted from the kernel (64 KiB).
pub const MAX_KERNEL_RESPONSE_BYTES: usize = 64 * 1024;

/// Maximum permitted length in bytes of a single HTTP chunk-size header line.
const MAX_CHUNK_LINE_BYTES: usize = 128;

/// Maximum wire bytes read for a chunked HTTP response body (headers excluded).
const MAX_CHUNKED_WIRE_BYTES: usize = MAX_KERNEL_RESPONSE_BYTES * 2;

/// Maximum length of an echoed identifier preserved in error diagnostics.
const MAX_DIAGNOSTIC_IDENT_LEN: usize = 64;

/// Wire request body shared by `stream-open`, `stream-quiesce`, and `stream-resume`
/// *(unverified; pending `nexus_v2#139` `N51c`)*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamIdentityRequest {
    pub factory: String,
    pub stream: String,
}

/// Wire response returned by read-only `K4` `POST /v1/stream-open`
/// *(unverified wire schema; pending `nexus_v2#139` `N51c`)* (`SPEC.md` §§4.6, 8.1, 8.3).
///
/// Every field is mandatory on the wire (zero implicit defaults) so partial or truncated kernel
/// payloads fail closed during deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamOpenStatus {
    pub factory: String,
    pub stream: String,
    pub quiesced: bool,
    pub runs: u64,
    pub holds: u64,
    pub timers: u64,
    pub seq: u64,
}

impl StreamOpenStatus {
    /// Returns `true` iff quiesce is confirmed active (`B-05`) AND zero runs, holds, and timers
    /// remain open (`SPEC.md` §§4.6, 8.3 `K4`, `W34`).
    #[must_use]
    pub const fn is_drained_and_quiesced(&self) -> bool {
        self.quiesced && self.runs == 0 && self.holds == 0 && self.timers == 0
    }
}

/// Wire response returned by idempotent `K5` `POST /v1/stream-quiesce` and `POST /v1/stream-resume`
/// *(unverified wire schema; pending `nexus_v2#139` `N51c`)*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuiesceAck {
    pub factory: String,
    pub stream: String,
    pub quiesced: bool,
    pub seq: u64,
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
    },
    KernelUnavailable {
        operation: &'static str,
        status_code: Option<u16>,
    },
    MalformedResponse {
        operation: &'static str,
    },
    IdentityMismatch {
        operation: &'static str,
        expected_factory: String,
        expected_stream: String,
        actual_factory: String,
        actual_stream: String,
    },
    UnexpectedQuiesceState {
        operation: &'static str,
        expected_quiesced: bool,
        actual_quiesced: bool,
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
            Self::IdentityMismatch { .. } => "quiesce-kernel-identity-mismatch",
            Self::UnexpectedQuiesceState { .. } => "quiesce-kernel-unexpected-state",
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
            | Self::IdentityMismatch { .. }
            | Self::UnexpectedQuiesceState { .. }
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
            } => {
                write!(
                    f,
                    "kernel `{operation}` rejected request (HTTP {status_code})"
                )
            }
            Self::KernelUnavailable {
                operation,
                status_code: Some(code),
            } => {
                write!(f, "kernel `{operation}` unavailable (HTTP {code})")
            }
            Self::KernelUnavailable {
                operation,
                status_code: None,
            } => {
                write!(f, "kernel `{operation}` unavailable")
            }
            Self::MalformedResponse { operation } => {
                write!(f, "kernel `{operation}` returned malformed JSON payload")
            }
            Self::IdentityMismatch {
                operation,
                expected_factory,
                expected_stream,
                actual_factory,
                actual_stream,
            } => write!(
                f,
                "kernel `{operation}` echoed mismatched identity (expected `{expected_factory}/{expected_stream}`, got `{actual_factory}/{actual_stream}`)"
            ),
            Self::UnexpectedQuiesceState {
                operation,
                expected_quiesced,
                actual_quiesced,
            } => write!(
                f,
                "kernel `{operation}` returned quiesced={actual_quiesced}, expected quiesced={expected_quiesced}"
            ),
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
    /// Read-only `K4` query reporting `quiesced` and open run/hold/timer counts for `(factory, stream)`.
    fn stream_open(
        &self,
        factory: &str,
        stream: &str,
    ) -> impl Future<Output = Result<StreamOpenStatus, QuiesceError>> + Send;

    /// Idempotent `K5` call quiescing `(factory, stream)` so new runs are refused.
    fn stream_quiesce(
        &self,
        factory: &str,
        stream: &str,
    ) -> impl Future<Output = Result<QuiesceAck, QuiesceError>> + Send;

    /// Idempotent `K5` call resuming `(factory, stream)` so new runs are admitted again.
    fn stream_resume(
        &self,
        factory: &str,
        stream: &str,
    ) -> impl Future<Output = Result<QuiesceAck, QuiesceError>> + Send;
}

/// Validated HTTP/1.1 wire endpoint parsed from a configured kernel base URL.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHttpEndpoint {
    base_url: String,
    connect_addr: String,
    host_header: String,
    base_path: String,
}

impl ParsedHttpEndpoint {
    fn parse(raw: &str) -> Result<Self, QuiesceError> {
        if raw.is_empty()
            || raw
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#')
        {
            return Err(QuiesceError::InvalidConfig {
                field: "kernelBaseUrl",
                reason: "must be a non-empty URL without whitespace, control chars, query, or fragment",
            });
        }

        // shortcut: plaintext HTTP/1.1 without SPIFFE mTLS, swap HTTP client wire calls onto nexus_v2 K7 client crate once nexus_v2 #126/#137/#139 merge after PR #143
        let Some(after_scheme) = raw.strip_prefix("http://") else {
            return Err(QuiesceError::InvalidConfig {
                field: "kernelBaseUrl",
                reason: "must start with http:// (SPIFFE mTLS https:// transport awaits nexus_v2 K7 client crate)",
            });
        };

        let (authority, raw_path) = match after_scheme.split_once('/') {
            Some((auth, path_rest)) => (auth, format!("/{path_rest}")),
            None => (after_scheme, String::new()),
        };

        if authority.is_empty() || authority.contains('@') {
            return Err(QuiesceError::InvalidConfig {
                field: "kernelBaseUrl",
                reason: "must contain a valid host without embedded userinfo credentials",
            });
        }

        let (host, port, is_ipv6) = parse_authority(authority)?;
        let connect_addr = if is_ipv6 {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let host_header = match (is_ipv6, port) {
            (true, 80) => format!("[{host}]"),
            (true, p) => format!("[{host}]:{p}"),
            (false, 80) => host.clone(),
            (false, p) => format!("{host}:{p}"),
        };

        let base_path = normalize_base_path(&raw_path)?;
        let base_url = format!("http://{host_header}{base_path}");

        Ok(Self {
            base_url,
            connect_addr,
            host_header,
            base_path,
        })
    }

    fn route_path(&self, route: &str) -> String {
        let mut path = String::with_capacity(self.base_path.len() + route.len());
        path.push_str(&self.base_path);
        path.push_str(route);
        path
    }
}

fn parse_authority(authority: &str) -> Result<(String, u16, bool), QuiesceError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once(']') else {
            return Err(QuiesceError::InvalidConfig {
                field: "kernelBaseUrl",
                reason: "unterminated IPv6 host bracket",
            });
        };
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(QuiesceError::InvalidConfig {
                field: "kernelBaseUrl",
                reason: "invalid IPv6 literal in host",
            });
        }
        let port = if tail.is_empty() {
            80
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(QuiesceError::InvalidConfig {
                field: "kernelBaseUrl",
                reason: "unexpected characters after IPv6 host bracket",
            });
        };
        return Ok((ipv6.to_owned(), port, true));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(QuiesceError::InvalidConfig {
            field: "kernelBaseUrl",
            reason: "invalid brackets in host",
        });
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, parse_port(p)?),
        None => (authority, 80),
    };
    if host.is_empty()
        || host.contains(':')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(QuiesceError::InvalidConfig {
            field: "kernelBaseUrl",
            reason: "host must be a valid DNS hostname or IPv4 literal",
        });
    }

    Ok((host.to_owned(), port, false))
}

fn parse_port(raw: &str) -> Result<u16, QuiesceError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(QuiesceError::InvalidConfig {
            field: "kernelBaseUrl",
            reason: "port must be a base-10 integer between 1 and 65535",
        });
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| QuiesceError::InvalidConfig {
            field: "kernelBaseUrl",
            reason: "port must be between 1 and 65535",
        })?;
    if port == 0 {
        return Err(QuiesceError::InvalidConfig {
            field: "kernelBaseUrl",
            reason: "port must be between 1 and 65535",
        });
    }
    Ok(port)
}

fn normalize_base_path(raw_path: &str) -> Result<String, QuiesceError> {
    if raw_path.is_empty() || raw_path == "/" {
        return Ok(String::new());
    }
    let trimmed = raw_path.trim_end_matches('/');
    if trimmed.contains('\\') || trimmed.contains("//") {
        return Err(QuiesceError::InvalidConfig {
            field: "kernelBaseUrl",
            reason: "base path must not contain backslashes or empty path segments",
        });
    }
    for segment in trimmed.split('/').skip(1) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(QuiesceError::InvalidConfig {
                field: "kernelBaseUrl",
                reason: "base path must not contain dot traversal segments",
            });
        }
    }
    Ok(trimmed.to_owned())
}

/// Hardened HTTP/1.1 JSON wire adapter for `K4`/`K5` endpoints *(unverified pre-N51c routes)*
/// (`POST /v1/stream-open`, `POST /v1/stream-quiesce`, `POST /v1/stream-resume`).
///
/// Enforces bounded request timeouts, bounded response header/body sizes, strict HTTP/1.1 framing
/// validation, strict `(factory, stream)` input & echoed-identity checks, and structurally omits
/// any `Stop` method (`SPEC.md` §8.1).
// shortcut: minimal plaintext HTTP/1.1 client without SPIFFE mTLS, swap HTTP client wire calls onto nexus_v2 K7 client crate once nexus_v2 #126/#137/#139 merge after PR #143
#[derive(Debug, Clone)]
pub struct HttpKernelQuiesceClient {
    endpoint: ParsedHttpEndpoint,
    timeout: Duration,
}

impl HttpKernelQuiesceClient {
    /// Constructs a validated [`HttpKernelQuiesceClient`] targeting `base_url` with bounded
    /// per-call `timeout`.
    pub fn new(base_url: impl AsRef<str>, timeout: Duration) -> Result<Self, QuiesceError> {
        let min_timeout = Duration::from_millis(MIN_KERNEL_TIMEOUT_MS);
        let max_timeout = Duration::from_secs(MAX_KERNEL_TIMEOUT_SECS);
        if timeout < min_timeout || timeout > max_timeout {
            return Err(QuiesceError::InvalidConfig {
                field: "kernelTimeout",
                reason: "must be between 50ms and 60s",
            });
        }
        let endpoint = ParsedHttpEndpoint::parse(base_url.as_ref())?;
        Ok(Self { endpoint, timeout })
    }

    /// Returns the normalized base URL (never containing embedded credentials).
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.endpoint.base_url
    }

    /// Returns the configured per-call timeout.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    async fn post_json<Resp>(
        &self,
        operation: &'static str,
        route: &'static str,
        factory: &str,
        stream: &str,
    ) -> Result<Resp, QuiesceError>
    where
        Resp: for<'de> Deserialize<'de>,
    {
        validate_factory_and_stream(factory, stream)?;

        let payload = StreamIdentityRequest {
            factory: factory.to_owned(),
            stream: stream.to_owned(),
        };
        let body_bytes = serde_json::to_vec(&payload).map_err(|_| QuiesceError::ProtocolError {
            operation,
            reason: "failed to serialize JSON request payload",
        })?;

        let path = self.endpoint.route_path(route);
        let request_head = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.endpoint.host_header,
            body_bytes.len()
        );

        let response = tokio::time::timeout(
            self.timeout,
            execute_http_exchange(
                operation,
                &self.endpoint.connect_addr,
                request_head.as_bytes(),
                &body_bytes,
            ),
        )
        .await
        .map_err(|_| QuiesceError::Timeout { operation })??;

        if response.status_code != 200 {
            if matches!(response.status_code, 400 | 401 | 403 | 404 | 405 | 422) {
                return Err(QuiesceError::KernelRejected {
                    operation,
                    status_code: response.status_code,
                });
            }
            return Err(QuiesceError::KernelUnavailable {
                operation,
                status_code: Some(response.status_code),
            });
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
        let status: StreamOpenStatus = self
            .post_json("stream_open", ROUTE_STREAM_OPEN, factory, stream)
            .await?;
        verify_echoed_identity(
            "stream_open",
            factory,
            stream,
            &status.factory,
            &status.stream,
        )?;
        Ok(status)
    }

    async fn stream_quiesce(
        &self,
        factory: &str,
        stream: &str,
    ) -> Result<QuiesceAck, QuiesceError> {
        let ack: QuiesceAck = self
            .post_json("stream_quiesce", ROUTE_STREAM_QUIESCE, factory, stream)
            .await?;
        verify_echoed_identity("stream_quiesce", factory, stream, &ack.factory, &ack.stream)?;
        if !ack.quiesced {
            return Err(QuiesceError::UnexpectedQuiesceState {
                operation: "stream_quiesce",
                expected_quiesced: true,
                actual_quiesced: ack.quiesced,
            });
        }
        Ok(ack)
    }

    async fn stream_resume(&self, factory: &str, stream: &str) -> Result<QuiesceAck, QuiesceError> {
        let ack: QuiesceAck = self
            .post_json("stream_resume", ROUTE_STREAM_RESUME, factory, stream)
            .await?;
        verify_echoed_identity("stream_resume", factory, stream, &ack.factory, &ack.stream)?;
        if ack.quiesced {
            return Err(QuiesceError::UnexpectedQuiesceState {
                operation: "stream_resume",
                expected_quiesced: false,
                actual_quiesced: ack.quiesced,
            });
        }
        Ok(ack)
    }
}

fn verify_echoed_identity(
    operation: &'static str,
    expected_factory: &str,
    expected_stream: &str,
    actual_factory: &str,
    actual_stream: &str,
) -> Result<(), QuiesceError> {
    if actual_factory != expected_factory || actual_stream != expected_stream {
        return Err(QuiesceError::IdentityMismatch {
            operation,
            expected_factory: expected_factory.to_owned(),
            expected_stream: expected_stream.to_owned(),
            actual_factory: sanitize_diagnostic_ident(actual_factory),
            actual_stream: sanitize_diagnostic_ident(actual_stream),
        });
    }
    Ok(())
}

pub(crate) fn sanitize_diagnostic_ident(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.len() >= MAX_DIAGNOSTIC_IDENT_LEN {
            break;
        }
        if ch.is_ascii_graphic() {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    out
}

struct HttpResponse {
    status_code: u16,
    body: Vec<u8>,
}

#[derive(Debug)]
enum ResponseFraming {
    ContentLength(usize),
    Chunked,
    UntilEof,
}

#[derive(Debug)]
struct ParsedHeaders {
    status_code: u16,
    framing: ResponseFraming,
}

async fn execute_http_exchange(
    operation: &'static str,
    connect_addr: &str,
    request_head: &[u8],
    request_body: &[u8],
) -> Result<HttpResponse, QuiesceError> {
    let mut tcp = TcpStream::connect(connect_addr)
        .await
        .map_err(|_| QuiesceError::Transport { operation })?;

    tcp.write_all(request_head)
        .await
        .map_err(|_| QuiesceError::Transport { operation })?;
    tcp.write_all(request_body)
        .await
        .map_err(|_| QuiesceError::Transport { operation })?;
    tcp.flush()
        .await
        .map_err(|_| QuiesceError::Transport { operation })?;

    let mut raw = Vec::with_capacity(1024);
    let mut scratch = [0_u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() >= MAX_KERNEL_HEADER_BYTES {
            return Err(QuiesceError::ProtocolError {
                operation,
                reason: "response headers exceed maximum permitted size",
            });
        }
        let n = tcp
            .read(&mut scratch)
            .await
            .map_err(|_| QuiesceError::Transport { operation })?;
        if n == 0 {
            return Err(QuiesceError::ProtocolError {
                operation,
                reason: "connection closed before HTTP response headers completed",
            });
        }
        let allowed = (MAX_KERNEL_HEADER_BYTES + 4).saturating_sub(raw.len());
        let take = n.min(allowed);
        raw.extend_from_slice(&scratch[..take]);
        if let Some(pos) = find_header_end(&raw) {
            // Preserve any body bytes that arrived in the same TCP segment after `\r\n\r\n`.
            if take < n {
                raw.extend_from_slice(&scratch[take..n]);
            }
            break pos;
        }
        if take < n {
            return Err(QuiesceError::ProtocolError {
                operation,
                reason: "response headers exceed maximum permitted size",
            });
        }
    };

    let headers = parse_response_headers(operation, &raw[..header_end])?;
    let initial_body = raw[header_end + 4..].to_vec();

    let body = match headers.framing {
        ResponseFraming::ContentLength(expected_len) => {
            read_fixed_length_body(operation, &mut tcp, initial_body, expected_len).await?
        }
        ResponseFraming::Chunked => read_chunked_body(operation, &mut tcp, initial_body).await?,
        ResponseFraming::UntilEof => read_eof_body(operation, &mut tcp, initial_body).await?,
    };

    Ok(HttpResponse {
        status_code: headers.status_code,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_response_headers(
    operation: &'static str,
    header_bytes: &[u8],
) -> Result<ParsedHeaders, QuiesceError> {
    let text = core::str::from_utf8(header_bytes).map_err(|_| QuiesceError::ProtocolError {
        operation,
        reason: "response headers are not valid UTF-8",
    })?;

    let mut lines = text.split("\r\n");
    let Some(status_line) = lines.next() else {
        return Err(QuiesceError::ProtocolError {
            operation,
            reason: "missing HTTP status line",
        });
    };

    let status_rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or(QuiesceError::ProtocolError {
            operation,
            reason: "unsupported or malformed HTTP status line",
        })?;

    let code_str = status_rest.split(' ').next().unwrap_or("");
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(QuiesceError::ProtocolError {
            operation,
            reason: "invalid HTTP status code",
        });
    }
    let status_code = code_str
        .parse::<u16>()
        .map_err(|_| QuiesceError::ProtocolError {
            operation,
            reason: "invalid HTTP status code",
        })?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(QuiesceError::ProtocolError {
                operation,
                reason: "obsolete folded HTTP header rejected",
            });
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(QuiesceError::ProtocolError {
                operation,
                reason: "malformed HTTP header line",
            });
        };
        // RFC 9112 §5.1: no whitespace is allowed between field-name and colon, and field-name
        // must be a non-empty HTTP token (RFC 9110 §5.6.2).
        if name.is_empty() || !name.bytes().all(is_http_tchar) {
            return Err(QuiesceError::ProtocolError {
                operation,
                reason: "invalid HTTP header field-name (whitespace or non-token byte rejected)",
            });
        }
        let trimmed_value = value.trim();

        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(QuiesceError::ProtocolError {
                    operation,
                    reason: "duplicate Content-Length header rejected",
                });
            }
            if trimmed_value.is_empty() || !trimmed_value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(QuiesceError::ProtocolError {
                    operation,
                    reason: "invalid Content-Length header",
                });
            }
            let len = trimmed_value
                .parse::<usize>()
                .map_err(|_| QuiesceError::ProtocolError {
                    operation,
                    reason: "Content-Length overflows usize",
                })?;
            if len > MAX_KERNEL_RESPONSE_BYTES {
                return Err(QuiesceError::ProtocolError {
                    operation,
                    reason: "response Content-Length exceeds maximum permitted size",
                });
            }
            content_length = Some(len);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if is_chunked || !trimmed_value.eq_ignore_ascii_case("chunked") {
                return Err(QuiesceError::ProtocolError {
                    operation,
                    reason: "unsupported or duplicate Transfer-Encoding header",
                });
            }
            is_chunked = true;
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(QuiesceError::ProtocolError {
            operation,
            reason: "conflicting Transfer-Encoding and Content-Length headers rejected",
        });
    }

    let framing = if is_chunked {
        ResponseFraming::Chunked
    } else if let Some(len) = content_length {
        ResponseFraming::ContentLength(len)
    } else {
        ResponseFraming::UntilEof
    };

    Ok(ParsedHeaders {
        status_code,
        framing,
    })
}

async fn read_fixed_length_body(
    operation: &'static str,
    tcp: &mut TcpStream,
    mut body: Vec<u8>,
    expected_len: usize,
) -> Result<Vec<u8>, QuiesceError> {
    if body.len() > expected_len {
        return Err(QuiesceError::ProtocolError {
            operation,
            reason: "response body exceeds declared Content-Length",
        });
    }
    if body.len() == expected_len {
        return Ok(body);
    }

    let remaining = expected_len - body.len();
    let old_len = body.len();
    body.resize(expected_len, 0);
    tcp.read_exact(&mut body[old_len..old_len + remaining])
        .await
        .map_err(|_| QuiesceError::ProtocolError {
            operation,
            reason: "connection closed before full Content-Length body was received",
        })?;
    Ok(body)
}

async fn read_eof_body(
    operation: &'static str,
    tcp: &mut TcpStream,
    mut body: Vec<u8>,
) -> Result<Vec<u8>, QuiesceError> {
    if body.len() > MAX_KERNEL_RESPONSE_BYTES {
        return Err(QuiesceError::ProtocolError {
            operation,
            reason: "response body exceeds maximum permitted size",
        });
    }
    let mut scratch = [0_u8; 2048];
    loop {
        let n = tcp
            .read(&mut scratch)
            .await
            .map_err(|_| QuiesceError::Transport { operation })?;
        if n == 0 {
            return Ok(body);
        }
        if body.len().saturating_add(n) > MAX_KERNEL_RESPONSE_BYTES {
            return Err(QuiesceError::ProtocolError {
                operation,
                reason: "response body exceeds maximum permitted size",
            });
        }
        body.extend_from_slice(&scratch[..n]);
    }
}

async fn read_chunked_body(
    operation: &'static str,
    tcp: &mut TcpStream,
    mut wire: Vec<u8>,
) -> Result<Vec<u8>, QuiesceError> {
    let mut decoded = Vec::new();
    let mut cursor = 0usize;
    let mut total_wire_read = wire.len();
    let mut scratch = [0_u8; 2048];

    loop {
        // Read until the chunk size line `\r\n` is available.
        let line_end = loop {
            if let Some(rel) = find_crlf(&wire[cursor..]) {
                if rel > MAX_CHUNK_LINE_BYTES {
                    return Err(QuiesceError::ProtocolError {
                        operation,
                        reason: "chunk size line exceeds limit",
                    });
                }
                break cursor + rel;
            }
            if wire.len().saturating_sub(cursor) > MAX_CHUNK_LINE_BYTES {
                return Err(QuiesceError::ProtocolError {
                    operation,
                    reason: "chunk size line exceeds limit",
                });
            }
            let n = read_more_chunked(
                operation,
                tcp,
                &mut wire,
                &mut total_wire_read,
                &mut scratch,
            )
            .await?;
            if n == 0 {
                return Err(QuiesceError::ProtocolError {
                    operation,
                    reason: "unexpected EOF while reading chunk size",
                });
            }
        };

        let chunk_len = parse_chunk_size_line(operation, &wire[cursor..line_end])?;
        cursor = line_end + 2;

        if chunk_len == 0 {
            // Consume optional trailer headers up to terminating empty line `\r\n`.
            loop {
                let trailer_end = loop {
                    if let Some(rel) = find_crlf(&wire[cursor..]) {
                        break cursor + rel;
                    }
                    let n = read_more_chunked(
                        operation,
                        tcp,
                        &mut wire,
                        &mut total_wire_read,
                        &mut scratch,
                    )
                    .await?;
                    if n == 0 {
                        return Err(QuiesceError::ProtocolError {
                            operation,
                            reason: "unexpected EOF in chunked trailer",
                        });
                    }
                };
                if trailer_end == cursor {
                    return Ok(decoded);
                }
                cursor = trailer_end + 2;
            }
        }

        if decoded
            .len()
            .checked_add(chunk_len)
            .is_none_or(|total| total > MAX_KERNEL_RESPONSE_BYTES)
        {
            return Err(QuiesceError::ProtocolError {
                operation,
                reason: "chunked response body exceeds maximum permitted size",
            });
        }

        let needed_end = cursor
            .checked_add(chunk_len)
            .and_then(|v| v.checked_add(2))
            .ok_or(QuiesceError::ProtocolError {
                operation,
                reason: "chunk boundary arithmetic overflow",
            })?;
        while wire.len() < needed_end {
            let n = read_more_chunked(
                operation,
                tcp,
                &mut wire,
                &mut total_wire_read,
                &mut scratch,
            )
            .await?;
            if n == 0 {
                return Err(QuiesceError::ProtocolError {
                    operation,
                    reason: "unexpected EOF inside chunk payload",
                });
            }
        }

        decoded.extend_from_slice(&wire[cursor..cursor + chunk_len]);
        if &wire[cursor + chunk_len..needed_end] != b"\r\n" {
            return Err(QuiesceError::ProtocolError {
                operation,
                reason: "missing CRLF terminator after chunk payload",
            });
        }
        cursor = needed_end;

        // Compact already-consumed prefix periodically to keep buffer bounded.
        if cursor >= 4096 {
            wire.drain(..cursor);
            cursor = 0;
        }
    }
}

async fn read_more_chunked(
    operation: &'static str,
    tcp: &mut TcpStream,
    wire: &mut Vec<u8>,
    total_wire_read: &mut usize,
    scratch: &mut [u8],
) -> Result<usize, QuiesceError> {
    let n = tcp
        .read(scratch)
        .await
        .map_err(|_| QuiesceError::Transport { operation })?;
    if n == 0 {
        return Ok(0);
    }
    *total_wire_read = total_wire_read.saturating_add(n);
    if *total_wire_read > MAX_CHUNKED_WIRE_BYTES {
        return Err(QuiesceError::ProtocolError {
            operation,
            reason: "chunked response wire bytes exceed maximum permitted size",
        });
    }
    wire.extend_from_slice(&scratch[..n]);
    Ok(n)
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// RFC 9110 §5.6.2 HTTP header field-name token byte check (`tchar`).
const fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Parses an RFC 9112 §7.1 chunk-size line (`1*HEXDIG [chunk-ext]`) strictly without leading or
/// trailing whitespace around the hex size and bounded to [`MAX_CHUNK_LINE_BYTES`].
fn parse_chunk_size_line(operation: &'static str, line: &[u8]) -> Result<usize, QuiesceError> {
    if line.len() > MAX_CHUNK_LINE_BYTES {
        return Err(QuiesceError::ProtocolError {
            operation,
            reason: "chunk size line exceeds limit",
        });
    }
    let size_line = core::str::from_utf8(line).map_err(|_| QuiesceError::ProtocolError {
        operation,
        reason: "chunk size line is not valid UTF-8",
    })?;
    let hex_part = size_line.split(';').next().unwrap_or("");
    if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(QuiesceError::ProtocolError {
            operation,
            reason: "invalid hex chunk size",
        });
    }
    usize::from_str_radix(hex_part, 16).map_err(|_| QuiesceError::ProtocolError {
        operation,
        reason: "chunk size overflows usize",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_factory_and_stream_identifiers_strictly() {
        assert!(validate_factory_and_stream("kestrel", "harbor").is_ok());
        assert!(validate_factory_and_stream("f-01", "a-1").is_ok());

        // Reject invalid factories.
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

        // Reject invalid streams (must start with [a-z], max 35 chars).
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
    fn parses_and_hardens_http_endpoint_urls() {
        let ep = ParsedHttpEndpoint::parse("http://127.0.0.1:18443/api/").unwrap();
        assert_eq!(ep.connect_addr, "127.0.0.1:18443");
        assert_eq!(ep.host_header, "127.0.0.1:18443");
        assert_eq!(ep.route_path(ROUTE_STREAM_OPEN), "/api/v1/stream-open");

        let ipv6 = ParsedHttpEndpoint::parse("http://[::1]:8080").unwrap();
        assert_eq!(ipv6.connect_addr, "[::1]:8080");
        assert_eq!(ipv6.host_header, "[::1]:8080");

        // Reject https (awaits K7), embedded credentials, CRLF, query, path traversal, port 0.
        for bad in [
            "https://kernel.core.svc:8443",
            "http://user:pass@127.0.0.1:8080",
            "http://127.0.0.1:8080\r\nX-Injected: true",
            "http://127.0.0.1:8080?x=1",
            "http://127.0.0.1:8080/a/../b",
            "http://127.0.0.1:0",
            "http://",
        ] {
            assert_eq!(
                ParsedHttpEndpoint::parse(bad).unwrap_err().code(),
                "quiesce-config-invalid",
                "expected invalid endpoint for `{bad}`"
            );
        }
    }

    #[test]
    fn rejects_ambiguous_or_smuggled_http_headers() {
        let both = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2";
        assert_eq!(
            parse_response_headers("stream_open", both)
                .unwrap_err()
                .code(),
            "quiesce-kernel-protocol"
        );

        let dup_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2";
        assert_eq!(
            parse_response_headers("stream_open", dup_cl)
                .unwrap_err()
                .code(),
            "quiesce-kernel-protocol"
        );

        let huge_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 99999999";
        assert_eq!(
            parse_response_headers("stream_open", huge_cl)
                .unwrap_err()
                .code(),
            "quiesce-kernel-protocol"
        );

        // RFC 9112 §5.1: whitespace before header colon must be rejected.
        let space_before_colon = b"HTTP/1.1 200 OK\r\nContent-Length : 2";
        assert_eq!(
            parse_response_headers("stream_open", space_before_colon)
                .unwrap_err()
                .code(),
            "quiesce-kernel-protocol"
        );

        // RFC 9112 §7.1: strict hex chunk-size without whitespace and bounded line length.
        assert_eq!(parse_chunk_size_line("stream_open", b"1a").unwrap(), 0x1a);
        assert_eq!(
            parse_chunk_size_line("stream_open", b"1a;ext=1").unwrap(),
            0x1a
        );
        for bad_chunk in [
            b" 1a".as_slice(),
            b"1a ".as_slice(),
            b"".as_slice(),
            &[b'a'; MAX_CHUNK_LINE_BYTES + 1],
        ] {
            assert_eq!(
                parse_chunk_size_line("stream_open", bad_chunk)
                    .unwrap_err()
                    .code(),
                "quiesce-kernel-protocol"
            );
        }
    }

    #[test]
    fn stream_open_status_requires_all_four_conditions() {
        let ok = StreamOpenStatus {
            factory: "kestrel".to_owned(),
            stream: "harbor".to_owned(),
            quiesced: true,
            runs: 0,
            holds: 0,
            timers: 0,
            seq: 1,
        };
        assert!(ok.is_drained_and_quiesced());
        assert!(
            !StreamOpenStatus {
                quiesced: false,
                ..ok.clone()
            }
            .is_drained_and_quiesced()
        );
        assert!(
            !StreamOpenStatus {
                runs: 1,
                ..ok.clone()
            }
            .is_drained_and_quiesced()
        );
        assert!(
            !StreamOpenStatus {
                holds: 1,
                ..ok.clone()
            }
            .is_drained_and_quiesced()
        );
        assert!(!StreamOpenStatus { timers: 1, ..ok }.is_drained_and_quiesced());
    }
}
