//! Kernel `K3` (`nexus_v2` `N51b` `#138`) metering client trait, wire DTOs, and HTTP/1.1 adapter
//! (`SPEC.md` §§8.1, 8.3 `K3`, 9, 12 `W14`/`W21`).
//!
//! Feature: WS8c
//!
//! Built against the pinned `nexus_v2` PR `#143` baseline.
//! shortcut: swap HTTP client wire calls onto nexus_v2 K7 client crate once nexus_v2 #126/#137/#138 merge after PR #143

use core::future::Future;
use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::domain::StreamName;
use workspace_model::quantities::{is_factory_name, is_usage_kind_name};

use crate::metering::MeteringError;
use crate::metering::buffer::{UtcHourBucket, parse_idempotency_key};

/// Default per-request HTTP timeout for kernel and metrics calls *(Vorschlag)*.
pub const DEFAULT_METERING_HTTP_TIMEOUT_SECS: u64 = 10;

/// Maximum permitted HTTP timeout in seconds *(Vorschlag)*.
pub const MAX_METERING_HTTP_TIMEOUT_SECS: u64 = 60;

/// Maximum accepted response body size (4 MiB *(Vorschlag)*) to bound controller memory.
pub const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted HTTP response header block size (64 KiB *(Vorschlag)*).
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

/// Maximum accepted length of a kernel application Task ID returned by `stream-tasks` *(Vorschlag)*.
const MAX_TASK_ID_LEN: usize = 128;

/// Maximum number of Task IDs accepted in a single `stream-tasks` response *(Vorschlag)*.
const MAX_STREAM_TASKS_PER_RESPONSE: usize = 100_000;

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

/// Kernel `K3` outside-a-run hourly usage append request (`SPEC.md` §§8.3, 9; `D18`, `W14`, `W21`).
///
/// Books non-application host usage strictly under `betrieb/<stream>` using deterministic UTC-hour
/// idempotency key `host-usage/<stream>/<YYYY-MM-DDTHH>Z`. Structurally holds zero price or
/// currency fields (`W21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageAppendRequest {
    pub factory: String,
    pub stream: StreamName,
    pub task: String,
    pub idempotency_key: String,
    pub hour_utc: String,
    pub entries: Vec<UsageEntry>,
}

impl UsageAppendRequest {
    /// Builds and validates a canonical [`UsageAppendRequest`] for `(factory, stream, bucket)`.
    ///
    /// Automatically derives `task = "betrieb/<stream>"`, `hour_utc = "<YYYY-MM-DDTHH>Z"`, and
    /// `idempotency_key = "host-usage/<stream>/<YYYY-MM-DDTHH>Z"`, and sorts `entries` by `kind`
    /// for byte-for-byte deterministic replays.
    pub fn new(
        factory: impl Into<String>,
        stream: StreamName,
        bucket: UtcHourBucket,
        mut entries: Vec<UsageEntry>,
    ) -> Result<Self, MeteringError> {
        entries.sort_by(|a, b| a.kind.cmp(&b.kind));
        let req = Self {
            factory: factory.into(),
            task: stream.standing_task(),
            idempotency_key: bucket.idempotency_key(&stream),
            hour_utc: bucket.format_utc_hour(),
            stream,
            entries,
        };
        req.validate()?;
        Ok(req)
    }

    /// Validates every K3 contract invariant before sending over the wire (`W14`, `W21`):
    /// - `factory` is a valid non-empty Factory DNS label (`1..=30` chars),
    /// - `stream` is a valid Stream name (`1..=35` RFC 1035 label),
    /// - `task` equals exact `betrieb/<stream>`,
    /// - `hour_utc` parses as canonical `<YYYY-MM-DDTHH>Z`,
    /// - `idempotency_key` equals exact `host-usage/<stream>/<YYYY-MM-DDTHH>Z`,
    /// - `entries` is non-empty, contains only valid distinct usage kind names, and every quantity
    ///   is strictly positive (`> 0`).
    pub fn validate(&self) -> Result<(), MeteringError> {
        if !is_factory_name(&self.factory) {
            return Err(MeteringError::InvalidRequest {
                field: "factory",
                reason: "must be a valid lowercase RFC 1123 DNS label (1..=30 characters)",
            });
        }
        if StreamName::parse(self.stream.as_str()).is_err() {
            return Err(MeteringError::InvalidRequest {
                field: "stream",
                reason: "must be a valid RFC 1035 Stream name (1..=35 characters)",
            });
        }
        let expected_task = self.stream.standing_task();
        if self.task != expected_task {
            return Err(MeteringError::InvalidRequest {
                field: "task",
                reason: "must equal `betrieb/<stream>`",
            });
        }
        let bucket = UtcHourBucket::parse_utc_hour(&self.hour_utc).map_err(|_| {
            MeteringError::InvalidRequest {
                field: "hour_utc",
                reason: "must use canonical UTC hour format `<YYYY-MM-DDTHH>Z`",
            }
        })?;
        let (key_stream, key_bucket) =
            parse_idempotency_key(&self.idempotency_key).map_err(|_| {
                MeteringError::InvalidRequest {
                    field: "idempotency_key",
                    reason: "must use deterministic format `host-usage/<stream>/<YYYY-MM-DDTHH>Z`",
                }
            })?;
        if key_stream != self.stream || key_bucket != bucket {
            return Err(MeteringError::InvalidRequest {
                field: "idempotency_key",
                reason: "idempotency_key stream or hour_utc does not match request fields",
            });
        }
        if self.entries.is_empty() {
            return Err(MeteringError::InvalidRequest {
                field: "entries",
                reason: "must contain at least one positive usage entry",
            });
        }
        let mut seen_kinds = BTreeSet::new();
        for entry in &self.entries {
            if !is_usage_kind_name(&entry.kind) {
                return Err(MeteringError::InvalidRequest {
                    field: "entries.kind",
                    reason: "must match declared usageKind name syntax (`^[a-z][a-z0-9._-]{0,63}$`)",
                });
            }
            if entry.quantity == 0 {
                return Err(MeteringError::InvalidRequest {
                    field: "entries.quantity",
                    reason: "every submitted usage entry must have quantity > 0",
                });
            }
            if !seen_kinds.insert(entry.kind.as_str()) {
                return Err(MeteringError::InvalidRequest {
                    field: "entries",
                    reason: "duplicate usage kind within a single usage-append request",
                });
            }
        }
        Ok(())
    }
}

/// Converged outcome of a kernel `K3` `usage-append` call (`SPEC.md` §§8.3, 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageAppendOutcome {
    /// Usage batch was newly appended to the Stream's outside-a-run usage journal chain.
    Accepted,
    /// Exact `(idempotency_key, payload)` was already appended earlier; safely converged.
    DuplicateIdempotent,
}

impl UsageAppendOutcome {
    /// Stable lowercase label for structured logs and span attributes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::DuplicateIdempotent => "duplicate_idempotent",
        }
    }
}

/// Abstract kernel `K3` (`N51b` `#138`) metering boundary (`SPEC.md` §§8.1, 8.3, 9).
pub trait KernelMeteringClient: Send + Sync {
    /// Queries K3 `stream-tasks` for the set of application Task IDs active for
    /// `(factory, stream)` during `bucket` (`SPEC.md` §§8.1, 8.3, 9).
    fn stream_tasks(
        &self,
        factory: &str,
        stream: &StreamName,
        bucket: UtcHourBucket,
    ) -> impl Future<Output = Result<BTreeSet<String>, MeteringError>> + Send;

    /// Appends an hourly non-application host usage batch under `betrieb/<stream>` via K3
    /// `usage-append` (`SPEC.md` §§8.1, 8.3, 9, `D18`).
    fn usage_append(
        &self,
        request: &UsageAppendRequest,
    ) -> impl Future<Output = Result<UsageAppendOutcome, MeteringError>> + Send;
}

/// Loopback / in-cluster HTTP/1.1 JSON adapter for kernel `K3` (`stream-tasks` and `usage-append`).
///
/// shortcut: swap HTTP client wire calls onto nexus_v2 K7 client crate once nexus_v2 #126/#137/#138 merge after PR #143
#[derive(Debug, Clone)]
pub struct HttpKernelMeteringClient {
    endpoint: http1::ParsedHttpEndpoint,
    timeout: Duration,
}

impl HttpKernelMeteringClient {
    /// Creates an HTTP/1.1 kernel K3 client targeting `base_url` (e.g. `http://127.0.0.1:8443`).
    ///
    /// Refuses `https://` cleanly until the `nexus_v2` `K7` SPIFFE mTLS client crate is available
    /// so TLS endpoints are never silently downgraded to plaintext.
    pub fn new(base_url: &str, timeout: Duration) -> Result<Self, MeteringError> {
        validate_http_timeout(timeout)?;
        let endpoint = http1::ParsedHttpEndpoint::parse_base_url(base_url, "kernelUrl")?;
        Ok(Self { endpoint, timeout })
    }

    /// Returns the validated base URL string without credentials.
    #[must_use]
    pub fn base_url(&self) -> String {
        self.endpoint.display_base_url()
    }
}

#[derive(Debug, Serialize)]
struct StreamTasksRequest<'a> {
    factory: &'a str,
    stream: &'a str,
    hour_utc: String,
}

#[derive(Debug, Deserialize)]
struct StreamTasksResponse {
    tasks: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct UsageAppendResponseBody {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    idempotent_replay: Option<bool>,
}

impl KernelMeteringClient for HttpKernelMeteringClient {
    async fn stream_tasks(
        &self,
        factory: &str,
        stream: &StreamName,
        bucket: UtcHourBucket,
    ) -> Result<BTreeSet<String>, MeteringError> {
        if !is_factory_name(factory) {
            return Err(MeteringError::InvalidRequest {
                field: "factory",
                reason: "must be a valid lowercase RFC 1123 DNS label (1..=30 characters)",
            });
        }
        if StreamName::parse(stream.as_str()).is_err() {
            return Err(MeteringError::InvalidRequest {
                field: "stream",
                reason: "must be a valid RFC 1035 Stream name (1..=35 characters)",
            });
        }

        let payload = StreamTasksRequest {
            factory,
            stream: stream.as_str(),
            hour_utc: bucket.format_utc_hour(),
        };
        let body = serde_json::to_vec(&payload).map_err(|_| MeteringError::InvalidRequest {
            field: "stream_tasks",
            reason: "failed to serialize stream-tasks request body",
        })?;

        let path = self.endpoint.join_path("/v1/stream-tasks");
        // shortcut: swap HTTP client wire calls onto nexus_v2 K7 client crate once nexus_v2 #126/#137/#138 merge after PR #143
        let resp = http1::send_request(
            &self.endpoint,
            "POST",
            &path,
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
            ],
            &body,
            self.timeout,
        )
        .await
        .map_err(|_| MeteringError::KernelUnavailable {
            operation: "stream_tasks",
            status_code: None,
        })?;

        classify_kernel_status("stream_tasks", resp.status, &resp.body, None)?;

        let parsed: StreamTasksResponse = serde_json::from_slice(&resp.body).map_err(|_| {
            MeteringError::KernelInvalidResponse {
                operation: "stream_tasks",
                reason: "response body is not valid JSON containing a `tasks` string array",
            }
        })?;

        if parsed.tasks.len() > MAX_STREAM_TASKS_PER_RESPONSE {
            return Err(MeteringError::KernelInvalidResponse {
                operation: "stream_tasks",
                reason: "response exceeds maximum allowed task list size",
            });
        }

        let standing = stream.standing_task();
        let mut valid = BTreeSet::new();
        for task_id in parsed.tasks {
            if task_id.len() > MAX_TASK_ID_LEN
                || task_id.bytes().any(|b| b.is_ascii_control())
                || task_id.trim() != task_id
            {
                return Err(MeteringError::KernelInvalidResponse {
                    operation: "stream_tasks",
                    reason: "response contains malformed task identifier",
                });
            }
            // Defense in depth: never admit empty or standing-Task labels as excluded app Tasks.
            if task_id.is_empty() || task_id == LOCAL_OPERATIONAL_TASK_LABEL || task_id == standing
            {
                continue;
            }
            valid.insert(task_id);
        }
        Ok(valid)
    }

    async fn usage_append(
        &self,
        request: &UsageAppendRequest,
    ) -> Result<UsageAppendOutcome, MeteringError> {
        request.validate()?;

        let body = serde_json::to_vec(request).map_err(|_| MeteringError::InvalidRequest {
            field: "usage_append",
            reason: "failed to serialize usage-append request body",
        })?;

        let path = self.endpoint.join_path("/v1/usage-append");
        // shortcut: swap HTTP client wire calls onto nexus_v2 K7 client crate once nexus_v2 #126/#137/#138 merge after PR #143
        let resp = http1::send_request(
            &self.endpoint,
            "POST",
            &path,
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
                ("Idempotency-Key", request.idempotency_key.as_str()),
            ],
            &body,
            self.timeout,
        )
        .await
        .map_err(|_| MeteringError::KernelUnavailable {
            operation: "usage_append",
            status_code: None,
        })?;

        match resp.status {
            200 | 201 => parse_usage_append_success_outcome(resp.status, &resp.body),
            // Fail closed on EVERY `409 Conflict`: never guess idempotent duplicate convergence
            // from error text on 409 because a payload mismatch on the same idempotency key must
            // always surface as `IdempotencyConflict` (`SPEC.md` §8.3).
            409 => {
                let parsed_body =
                    serde_json::from_slice::<UsageAppendResponseBody>(&resp.body).ok();
                let detail = parsed_body
                    .as_ref()
                    .and_then(|b| b.reason.as_deref().or(b.code.as_deref()))
                    .map(sanitize_log_snippet)
                    .unwrap_or_else(|| {
                        "idempotency key already bound to a different payload".to_owned()
                    });
                Err(MeteringError::IdempotencyConflict {
                    idempotency_key: request.idempotency_key.clone(),
                    detail,
                })
            }
            _ => {
                classify_kernel_status(
                    "usage_append",
                    resp.status,
                    &resp.body,
                    Some(&request.idempotency_key),
                )?;
                Err(MeteringError::KernelInvalidResponse {
                    operation: "usage_append",
                    reason: "unexpected 2xx status code for usage-append",
                })
            }
        }
    }
}

fn parse_usage_append_success_outcome(
    status: u16,
    body: &[u8],
) -> Result<UsageAppendOutcome, MeteringError> {
    let parsed: UsageAppendResponseBody =
        serde_json::from_slice(body).map_err(|_| MeteringError::KernelInvalidResponse {
            operation: "usage_append",
            reason: "2xx usage-append response must be a valid JSON object",
        })?;

    if parsed.idempotent_replay == Some(true) {
        return Ok(UsageAppendOutcome::DuplicateIdempotent);
    }

    let declared = parsed
        .status
        .as_deref()
        .or(parsed.outcome.as_deref())
        .map(str::to_ascii_lowercase);

    match (status, declared.as_deref()) {
        (_, Some("duplicate_idempotent" | "idempotent_replay")) => {
            Ok(UsageAppendOutcome::DuplicateIdempotent)
        }
        (200 | 201, Some("accepted")) | (201, None) => Ok(UsageAppendOutcome::Accepted),
        _ => Err(MeteringError::KernelInvalidResponse {
            operation: "usage_append",
            reason: "unrecognized status/outcome in 2xx usage-append response",
        }),
    }
}

fn classify_kernel_status(
    operation: &'static str,
    status: u16,
    body: &[u8],
    idempotency_key: Option<&str>,
) -> Result<(), MeteringError> {
    if (200..=299).contains(&status) {
        return Ok(());
    }
    // 401 may occur transiently during SVID / OIDC token rotation; treat alongside 408/429/5xx
    // as retryable `Unavailable` so an hour is never dropped on credential rotation.
    if matches!(status, 401 | 408 | 429) || (500..=599).contains(&status) {
        return Err(MeteringError::KernelUnavailable {
            operation,
            status_code: Some(status),
        });
    }
    if status == 409
        && let Some(key) = idempotency_key
    {
        return Err(MeteringError::IdempotencyConflict {
            idempotency_key: key.to_owned(),
            detail: extract_short_error_reason(body),
        });
    }
    Err(MeteringError::KernelRejected {
        operation,
        status_code: status,
        reason: extract_short_error_reason(body),
    })
}

fn extract_short_error_reason(body: &[u8]) -> String {
    if let Ok(parsed) = serde_json::from_slice::<UsageAppendResponseBody>(body)
        && let Some(msg) = parsed.reason.or(parsed.code).or(parsed.status)
    {
        return sanitize_log_snippet(&msg);
    }
    match core::str::from_utf8(body) {
        Ok(text) => sanitize_log_snippet(text),
        Err(_) => "non-utf8 error body".to_owned(),
    }
}

fn sanitize_log_snippet(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "empty response".to_owned();
    }
    trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect()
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

/// Minimal hardened HTTP/1.1 client over `tokio::net::TcpStream` (`Connection: close`, bounded
/// headers/body, `Content-Length` + chunked transfer decoding, zero external HTTP crates).
pub(crate) mod http1 {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use crate::metering::MeteringError;
    use crate::metering::client::{MAX_HTTP_HEADER_BYTES, MAX_HTTP_RESPONSE_BYTES};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct ParsedHttpEndpoint {
        base_path: String,
        host_header: String,
        connect_addr: String,
    }

    impl ParsedHttpEndpoint {
        /// Parses a strict `http://host[:port][/path]` endpoint.
        ///
        /// Refuses `https://` cleanly with [`MeteringError::UnsupportedTransport`] so TLS URLs
        /// are never silently downgraded to plaintext TCP; refuses embedded userinfo credentials,
        /// query strings, fragments, and control characters.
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
            if raw.starts_with("https://") {
                return Err(MeteringError::UnsupportedTransport {
                    field,
                    scheme: "https",
                    reason: "plaintext HTTP/1.1 adapter refuses https://; awaits K7 SPIFFE mTLS / rustls connector",
                });
            }
            let Some(rest) = raw.strip_prefix("http://") else {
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

            let (host_header, connect_addr) = if let Some(after_open) = authority.strip_prefix('[')
            {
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
                let port = parse_optional_port(after_close, field)?;
                let hdr = if port == 80 {
                    format!("[{ipv6_host}]")
                } else {
                    format!("[{ipv6_host}]:{port}")
                };
                (hdr, format!("[{ipv6_host}]:{port}"))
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
                    None => 80,
                };
                let hdr = if port == 80 {
                    h.to_owned()
                } else {
                    format!("{h}:{port}")
                };
                (hdr, format!("{h}:{port}"))
            };

            let base_path = if raw_path == "/" {
                String::new()
            } else {
                raw_path
            };

            Ok(Self {
                base_path,
                host_header,
                connect_addr,
            })
        }

        #[must_use]
        pub(crate) fn display_base_url(&self) -> String {
            if self.base_path.is_empty() {
                format!("http://{}", self.host_header)
            } else {
                format!("http://{}{}", self.host_header, self.base_path)
            }
        }

        #[must_use]
        pub(crate) fn base_path(&self) -> &str {
            if self.base_path.is_empty() {
                "/"
            } else {
                &self.base_path
            }
        }

        #[must_use]
        pub(crate) fn join_path(&self, suffix: &str) -> String {
            let clean_suffix = suffix.trim_start_matches('/');
            if self.base_path.is_empty() {
                format!("/{clean_suffix}")
            } else {
                format!("{}/{clean_suffix}", self.base_path)
            }
        }

        #[cfg(test)]
        #[must_use]
        pub(crate) fn connect_addr(&self) -> &str {
            &self.connect_addr
        }
    }

    fn parse_optional_port(after_close: &str, field: &'static str) -> Result<u16, MeteringError> {
        if after_close.is_empty() {
            return Ok(80);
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
        Io,
        InvalidHeaderValue,
        MalformedResponse,
        ResponseTooLarge,
    }

    /// Sends one HTTP/1.1 request over TCP with `Connection: close` and bounded timeout/memory.
    pub(crate) async fn send_request(
        endpoint: &ParsedHttpEndpoint,
        method: &str,
        request_target: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        timeout: Duration,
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

    /// Reads headers first and then reads ONLY the exact framed body (`Content-Length`, `chunked`,
    /// `204`/`304`, or EOF fallback) so a keep-alive peer never causes a hang until timeout.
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
                // Accept ONLY plain `chunked` as the sole transfer coding (refuse stacked codings
                // like `gzip, chunked` rather than misinterpreting compressed bytes as UTF-8 JSON).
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
    fn usage_append_request_rejects_bad_factory_task_key_zero_or_duplicates() {
        let stream = StreamName::parse("kern").unwrap();
        let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();
        let valid_entries = vec![UsageEntry {
            kind: "cpu_ms".to_owned(),
            quantity: 1200,
        }];

        let valid =
            UsageAppendRequest::new("acme", stream.clone(), bucket, valid_entries.clone()).unwrap();
        assert_eq!(valid.task, "betrieb/kern");
        assert_eq!(valid.idempotency_key, "host-usage/kern/2026-11-23T14Z");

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

        let mut bare_task = valid.clone();
        bare_task.task = "betrieb".to_owned();
        assert!(bare_task.validate().is_err());

        // Non-deterministic / random key rejected.
        let mut random_key = valid.clone();
        random_key.idempotency_key =
            "host-usage/kern/550e8400-e29b-41d4-a716-446655440000".to_owned();
        assert!(random_key.validate().is_err());

        let mut wrong_hour_key = valid.clone();
        wrong_hour_key.idempotency_key = "host-usage/kern/2026-11-23T15Z".to_owned();
        assert!(wrong_hour_key.validate().is_err());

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
    fn http_endpoint_parser_handles_ipv4_ipv6_and_refuses_https_or_userinfo() {
        let ep =
            http1::ParsedHttpEndpoint::parse_base_url("http://127.0.0.1:8080/api/", "url").unwrap();
        assert_eq!(ep.connect_addr(), "127.0.0.1:8080");
        assert_eq!(ep.join_path("/v1/usage-append"), "/api/v1/usage-append");

        let ep6 = http1::ParsedHttpEndpoint::parse_base_url("http://[::1]:9090", "url").unwrap();
        assert_eq!(ep6.connect_addr(), "[::1]:9090");

        assert!(matches!(
            http1::ParsedHttpEndpoint::parse_base_url("https://kernel.local:8443", "url"),
            Err(MeteringError::UnsupportedTransport {
                scheme: "https",
                ..
            })
        ));
        assert!(
            http1::ParsedHttpEndpoint::parse_base_url("http://user:pass@127.0.0.1:8080", "url")
                .is_err()
        );
        assert!(
            http1::ParsedHttpEndpoint::parse_base_url("http://127.0.0.1:8080?x=1", "url").is_err()
        );
    }

    #[test]
    fn http_response_parser_decodes_chunked_and_content_length_and_rejects_smuggling() {
        let raw_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n2\r\n1}\r\n0\r\n\r\n";
        let resp = http1::parse_http_response(raw_chunked).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, br#"{"a":1}"#);

        let smuggled =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
        assert!(http1::parse_http_response(smuggled).is_err());

        // Reject stacked Transfer-Encoding (`gzip, chunked`) and signed Content-Length (`+5`).
        let stacked_te = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n";
        assert!(http1::parse_http_response(stacked_te).is_err());
        let signed_cl = b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\n{}";
        assert!(http1::parse_http_response(signed_cl).is_err());
    }
}
