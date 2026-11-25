//! Feature: WS8a
//!
//! Hardened Git webhook HTTP listener and constant-time dual-secret HMAC-SHA256 verifier
//! (`SPEC.md` §7.2; `schemas/contracts/git.schema.json`).
//!
//! Security properties:
//! - Authenticates every request with `aws_lc_rs::hmac::verify` (constant-time HMAC-SHA256) BEFORE
//!   parsing JSON.
//! - Supports dual-secret overlap (`current` + optional `previous`) for 90-day rotation without
//!   downtime (§7.2).
//! - Treats webhooks strictly as untrusted triggers (`triggerOnlyReadFromGit: true`): only extracts
//!   a PR number or base-branch push trigger and NEVER forwards SHAs, authors, approvals, or
//!   changed-file lists from the webhook body.
//! - Enforces strict header (`16 KiB`), body (`1 MiB`), timeout, and concurrency bounds, and
//!   rejects ambiguous `Content-Length` / `Transfer-Encoding` framing.
//! - Never logs raw secrets, signatures, or bearer tokens.

use core::fmt;
use core::future::Future;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::hmac;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::error::Redacted;

use crate::git::adapter::GitError;

/// Default inbound webhook signature header (`SPEC.md` §7.2).
pub const DEFAULT_WEBHOOK_SIGNATURE_HEADER: &str = "X-Hub-Signature-256";

/// Default inbound webhook HTTP path *(Vorschlag)*.
pub const DEFAULT_WEBHOOK_PATH: &str = "/webhooks/git";

/// Maximum permitted HTTP header section size on inbound webhooks (16 KiB).
pub const MAX_WEBHOOK_HEADER_BYTES: usize = 16 * 1024;

/// Strict maximum permitted webhook request body size (1 MiB).
pub const MAX_WEBHOOK_BODY_BYTES: usize = 1024 * 1024;

/// Maximum permitted size of a webhook HMAC secret file (8 KiB).
pub const MAX_WEBHOOK_SECRET_FILE_BYTES: u64 = 8 * 1024;

/// Default inbound webhook read/write timeout.
pub const DEFAULT_WEBHOOK_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Default maximum time an authenticated webhook trigger handler may run before timing out.
pub const DEFAULT_WEBHOOK_HANDLER_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum time awaiting a concurrency permit before shedding load.
const WEBHOOK_PERMIT_WAIT: Duration = Duration::from_millis(250);

/// Maximum concurrent unauthenticated read/HMAC verification connections.
const MAX_CONCURRENT_UNAUTH_READS: usize = 64;

/// Maximum concurrent authenticated webhook handler dispatches (isolated from unauth readers).
const MAX_CONCURRENT_AUTH_DISPATCH: usize = 32;

/// Dual-secret HMAC-SHA256 verification key set supporting 90-day overlap rotation (`SPEC.md` §7.2).
///
/// Both `current` and `previous` secrets are wrapped in [`Redacted`] and never appear in `Debug`,
/// `Display`, or structured logs.
#[derive(Clone)]
pub struct WebhookSecretSet {
    current: Redacted<Vec<u8>>,
    previous: Option<Redacted<Vec<u8>>>,
}

impl WebhookSecretSet {
    /// Creates a secret set with a mandatory non-empty `current` secret and an optional non-empty
    /// `previous` secret during the rotation overlap window.
    pub fn new(current: Vec<u8>, previous: Option<Vec<u8>>) -> Result<Self, GitError> {
        if current.is_empty() {
            return Err(GitError::InvalidConfig {
                field: "webhookHmacSecret",
                reason: "current webhook HMAC secret must be non-empty",
            });
        }
        let previous = match previous {
            Some(bytes) if bytes.is_empty() => {
                return Err(GitError::InvalidConfig {
                    field: "webhookHmacSecretPrevious",
                    reason: "previous webhook HMAC secret must be non-empty when present",
                });
            }
            Some(bytes) => Some(Redacted::new(bytes)),
            None => None,
        };
        Ok(Self {
            current: Redacted::new(current),
            previous,
        })
    }

    /// Returns `true` when an overlap `previous` secret is configured.
    #[must_use]
    pub const fn has_previous(&self) -> bool {
        self.previous.is_some()
    }
}

impl fmt::Debug for WebhookSecretSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookSecretSet")
            .field("current", &"[REDACTED]")
            .field(
                "previous",
                &if self.previous.is_some() {
                    "Some([REDACTED])"
                } else {
                    "None"
                },
            )
            .finish()
    }
}

/// Which secret slot authenticated an inbound webhook during dual-secret rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchedSecretSlot {
    Current,
    Previous,
}

impl MatchedSecretSlot {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Previous => "previous",
        }
    }
}

/// Typed reason an inbound webhook HMAC-SHA256 verification failed (never contains secret bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HmacVerifyError {
    MissingSignature,
    MalformedSignature,
    Mismatch,
    SecretUnavailable,
}

impl HmacVerifyError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingSignature => "webhook-signature-missing",
            Self::MalformedSignature => "webhook-signature-malformed",
            Self::Mismatch => "webhook-signature-invalid",
            Self::SecretUnavailable => "webhook-secret-unavailable",
        }
    }
}

impl fmt::Display for HmacVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSignature => f.write_str("missing webhook HMAC signature header"),
            Self::MalformedSignature => {
                f.write_str("malformed webhook HMAC signature (expected `sha256=<64-hex>`)")
            }
            Self::Mismatch => f.write_str("webhook HMAC-SHA256 signature verification failed"),
            Self::SecretUnavailable => f.write_str("webhook verification secret unavailable"),
        }
    }
}

impl core::error::Error for HmacVerifyError {}

/// Source supplying the active [`WebhookSecretSet`] (static or live-reloading from a mounted
/// Kubernetes `Secret` directory).
pub trait WebhookSecretSource: Send + Sync {
    fn load_secrets(&self) -> Result<WebhookSecretSet, HmacVerifyError>;
}

/// In-memory [`WebhookSecretSource`] backed by a fixed [`WebhookSecretSet`].
#[derive(Debug, Clone)]
pub struct StaticWebhookSecretSource {
    secrets: WebhookSecretSet,
}

impl StaticWebhookSecretSource {
    #[must_use]
    pub const fn new(secrets: WebhookSecretSet) -> Self {
        Self { secrets }
    }
}

impl WebhookSecretSource for StaticWebhookSecretSource {
    fn load_secrets(&self) -> Result<WebhookSecretSet, HmacVerifyError> {
        Ok(self.secrets.clone())
    }
}

/// Live-reloading [`WebhookSecretSource`] reading `current` and optional `previous` secret files
/// from a mounted Kubernetes `Secret` directory (`controller.webhookSecretName`, `SPEC.md` §7.2).
#[derive(Debug, Clone)]
pub struct FileWebhookSecretSource {
    dir: PathBuf,
}

impl FileWebhookSecretSource {
    #[must_use]
    pub const fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
}

impl WebhookSecretSource for FileWebhookSecretSource {
    fn load_secrets(&self) -> Result<WebhookSecretSet, HmacVerifyError> {
        let current = read_bounded_secret_file(&self.dir.join("current"))?
            .ok_or(HmacVerifyError::SecretUnavailable)?;
        let previous = read_bounded_secret_file(&self.dir.join("previous"))?;
        WebhookSecretSet::new(current, previous).map_err(|_| HmacVerifyError::SecretUnavailable)
    }
}

fn read_bounded_secret_file(path: &std::path::Path) -> Result<Option<Vec<u8>>, HmacVerifyError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(HmacVerifyError::SecretUnavailable),
    };
    let meta = file
        .metadata()
        .map_err(|_| HmacVerifyError::SecretUnavailable)?;
    if !meta.file_type().is_file() || meta.len() > MAX_WEBHOOK_SECRET_FILE_BYTES {
        return Err(HmacVerifyError::SecretUnavailable);
    }
    let mut raw = Vec::new();
    let limit = MAX_WEBHOOK_SECRET_FILE_BYTES.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut raw)
        .map_err(|_| HmacVerifyError::SecretUnavailable)?;
    if raw.len() as u64 > MAX_WEBHOOK_SECRET_FILE_BYTES {
        return Err(HmacVerifyError::SecretUnavailable);
    }
    // Strip trailing ASCII newline/carriage-return if present in Kubernetes Secret key files.
    while matches!(raw.last(), Some(b'\n' | b'\r')) {
        raw.pop();
    }
    if raw.is_empty() {
        return Ok(None);
    }
    Ok(Some(raw))
}

/// Verifies an inbound `sha256=<64-hex>` webhook signature header against `secrets` using
/// constant-time [`aws_lc_rs::hmac::verify`].
///
/// Checks both `current` and (when configured) `previous` without short-circuiting so dual-secret
/// overlap works transparently without leaking which slot matched via timing. Rejects missing,
/// empty, malformed, or mismatched signatures fail-closed.
pub fn verify_webhook_hmac(
    secrets: &WebhookSecretSet,
    signature_header: Option<&str>,
    body: &[u8],
) -> Result<MatchedSecretSlot, HmacVerifyError> {
    let raw_header = signature_header.ok_or(HmacVerifyError::MissingSignature)?;
    let trimmed = raw_header.trim();
    if trimmed.is_empty() {
        return Err(HmacVerifyError::MissingSignature);
    }

    let provided_tag = parse_sha256_signature_header(trimmed)?;

    let current_key = hmac::Key::new(hmac::HMAC_SHA256, secrets.current.expose());
    let current_ok = hmac::verify(&current_key, body, &provided_tag).is_ok();

    let previous_ok = match secrets.previous.as_ref() {
        Some(prev) => {
            let prev_key = hmac::Key::new(hmac::HMAC_SHA256, prev.expose());
            hmac::verify(&prev_key, body, &provided_tag).is_ok()
        }
        None => false,
    };

    if current_ok {
        Ok(MatchedSecretSlot::Current)
    } else if previous_ok {
        Ok(MatchedSecretSlot::Previous)
    } else {
        Err(HmacVerifyError::Mismatch)
    }
}

/// Computes a canonical `sha256=<64-lowercase-hex>` HMAC-SHA256 signature header value using
/// [`aws_lc_rs::hmac::sign`].
#[must_use]
pub fn compute_webhook_hmac_header(secret: &[u8], body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, body);
    let mut out = String::with_capacity("sha256=".len() + 64);
    out.push_str("sha256=");
    for &byte in tag.as_ref() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn parse_sha256_signature_header(value: &str) -> Result<[u8; 32], HmacVerifyError> {
    let hex_part = value
        .strip_prefix("sha256=")
        .ok_or(HmacVerifyError::MalformedSignature)?;
    let bytes = hex_part.as_bytes();
    if bytes.len() != 64 {
        return Err(HmacVerifyError::MalformedSignature);
    }
    let mut out = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (idx, chunk) in pairs.iter().enumerate() {
        let hi = decode_hex_nibble(chunk[0]).ok_or(HmacVerifyError::MalformedSignature)?;
        let lo = decode_hex_nibble(chunk[1]).ok_or(HmacVerifyError::MalformedSignature)?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Minimal trigger extracted from an authenticated webhook delivery (`SPEC.md` §7.2).
///
/// Intentionally carries NO commit SHAs, file lists, authors, or approvals: downstream code MUST
/// fetch authoritative PR state directly from [`crate::git::GitAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookTrigger {
    /// Pull request opened, synchronized, edited, or retargeted; trigger re-evaluation from Git.
    PullRequest {
        pr_number: u64,
        delivery_id: Option<String>,
    },
    /// Push to a branch; trigger re-evaluation of open pull requests targeting `branch` from Git.
    BaseBranchPush {
        branch: String,
        delivery_id: Option<String>,
    },
    /// Authenticated delivery for an event/action that does not require Gate re-evaluation.
    Ignored {
        event: String,
        delivery_id: Option<String>,
    },
}

/// Raw webhook envelope parsed ONLY after HMAC verification succeeds.
///
/// Explicitly ignores any untrusted commit SHAs, changed files, author claims, or statuses.
#[derive(Debug, Deserialize)]
struct RawWebhookEnvelope {
    event: Option<String>,
    action: Option<String>,
    #[serde(rename = "deliveryId")]
    delivery_id: Option<String>,
    #[serde(rename = "pullRequestNumber")]
    pull_request_number: Option<u64>,
    number: Option<u64>,
    pull_request: Option<RawPullRequestRef>,
    #[serde(rename = "baseBranch")]
    base_branch: Option<String>,
    #[serde(rename = "ref")]
    git_ref: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawPullRequestRef {
    number: Option<u64>,
}

/// Extracts a trigger-only [`WebhookTrigger`] from an already-authenticated webhook body.
///
/// Supports both the canonical `schemas/contracts/git.schema.json` payload shape and native
/// Forgejo/Gitea/GitHub webhook payloads (`X-Forgejo-Event` / `X-Gitea-Event` / `X-GitHub-Event`).
/// Any untrusted SHAs, changed files, or author claims in the JSON body are discarded.
pub fn extract_webhook_trigger(
    event_header: Option<&str>,
    delivery_header: Option<&str>,
    body: &[u8],
) -> Result<WebhookTrigger, &'static str> {
    let envelope: RawWebhookEnvelope =
        serde_json::from_slice(body).map_err(|_| "webhook body is not valid JSON")?;

    let delivery_id = delivery_header
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.bytes().any(|b| b.is_ascii_control()))
        .map(str::to_owned)
        .or_else(|| {
            envelope
                .delivery_id
                .as_deref()
                .map(str::trim)
                .filter(|s| {
                    !s.is_empty() && s.len() <= 128 && !s.bytes().any(|b| b.is_ascii_control())
                })
                .map(str::to_owned)
        });

    let event = envelope
        .event
        .as_deref()
        .or(event_header)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("missing webhook event name")?;

    // Forgejo 17 sends review verdicts as `pull_request_{approved,rejected}` in `X-Forgejo-Event` /
    // `X-Gitea-Event` (`pull_request_review_*` only in `X-*-Event-Type`). Comments and review
    // requests change none of the facts the Gate reads, so they fall through to `Ignored`.
    match event {
        "pull_request"
        | "pull_request_base_update"
        | "pull_request_sync"
        | "pull_request_review"
        | "pull_request_review_approved"
        | "pull_request_review_rejected"
        | "pull_request_approved"
        | "pull_request_rejected" => {
            if let Some(action) = envelope.action.as_deref()
                && matches!(action, "closed" | "labeled" | "unlabeled" | "assigned")
            {
                return Ok(WebhookTrigger::Ignored {
                    event: format!("{event}:{action}"),
                    delivery_id,
                });
            }
            let pr_number = envelope
                .pull_request_number
                .or(envelope.number)
                .or_else(|| envelope.pull_request.and_then(|p| p.number))
                .filter(|&n| n >= 1)
                .ok_or("pull_request webhook missing valid pull request number")?;
            Ok(WebhookTrigger::PullRequest {
                pr_number,
                delivery_id,
            })
        }
        "push" => {
            let branch = envelope
                .base_branch
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    envelope
                        .git_ref
                        .as_deref()
                        .and_then(|r| r.strip_prefix("refs/heads/"))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                });
            match branch {
                Some(b) if b.len() <= 256 && !b.bytes().any(|c| c.is_ascii_control()) => {
                    Ok(WebhookTrigger::BaseBranchPush {
                        branch: b.to_owned(),
                        delivery_id,
                    })
                }
                Some(_) => Err("push webhook branch name invalid"),
                None => Ok(WebhookTrigger::Ignored {
                    event: "push:non-branch".to_owned(),
                    delivery_id,
                }),
            }
        }
        other => Ok(WebhookTrigger::Ignored {
            event: other.chars().take(64).collect(),
            delivery_id,
        }),
    }
}

/// Result returned by a [`WebhookHandler`] after processing an authenticated [`WebhookTrigger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookDispatchOutcome {
    pub http_status: u16,
    pub status_label: &'static str,
    pub pr_number: Option<u64>,
    pub gate_open: Option<bool>,
}

impl WebhookDispatchOutcome {
    #[must_use]
    pub const fn processed(pr_number: u64, gate_open: bool) -> Self {
        Self {
            http_status: 200,
            status_label: "processed",
            pr_number: Some(pr_number),
            gate_open: Some(gate_open),
        }
    }

    #[must_use]
    pub const fn processed_push() -> Self {
        Self {
            http_status: 200,
            status_label: "processed",
            pr_number: None,
            gate_open: None,
        }
    }

    #[must_use]
    pub const fn ignored() -> Self {
        Self {
            http_status: 200,
            status_label: "ignored",
            pr_number: None,
            gate_open: None,
        }
    }

    #[must_use]
    pub const fn unavailable() -> Self {
        Self {
            http_status: 503,
            status_label: "unavailable",
            pr_number: None,
            gate_open: Some(false),
        }
    }
}

/// Async handler invoked ONLY for HMAC-authenticated [`WebhookTrigger`] events.
pub trait WebhookHandler: Send + Sync + 'static {
    fn handle_trigger(
        &self,
        trigger: WebhookTrigger,
    ) -> impl Future<Output = WebhookDispatchOutcome> + Send;
}

/// Configuration for the inbound Git webhook HTTP listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookServerConfig {
    pub listen_addr: SocketAddr,
    pub path: String,
    pub signature_header: String,
    pub io_timeout: Duration,
    pub handler_timeout: Duration,
    pub max_body_bytes: usize,
}

impl WebhookServerConfig {
    /// Creates a validated [`WebhookServerConfig`] with conservative defaults (`<= 1 MiB` body,
    /// `5s` I/O timeout, `30s` handler timeout, `/webhooks/git`, `X-Hub-Signature-256`).
    pub fn new(listen_addr: SocketAddr) -> Self {
        Self {
            listen_addr,
            path: DEFAULT_WEBHOOK_PATH.to_owned(),
            signature_header: DEFAULT_WEBHOOK_SIGNATURE_HEADER.to_owned(),
            io_timeout: DEFAULT_WEBHOOK_IO_TIMEOUT,
            handler_timeout: DEFAULT_WEBHOOK_HANDLER_TIMEOUT,
            max_body_bytes: MAX_WEBHOOK_BODY_BYTES,
        }
    }

    /// Overrides the inbound HTTP path (must start with `/`).
    pub fn with_path(mut self, path: impl Into<String>) -> Result<Self, GitError> {
        let p = path.into();
        if !p.starts_with('/') || p.len() > 256 || p.bytes().any(|b| b.is_ascii_control()) {
            return Err(GitError::InvalidConfig {
                field: "webhookPath",
                reason: "must start with `/` and be 1..=256 printable bytes",
            });
        }
        self.path = p;
        Ok(self)
    }

    /// Overrides the inbound HMAC signature header name (matches `git.schema.json` pattern).
    pub fn with_signature_header(mut self, header: impl Into<String>) -> Result<Self, GitError> {
        let h = header.into();
        let bytes = h.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= 64
            && bytes[0].is_ascii_alphabetic()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-');
        if !valid {
            return Err(GitError::InvalidConfig {
                field: "webhookSignatureHeader",
                reason: "must match ^[A-Za-z][A-Za-z0-9-]{0,63}$",
            });
        }
        self.signature_header = h;
        Ok(self)
    }

    /// Caps the maximum accepted webhook body size (never exceeding [`MAX_WEBHOOK_BODY_BYTES`]).
    pub fn with_max_body_bytes(mut self, max_bytes: usize) -> Result<Self, GitError> {
        if max_bytes == 0 || max_bytes > MAX_WEBHOOK_BODY_BYTES {
            return Err(GitError::InvalidConfig {
                field: "webhookMaxBodyBytes",
                reason: "must be between 1 and 1048576 bytes (1 MiB)",
            });
        }
        self.max_body_bytes = max_bytes;
        Ok(self)
    }
}

/// Running bounded HTTP/1.1 Git webhook listener handle.
pub struct WebhookServer {
    local_addr: SocketAddr,
    task: JoinHandle<()>,
    background_tasks: Vec<JoinHandle<()>>,
}

impl WebhookServer {
    /// Binds `config.listen_addr` and spawns the authenticated webhook accept loop.
    pub async fn start<S, H>(
        config: WebhookServerConfig,
        secret_source: Arc<S>,
        handler: Arc<H>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<Self, GitError>
    where
        S: WebhookSecretSource + 'static,
        H: WebhookHandler,
    {
        if config.max_body_bytes == 0 || config.max_body_bytes > MAX_WEBHOOK_BODY_BYTES {
            return Err(GitError::InvalidConfig {
                field: "webhookMaxBodyBytes",
                reason: "must be between 1 and 1048576 bytes (1 MiB)",
            });
        }

        let listener = TcpListener::bind(config.listen_addr)
            .await
            .map_err(|_| GitError::WebhookBindFailed)?;
        let local_addr = listener
            .local_addr()
            .map_err(|_| GitError::WebhookBindFailed)?;
        let read_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UNAUTH_READS));
        let dispatch_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_AUTH_DISPATCH));
        let shared_cfg = Arc::new(config);

        tracing::info!(
            event = "webhook_server_listening",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            listen_addr = %local_addr,
            path = %shared_cfg.path,
            signature_header = %shared_cfg.signature_header,
        );

        let task = tokio::spawn(async move {
            // Track active connection tasks so graceful shutdown drains in-flight Gate updates
            // instead of abandoning them mid-run (B1).
            let mut active_tasks = tokio::task::JoinSet::new();
            loop {
                while active_tasks.try_join_next().is_some() {}
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let r_sem = Arc::clone(&read_sem);
                                let d_sem = Arc::clone(&dispatch_sem);
                                let cfg = Arc::clone(&shared_cfg);
                                let secrets = Arc::clone(&secret_source);
                                let h = Arc::clone(&handler);
                                active_tasks.spawn(async move {
                                    handle_webhook_connection(
                                        stream,
                                        &cfg,
                                        r_sem,
                                        d_sem,
                                        secrets.as_ref(),
                                        h.as_ref(),
                                    )
                                    .await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        }
                    }
                }
            }
            while active_tasks.join_next().await.is_some() {}
            tracing::info!(
                event = "webhook_server_stopped",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            );
        });

        Ok(Self {
            local_addr,
            task,
            background_tasks: Vec::new(),
        })
    }

    /// Attaches a companion background task (such as the `Application/kernel` watcher) so
    /// [`Self::join`] drains and aborts it cleanly on shutdown alongside the accept loop.
    #[must_use]
    pub fn with_background_task(mut self, handle: JoinHandle<()>) -> Self {
        self.background_tasks.push(handle);
        self
    }

    /// Returns the actual bound socket address (useful when binding `:0` in tests).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Awaits termination of the accept loop and all attached background tasks within `timeout`.
    pub async fn join(self, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut handle = self.task;
        if tokio::time::timeout_at(deadline, &mut handle)
            .await
            .is_err()
        {
            handle.abort();
        }
        for mut bg in self.background_tasks {
            if tokio::time::timeout_at(deadline, &mut bg).await.is_err() {
                bg.abort();
            }
        }
    }
}

struct ParsedIncomingRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Parsed HTTP/1.x request head produced by the shared bounded reader
/// ([`read_bounded_http_request_head`]) used by both the webhook and connect listeners.
pub(crate) struct ParsedHttpHead {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) content_length: Option<usize>,
    pub(crate) is_chunked: bool,
    pub(crate) leftover: Vec<u8>,
}

pub(crate) enum ReadRequestError {
    BadRequest(&'static str),
    HeaderTooLarge,
    PayloadTooLarge,
    Io,
}

async fn handle_webhook_connection<S, H>(
    mut stream: TcpStream,
    config: &WebhookServerConfig,
    read_sem: Arc<Semaphore>,
    dispatch_sem: Arc<Semaphore>,
    secret_source: &S,
    handler: &H,
) where
    S: WebhookSecretSource,
    H: WebhookHandler,
{
    // Stage 1: acquire unauthenticated read permit, read request, verify HMAC, and release read
    // permit BEFORE invoking the handler so slow unauthenticated peers cannot starve authenticated
    // Gate evaluations (M2).
    let read_permit =
        match tokio::time::timeout(WEBHOOK_PERMIT_WAIT, read_sem.acquire_owned()).await {
            Ok(Ok(p)) => p,
            _ => {
                send_json_response(
                    &mut stream,
                    503,
                    "{\"status\":\"overloaded\"}\n",
                    config.io_timeout,
                )
                .await;
                return;
            }
        };

    let req = match tokio::time::timeout(
        config.io_timeout,
        read_bounded_http_request(&mut stream, config.max_body_bytes),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(ReadRequestError::HeaderTooLarge)) => {
            send_json_response(
                &mut stream,
                431,
                "{\"status\":\"header-too-large\"}\n",
                config.io_timeout,
            )
            .await;
            return;
        }
        Ok(Err(ReadRequestError::PayloadTooLarge)) => {
            send_json_response(
                &mut stream,
                413,
                "{\"status\":\"payload-too-large\"}\n",
                config.io_timeout,
            )
            .await;
            return;
        }
        Ok(Err(ReadRequestError::BadRequest(reason))) => {
            tracing::warn!(
                event = "webhook_bad_request",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                reason = reason,
            );
            send_json_response(
                &mut stream,
                400,
                "{\"status\":\"bad-request\"}\n",
                config.io_timeout,
            )
            .await;
            return;
        }
        Err(_) => {
            send_json_response(
                &mut stream,
                408,
                "{\"status\":\"request-timeout\"}\n",
                config.io_timeout,
            )
            .await;
            return;
        }
        Ok(Err(ReadRequestError::Io)) => return,
    };

    if req.path != config.path {
        send_json_response(
            &mut stream,
            404,
            "{\"status\":\"not-found\"}\n",
            config.io_timeout,
        )
        .await;
        return;
    }

    if req.method != "POST" {
        send_json_response(
            &mut stream,
            405,
            "{\"status\":\"method-not-allowed\"}\n",
            config.io_timeout,
        )
        .await;
        return;
    }

    // 1. Authenticate HMAC-SHA256 BEFORE touching JSON body!
    let secrets = match secret_source.load_secrets() {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(
                event = "webhook_secret_load_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                error_code = err.code(),
            );
            send_json_response(
                &mut stream,
                503,
                "{\"status\":\"webhook-secret-unavailable\"}\n",
                config.io_timeout,
            )
            .await;
            return;
        }
    };

    let sig_header = find_header(&req.headers, &config.signature_header);
    let matched_slot = match verify_webhook_hmac(&secrets, sig_header, &req.body) {
        Ok(slot) => slot,
        Err(err) => {
            tracing::warn!(
                event = "webhook_hmac_rejected",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                error_code = err.code(),
                body_bytes = req.body.len(),
            );
            let status_code = match err {
                HmacVerifyError::MissingSignature | HmacVerifyError::MalformedSignature => 401,
                HmacVerifyError::Mismatch => 403,
                HmacVerifyError::SecretUnavailable => 503,
            };
            let body = format!("{{\"status\":\"{}\"}}\n", err.code());
            send_json_response(&mut stream, status_code, &body, config.io_timeout).await;
            return;
        }
    };

    // Release the unauthenticated read permit now that HMAC authentication succeeded.
    drop(read_permit);

    // 2. Extract minimal trigger-only event (discards SHAs, files, authors).
    let event_header = find_header(&req.headers, "X-Forgejo-Event")
        .or_else(|| find_header(&req.headers, "X-Gitea-Event"))
        .or_else(|| find_header(&req.headers, "X-GitHub-Event"));
    let delivery_header = find_header(&req.headers, "X-Forgejo-Delivery")
        .or_else(|| find_header(&req.headers, "X-Gitea-Delivery"))
        .or_else(|| find_header(&req.headers, "X-GitHub-Delivery"));

    let trigger = match extract_webhook_trigger(event_header, delivery_header, &req.body) {
        Ok(t) => t,
        Err(reason) => {
            tracing::warn!(
                event = "webhook_payload_invalid",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                secret_slot = matched_slot.as_str(),
                reason = reason,
            );
            send_json_response(
                &mut stream,
                400,
                "{\"status\":\"invalid-webhook-payload\"}\n",
                config.io_timeout,
            )
            .await;
            return;
        }
    };

    tracing::info!(
        event = "webhook_authenticated",
        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        secret_slot = matched_slot.as_str(),
    );

    // Stage 2: acquire authenticated dispatch permit and run handler under a strict timeout.
    let _dispatch_permit =
        match tokio::time::timeout(config.io_timeout, dispatch_sem.acquire_owned()).await {
            Ok(Ok(p)) => p,
            _ => {
                send_json_response(
                    &mut stream,
                    503,
                    "{\"status\":\"dispatch-overloaded\"}\n",
                    config.io_timeout,
                )
                .await;
                return;
            }
        };

    let outcome =
        match tokio::time::timeout(config.handler_timeout, handler.handle_trigger(trigger)).await {
            Ok(o) => o,
            Err(_) => {
                tracing::warn!(
                    event = "webhook_handler_timed_out",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                );
                WebhookDispatchOutcome::unavailable()
            }
        };
    let body = serde_json::json!({
        "status": outcome.status_label,
        "pr_number": outcome.pr_number,
        "gate_open": outcome.gate_open,
    })
    .to_string()
        + "\n";
    send_json_response(&mut stream, outcome.http_status, &body, config.io_timeout).await;
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Reads and strictly validates a bounded HTTP/1.x request head up to `max_header_bytes`.
///
/// Shared between the Git webhook server and the read-only connect server so HTTP framing,
/// header-name (`tchar`), bare CR/LF, line-folding, and `Content-Length`/`Transfer-Encoding`
/// smuggling defenses live in one place.
pub(crate) async fn read_bounded_http_request_head(
    stream: &mut TcpStream,
    max_header_bytes: usize,
) -> Result<ParsedHttpHead, ReadRequestError> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            break pos;
        }
        if buf.len() >= max_header_bytes {
            return Err(ReadRequestError::HeaderTooLarge);
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| ReadRequestError::Io)?;
        if n == 0 {
            return Err(ReadRequestError::BadRequest("EOF before end of headers"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    if header_end > max_header_bytes {
        return Err(ReadRequestError::HeaderTooLarge);
    }

    let header_bytes = &buf[..header_end];
    let header_text = core::str::from_utf8(header_bytes)
        .map_err(|_| ReadRequestError::BadRequest("non-UTF-8 headers"))?;

    let mut lines = header_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(ReadRequestError::BadRequest("empty request line"))?;
    if request_line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ReadRequestError::BadRequest(
            "control byte in HTTP request line",
        ));
    }
    let mut req_parts = request_line.split(' ');
    let method = req_parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP method"))?;
    let target = req_parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP target"))?;
    let version = req_parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP version"))?;
    if req_parts.next().is_some()
        || method.is_empty()
        || !target.starts_with('/')
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return Err(ReadRequestError::BadRequest(
            "unsupported HTTP request line",
        ));
    }

    let path = target.split('?').next().unwrap_or(target).to_owned();

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            return Err(ReadRequestError::BadRequest(
                "obsolete line-folded header forbidden",
            ));
        }
        // Reject bare CR/LF and non-HTAB control bytes in header lines (RFC 9112 §2.2/§5.5).
        if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(ReadRequestError::BadRequest(
                "control byte in HTTP header line",
            ));
        }
        let Some((raw_name, value)) = line.split_once(':') else {
            return Err(ReadRequestError::BadRequest("malformed header line"));
        };
        if raw_name.is_empty() || !raw_name.bytes().all(is_rfc9110_tchar) {
            return Err(ReadRequestError::BadRequest("invalid header name"));
        }
        let name = raw_name.to_ascii_lowercase();
        let val_trimmed = value.trim();
        if name == "content-length" {
            if val_trimmed.is_empty() || !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ReadRequestError::BadRequest("invalid Content-Length"));
            }
            let parsed = val_trimmed
                .parse::<usize>()
                .map_err(|_| ReadRequestError::BadRequest("invalid Content-Length"))?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(ReadRequestError::BadRequest("conflicting Content-Length"));
            }
            content_length = Some(parsed);
        } else if name == "transfer-encoding" {
            if val_trimmed.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else {
                return Err(ReadRequestError::BadRequest(
                    "unsupported Transfer-Encoding",
                ));
            }
        }
        headers.push((name, val_trimmed.to_owned()));
    }

    // Reject HTTP request smuggling ambiguity (RFC 9112 §6.3).
    if is_chunked && content_length.is_some() {
        return Err(ReadRequestError::BadRequest(
            "ambiguous Content-Length and Transfer-Encoding",
        ));
    }

    let leftover = buf[header_end + 4..].to_vec();
    Ok(ParsedHttpHead {
        method: method.to_owned(),
        path,
        headers,
        content_length,
        is_chunked,
        leftover,
    })
}

fn is_rfc9110_tchar(b: u8) -> bool {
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

async fn read_bounded_http_request(
    stream: &mut TcpStream,
    max_body_bytes: usize,
) -> Result<ParsedIncomingRequest, ReadRequestError> {
    let head = read_bounded_http_request_head(stream, MAX_WEBHOOK_HEADER_BYTES).await?;
    let mut chunk = [0u8; 4096];
    let body = if head.is_chunked {
        read_chunked_body(stream, head.leftover, max_body_bytes).await?
    } else {
        let expected_len = head.content_length.unwrap_or(0);
        if expected_len > max_body_bytes {
            return Err(ReadRequestError::PayloadTooLarge);
        }
        if head.leftover.len() > expected_len {
            // Extra bytes past Content-Length: only slice exact expected_len.
            head.leftover[..expected_len].to_vec()
        } else {
            let mut body = Vec::with_capacity(expected_len);
            body.extend_from_slice(&head.leftover);
            while body.len() < expected_len {
                let remaining = expected_len - body.len();
                let to_read = remaining.min(chunk.len());
                let n = stream
                    .read(&mut chunk[..to_read])
                    .await
                    .map_err(|_| ReadRequestError::Io)?;
                if n == 0 {
                    return Err(ReadRequestError::BadRequest("truncated request body"));
                }
                body.extend_from_slice(&chunk[..n]);
            }
            body
        }
    };

    Ok(ParsedIncomingRequest {
        method: head.method,
        path: head.path,
        headers: head.headers,
        body,
    })
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    mut raw: Vec<u8>,
    max_body_bytes: usize,
) -> Result<Vec<u8>, ReadRequestError> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut cursor = 0usize;

    loop {
        // Read chunk-size line ending with `\r\n`.
        let line_end = loop {
            if let Some(rel) = find_crlf(&raw[cursor..]) {
                break cursor + rel;
            }
            if raw.len().saturating_sub(cursor) > 128 {
                return Err(ReadRequestError::BadRequest("chunk size line too long"));
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|_| ReadRequestError::Io)?;
            if n == 0 {
                return Err(ReadRequestError::BadRequest("EOF in chunked header"));
            }
            raw.extend_from_slice(&tmp[..n]);
        };

        let size_line = core::str::from_utf8(&raw[cursor..line_end])
            .map_err(|_| ReadRequestError::BadRequest("invalid chunk size encoding"))?;
        let size_hex = size_line.split(';').next().unwrap_or(size_line).trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ReadRequestError::BadRequest("invalid hex chunk size"));
        }
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ReadRequestError::BadRequest("invalid hex chunk size"))?;
        cursor = line_end + 2;

        if chunk_len == 0 {
            return Ok(out);
        }

        let new_total = out
            .len()
            .checked_add(chunk_len)
            .ok_or(ReadRequestError::PayloadTooLarge)?;
        if new_total > max_body_bytes {
            return Err(ReadRequestError::PayloadTooLarge);
        }

        let need_end = cursor
            .checked_add(chunk_len)
            .and_then(|v| v.checked_add(2))
            .ok_or(ReadRequestError::PayloadTooLarge)?;
        while raw.len() < need_end {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|_| ReadRequestError::Io)?;
            if n == 0 {
                return Err(ReadRequestError::BadRequest("EOF in chunk payload"));
            }
            raw.extend_from_slice(&tmp[..n]);
        }

        if &raw[cursor + chunk_len..cursor + chunk_len + 2] != b"\r\n" {
            return Err(ReadRequestError::BadRequest("missing CRLF after chunk"));
        }
        out.extend_from_slice(&raw[cursor..cursor + chunk_len]);
        cursor += chunk_len + 2;

        // Compact already-consumed buffer to bound memory usage.
        if cursor >= 8192 {
            raw.drain(..cursor);
            cursor = 0;
        }
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

async fn send_json_response(
    stream: &mut TcpStream,
    status_code: u16,
    body: &str,
    io_timeout: Duration,
) {
    let reason = match status_code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let response = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tokio::time::timeout(io_timeout, async {
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_verification_supports_dual_secret_overlap_and_rejects_bad_inputs() {
        let cur = b"current-rotation-secret-01".to_vec();
        let prev = b"previous-rotation-secret-00".to_vec();
        let secrets = WebhookSecretSet::new(cur.clone(), Some(prev.clone())).unwrap();
        let body = br#"{"event":"pull_request","pullRequestNumber":42}"#;

        let sig_cur = compute_webhook_hmac_header(&cur, body);
        assert_eq!(
            verify_webhook_hmac(&secrets, Some(&sig_cur), body),
            Ok(MatchedSecretSlot::Current)
        );

        let sig_prev = compute_webhook_hmac_header(&prev, body);
        assert_eq!(
            verify_webhook_hmac(&secrets, Some(&sig_prev), body),
            Ok(MatchedSecretSlot::Previous)
        );

        // Tampered body fails closed.
        let tampered = br#"{"event":"pull_request","pullRequestNumber":43}"#;
        assert_eq!(
            verify_webhook_hmac(&secrets, Some(&sig_cur), tampered),
            Err(HmacVerifyError::Mismatch)
        );

        // Missing, empty, malformed, and wrong-prefix headers all fail closed.
        assert_eq!(
            verify_webhook_hmac(&secrets, None, body),
            Err(HmacVerifyError::MissingSignature)
        );
        assert_eq!(
            verify_webhook_hmac(&secrets, Some("   "), body),
            Err(HmacVerifyError::MissingSignature)
        );
        assert_eq!(
            verify_webhook_hmac(&secrets, Some("sha1=deadbeef"), body),
            Err(HmacVerifyError::MalformedSignature)
        );
        assert_eq!(
            verify_webhook_hmac(&secrets, Some("sha256=not-hex"), body),
            Err(HmacVerifyError::MalformedSignature)
        );
        let bare_hex = sig_cur.strip_prefix("sha256=").unwrap();
        assert_eq!(
            verify_webhook_hmac(&secrets, Some(bare_hex), body),
            Err(HmacVerifyError::MalformedSignature)
        );

        // Debug representation never leaks either secret.
        let dbg = format!("{secrets:?}");
        assert!(!dbg.contains("current-rotation-secret-01"));
        assert!(!dbg.contains("previous-rotation-secret-00"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn extract_webhook_trigger_discards_untrusted_shas_and_files() {
        let forged_payload = br#"{
            "event": "pull_request",
            "deliveryId": "deliv-1",
            "pullRequestNumber": 17,
            "headCommit": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "baseCommit": "cafebabecafebabecafebabecafebabecafebabe",
            "changedFiles": ["README.md"],
            "author": {"login": "admin-forged"}
        }"#;
        let trigger = extract_webhook_trigger(None, None, forged_payload).unwrap();
        assert_eq!(
            trigger,
            WebhookTrigger::PullRequest {
                pr_number: 17,
                delivery_id: Some("deliv-1".to_owned()),
            }
        );

        // Native Forgejo PR webhook format.
        let forgejo_pr = br#"{"action":"synchronized","number":9,"pull_request":{"number":9}}"#;
        assert_eq!(
            extract_webhook_trigger(Some("pull_request"), Some("fg-99"), forgejo_pr).unwrap(),
            WebhookTrigger::PullRequest {
                pr_number: 9,
                delivery_id: Some("fg-99".to_owned()),
            }
        );

        // Native Forgejo 17 review delivery: a verdict re-runs the Gate, a comment does not.
        let forgejo_review = br#"{"action":"reviewed","number":9,"pull_request":{"number":9}}"#;
        for event in ["pull_request_approved", "pull_request_rejected"] {
            assert_eq!(
                extract_webhook_trigger(Some(event), None, forgejo_review).unwrap(),
                WebhookTrigger::PullRequest {
                    pr_number: 9,
                    delivery_id: None,
                }
            );
        }
        for event in [
            "pull_request_comment",
            "pull_request_review_comment",
            "pull_request_review_request",
        ] {
            assert_eq!(
                extract_webhook_trigger(Some(event), None, forgejo_review).unwrap(),
                WebhookTrigger::Ignored {
                    event: event.to_owned(),
                    delivery_id: None,
                }
            );
        }

        // Native Forgejo push webhook format.
        let forgejo_push = br#"{"ref":"refs/heads/main"}"#;
        assert_eq!(
            extract_webhook_trigger(Some("push"), None, forgejo_push).unwrap(),
            WebhookTrigger::BaseBranchPush {
                branch: "main".to_owned(),
                delivery_id: None,
            }
        );
    }
}
