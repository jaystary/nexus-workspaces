//! Feature: WS8a
//!
//! Provider-agnostic Zentrale Git service contract boundary (`SPEC.md` §§4.1, 7.2, `K6`, `U24`,
//! `W18`) aligned with `schemas/contracts/git.schema.json`.
//!
//! Abstracts pull-request declaration reads and commit-status writes behind [`GitAdapter`] so
//! replacing Forgejo with another Git service changes only the adapter and installation
//! configuration while leaving declarations and the Gate pipeline unchanged. Outbound Git
//! authentication uses short-lived tokens from [`TokenProvider`] with zero static PATs (`U24`).

use core::fmt;
use core::future::Future;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use workspace_model::error::{ErrorClass, Redacted};

use crate::check::{MAX_DECLARATION_FILE_BYTES, MAX_KERNEL_GENERATED_FILE_BYTES};

/// Maximum permitted length of a commit status description (`schemas/contracts/git.schema.json`).
pub const MAX_STATUS_DESCRIPTION_BYTES: usize = 1024;

/// Maximum size of a projected OIDC bearer token file read by [`FileTokenProvider`] (64 KiB).
pub const MAX_TOKEN_FILE_BYTES: u64 = 64 * 1024;

/// Maximum length of a `git.statusContext` prefix (`schemas/contracts/git.schema.json`).
pub const MAX_STATUS_CONTEXT_LEN: usize = 63;

/// Typed error returned by Git contract operations (`REPORT.md` §3.10).
///
/// Never embeds raw OIDC tokens, Authorization headers, or HMAC secrets in `Display` or `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    InvalidUrl {
        field: &'static str,
        reason: &'static str,
    },
    InvalidCommitSha {
        field: &'static str,
    },
    InvalidStatusContext {
        reason: &'static str,
    },
    TokenUnavailable {
        reason: &'static str,
    },
    HttpTransport {
        operation: &'static str,
        detail: &'static str,
    },
    HttpStatus {
        operation: &'static str,
        status_code: u16,
    },
    ResponseTooLarge {
        operation: &'static str,
        limit_bytes: usize,
    },
    MalformedResponse {
        operation: &'static str,
        reason: &'static str,
    },
    WebhookBindFailed,
}

impl GitError {
    /// Stable machine-readable error code for structured logs and telemetry.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "git-invalid-config",
            Self::InvalidUrl { .. } => "git-invalid-url",
            Self::InvalidCommitSha { .. } => "git-invalid-commit-sha",
            Self::InvalidStatusContext { .. } => "git-invalid-status-context",
            Self::TokenUnavailable { .. } => "git-token-unavailable",
            Self::HttpTransport { .. } => "git-http-transport",
            Self::HttpStatus { .. } => "git-http-status",
            Self::ResponseTooLarge { .. } => "git-response-too-large",
            Self::MalformedResponse { .. } => "git-malformed-response",
            Self::WebhookBindFailed => "git-webhook-bind-failed",
        }
    }

    /// Error class separating invalid inputs/config from retryable external failures.
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfig { .. }
            | Self::InvalidUrl { .. }
            | Self::InvalidCommitSha { .. }
            | Self::InvalidStatusContext { .. } => ErrorClass::Invalid,
            Self::HttpStatus {
                status_code: 400 | 401 | 403 | 404 | 422,
                ..
            } => ErrorClass::Invalid,
            Self::TokenUnavailable { .. }
            | Self::HttpTransport { .. }
            | Self::HttpStatus { .. }
            | Self::ResponseTooLarge { .. }
            | Self::MalformedResponse { .. }
            | Self::WebhookBindFailed => ErrorClass::Unavailable,
        }
    }
}

impl fmt::Display for GitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid Git configuration field `{field}`: {reason}")
            }
            Self::InvalidUrl { field, reason } => {
                write!(f, "invalid Git URL for `{field}`: {reason}")
            }
            Self::InvalidCommitSha { field } => {
                write!(
                    f,
                    "invalid Git commit SHA for `{field}` (expected 40 lowercase hex characters)"
                )
            }
            Self::InvalidStatusContext { reason } => {
                write!(f, "invalid Git statusContext: {reason}")
            }
            Self::TokenUnavailable { reason } => {
                write!(f, "Git authentication token unavailable: {reason}")
            }
            Self::HttpTransport { operation, detail } => {
                write!(
                    f,
                    "Git HTTP transport failure during `{operation}`: {detail}"
                )
            }
            Self::HttpStatus {
                operation,
                status_code,
            } => {
                write!(f, "Git API `{operation}` returned HTTP {status_code}")
            }
            Self::ResponseTooLarge {
                operation,
                limit_bytes,
            } => {
                write!(
                    f,
                    "Git API `{operation}` response exceeded {limit_bytes} byte limit"
                )
            }
            Self::MalformedResponse { operation, reason } => {
                write!(f, "malformed Git API `{operation}` response: {reason}")
            }
            Self::WebhookBindFailed => f.write_str("failed to bind Git webhook HTTP listener"),
        }
    }
}

impl core::error::Error for GitError {}

/// Validated 40-character lowercase hexadecimal Git commit SHA (`git.schema.json` `$defs/gitSha`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GitSha(String);

impl GitSha {
    /// Parses a canonical 40-character lowercase hex commit SHA.
    pub fn parse(raw: &str, field: &'static str) -> Result<Self, GitError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 40
            || !bytes
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return Err(GitError::InvalidCommitSha { field });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrows the validated 40-hex commit SHA string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` when this SHA is the all-zeros Git null object id (initial bootstrap base).
    #[must_use]
    pub fn is_null_sha(&self) -> bool {
        self.0.bytes().all(|b| b == b'0')
    }
}

impl fmt::Display for GitSha {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated commit-status prefix (`installation.git.statusContext`, `git.schema.json`).
///
/// Matches `^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$` (1..=63 characters). Produces
/// `<statusContext>/check` and `<statusContext>/gate` with zero hardcoded installation prefix (`W7`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StatusContext(String);

impl StatusContext {
    /// Validates and constructs a [`StatusContext`] matching `git.schema.json`.
    pub fn parse(raw: &str) -> Result<Self, GitError> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_STATUS_CONTEXT_LEN {
            return Err(GitError::InvalidStatusContext {
                reason: "must be 1..=63 characters",
            });
        }
        let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        let first_ok = bytes.first().copied().is_some_and(is_alnum);
        let last_ok = bytes.last().copied().is_some_and(is_alnum);
        let all_ok = bytes
            .iter()
            .copied()
            .all(|b| is_alnum(b) || matches!(b, b'.' | b'_' | b'-'));
        if !(first_ok && last_ok && all_ok) {
            return Err(GitError::InvalidStatusContext {
                reason: "must match ^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$",
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrows the raw `statusContext` prefix.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `<statusContext>/check` (`SPEC.md` §7.2).
    #[must_use]
    pub fn check_context(&self) -> String {
        format!("{}/check", self.0)
    }

    /// Returns `<statusContext>/gate` (`SPEC.md` §7.2).
    #[must_use]
    pub fn gate_context(&self) -> String {
        format!("{}/gate", self.0)
    }
}

impl fmt::Display for StatusContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Commit-status state matching `schemas/contracts/git.schema.json` `$defs/commitStatusWrite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CommitStatusState {
    Pending,
    Success,
    Failure,
    Error,
}

impl CommitStatusState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for CommitStatusState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outbound commit-status write payload (`schemas/contracts/git.schema.json` `$defs/commitStatusWrite`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitStatusWrite {
    pub context: String,
    pub state: CommitStatusState,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
}

impl CommitStatusWrite {
    /// Builds a sanitized [`CommitStatusWrite`] escaping control characters and bounding
    /// `description` to at most [`MAX_STATUS_DESCRIPTION_BYTES`] UTF-8 bytes.
    #[must_use]
    pub fn new(
        context: impl Into<String>,
        state: CommitStatusState,
        description: &str,
        target_url: Option<String>,
    ) -> Self {
        Self {
            context: context.into(),
            state,
            description: sanitize_status_description(description),
            target_url,
        }
    }
}

/// Sanitizes a commit-status description into a single non-empty line within
/// [`MAX_STATUS_DESCRIPTION_BYTES`] bytes without splitting multi-byte UTF-8 characters.
#[must_use]
pub fn sanitize_status_description(input: &str) -> String {
    let mut cleaned = String::with_capacity(input.len().min(MAX_STATUS_DESCRIPTION_BYTES));
    for ch in input.chars() {
        let replacement = if ch.is_control() { ' ' } else { ch };
        let next_len = cleaned.len().saturating_add(replacement.len_utf8());
        if next_len > MAX_STATUS_DESCRIPTION_BYTES {
            break;
        }
        cleaned.push(replacement);
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "status recorded".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Maximum permitted lifetime (`exp - iat`) in seconds for projected short-lived OIDC/SA JWTs
/// (`SPEC.md` §7.1: tokens live <= 15 minutes, client assertions <= 10 minutes; `U24`).
pub const MAX_SHORT_LIVED_JWT_TTL_SECS: u64 = 900;

/// Kind of entry observed inside a Git declaration tree (`SPEC.md` §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeEntryKind {
    File,
    Directory,
    Symlink,
    Submodule,
}

/// Bounded file content fetched from Git for a declaration entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeEntryContent {
    Utf8(String),
    TooLarge,
    InvalidUtf8,
    None,
}

/// Single entry inside the root or `streams/` directory of a Git commit tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeFileEntry {
    pub name: String,
    pub kind: TreeEntryKind,
    pub content: TreeEntryContent,
}

impl TreeFileEntry {
    /// Constructs a regular UTF-8 file entry, enforcing [`MAX_DECLARATION_FILE_BYTES`].
    #[must_use]
    pub fn regular_utf8(name: impl Into<String>, content: impl Into<String>) -> Self {
        Self::regular_utf8_with_limit(name, content, MAX_DECLARATION_FILE_BYTES)
    }

    /// Constructs a regular UTF-8 file entry, enforcing an explicit `max_bytes` bound.
    #[must_use]
    pub fn regular_utf8_with_limit(
        name: impl Into<String>,
        content: impl Into<String>,
        max_bytes: u64,
    ) -> Self {
        let text = content.into();
        let entry_content = if text.len() as u64 > max_bytes {
            TreeEntryContent::TooLarge
        } else {
            TreeEntryContent::Utf8(text)
        };
        Self {
            name: name.into(),
            kind: TreeEntryKind::File,
            content: entry_content,
        }
    }

    /// Constructs a symlink entry (always refused by `D20` declaration validation).
    #[must_use]
    pub fn symlink(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: TreeEntryKind::Symlink,
            content: TreeEntryContent::None,
        }
    }

    /// Constructs a directory entry.
    #[must_use]
    pub fn directory(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: TreeEntryKind::Directory,
            content: TreeEntryContent::None,
        }
    }

    /// Constructs a Git submodule (`160000` / `commit`) entry (always refused by declaration check).
    #[must_use]
    pub fn submodule(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: TreeEntryKind::Submodule,
            content: TreeEntryContent::None,
        }
    }
}

/// Direct child entry under `adapters/` plus its direct child entries when it is a directory
/// (`SPEC.md` §8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterDirSnapshot {
    pub entry: TreeFileEntry,
    pub children: Vec<TreeFileEntry>,
}

/// Authoritative declaration tree read directly from Git for one commit (`base` or `head`).
///
/// Mirrors the directory semantics of `workspace-controller check` (`WS4b`, `WS-ENT-2`, `WS-ENT-1`,
/// `SPEC.md` §§4.1, 8.4, 8.5): preserves symlinks, `.yml` files, dotfiles, subdirectories,
/// oversized files, and invalid UTF-8 entries so PR Gate evaluation has 1-to-1 parity with offline
/// `check`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclarationTreeSnapshot {
    /// Direct children of repository root (e.g. `installation.yaml`, `tombstones.yaml`, `streams`,
    /// `enterprise`, `kernel`, `adapters`, plus any unknown root entry caught fail-closed by
    /// `SPEC.md` §§4.1, 8.4, 8.5).
    pub root_entries: Vec<TreeFileEntry>,
    /// Direct children of `streams/` (e.g. `<name>.yaml`).
    pub streams_entries: Vec<TreeFileEntry>,
    /// Direct children of `enterprise/` (at most one `<enterprise>.yaml`, `SPEC.md` §8.4).
    pub enterprise_entries: Vec<TreeFileEntry>,
    /// Direct children of `kernel/` (strictly `enterprise.generated.yaml`, `SPEC.md` §8.4).
    pub kernel_entries: Vec<TreeFileEntry>,
    /// Direct children of `adapters/` (`<adapter>/` subdirectories and their direct children,
    /// `SPEC.md` §8.5).
    pub adapters_entries: Vec<AdapterDirSnapshot>,
    /// Direct children of `schedulers/` (`<name>/` subdirectories and their direct children,
    /// `SPEC.md` §8.6).
    pub schedulers_entries: Vec<AdapterDirSnapshot>,
}

impl DeclarationTreeSnapshot {
    /// Builds a standard valid-layout snapshot from optional `installation.yaml`,
    /// `tombstones.yaml`, and `streams/<file_name>` pairs.
    #[must_use]
    pub fn from_files(
        installation_yaml: Option<String>,
        tombstones_yaml: Option<String>,
        stream_files: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        let mut root_entries = Vec::new();
        if let Some(inst) = installation_yaml {
            root_entries.push(TreeFileEntry::regular_utf8("installation.yaml", inst));
        }
        if let Some(tomb) = tombstones_yaml {
            root_entries.push(TreeFileEntry::regular_utf8("tombstones.yaml", tomb));
        }
        let streams_entries: Vec<TreeFileEntry> = stream_files
            .into_iter()
            .map(|(name, body)| TreeFileEntry::regular_utf8(name, body))
            .collect();
        if !streams_entries.is_empty() {
            root_entries.push(TreeFileEntry::directory("streams"));
        }
        Self {
            root_entries,
            streams_entries,
            enterprise_entries: Vec::new(),
            kernel_entries: Vec::new(),
            adapters_entries: Vec::new(),
            schedulers_entries: Vec::new(),
        }
    }

    /// Attaches a regular UTF-8 root `budgets.yaml` entry (`SPEC.md` §9.8).
    #[must_use]
    pub fn with_budgets_file(mut self, body: impl Into<String>) -> Self {
        self.root_entries
            .retain(|e| e.name != workspace_model::budgets::BUDGETS_REPO_PATH);
        self.root_entries.push(TreeFileEntry::regular_utf8(
            workspace_model::budgets::BUDGETS_REPO_PATH,
            body,
        ));
        self
    }

    /// Attaches a regular UTF-8 `enterprise/<file_name>` entry (ensuring `enterprise` exists at root).
    #[must_use]
    pub fn with_enterprise_file(
        mut self,
        file_name: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        if !self.root_entries.iter().any(|e| e.name == "enterprise") {
            self.root_entries
                .push(TreeFileEntry::directory("enterprise"));
        }
        self.enterprise_entries
            .push(TreeFileEntry::regular_utf8(file_name, body));
        self
    }

    /// Attaches a regular UTF-8 `kernel/<file_name>` entry (ensuring `kernel` exists at root).
    #[must_use]
    pub fn with_kernel_file(
        mut self,
        file_name: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        if !self.root_entries.iter().any(|e| e.name == "kernel") {
            self.root_entries.push(TreeFileEntry::directory("kernel"));
        }
        let fname = file_name.into();
        let limit = if fname == workspace_model::enterprise::KERNEL_GENERATED_FILENAME {
            MAX_KERNEL_GENERATED_FILE_BYTES
        } else {
            MAX_DECLARATION_FILE_BYTES
        };
        self.kernel_entries
            .push(TreeFileEntry::regular_utf8_with_limit(fname, body, limit));
        self
    }

    /// Attaches regular UTF-8 files under `adapters/<adapter_name>/` (ensuring `adapters` exists at
    /// root, `SPEC.md` §8.5).
    #[must_use]
    pub fn with_adapter_files(
        mut self,
        adapter_name: impl Into<String>,
        files: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        let adapter_name = adapter_name.into();
        if !self.root_entries.iter().any(|e| e.name == "adapters") {
            self.root_entries.push(TreeFileEntry::directory("adapters"));
        }
        let children: Vec<TreeFileEntry> = files
            .into_iter()
            .map(|(fname, body)| {
                if fname == workspace_model::adapter::ADAPTER_KEYS_FILENAME
                    && body.len() as u64 > workspace_model::adapter::MAX_ADAPTER_KEYS_FILE_BYTES
                {
                    TreeFileEntry {
                        name: fname,
                        kind: TreeEntryKind::File,
                        content: TreeEntryContent::TooLarge,
                    }
                } else {
                    TreeFileEntry::regular_utf8(fname, body)
                }
            })
            .collect();
        if let Some(existing) = self
            .adapters_entries
            .iter_mut()
            .find(|a| a.entry.name == adapter_name)
        {
            existing.children.extend(children);
        } else {
            self.adapters_entries.push(AdapterDirSnapshot {
                entry: TreeFileEntry::directory(adapter_name),
                children,
            });
        }
        self
    }

    /// Attaches regular UTF-8 files under `schedulers/<scheduler_name>/` (ensuring `schedulers`
    /// exists at root, `SPEC.md` §8.6).
    #[must_use]
    pub fn with_scheduler_files(
        mut self,
        scheduler_name: impl Into<String>,
        files: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        let scheduler_name = scheduler_name.into();
        if !self.root_entries.iter().any(|e| e.name == "schedulers") {
            self.root_entries
                .push(TreeFileEntry::directory("schedulers"));
        }
        let children: Vec<TreeFileEntry> = files
            .into_iter()
            .map(|(fname, body)| TreeFileEntry::regular_utf8(fname, body))
            .collect();
        if let Some(existing) = self
            .schedulers_entries
            .iter_mut()
            .find(|s| s.entry.name == scheduler_name)
        {
            existing.children.extend(children);
        } else {
            self.schedulers_entries.push(AdapterDirSnapshot {
                entry: TreeFileEntry::directory(scheduler_name),
                children,
            });
        }
        self
    }
}

/// Authoritative pull-request metadata fetched directly from Git (`SPEC.md` §7.2).
///
/// Never constructed from untrusted webhook body fields. Fetched separately before declaration
/// trees so the pipeline can immediately mark `<statusContext>/gate = pending` (preventing stale
/// green survival on subsequent tree/check errors) and verify `merge_base` freshness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestMetadata {
    pub pr_number: u64,
    pub repository: String,
    pub base_branch: String,
    pub base_sha: GitSha,
    pub head_sha: GitSha,
    /// Optional Git merge base reported by the Git service; when present and `!= base_sha`, the
    /// PR branch is out of date relative to `base_branch` and fails closed pending rebase/update.
    pub merge_base: Option<GitSha>,
    /// Optional raw pull-request description (`body`) fetched from the Git forge API, used solely
    /// to extract optional signed `body.genesis` attestation blocks for `kind: "authority"` Gate
    /// requests (`SPEC.md` §8.4, `nexus_v2#350`).
    pub body: Option<String>,
}

/// Authoritative pull-request state fetched directly from Git (`SPEC.md` §7.2).
///
/// Never constructed from untrusted webhook body fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestSnapshot {
    pub pr_number: u64,
    pub repository: String,
    pub base_branch: String,
    pub base_sha: GitSha,
    pub head_sha: GitSha,
    pub merge_base: Option<GitSha>,
    pub body: Option<String>,
    pub base_tree: DeclarationTreeSnapshot,
    pub head_tree: DeclarationTreeSnapshot,
}

/// The facts of a board issue the board rule uses (`SPEC.md` §4.3): never author, assignees or
/// comments, so no person enters the cost statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardIssue {
    /// The number names a pull request, not an issue (Forgejo numbers both in one sequence).
    pub is_pull_request: bool,
    pub closed: bool,
    pub labels: Vec<String>,
}

/// Outbound Git API bearer token source (`SPEC.md` §7.2, `U24`).
///
/// The primary contract (`schemas/contracts/git.schema.json`, `staticTokenAllowed: false`) uses
/// short-lived OIDC/identity-service tokens (`OidcClientAssertionTokenProvider` /
/// [`FileTokenProvider`]) against native Forgejo `17.0.1+` `AuthorizedIntegration` (`#92`,
/// `docs/git-auth-selection.md`). [`GitTokenFileProvider`] remains an explicit opt-in fallback
/// for Git servers without external OIDC Bearer support. All implementations must wrap returned
/// tokens in [`Redacted`].
pub trait TokenProvider: Send + Sync {
    /// Returns a fresh short-lived bearer token for authenticating a Git API request.
    fn fetch_bearer_token(&self)
    -> impl Future<Output = Result<Redacted<String>, GitError>> + Send;
}

/// [`TokenProvider`] reading a short-lived projected JWT from a mounted file on every call.
///
/// Enforces `U24` ("zero static PAT") by rejecting non-JWT tokens and tokens whose declared
/// lifetime (`exp - iat`) exceeds [`MAX_SHORT_LIVED_JWT_TTL_SECS`] (900 seconds, `SPEC.md` §7.1).
/// Re-reading on each call ensures kubelet/agent token rotation is picked up immediately without
/// restarting the controller or caching static credentials.
#[derive(Debug, Clone)]
pub struct FileTokenProvider {
    path: PathBuf,
}

fn read_bounded_utf8_token_file(path: &std::path::Path) -> Result<String, GitError> {
    // Pre-check metadata before opening so a FIFO/named pipe fails closed immediately instead of
    // blocking indefinitely on `File::open` (`std::fs::metadata` follows kubelet Secret symlinks).
    let pre_meta = std::fs::metadata(path).map_err(|_| GitError::TokenUnavailable {
        reason: "failed to inspect mounted Git/OIDC token file",
    })?;
    if !pre_meta.file_type().is_file() {
        return Err(GitError::TokenUnavailable {
            reason: "mounted Git/OIDC token path must be a regular file",
        });
    }
    if pre_meta.len() > MAX_TOKEN_FILE_BYTES {
        return Err(GitError::TokenUnavailable {
            reason: "mounted Git/OIDC token file exceeds 64 KiB size bound",
        });
    }
    let file = File::open(path).map_err(|_| GitError::TokenUnavailable {
        reason: "failed to open mounted Git/OIDC token file",
    })?;
    let meta = file.metadata().map_err(|_| GitError::TokenUnavailable {
        reason: "failed to inspect mounted Git/OIDC token file",
    })?;
    if !meta.file_type().is_file() {
        return Err(GitError::TokenUnavailable {
            reason: "mounted Git/OIDC token path must be a regular file",
        });
    }
    if meta.len() > MAX_TOKEN_FILE_BYTES {
        return Err(GitError::TokenUnavailable {
            reason: "mounted Git/OIDC token file exceeds 64 KiB size bound",
        });
    }
    let mut raw = String::new();
    let limit = MAX_TOKEN_FILE_BYTES.saturating_add(1);
    file.take(limit)
        .read_to_string(&mut raw)
        .map_err(|_| GitError::TokenUnavailable {
            reason: "failed to read UTF-8 mounted Git/OIDC token",
        })?;
    if raw.len() as u64 > MAX_TOKEN_FILE_BYTES {
        return Err(GitError::TokenUnavailable {
            reason: "mounted Git/OIDC token file exceeds 64 KiB size bound",
        });
    }
    Ok(raw)
}

impl FileTokenProvider {
    /// Creates a [`FileTokenProvider`] targeting `path`.
    #[must_use]
    pub const fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Reads and validates the projected short-lived JWT file synchronously with strict size
    /// and lifetime bounds (`U24`).
    pub fn read_token_sync(&self) -> Result<Redacted<String>, GitError> {
        let raw = read_bounded_utf8_token_file(&self.path)?;
        let trimmed = raw.trim();
        validate_short_lived_jwt(trimmed)?;
        Ok(Redacted::new(trimmed.to_owned()))
    }
}

/// [`TokenProvider`] reading a mounted Git API token file (`WORKSPACE_CONTROLLER_GIT_TOKEN_FILE`)
/// on every call (`SPEC.md` §7.2, `U24`).
///
/// Re-reads the mounted file on every request (following Kubernetes Secret volume atomic symlinks)
/// so Secret rotation or pod restart takes effect without caching credentials on disk. Accepts
/// either a short-lived projected JWT (`exp - iat <= 900s`) or a single-line printable technical
/// account token mounted from a Kubernetes Secret (`controller.gitTokenSecret`) as an explicit
/// opt-in fallback when targeting a Git API without external OIDC Bearer JWT support.
#[derive(Debug, Clone)]
pub struct GitTokenFileProvider {
    path: PathBuf,
}

impl GitTokenFileProvider {
    /// Creates a [`GitTokenFileProvider`] targeting `path`.
    #[must_use]
    pub const fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Reads and validates the mounted Git token file synchronously with strict regular-file,
    /// size, and single-line printable-ASCII bounds.
    pub fn read_token_sync(&self) -> Result<Redacted<String>, GitError> {
        let raw = read_bounded_utf8_token_file(&self.path)?;
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        validate_mounted_git_token(trimmed)?;
        Ok(Redacted::new(trimmed.to_owned()))
    }
}

impl TokenProvider for GitTokenFileProvider {
    async fn fetch_bearer_token(&self) -> Result<Redacted<String>, GitError> {
        let provider = self.clone();
        tokio::task::spawn_blocking(move || provider.read_token_sync())
            .await
            .map_err(|_| GitError::TokenUnavailable {
                reason: "blocking Git token file reader task failed",
            })?
    }
}

/// Validates a token read from a mounted `WORKSPACE_CONTROLLER_GIT_TOKEN_FILE` (`SPEC.md` §7.2,
/// `U24`).
///
/// Rejects empty tokens and any byte outside visible ASCII (`0x21..=0x7E`), preventing whitespace,
/// control characters, embedded newlines, accidental `"Bearer ..."` prefixes, or HTTP header
/// injection. When the token has the 3-segment dot-separated JWT shape, enforces
/// [`validate_exchanged_git_jwt`] (`exp - iat <= 900s`, no `kc-admin-api` / `realm-management`)
/// so long-lived or Keycloak-admin-privileged JWTs remain rejected.
pub fn validate_mounted_git_token(token: &str) -> Result<(), GitError> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(GitError::TokenUnavailable {
            reason: "mounted Git token must be non-empty single-line printable ASCII without whitespace or control characters",
        });
    }
    if token.split('.').count() == 3 {
        validate_exchanged_git_jwt(token)?;
    }
    Ok(())
}

/// Validates that `token` is a 3-segment canonical unpadded base64url compact-JWS JWT with
/// JSON-object header/claims, `exp > iat`, and `exp - iat <= 900s` (`SPEC.md` §7.1, `U24` —
/// refuses static personal access tokens fail-closed).
pub fn validate_short_lived_jwt(token: &str) -> Result<(), GitError> {
    parse_short_lived_jwt_claims(token).map(|_| ())
}

/// Validates a short-lived JWT (`exp > iat` and `exp - iat <= 900s`) and returns `(iat, exp)`.
pub(crate) fn validate_short_lived_jwt_bounds(token: &str) -> Result<(u64, u64), GitError> {
    let (_, iat, exp) = parse_short_lived_jwt_claims(token)?;
    Ok((iat, exp))
}

/// Validates an exchanged Git API OIDC Bearer JWT (`SPEC.md` §§7.1–7.2, `U24`): enforces
/// [`validate_short_lived_jwt`] (`exp - iat <= 900s`) AND refuses tokens carrying privileged
/// Keycloak admin scopes (`kc-admin-api`), `realm-management` client roles, or malformed non-null
/// `scope` / `resource_access` claim types fail-closed before the token is cached or transmitted
/// to Forgejo.
pub fn validate_exchanged_git_jwt(token: &str) -> Result<(), GitError> {
    validate_exchanged_git_jwt_bounds(token).map(|_| ())
}

/// Validates an exchanged Git API OIDC Bearer JWT and returns its validated `(iat, exp)` UNIX
/// timestamp bounds so token caches can clamp refresh lifetimes strictly against the JWT's own
/// expiry.
pub(crate) fn validate_exchanged_git_jwt_bounds(token: &str) -> Result<(u64, u64), GitError> {
    let (claims, iat, exp) = parse_short_lived_jwt_claims(token)?;
    match claims.get("scope") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(scope)) => {
            if scope.split_whitespace().any(|tok| tok == "kc-admin-api") {
                return Err(GitError::TokenUnavailable {
                    reason: "exchanged Git JWT carries forbidden `kc-admin-api` scope (U24 least privilege)",
                });
            }
        }
        Some(_) => {
            return Err(GitError::TokenUnavailable {
                reason: "exchanged Git JWT `scope` claim must be a string or null (U24 least privilege)",
            });
        }
    }
    match claims.get("resource_access") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Object(resource_access)) => {
            if resource_access.contains_key("realm-management") {
                return Err(GitError::TokenUnavailable {
                    reason: "exchanged Git JWT carries forbidden `realm-management` privileges (U24 least privilege)",
                });
            }
        }
        Some(_) => {
            return Err(GitError::TokenUnavailable {
                reason: "exchanged Git JWT `resource_access` claim must be an object or null (U24 least privilege)",
            });
        }
    }
    Ok((iat, exp))
}

fn parse_short_lived_jwt_claims(token: &str) -> Result<(serde_json::Value, u64, u64), GitError> {
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(GitError::TokenUnavailable {
            reason: "projected token is empty or contains forbidden characters",
        });
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(GitError::TokenUnavailable {
            reason: "static non-JWT tokens are forbidden (U24 requires a short-lived JWT)",
        });
    };
    if header.is_empty() || payload.is_empty() || sig.is_empty() {
        return Err(GitError::TokenUnavailable {
            reason: "JWT contains empty segment (static tokens forbidden by U24)",
        });
    }
    // RFC 7515 §2: compact JWS segments use canonical unpadded base64url (no `=` padding).
    let is_b64url = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    if !is_b64url(header) || !is_b64url(payload) || !is_b64url(sig) {
        return Err(GitError::TokenUnavailable {
            reason: "JWT segments must use canonical unpadded base64url encoding",
        });
    }

    let decoded_header = decode_base64url(header).ok_or(GitError::TokenUnavailable {
        reason: "JWT header is not valid unpadded base64url",
    })?;
    let header_val: serde_json::Value =
        serde_json::from_slice(&decoded_header).map_err(|_| GitError::TokenUnavailable {
            reason: "JWT header is not valid JSON",
        })?;
    if !header_val.is_object() {
        return Err(GitError::TokenUnavailable {
            reason: "JWT header must be a JSON object",
        });
    }

    let decoded_sig = decode_base64url(sig).ok_or(GitError::TokenUnavailable {
        reason: "JWT signature is not valid unpadded base64url",
    })?;
    if decoded_sig.is_empty() {
        return Err(GitError::TokenUnavailable {
            reason: "JWT signature must not be empty",
        });
    }

    let decoded_payload = decode_base64url(payload).ok_or(GitError::TokenUnavailable {
        reason: "JWT payload is not valid unpadded base64url",
    })?;
    let claims: serde_json::Value =
        serde_json::from_slice(&decoded_payload).map_err(|_| GitError::TokenUnavailable {
            reason: "JWT payload is not valid JSON claims",
        })?;
    if !claims.is_object() {
        return Err(GitError::TokenUnavailable {
            reason: "JWT payload must be a JSON object",
        });
    }
    let iat = claims
        .get("iat")
        .and_then(serde_json::Value::as_u64)
        .ok_or(GitError::TokenUnavailable {
            reason: "short-lived JWT must declare integer `iat` claim (U24)",
        })?;
    let exp = claims
        .get("exp")
        .and_then(serde_json::Value::as_u64)
        .ok_or(GitError::TokenUnavailable {
            reason: "short-lived JWT must declare integer `exp` claim (U24)",
        })?;
    if exp <= iat || exp.saturating_sub(iat) > MAX_SHORT_LIVED_JWT_TTL_SECS {
        return Err(GitError::TokenUnavailable {
            reason: "JWT lifetime (`exp - iat`) must be 1..=900 seconds (SPEC.md §7.1, U24)",
        });
    }
    Ok((claims, iat, exp))
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xff).ok()?);
        }
    }
    // Reject non-zero trailing bits or impossible 1-char remainder (bits == 6).
    if bits == 6 || (bits > 0 && (buf & ((1u32 << bits) - 1)) != 0) {
        return None;
    }
    Some(out)
}

impl TokenProvider for FileTokenProvider {
    async fn fetch_bearer_token(&self) -> Result<Redacted<String>, GitError> {
        self.read_token_sync()
    }
}

/// Provider-agnostic Zentrale Git service adapter (`SPEC.md` §7.2, `W18`, `U24`).
pub trait GitAdapter: Send + Sync {
    /// Configured `installation.git.statusContext` prefix (`W7`).
    fn status_context(&self) -> &StatusContext;

    /// Canonical declaration repository URL (`installation.git.declarationRepo`).
    fn declaration_repo(&self) -> &str;

    /// Reads authoritative PR commit metadata (`base_sha`, `head_sha`, `base_branch`, optional
    /// `merge_base`) directly from Git without fetching file contents yet.
    fn fetch_pull_request_metadata(
        &self,
        pr_number: u64,
    ) -> impl Future<Output = Result<PullRequestMetadata, GitError>> + Send;

    /// Reads authoritative `base` and `head` declaration trees directly from Git (deduplicating
    /// unchanged blobs by blob SHA when supported by the adapter).
    fn fetch_pull_request_trees(
        &self,
        base_sha: &GitSha,
        head_sha: &GitSha,
    ) -> impl Future<Output = Result<(DeclarationTreeSnapshot, DeclarationTreeSnapshot), GitError>> + Send;

    /// Convenience helper combining [`Self::fetch_pull_request_metadata`] and
    /// [`Self::fetch_pull_request_trees`].
    fn fetch_pull_request_snapshot(
        &self,
        pr_number: u64,
    ) -> impl Future<Output = Result<PullRequestSnapshot, GitError>> + Send {
        async move {
            let meta = self.fetch_pull_request_metadata(pr_number).await?;
            let (base_tree, head_tree) = self
                .fetch_pull_request_trees(&meta.base_sha, &meta.head_sha)
                .await?;
            Ok(PullRequestSnapshot {
                pr_number: meta.pr_number,
                repository: meta.repository,
                base_branch: meta.base_branch,
                base_sha: meta.base_sha,
                head_sha: meta.head_sha,
                merge_base: meta.merge_base,
                body: meta.body,
                base_tree,
                head_tree,
            })
        }
    }

    /// Lists open pull request numbers currently targeting `base_branch` (for base-branch update
    /// recomputation per `SPEC.md` §7.2 `recomputeOnPushAndBaseChange`).
    fn list_open_pull_requests_for_base(
        &self,
        base_branch: &str,
    ) -> impl Future<Output = Result<Vec<u64>, GitError>> + Send;

    /// Lists all open pull request numbers against `git.declarationRepo` regardless of base branch
    /// (used by the `Application/kernel` sync watcher to clear transient `gate-authority-behind`
    /// refusals with a fresh `time`, `SPEC.md` §8.4).
    fn list_all_open_pull_requests(
        &self,
    ) -> impl Future<Output = Result<Vec<u64>, GitError>> + Send;

    /// Reads issue `number` of the board repository `repo` (`owner/name` at `git.apiUrl`) for the
    /// board rule (`SPEC.md` §4.3); `Ok(None)` when the forge answers 404. Every other failure is
    /// an `Err`, which the pipeline reports as `board-unreachable`.
    fn fetch_board_issue(
        &self,
        repo: &str,
        number: u64,
    ) -> impl Future<Output = Result<Option<BoardIssue>, GitError>> + Send;

    /// Publishes `<statusContext>/check` or `<statusContext>/gate` on commit `sha`.
    fn publish_commit_status(
        &self,
        sha: &GitSha,
        status: &CommitStatusWrite,
    ) -> impl Future<Output = Result<(), GitError>> + Send;

    /// Fetches a regular UTF-8 file at `repo_path` from branch `branch` of the declaration
    /// repository (`Ok(None)` on 404). Used by the budget reconciler to read `budgets.yaml`
    /// (`SPEC.md` §9.8).
    fn fetch_branch_file(
        &self,
        _branch: &str,
        _repo_path: &str,
    ) -> impl Future<Output = Result<Option<String>, GitError>> + Send {
        async { Ok(None) }
    }

    /// Lists ONLY the comment bodies on board issue `number` of `repo` (`owner/name`) for
    /// idempotent budget-warning marker deduplication (`SPEC.md` §9.8, `W62`). Never reads
    /// comment authors or personal fields.
    fn list_issue_comment_bodies(
        &self,
        _repo: &str,
        _number: u64,
    ) -> impl Future<Output = Result<Vec<String>, GitError>> + Send {
        async { Ok(Vec::new()) }
    }

    /// Posts one impersonal comment body on board issue `number` of `repo` (`owner/name`)
    /// (`SPEC.md` §9.8, `W62`).
    fn create_issue_comment(
        &self,
        _repo: &str,
        _number: u64,
        _body: &str,
    ) -> impl Future<Output = Result<(), GitError>> + Send {
        async { Ok(()) }
    }
}

/// Parsed HTTP(S) endpoint URL enforcing HTTPS in production and rejecting credentials in authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub base_path: String,
}

impl ParsedHttpUrl {
    /// Parses an HTTP(S) URL. Plain `http://` is rejected unless `allow_loopback_http` is `true`
    /// AND the host is strictly loopback (`127.0.0.1`, `::1`, or `localhost`).
    pub fn parse(
        raw: &str,
        field: &'static str,
        allow_loopback_http: bool,
    ) -> Result<Self, GitError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 2048
            || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err(GitError::InvalidUrl {
                field,
                reason: "URL is empty, too long, or contains whitespace/control characters",
            });
        }
        if trimmed.contains('?') || trimmed.contains('#') {
            return Err(GitError::InvalidUrl {
                field,
                reason: "base URL must not contain query or fragment components",
            });
        }

        let (is_https, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
            (true, after)
        } else if let Some(after) = trimmed.strip_prefix("http://") {
            (false, after)
        } else {
            return Err(GitError::InvalidUrl {
                field,
                reason: "must use https:// scheme",
            });
        };

        let (authority, path_raw) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };

        if authority.is_empty() || authority.contains('@') {
            return Err(GitError::InvalidUrl {
                field,
                reason: "must contain a valid host without embedded credentials",
            });
        }

        let (host, explicit_port) = parse_authority(authority, field)?;
        let port = explicit_port.unwrap_or(if is_https { 443 } else { 80 });
        if port == 0 {
            return Err(GitError::InvalidUrl {
                field,
                reason: "port must be in 1..=65535",
            });
        }

        if !is_https && !(allow_loopback_http && is_loopback_host(&host)) {
            return Err(GitError::InvalidUrl {
                field,
                reason: "plain http:// is forbidden (requires https://, or loopback-only in tests)",
            });
        }

        for seg in path_raw.split('/') {
            if seg == ".." || seg == "." {
                return Err(GitError::InvalidUrl {
                    field,
                    reason: "URL path must not contain dot segments",
                });
            }
        }

        let base_path = path_raw.trim_end_matches('/').to_owned();
        Ok(Self {
            is_https,
            host,
            port,
            base_path,
        })
    }

    /// Formats the HTTP `Host` header value.
    #[must_use]
    pub fn host_header(&self) -> String {
        let default_port = if self.is_https { 443 } else { 80 };
        let host_fmt = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host_fmt
        } else {
            format!("{host_fmt}:{}", self.port)
        }
    }

    /// Formats the TCP socket address string (`host:port`).
    #[must_use]
    pub fn connect_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn parse_authority(
    authority: &str,
    field: &'static str,
) -> Result<(String, Option<u16>), GitError> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, remainder)) = after_bracket.split_once(']') else {
            return Err(GitError::InvalidUrl {
                field,
                reason: "unclosed IPv6 bracket in host authority",
            });
        };
        if ipv6.is_empty() {
            return Err(GitError::InvalidUrl {
                field,
                reason: "empty IPv6 host",
            });
        }
        let port = if remainder.is_empty() {
            None
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            Some(port_str.parse::<u16>().map_err(|_| GitError::InvalidUrl {
                field,
                reason: "invalid TCP port in authority",
            })?)
        } else {
            return Err(GitError::InvalidUrl {
                field,
                reason: "unexpected characters after IPv6 host bracket",
            });
        };
        return Ok((ipv6.to_owned(), port));
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let parsed_port = p.parse::<u16>().map_err(|_| GitError::InvalidUrl {
                field,
                reason: "invalid TCP port in authority",
            })?;
            (h, Some(parsed_port))
        }
        None => (authority, None),
    };

    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return Err(GitError::InvalidUrl {
            field,
            reason: "invalid host characters",
        });
    }

    Ok((host.to_ascii_lowercase(), port))
}

/// Returns `true` strictly for local loopback hosts (`127.0.0.1`, `::1`, `localhost`).
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost")
}

/// Extracts `(owner, repo)` from a canonical declaration repository URL
/// (e.g. `https://git.example.org/org-a/declarations.git` -> `("org-a", "declarations")`).
pub fn parse_repo_owner_and_name(declaration_repo: &str) -> Result<(String, String), GitError> {
    let parsed = ParsedHttpUrl::parse(declaration_repo, "declarationRepo", true)?;
    let trimmed = parsed.base_path.trim_matches('/');
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() != 2 {
        return Err(GitError::InvalidUrl {
            field: "declarationRepo",
            reason: "repository URL path must have exact `<owner>/<repo>[.git]` form",
        });
    }
    let owner = segments[0];
    let repo_raw = segments[1];
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);
    if !workspace_model::quantities::is_repo_segment(owner)
        || !workspace_model::quantities::is_repo_segment(repo)
    {
        return Err(GitError::InvalidUrl {
            field: "declarationRepo",
            reason: "repository owner/name contains forbidden characters",
        });
    }
    Ok((owner.to_owned(), repo.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_context_and_sha_enforce_contract_patterns() {
        let ctx = StatusContext::parse("ws-verify.1").unwrap();
        assert_eq!(ctx.check_context(), "ws-verify.1/check");
        assert_eq!(ctx.gate_context(), "ws-verify.1/gate");

        assert!(StatusContext::parse("").is_err());
        assert!(StatusContext::parse("BadUpper").is_err());
        assert!(StatusContext::parse("bad/slash").is_err());
        assert!(StatusContext::parse("-leading").is_err());

        let sha = GitSha::parse(&"a".repeat(40), "head").unwrap();
        assert!(!sha.is_null_sha());
        assert!(
            GitSha::parse(&"0".repeat(40), "base")
                .unwrap()
                .is_null_sha()
        );
        assert!(GitSha::parse(&"A".repeat(40), "head").is_err());
        assert!(GitSha::parse("short", "head").is_err());
    }

    #[test]
    fn parsed_http_url_enforces_https_and_rejects_credentials() {
        let ok = ParsedHttpUrl::parse("https://git.example.org/api/v1", "apiUrl", false).unwrap();
        assert!(ok.is_https);
        assert_eq!(ok.host, "git.example.org");
        assert_eq!(ok.port, 443);
        assert_eq!(ok.base_path, "/api/v1");

        assert!(ParsedHttpUrl::parse("http://git.example.org/api/v1", "apiUrl", false).is_err());
        assert!(ParsedHttpUrl::parse("http://git.example.org/api/v1", "apiUrl", true).is_err());
        assert!(ParsedHttpUrl::parse("http://127.0.0.1:8080/api/v1", "apiUrl", false).is_err());
        let local = ParsedHttpUrl::parse("http://127.0.0.1:8080/api/v1", "apiUrl", true).unwrap();
        assert!(!local.is_https);
        assert_eq!(local.port, 8080);

        assert!(
            ParsedHttpUrl::parse("https://user:pass@git.example.org/api/v1", "apiUrl", false)
                .is_err()
        );
        assert!(
            ParsedHttpUrl::parse("https://git.example.org/api/../v1", "apiUrl", false).is_err()
        );
    }

    #[test]
    fn parses_owner_and_repo_safely() {
        let (owner, repo) =
            parse_repo_owner_and_name("https://git.example.org/org-alpha/declarations.git")
                .unwrap();
        assert_eq!(owner, "org-alpha");
        assert_eq!(repo, "declarations");
        assert!(parse_repo_owner_and_name("https://git.example.org/only-one").is_err());
        assert!(parse_repo_owner_and_name("https://git.example.org/a/b/c.git").is_err());
    }

    #[test]
    fn git_token_file_provider_accepts_forgejo_hex_and_short_lived_jwt_and_rejects_malformed() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "nw-git-token-file-test-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. Opaque 40-char Forgejo technical account token with and without trailing newline/CRLF.
        let tok_hex = "0123456789abcdef0123456789abcdef01234567";
        let tok_path = dir.join("token");
        fs::write(&tok_path, format!("{tok_hex}\n")).unwrap();
        let provider = GitTokenFileProvider::new(tok_path.clone());
        let loaded = provider.read_token_sync().unwrap();
        assert_eq!(loaded.expose(), tok_hex);
        assert!(!format!("{loaded:?}").contains(tok_hex));
        assert!(!format!("{loaded}").contains(tok_hex));

        fs::write(&tok_path, format!("{tok_hex}\r\n")).unwrap();
        assert_eq!(provider.read_token_sync().unwrap().expose(), tok_hex);

        // 2. Rotating the file on disk (and following a kubelet-style symlink) is picked up live.
        let rotated_hex = "fedcba9876543210fedcba9876543210fedcba98";
        let target_v1 = dir.join("v1");
        let target_v2 = dir.join("v2");
        fs::write(&target_v1, tok_hex).unwrap();
        fs::write(&target_v2, rotated_hex).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_path = dir.join("projected-token");
            symlink(&target_v1, &link_path).unwrap();
            let sym_provider = GitTokenFileProvider::new(link_path.clone());
            assert_eq!(sym_provider.read_token_sync().unwrap().expose(), tok_hex);
            fs::remove_file(&link_path).unwrap();
            symlink(&target_v2, &link_path).unwrap();
            assert_eq!(
                sym_provider.read_token_sync().unwrap().expose(),
                rotated_hex
            );
        }

        // 3. Valid short-lived JWT accepted; long-lived (>900s) JWT rejected even in GitTokenFileProvider.
        // {"alg":"RS256"} -> eyJhbGciOiJSUzI1NiJ9
        // {"iat":1000,"exp":1600} -> eyJpYXQiOjEwMDAsImV4cCI6MTYwMH0
        // {"iat":1000,"exp":87400} -> eyJpYXQiOjEwMDAsImV4cCI6ODc0MDB9
        let short_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJpYXQiOjEwMDAsImV4cCI6MTYwMH0.c2ln";
        let long_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJpYXQiOjEwMDAsImV4cCI6ODc0MDB9.c2ln";
        fs::write(&tok_path, format!("{short_jwt}\n")).unwrap();
        assert_eq!(provider.read_token_sync().unwrap().expose(), short_jwt);
        fs::write(&tok_path, format!("{long_jwt}\n")).unwrap();
        assert!(provider.read_token_sync().is_err());

        // 4. Reject empty, Bearer-prefixed, multi-line, whitespace, control, non-ASCII, oversized, directory, missing.
        for bad in [
            "",
            "\n",
            "   \n",
            "Bearer 0123456789abcdef0123456789abcdef01234567",
            " 0123456789abcdef0123456789abcdef01234567",
            "0123456789abcdef0123456789abcdef01234567 ",
            "tok1\ntok2\n",
            "tok\twith-tab",
            "tok\0nul",
            "tök-non-ascii",
            "a.b.c",
        ] {
            fs::write(&tok_path, bad).unwrap();
            assert!(
                provider.read_token_sync().is_err(),
                "expected invalid token rejection for {bad:?}"
            );
        }

        let oversized = "a".repeat((MAX_TOKEN_FILE_BYTES as usize) + 1);
        fs::write(&tok_path, oversized).unwrap();
        assert!(provider.read_token_sync().is_err());
        assert!(
            GitTokenFileProvider::new(dir.clone())
                .read_token_sync()
                .is_err()
        );
        assert!(
            GitTokenFileProvider::new(dir.join("nonexistent"))
                .read_token_sync()
                .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
