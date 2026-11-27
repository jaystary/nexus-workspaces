//! Feature: WS8a
//!
//! Zentrale Git contract adapter, Forgejo HTTP/HTTPS client, and hardened HMAC-SHA256 webhook
//! receiver (`SPEC.md` §7.2; `schemas/contracts/git.schema.json`; `K6`, `U24`, `W18`).

pub mod adapter;
pub mod forgejo;
pub mod webhook;

pub use adapter::{
    AdapterDirSnapshot, BoardIssue, CommitStatusState, CommitStatusWrite, DeclarationTreeSnapshot,
    FileTokenProvider, GitAdapter, GitError, GitSha, GitTokenFileProvider,
    MAX_SHORT_LIVED_JWT_TTL_SECS, MAX_STATUS_CONTEXT_LEN, MAX_STATUS_DESCRIPTION_BYTES,
    MAX_TOKEN_FILE_BYTES, ParsedHttpUrl, PullRequestMetadata, PullRequestSnapshot, StatusContext,
    TokenProvider, TreeEntryContent, TreeEntryKind, TreeFileEntry, is_loopback_host,
    parse_repo_owner_and_name, sanitize_status_description, validate_exchanged_git_jwt,
    validate_mounted_git_token, validate_short_lived_jwt,
};
pub use forgejo::{
    DEFAULT_GIT_HTTP_TIMEOUT, ForgejoConfig, ForgejoGitAdapter, MAX_GIT_JSON_RESPONSE_BYTES,
    OidcClientAssertionTokenProvider,
};
pub use webhook::{
    DEFAULT_WEBHOOK_IO_TIMEOUT, DEFAULT_WEBHOOK_PATH, DEFAULT_WEBHOOK_SIGNATURE_HEADER,
    FileWebhookSecretSource, HmacVerifyError, MAX_WEBHOOK_BODY_BYTES, MAX_WEBHOOK_HEADER_BYTES,
    MatchedSecretSlot, StaticWebhookSecretSource, WebhookDispatchOutcome, WebhookHandler,
    WebhookSecretSet, WebhookSecretSource, WebhookServer, WebhookServerConfig, WebhookTrigger,
    compute_webhook_hmac_header, extract_webhook_trigger, verify_webhook_hmac,
};
