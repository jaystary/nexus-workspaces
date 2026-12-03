//! Feature: WS8a
//!
//! Zentrale Git contract adapter, Forgejo HTTP/HTTPS client, and hardened HMAC-SHA256 webhook
//! receiver (`SPEC.md` §7.2; `schemas/contracts/git.schema.json`; `K6`, `U24`, `W18`).

pub mod adapter;
pub mod forgejo;
pub mod revocation;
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
pub use revocation::{
    AuthorizedForgejoSet, DEFAULT_CONFIRMATION_DELAY, DEFAULT_DECLARATION_BRANCH,
    DEFAULT_MAX_REVOCATIONS_PER_PASS, DEFAULT_RETRY_BACKOFF, DEFAULT_REVOCATION_HTTP_TIMEOUT,
    DEFAULT_REVOCATION_INTERVAL, DeclarationAuthorityAccessSource, ENV_REVOCATION_AUTH_SOURCE_ID,
    ENV_REVOCATION_CONFIRMATION_DELAY_MS, ENV_REVOCATION_DECLARATION_BRANCH,
    ENV_REVOCATION_ENABLED, ENV_REVOCATION_INTERVAL_SECS, ENV_REVOCATION_KEYCLOAK_GROUP_PATH,
    ENV_REVOCATION_MANAGED_TEAMS, ENV_REVOCATION_MAX_PER_PASS, ENV_REVOCATION_OIDC_SCOPE,
    ENV_REVOCATION_OIDC_TOKEN_ENDPOINT, ENV_REVOCATION_ORG, ENV_REVOCATION_PROTECTED_USERS,
    ENV_REVOCATION_SOURCE, ENV_REVOCATION_SUSPEND_USERS, ENV_REVOCATION_TOKEN_FILE,
    ForgejoAccessSource, ForgejoAdminClient, ForgejoAdminHttpClient, ForgejoPatSummary,
    ForgejoRevocationAuthConfig, ForgejoRevocationConfig, ForgejoRevocationError,
    ForgejoRevocationErrorClass, ForgejoRevocationReconciler, ForgejoRevocationRuntimeConfig,
    ForgejoRevocationSourceConfig, ForgejoRevocationTrigger, ForgejoRevocationTriggerHub,
    ForgejoSshKeySummary, ForgejoTeam, ForgejoTeamMember, ForgejoUserAccount,
    KeycloakGroupAccessSource, MAX_CONFIGURABLE_REVOCATIONS_PER_PASS, MAX_CONFIRMATION_DELAY,
    MAX_RETRY_BACKOFF, MAX_REVOCATION_HTTP_TIMEOUT, MAX_REVOCATION_INTERVAL,
    MAX_REVOCATION_SCHEDULE_BUDGET, MAX_REVOCATION_SLA, MIN_CONFIRMATION_DELAY,
    MIN_REVOCATION_INTERVAL, PreparedForgejoRevocationRuntime, RevocationPassReport,
    TriggerHubRegistrationGuard, UserRevocationReport,
    parse_authorized_forge_logins_from_generated_yaml, pseudonymize_subject,
};
pub use webhook::{
    DEFAULT_WEBHOOK_IO_TIMEOUT, DEFAULT_WEBHOOK_PATH, DEFAULT_WEBHOOK_SIGNATURE_HEADER,
    FileWebhookSecretSource, HmacVerifyError, MAX_WEBHOOK_BODY_BYTES, MAX_WEBHOOK_HEADER_BYTES,
    MatchedSecretSlot, StaticWebhookSecretSource, WebhookDispatchOutcome, WebhookHandler,
    WebhookSecretSet, WebhookSecretSource, WebhookServer, WebhookServerConfig, WebhookTrigger,
    compute_webhook_hmac_header, extract_webhook_trigger, verify_webhook_hmac,
};
