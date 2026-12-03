//! Active Forgejo push-reconciler for leaver revocation (`SPEC.md` §7.2, `D-05`, `#217`).
//!
//! Feature: WS8a
//!
//! Passive Forgejo OIDC `--group-team-map-removal` only executes when a user next completes an
//! OIDC login. When a leaver is removed from the Forgejo access group (e.g. `/forgejo`) or
//! disabled in the identity provider, `--required-claim-value` rejects that next login, so the
//! leaver's existing Forgejo team memberships, personal access tokens (PATs), and SSH public keys
//! would otherwise stay valid indefinitely.
//!
//! This module implements an opt-in, leader-gated active reconciler configured exclusively via
//! installation-neutral parameters (`W7`) that closes that revocation window within `<= 10s`:
//!
//! - **Best-effort leader push + bounded periodic reconciliation:** Wakes immediately on the
//!   active leader replica via [`ForgejoRevocationTriggerHub`] on authenticated declaration-repo
//!   `BaseBranchPush` webhooks, `Application/kernel` sync completions, or explicit triggers, with
//!   a bounded periodic diff fallback enforcing `reconcile_interval + confirmation_delay <= 9s`
//!   (leaving `>= 1s` execution headroom inside the `10s` SLA even when a push lands on a standby
//!   replica).
//! - **Forgejo-backed candidate universe (`GET /admin/users` + managed teams):** Discovers every
//!   active/login-permitted OIDC-bound account matching `auth_source_id` even outside all managed
//!   teams, surviving controller restarts and leader failovers with empty in-memory state.
//! - **Blast-radius defenses:** Fails closed with zero mutations on authoritative-source errors,
//!   empty authorized sets, per-pass eligible candidate counts above `max_revocations_per_pass`,
//!   or missing managed teams; enforces a real elapsed-time minimum (`confirmation_delay`) between
//!   two consecutive independent observations before irreversible credential destruction.
//! - **Identity binding & admin safety:** Requires a mandatory external OIDC `auth_source_id >= 1`,
//!   matches authorized users by either lowercase Forgejo `login` OR Forgejo OIDC `login_name ==
//!   Keycloak sub`, skips non-Forgejo-slug Keycloak usernames without failing the source, verifies
//!   every target via `GET /users/{username}` (`source_id == auth_source_id`, non-empty
//!   `login_name`, `!is_admin`), remembers permanently refused ineligible accounts without consuming
//!   the blast-radius cap, and discovers & protects the controller's own acting Forgejo username
//!   via `GET /user` even when `protected_usernames` is empty.
//! - **Crash/failover-safe revocation order:** Revokes all PATs (`/admin/users/{u}/tokens`),
//!   revokes all SSH keys (`/users/{u}/keys` + `/admin/users/{u}/keys/{id}`), suspends the account
//!   (`PATCH /admin/users/{u}` with `{"active":false,"prohibit_login":true}`, only if PAT/SSH
//!   revocation had zero failures), and removes managed team memberships **last** (only after PAT,
//!   SSH, and suspension all succeeded) so a crash or leader failover mid-revocation leaves the
//!   user both `active: true` and in managed teams for deterministic rediscovery by the next
//!   leader.
//! - **Zero PII & zero secret logging (`D26`):** Logs and error strings emit only a non-reversible
//!   12-hex-char SHA-256 `subject_hash` alongside counts and latency, never usernames, emails,
//!   tokens, PATs, or SSH key material.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::enterprise::KERNEL_GENERATED_REPO_PATH;
use workspace_model::error::Redacted;
use workspace_model::strict_yaml::{StrictYamlLimits, parse_strict_yaml_with_spans_and_limits};

use crate::gate::mtls::{
    build_http1_request, build_https_client_config_from_ca_bundle, http1_roundtrip_plain,
    http1_roundtrip_tls,
};
use crate::git::adapter::{
    GitAdapter, GitError, GitTokenFileProvider, ParsedHttpUrl, StatusContext, TokenProvider,
};
use crate::git::forgejo::{ForgejoConfig, ForgejoGitAdapter, OidcClientAssertionTokenProvider};

/// Maximum permitted end-to-end periodic revocation SLA (`SPEC.md` §7.2, `D-05`).
pub const MAX_REVOCATION_SLA: Duration = Duration::from_secs(10);

/// Maximum combined `reconcile_interval + confirmation_delay` (`9s`), leaving `>= 1s` execution
/// headroom inside [`MAX_REVOCATION_SLA`].
pub const MAX_REVOCATION_SCHEDULE_BUDGET: Duration = Duration::from_secs(9);

/// Default periodic fallback reconciliation interval (`4s` + `500ms` confirmation `<= 9s`).
pub const DEFAULT_REVOCATION_INTERVAL: Duration = Duration::from_secs(4);

/// Minimum permitted periodic reconciliation interval (`100ms`).
pub const MIN_REVOCATION_INTERVAL: Duration = Duration::from_millis(100);

/// Maximum permitted periodic reconciliation interval (`8s`, leaving room for confirmation + pass).
pub const MAX_REVOCATION_INTERVAL: Duration = Duration::from_secs(8);

/// Default minimum elapsed delay between pass-1 detection and pass-2 destructive confirmation (`500ms`).
pub const DEFAULT_CONFIRMATION_DELAY: Duration = Duration::from_millis(500);

/// Minimum permitted confirmation delay (`50ms`).
pub const MIN_CONFIRMATION_DELAY: Duration = Duration::from_millis(50);

/// Maximum permitted confirmation delay (`2s`).
pub const MAX_CONFIRMATION_DELAY: Duration = Duration::from_secs(2);

/// Default per-pass blast-radius cap on destructive user revocations (`5`).
pub const DEFAULT_MAX_REVOCATIONS_PER_PASS: usize = 5;

/// Maximum configurable per-pass blast-radius cap (`50`).
pub const MAX_CONFIGURABLE_REVOCATIONS_PER_PASS: usize = 50;

/// Default initial backoff for retryable partial revocation or transient source errors (`250ms`).
pub const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_millis(250);

/// Maximum retry backoff ceiling (`2s`).
pub const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(2);

/// Default per-request HTTP timeout for Forgejo admin & Keycloak group reads (`2s`).
pub const DEFAULT_REVOCATION_HTTP_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum configurable per-request HTTP timeout (`5s`).
pub const MAX_REVOCATION_HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum HTTP response payload accepted from Forgejo/Keycloak admin APIs (4 MiB).
const MAX_ADMIN_API_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum Forgejo REST pagination page size (`limit=50`).
const FORGEJO_ADMIN_PAGE_LIMIT: usize = 50;

/// Maximum Forgejo REST pages fetched per list call (`100 * 50 = 5,000` items; fail closed above).
const FORGEJO_ADMIN_MAX_PAGES: usize = 100;

/// Maximum Keycloak Admin API group-members page size (`max=100`).
const KEYCLOAK_GROUP_PAGE_SIZE: usize = 100;

/// Maximum Keycloak Admin API group-members pages (`100 * 100 = 10,000` members; fail closed above).
const KEYCLOAK_GROUP_MAX_PAGES: usize = 100;

/// Maximum buffered push triggers in the reconciler channel.
const TRIGGER_CHANNEL_CAPACITY: usize = 64;

/// Default branch of `git.declarationRepo` read in `declaration-authority` mode.
pub const DEFAULT_DECLARATION_BRANCH: &str = "main";

/// Reserved Keycloak Admin API scope; strictly forbidden on Forgejo OIDC exchanges (`U24`).
const RESERVED_KC_ADMIN_SCOPE: &str = "kc-admin-api";

/// Reserved Keycloak realm-management scope; strictly forbidden on Forgejo OIDC exchanges (`U24`).
const RESERVED_REALM_MANAGEMENT_SCOPE: &str = "realm-management";

/// Environment variables configuring the opt-in Forgejo revocation reconciler (`SPEC.md` §7.2).
pub const ENV_REVOCATION_ENABLED: &str = "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_ENABLED";
pub const ENV_REVOCATION_ORG: &str = "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_ORG";
pub const ENV_REVOCATION_MANAGED_TEAMS: &str =
    "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_MANAGED_TEAMS";
pub const ENV_REVOCATION_AUTH_SOURCE_ID: &str =
    "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_AUTH_SOURCE_ID";
pub const ENV_REVOCATION_PROTECTED_USERS: &str =
    "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_PROTECTED_USERS";
pub const ENV_REVOCATION_INTERVAL_SECS: &str =
    "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_INTERVAL_SECS";
pub const ENV_REVOCATION_CONFIRMATION_DELAY_MS: &str =
    "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_CONFIRMATION_DELAY_MS";
pub const ENV_REVOCATION_MAX_PER_PASS: &str =
    "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_MAX_PER_PASS";
pub const ENV_REVOCATION_SUSPEND_USERS: &str =
    "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_SUSPEND_USERS";
pub const ENV_REVOCATION_SOURCE: &str = "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_SOURCE";
pub const ENV_REVOCATION_KEYCLOAK_GROUP_PATH: &str =
    "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_KEYCLOAK_GROUP_PATH";
pub const ENV_REVOCATION_DECLARATION_BRANCH: &str =
    "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_DECLARATION_BRANCH";
pub const ENV_REVOCATION_OIDC_SCOPE: &str = "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_OIDC_SCOPE";
pub const ENV_REVOCATION_OIDC_TOKEN_ENDPOINT: &str =
    "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_OIDC_TOKEN_ENDPOINT";
pub const ENV_REVOCATION_TOKEN_FILE: &str = "WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_TOKEN_FILE";

/// Non-reversible 12-hex-char SHA-256 pseudonym for structured audit logs & errors (`D26`).
#[must_use]
pub fn pseudonymize_subject(username: &str) -> String {
    let canonical = username.trim().to_ascii_lowercase();
    let hash = digest::digest(&digest::SHA256, canonical.as_bytes());
    let mut out = String::with_capacity(12);
    for &byte in &hash.as_ref()[..6] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Authoritative set of active Forgejo identities returned by [`ForgejoAccessSource`].
///
/// Supports dual matching on either lowercase Forgejo `login` (`usernames`) OR external OIDC
/// `sub` (`oidc_subs`, matched against Forgejo `User.login_name`), preventing wrongful revocation
/// if a Keycloak username is renamed or contains characters outside Forgejo's slug grammar.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthorizedForgejoSet {
    /// Authorized lowercase Forgejo usernames (`login`).
    pub usernames: BTreeSet<String>,
    /// Authorized exact external OIDC subjects (`sub`), matched against Forgejo `login_name`.
    pub oidc_subs: BTreeSet<String>,
}

impl AuthorizedForgejoSet {
    /// Builds an [`AuthorizedForgejoSet`] from Forgejo login names only (used by
    /// `declaration-authority` mode).
    #[must_use]
    pub fn from_usernames(usernames: impl IntoIterator<Item = String>) -> Self {
        let mut set = Self::default();
        for u in usernames {
            let trimmed = u.trim();
            if !trimmed.is_empty() {
                set.usernames.insert(trimmed.to_ascii_lowercase());
            }
        }
        set
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.usernames.is_empty() && self.oidc_subs.is_empty()
    }

    #[must_use]
    pub fn identity_count(&self) -> usize {
        self.usernames.len().max(self.oidc_subs.len())
    }

    /// Returns `true` if `login` (case-insensitive) OR non-empty `login_name` (exact OIDC `sub`)
    /// is present in this authorized set.
    #[must_use]
    pub fn matches_account(&self, login: &str, login_name: &str) -> bool {
        let lower = login.trim().to_ascii_lowercase();
        if !lower.is_empty() && self.usernames.contains(&lower) {
            return true;
        }
        let sub = login_name.trim();
        !sub.is_empty() && self.oidc_subs.contains(sub)
    }
}

/// Classification of [`ForgejoRevocationError`] for retry/alerting policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgejoRevocationErrorClass {
    Configuration,
    Auth,
    Retryable,
    Permanent,
}

impl ForgejoRevocationErrorClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Auth => "auth",
            Self::Retryable => "retryable",
            Self::Permanent => "permanent",
        }
    }
}

/// Fail-closed error type for the Forgejo leaver revocation reconciler.
///
/// Never embeds raw tokens, PATs, SSH keys, emails, or personal usernames (`D26`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgejoRevocationError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    InvalidIdentifier {
        field: &'static str,
        reason: &'static str,
    },
    TokenUnavailable {
        reason: &'static str,
    },
    AuthFailed {
        status_code: u16,
        endpoint: &'static str,
    },
    HttpStatus {
        status_code: u16,
        endpoint: &'static str,
    },
    Transport {
        endpoint: &'static str,
        reason: &'static str,
    },
    ResponseMalformed {
        endpoint: &'static str,
        reason: &'static str,
    },
    PaginationLimitExceeded {
        endpoint: &'static str,
        max_pages: usize,
    },
    TeamNotFound {
        org: String,
        team: String,
    },
    SourceUnavailable {
        reason: &'static str,
    },
    EmptyAuthorizedSet,
    RevocationCapExceeded {
        candidate_count: usize,
        max_allowed: usize,
    },
    ProtectedUserRefused {
        subject_hash: String,
    },
    SiteAdminRefused {
        subject_hash: String,
    },
    AuthSourceMismatch {
        subject_hash: String,
        expected_source_id: u64,
        observed_source_id: u64,
    },
    PartialRevocation {
        subject_hash: String,
        failed_steps: usize,
        retryable: bool,
    },
}

impl ForgejoRevocationError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "forgejo-revocation-config-invalid",
            Self::InvalidIdentifier { .. } => "forgejo-revocation-identifier-invalid",
            Self::TokenUnavailable { .. } => "forgejo-revocation-token-unavailable",
            Self::AuthFailed { .. } => "forgejo-revocation-auth-failed",
            Self::HttpStatus { .. } => "forgejo-revocation-http-status",
            Self::Transport { .. } => "forgejo-revocation-transport",
            Self::ResponseMalformed { .. } => "forgejo-revocation-response-malformed",
            Self::PaginationLimitExceeded { .. } => "forgejo-revocation-pagination-exceeded",
            Self::TeamNotFound { .. } => "forgejo-revocation-team-not-found",
            Self::SourceUnavailable { .. } => "forgejo-revocation-source-unavailable",
            Self::EmptyAuthorizedSet => "forgejo-revocation-empty-authorized-set",
            Self::RevocationCapExceeded { .. } => "forgejo-revocation-cap-exceeded",
            Self::ProtectedUserRefused { .. } => "forgejo-revocation-protected-user",
            Self::SiteAdminRefused { .. } => "forgejo-revocation-site-admin-refused",
            Self::AuthSourceMismatch { .. } => "forgejo-revocation-auth-source-mismatch",
            Self::PartialRevocation { .. } => "forgejo-revocation-partial-failure",
        }
    }

    #[must_use]
    pub const fn class(&self) -> ForgejoRevocationErrorClass {
        match self {
            Self::InvalidConfig { .. } | Self::InvalidIdentifier { .. } => {
                ForgejoRevocationErrorClass::Configuration
            }
            Self::AuthFailed { .. } => ForgejoRevocationErrorClass::Auth,
            Self::TokenUnavailable { .. }
            | Self::Transport { .. }
            | Self::SourceUnavailable { .. } => ForgejoRevocationErrorClass::Retryable,
            Self::PartialRevocation { retryable, .. } => {
                if *retryable {
                    ForgejoRevocationErrorClass::Retryable
                } else {
                    ForgejoRevocationErrorClass::Permanent
                }
            }
            Self::HttpStatus { status_code, .. }
                if *status_code == 429 || (*status_code >= 500 && *status_code < 600) =>
            {
                ForgejoRevocationErrorClass::Retryable
            }
            Self::HttpStatus { .. }
            | Self::ResponseMalformed { .. }
            | Self::PaginationLimitExceeded { .. }
            | Self::TeamNotFound { .. }
            | Self::EmptyAuthorizedSet
            | Self::RevocationCapExceeded { .. }
            | Self::ProtectedUserRefused { .. }
            | Self::SiteAdminRefused { .. }
            | Self::AuthSourceMismatch { .. } => ForgejoRevocationErrorClass::Permanent,
        }
    }

    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self.class(), ForgejoRevocationErrorClass::Retryable)
    }
}

impl fmt::Display for ForgejoRevocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid Forgejo revocation config `{field}`: {reason}")
            }
            Self::InvalidIdentifier { field, reason } => {
                write!(f, "invalid Forgejo identifier `{field}`: {reason}")
            }
            Self::TokenUnavailable { reason } => {
                write!(f, "Forgejo revocation bearer token unavailable: {reason}")
            }
            Self::AuthFailed {
                status_code,
                endpoint,
            } => write!(
                f,
                "Forgejo revocation authentication failed ({status_code}) on {endpoint}"
            ),
            Self::HttpStatus {
                status_code,
                endpoint,
            } => write!(f, "unexpected HTTP status {status_code} from {endpoint}"),
            Self::Transport { endpoint, reason } => {
                write!(f, "transport error calling {endpoint}: {reason}")
            }
            Self::ResponseMalformed { endpoint, reason } => {
                write!(f, "malformed response from {endpoint}: {reason}")
            }
            Self::PaginationLimitExceeded {
                endpoint,
                max_pages,
            } => write!(
                f,
                "pagination limit exceeded ({max_pages} pages) on {endpoint}"
            ),
            Self::TeamNotFound { org, team } => {
                write!(
                    f,
                    "configured managed Forgejo team `{team}` not found in org `{org}`"
                )
            }
            Self::SourceUnavailable { reason } => {
                write!(f, "authoritative Forgejo access source unavailable: {reason}")
            }
            Self::EmptyAuthorizedSet => f.write_str(
                "authoritative Forgejo access source returned an empty authorized user set; failing closed with zero revocations",
            ),
            Self::RevocationCapExceeded {
                candidate_count,
                max_allowed,
            } => write!(
                f,
                "revocation candidate count ({candidate_count}) exceeds per-pass blast-radius cap ({max_allowed}); failing closed with zero revocations"
            ),
            Self::ProtectedUserRefused { subject_hash } => write!(
                f,
                "refused to revoke protected Forgejo account (subject_hash={subject_hash})"
            ),
            Self::SiteAdminRefused { subject_hash } => write!(
                f,
                "refused to revoke Forgejo site administrator account (subject_hash={subject_hash})"
            ),
            Self::AuthSourceMismatch {
                subject_hash,
                expected_source_id,
                observed_source_id,
            } => write!(
                f,
                "refused to revoke Forgejo account (subject_hash={subject_hash}) whose auth source_id ({observed_source_id}) does not match configured external OIDC auth_source_id ({expected_source_id})"
            ),
            Self::PartialRevocation {
                subject_hash,
                failed_steps,
                ..
            } => write!(
                f,
                "incomplete Forgejo revocation for subject_hash={subject_hash} ({failed_steps} step(s) failed; account and team memberships retained for retry)"
            ),
        }
    }
}

impl core::error::Error for ForgejoRevocationError {}

/// Minimal Forgejo organization team metadata (`GET /orgs/{org}/teams`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ForgejoTeam {
    pub id: u64,
    pub name: String,
}

/// Minimal Forgejo team member login (`GET /teams/{id}/members`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ForgejoTeamMember {
    pub id: u64,
    pub login: String,
}

/// Minimal Forgejo user metadata (`GET /admin/users` & `GET /users/{username}`) for candidate
/// discovery, identity binding, and admin safety.
///
/// Intentionally omits `email`, `full_name`, and `Debug` to avoid exposing personal data (`D26`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct ForgejoUserAccount {
    pub login: String,
    #[serde(default)]
    pub source_id: u64,
    #[serde(default)]
    pub login_name: String,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default)]
    pub prohibit_login: bool,
}

const fn default_true() -> bool {
    true
}

/// Minimal PAT metadata (`GET /admin/users/{username}/tokens`).
///
/// Intentionally deserializes ONLY `id` so token secrets/hashes are never retained in memory.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ForgejoPatSummary {
    pub id: u64,
}

/// Minimal SSH key metadata (`GET /users/{username}/keys`).
///
/// Intentionally deserializes ONLY `id` so public key material is never retained or logged.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ForgejoSshKeySummary {
    pub id: u64,
}

/// Minimal authenticated-user profile (`GET /user`) for acting-account self-protection.
#[derive(Deserialize)]
struct AuthenticatedUserResponse {
    login: String,
}

/// Event pushed into [`ForgejoRevocationReconciler::run_until_cancelled`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgejoRevocationTrigger {
    /// Immediate targeted revocation check for `username` (still verified against the
    /// authoritative source, blast-radius guards, and minimum-elapsed two-pass confirmation).
    RevokeUser {
        username: String,
        reason: &'static str,
    },
    /// Immediate full authoritative-source diff pass (e.g. declaration push or `Application/kernel`
    /// sync completion on the active leader replica).
    ReconcileNow { reason: &'static str },
}

/// Shared non-blocking trigger hub linking webhook / `Application/kernel` watchers to the active
/// leader replica's [`ForgejoRevocationReconciler`] loop (`SPEC.md` §7.2).
///
/// Best-effort on the active leader replica: standby replicas log a debug skip and rely on the
/// leader's bounded periodic fallback (`<= 10s`).
#[derive(Clone, Default)]
pub struct ForgejoRevocationTriggerHub {
    inner: Arc<TriggerHubInner>,
}

#[derive(Default)]
struct TriggerHubInner {
    next_generation: AtomicU64,
    active: StdMutex<Option<(u64, mpsc::Sender<ForgejoRevocationTrigger>)>>,
}

/// RAII registration guard that detaches a leader term's sender from
/// [`ForgejoRevocationTriggerHub`] on drop without clobbering a newer term.
pub struct TriggerHubRegistrationGuard {
    inner: Arc<TriggerHubInner>,
    generation: u64,
}

impl Drop for TriggerHubRegistrationGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.active.lock()
            && guard
                .as_ref()
                .is_some_and(|(gen_id, _)| *gen_id == self.generation)
        {
            *guard = None;
        }
    }
}

impl ForgejoRevocationTriggerHub {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `sender` as the active leader trigger target until the returned guard is dropped.
    #[must_use]
    pub fn attach(
        &self,
        sender: mpsc::Sender<ForgejoRevocationTrigger>,
    ) -> TriggerHubRegistrationGuard {
        let generation = self.inner.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        if let Ok(mut guard) = self.inner.active.lock() {
            *guard = Some((generation, sender));
        }
        TriggerHubRegistrationGuard {
            inner: Arc::clone(&self.inner),
            generation,
        }
    }

    /// Returns `true` when an active leader reconciler is currently attached to this hub.
    #[must_use]
    pub fn is_attached(&self) -> bool {
        self.inner
            .active
            .lock()
            .ok()
            .is_some_and(|guard| guard.is_some())
    }

    /// Sends an immediate [`ForgejoRevocationTrigger::ReconcileNow`] to the active leader if one
    /// is attached. Returns `true` if queued, `false` on standby replicas or full queue.
    pub fn trigger_reconcile_now(&self, reason: &'static str) -> bool {
        let sender = self
            .inner
            .active
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|(_, tx)| tx.clone()));
        let Some(tx) = sender else {
            tracing::debug!(
                event = "forgejo_revocation_push_skipped_standby",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                trigger = %reason,
            );
            return false;
        };
        tx.try_send(ForgejoRevocationTrigger::ReconcileNow { reason })
            .is_ok()
    }

    /// Sends an immediate [`ForgejoRevocationTrigger::RevokeUser`] to the active leader if one is
    /// attached.
    pub fn trigger_revoke_user(&self, username: impl Into<String>, reason: &'static str) -> bool {
        let sender = self
            .inner
            .active
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|(_, tx)| tx.clone()));
        let Some(tx) = sender else {
            tracing::debug!(
                event = "forgejo_revocation_push_skipped_standby",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                trigger = %reason,
            );
            return false;
        };
        tx.try_send(ForgejoRevocationTrigger::RevokeUser {
            username: username.into(),
            reason,
        })
        .is_ok()
    }
}

/// Summary of one completed user revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRevocationReport {
    pub username: String,
    pub subject_hash: String,
    pub teams_removed: Vec<String>,
    pub pats_revoked: usize,
    pub ssh_keys_revoked: usize,
    pub user_suspended: bool,
}

/// Summary of one reconciliation pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevocationPassReport {
    pub authorized_count: usize,
    pub awaiting_confirmation: usize,
    pub next_confirmation_at: Option<Instant>,
    pub revoked_users: Vec<UserRevocationReport>,
    pub failed_users: Vec<String>,
    pub retryable_failure: bool,
    pub pending_retries: usize,
}

/// Replaceable Forgejo Admin API client boundary (`W18`, `SPEC.md` §7.2).
///
/// Requires a dedicated Forgejo site-admin credential (`write:admin`, `write:organization`,
/// `read:user`), never shared with the `--repo`-confined PR Gate token (`U24`).
pub trait ForgejoAdminClient: Send + Sync {
    /// Reads the controller's own acting Forgejo username (`GET /user`) so it can never revoke
    /// itself even if `protected_usernames` is empty.
    fn get_authenticated_username(
        &self,
    ) -> impl Future<Output = Result<String, ForgejoRevocationError>> + Send;

    /// Lists all Forgejo user accounts (`GET /admin/users`) so leavers outside managed teams are
    /// discovered across restarts and leader failovers (`SPEC.md` §7.2).
    fn list_all_users(
        &self,
    ) -> impl Future<Output = Result<Vec<ForgejoUserAccount>, ForgejoRevocationError>> + Send;

    /// Lists all teams in `org` (`GET /orgs/{org}/teams`).
    fn list_org_teams(
        &self,
        org: &str,
    ) -> impl Future<Output = Result<Vec<ForgejoTeam>, ForgejoRevocationError>> + Send;

    /// Lists all members of `team_id` (`GET /teams/{id}/members`).
    fn list_team_members(
        &self,
        team_id: u64,
    ) -> impl Future<Output = Result<Vec<ForgejoTeamMember>, ForgejoRevocationError>> + Send;

    /// Removes `username` from `team_id` (`DELETE /teams/{id}/members/{username}`).
    fn remove_team_member(
        &self,
        team_id: u64,
        username: &str,
    ) -> impl Future<Output = Result<bool, ForgejoRevocationError>> + Send;

    /// Fetches minimal user metadata (`GET /users/{username}`) for identity binding & admin checks.
    fn get_user(
        &self,
        username: &str,
    ) -> impl Future<Output = Result<Option<ForgejoUserAccount>, ForgejoRevocationError>> + Send;

    /// Suspends `username` (`PATCH /admin/users/{username}` with `{"active":false,"prohibit_login":true}`).
    fn suspend_user(
        &self,
        username: &str,
    ) -> impl Future<Output = Result<bool, ForgejoRevocationError>> + Send;

    /// Lists PAT IDs of `username` (`GET /admin/users/{username}/tokens`).
    fn list_user_pats(
        &self,
        username: &str,
    ) -> impl Future<Output = Result<Vec<ForgejoPatSummary>, ForgejoRevocationError>> + Send;

    /// Deletes PAT `token_id` of `username` (`DELETE /admin/users/{username}/tokens/{id}`).
    fn revoke_user_pat(
        &self,
        username: &str,
        token_id: u64,
    ) -> impl Future<Output = Result<bool, ForgejoRevocationError>> + Send;

    /// Lists SSH public key IDs of `username` (`GET /users/{username}/keys`).
    fn list_user_ssh_keys(
        &self,
        username: &str,
    ) -> impl Future<Output = Result<Vec<ForgejoSshKeySummary>, ForgejoRevocationError>> + Send;

    /// Deletes SSH public key `key_id` of `username` (`DELETE /admin/users/{username}/keys/{id}`).
    fn revoke_user_ssh_key(
        &self,
        username: &str,
        key_id: u64,
    ) -> impl Future<Output = Result<bool, ForgejoRevocationError>> + Send;
}

/// Authoritative source of currently authorized Forgejo identities (`W18`, `SPEC.md` §7.2).
pub trait ForgejoAccessSource: Send + Sync {
    /// Returns the complete set of currently authorized Forgejo usernames and/or OIDC subjects.
    ///
    /// Must fail closed with `Err(SourceUnavailable)` on any read error so the reconciler never
    /// mistakes an outage for a mass revocation.
    fn list_authorized_identities(
        &self,
    ) -> impl Future<Output = Result<AuthorizedForgejoSet, ForgejoRevocationError>> + Send;
}

/// HTTP(S) [`ForgejoAdminClient`] targeting Forgejo REST API v1 (`v17.0.1` admin routes).
pub struct ForgejoAdminHttpClient<T: TokenProvider> {
    api_url: ParsedHttpUrl,
    tls_config: Option<Arc<ClientConfig>>,
    request_timeout: Duration,
    token_provider: T,
}

impl<T: TokenProvider> ForgejoAdminHttpClient<T> {
    /// Creates a Forgejo Admin API client over strict HTTPS (`allow_loopback_http` is test-only).
    pub fn new(
        api_url: &str,
        ca_bundle_path: Option<PathBuf>,
        allow_loopback_http: bool,
        token_provider: T,
    ) -> Result<Self, ForgejoRevocationError> {
        let parsed =
            ParsedHttpUrl::parse(api_url, "gitApiUrl", allow_loopback_http).map_err(|_| {
                ForgejoRevocationError::InvalidConfig {
                    field: "gitApiUrl",
                    reason: "must be a valid https:// URL without credentials or query",
                }
            })?;
        let tls_config = load_optional_tls_config(&parsed, ca_bundle_path, "gitCaBundlePath")?;
        Ok(Self {
            api_url: parsed,
            tls_config,
            request_timeout: DEFAULT_REVOCATION_HTTP_TIMEOUT,
            token_provider,
        })
    }

    /// Overrides the per-request HTTP timeout (clamped to `100ms..=5s`).
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout =
            timeout.clamp(Duration::from_millis(100), MAX_REVOCATION_HTTP_TIMEOUT);
        self
    }

    async fn send_request(
        &self,
        method: &str,
        relative_path: &str,
        body: Option<&[u8]>,
        endpoint: &'static str,
    ) -> Result<(u16, Vec<u8>), ForgejoRevocationError> {
        let token = self
            .token_provider
            .fetch_bearer_token()
            .await
            .map_err(|_| ForgejoRevocationError::TokenUnavailable {
                reason: "failed to acquire Forgejo admin bearer token",
            })?;
        let auth_value = format!("Bearer {}", token.expose());
        let mut headers = Vec::with_capacity(3);
        headers.push(("Authorization", auth_value.as_str()));
        headers.push(("Accept", "application/json"));
        if body.is_some() {
            headers.push(("Content-Type", "application/json"));
        }

        let full_path = join_base_path(&self.api_url.base_path, relative_path);
        let host = self.api_url.host_header();
        let raw_req =
            build_http1_request(method, &full_path, &host, &headers, body).map_err(|_| {
                ForgejoRevocationError::Transport {
                    endpoint,
                    reason: "failed to format Forgejo HTTP request",
                }
            })?;
        send_http1(
            &self.api_url,
            self.tls_config.as_ref(),
            &raw_req,
            self.request_timeout,
            endpoint,
        )
        .await
    }

    async fn paginated_get<Item>(
        &self,
        base_relative_path: &str,
        endpoint: &'static str,
        allow_404_empty_on_page1: bool,
    ) -> Result<Vec<Item>, ForgejoRevocationError>
    where
        Item: for<'de> Deserialize<'de>,
    {
        // Paginate until the server returns an empty page so server-side `MAX_RESPONSE_ITEMS`
        // caps below `FORGEJO_ADMIN_PAGE_LIMIT` never truncate results (matching `forgejo.rs`).
        // A `404` on `page > 1` ALWAYS fails closed instead of silently discarding earlier pages.
        let mut all = Vec::new();
        for page in 1..=(FORGEJO_ADMIN_MAX_PAGES + 1) {
            let path = format!("{base_relative_path}?limit={FORGEJO_ADMIN_PAGE_LIMIT}&page={page}");
            let (status, body) = self.send_request("GET", &path, None, endpoint).await?;
            match status {
                200 => {
                    let items: Vec<Item> = serde_json::from_slice(&body).map_err(|_| {
                        ForgejoRevocationError::ResponseMalformed {
                            endpoint,
                            reason: "invalid JSON array response",
                        }
                    })?;
                    if items.is_empty() {
                        return Ok(all);
                    }
                    if page > FORGEJO_ADMIN_MAX_PAGES {
                        return Err(ForgejoRevocationError::PaginationLimitExceeded {
                            endpoint,
                            max_pages: FORGEJO_ADMIN_MAX_PAGES,
                        });
                    }
                    all.extend(items);
                }
                401 | 403 => {
                    return Err(ForgejoRevocationError::AuthFailed {
                        status_code: status,
                        endpoint,
                    });
                }
                404 if page == 1 && allow_404_empty_on_page1 => return Ok(Vec::new()),
                other => {
                    return Err(ForgejoRevocationError::HttpStatus {
                        status_code: other,
                        endpoint,
                    });
                }
            }
        }
        Err(ForgejoRevocationError::PaginationLimitExceeded {
            endpoint,
            max_pages: FORGEJO_ADMIN_MAX_PAGES,
        })
    }
}

impl<T: TokenProvider> ForgejoAdminClient for ForgejoAdminHttpClient<T> {
    async fn get_authenticated_username(&self) -> Result<String, ForgejoRevocationError> {
        let (status, body) = self
            .send_request("GET", "/user", None, "forgejo.get_authenticated_user")
            .await?;
        match status {
            200 => {
                let parsed: AuthenticatedUserResponse =
                    serde_json::from_slice(&body).map_err(|_| {
                        ForgejoRevocationError::ResponseMalformed {
                            endpoint: "forgejo.get_authenticated_user",
                            reason: "invalid JSON user response",
                        }
                    })?;
                validate_forgejo_identifier(&parsed.login, "actingUsername")?;
                Ok(parsed.login)
            }
            401 | 403 => Err(ForgejoRevocationError::AuthFailed {
                status_code: status,
                endpoint: "forgejo.get_authenticated_user",
            }),
            other => Err(ForgejoRevocationError::HttpStatus {
                status_code: other,
                endpoint: "forgejo.get_authenticated_user",
            }),
        }
    }

    async fn list_all_users(&self) -> Result<Vec<ForgejoUserAccount>, ForgejoRevocationError> {
        self.paginated_get("/admin/users", "forgejo.list_all_users", false)
            .await
    }

    async fn list_org_teams(&self, org: &str) -> Result<Vec<ForgejoTeam>, ForgejoRevocationError> {
        validate_forgejo_identifier(org, "org")?;
        let enc_org = percent_encode_path_segment(org);
        self.paginated_get(
            &format!("/orgs/{enc_org}/teams"),
            "forgejo.list_org_teams",
            false,
        )
        .await
    }

    async fn list_team_members(
        &self,
        team_id: u64,
    ) -> Result<Vec<ForgejoTeamMember>, ForgejoRevocationError> {
        self.paginated_get(
            &format!("/teams/{team_id}/members"),
            "forgejo.list_team_members",
            false,
        )
        .await
    }

    async fn remove_team_member(
        &self,
        team_id: u64,
        username: &str,
    ) -> Result<bool, ForgejoRevocationError> {
        validate_forgejo_identifier(username, "username")?;
        let enc_user = percent_encode_path_segment(username);
        let path = format!("/teams/{team_id}/members/{enc_user}");
        let (status, _) = self
            .send_request("DELETE", &path, None, "forgejo.remove_team_member")
            .await?;
        classify_delete_status(status, "forgejo.remove_team_member")
    }

    async fn get_user(
        &self,
        username: &str,
    ) -> Result<Option<ForgejoUserAccount>, ForgejoRevocationError> {
        validate_forgejo_identifier(username, "username")?;
        let enc_user = percent_encode_path_segment(username);
        let path = format!("/users/{enc_user}");
        let (status, body) = self
            .send_request("GET", &path, None, "forgejo.get_user")
            .await?;
        match status {
            200 => {
                let user: ForgejoUserAccount = serde_json::from_slice(&body).map_err(|_| {
                    ForgejoRevocationError::ResponseMalformed {
                        endpoint: "forgejo.get_user",
                        reason: "invalid JSON user response",
                    }
                })?;
                validate_forgejo_identifier(&user.login, "user.login")?;
                Ok(Some(user))
            }
            404 => Ok(None),
            401 | 403 => Err(ForgejoRevocationError::AuthFailed {
                status_code: status,
                endpoint: "forgejo.get_user",
            }),
            other => Err(ForgejoRevocationError::HttpStatus {
                status_code: other,
                endpoint: "forgejo.get_user",
            }),
        }
    }

    async fn suspend_user(&self, username: &str) -> Result<bool, ForgejoRevocationError> {
        validate_forgejo_identifier(username, "username")?;
        let enc_user = percent_encode_path_segment(username);
        let path = format!("/admin/users/{enc_user}");
        // Forgejo v17.0.1 (`routers/api/v1/admin/user.go`): `source_id` and `login_name` are
        // optional and must be omitted together when only changing `active` / `prohibit_login`.
        let payload = br#"{"active":false,"prohibit_login":true}"#;
        let (status, _) = self
            .send_request("PATCH", &path, Some(payload), "forgejo.suspend_user")
            .await?;
        match status {
            200 | 204 => Ok(true),
            404 => Ok(false),
            401 | 403 => Err(ForgejoRevocationError::AuthFailed {
                status_code: status,
                endpoint: "forgejo.suspend_user",
            }),
            other => Err(ForgejoRevocationError::HttpStatus {
                status_code: other,
                endpoint: "forgejo.suspend_user",
            }),
        }
    }

    async fn list_user_pats(
        &self,
        username: &str,
    ) -> Result<Vec<ForgejoPatSummary>, ForgejoRevocationError> {
        validate_forgejo_identifier(username, "username")?;
        let enc_user = percent_encode_path_segment(username);
        // Forgejo v17.0.1 (`routers/api/v1/api.go`): `/admin/users/{u}/tokens` accepts admin
        // Bearer auth, whereas `/users/{u}/tokens` requires password Basic auth.
        self.paginated_get(
            &format!("/admin/users/{enc_user}/tokens"),
            "forgejo.list_user_pats",
            true,
        )
        .await
    }

    async fn revoke_user_pat(
        &self,
        username: &str,
        token_id: u64,
    ) -> Result<bool, ForgejoRevocationError> {
        validate_forgejo_identifier(username, "username")?;
        let enc_user = percent_encode_path_segment(username);
        let path = format!("/admin/users/{enc_user}/tokens/{token_id}");
        let (status, _) = self
            .send_request("DELETE", &path, None, "forgejo.revoke_user_pat")
            .await?;
        classify_delete_status(status, "forgejo.revoke_user_pat")
    }

    async fn list_user_ssh_keys(
        &self,
        username: &str,
    ) -> Result<Vec<ForgejoSshKeySummary>, ForgejoRevocationError> {
        validate_forgejo_identifier(username, "username")?;
        let enc_user = percent_encode_path_segment(username);
        self.paginated_get(
            &format!("/users/{enc_user}/keys"),
            "forgejo.list_user_ssh_keys",
            true,
        )
        .await
    }

    async fn revoke_user_ssh_key(
        &self,
        username: &str,
        key_id: u64,
    ) -> Result<bool, ForgejoRevocationError> {
        validate_forgejo_identifier(username, "username")?;
        let enc_user = percent_encode_path_segment(username);
        let path = format!("/admin/users/{enc_user}/keys/{key_id}");
        let (status, _) = self
            .send_request("DELETE", &path, None, "forgejo.revoke_user_ssh_key")
            .await?;
        classify_delete_status(status, "forgejo.revoke_user_ssh_key")
    }
}

fn classify_delete_status(
    status: u16,
    endpoint: &'static str,
) -> Result<bool, ForgejoRevocationError> {
    match status {
        200 | 204 => Ok(true),
        404 => Ok(false),
        401 | 403 => Err(ForgejoRevocationError::AuthFailed {
            status_code: status,
            endpoint,
        }),
        other => Err(ForgejoRevocationError::HttpStatus {
            status_code: other,
            endpoint,
        }),
    }
}

/// Installation-neutral configuration for [`ForgejoRevocationReconciler`] (`W7`, `SPEC.md` §7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgejoRevocationConfig {
    /// Forgejo organization slug whose managed teams are reconciled.
    pub org: String,
    /// Non-empty list of managed Forgejo team names (never `"Owners"`).
    pub managed_teams: Vec<String>,
    /// Mandatory external OIDC `source_id` (`>= 1`) in Forgejo; local accounts (`source_id == 0`)
    /// and accounts from other auth sources are refused fail-closed.
    pub auth_source_id: u64,
    /// Additional protected Forgejo usernames (lowercase); the controller's own acting username
    /// (`GET /user`) and all Forgejo site administrators (`is_admin == true`) are ALWAYS protected.
    pub protected_usernames: BTreeSet<String>,
    /// Periodic diff interval (`100ms..=8s`, default `4s`).
    pub reconcile_interval: Duration,
    /// Minimum elapsed delay between pass-1 detection and pass-2 destructive confirmation
    /// (`50ms..=2s`, default `500ms`); `reconcile_interval + confirmation_delay <= 9s` is enforced
    /// strictly to leave `>= 1s` execution headroom inside the `10s` SLA.
    pub confirmation_delay: Duration,
    /// Blast-radius cap on eligible candidates revoked in one pass (`1..=50`, default `5`).
    pub max_revocations_per_pass: usize,
    /// Initial retry backoff for retryable failures (`50ms..=2s`, default `250ms`).
    pub initial_retry_backoff: Duration,
    /// Maximum retry backoff ceiling (`initial_retry_backoff..=2s`, default `2s`).
    pub max_retry_backoff: Duration,
    /// One-way fail-closed account suspension (`active: false, prohibit_login: true`, default
    /// `true`). Re-enabling a suspended account requires explicit Forgejo admin action.
    pub suspend_revoked_users: bool,
}

impl ForgejoRevocationConfig {
    /// Validates and constructs a [`ForgejoRevocationConfig`] with safe defaults.
    pub fn new(
        org: impl Into<String>,
        managed_teams: Vec<String>,
        auth_source_id: u64,
    ) -> Result<Self, ForgejoRevocationError> {
        let org = org.into().trim().to_owned();
        validate_forgejo_identifier(&org, "org")?;
        if auth_source_id == 0 {
            return Err(ForgejoRevocationError::InvalidConfig {
                field: "authSourceId",
                reason: "must be >= 1 (external OIDC auth source ID; local source_id 0 is forbidden)",
            });
        }
        if managed_teams.is_empty() {
            return Err(ForgejoRevocationError::InvalidConfig {
                field: "managedTeams",
                reason: "at least one managed Forgejo team name is required",
            });
        }
        let mut seen_lower = BTreeSet::new();
        let mut normalized_teams = Vec::with_capacity(managed_teams.len());
        for raw_team in managed_teams {
            let trimmed = raw_team.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || trimmed.bytes().any(|b| b.is_ascii_control())
            {
                return Err(ForgejoRevocationError::InvalidConfig {
                    field: "managedTeams",
                    reason: "team name must be non-empty printable UTF-8 (<= 128 bytes)",
                });
            }
            if trimmed.eq_ignore_ascii_case("owners") {
                return Err(ForgejoRevocationError::InvalidConfig {
                    field: "managedTeams",
                    reason: "Forgejo built-in `Owners` team must not be managed by automated revocation",
                });
            }
            if seen_lower.insert(trimmed.to_ascii_lowercase()) {
                normalized_teams.push(trimmed.to_owned());
            }
        }
        Ok(Self {
            org,
            managed_teams: normalized_teams,
            auth_source_id,
            protected_usernames: BTreeSet::new(),
            reconcile_interval: DEFAULT_REVOCATION_INTERVAL,
            confirmation_delay: DEFAULT_CONFIRMATION_DELAY,
            max_revocations_per_pass: DEFAULT_MAX_REVOCATIONS_PER_PASS,
            initial_retry_backoff: DEFAULT_RETRY_BACKOFF,
            max_retry_backoff: MAX_RETRY_BACKOFF,
            suspend_revoked_users: true,
        })
    }

    pub fn with_protected_usernames(
        mut self,
        usernames: impl IntoIterator<Item = String>,
    ) -> Result<Self, ForgejoRevocationError> {
        let mut set = BTreeSet::new();
        for raw in usernames {
            let trimmed = raw.trim();
            validate_forgejo_identifier(trimmed, "protectedUsernames")?;
            set.insert(trimmed.to_ascii_lowercase());
        }
        self.protected_usernames = set;
        Ok(self)
    }

    pub fn with_reconcile_interval(
        mut self,
        interval: Duration,
    ) -> Result<Self, ForgejoRevocationError> {
        if interval < MIN_REVOCATION_INTERVAL || interval > MAX_REVOCATION_INTERVAL {
            return Err(ForgejoRevocationError::InvalidConfig {
                field: "reconcileInterval",
                reason: "must be between 100ms and 8s",
            });
        }
        if interval.saturating_add(self.confirmation_delay) > MAX_REVOCATION_SCHEDULE_BUDGET {
            return Err(ForgejoRevocationError::InvalidConfig {
                field: "reconcileInterval",
                reason: "reconcile_interval + confirmation_delay must not exceed 9s (leaves >= 1s execution headroom in 10s SLA)",
            });
        }
        self.reconcile_interval = interval;
        Ok(self)
    }

    pub fn with_confirmation_delay(
        mut self,
        delay: Duration,
    ) -> Result<Self, ForgejoRevocationError> {
        if delay < MIN_CONFIRMATION_DELAY || delay > MAX_CONFIRMATION_DELAY {
            return Err(ForgejoRevocationError::InvalidConfig {
                field: "confirmationDelay",
                reason: "must be between 50ms and 2s",
            });
        }
        if self.reconcile_interval.saturating_add(delay) > MAX_REVOCATION_SCHEDULE_BUDGET {
            return Err(ForgejoRevocationError::InvalidConfig {
                field: "confirmationDelay",
                reason: "reconcile_interval + confirmation_delay must not exceed 9s (leaves >= 1s execution headroom in 10s SLA)",
            });
        }
        self.confirmation_delay = delay;
        Ok(self)
    }

    pub fn with_max_revocations_per_pass(
        mut self,
        cap: usize,
    ) -> Result<Self, ForgejoRevocationError> {
        if cap == 0 || cap > MAX_CONFIGURABLE_REVOCATIONS_PER_PASS {
            return Err(ForgejoRevocationError::InvalidConfig {
                field: "maxRevocationsPerPass",
                reason: "must be between 1 and 50",
            });
        }
        self.max_revocations_per_pass = cap;
        Ok(self)
    }

    pub fn with_retry_backoff(
        mut self,
        initial: Duration,
        max: Duration,
    ) -> Result<Self, ForgejoRevocationError> {
        if initial < Duration::from_millis(50) || max > MAX_RETRY_BACKOFF || initial > max {
            return Err(ForgejoRevocationError::InvalidConfig {
                field: "retryBackoff",
                reason: "must satisfy 50ms <= initial <= max <= 2s",
            });
        }
        self.initial_retry_backoff = initial;
        self.max_retry_backoff = max;
        Ok(self)
    }

    #[must_use]
    pub const fn with_suspend_revoked_users(mut self, enabled: bool) -> Self {
        self.suspend_revoked_users = enabled;
        self
    }
}

/// Active push + bounded periodic Forgejo leaver revocation reconciler (`SPEC.md` §7.2, `D-05`).
pub struct ForgejoRevocationReconciler<A, S> {
    config: ForgejoRevocationConfig,
    admin: A,
    access_source: S,
    /// Lowercase Forgejo username of the controller's own acting account (`GET /user`).
    acting_username_lower: Option<String>,
    /// Last authorized lowercase usernames (supplemental detector when `suspend_revoked_users == false`).
    last_authorized_usernames: BTreeSet<String>,
    /// Two-pass elapsed-time confirmation tracker (`lowercase -> (wire_login, first_seen_at)`).
    candidate_first_seen: BTreeMap<String, (String, Instant)>,
    /// Explicit push-triggered targets (`lowercase -> wire_login`) awaiting verified revocation.
    explicit_targets: BTreeMap<String, String>,
    /// Mid-revocation retries (`lowercase -> (wire_login, first_seen_at)`) already confirmed.
    pending_revocations: BTreeMap<String, (String, Instant)>,
    /// Remembered permanent refusals (`lowercase -> reason_code`) excluded from blast-radius cap
    /// and duplicate error logging for as long as the user remains present and unauthorized.
    permanently_refused: BTreeMap<String, &'static str>,
}

impl<A, S> ForgejoRevocationReconciler<A, S>
where
    A: ForgejoAdminClient,
    S: ForgejoAccessSource,
{
    #[must_use]
    pub fn new(config: ForgejoRevocationConfig, admin: A, access_source: S) -> Self {
        Self {
            config,
            admin,
            access_source,
            acting_username_lower: None,
            last_authorized_usernames: BTreeSet::new(),
            candidate_first_seen: BTreeMap::new(),
            explicit_targets: BTreeMap::new(),
            pending_revocations: BTreeMap::new(),
            permanently_refused: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn config(&self) -> &ForgejoRevocationConfig {
        &self.config
    }

    fn is_protected_account(&self, username: &str) -> bool {
        let lower = username.trim().to_ascii_lowercase();
        self.config.protected_usernames.contains(&lower)
            || self
                .acting_username_lower
                .as_deref()
                .is_some_and(|acting| acting == lower)
    }

    fn eligibility_refusal_code(&self, account: &ForgejoUserAccount) -> Option<&'static str> {
        if self.is_protected_account(&account.login) {
            return Some("forgejo-revocation-protected-user");
        }
        if account.is_admin {
            return Some("forgejo-revocation-site-admin-refused");
        }
        if account.source_id != self.config.auth_source_id || account.login_name.trim().is_empty() {
            return Some("forgejo-revocation-auth-source-mismatch");
        }
        None
    }

    async fn ensure_acting_username(&mut self) -> Result<&str, ForgejoRevocationError> {
        if self.acting_username_lower.is_none() {
            let acting = self.admin.get_authenticated_username().await?;
            self.acting_username_lower = Some(acting.trim().to_ascii_lowercase());
        }
        self.acting_username_lower
            .as_deref()
            .ok_or(ForgejoRevocationError::SourceUnavailable {
                reason: "acting Forgejo identity unavailable",
            })
    }

    async fn resolve_managed_teams(&self) -> Result<Vec<ForgejoTeam>, ForgejoRevocationError> {
        let org_teams = self.admin.list_org_teams(&self.config.org).await?;
        let mut by_lower: BTreeMap<String, ForgejoTeam> = BTreeMap::new();
        for team in org_teams {
            by_lower.insert(team.name.trim().to_ascii_lowercase(), team);
        }

        let mut resolved = Vec::with_capacity(self.config.managed_teams.len());
        for wanted in &self.config.managed_teams {
            let key = wanted.to_ascii_lowercase();
            let Some(found) = by_lower.get(&key) else {
                return Err(ForgejoRevocationError::TeamNotFound {
                    org: self.config.org.clone(),
                    team: wanted.clone(),
                });
            };
            resolved.push(found.clone());
        }
        Ok(resolved)
    }

    /// Runs one authoritative diff + blast-radius-guarded minimum-elapsed two-pass revocation pass.
    pub async fn reconcile_once(
        &mut self,
        trigger_reason: &'static str,
    ) -> Result<RevocationPassReport, ForgejoRevocationError> {
        let pass_start = Instant::now();

        // 1. Fetch authoritative authorized identities FIRST; fail closed on outage or empty set.
        let authorized = match self.access_source.list_authorized_identities().await {
            Ok(set) => set,
            Err(err) => {
                tracing::error!(
                    event = "forgejo_revocation_source_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    org = %self.config.org,
                    trigger = %trigger_reason,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                return Err(err);
            }
        };
        if authorized.is_empty() {
            let err = ForgejoRevocationError::EmptyAuthorizedSet;
            tracing::error!(
                event = "forgejo_revocation_empty_authorized_refused",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                org = %self.config.org,
                trigger = %trigger_reason,
                error_code = err.code(),
                error_class = err.class().as_str(),
                detail = %err,
            );
            return Err(err);
        }

        // 2. Discover & protect the controller's own acting Forgejo username before any action.
        self.ensure_acting_username().await?;

        // 3. Fetch complete Forgejo account universe (`GET /admin/users`) so leavers outside all
        //    managed teams are discovered durably across restarts and leader failovers.
        let all_users = self.admin.list_all_users().await?;
        let mut users_by_lower: BTreeMap<String, ForgejoUserAccount> = BTreeMap::new();
        for user in all_users {
            let trimmed = user.login.trim();
            if trimmed.is_empty() {
                continue;
            }
            users_by_lower.insert(trimmed.to_ascii_lowercase(), user);
        }

        // 4. Resolve managed Forgejo teams (case-insensitive) and read exact current memberships.
        let managed_teams = self.resolve_managed_teams().await?;
        let mut user_teams: BTreeMap<String, (String, Vec<ForgejoTeam>)> = BTreeMap::new();
        for team in &managed_teams {
            let members = self.admin.list_team_members(team.id).await?;
            for member in members {
                let login = member.login.trim();
                if login.is_empty() {
                    continue;
                }
                let lower = login.to_ascii_lowercase();
                let entry = user_teams
                    .entry(lower)
                    .or_insert_with(|| (login.to_owned(), Vec::new()));
                entry.1.push(team.clone());
            }
        }

        // 5. Clear re-authorized accounts (matched by username OR Forgejo OIDC `login_name == sub`).
        let mut still_present_unauthorized_ineligible: BTreeSet<String> = BTreeSet::new();
        for (lower, account) in &users_by_lower {
            if authorized.matches_account(&account.login, &account.login_name) {
                self.candidate_first_seen.remove(lower);
                self.pending_revocations.remove(lower);
                self.explicit_targets.remove(lower);
                self.permanently_refused.remove(lower);
            }
        }
        for lower in &authorized.usernames {
            self.candidate_first_seen.remove(lower);
            self.pending_revocations.remove(lower);
            self.explicit_targets.remove(lower);
            self.permanently_refused.remove(lower);
        }

        // 6. Build eligible candidate set, filtering out protected/site-admin/local/foreign
        //    accounts BEFORE blast-radius cap checks and logging permanent refusals only once.
        let mut candidates: BTreeMap<String, String> = BTreeMap::new();

        // (a) Forgejo-backed universe (`GET /admin/users`): every OIDC-bound non-admin user absent
        //     from `authorized` who is still active/login-permitted OR still in a managed team.
        for (lower, account) in &users_by_lower {
            if authorized.matches_account(&account.login, &account.login_name) {
                continue;
            }
            let in_managed_team = user_teams.contains_key(lower);
            if let Some(refusal_code) = self.eligibility_refusal_code(account) {
                if in_managed_team {
                    still_present_unauthorized_ineligible.insert(lower.clone());
                    if self.permanently_refused.get(lower).copied() != Some(refusal_code) {
                        self.permanently_refused.insert(lower.clone(), refusal_code);
                        tracing::warn!(
                            event = "forgejo_revocation_ineligible_member_ignored",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            org = %self.config.org,
                            subject_hash = %pseudonymize_subject(&account.login),
                            error_code = refusal_code,
                            trigger = %trigger_reason,
                        );
                    }
                }
                continue;
            }
            if account.active
                || !account.prohibit_login
                || in_managed_team
                || self.pending_revocations.contains_key(lower)
                || self.candidate_first_seen.contains_key(lower)
                || self.explicit_targets.contains_key(lower)
                || self.last_authorized_usernames.contains(lower)
            {
                candidates.insert(lower.clone(), account.login.clone());
            }
        }

        // (b) Defensive inclusion of any managed-team member / explicit target / pending retry not
        //     already seen in `users_by_lower` (e.g. race with user creation/deletion).
        for (lower, (wire_login, _)) in &user_teams {
            if !users_by_lower.contains_key(lower)
                && !authorized.usernames.contains(lower)
                && !self.is_protected_account(lower)
                && !self.permanently_refused.contains_key(lower)
            {
                candidates
                    .entry(lower.clone())
                    .or_insert_with(|| wire_login.clone());
            }
        }
        for (lower, wire_login) in &self.explicit_targets {
            if !users_by_lower.contains_key(lower)
                && !authorized.usernames.contains(lower)
                && !self.is_protected_account(lower)
                && !self.permanently_refused.contains_key(lower)
            {
                candidates
                    .entry(lower.clone())
                    .or_insert_with(|| wire_login.clone());
            }
        }
        for (lower, (wire_login, _)) in &self.pending_revocations {
            if !users_by_lower.contains_key(lower)
                && !authorized.usernames.contains(lower)
                && !self.is_protected_account(lower)
                && !self.permanently_refused.contains_key(lower)
            {
                candidates
                    .entry(lower.clone())
                    .or_insert_with(|| wire_login.clone());
            }
        }

        // Prune stale entries from trackers.
        self.permanently_refused
            .retain(|lower, _| still_present_unauthorized_ineligible.contains(lower));
        self.candidate_first_seen
            .retain(|lower, _| candidates.contains_key(lower));

        // 7. Per-pass blast-radius cap check over ELIGIBLE candidates only (`R2 SHOULD-FIX 3`).
        if candidates.len() > self.config.max_revocations_per_pass {
            let err = ForgejoRevocationError::RevocationCapExceeded {
                candidate_count: candidates.len(),
                max_allowed: self.config.max_revocations_per_pass,
            };
            tracing::error!(
                event = "forgejo_revocation_cap_exceeded",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                org = %self.config.org,
                trigger = %trigger_reason,
                candidate_count = candidates.len(),
                max_allowed = self.config.max_revocations_per_pass,
                error_code = err.code(),
                error_class = err.class().as_str(),
            );
            return Err(err);
        }

        // 8. Elapsed-time two-pass confirmation (`R2 SHOULD-FIX 1`): require a real elapsed delay
        //    `>= config.confirmation_delay` between observation 1 and destructive pass 2.
        let now = Instant::now();
        let mut confirmed: Vec<(String, String, Instant)> = Vec::new();
        let mut awaiting_confirmation = 0usize;
        let mut next_confirmation_at: Option<Instant> = None;

        for (lower, wire_login) in &candidates {
            if let Some((pending_login, first_seen)) = self.pending_revocations.get(lower) {
                confirmed.push((lower.clone(), pending_login.clone(), *first_seen));
                continue;
            }
            if let Some((seen_login, first_seen)) = self.candidate_first_seen.get(lower) {
                if now.duration_since(*first_seen) >= self.config.confirmation_delay {
                    confirmed.push((lower.clone(), seen_login.clone(), *first_seen));
                } else {
                    awaiting_confirmation += 1;
                    let due_at = *first_seen + self.config.confirmation_delay;
                    next_confirmation_at =
                        Some(next_confirmation_at.map_or(due_at, |cur| cur.min(due_at)));
                }
            } else {
                self.candidate_first_seen
                    .insert(lower.clone(), (wire_login.clone(), now));
                awaiting_confirmation += 1;
                let due_at = now + self.config.confirmation_delay;
                next_confirmation_at =
                    Some(next_confirmation_at.map_or(due_at, |cur| cur.min(due_at)));
                tracing::info!(
                    event = "forgejo_revocation_candidate_pending_confirmation",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    org = %self.config.org,
                    subject_hash = %pseudonymize_subject(wire_login),
                    trigger = %trigger_reason,
                );
            }
        }

        let mut report = RevocationPassReport {
            authorized_count: authorized.identity_count(),
            awaiting_confirmation,
            next_confirmation_at,
            revoked_users: Vec::new(),
            failed_users: Vec::new(),
            retryable_failure: false,
            pending_retries: 0,
        };

        // 9. Execute crash/failover-safe revocation for every confirmed candidate.
        for (lower, wire_login, first_seen_at) in confirmed {
            let member_teams = user_teams
                .get(&lower)
                .map(|(_, teams)| teams.as_slice())
                .unwrap_or(&[]);
            match self
                .execute_verified_user_revocation(
                    &wire_login,
                    member_teams,
                    first_seen_at,
                    trigger_reason,
                )
                .await
            {
                Ok(user_report) => {
                    self.pending_revocations.remove(&lower);
                    self.candidate_first_seen.remove(&lower);
                    self.explicit_targets.remove(&lower);
                    report.revoked_users.push(user_report);
                }
                Err(err) => {
                    if err.is_retryable() {
                        self.pending_revocations
                            .insert(lower.clone(), (wire_login.clone(), first_seen_at));
                        report.retryable_failure = true;
                    } else {
                        self.pending_revocations.remove(&lower);
                        self.candidate_first_seen.remove(&lower);
                        self.explicit_targets.remove(&lower);
                        self.permanently_refused.insert(lower.clone(), err.code());
                    }
                    report.failed_users.push(wire_login);
                }
            }
        }

        self.last_authorized_usernames = authorized.usernames;
        report.pending_retries = self.pending_revocations.len();

        let elapsed_ms = u64::try_from(pass_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if pass_start.elapsed() > MAX_REVOCATION_SLA {
            tracing::warn!(
                event = "forgejo_revocation_sla_exceeded",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                org = %self.config.org,
                trigger = %trigger_reason,
                elapsed_ms = elapsed_ms,
                sla_ms = u64::try_from(MAX_REVOCATION_SLA.as_millis()).unwrap_or(10_000),
            );
        }
        tracing::info!(
            event = "forgejo_revocation_pass_complete",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            org = %self.config.org,
            trigger = %trigger_reason,
            authorized_count = report.authorized_count,
            awaiting_confirmation = report.awaiting_confirmation,
            revoked_count = report.revoked_users.len(),
            failed_count = report.failed_users.len(),
            pending_retries = report.pending_retries,
            elapsed_ms = elapsed_ms,
        );

        Ok(report)
    }

    /// Executes crash/failover-safe revocation for a single confirmed leaver:
    /// 1. Fresh `GET /users/{u}` identity-binding & site-admin guard (`source_id == auth_source_id`,
    ///    non-empty `login_name`, `!is_admin`, not protected/acting user),
    /// 2. `GET/DELETE /admin/users/{u}/tokens[/{id}]` PAT revocation FIRST,
    /// 3. `GET /users/{u}/keys` + `DELETE /admin/users/{u}/keys/{id}` SSH key revocation SECOND,
    /// 4. `PATCH /admin/users/{u}` suspend (`{"active":false,"prohibit_login":true}`) THIRD —
    ///    **only when steps 2 & 3 succeeded with `0` failures** (keeping `active: true` as durable
    ///    crash-recovery marker for non-team users until every PAT and SSH key is deleted!),
    /// 5. `DELETE /teams/{id}/members/{u}` **LAST** — only for teams the user actually belongs to,
    ///    and **only when steps 2–4 ALL succeeded with `0` failures**.
    async fn execute_verified_user_revocation(
        &self,
        username: &str,
        member_teams: &[ForgejoTeam],
        first_seen_at: Instant,
        reason: &'static str,
    ) -> Result<UserRevocationReport, ForgejoRevocationError> {
        let trimmed = username.trim();
        validate_forgejo_identifier(trimmed, "username")?;
        let subject_hash = pseudonymize_subject(trimmed);

        if self.is_protected_account(trimmed) {
            tracing::warn!(
                event = "forgejo_revocation_protected_refused",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                org = %self.config.org,
                subject_hash = %subject_hash,
                reason = %reason,
            );
            return Err(ForgejoRevocationError::ProtectedUserRefused { subject_hash });
        }

        // Step 1: Fresh GET /users/{u} verification right before any destructive mutation.
        let Some(account) = self.admin.get_user(trimmed).await? else {
            return Ok(UserRevocationReport {
                username: trimmed.to_owned(),
                subject_hash,
                teams_removed: Vec::new(),
                pats_revoked: 0,
                ssh_keys_revoked: 0,
                user_suspended: false,
            });
        };

        if self.is_protected_account(&account.login) {
            return Err(ForgejoRevocationError::ProtectedUserRefused { subject_hash });
        }
        if account.is_admin {
            return Err(ForgejoRevocationError::SiteAdminRefused { subject_hash });
        }
        if account.source_id != self.config.auth_source_id || account.login_name.trim().is_empty() {
            return Err(ForgejoRevocationError::AuthSourceMismatch {
                subject_hash,
                expected_source_id: self.config.auth_source_id,
                observed_source_id: account.source_id,
            });
        }

        let wire_login = account.login.as_str();
        let mut failed_steps = 0usize;
        let mut retryable_failures = 0usize;
        let mut pats_revoked = 0usize;
        let mut ssh_keys_revoked = 0usize;
        let mut user_suspended = false;
        let mut teams_removed = Vec::new();

        // Step 2: Revoke all personal access tokens FIRST (never deserialize or log token material).
        match self.admin.list_user_pats(wire_login).await {
            Ok(pats) => {
                for pat in pats {
                    match self.admin.revoke_user_pat(wire_login, pat.id).await {
                        Ok(true) => pats_revoked += 1,
                        Ok(false) => {}
                        Err(err) => {
                            failed_steps += 1;
                            if err.is_retryable() {
                                retryable_failures += 1;
                            }
                            tracing::error!(
                                event = "forgejo_pat_revoke_failed",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                org = %self.config.org,
                                subject_hash = %subject_hash,
                                pat_id = pat.id,
                                error_code = err.code(),
                                error_class = err.class().as_str(),
                            );
                        }
                    }
                }
            }
            Err(err) => {
                failed_steps += 1;
                if err.is_retryable() {
                    retryable_failures += 1;
                }
                tracing::error!(
                    event = "forgejo_pat_list_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    org = %self.config.org,
                    subject_hash = %subject_hash,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                );
            }
        }

        // Step 3: Revoke all SSH public keys SECOND (never deserialize or log key material).
        match self.admin.list_user_ssh_keys(wire_login).await {
            Ok(keys) => {
                for key in keys {
                    match self.admin.revoke_user_ssh_key(wire_login, key.id).await {
                        Ok(true) => ssh_keys_revoked += 1,
                        Ok(false) => {}
                        Err(err) => {
                            failed_steps += 1;
                            if err.is_retryable() {
                                retryable_failures += 1;
                            }
                            tracing::error!(
                                event = "forgejo_ssh_key_revoke_failed",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                org = %self.config.org,
                                subject_hash = %subject_hash,
                                ssh_key_id = key.id,
                                error_code = err.code(),
                                error_class = err.class().as_str(),
                            );
                        }
                    }
                }
            }
            Err(err) => {
                failed_steps += 1;
                if err.is_retryable() {
                    retryable_failures += 1;
                }
                tracing::error!(
                    event = "forgejo_ssh_key_list_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    org = %self.config.org,
                    subject_hash = %subject_hash,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                );
            }
        }

        // Step 4: Suspend account THIRD — ONLY when PAT and SSH key revocations all succeeded so
        // `active == true` stays durable in Forgejo across leader crashes/failovers for users
        // outside every managed team.
        if failed_steps == 0
            && self.config.suspend_revoked_users
            && (account.active || !account.prohibit_login)
        {
            match self.admin.suspend_user(wire_login).await {
                Ok(changed) => user_suspended = changed,
                Err(err) => {
                    failed_steps += 1;
                    if err.is_retryable() {
                        retryable_failures += 1;
                    }
                    tracing::error!(
                        event = "forgejo_user_suspend_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        org = %self.config.org,
                        subject_hash = %subject_hash,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                    );
                }
            }
        }

        // Step 5: Remove ONLY teams the user actually belongs to LAST, and ONLY when PATs, SSH
        // keys, and suspension all succeeded with zero failures.
        if failed_steps == 0 {
            for team in member_teams {
                match self.admin.remove_team_member(team.id, wire_login).await {
                    Ok(true) => teams_removed.push(team.name.clone()),
                    Ok(false) => {}
                    Err(err) => {
                        failed_steps += 1;
                        if err.is_retryable() {
                            retryable_failures += 1;
                        }
                        tracing::error!(
                            event = "forgejo_team_member_remove_failed",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            org = %self.config.org,
                            team = %team.name,
                            subject_hash = %subject_hash,
                            error_code = err.code(),
                            error_class = err.class().as_str(),
                        );
                    }
                }
            }
        }

        let detection_to_revocation = first_seen_at.elapsed();
        let elapsed_ms = u64::try_from(detection_to_revocation.as_millis()).unwrap_or(u64::MAX);
        if failed_steps > 0 {
            let retryable = retryable_failures > 0;
            tracing::error!(
                event = "forgejo_leaver_revocation_incomplete",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                org = %self.config.org,
                subject_hash = %subject_hash,
                reason = %reason,
                teams_removed_count = teams_removed.len(),
                pats_revoked = pats_revoked,
                ssh_keys_revoked = ssh_keys_revoked,
                user_suspended = user_suspended,
                failed_steps = failed_steps,
                retryable = retryable,
                elapsed_ms = elapsed_ms,
            );
            return Err(ForgejoRevocationError::PartialRevocation {
                subject_hash,
                failed_steps,
                retryable,
            });
        }

        if detection_to_revocation > MAX_REVOCATION_SLA {
            tracing::warn!(
                event = "forgejo_revocation_sla_exceeded",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                org = %self.config.org,
                subject_hash = %subject_hash,
                elapsed_ms = elapsed_ms,
                sla_ms = u64::try_from(MAX_REVOCATION_SLA.as_millis()).unwrap_or(10_000),
            );
        }

        teams_removed.sort();
        tracing::info!(
            event = "forgejo_leaver_revoked",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            org = %self.config.org,
            subject_hash = %subject_hash,
            reason = %reason,
            teams_removed_count = teams_removed.len(),
            pats_revoked = pats_revoked,
            ssh_keys_revoked = ssh_keys_revoked,
            user_suspended = user_suspended,
            elapsed_ms = elapsed_ms,
        );
        Ok(UserRevocationReport {
            username: wire_login.to_owned(),
            subject_hash,
            teams_removed,
            pats_revoked,
            ssh_keys_revoked,
            user_suspended,
        })
    }

    /// Runs the active push + bounded periodic diff reconciliation loop until `cancel_rx` signals
    /// `true`. Coalesces queued push triggers, enforces real elapsed `confirmation_delay`, and
    /// fast-retries ONLY retryable failures.
    pub async fn run_until_cancelled(
        &mut self,
        mut trigger_rx: mpsc::Receiver<ForgejoRevocationTrigger>,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        if *cancel_rx.borrow() {
            return;
        }

        let mut retry_backoff = self.config.initial_retry_backoff;
        let mut next_fast_wake: Option<(tokio::time::Instant, &'static str)> = None;

        // Initial pass upon leadership acquisition.
        let initial_outcome = self.reconcile_once("startup").await;
        self.apply_pass_outcome(initial_outcome, &mut retry_backoff, &mut next_fast_wake);

        let mut periodic = tokio::time::interval(self.config.reconcile_interval);
        periodic.set_missed_tick_behavior(MissedTickBehavior::Skip);
        periodic.tick().await;

        let mut triggers_closed = false;

        loop {
            if *cancel_rx.borrow() {
                break;
            }

            enum Wake {
                Cancel,
                Trigger(ForgejoRevocationTrigger),
                TriggersClosed,
                Scheduled(&'static str),
                Periodic,
            }

            let wake = tokio::select! {
                biased;
                res = cancel_rx.changed() => {
                    if res.is_err() || *cancel_rx.borrow() {
                        Wake::Cancel
                    } else {
                        continue;
                    }
                }
                maybe_trigger = trigger_rx.recv(), if !triggers_closed => {
                    match maybe_trigger {
                        Some(trigger) => Wake::Trigger(trigger),
                        None => Wake::TriggersClosed,
                    }
                }
                reason = async {
                    if let Some((deadline, reason)) = next_fast_wake {
                        tokio::time::sleep_until(deadline).await;
                        reason
                    } else {
                        std::future::pending::<&'static str>().await
                    }
                } => Wake::Scheduled(reason),
                _ = periodic.tick() => Wake::Periodic,
            };

            let pass_reason = match wake {
                Wake::Cancel => break,
                Wake::TriggersClosed => {
                    triggers_closed = true;
                    continue;
                }
                Wake::Trigger(first) => {
                    let mut reason = self.record_trigger(first);
                    // Coalesce burst triggers into a single pass.
                    while let Ok(extra) = trigger_rx.try_recv() {
                        reason = self.record_trigger(extra);
                    }
                    reason
                }
                Wake::Scheduled(reason) => {
                    next_fast_wake = None;
                    reason
                }
                Wake::Periodic => "periodic",
            };

            let pass_outcome = self.reconcile_once(pass_reason).await;
            self.apply_pass_outcome(pass_outcome, &mut retry_backoff, &mut next_fast_wake);
        }
    }

    fn record_trigger(&mut self, trigger: ForgejoRevocationTrigger) -> &'static str {
        match trigger {
            ForgejoRevocationTrigger::RevokeUser { username, reason } => {
                let trimmed = username.trim();
                if validate_forgejo_identifier(trimmed, "username").is_ok() {
                    self.explicit_targets
                        .insert(trimmed.to_ascii_lowercase(), trimmed.to_owned());
                }
                reason
            }
            ForgejoRevocationTrigger::ReconcileNow { reason } => reason,
        }
    }

    fn apply_pass_outcome(
        &self,
        outcome: Result<RevocationPassReport, ForgejoRevocationError>,
        retry_backoff: &mut Duration,
        next_fast_wake: &mut Option<(tokio::time::Instant, &'static str)>,
    ) {
        match outcome {
            Ok(report) => {
                if report.retryable_failure {
                    *next_fast_wake = Some((tokio::time::Instant::now() + *retry_backoff, "retry"));
                    *retry_backoff = (*retry_backoff * 2).min(self.config.max_retry_backoff);
                } else if let Some(due_std) = report.next_confirmation_at {
                    let remaining = due_std.saturating_duration_since(Instant::now());
                    *next_fast_wake = Some((tokio::time::Instant::now() + remaining, "confirm"));
                    *retry_backoff = self.config.initial_retry_backoff;
                } else {
                    *next_fast_wake = None;
                    *retry_backoff = self.config.initial_retry_backoff;
                }
            }
            Err(err) if err.is_retryable() => {
                *next_fast_wake = Some((tokio::time::Instant::now() + *retry_backoff, "retry"));
                *retry_backoff = (*retry_backoff * 2).min(self.config.max_retry_backoff);
            }
            Err(_) => {
                *next_fast_wake = None;
                *retry_backoff = self.config.initial_retry_backoff;
            }
        }
    }
}

/// Read-only Keycloak Admin API [`ForgejoAccessSource`] enumerating active (`enabled == true`)
/// members of a configured Keycloak realm group (e.g. `/forgejo`), returning both valid lowercase
/// usernames and Keycloak user UUIDs (`id`, matching Forgejo OIDC `login_name`) while skipping
/// non-Forgejo-slug usernames without failing the source.
pub struct KeycloakGroupAccessSource {
    admin_url: ParsedHttpUrl,
    tls_config: Option<Arc<ClientConfig>>,
    group_path: String,
    request_timeout: Duration,
    token_provider: OidcClientAssertionTokenProvider,
}

#[derive(Deserialize)]
struct KeycloakGroupSummary {
    id: String,
    #[serde(default)]
    path: String,
}

#[derive(Deserialize)]
struct KeycloakGroupMember {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
}

impl KeycloakGroupAccessSource {
    /// Constructs a Keycloak Admin API group-membership reader.
    pub fn new(
        admin_url: &str,
        token_endpoint: &str,
        controller_client_id: impl Into<String>,
        sa_token_path: PathBuf,
        ca_bundle_path: Option<PathBuf>,
        group_path: impl Into<String>,
        allow_loopback_http: bool,
    ) -> Result<Self, ForgejoRevocationError> {
        let parsed_admin = ParsedHttpUrl::parse(admin_url, "identityAdminUrl", allow_loopback_http)
            .map_err(|_| ForgejoRevocationError::InvalidConfig {
                field: "identityAdminUrl",
                reason: "must be a valid https:// Keycloak realm Admin API URL",
            })?;
        let group_path = normalize_group_path(group_path.into())?;
        let tls_config = load_optional_tls_config(
            &parsed_admin,
            ca_bundle_path.clone(),
            "identityCaBundlePath",
        )?;
        let token_provider = OidcClientAssertionTokenProvider::new_keycloak_admin(
            token_endpoint,
            controller_client_id,
            sa_token_path,
            ca_bundle_path,
            allow_loopback_http,
        )
        .map_err(|_| ForgejoRevocationError::InvalidConfig {
            field: "identityTokenEndpoint",
            reason: "invalid Keycloak RFC 7523 token endpoint or CA bundle configuration",
        })?
        .with_timeout(DEFAULT_REVOCATION_HTTP_TIMEOUT);

        Ok(Self {
            admin_url: parsed_admin,
            tls_config,
            group_path,
            request_timeout: DEFAULT_REVOCATION_HTTP_TIMEOUT,
            token_provider,
        })
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        relative_path: &str,
        endpoint: &'static str,
    ) -> Result<T, ForgejoRevocationError> {
        let token = self
            .token_provider
            .fetch_bearer_token()
            .await
            .map_err(|_| ForgejoRevocationError::SourceUnavailable {
                reason: "failed to acquire Keycloak kc-admin-api bearer token",
            })?;
        let auth_value = format!("Bearer {}", token.expose());
        let headers = [
            ("Authorization", auth_value.as_str()),
            ("Accept", "application/json"),
        ];
        let full_path = join_base_path(&self.admin_url.base_path, relative_path);
        let host = self.admin_url.host_header();
        let raw_req =
            build_http1_request("GET", &full_path, &host, &headers, None).map_err(|_| {
                ForgejoRevocationError::SourceUnavailable {
                    reason: "failed to build Keycloak Admin API request",
                }
            })?;
        let (status, body) = send_http1(
            &self.admin_url,
            self.tls_config.as_ref(),
            &raw_req,
            self.request_timeout,
            endpoint,
        )
        .await
        .map_err(|_| ForgejoRevocationError::SourceUnavailable {
            reason: "Keycloak Admin API request failed or timed out",
        })?;

        match status {
            200 => serde_json::from_slice(&body).map_err(|_| {
                ForgejoRevocationError::SourceUnavailable {
                    reason: "Keycloak Admin API returned malformed JSON",
                }
            }),
            401 | 403 => Err(ForgejoRevocationError::SourceUnavailable {
                reason: "Keycloak Admin API rejected kc-admin-api token",
            }),
            404 => Err(ForgejoRevocationError::SourceUnavailable {
                reason: "configured Keycloak Forgejo access group not found",
            }),
            _ => Err(ForgejoRevocationError::SourceUnavailable {
                reason: "Keycloak Admin API returned non-200 status",
            }),
        }
    }
}

impl ForgejoAccessSource for KeycloakGroupAccessSource {
    async fn list_authorized_identities(
        &self,
    ) -> Result<AuthorizedForgejoSet, ForgejoRevocationError> {
        let encoded_path: String = self
            .group_path
            .trim_start_matches('/')
            .split('/')
            .map(percent_encode_path_segment)
            .collect::<Vec<_>>()
            .join("/");
        let group: KeycloakGroupSummary = self
            .get_json(
                &format!("/group-by-path/{encoded_path}"),
                "keycloak.group_by_path",
            )
            .await?;
        if group.id.trim().is_empty() || group.id.bytes().any(|b| b.is_ascii_control() || b == b'/')
        {
            return Err(ForgejoRevocationError::SourceUnavailable {
                reason: "Keycloak returned invalid group id",
            });
        }
        if !group.path.is_empty() && group.path != self.group_path {
            return Err(ForgejoRevocationError::SourceUnavailable {
                reason: "Keycloak group-by-path returned mismatched group path",
            });
        }

        let enc_id = percent_encode_path_segment(group.id.trim());
        let mut authorized = AuthorizedForgejoSet::default();
        let mut first = 0usize;
        for page in 1..=(KEYCLOAK_GROUP_MAX_PAGES + 1) {
            let members: Vec<KeycloakGroupMember> = self
                .get_json(
                    &format!(
                        "/groups/{enc_id}/members?first={first}&max={KEYCLOAK_GROUP_PAGE_SIZE}&briefRepresentation=true"
                    ),
                    "keycloak.group_members",
                )
                .await?;
            if members.is_empty() {
                return Ok(authorized);
            }
            if page > KEYCLOAK_GROUP_MAX_PAGES {
                return Err(ForgejoRevocationError::SourceUnavailable {
                    reason: "Keycloak group member list exceeded pagination ceiling",
                });
            }
            first = first.saturating_add(members.len());
            for member in members {
                if !member.enabled {
                    continue;
                }
                if let Some(sub) = member.id {
                    let sub_trimmed = sub.trim();
                    if !sub_trimmed.is_empty()
                        && sub_trimmed.len() <= 256
                        && !sub_trimmed.bytes().any(|b| b.is_ascii_control())
                    {
                        authorized.oidc_subs.insert(sub_trimmed.to_owned());
                    }
                }
                if let Some(username) = member.username {
                    let trimmed = username.trim();
                    if !trimmed.is_empty() {
                        if validate_forgejo_identifier(trimmed, "keycloakMemberUsername").is_ok() {
                            authorized.usernames.insert(trimmed.to_ascii_lowercase());
                        } else {
                            // Do not fail the entire group when a member uses a non-Forgejo-slug
                            // username (e.g. email-style); their OIDC `id` remains in `oidc_subs`.
                            tracing::warn!(
                                event = "keycloak_member_username_unmappable",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                subject_hash = %pseudonymize_subject(trimmed),
                            );
                        }
                    }
                }
            }
        }
        Err(ForgejoRevocationError::SourceUnavailable {
            reason: "Keycloak group member list exceeded pagination ceiling",
        })
    }
}

/// Authoritative [`ForgejoAccessSource`] reading `declarations.authority.accounts[].forge` from
/// `kernel/enterprise.generated.yaml` on `declaration_branch` of `git.declarationRepo` using
/// `StrictYamlLimits::KERNEL_GENERATED` (`<= 4 MiB`, `SPEC.md` §7.2).
pub struct DeclarationAuthorityAccessSource<G: GitAdapter> {
    git: G,
    branch: String,
}

impl<G: GitAdapter> DeclarationAuthorityAccessSource<G> {
    pub fn new(git: G, branch: impl Into<String>) -> Result<Self, ForgejoRevocationError> {
        let branch = branch.into().trim().to_owned();
        if branch.is_empty()
            || branch.len() > 128
            || branch.contains("..")
            || branch.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err(ForgejoRevocationError::InvalidConfig {
                field: "declarationBranch",
                reason: "must be a valid non-empty Git branch name",
            });
        }
        Ok(Self { git, branch })
    }
}

impl<G: GitAdapter> ForgejoAccessSource for DeclarationAuthorityAccessSource<G> {
    async fn list_authorized_identities(
        &self,
    ) -> Result<AuthorizedForgejoSet, ForgejoRevocationError> {
        let raw_yaml = self
            .git
            .fetch_branch_file(&self.branch, KERNEL_GENERATED_REPO_PATH)
            .await
            .map_err(|_| ForgejoRevocationError::SourceUnavailable {
                reason: "failed to read kernel/enterprise.generated.yaml from declaration repository",
            })?
            .ok_or(ForgejoRevocationError::SourceUnavailable {
                reason: "kernel/enterprise.generated.yaml not found on declaration branch",
            })?;
        let logins = parse_authorized_forge_logins_from_generated_yaml(&raw_yaml)?;
        Ok(AuthorizedForgejoSet::from_usernames(logins))
    }
}

/// Extracts every non-empty `declarations.authority.accounts[].forge` login from
/// `kernel/enterprise.generated.yaml` using [`StrictYamlLimits::KERNEL_GENERATED`].
pub fn parse_authorized_forge_logins_from_generated_yaml(
    raw_yaml: &str,
) -> Result<BTreeSet<String>, ForgejoRevocationError> {
    let (value, _spans) =
        parse_strict_yaml_with_spans_and_limits(raw_yaml, StrictYamlLimits::KERNEL_GENERATED)
            .map_err(|_| ForgejoRevocationError::SourceUnavailable {
                reason: "kernel/enterprise.generated.yaml failed strict YAML parsing",
            })?;
    let accounts = value
        .get("declarations")
        .and_then(|d| d.get("authority"))
        .and_then(|a| a.get("accounts"))
        .and_then(Value::as_array)
        .ok_or(ForgejoRevocationError::SourceUnavailable {
            reason: "declarations.authority.accounts array missing from enterprise.generated.yaml",
        })?;

    let mut logins = BTreeSet::new();
    for account in accounts {
        let Some(obj) = account.as_object() else {
            return Err(ForgejoRevocationError::SourceUnavailable {
                reason: "malformed account object in declarations.authority.accounts",
            });
        };
        if let Some(forge_val) = obj.get("forge") {
            if forge_val.is_null() {
                continue;
            }
            let Some(login) = forge_val.as_str() else {
                return Err(ForgejoRevocationError::SourceUnavailable {
                    reason: "non-string forge field in declarations.authority.accounts",
                });
            };
            let trimmed = login.trim();
            if trimmed.is_empty() {
                continue;
            }
            validate_forgejo_identifier(trimmed, "declarations.authority.accounts[].forge")?;
            logins.insert(trimmed.to_owned());
        }
    }
    Ok(logins)
}

/// Authoritative source mode for [`ForgejoRevocationRuntimeConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgejoRevocationSourceConfig {
    KeycloakGroup {
        admin_url: String,
        token_endpoint: String,
        controller_client_id: String,
        sa_token_path: PathBuf,
        ca_bundle_path: Option<PathBuf>,
        group_path: String,
    },
    DeclarationAuthority {
        declaration_repo: String,
        branch: String,
        status_context: String,
        /// Least-privilege read-only Git credential for `git.declarationRepo` (separate from the
        /// site-admin revocation credential).
        git_auth: ForgejoRevocationAuthConfig,
    },
}

/// Dedicated authentication mode for Forgejo admin API calls (`U24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgejoRevocationAuthConfig {
    OidcClientAssertion {
        token_endpoint: String,
        client_id: String,
        scope: Option<String>,
        sa_token_path: PathBuf,
        ca_bundle_path: Option<PathBuf>,
    },
    TokenFile(PathBuf),
}

/// Runtime configuration parsed from controller env vars (`SPEC.md` §7.2).
///
/// Dormant (`Ok(None)`) when all `WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_*` variables are unset;
/// fails closed on any partial or invalid configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgejoRevocationRuntimeConfig {
    pub git_api_url: String,
    pub git_ca_bundle_path: Option<PathBuf>,
    pub admin_auth: ForgejoRevocationAuthConfig,
    pub reconciler: ForgejoRevocationConfig,
    pub source: ForgejoRevocationSourceConfig,
    pub allow_loopback_http: bool,
}

impl ForgejoRevocationRuntimeConfig {
    /// Parses optional Forgejo revocation configuration from environment variables.
    pub fn from_env<F>(env_lookup: F) -> Result<Option<Self>, ForgejoRevocationError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |k: &str| {
            env_lookup(k)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };

        let enabled_raw = get(ENV_REVOCATION_ENABLED);
        let org_raw = get(ENV_REVOCATION_ORG);
        let teams_raw = get(ENV_REVOCATION_MANAGED_TEAMS);
        let auth_source_id_raw = get(ENV_REVOCATION_AUTH_SOURCE_ID);
        let protected_raw = get(ENV_REVOCATION_PROTECTED_USERS);
        let interval_raw = get(ENV_REVOCATION_INTERVAL_SECS);
        let confirm_ms_raw = get(ENV_REVOCATION_CONFIRMATION_DELAY_MS);
        let max_per_pass_raw = get(ENV_REVOCATION_MAX_PER_PASS);
        let suspend_raw = get(ENV_REVOCATION_SUSPEND_USERS);
        let source_raw = get(ENV_REVOCATION_SOURCE);
        let kc_group_raw = get(ENV_REVOCATION_KEYCLOAK_GROUP_PATH);
        let decl_branch_raw = get(ENV_REVOCATION_DECLARATION_BRANCH);
        let rev_oidc_scope_raw = get(ENV_REVOCATION_OIDC_SCOPE);
        let rev_oidc_endpoint_raw = get(ENV_REVOCATION_OIDC_TOKEN_ENDPOINT);
        let rev_token_file_raw = get(ENV_REVOCATION_TOKEN_FILE);

        let any_set = enabled_raw.is_some()
            || org_raw.is_some()
            || teams_raw.is_some()
            || auth_source_id_raw.is_some()
            || protected_raw.is_some()
            || interval_raw.is_some()
            || confirm_ms_raw.is_some()
            || max_per_pass_raw.is_some()
            || suspend_raw.is_some()
            || source_raw.is_some()
            || kc_group_raw.is_some()
            || decl_branch_raw.is_some()
            || rev_oidc_scope_raw.is_some()
            || rev_oidc_endpoint_raw.is_some()
            || rev_token_file_raw.is_some();

        if !any_set {
            return Ok(None);
        }

        if let Some(ref flag) = enabled_raw {
            match flag.to_ascii_lowercase().as_str() {
                "false" | "0" => {
                    let extras = org_raw.is_some()
                        || teams_raw.is_some()
                        || auth_source_id_raw.is_some()
                        || kc_group_raw.is_some()
                        || rev_oidc_scope_raw.is_some()
                        || rev_token_file_raw.is_some();
                    if extras {
                        return Err(ForgejoRevocationError::InvalidConfig {
                            field: ENV_REVOCATION_ENABLED,
                            reason: "revocation variables are set while ENABLED=false",
                        });
                    }
                    return Ok(None);
                }
                "true" | "1" => {}
                _ => {
                    return Err(ForgejoRevocationError::InvalidConfig {
                        field: ENV_REVOCATION_ENABLED,
                        reason: "must be `true` or `false`",
                    });
                }
            }
        }

        let git_api_url = get("WORKSPACE_CONTROLLER_GIT_API_URL").ok_or(
            ForgejoRevocationError::InvalidConfig {
                field: "WORKSPACE_CONTROLLER_GIT_API_URL",
                reason: "required when Forgejo revocation reconciler is enabled",
            },
        )?;
        let git_ca_bundle_path = get("WORKSPACE_CONTROLLER_GIT_CA_BUNDLE_FILE").map(PathBuf::from);
        let oidc_ca_bundle_path = get("WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE")
            .or_else(|| get("WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE"))
            .map(PathBuf::from);

        let org = org_raw.ok_or(ForgejoRevocationError::InvalidConfig {
            field: ENV_REVOCATION_ORG,
            reason: "required when Forgejo revocation reconciler is enabled",
        })?;
        let managed_teams: Vec<String> = teams_raw
            .ok_or(ForgejoRevocationError::InvalidConfig {
                field: ENV_REVOCATION_MANAGED_TEAMS,
                reason: "comma-separated managed Forgejo team list is required",
            })?
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        let auth_source_id: u64 = auth_source_id_raw
            .ok_or(ForgejoRevocationError::InvalidConfig {
                field: ENV_REVOCATION_AUTH_SOURCE_ID,
                reason: "mandatory external OIDC Forgejo auth source_id (>= 1) is required",
            })?
            .parse::<u64>()
            .map_err(|_| ForgejoRevocationError::InvalidConfig {
                field: ENV_REVOCATION_AUTH_SOURCE_ID,
                reason: "must be a positive integer (>= 1)",
            })?;

        let mut reconciler = ForgejoRevocationConfig::new(org, managed_teams, auth_source_id)?;
        if let Some(prot) = protected_raw {
            let users: Vec<String> = prot
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            reconciler = reconciler.with_protected_usernames(users)?;
        }
        if let Some(interval_str) = interval_raw {
            let secs =
                interval_str
                    .parse::<u64>()
                    .map_err(|_| ForgejoRevocationError::InvalidConfig {
                        field: ENV_REVOCATION_INTERVAL_SECS,
                        reason: "must be an integer number of seconds in 1..=8",
                    })?;
            reconciler = reconciler.with_reconcile_interval(Duration::from_secs(secs))?;
        }
        if let Some(confirm_str) = confirm_ms_raw {
            let ms =
                confirm_str
                    .parse::<u64>()
                    .map_err(|_| ForgejoRevocationError::InvalidConfig {
                        field: ENV_REVOCATION_CONFIRMATION_DELAY_MS,
                        reason: "must be an integer number of milliseconds in 50..=2000",
                    })?;
            reconciler = reconciler.with_confirmation_delay(Duration::from_millis(ms))?;
        }
        if let Some(cap_str) = max_per_pass_raw {
            let cap =
                cap_str
                    .parse::<usize>()
                    .map_err(|_| ForgejoRevocationError::InvalidConfig {
                        field: ENV_REVOCATION_MAX_PER_PASS,
                        reason: "must be an integer in 1..=50",
                    })?;
            reconciler = reconciler.with_max_revocations_per_pass(cap)?;
        }
        if let Some(suspend_str) = suspend_raw {
            let suspend = match suspend_str.to_ascii_lowercase().as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(ForgejoRevocationError::InvalidConfig {
                        field: ENV_REVOCATION_SUSPEND_USERS,
                        reason: "must be `true` or `false`",
                    });
                }
            };
            reconciler = reconciler.with_suspend_revoked_users(suspend);
        }

        // Dedicated Forgejo admin credential: NEVER reuse Gate token/scope!
        let gate_token_file = get("WORKSPACE_CONTROLLER_GIT_TOKEN_FILE");
        let gate_oidc_scope = get("WORKSPACE_CONTROLLER_OIDC_SCOPE");
        let admin_auth = match (
            rev_token_file_raw,
            rev_oidc_scope_raw,
            rev_oidc_endpoint_raw,
        ) {
            (Some(token_file), None, None) => {
                if gate_token_file.as_deref() == Some(token_file.as_str()) {
                    return Err(ForgejoRevocationError::InvalidConfig {
                        field: ENV_REVOCATION_TOKEN_FILE,
                        reason: "must be dedicated and distinct from WORKSPACE_CONTROLLER_GIT_TOKEN_FILE",
                    });
                }
                ForgejoRevocationAuthConfig::TokenFile(PathBuf::from(token_file))
            }
            (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
                return Err(ForgejoRevocationError::InvalidConfig {
                    field: ENV_REVOCATION_TOKEN_FILE,
                    reason: "mutually exclusive with REVOCATION_OIDC_SCOPE and REVOCATION_OIDC_TOKEN_ENDPOINT",
                });
            }
            (None, Some(scope), endpoint_opt) => {
                validate_forgejo_oidc_scope(&scope, ENV_REVOCATION_OIDC_SCOPE)?;
                if gate_oidc_scope
                    .as_deref()
                    .is_some_and(|g| g.trim() == scope.as_str())
                {
                    return Err(ForgejoRevocationError::InvalidConfig {
                        field: ENV_REVOCATION_OIDC_SCOPE,
                        reason: "must be a dedicated admin scope distinct from WORKSPACE_CONTROLLER_OIDC_SCOPE",
                    });
                }
                let token_endpoint = endpoint_opt
                    .or_else(|| get("WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT"))
                    .or_else(|| {
                        get("WORKSPACE_CONTROLLER_IDENTITY_ISSUER").map(|iss| {
                            format!("{}/protocol/openid-connect/token", iss.trim_end_matches('/'))
                        })
                    })
                    .ok_or(ForgejoRevocationError::InvalidConfig {
                        field: ENV_REVOCATION_OIDC_TOKEN_ENDPOINT,
                        reason: "required (or WORKSPACE_CONTROLLER_IDENTITY_ISSUER) for OIDC revocation auth",
                    })?;
                let client_id = get("WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID").ok_or(
                    ForgejoRevocationError::InvalidConfig {
                        field: "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID",
                        reason: "required for OIDC revocation auth",
                    },
                )?;
                let sa_token_path = get("WORKSPACE_CONTROLLER_SA_TOKEN_FILE")
                    .map(PathBuf::from)
                    .ok_or(ForgejoRevocationError::InvalidConfig {
                        field: "WORKSPACE_CONTROLLER_SA_TOKEN_FILE",
                        reason: "required for OIDC revocation auth",
                    })?;
                ForgejoRevocationAuthConfig::OidcClientAssertion {
                    token_endpoint,
                    client_id,
                    scope: Some(scope),
                    sa_token_path,
                    ca_bundle_path: oidc_ca_bundle_path.clone(),
                }
            }
            (None, None, _) => {
                return Err(ForgejoRevocationError::InvalidConfig {
                    field: ENV_REVOCATION_OIDC_SCOPE,
                    reason: "requires dedicated REVOCATION_OIDC_SCOPE or REVOCATION_TOKEN_FILE (never reuses Gate credentials)",
                });
            }
        };

        let source_mode = source_raw.as_deref().unwrap_or("keycloak-group");
        let source = match source_mode {
            "keycloak-group" => {
                let admin_url = get("WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL").ok_or(
                    ForgejoRevocationError::InvalidConfig {
                        field: "WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL",
                        reason: "required for keycloak-group revocation source",
                    },
                )?;
                let token_endpoint = get("WORKSPACE_CONTROLLER_IDENTITY_TOKEN_ENDPOINT")
                    .or_else(|| get("WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT"))
                    .or_else(|| {
                        get("WORKSPACE_CONTROLLER_IDENTITY_ISSUER").map(|iss| {
                            format!(
                                "{}/protocol/openid-connect/token",
                                iss.trim_end_matches('/')
                            )
                        })
                    })
                    .ok_or(ForgejoRevocationError::InvalidConfig {
                        field: "WORKSPACE_CONTROLLER_IDENTITY_TOKEN_ENDPOINT",
                        reason: "required for keycloak-group revocation source",
                    })?;
                let controller_client_id = get("WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID").ok_or(
                    ForgejoRevocationError::InvalidConfig {
                        field: "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID",
                        reason: "required for keycloak-group revocation source",
                    },
                )?;
                let sa_token_path = get("WORKSPACE_CONTROLLER_SA_TOKEN_FILE")
                    .map(PathBuf::from)
                    .ok_or(ForgejoRevocationError::InvalidConfig {
                        field: "WORKSPACE_CONTROLLER_SA_TOKEN_FILE",
                        reason: "required for keycloak-group revocation source",
                    })?;
                let group_path = normalize_group_path(kc_group_raw.ok_or(
                    ForgejoRevocationError::InvalidConfig {
                        field: ENV_REVOCATION_KEYCLOAK_GROUP_PATH,
                        reason: "required when revocation source is keycloak-group",
                    },
                )?)?;
                ForgejoRevocationSourceConfig::KeycloakGroup {
                    admin_url,
                    token_endpoint,
                    controller_client_id,
                    sa_token_path,
                    ca_bundle_path: oidc_ca_bundle_path,
                    group_path,
                }
            }
            "declaration-authority" => {
                let declaration_repo = get("WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO").ok_or(
                    ForgejoRevocationError::InvalidConfig {
                        field: "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO",
                        reason: "required for declaration-authority revocation source",
                    },
                )?;
                let branch =
                    decl_branch_raw.unwrap_or_else(|| DEFAULT_DECLARATION_BRANCH.to_owned());
                let status_context = get("WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT")
                    .unwrap_or_else(|| "workspace".to_owned());
                let git_auth = if let Some(tf) = gate_token_file {
                    ForgejoRevocationAuthConfig::TokenFile(PathBuf::from(tf))
                } else if let (Some(endpoint), Some(client_id), Some(sa_path)) = (
                    get("WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT").or_else(|| {
                        get("WORKSPACE_CONTROLLER_IDENTITY_ISSUER").map(|iss| {
                            format!(
                                "{}/protocol/openid-connect/token",
                                iss.trim_end_matches('/')
                            )
                        })
                    }),
                    get("WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID"),
                    get("WORKSPACE_CONTROLLER_SA_TOKEN_FILE"),
                ) {
                    if let Some(ref sc) = gate_oidc_scope {
                        validate_forgejo_oidc_scope(sc, "WORKSPACE_CONTROLLER_OIDC_SCOPE")?;
                    }
                    ForgejoRevocationAuthConfig::OidcClientAssertion {
                        token_endpoint: endpoint,
                        client_id,
                        scope: gate_oidc_scope,
                        sa_token_path: PathBuf::from(sa_path),
                        ca_bundle_path: oidc_ca_bundle_path,
                    }
                } else {
                    admin_auth.clone()
                };
                ForgejoRevocationSourceConfig::DeclarationAuthority {
                    declaration_repo,
                    branch,
                    status_context,
                    git_auth,
                }
            }
            _ => {
                return Err(ForgejoRevocationError::InvalidConfig {
                    field: ENV_REVOCATION_SOURCE,
                    reason: "must be `keycloak-group` or `declaration-authority`",
                });
            }
        };

        Ok(Some(Self {
            git_api_url,
            git_ca_bundle_path,
            admin_auth,
            reconciler,
            source,
            allow_loopback_http: false,
        }))
    }
}

/// Eagerly validated, startup-constructed Forgejo revocation runtime.
#[derive(Clone)]
pub struct PreparedForgejoRevocationRuntime {
    config: ForgejoRevocationRuntimeConfig,
}

impl PreparedForgejoRevocationRuntime {
    /// Validates every URL, CA bundle, token provider, and source config eagerly at startup.
    pub fn build(config: ForgejoRevocationRuntimeConfig) -> Result<Self, ForgejoRevocationError> {
        let _ = build_admin_client(&config)?;
        match &config.source {
            ForgejoRevocationSourceConfig::KeycloakGroup {
                admin_url,
                token_endpoint,
                controller_client_id,
                sa_token_path,
                ca_bundle_path,
                group_path,
            } => {
                let _ = KeycloakGroupAccessSource::new(
                    admin_url,
                    token_endpoint,
                    controller_client_id.clone(),
                    sa_token_path.clone(),
                    ca_bundle_path.clone(),
                    group_path.clone(),
                    config.allow_loopback_http,
                )?;
            }
            ForgejoRevocationSourceConfig::DeclarationAuthority {
                declaration_repo,
                branch,
                status_context,
                git_auth,
            } => {
                let adapter = build_declaration_git_adapter(
                    &config,
                    declaration_repo,
                    status_context,
                    git_auth,
                )?;
                let _ = DeclarationAuthorityAccessSource::new(adapter, branch.clone())?;
            }
        }
        Ok(Self { config })
    }

    /// Spawns one leadership-term reconciler loop and attaches its push-trigger channel to `hub`
    /// for the exact lifetime of the leadership term.
    pub fn spawn_leader_term(
        &self,
        hub: ForgejoRevocationTriggerHub,
        cancel_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let cfg = self.config.clone();
        tokio::spawn(async move {
            let (trigger_tx, trigger_rx) = mpsc::channel(TRIGGER_CHANNEL_CAPACITY);
            let _hub_guard = hub.attach(trigger_tx);
            let admin = match build_admin_client(&cfg) {
                Ok(client) => client,
                Err(err) => {
                    tracing::error!(
                        event = "forgejo_revocation_leader_init_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    return;
                }
            };
            match &cfg.source {
                ForgejoRevocationSourceConfig::KeycloakGroup {
                    admin_url,
                    token_endpoint,
                    controller_client_id,
                    sa_token_path,
                    ca_bundle_path,
                    group_path,
                } => {
                    let source = match KeycloakGroupAccessSource::new(
                        admin_url,
                        token_endpoint,
                        controller_client_id.clone(),
                        sa_token_path.clone(),
                        ca_bundle_path.clone(),
                        group_path.clone(),
                        cfg.allow_loopback_http,
                    ) {
                        Ok(src) => src,
                        Err(err) => {
                            tracing::error!(
                                event = "forgejo_revocation_leader_init_failed",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                error_code = err.code(),
                                error_class = err.class().as_str(),
                                detail = %err,
                            );
                            return;
                        }
                    };
                    let mut reconciler =
                        ForgejoRevocationReconciler::new(cfg.reconciler.clone(), admin, source);
                    reconciler.run_until_cancelled(trigger_rx, cancel_rx).await;
                }
                ForgejoRevocationSourceConfig::DeclarationAuthority {
                    declaration_repo,
                    branch,
                    status_context,
                    git_auth,
                } => {
                    let adapter = match build_declaration_git_adapter(
                        &cfg,
                        declaration_repo,
                        status_context,
                        git_auth,
                    ) {
                        Ok(ad) => ad,
                        Err(err) => {
                            tracing::error!(
                                event = "forgejo_revocation_leader_init_failed",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                error_code = err.code(),
                                error_class = err.class().as_str(),
                                detail = %err,
                            );
                            return;
                        }
                    };
                    let source =
                        match DeclarationAuthorityAccessSource::new(adapter, branch.clone()) {
                            Ok(src) => src,
                            Err(err) => {
                                tracing::error!(
                                    event = "forgejo_revocation_leader_init_failed",
                                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                    error_code = err.code(),
                                    error_class = err.class().as_str(),
                                    detail = %err,
                                );
                                return;
                            }
                        };
                    let mut reconciler =
                        ForgejoRevocationReconciler::new(cfg.reconciler.clone(), admin, source);
                    reconciler.run_until_cancelled(trigger_rx, cancel_rx).await;
                }
            }
        })
    }
}

enum RuntimeTokenProvider {
    Oidc(Box<OidcClientAssertionTokenProvider>),
    File(GitTokenFileProvider),
}

impl TokenProvider for RuntimeTokenProvider {
    async fn fetch_bearer_token(&self) -> Result<Redacted<String>, GitError> {
        match self {
            Self::Oidc(p) => p.fetch_bearer_token().await,
            Self::File(p) => p.fetch_bearer_token().await,
        }
    }
}

fn build_runtime_token_provider(
    auth: &ForgejoRevocationAuthConfig,
    allow_loopback_http: bool,
) -> Result<RuntimeTokenProvider, ForgejoRevocationError> {
    match auth {
        ForgejoRevocationAuthConfig::OidcClientAssertion {
            token_endpoint,
            client_id,
            scope,
            sa_token_path,
            ca_bundle_path,
        } => {
            if let Some(sc) = scope {
                validate_forgejo_oidc_scope(sc, ENV_REVOCATION_OIDC_SCOPE)?;
            }
            let provider = OidcClientAssertionTokenProvider::new(
                token_endpoint,
                client_id.clone(),
                scope.clone(),
                sa_token_path.clone(),
                ca_bundle_path.clone(),
                allow_loopback_http,
            )
            .map_err(|_| ForgejoRevocationError::InvalidConfig {
                field: ENV_REVOCATION_OIDC_TOKEN_ENDPOINT,
                reason: "invalid Forgejo OIDC token endpoint or CA bundle configuration",
            })?
            .with_timeout(DEFAULT_REVOCATION_HTTP_TIMEOUT);
            Ok(RuntimeTokenProvider::Oidc(Box::new(provider)))
        }
        ForgejoRevocationAuthConfig::TokenFile(path) => Ok(RuntimeTokenProvider::File(
            GitTokenFileProvider::new(path.clone()),
        )),
    }
}

fn build_admin_client(
    cfg: &ForgejoRevocationRuntimeConfig,
) -> Result<ForgejoAdminHttpClient<RuntimeTokenProvider>, ForgejoRevocationError> {
    let provider = build_runtime_token_provider(&cfg.admin_auth, cfg.allow_loopback_http)?;
    ForgejoAdminHttpClient::new(
        &cfg.git_api_url,
        cfg.git_ca_bundle_path.clone(),
        cfg.allow_loopback_http,
        provider,
    )
}

fn build_declaration_git_adapter(
    cfg: &ForgejoRevocationRuntimeConfig,
    declaration_repo: &str,
    status_context: &str,
    git_auth: &ForgejoRevocationAuthConfig,
) -> Result<ForgejoGitAdapter<RuntimeTokenProvider>, ForgejoRevocationError> {
    let provider = build_runtime_token_provider(git_auth, cfg.allow_loopback_http)?;
    let parsed_ctx = StatusContext::parse(status_context).map_err(|_| {
        ForgejoRevocationError::InvalidConfig {
            field: "WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT",
            reason: "invalid Git commit status context",
        }
    })?;
    let forgejo_cfg = ForgejoConfig::new_with_options(
        &cfg.git_api_url,
        declaration_repo,
        parsed_ctx,
        cfg.git_ca_bundle_path.clone(),
        cfg.allow_loopback_http,
        DEFAULT_REVOCATION_HTTP_TIMEOUT,
    )
    .map_err(|_| ForgejoRevocationError::InvalidConfig {
        field: "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO",
        reason: "invalid Forgejo declaration repository configuration",
    })?;
    Ok(ForgejoGitAdapter::new(forgejo_cfg, provider))
}

fn validate_forgejo_oidc_scope(
    scope: &str,
    field: &'static str,
) -> Result<(), ForgejoRevocationError> {
    let trimmed = scope.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(ForgejoRevocationError::InvalidConfig {
            field,
            reason: "must be non-empty printable OAuth2 scope string (<= 256 bytes)",
        });
    }
    for tok in trimmed.split_whitespace() {
        if tok.eq_ignore_ascii_case(RESERVED_KC_ADMIN_SCOPE)
            || tok.eq_ignore_ascii_case(RESERVED_REALM_MANAGEMENT_SCOPE)
        {
            return Err(ForgejoRevocationError::InvalidConfig {
                field,
                reason: "Forgejo OIDC scope must never include reserved Keycloak admin scopes (`kc-admin-api` / `realm-management`)",
            });
        }
    }
    Ok(())
}

fn validate_forgejo_identifier(
    raw: &str,
    field: &'static str,
) -> Result<(), ForgejoRevocationError> {
    if raw.is_empty() || raw.len() > 128 {
        return Err(ForgejoRevocationError::InvalidIdentifier {
            field,
            reason: "must be 1..=128 ASCII characters",
        });
    }
    if raw == "." || raw == ".." || raw.contains("..") {
        return Err(ForgejoRevocationError::InvalidIdentifier {
            field,
            reason: "must not contain path traversal segments",
        });
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ForgejoRevocationError::InvalidIdentifier {
            field,
            reason: "must contain only ASCII letters, digits, `-`, `_`, or `.`",
        });
    }
    Ok(())
}

fn normalize_group_path(raw: String) -> Result<String, ForgejoRevocationError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/')
        || trimmed.len() < 2
        || trimmed.len() > 256
        || trimmed.ends_with('/')
        || trimmed.contains("//")
        || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(ForgejoRevocationError::InvalidConfig {
            field: ENV_REVOCATION_KEYCLOAK_GROUP_PATH,
            reason: "must be a canonical Keycloak group path starting with `/` (e.g. `/forgejo`)",
        });
    }
    for seg in trimmed.trim_start_matches('/').split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ForgejoRevocationError::InvalidConfig {
                field: ENV_REVOCATION_KEYCLOAK_GROUP_PATH,
                reason: "must not contain empty or dot path segments",
            });
        }
    }
    Ok(trimmed.to_owned())
}

fn load_optional_tls_config(
    parsed: &ParsedHttpUrl,
    ca_bundle_path: Option<PathBuf>,
    field: &'static str,
) -> Result<Option<Arc<ClientConfig>>, ForgejoRevocationError> {
    if !parsed.is_https {
        return Ok(None);
    }
    let ca_path =
        ca_bundle_path.unwrap_or_else(|| PathBuf::from("/etc/ssl/certs/ca-certificates.crt"));
    build_https_client_config_from_ca_bundle(&ca_path)
        .map(Some)
        .map_err(|_| ForgejoRevocationError::InvalidConfig {
            field,
            reason: "failed to load PEM CA trust bundle",
        })
}

async fn send_http1(
    url: &ParsedHttpUrl,
    tls_config: Option<&Arc<ClientConfig>>,
    raw_req: &[u8],
    timeout: Duration,
    endpoint: &'static str,
) -> Result<(u16, Vec<u8>), ForgejoRevocationError> {
    let connect_addr = url.connect_addr();
    let resp = if url.is_https {
        let tls_cfg = tls_config.ok_or(ForgejoRevocationError::Transport {
            endpoint,
            reason: "TLS trust store not configured",
        })?;
        let server_name = ServerName::try_from(url.host.clone()).map_err(|_| {
            ForgejoRevocationError::Transport {
                endpoint,
                reason: "invalid TLS ServerName",
            }
        })?;
        http1_roundtrip_tls(
            &connect_addr,
            Arc::clone(tls_cfg),
            server_name,
            raw_req,
            timeout,
            MAX_ADMIN_API_RESPONSE_BYTES,
        )
        .await
    } else {
        http1_roundtrip_plain(
            &connect_addr,
            raw_req,
            timeout,
            MAX_ADMIN_API_RESPONSE_BYTES,
        )
        .await
    }
    .map_err(|_| ForgejoRevocationError::Transport {
        endpoint,
        reason: "HTTP transport error or timeout",
    })?;
    Ok((resp.status_code, resp.body))
}

fn join_base_path(base: &str, relative: &str) -> String {
    let base_trimmed = base.trim_end_matches('/');
    let rel_trimmed = relative.trim_start_matches('/');
    if base_trimmed.is_empty() {
        format!("/{rel_trimmed}")
    } else {
        format!("{base_trimmed}/{rel_trimmed}")
    }
}

fn percent_encode_path_segment(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_owners_zero_auth_source_and_sla_headroom_overflow() {
        assert!(ForgejoRevocationConfig::new("acme", vec!["devs".to_owned()], 0).is_err());
        assert!(ForgejoRevocationConfig::new("acme", vec!["Owners".to_owned()], 2).is_err());
        assert!(ForgejoRevocationConfig::new("acme", vec![], 2).is_err());
        assert!(ForgejoRevocationConfig::new("../bad", vec!["devs".to_owned()], 2).is_err());

        let cfg = ForgejoRevocationConfig::new("acme", vec!["Dev".to_owned(), "dev".to_owned()], 2)
            .expect("valid config");
        assert_eq!(cfg.managed_teams, vec!["Dev"]);
        assert!(
            cfg.clone()
                .with_reconcile_interval(Duration::from_secs(9))
                .is_err()
        );
        // 8s + 1s == 9s headroom budget passes; 8s + 1.5s > 9s fails closed!
        assert!(
            cfg.clone()
                .with_reconcile_interval(Duration::from_secs(8))
                .expect("8s ok")
                .with_confirmation_delay(Duration::from_secs(1))
                .is_ok()
        );
        assert!(
            cfg.clone()
                .with_reconcile_interval(Duration::from_secs(8))
                .expect("8s ok")
                .with_confirmation_delay(Duration::from_millis(1500))
                .is_err()
        );
        assert!(cfg.clone().with_max_revocations_per_pass(0).is_err());
        assert!(cfg.clone().with_max_revocations_per_pass(51).is_err());
        assert!(
            cfg.with_retry_backoff(Duration::from_millis(100), Duration::from_secs(1))
                .is_ok()
        );
    }

    #[test]
    fn runtime_config_enforces_dedicated_admin_credential_and_scope_isolation() {
        assert!(
            ForgejoRevocationRuntimeConfig::from_env(|_| None)
                .expect("dormant")
                .is_none()
        );

        // Missing dedicated revocation credential fails closed even when Gate token/scope exist.
        let missing_dedicated = ForgejoRevocationRuntimeConfig::from_env(|k| match k {
            ENV_REVOCATION_ENABLED => Some("true".to_owned()),
            ENV_REVOCATION_ORG => Some("acme".to_owned()),
            ENV_REVOCATION_MANAGED_TEAMS => Some("devs".to_owned()),
            ENV_REVOCATION_AUTH_SOURCE_ID => Some("2".to_owned()),
            ENV_REVOCATION_KEYCLOAK_GROUP_PATH => Some("/forgejo".to_owned()),
            "WORKSPACE_CONTROLLER_GIT_API_URL" => {
                Some("https://git.example.invalid/api/v1".to_owned())
            }
            "WORKSPACE_CONTROLLER_OIDC_SCOPE" => Some("forgejo-api".to_owned()),
            "WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL" => {
                Some("https://id.example.invalid/admin/realms/main".to_owned())
            }
            "WORKSPACE_CONTROLLER_IDENTITY_ISSUER" => {
                Some("https://id.example.invalid/realms/main".to_owned())
            }
            "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID" => Some("workspace-controller".to_owned()),
            "WORKSPACE_CONTROLLER_SA_TOKEN_FILE" => Some("/var/run/secrets/token".to_owned()),
            _ => None,
        });
        assert!(missing_dedicated.is_err());

        // Reusing Gate scope fails closed.
        let reused_scope = ForgejoRevocationRuntimeConfig::from_env(|k| match k {
            ENV_REVOCATION_ENABLED => Some("true".to_owned()),
            ENV_REVOCATION_ORG => Some("acme".to_owned()),
            ENV_REVOCATION_MANAGED_TEAMS => Some("devs".to_owned()),
            ENV_REVOCATION_AUTH_SOURCE_ID => Some("2".to_owned()),
            ENV_REVOCATION_KEYCLOAK_GROUP_PATH => Some("/forgejo".to_owned()),
            ENV_REVOCATION_OIDC_SCOPE => Some("forgejo-api".to_owned()),
            "WORKSPACE_CONTROLLER_OIDC_SCOPE" => Some("forgejo-api".to_owned()),
            "WORKSPACE_CONTROLLER_GIT_API_URL" => {
                Some("https://git.example.invalid/api/v1".to_owned())
            }
            "WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL" => {
                Some("https://id.example.invalid/admin/realms/main".to_owned())
            }
            "WORKSPACE_CONTROLLER_IDENTITY_ISSUER" => {
                Some("https://id.example.invalid/realms/main".to_owned())
            }
            "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID" => Some("workspace-controller".to_owned()),
            "WORKSPACE_CONTROLLER_SA_TOKEN_FILE" => Some("/var/run/secrets/token".to_owned()),
            _ => None,
        });
        assert!(reused_scope.is_err());

        // kc-admin-api forbidden on Forgejo revocation scope.
        let kc_scope = ForgejoRevocationRuntimeConfig::from_env(|k| match k {
            ENV_REVOCATION_ENABLED => Some("true".to_owned()),
            ENV_REVOCATION_ORG => Some("acme".to_owned()),
            ENV_REVOCATION_MANAGED_TEAMS => Some("devs".to_owned()),
            ENV_REVOCATION_AUTH_SOURCE_ID => Some("2".to_owned()),
            ENV_REVOCATION_KEYCLOAK_GROUP_PATH => Some("/forgejo".to_owned()),
            ENV_REVOCATION_OIDC_SCOPE => Some("kc-admin-api".to_owned()),
            "WORKSPACE_CONTROLLER_GIT_API_URL" => {
                Some("https://git.example.invalid/api/v1".to_owned())
            }
            "WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL" => {
                Some("https://id.example.invalid/admin/realms/main".to_owned())
            }
            "WORKSPACE_CONTROLLER_IDENTITY_ISSUER" => {
                Some("https://id.example.invalid/realms/main".to_owned())
            }
            "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID" => Some("workspace-controller".to_owned()),
            "WORKSPACE_CONTROLLER_SA_TOKEN_FILE" => Some("/var/run/secrets/token".to_owned()),
            _ => None,
        });
        assert!(kc_scope.is_err());
    }

    #[test]
    fn pseudonymize_subject_is_case_insensitive_12_hex_chars() {
        let a = pseudonymize_subject("Alice");
        let b = pseudonymize_subject("alice");
        assert_eq!(a, b);
        assert_eq!(a.len(), 12);
        assert!(
            a.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert!(!a.contains("alice"));
    }

    #[test]
    fn partial_revocation_class_respects_retryable_flag() {
        let retryable = ForgejoRevocationError::PartialRevocation {
            subject_hash: "abcdef012345".to_owned(),
            failed_steps: 1,
            retryable: true,
        };
        assert!(retryable.is_retryable());
        let permanent = ForgejoRevocationError::PartialRevocation {
            subject_hash: "abcdef012345".to_owned(),
            failed_steps: 1,
            retryable: false,
        };
        assert!(!permanent.is_retryable());
    }

    #[test]
    fn parse_generated_yaml_extracts_forge_logins_strictly() {
        let yaml = r#"
declarations:
  authority:
    accounts:
      - id: acct-a
        forge: alice
        memberships: []
      - id: acct-b
        forge: null
        memberships: []
      - id: acct-c
        forge: bob
        memberships: []
"#;
        let parsed = parse_authorized_forge_logins_from_generated_yaml(yaml).expect("valid yaml");
        assert_eq!(
            parsed,
            BTreeSet::from(["alice".to_owned(), "bob".to_owned()])
        );
    }
}
