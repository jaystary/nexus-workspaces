//! Live `e_auth` group projection client (`POST /v1/authority/directory`) over TLS 1.3 SPIFFE
//! X.509-SVID mTLS (`SPEC.md` §7.1, `D-12`, `N21`, `W18`).
//!
//! Feature: WS6, WS-UX-4
//!
//! Queries `nexus_v2` `POST /v1/authority/directory` via the shared [`KernelTransport`] (zero
//! `Authorization` header, strict SPIFFE mTLS, optional `X-Nexus-Min-Epoch` causal header),
//! validates `schema_version == "kernel-authority-directory/v1"`, factory scope, monotonic
//! `auth_epoch`, `X-Nexus-Auth-Epoch` header parity, and `!self_only`, and projects ONLY
//! non-`B3A`/non-`B4`/non-platform/non-denied groups and memberships for Keycloak reconciliation.
//! Every `B3A` elected statutory role and `B4` Tier-0 role is placed strictly into the protected
//! sets and excluded from managed pruning and membership sync fail-closed.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::digest;
use serde::{Deserialize, Serialize};
use workspace_model::domain::StreamName;
use workspace_model::enterprise::{RoleBucket, contains_spiffe_scheme_ci};
use workspace_model::error::ErrorClass;
use workspace_model::quantities::{is_dns_label, is_factory_name};

use crate::identity::groups::{
    GroupProtectionClass, GroupProtectionPolicy, is_denied_realm_group_segment,
    match_canonical_stream_role,
};
use crate::kernel_transport::{
    HttpKernelTransport, KernelErrorEnvelope, KernelTransport, KernelTransportError,
    KernelWireRequest, MAX_CANONICAL_INT, classify_kernel_refusal, encode_lowercase_hex,
    parse_kernel_error_envelope,
};

/// Kernel Client API route segment for N21 live `e_auth` directory projection (`POST /v1/authority/directory`).
pub const AUTHORITY_DIRECTORY_ROUTE_NAME: &str = "authority/directory";

/// Required wire schema version returned by `POST /v1/authority/directory` (`N21`, `D-12`).
pub const AUTHORITY_DIRECTORY_SCHEMA_VERSION: &str = "kernel-authority-directory/v1";

/// Request payload submitted to `POST /v1/authority/directory` (`N21`, `D-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityDirectoryRequest {
    pub factory: String,
    pub stream: String,
    pub include_compare_meta: bool,
}

/// One role entry inside `POST /v1/authority/directory` response `roles[]` (`N21`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuthorityDirectoryRoleEntry {
    pub role: String,
    #[serde(default)]
    pub stream: Option<String>,
    #[serde(default)]
    pub group_path: Option<String>,
    #[serde(default)]
    pub bucket: Option<String>,
    #[serde(default)]
    pub statutory_partition: Option<String>,
}

/// One account membership entry inside `POST /v1/authority/directory` response `accounts[].memberships[]` (`N21`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuthorityDirectoryMembershipEntry {
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub stream: Option<String>,
    #[serde(default)]
    pub group_path: Option<String>,
    #[serde(default)]
    pub bucket: Option<String>,
    #[serde(default)]
    pub statutory_partition: Option<String>,
}

/// One account entry inside `POST /v1/authority/directory` response `accounts[]` (`N21`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuthorityDirectoryAccountEntry {
    pub account: String,
    #[serde(default)]
    pub idp_subject: Option<String>,
    #[serde(default, rename = "self")]
    pub is_self: bool,
    #[serde(default)]
    pub human: Option<bool>,
    #[serde(default)]
    pub tier0_dedicated: bool,
    #[serde(default)]
    pub active_b3a_partitions: Vec<String>,
    #[serde(default)]
    pub memberships: Vec<AuthorityDirectoryMembershipEntry>,
}

/// Wire response envelope returned by `POST /v1/authority/directory` (`N21`, `D-12`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuthorityDirectoryResponse {
    pub schema_version: String,
    pub factory: String,
    pub auth_epoch: u64,
    #[serde(default)]
    pub policy_digest: Option<String>,
    #[serde(default)]
    pub self_only: bool,
    #[serde(default)]
    pub roles: Vec<AuthorityDirectoryRoleEntry>,
    #[serde(default)]
    pub accounts: Vec<AuthorityDirectoryAccountEntry>,
}

/// Validated, Stream-scoped `e_auth` group & membership projection consumed by
/// [`crate::identity::KeycloakIdentityAdapter`] (`SPEC.md` §7.1, `D-12`).
///
/// Guarantees by construction:
/// - `managed_roles` and `managed_group_members` contain ONLY valid lowercase RFC 1123 non-`B3A`,
///   non-`B4`, non-platform, non-denied roles belonging strictly to `(factory, stream)`.
/// - Every `B3A` statutory role and `B4` Tier-0 role observed in `e_auth` is recorded in
///   `protected_b3a_roles` / `protected_b4_roles` and NEVER appears in `managed_roles` or
///   `managed_group_members`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamAuthorityGroupProjection {
    pub factory: String,
    pub stream: String,
    pub auth_epoch: u64,
    pub policy_digest: Option<String>,
    pub total_accounts_observed: usize,
    pub managed_roles: BTreeSet<String>,
    pub protected_b3a_roles: BTreeSet<String>,
    pub protected_b4_roles: BTreeSet<String>,
    /// Map of managed non-protected role slug -> desired set of Keycloak account subjects (`account` / `idp_subject`).
    pub managed_group_members: BTreeMap<String, BTreeSet<String>>,
}

/// Typed fail-closed error returned by [`AuthorityProjectionSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorityProjectionError {
    InvalidRequest {
        field: &'static str,
        reason: &'static str,
    },
    Transport {
        code: &'static str,
        class: ErrorClass,
    },
    Refused {
        status_code: u16,
        refused: String,
    },
    KernelFailure {
        status_code: u16,
        code: String,
        class: String,
    },
    HttpStatus {
        status_code: u16,
    },
    MalformedResponse {
        reason: &'static str,
    },
    SelfOnlyRefused,
    EpochRollback {
        seen: u64,
        received: u64,
    },
    EpochHeaderMismatch {
        header: u64,
        body: u64,
    },
}

impl AuthorityProjectionError {
    /// Stable machine-readable error code for structured logs and tests.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest { .. } => "e-auth-invalid-request",
            Self::Transport { code, .. } => code,
            Self::Refused { .. } => "e-auth-refused",
            Self::KernelFailure { .. } => "e-auth-kernel-failure",
            Self::HttpStatus { .. } => "e-auth-http-status",
            Self::MalformedResponse { .. } => "e-auth-malformed-response",
            Self::SelfOnlyRefused => "e-auth-self-only-refused",
            Self::EpochRollback { .. } => "e-auth-epoch-rollback",
            Self::EpochHeaderMismatch { .. } => "e-auth-epoch-header-mismatch",
        }
    }

    /// Classifies permanent configuration/refusal failures vs retryable outages (`ErrorClass`).
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidRequest { .. }
            | Self::SelfOnlyRefused
            | Self::EpochRollback { .. }
            | Self::EpochHeaderMismatch { .. } => ErrorClass::Invalid,
            Self::Transport { class, .. } => *class,
            Self::Refused {
                status_code,
                refused,
            } => classify_kernel_refusal(*status_code, refused),
            Self::KernelFailure {
                status_code, class, ..
            } => {
                if class == "invalid" || matches!(status_code, 400 | 413 | 422) {
                    ErrorClass::Invalid
                } else {
                    ErrorClass::Unavailable
                }
            }
            Self::HttpStatus {
                status_code: 400 | 401 | 403 | 413 | 422,
            } => ErrorClass::Invalid,
            Self::HttpStatus { .. } | Self::MalformedResponse { .. } => ErrorClass::Unavailable,
        }
    }

    #[must_use]
    pub fn is_retryable(&self) -> bool {
        self.class() == ErrorClass::Unavailable
    }
}

impl fmt::Display for AuthorityProjectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest { field, reason } => {
                write!(f, "invalid e_auth directory request `{field}`: {reason}")
            }
            Self::Transport { code, .. } => {
                write!(f, "e_auth directory transport error ({code})")
            }
            Self::Refused {
                status_code,
                refused,
            } => write!(
                f,
                "e_auth directory refused (HTTP {status_code}: `{refused}`)"
            ),
            Self::KernelFailure {
                status_code,
                code,
                class,
            } => write!(
                f,
                "e_auth directory kernel failure (HTTP {status_code}, {class}: `{code}`)"
            ),
            Self::HttpStatus { status_code } => {
                write!(f, "e_auth directory returned unexpected HTTP {status_code}")
            }
            Self::MalformedResponse { reason } => {
                write!(f, "malformed e_auth directory response: {reason}")
            }
            Self::SelfOnlyRefused => f.write_str(
                "e_auth directory returned self_only=true; refusing partial view for Keycloak sync",
            ),
            Self::EpochRollback { seen, received } => write!(
                f,
                "e_auth directory auth_epoch regression detected (last_seen={seen}, received={received})"
            ),
            Self::EpochHeaderMismatch { header, body } => write!(
                f,
                "e_auth directory X-Nexus-Auth-Epoch header ({header}) != body auth_epoch ({body})"
            ),
        }
    }
}

impl core::error::Error for AuthorityProjectionError {}

/// Replaceable live `e_auth` directory projection client boundary (`SPEC.md` §7.1, `D-12`, `W18`).
pub trait AuthorityProjectionSource: Send + Sync {
    /// Fetches and validates the live `e_auth` group & membership projection for `(factory, stream)`.
    fn fetch_stream_projection<'a>(
        &'a self,
        factory: &'a str,
        stream: &'a StreamName,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<StreamAuthorityGroupProjection, AuthorityProjectionError>>
                + Send
                + 'a,
        >,
    >;
}

/// Production [`AuthorityProjectionSource`] calling `POST /v1/authority/directory` over shared
/// [`KernelTransport`] (TLS 1.3 SPIFFE X.509-SVID mTLS, zero `Authorization` header) with
/// monotonic `auth_epoch` tracking (`SPEC.md` §7.1, `D-12`, `N21`).
pub struct HttpKernelAuthorityProjectionClient<T: KernelTransport = HttpKernelTransport> {
    transport: T,
    last_seen_auth_epoch: AtomicU64,
}

impl<T: KernelTransport> HttpKernelAuthorityProjectionClient<T> {
    /// Creates a new live `e_auth` projection client backed by `transport`.
    #[must_use]
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            last_seen_auth_epoch: AtomicU64::new(0),
        }
    }

    /// Returns the highest verified `auth_epoch` observed so far (`0` before first successful fetch).
    #[must_use]
    pub fn last_seen_auth_epoch(&self) -> u64 {
        self.last_seen_auth_epoch.load(Ordering::Acquire)
    }

    /// Fetches and validates the live `e_auth` directory projection for `(factory, stream)`.
    pub async fn fetch_projection(
        &self,
        factory: &str,
        stream: &StreamName,
    ) -> Result<StreamAuthorityGroupProjection, AuthorityProjectionError> {
        if !is_factory_name(factory) || is_denied_realm_group_segment(factory) {
            return Err(AuthorityProjectionError::InvalidRequest {
                field: "factory",
                reason: "must be a valid non-denied Factory name",
            });
        }
        let req_payload = AuthorityDirectoryRequest {
            factory: factory.to_owned(),
            stream: stream.as_str().to_owned(),
            include_compare_meta: false,
        };
        let body = serde_json::to_vec(&req_payload).map_err(|_| {
            AuthorityProjectionError::InvalidRequest {
                field: "body",
                reason: "failed to encode AuthorityDirectoryRequest",
            }
        })?;

        let min_epoch = self.last_seen_auth_epoch.load(Ordering::Acquire);
        let wire_req = KernelWireRequest::new(AUTHORITY_DIRECTORY_ROUTE_NAME, body)
            .and_then(|req| req.with_min_auth_epoch((min_epoch > 0).then_some(min_epoch)))
            .map_err(map_transport_error)?;

        let wire_resp = self
            .transport
            .post_v1(wire_req)
            .await
            .map_err(map_transport_error)?;

        if wire_resp.status != 200 {
            return Err(classify_error_response(wire_resp.status, &wire_resp.body));
        }

        let parsed: AuthorityDirectoryResponse =
            serde_json::from_slice(&wire_resp.body).map_err(|_| {
                AuthorityProjectionError::MalformedResponse {
                    reason: "invalid JSON in /v1/authority/directory response",
                }
            })?;

        let projection = parse_and_validate_directory_projection(
            &parsed,
            wire_resp.auth_epoch,
            min_epoch,
            factory,
            stream,
            &GroupProtectionPolicy::default(),
        )?;

        // Atomically advance monotonic watermark (never decrease under concurrent callers).
        let _ = self
            .last_seen_auth_epoch
            .fetch_max(projection.auth_epoch, Ordering::AcqRel);
        Ok(projection)
    }
}

impl<T: KernelTransport + 'static> AuthorityProjectionSource
    for HttpKernelAuthorityProjectionClient<T>
{
    fn fetch_stream_projection<'a>(
        &'a self,
        factory: &'a str,
        stream: &'a StreamName,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<StreamAuthorityGroupProjection, AuthorityProjectionError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(self.fetch_projection(factory, stream))
    }
}

/// Pure fail-closed parser & validator converting a raw N21 [`AuthorityDirectoryResponse`] into a
/// Stream-scoped [`StreamAuthorityGroupProjection`] (`SPEC.md` §7.1, `D-12`).
pub fn parse_and_validate_directory_projection(
    response: &AuthorityDirectoryResponse,
    header_auth_epoch: Option<u64>,
    min_expected_epoch: u64,
    expected_factory: &str,
    stream: &StreamName,
    base_protection: &GroupProtectionPolicy,
) -> Result<StreamAuthorityGroupProjection, AuthorityProjectionError> {
    if response.schema_version != AUTHORITY_DIRECTORY_SCHEMA_VERSION {
        return Err(AuthorityProjectionError::MalformedResponse {
            reason: "schema_version must equal `kernel-authority-directory/v1`",
        });
    }
    if response.factory != expected_factory {
        return Err(AuthorityProjectionError::MalformedResponse {
            reason: "response factory does not match requested installation factory",
        });
    }
    if response.auth_epoch > MAX_CANONICAL_INT {
        return Err(AuthorityProjectionError::MalformedResponse {
            reason: "auth_epoch exceeds RFC 8785 safe integer bound",
        });
    }
    if let Some(hdr_epoch) = header_auth_epoch
        && hdr_epoch != response.auth_epoch
    {
        return Err(AuthorityProjectionError::EpochHeaderMismatch {
            header: hdr_epoch,
            body: response.auth_epoch,
        });
    }
    if response.auth_epoch < min_expected_epoch {
        return Err(AuthorityProjectionError::EpochRollback {
            seen: min_expected_epoch,
            received: response.auth_epoch,
        });
    }
    if response.self_only {
        return Err(AuthorityProjectionError::SelfOnlyRefused);
    }

    let expected_prefix = format!("/{expected_factory}/{}/", stream.as_str());
    let mut managed_roles = BTreeSet::new();
    let mut protected_b3a_roles = BTreeSet::new();
    let mut protected_b4_roles = BTreeSet::new();
    let mut managed_group_members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    // 1. Classify declared Stream roles from `roles[]`.
    for entry in &response.roles {
        let Some(role_slug) = resolve_entry_stream_role(
            Some(entry.role.as_str()),
            entry.stream.as_deref(),
            entry.group_path.as_deref(),
            stream.as_str(),
            &expected_prefix,
        ) else {
            continue;
        };

        let parsed_bucket = entry.bucket.as_deref().and_then(RoleBucket::parse);
        let is_b3a_partition = entry.statutory_partition.is_some()
            && !matches!(parsed_bucket, Some(RoleBucket::B3bAppointedOversight));

        if parsed_bucket == Some(RoleBucket::B3aElectedStatutory) || is_b3a_partition {
            protected_b3a_roles.insert(role_slug.to_owned());
            continue;
        }
        if parsed_bucket == Some(RoleBucket::B4Tier0ControlPlane) {
            protected_b4_roles.insert(role_slug.to_owned());
            continue;
        }

        match base_protection.classify(role_slug) {
            GroupProtectionClass::B3aStatutory => {
                protected_b3a_roles.insert(role_slug.to_owned());
            }
            GroupProtectionClass::B4Tier0 | GroupProtectionClass::PlatformBootstrap => {
                protected_b4_roles.insert(role_slug.to_owned());
            }
            GroupProtectionClass::DeniedSegment => {}
            GroupProtectionClass::Managed => {
                managed_roles.insert(role_slug.to_owned());
                managed_group_members
                    .entry(role_slug.to_owned())
                    .or_default();
            }
        }
    }

    // 2. Collect desired memberships strictly for managed non-B3A/non-B4 roles.
    for acc in &response.accounts {
        let raw_subject = acc
            .idp_subject
            .as_deref()
            .unwrap_or(acc.account.as_str())
            .trim();
        if raw_subject.is_empty()
            || raw_subject.bytes().any(|b| b.is_ascii_control())
            || contains_spiffe_scheme_ci(raw_subject)
        {
            return Err(AuthorityProjectionError::MalformedResponse {
                reason: "account subject is empty, contains control chars, or carries spiffe://",
            });
        }

        for mem in &acc.memberships {
            let Some(role_slug) = resolve_entry_stream_role(
                mem.role.as_deref(),
                mem.stream.as_deref(),
                mem.group_path.as_deref(),
                stream.as_str(),
                &expected_prefix,
            ) else {
                continue;
            };

            let parsed_bucket = mem.bucket.as_deref().and_then(RoleBucket::parse);
            let is_b3a_partition = mem.statutory_partition.is_some()
                && !matches!(parsed_bucket, Some(RoleBucket::B3bAppointedOversight));

            if parsed_bucket == Some(RoleBucket::B3aElectedStatutory) || is_b3a_partition {
                protected_b3a_roles.insert(role_slug.to_owned());
                continue;
            }
            if parsed_bucket == Some(RoleBucket::B4Tier0ControlPlane) {
                protected_b4_roles.insert(role_slug.to_owned());
                continue;
            }
            if base_protection.classify(role_slug).is_protected() {
                if base_protection.classify(role_slug) == GroupProtectionClass::B3aStatutory {
                    protected_b3a_roles.insert(role_slug.to_owned());
                } else if matches!(
                    base_protection.classify(role_slug),
                    GroupProtectionClass::B4Tier0 | GroupProtectionClass::PlatformBootstrap
                ) {
                    protected_b4_roles.insert(role_slug.to_owned());
                }
                continue;
            }

            managed_roles.insert(role_slug.to_owned());
            managed_group_members
                .entry(role_slug.to_owned())
                .or_default()
                .insert(raw_subject.to_owned());
        }
    }

    // 3. Defense-in-depth post-pass: any role marked B3A or B4 anywhere in the response is
    //    unconditionally evicted from managed_roles and managed_group_members.
    let combined_policy = base_protection.with_dynamic_protected(
        protected_b3a_roles.iter().cloned(),
        protected_b4_roles.iter().cloned(),
    );
    managed_roles.retain(|r| !combined_policy.classify(r).is_protected());
    managed_group_members.retain(|r, _| !combined_policy.classify(r).is_protected());

    Ok(StreamAuthorityGroupProjection {
        factory: response.factory.clone(),
        stream: stream.as_str().to_owned(),
        auth_epoch: response.auth_epoch,
        policy_digest: response.policy_digest.clone(),
        total_accounts_observed: response.accounts.len(),
        managed_roles,
        protected_b3a_roles,
        protected_b4_roles,
        managed_group_members,
    })
}

fn resolve_entry_stream_role<'a>(
    role: Option<&'a str>,
    entry_stream: Option<&'a str>,
    group_path: Option<&'a str>,
    expected_stream: &str,
    expected_prefix: &str,
) -> Option<&'a str> {
    if let Some(gp) = group_path {
        let extracted = match_canonical_stream_role(gp, expected_prefix)?;
        if let Some(es) = entry_stream
            && es != expected_stream
        {
            return None;
        }
        if let Some(r) = role
            && r != extracted
        {
            return None;
        }
        return Some(extracted);
    }
    if entry_stream != Some(expected_stream) {
        return None;
    }
    let r = role?;
    if is_dns_label(r) && !is_denied_realm_group_segment(r) {
        Some(r)
    } else {
        None
    }
}

/// Computes a D26 pseudonymous SHA-256 subject hash prefix (16 lowercase hex chars) for structured
/// audit logs so raw usernames/emails/subjects never leak into controller logs (`SPEC.md` §7.1).
#[must_use]
pub fn pseudonymous_subject_hash(subject: &str) -> String {
    let d = digest::digest(&digest::SHA256, subject.as_bytes());
    let hex = encode_lowercase_hex(d.as_ref());
    hex.chars().take(16).collect()
}

fn map_transport_error(err: KernelTransportError) -> AuthorityProjectionError {
    AuthorityProjectionError::Transport {
        code: err.code(),
        class: err.class(),
    }
}

fn classify_error_response(status: u16, body: &[u8]) -> AuthorityProjectionError {
    match parse_kernel_error_envelope(status, body) {
        KernelErrorEnvelope::Refused { refused } => AuthorityProjectionError::Refused {
            status_code: status,
            refused,
        },
        KernelErrorEnvelope::Failure { code, class } => AuthorityProjectionError::KernelFailure {
            status_code: status,
            code,
            class,
        },
        KernelErrorEnvelope::Opaque { status, .. } => AuthorityProjectionError::HttpStatus {
            status_code: status,
        },
    }
}
