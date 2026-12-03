//! Identity service adapter and virtual ServiceAccount JWKS reconciliation (`SPEC.md` §§5.7, 7.1).
//!
//! Feature: WS6
//!
//! Reads each awake Stream's public JSON Web Key Set directly from its virtual API server's
//! `/openid/v1/jwks` endpoint over verified TLS (never reading private signing-key Secrets),
//! strictly rejects any JWK carrying private key parameters (Invariant 3), and reconciles the
//! static public key set at the replaceable Zentrale identity service (`W16`, `W18`) bound
//! exclusively to that Stream's clients using the controller's projected ServiceAccount JWT via
//! RFC 7523 (zero static secrets).

pub mod adapter;
pub mod e_auth;
pub mod groups;
pub mod jwks;
pub mod keycloak;
pub mod mcp_gate;
pub mod reconciler;

use core::fmt;

use workspace_model::domain::{StreamName, validate_dns_label};
use workspace_model::error::ErrorClass;

pub use adapter::{
    APPS_CLIENT_SUFFIX, DeleteOutcome, HOST_SERVICE_EXCHANGE_CLIENT_PREFIX, IdentityAdapter,
    KERNEL_EXCHANGE_CLIENT_SUFFIX, LOGIN_CLIENT_SUFFIX, MCP_CLIENT_SUFFIX, MCP_CLOUD_CLIENT_PREFIX,
    MCP_KERNEL_EXCHANGE_CLIENT_SUFFIX, MCP_MANAGED_CLIENT_SUFFIX, StreamClientIdTemplate,
    StreamMcpRegistration, UpsertOutcome,
};
pub use e_auth::{
    AUTHORITY_DIRECTORY_ROUTE_NAME, AUTHORITY_DIRECTORY_SCHEMA_VERSION,
    AuthorityDirectoryAccountEntry, AuthorityDirectoryMembershipEntry, AuthorityDirectoryRequest,
    AuthorityDirectoryResponse, AuthorityDirectoryRoleEntry, AuthorityProjectionError,
    AuthorityProjectionSource, HttpKernelAuthorityProjectionClient, StreamAuthorityGroupProjection,
    parse_and_validate_directory_projection, pseudonymous_subject_hash,
};
pub use groups::{
    CANONICAL_REALM_GROUP_SCHEME, CanonicalRealmGroup, DEFAULT_MAX_GROUP_PRUNES_PER_PASS,
    DEFAULT_MAX_MEMBERSHIP_PRUNES_PER_PASS, DENIED_REALM_GROUP_SEGMENTS, ExistingStreamChildGroup,
    GroupProtectionClass, GroupProtectionPolicy, MAX_ALLOWED_GROUP_PRUNES_PER_PASS,
    MAX_ALLOWED_MEMBERSHIP_PRUNES_PER_PASS, PLATFORM_BOOTSTRAP_ROLES, RealmGroupDesiredSetPlan,
    RealmGroupReconcilePlan, STATUTORY_B3A_ROLES, TIER0_B4_PROTECTED_ROLES,
    assert_group_membership_sync_allowed, assert_group_mutation_allowed,
    assert_group_prune_allowed, assert_raw_group_path_not_denied, derive_canonical_realm_group,
    is_denied_realm_group_segment, is_platform_bootstrap_role,
    is_realm_group_membership_sync_permitted, is_realm_group_prune_permitted,
    is_valid_canonical_stream_prefix, match_canonical_stream_role,
    plan_stream_realm_group_desired_set, plan_stream_realm_groups, stream_canonical_group_prefix,
    validate_canonical_group_scheme,
};
pub use jwks::{
    FORBIDDEN_PRIVATE_JWK_FIELDS, JwkKeyMaterial, KubeVirtualJwksFetcher, MAX_JWKS_BODY_BYTES,
    MAX_JWKS_KEYS, MAX_RSA_MODULUS_BITS, MIN_RSA_MODULUS_BITS, OPENID_JWKS_PATH, PublicJwk,
    PublicJwks, VirtualClusterTlsPolicy, VirtualJwksFetcher, X509PublicMetadata,
    fetch_jwks_from_kubeconfig_yaml,
};
pub use keycloak::{
    ATTR_ACCESS_TOKEN_LIFESPAN, ATTR_PKCE_CODE_CHALLENGE_METHOD, ATTR_POST_LOGOUT_REDIRECT_URIS,
    ATTR_STANDARD_TOKEN_EXCHANGE_ALLOW_EXPIRATION_AFTER_SUBJECT,
    ATTR_STANDARD_TOKEN_EXCHANGE_ENABLED, ATTR_STANDARD_TOKEN_EXCHANGE_REFRESH_ENABLED,
    ATTR_TLS_CLIENT_CERT_BOUND_ACCESS_TOKENS, ATTR_USE_LIGHTWEIGHT_ACCESS_TOKEN,
    ATTR_USE_REFRESH_TOKENS, ATTR_WORKSPACE_CLIENT_ROLE, ATTR_X509_ALLOW_REGEX,
    ATTR_X509_SUBJECTDN, CHANNEL_FIRST_PARTY, CHANNEL_MCP, CHANNEL_MCP_CLOUD, CHANNEL_MCP_MANAGED,
    CHANNEL_MCP_PUBLIC, CLIENT_AUTH_X509, CLIENT_ROLE_APP_LOGIN, CLIENT_ROLE_HOST_SERVICE_EXCHANGE,
    CLIENT_ROLE_HUMAN_LOGIN, CLIENT_ROLE_KERNEL_EXCHANGE, CLIENT_ROLE_MCP_CLOUD,
    CLIENT_ROLE_MCP_KERNEL_EXCHANGE, CLIENT_ROLE_MCP_MANAGED, CLIENT_ROLE_MCP_PUBLIC,
    DEFAULT_GROUP_CLAIM, DEFAULT_GROUP_SCHEME, DEFAULT_HOSTED_MODEL_CLEARANCE,
    DEFAULT_LOGIN_REDIRECT_URIS, DEFAULT_LOWEST_DATA_CLASS, DEFAULT_SA_TOKEN_PATH,
    HostServiceAudienceRule, KERNEL_EXCHANGE_ACCESS_TOKEN_LIFESPAN_SECS, KeycloakAdapterConfig,
    KeycloakIdentityAdapter, LOGIN_ACCESS_TOKEN_LIFESPAN_SECS, LOGIN_DEFAULT_CLIENT_SCOPE,
    LOGIN_PKCE_METHOD, MAPPER_APP_CHANNEL, MAPPER_APP_GROUPS,
    MAPPER_APP_HOST_SERVICE_EXCHANGE_AUDIENCE_PREFIX, MAPPER_APP_HUMAN,
    MAPPER_APP_KERNEL_EXCHANGE_AUDIENCE, MAPPER_APP_PREFERRED_USERNAME,
    MAPPER_HOST_SERVICE_AUDIENCE, MAPPER_HOST_SERVICE_HUMAN, MAPPER_HOST_SERVICE_ROLES,
    MAPPER_KERNEL_AUDIENCE, MAPPER_KERNEL_CHANNEL, MAPPER_KERNEL_HUMAN, MAPPER_KERNEL_ROLES,
    MAPPER_MCP_APPLICATION_ROLES, MAPPER_MCP_CHANNEL, MAPPER_MCP_DESTINATION_CLEARANCE,
    MAPPER_MCP_HUMAN, MAPPER_MCP_KERNEL_AUDIENCE, MAPPER_MCP_KERNEL_CHANNEL,
    MAPPER_MCP_KERNEL_EXCHANGE_AUDIENCE, MAPPER_MCP_KERNEL_HUMAN, MAPPER_MCP_KERNEL_ROLES,
    MAPPER_MCP_RESOURCE_AUDIENCE, MAPPER_MCP_TRUST_TIER, MAPPER_STREAM_AUDIENCE,
    MAPPER_STREAM_GROUPS, MAPPER_STREAM_HUMAN, MCP_ALL_SCOPES, MCP_LOOPBACK_REDIRECT_URI,
    MCP_SCOPE_DRAFT, MCP_SCOPE_READ, MCP_SCOPE_UPLOAD, RFC7523_JWT_BEARER_ASSERTION_TYPE,
    RFC8693_ACCESS_TOKEN_TYPE, RFC8693_TOKEN_EXCHANGE_GRANT_TYPE, STREAM_KERNEL_EXCHANGE_SUBJECT,
    STREAM_MCP_EXCHANGE_SUBJECT, TRUST_TIER_CLOUD_CONNECTOR, TRUST_TIER_MANAGED_MTLS,
    TRUST_TIER_PUBLIC_LOOPBACK,
};
pub use mcp_gate::{
    DecodedJwtClaims, GateRejection, McpOperation, check_first_party_channel_write,
    check_managed_presenter_binding, check_mcp_admission, check_mcp_operation_scope,
};
pub use reconciler::{
    AccessSeen, DEFAULT_IDENTITY_TRIGGER_BUFFER, DEFAULT_INITIAL_RETRY_BACKOFF,
    DEFAULT_JWKS_RESYNC_INTERVAL, DEFAULT_MAX_RETRY_BACKOFF, IdentityLeaderWorker,
    IdentityReconciler, IdentityReconcilerConfig, IdentityRuntimeConfig, IdentityTrigger,
    InClusterIdentityWorker, KubeStreamNamespaceSource, MAX_IDENTITY_RESYNC_SECS, ReconcileAction,
    ReconcileOutcome, ReconcilePassSummary, StreamIdentitySource, StreamIdentityTarget,
    build_in_cluster_identity_worker, build_keycloak_identity_prune_checker, seed_access,
    send_access_changes, spawn_kube_identity_reconciler,
    spawn_kube_identity_reconciler_with_authority_projection,
};

/// Maximum `entry.domain` length so `https://sa.<35-char-stream>.<domain>` stays within 261 bytes
/// (`schemas/contracts/identity.schema.json` `$defs.streamSaIssuerUrl`).
pub const MAX_ENTRY_DOMAIN_LEN: usize = 214;

/// Maximum length of a Stream ServiceAccount issuer URL (`schemas/contracts/identity.schema.json`).
pub const MAX_STREAM_SA_ISSUER_LEN: usize = 261;

/// Validated unique per-Stream virtual ServiceAccount issuer URL:
/// `https://sa.<stream>.<entry.domain>` (`SPEC.md` §§4.4, 5.7, `A-05`, `W16`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamSaIssuer(String);

impl StreamSaIssuer {
    /// Constructs and validates `https://sa.<stream>.<entry.domain>` against
    /// `schemas/contracts/identity.schema.json` `$defs.streamSaIssuerUrl`.
    pub fn for_stream(stream: &StreamName, entry_domain: &str) -> Result<Self, IdentityError> {
        validate_entry_domain(entry_domain)?;
        let issuer = format!("https://sa.{}.{entry_domain}", stream.as_str());
        if issuer.len() < 14 || issuer.len() > MAX_STREAM_SA_ISSUER_LEN {
            return Err(IdentityError::InvalidConfig {
                field: "entryDomain",
                reason: "derived Stream SA issuer URL exceeds 261-character contract limit",
            });
        }
        Ok(Self(issuer))
    }

    /// Borrows the validated issuer URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StreamSaIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validates an installation `entry.domain` DNS name (at least two RFC 1123 lowercase labels,
/// total length <= 214 bytes, matching `schemas/contracts/identity.schema.json`).
pub(crate) fn validate_entry_domain(domain: &str) -> Result<(), IdentityError> {
    if domain.is_empty() || domain.len() > MAX_ENTRY_DOMAIN_LEN {
        return Err(IdentityError::InvalidConfig {
            field: "entryDomain",
            reason: "must be 1..=214 characters",
        });
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(IdentityError::InvalidConfig {
            field: "entryDomain",
            reason: "must contain at least two dot-separated lowercase DNS labels",
        });
    }
    for label in labels {
        if validate_dns_label(label, 63).is_err() {
            return Err(IdentityError::InvalidConfig {
                field: "entryDomain",
                reason: "every label must be a valid lowercase RFC 1123 DNS label (1..=63 chars)",
            });
        }
    }
    Ok(())
}

/// Typed errors for the identity service adapter and virtual SA JWKS reconciler.
///
/// No variant ever embeds bearer tokens, projected SA JWTs, kubeconfig private keys, or JWK
/// private key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    /// Invalid configuration or contract input (non-retryable).
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    /// A JWK carried forbidden private or symmetric key material (Invariant 3; non-retryable).
    PrivateKeyMaterialRejected { field: String },
    /// Fetched JWKS payload violated strict public JWKS contract validation.
    InvalidJwks { reason: &'static str },
    /// Virtual cluster kubeconfig or identity endpoint violated strict TLS / host security policy.
    InsecureTlsConfig { reason: &'static str },
    /// HTTP response exceeded the hard body size bound.
    ResponseTooLarge { limit_bytes: usize },
    /// Virtual cluster kubeconfig Secret was missing or unreadable.
    VirtualAccessSecretUnavailable {
        stream: String,
        status_code: Option<u16>,
    },
    /// Virtual cluster kubeconfig Secret was malformed or invalid.
    VirtualAccessSecretInvalid {
        stream: String,
        reason: &'static str,
    },
    /// Virtual cluster `/openid/v1/jwks` endpoint failed or timed out.
    VirtualJwksFetchFailed {
        stream: String,
        status_code: Option<u16>,
    },
    /// Controller projected ServiceAccount JWT file could not be read or was malformed.
    ProjectedTokenUnavailable { reason: &'static str },
    /// RFC 7523 token exchange with the identity service failed.
    TokenExchangeFailed {
        status_code: Option<u16>,
        reason: &'static str,
    },
    /// Identity service admin API request failed or returned an unexpected status.
    AdminApiFailed {
        operation: &'static str,
        status_code: Option<u16>,
        retryable: bool,
    },
    /// Target client in the identity service is owned by another Stream or operator.
    OwnershipConflict { stream: String },
    /// Refused Realm Group target matching the client-side defense-in-depth denylist (`/forgejo`,
    /// `realm-management`, OpenTofu-owned platform bootstrap roles, or traversal; `#209`).
    ForbiddenRealmGroup {
        target: String,
        reason: &'static str,
    },
    /// Host Stream inventory (the Stream namespaces or the control-plane pods) could not be listed.
    StreamInventoryFailed { status_code: Option<u16> },
    /// Deterministic serialization error.
    SerializationFailed { context: &'static str },
}

impl IdentityError {
    /// Stable machine-readable code for structured JSON logs and metrics.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "identity-config-invalid",
            Self::PrivateKeyMaterialRejected { .. } => "identity-private-key-rejected",
            Self::InvalidJwks { .. } => "identity-jwks-invalid",
            Self::InsecureTlsConfig { .. } => "identity-insecure-tls-rejected",
            Self::ResponseTooLarge { .. } => "identity-response-too-large",
            Self::VirtualAccessSecretUnavailable { .. } => "identity-virtual-access-unavailable",
            Self::VirtualAccessSecretInvalid { .. } => "identity-virtual-access-invalid",
            Self::VirtualJwksFetchFailed { .. } => "identity-virtual-jwks-fetch-failed",
            Self::ProjectedTokenUnavailable { .. } => "identity-projected-token-unavailable",
            Self::TokenExchangeFailed { .. } => "identity-token-exchange-failed",
            Self::AdminApiFailed { .. } => "identity-admin-api-failed",
            Self::OwnershipConflict { .. } => "identity-ownership-conflict",
            Self::ForbiddenRealmGroup { .. } => "identity-forbidden-realm-group",
            Self::StreamInventoryFailed { .. } => "identity-stream-inventory-failed",
            Self::SerializationFailed { .. } => "identity-serialization-failed",
        }
    }

    /// Error class separating non-retryable contract/policy rejections from retryable outages.
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfig { .. }
            | Self::PrivateKeyMaterialRejected { .. }
            | Self::InvalidJwks { .. }
            | Self::InsecureTlsConfig { .. }
            | Self::ResponseTooLarge { .. }
            | Self::VirtualAccessSecretInvalid { .. }
            | Self::OwnershipConflict { .. }
            | Self::ForbiddenRealmGroup { .. }
            | Self::SerializationFailed { .. } => ErrorClass::Invalid,
            Self::AdminApiFailed {
                retryable: false, ..
            } => ErrorClass::Invalid,
            // A refused assertion (wrong client, subject, audience or scope) stays refused until the
            // configuration changes; only timeouts, conflicts, throttling and 5xx are retried.
            Self::TokenExchangeFailed {
                status_code: Some(code),
                ..
            } if *code >= 400 && *code < 500 && !matches!(*code, 408 | 409 | 429) => {
                ErrorClass::Invalid
            }
            Self::VirtualAccessSecretUnavailable { .. }
            | Self::VirtualJwksFetchFailed { .. }
            | Self::ProjectedTokenUnavailable { .. }
            | Self::TokenExchangeFailed { .. }
            | Self::AdminApiFailed {
                retryable: true, ..
            }
            | Self::StreamInventoryFailed { .. } => ErrorClass::Unavailable,
        }
    }
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid identity configuration `{field}`: {reason}")
            }
            Self::PrivateKeyMaterialRejected { field } => write!(
                f,
                "refused JWKS containing forbidden private key material (`{field}`)"
            ),
            Self::InvalidJwks { reason } => write!(f, "invalid public JWKS payload: {reason}"),
            Self::InsecureTlsConfig { reason } => {
                write!(f, "refused insecure TLS configuration: {reason}")
            }
            Self::ResponseTooLarge { limit_bytes } => {
                write!(
                    f,
                    "HTTP response exceeded maximum size of {limit_bytes} bytes"
                )
            }
            Self::VirtualAccessSecretUnavailable {
                stream,
                status_code: Some(code),
            } => write!(
                f,
                "virtual access Secret for stream `{stream}` unavailable (HTTP {code})"
            ),
            Self::VirtualAccessSecretUnavailable {
                stream,
                status_code: None,
            } => write!(f, "virtual access Secret for stream `{stream}` unavailable"),
            Self::VirtualAccessSecretInvalid { stream, reason } => write!(
                f,
                "virtual access Secret for stream `{stream}` is invalid: {reason}"
            ),
            Self::VirtualJwksFetchFailed {
                stream,
                status_code: Some(code),
            } => write!(
                f,
                "fetching `/openid/v1/jwks` for stream `{stream}` failed (HTTP {code})"
            ),
            Self::VirtualJwksFetchFailed {
                stream,
                status_code: None,
            } => write!(f, "fetching `/openid/v1/jwks` for stream `{stream}` failed"),
            Self::ProjectedTokenUnavailable { reason } => {
                write!(
                    f,
                    "controller projected ServiceAccount token unavailable: {reason}"
                )
            }
            Self::TokenExchangeFailed {
                status_code: Some(code),
                reason,
            } => write!(f, "RFC 7523 token exchange failed (HTTP {code}): {reason}"),
            Self::TokenExchangeFailed {
                status_code: None,
                reason,
            } => write!(f, "RFC 7523 token exchange failed: {reason}"),
            Self::AdminApiFailed {
                operation,
                status_code: Some(code),
                ..
            } => write!(
                f,
                "identity admin API operation `{operation}` failed (HTTP {code})"
            ),
            Self::AdminApiFailed {
                operation,
                status_code: None,
                ..
            } => write!(f, "identity admin API operation `{operation}` failed"),
            Self::OwnershipConflict { stream } => write!(
                f,
                "identity client for stream `{stream}` is not owned by workspace-controller for that stream"
            ),
            Self::ForbiddenRealmGroup { target, reason } => write!(
                f,
                "refused forbidden Keycloak realm group `{target}`: {reason}"
            ),
            Self::StreamInventoryFailed {
                status_code: Some(code),
            } => write!(
                f,
                "listing Stream namespaces or control-plane pods for identity reconciliation failed (HTTP {code})"
            ),
            Self::StreamInventoryFailed { status_code: None } => {
                f.write_str("listing Stream namespaces or control-plane pods for identity reconciliation failed")
            }
            Self::SerializationFailed { context } => {
                write!(f, "JSON serialization failed during {context}")
            }
        }
    }
}

impl core::error::Error for IdentityError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_token_exchange_is_not_retried_but_outages_are() {
        let exchange = |status_code| IdentityError::TokenExchangeFailed {
            status_code,
            reason: "test",
        };
        for code in [400, 401, 403] {
            assert_eq!(exchange(Some(code)).class(), ErrorClass::Invalid);
        }
        for code in [Some(408), Some(429), Some(503), None] {
            assert_eq!(exchange(code).class(), ErrorClass::Unavailable);
        }
    }

    #[test]
    fn stream_sa_issuer_builds_and_validates_contract_format() {
        let stream = StreamName::parse("alpha-stream").unwrap();
        let issuer = StreamSaIssuer::for_stream(&stream, "streams.example.org").unwrap();
        assert_eq!(
            issuer.as_str(),
            "https://sa.alpha-stream.streams.example.org"
        );

        // Single-label domain rejected.
        assert_eq!(
            StreamSaIssuer::for_stream(&stream, "localhost")
                .unwrap_err()
                .code(),
            "identity-config-invalid"
        );
        // Uppercase domain rejected.
        assert_eq!(
            StreamSaIssuer::for_stream(&stream, "Streams.Example.Org")
                .unwrap_err()
                .code(),
            "identity-config-invalid"
        );
        // Over-214-char domain rejected.
        let long_domain = format!(
            "{}.{}.{}.example.org",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(80)
        );
        assert!(long_domain.len() > MAX_ENTRY_DOMAIN_LEN);
        assert_eq!(
            StreamSaIssuer::for_stream(&stream, &long_domain)
                .unwrap_err()
                .code(),
            "identity-config-invalid"
        );
    }
}
