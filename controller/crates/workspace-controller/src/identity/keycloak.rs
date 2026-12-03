//! Keycloak >= 26.6 [`IdentityAdapter`] implementation (`SPEC.md` §§5.7, 7.1, `W16`, `U5`).
//!
//! Feature: WS6
//!
//! Authenticates to the identity service using the controller's projected Kubernetes
//! ServiceAccount JWT via RFC 7523 (`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`,
//! zero static `client_secret`) and reconciles each Stream's static public JWKS as one `oidc`
//! identity provider for the unique issuer `https://sa.<stream>.<entry.domain>` plus one
//! `federated-jwt` client bound exclusively to that provider (Keycloak 26.8.2, `U5`).

use core::fmt;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use workspace_model::declarations::{InstallationSpec, McpManagedClientSpec};
use workspace_model::domain::StreamName;
use workspace_model::error::Redacted;
use workspace_model::quantities::{
    MAX_CORE_HOST_SERVICE_STREAMS, MAX_CORE_HOST_SERVICES, MAX_LOGIN_REDIRECT_URIS,
    is_derived_mcp_resource_uri_for_app_domain, is_dns_label, is_factory_name, is_group_claim,
    is_host_service_alias, is_host_service_audience, is_https_redirect_uri, is_kernel_audience,
    is_login_redirect_uri, is_mcp_scope, is_mcp_subject_dn, is_mcp_vendor_name,
    is_workload_subject, parse_pem_ca_bundle_with_limit,
};
use workspace_model::{
    MAX_MCP_CLOUD_CONNECTORS, MAX_MCP_CLOUD_REDIRECT_URIS, MAX_MCP_MANAGED_REDIRECT_URIS,
};

use crate::identity::adapter::{
    DeleteOutcome, IdentityAdapter, MAX_CLIENT_ID_LEN, StreamClientIdTemplate,
    StreamMcpRegistration, UpsertOutcome,
};
use crate::identity::e_auth::{
    AuthorityProjectionSource, StreamAuthorityGroupProjection, pseudonymous_subject_hash,
};
use crate::identity::groups::{
    CANONICAL_REALM_GROUP_SCHEME, DEFAULT_MAX_GROUP_PRUNES_PER_PASS,
    DEFAULT_MAX_MEMBERSHIP_PRUNES_PER_PASS, ExistingStreamChildGroup, GroupProtectionPolicy,
    MAX_ALLOWED_GROUP_PRUNES_PER_PASS, MAX_ALLOWED_MEMBERSHIP_PRUNES_PER_PASS,
    assert_group_membership_sync_allowed, assert_group_mutation_allowed,
    assert_group_prune_allowed, is_denied_realm_group_segment, plan_stream_realm_group_desired_set,
};
use crate::identity::jwks::{PublicJwks, is_valid_base64url};
use crate::identity::{IdentityError, StreamSaIssuer};
use crate::rbac::validate_group_scheme;

/// Standard Kubernetes projected ServiceAccount token mount path.
pub const DEFAULT_SA_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";

/// RFC 7523 section 2.2 JWT bearer client assertion type URI (`schemas/contracts/identity.schema.json`).
pub const RFC7523_JWT_BEARER_ASSERTION_TYPE: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Default timeout for each token-endpoint and Admin REST API HTTP request (*(Vorschlag)*).
pub const DEFAULT_KEYCLOAK_REQUEST_TIMEOUT: Duration = Duration::from_secs(4);

/// Default early-refresh margin before an exchanged bearer access token expires (*(Vorschlag)*).
pub const DEFAULT_TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(30);

/// Hard upper bound on token and Admin API response bodies (`1 MiB`, *(Vorschlag)*).
const MAX_ADMIN_RESPONSE_BYTES: usize = 1_048_576;

/// Hard upper bound on the controller projected ServiceAccount JWT file (`64 KiB`, *(Vorschlag)*).
const MAX_PROJECTED_TOKEN_BYTES: u64 = 65_536;

/// Hard upper bound on custom CA certificate PEM bundles accepted by the adapter (`1 MiB`, *(Vorschlag)*).
const MAX_CA_CERT_PEM_BYTES: usize = 1_048_576;

/// Upper bound on cached admin bearer token TTL even if a server advertises a longer lifetime
/// (`3600 s`, *(Vorschlag)*).
const MAX_CACHED_TOKEN_TTL_SECS: u64 = 3_600;

/// Conservative fallback TTL when a token response omits `expires_in` (`60 s`, *(Vorschlag)*).
const DEFAULT_FALLBACK_TOKEN_TTL_SECS: u64 = 60;

/// Client scope the controller requests for its admin token only: Keycloak 26.8.2 opens the admin
/// API to tokens carrying it, and it is optional on the controller's client, so a token of the same
/// client without it (as the Git service receives one) carries no admin audience or roles.
pub const ADMIN_API_SCOPE: &str = "kc-admin-api";

/// Keycloak client authenticator for assertions signed by a key of an identity provider.
///
/// Measured against Keycloak 26.8.2 (`U5`): `client-jwt` requires `iss == sub == client_id` and
/// refuses a service-account token, so each Stream gets an identity provider holding its issuer
/// and static key set, and a `federated-jwt` client bound to that provider and one subject.
pub const FEDERATED_JWT_AUTHENTICATOR: &str = "federated-jwt";

/// Keycloak client attribute naming the identity provider (its alias) that signs assertions.
pub const ATTR_JWT_CREDENTIAL_ISSUER: &str = "jwt.credential.issuer";

/// Keycloak client attribute naming the one assertion `sub` the client accepts.
pub const ATTR_JWT_CREDENTIAL_SUB: &str = "jwt.credential.sub";

/// Default subject of the virtual service account whose token a Stream's client accepts:
/// `workload` in namespace `default` inside the virtual cluster *(Vorschlag)*; Keycloak binds one
/// exact subject per `federated-jwt` client (`installation.identity.workloadSubject`).
pub const STREAM_WORKLOAD_SUBJECT: &str = workspace_model::quantities::DEFAULT_WORKLOAD_SUBJECT;

/// Default subject of the virtual service account whose token a Stream's RFC 8693 human
/// token-exchange client (`stream-<name>-kernel`, `W5`) accepts *(Vorschlag)*.
///
/// Strictly distinct from [`STREAM_WORKLOAD_SUBJECT`] because Keycloak 26.8.2's
/// `DefaultClientAssertionStrategy` / `DefaultAlternativeLookupProvider` resolves `federated-jwt`
/// clients uniquely by `(jwt.credential.issuer, jwt.credential.sub)` and returns `401` if two
/// enabled clients in the same realm share the same pair.
pub const STREAM_KERNEL_EXCHANGE_SUBJECT: &str =
    workspace_model::quantities::DEFAULT_KERNEL_EXCHANGE_SUBJECT;

/// Default subject of the virtual service account whose token a Stream's RFC 8693 MCP
/// token-exchange client (`stream-<name>-mcp-kernel`, `W5`, `UX-1a`) accepts *(Vorschlag)*.
///
/// Strictly distinct from both [`STREAM_WORKLOAD_SUBJECT`] and [`STREAM_KERNEL_EXCHANGE_SUBJECT`].
pub const STREAM_MCP_EXCHANGE_SUBJECT: &str =
    workspace_model::quantities::DEFAULT_MCP_EXCHANGE_SUBJECT;

/// Keycloak identity provider type that accepts a static key set (`useJwksUrl=false`), so the
/// identity service needs no network path to a virtual API server (`SPEC.md` §5.7).
pub const IDP_PROVIDER_ID: &str = "oidc";

/// Oldest client assertion (`now - iat`, seconds) the identity provider accepts: the 10-minute
/// assertion lifetime of `SPEC.md` §7.1. Keycloak's default for an `oidc` provider is 300 s, which
/// a projected token refreshed at 80 % of 600 s would outlive.
pub const CLIENT_ASSERTION_MAX_AGE_SECS: &str = "600";

/// Ownership attribute recording the Stream name owning this client or identity provider
/// (*(Vorschlag)*).
pub const ATTR_WORKSPACE_STREAM: &str = "workspace.stream";

/// Ownership attribute recording the Stream issuer on the client (`jwt.credential.issuer` holds
/// the identity provider alias, *(Vorschlag)*).
pub const ATTR_WORKSPACE_ISSUER: &str = "workspace.issuer";

/// Ownership marker preventing deletion or mutation of operator-managed clients (*(Vorschlag)*).
pub const ATTR_WORKSPACE_MANAGED_BY: &str = "workspace.managed-by";

/// Expected value of [`ATTR_WORKSPACE_MANAGED_BY`].
pub const WORKSPACE_CONTROLLER_OWNER: &str = "workspace-controller";

/// Ownership attribute distinguishing per-Stream human PKCE login clients from workload clients.
pub const ATTR_WORKSPACE_CLIENT_ROLE: &str = "workspace.client-role";

/// Value of [`ATTR_WORKSPACE_CLIENT_ROLE`] on a Stream's public PKCE human login client
/// (`stream-<name>-login`, `SPEC.md` §§5.7, 7.1, `D19`, `W15`).
pub const CLIENT_ROLE_HUMAN_LOGIN: &str = "human-login";

/// Value of [`ATTR_WORKSPACE_CLIENT_ROLE`] on a Stream's confidential RFC 8693 human
/// token-exchange client (`stream-<name>-kernel`, `SPEC.md` §§5.7, 7.1, `D19`, `W5`).
pub const CLIENT_ROLE_KERNEL_EXCHANGE: &str = "kernel-token-exchange";

/// Value of [`ATTR_WORKSPACE_CLIENT_ROLE`] on a Stream's public PKCE application login client
/// (`stream-<name>-apps`, `SPEC.md` §§5.7, 5.9).
pub const CLIENT_ROLE_APP_LOGIN: &str = "app-login";

/// Value of [`ATTR_WORKSPACE_CLIENT_ROLE`] on a Stream's public loopback PKCE MCP/CLI client
/// (`stream-<name>-mcp`, `SPEC.md` §§5.7, 5.9, `UX-1a`).
pub const CLIENT_ROLE_MCP_PUBLIC: &str = "mcp-public";

/// Value of [`ATTR_WORKSPACE_CLIENT_ROLE`] on a Stream's presenter-bound RFC 8705 §3 mTLS
/// managed corporate MCP client (`stream-<name>-mcp-managed`, `UX-1a`).
pub const CLIENT_ROLE_MCP_MANAGED: &str = "mcp-managed";

/// Value of [`ATTR_WORKSPACE_CLIENT_ROLE`] on a Stream's opt-in hosted cloud AI connector client
/// (`stream-<name>-mcp-cloud-<vendor>`, `UX-1a`).
pub const CLIENT_ROLE_MCP_CLOUD: &str = "mcp-cloud";

/// Value of [`ATTR_WORKSPACE_CLIENT_ROLE`] on a Stream's confidential RFC 8693 MCP kernel
/// token-exchange client (`stream-<name>-mcp-kernel`, `UX-1a`).
pub const CLIENT_ROLE_MCP_KERNEL_EXCHANGE: &str = "mcp-kernel-token-exchange";

/// Value of [`ATTR_WORKSPACE_CLIENT_ROLE`] on a Stream's dedicated confidential RFC 8693
/// host-service token-exchange client (`stream-<name>-host-<alias>`, `SPEC.md` §§5.7, 7.1, `D19`).
pub const CLIENT_ROLE_HOST_SERVICE_EXCHANGE: &str = "host-service-token-exchange";

/// Exact RFC 8252 §8.6 loopback redirect URI registered on `stream-<name>-mcp` (zero wildcards;
/// Keycloak permits any ephemeral port on `127.0.0.1` with exact path `/callback`).
pub const MCP_LOOPBACK_REDIRECT_URI: &str = "http://127.0.0.1/callback";

/// Optional OAuth 2.1 scope admitting read-only MCP/CLI operations (`UX-1a`).
pub const MCP_SCOPE_READ: &str = "nexus:mcp:read";

/// Optional OAuth 2.1 scope admitting draft creation/editing MCP/CLI operations (`UX-1a`).
pub const MCP_SCOPE_DRAFT: &str = "nexus:mcp:draft";

/// Optional OAuth 2.1 scope admitting upload MCP/CLI operations (`UX-1a`).
pub const MCP_SCOPE_UPLOAD: &str = "nexus:upload";

/// All three optional operation-specific MCP/CLI OAuth 2.1 scopes (`UX-1a`).
pub const MCP_ALL_SCOPES: [&str; 3] = [MCP_SCOPE_READ, MCP_SCOPE_DRAFT, MCP_SCOPE_UPLOAD];

/// Hardcoded `nexus_channel` claim stamped on isolated first-party application and kernel
/// exchange tokens (`stream-<name>-apps` and `stream-<name>-kernel` ONLY when
/// `stream.isolatedConfirmationOrigin == true`, `W5`, `W7`, `UX-1a`).
pub const CHANNEL_FIRST_PARTY: &str = "first-party";

/// Hardcoded `nexus_channel` claim stamped on public loopback PKCE MCP/CLI tokens
/// (`stream-<name>-mcp`, `UX-1a`).
pub const CHANNEL_MCP_PUBLIC: &str = "mcp-public";

/// Hardcoded `nexus_channel` claim stamped on X.509 mTLS-authenticated managed corporate MCP/CLI
/// tokens (`stream-<name>-mcp-managed`, `UX-1a`).
pub const CHANNEL_MCP_MANAGED: &str = "mcp-managed";

/// Hardcoded `nexus_channel` claim stamped on opt-in cloud AI connector MCP tokens
/// (`stream-<name>-mcp-cloud-<vendor>`, `UX-1a`).
pub const CHANNEL_MCP_CLOUD: &str = "mcp-cloud";

/// Hardcoded `nexus_channel` claim stamped on MCP/CLI RFC 8693 exchanged kernel tokens
/// (`stream-<name>-mcp-kernel`, `W5`, `UX-1a`).
pub const CHANNEL_MCP: &str = "mcp";

/// `client_trust_tier` claim for public loopback PKCE MCP/CLI clients (`UX-1a`).
pub const TRUST_TIER_PUBLIC_LOOPBACK: &str = "public-loopback";

/// `client_trust_tier` claim for X.509 mTLS-authenticated managed corporate clients (`UX-1a`).
pub const TRUST_TIER_MANAGED_MTLS: &str = "managed-mtls";

/// `client_trust_tier` claim for opt-in hosted cloud AI connector clients (`UX-1a`).
pub const TRUST_TIER_CLOUD_CONNECTOR: &str = "cloud-connector";

/// Keycloak client authenticator enforcing X.509 client-certificate authentication (`RFC 8705`).
pub const CLIENT_AUTH_X509: &str = "client-x509";

/// Keycloak client attribute binding access tokens to the presenter's TLS client certificate
/// thumbprint (`cnf.x5t#S256`, RFC 8705 §3). Kept `"false"` in Phase 1 on
/// `stream-<name>-mcp-managed` so Keycloak 26.8.2 `StandardTokenExchangeProvider` admits RFC 8693
/// exchange via `stream-<name>-mcp-kernel`.
pub const ATTR_TLS_CLIENT_CERT_BOUND_ACCESS_TOKENS: &str =
    "tls.client.certificate.bound.access.tokens";

/// Keycloak `client-x509` attribute matching the presenter certificate's exact subject DN.
pub const ATTR_X509_SUBJECTDN: &str = "x509.subjectdn";

/// Keycloak `client-x509` attribute disabling Java regex evaluation on `x509.subjectdn` (Keycloak
/// defaults this to `"true"` when omitted; must be pinned to `"false"` for exact DN matching).
pub const ATTR_X509_ALLOW_REGEX: &str = "x509.allow.regex.pattern.comparison";

/// Default lowest data class (`installation.dataClasses[0]`) capping public loopback MCP clients.
pub const DEFAULT_LOWEST_DATA_CLASS: &str = "normal";

/// Default hosted-model clearance (`installation.hostedModelClearance`) capping cloud connectors.
pub const DEFAULT_HOSTED_MODEL_CLEARANCE: &str = "normal";

/// Keycloak client attribute enforcing PKCE code challenge method (`S256`).
pub const ATTR_PKCE_CODE_CHALLENGE_METHOD: &str = "pkce.code.challenge.method";

/// Required PKCE code challenge method (`S256`, RFC 7636).
pub const LOGIN_PKCE_METHOD: &str = "S256";

/// Keycloak 26 client attribute declaring allowed OIDC RP-Initiated Logout
/// `post_logout_redirect_uri` values on `stream-<name>-apps` (`SPEC.md` §§5.8, 5.9, `WS-UX-3`).
pub const ATTR_POST_LOGOUT_REDIRECT_URIS: &str = "post.logout.redirect.uris";

/// Keycloak client attribute bounding access and ID token lifetime in seconds (`SPEC.md` §7.1).
pub const ATTR_ACCESS_TOKEN_LIFESPAN: &str = "access.token.lifespan";

/// Maximum human workspace token lifetime in seconds (`900 s` = 15 minutes, `SPEC.md` §7.1).
pub const LOGIN_ACCESS_TOKEN_LIFESPAN_SECS: &str = "900";

/// Short-lived kernel edge access-token lifetime in seconds on `stream-<name>-kernel`
/// (`300 s` = 5 minutes, bounded within `SPEC.md` §7.1's 900 s ceiling, *(Vorschlag)*).
pub const KERNEL_EXCHANGE_ACCESS_TOKEN_LIFESPAN_SECS: &str = "300";

/// Keycloak 26.2+ client attribute enabling Standard Token Exchange (RFC 8693 V2).
pub const ATTR_STANDARD_TOKEN_EXCHANGE_ENABLED: &str = "standard.token.exchange.enabled";

/// Keycloak 26 client attribute controlling whether Standard Token Exchange may issue refresh
/// tokens (`"NO"` disables refresh-token issuance on exchanged kernel tokens).
pub const ATTR_STANDARD_TOKEN_EXCHANGE_REFRESH_ENABLED: &str =
    "standard.token.exchange.enableRefreshRequestedTokenType";

/// Keycloak 26 client attribute controlling whether exchanged tokens may outlive `subject_token.exp`
/// (`"false"` caps exchanged token `exp` at `subject_token.exp`).
pub const ATTR_STANDARD_TOKEN_EXCHANGE_ALLOW_EXPIRATION_AFTER_SUBJECT: &str =
    "standard.token.exchange.allowTokenExpirationAfterSubjectTokenExpiration";

/// Keycloak client attribute controlling whether refresh tokens are enabled at all for the client.
pub const ATTR_USE_REFRESH_TOKENS: &str = "use.refresh.tokens";

/// RFC 8693 OAuth 2.0 Token Exchange grant type URI.
pub const RFC8693_TOKEN_EXCHANGE_GRANT_TYPE: &str =
    "urn:ietf:params:oauth:grant-type:token-exchange";

/// RFC 8693 access-token type URI used for both `subject_token_type` and `requested_token_type`.
pub const RFC8693_ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

/// Default OIDC group claim name (`installation.identity.groupClaim`).
pub const DEFAULT_GROUP_CLAIM: &str = "groups";

/// Default loopback OAuth 2.0 redirect URIs for `kubectl oidc-login` PKCE login clients
/// (`SPEC.md` §§4.2, 5.7, *(Vorschlag)*).
pub const DEFAULT_LOGIN_REDIRECT_URIS: [&str; 2] =
    ["http://localhost:8000", "http://localhost:18000"];

/// Protocol mapper name emitting `aud: stream-<name>` on ID and access tokens (`D19`, `W15`).
pub const MAPPER_STREAM_AUDIENCE: &str = "stream-audience";

/// Protocol mapper name emitting full group paths under `installation.identity.groupClaim`.
pub const MAPPER_STREAM_GROUPS: &str = "stream-groups";

/// Protocol mapper name emitting boolean `human: true` on human login tokens.
pub const MAPPER_STREAM_HUMAN: &str = "stream-human";

/// Protocol mapper name on `stream-<name>-apps` emitting full group paths under
/// `installation.identity.groupClaim` (read by the login proxy's `--allowed-group`, `SPEC.md` §5.9).
pub const MAPPER_APP_GROUPS: &str = "app-groups";

/// Protocol mapper name on `stream-<name>-apps` emitting boolean `human: true`.
pub const MAPPER_APP_HUMAN: &str = "app-human";

/// Protocol mapper name on `stream-<name>-apps` emitting the user's username into the standard
/// OIDC `preferred_username` claim on ID token, access token, and userinfo (`SPEC.md` §§5.7, 5.9).
/// Display identity and Git-author attribution only; authorization remains strictly bound to `sub`
/// and groups/roles, and the installation base keeps `editUsernameAllowed: false` on the realm.
pub const MAPPER_APP_PREFERRED_USERNAME: &str = "app-preferred-username";

/// Protocol mapper name on `stream-<name>-apps` emitting `aud: stream-<name>-kernel` on the access
/// token only, which Keycloak's standard token exchange requires of the `subject_token` that
/// `stream-<name>-kernel` exchanges (`SPEC.md` §5.9).
pub const MAPPER_APP_KERNEL_EXCHANGE_AUDIENCE: &str = "app-kernel-exchange-audience";

/// Protocol mapper name prefix on `stream-<name>-apps` emitting `aud: stream-<name>-host-<alias>`
/// on the access token only so first-party `stream-<name>-apps` tokens (and never MCP tokens) may
/// be exchanged at the dedicated host-service client (`D19`, `SPEC.md` §§5.7, 5.9).
pub const MAPPER_APP_HOST_SERVICE_EXCHANGE_AUDIENCE_PREFIX: &str = "app-host-service-exchange-";

/// Protocol mapper name on `stream-<name>-apps` emitting `nexus_channel: "first-party"` when
/// `stream.isolatedConfirmationOrigin == true`.
pub const MAPPER_APP_CHANNEL: &str = "app-channel";

/// Protocol mapper name on `stream-<name>-kernel` emitting `aud: <core.kernelAudience>` onto
/// exchanged access tokens (`D19`, `W5`).
pub const MAPPER_KERNEL_AUDIENCE: &str = "kernel-audience";

/// Protocol mapper name on `stream-<name>-host-<alias>` emitting exact single
/// `aud: <core.hostServices[].audience>` onto exchanged access tokens (`D19`, `SPEC.md` §§5.7, 7.1).
pub const MAPPER_HOST_SERVICE_AUDIENCE: &str = "host-service-audience";

/// Protocol mapper name on `stream-<name>-host-<alias>` emitting full group paths under `roles`
/// onto exchanged access tokens (`SPEC.md` §5.7).
pub const MAPPER_HOST_SERVICE_ROLES: &str = "host-service-roles";

/// Protocol mapper name on `stream-<name>-host-<alias>` emitting boolean `human: true` onto
/// exchanged access tokens (`SPEC.md` §5.7).
pub const MAPPER_HOST_SERVICE_HUMAN: &str = "host-service-human";

/// Protocol mapper name on `stream-<name>-kernel` emitting full group paths under `roles` onto
/// exchanged access tokens (`W5`, `nexus_v2` `edge.rs`).
pub const MAPPER_KERNEL_ROLES: &str = "kernel-roles";

/// Protocol mapper name on `stream-<name>-kernel` emitting boolean `human: true` onto exchanged
/// access tokens (`W5`, `nexus_v2` `edge.rs`).
pub const MAPPER_KERNEL_HUMAN: &str = "kernel-human";

/// Protocol mapper name on `stream-<name>-kernel` emitting `nexus_channel: "first-party"` when
/// `stream.isolatedConfirmationOrigin == true`.
pub const MAPPER_KERNEL_CHANNEL: &str = "kernel-channel";

/// Protocol mapper names for `stream-<name>-mcp`, `stream-<name>-mcp-managed`, and
/// `stream-<name>-mcp-cloud-<vendor>` (`UX-1a`).
pub const MAPPER_MCP_RESOURCE_AUDIENCE: &str = "mcp-resource-audience";
pub const MAPPER_MCP_KERNEL_EXCHANGE_AUDIENCE: &str = "mcp-kernel-exchange-audience";
pub const MAPPER_MCP_HUMAN: &str = "mcp-human";
pub const MAPPER_MCP_CHANNEL: &str = "mcp-channel";
pub const MAPPER_MCP_TRUST_TIER: &str = "mcp-trust-tier";
pub const MAPPER_MCP_DESTINATION_CLEARANCE: &str = "mcp-destination-clearance";
pub const MAPPER_MCP_APPLICATION_ROLES: &str = "mcp-application-roles";

/// Protocol mapper names for `stream-<name>-mcp-kernel` (`UX-1a`, `#209`): unified onto canonical
/// `/{factory}/{stream}/{role}` Realm Groups via `oidc-group-membership-mapper` mirroring
/// `stream-<name>-kernel` (`MAPPER_KERNEL_ROLES`).
pub const MAPPER_MCP_KERNEL_AUDIENCE: &str = "mcp-kernel-audience";
pub const MAPPER_MCP_KERNEL_HUMAN: &str = "mcp-kernel-human";
pub const MAPPER_MCP_KERNEL_CHANNEL: &str = "mcp-kernel-channel";
/// Canonical `oidc-group-membership-mapper` emitting full Realm Group paths under `claims["roles"]`
/// (`/<factory>/<stream>/<role>`, identical to `stream-<name>-kernel`, `#209`).
pub const MAPPER_MCP_KERNEL_ROLES: &str = "mcp-kernel-roles";

/// Default `installation.identity.groupScheme` template used to derive canonical
/// `/{factory}/{stream}/{role}` Keycloak Realm Groups (`#209`).
pub const DEFAULT_GROUP_SCHEME: &str = "/{factory}/{stream}/{role}";

/// Sole Keycloak default client scope permitted on `stream-<name>-login` and
/// `stream-<name>-kernel` (`basic` emits the standard `sub` claim in Keycloak 25+/26 while
/// blocking realm-default `roles`, `web-origins`, `kc-admin-api`, or custom audience scopes from
/// leaking under D19).
pub const LOGIN_DEFAULT_CLIENT_SCOPE: &str = "basic";

/// Keycloak client attribute enabling lightweight access tokens (which strips non-lightweight
/// protocol mappers such as `kernel-audience`, `kernel-roles`, and `kernel-human`; must stay
/// `"false"` on `stream-<name>-kernel`).
pub const ATTR_USE_LIGHTWEIGHT_ACCESS_TOKEN: &str = "client.use.lightweight.access.token.enabled";

/// Keycloak client attributes enabling alternative OAuth 2.0 grant flows (RFC 8628 Device Grant,
/// CIBA, RFC 8693 Standard Token Exchange, RFC 7523 JWT Authorization Grant) that must remain
/// disabled on `stream-<name>` and `stream-<name>-login` so PKCE `S256`, `redirectUris`, and D19
/// isolation cannot be bypassed.
const FORBIDDEN_GRANT_ATTRS: [&str; 4] = [
    "oauth2.device.authorization.grant.enabled",
    "oidc.ciba.grant.enabled",
    ATTR_STANDARD_TOKEN_EXCHANGE_ENABLED,
    "oauth2.jwt.authorization.grant.enabled",
];

/// Non-token-exchange alternative OAuth grant attributes that must remain disabled on
/// `stream-<name>-kernel` (where only `standard.token.exchange.enabled` is `"true"`).
const FORBIDDEN_KERNEL_EXCHANGE_GRANT_ATTRS: [&str; 3] = [
    "oauth2.device.authorization.grant.enabled",
    "oidc.ciba.grant.enabled",
    "oauth2.jwt.authorization.grant.enabled",
];

/// Top-level client URL fields that must remain empty/absent on controller-managed clients so
/// drifted backchannel/admin URLs cannot redirect callbacks.
const EMPTY_CLIENT_URL_FIELDS: [&str; 3] = ["rootUrl", "baseUrl", "adminUrl"];

/// Non-base top-level client URL fields that always stay empty/absent even on browser OIDC clients
/// (`stream-<name>-apps`) carrying an explicit canonical `baseUrl` (`SPEC.md` §§5.7, 5.9).
const EMPTY_NON_BASE_CLIENT_URL_FIELDS: [&str; 2] = ["rootUrl", "adminUrl"];

/// One validated optional `installation.core.hostServices[]` target JWT audience rule reconciled as
/// a dedicated confidential RFC 8693 exchange client `stream-<name>-host-<alias>` (`SPEC.md`
/// §§4.2, 5.7, 7.1, `D19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostServiceAudienceRule {
    /// Unique host-service alias (`1..=32` char RFC 1035 label, distinct from `gateway`/`telemetry`/`kernel`).
    pub alias: String,
    /// Target D19 JWT audience string (`1..=256` visible ASCII, never `stream-*`, `forgejo`, or Keycloak built-ins).
    pub audience: String,
    /// Optional non-empty list of Stream names; when `None`, applies to all `usesKernel: true` Streams.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams: Option<Vec<String>>,
    /// Optional virtual cluster namespace (`workloadNamespace`) determining the derived
    /// `system:serviceaccount:<ns>:host-exchange-<alias>` subject; falls back to the namespace of
    /// `kernelExchangeSubject` when omitted.
    #[serde(
        default,
        rename = "workloadNamespace",
        skip_serializing_if = "Option::is_none"
    )]
    pub workload_namespace: Option<String>,
}

impl HostServiceAudienceRule {
    /// Returns true when this host-service audience rule applies to `stream`.
    #[must_use]
    pub fn applies_to_stream(&self, stream: &StreamName) -> bool {
        match self.streams {
            None => true,
            Some(ref allowed) => allowed.iter().any(|s| s == stream.as_str()),
        }
    }

    /// Derives the unique virtual ServiceAccount subject
    /// `system:serviceaccount:<ns>:host-exchange-<alias>` bound to `stream-<name>-host-<alias>`
    /// (required because Keycloak 26.8.2 `DefaultClientAssertionStrategy` looks up `federated-jwt`
    /// clients strictly by `(jwt.credential.issuer, jwt.credential.sub)`).
    #[must_use]
    pub fn exchange_subject(&self, kernel_exchange_subject: &str) -> Option<String> {
        let ns = match self.workload_namespace.as_deref() {
            Some(wl_ns) => wl_ns,
            None => {
                let rest = kernel_exchange_subject.strip_prefix("system:serviceaccount:")?;
                let (ke_ns, _) = rest.split_once(':')?;
                ke_ns
            }
        };
        Some(format!(
            "system:serviceaccount:{ns}:host-exchange-{}",
            self.alias
        ))
    }
}

/// Configuration for [`KeycloakIdentityAdapter`] (`SPEC.md` §§4.2, 7.1, `W7`).
#[derive(Clone)]
pub struct KeycloakAdapterConfig {
    /// Identity Admin API base URL (`installation.identity.adminUrl`, e.g.
    /// `https://id.example.org/admin/realms/<realm>`).
    pub admin_url: String,
    /// OAuth 2.0 / OIDC token endpoint for RFC 7523 client-assertion exchange (derived from
    /// `installation.identity.issuer` as `<issuer>/protocol/openid-connect/token` by default).
    pub token_endpoint: String,
    /// Controller's own OAuth client identifier (`installation.controller.identityClientId`).
    pub controller_client_id: String,
    /// Filesystem path to the controller's projected Kubernetes ServiceAccount JWT.
    pub sa_token_path: PathBuf,
    /// Universal per-Stream client identifier template (must contain `{stream}` plus a static
    /// prefix or suffix).
    pub client_id_template: StreamClientIdTemplate,
    /// The one virtual service-account subject each Stream's client accepts
    /// (`installation.identity.workloadSubject`).
    pub workload_subject: String,
    /// The one virtual service-account subject each Stream's RFC 8693 human token-exchange client
    /// (`stream-<name>-kernel`, `W5`) accepts (`installation.identity.kernelExchangeSubject`),
    /// required to differ from `workload_subject` when `kernel_audience` is configured.
    pub kernel_exchange_subject: String,
    /// The one virtual service-account subject each Stream's RFC 8693 MCP token-exchange client
    /// (`stream-<name>-mcp-kernel`, `W5`, `UX-1a`) accepts (`installation.identity.mcpExchangeSubject`),
    /// required to differ from both `workload_subject` and `kernel_exchange_subject` when
    /// `kernel_audience` is configured.
    pub mcp_exchange_subject: String,
    /// Lowest declared data class (`installation.dataClasses[0]`) capping public loopback MCP
    /// clients (`stream-<name>-mcp`, `UX-1a`).
    pub lowest_data_class: String,
    /// Installation hosted-model clearance (`installation.hostedModelClearance`) capping opt-in
    /// cloud AI connectors (`stream-<name>-mcp-cloud-<vendor>`, `UX-1a`).
    pub hosted_model_clearance: String,
    /// OIDC claim name carrying group paths (`installation.identity.groupClaim`), mapped onto each
    /// Stream's public PKCE login client (`stream-<name>-login`).
    pub group_claim: String,
    /// Optional installation Factory name (`installation.factory`) used together with
    /// `group_scheme` to deterministically derive and reconcile canonical
    /// `/{factory}/{stream}/{role}` Keycloak Realm Groups (`#209`).
    pub factory_name: Option<String>,
    /// Universal group path template (`installation.identity.groupScheme`, default
    /// `"/{factory}/{stream}/{role}"`).
    pub group_scheme: String,
    /// Whether `workspace-controller` declaratively reconciles non-protected canonical
    /// `/{factory}/{stream}/{role}` Keycloak Realm Groups under pre-existing OpenTofu-owned
    /// `/{factory}/{stream}` parent groups (`true` by default; `WORKSPACE_CONTROLLER_IDENTITY_RECONCILE_GROUPS`).
    pub reconcile_realm_groups: bool,
    /// Whether FGAP v2 desired-set group pruning (`DELETE /groups/{id}` for stale non-B3A/non-B4
    /// leaf groups under `/{factory}/{stream}`) is enabled (`true` by default; `D-12`,
    /// `WORKSPACE_CONTROLLER_IDENTITY_PRUNE_STALE_GROUPS`).
    pub prune_stale_realm_groups: bool,
    /// Blast-radius cap on stale leaf Realm Groups pruned in one Stream reconcile pass
    /// (`1..=100`, default `25`; `WORKSPACE_CONTROLLER_IDENTITY_MAX_GROUP_PRUNES_PER_PASS`).
    pub max_group_prunes_per_pass: usize,
    /// Blast-radius cap on stale user memberships removed across managed groups in one Stream
    /// reconcile pass (`1..=500`, default `50`;
    /// `WORKSPACE_CONTROLLER_IDENTITY_MAX_MEMBERSHIP_PRUNES_PER_PASS`).
    pub max_membership_prunes_per_pass: usize,
    /// Opt-in flag enabling live `e_auth` group & membership projection sync
    /// (`POST /v1/authority/directory` over SPIFFE mTLS, `false` by default; `D-12`,
    /// `WORKSPACE_CONTROLLER_IDENTITY_E_AUTH_SYNC_ENABLED`).
    pub e_auth_sync_enabled: bool,
    /// Additional installation-configured `B3A` statutory role slugs protected from pruning and
    /// membership sync (merged on top of canonical `betriebsrat`/`sbv`/`jav`).
    pub extra_protected_b3a_roles: BTreeSet<String>,
    /// Additional installation-configured `B4` Tier-0 role slugs protected from pruning and
    /// membership sync.
    pub extra_protected_b4_roles: BTreeSet<String>,
    /// OAuth 2.0 redirect URIs configured on each Stream's public PKCE login client
    /// (`installation.identity.loginRedirectUris`, defaulting to [`DEFAULT_LOGIN_REDIRECT_URIS`]).
    pub login_redirect_uris: Vec<String>,
    /// Optional kernel Client API edge audience (`installation.core.kernelAudience`, `D19`, `W5`).
    /// `None` in standalone mode (`installation.core` omitted), preventing creation of any
    /// `stream-<name>-kernel` token-exchange client.
    pub kernel_audience: Option<String>,
    /// Optional per-host-service D19 target JWT audiences (`installation.core.hostServices[]`)
    /// reconciled as dedicated confidential RFC 8693 clients `stream-<name>-host-<alias>` on
    /// matching `usesKernel: true` Streams so `stream-<name>-kernel` remains strictly kernel-only
    /// and every exchanged host-service token carries exact single `aud` even when `audience=` is
    /// omitted (`SPEC.md` §§5.7, 7.1).
    pub host_service_audiences: Vec<HostServiceAudienceRule>,
    /// Optional application domain (`installation.entry.appDomain`, `SPEC.md` §5.9): the only
    /// redirect URI of `stream-<name>-apps` is `https://<stream>.<app_domain>[:<app_entry_port>]/oauth2/callback`.
    pub app_domain: Option<String>,
    /// External HTTPS port for `stream-<name>-apps` redirect URI (`installation.connect.entryPort`,
    /// defaulting to `443`, omitted in the URL when `443`; `SPEC.md` §§5.8, 5.9).
    pub app_entry_port: u16,
    /// Optional custom PEM CA bundle for verifying TLS certificates on `admin_url` and
    /// `token_endpoint` (`None` uses the OS platform trust store; TLS verification is never
    /// disabled).
    pub ca_cert_pem: Option<Vec<u8>>,
    /// Bounded HTTP timeout for every outbound token or Admin API request.
    pub request_timeout: Duration,
    /// Refresh cached admin access token this far ahead of expiry.
    pub token_refresh_margin: Duration,
    allow_loopback_http: bool,
}

impl KeycloakAdapterConfig {
    /// Constructs a production HTTPS-only configuration with an explicit token endpoint.
    #[must_use]
    pub fn new(
        admin_url: impl Into<String>,
        token_endpoint: impl Into<String>,
        controller_client_id: impl Into<String>,
    ) -> Self {
        Self {
            admin_url: admin_url.into(),
            token_endpoint: token_endpoint.into(),
            controller_client_id: controller_client_id.into(),
            sa_token_path: PathBuf::from(DEFAULT_SA_TOKEN_PATH),
            client_id_template: StreamClientIdTemplate::default(),
            workload_subject: STREAM_WORKLOAD_SUBJECT.to_owned(),
            kernel_exchange_subject: STREAM_KERNEL_EXCHANGE_SUBJECT.to_owned(),
            mcp_exchange_subject: STREAM_MCP_EXCHANGE_SUBJECT.to_owned(),
            lowest_data_class: DEFAULT_LOWEST_DATA_CLASS.to_owned(),
            hosted_model_clearance: DEFAULT_HOSTED_MODEL_CLEARANCE.to_owned(),
            group_claim: DEFAULT_GROUP_CLAIM.to_owned(),
            factory_name: None,
            group_scheme: DEFAULT_GROUP_SCHEME.to_owned(),
            reconcile_realm_groups: true,
            prune_stale_realm_groups: true,
            max_group_prunes_per_pass: DEFAULT_MAX_GROUP_PRUNES_PER_PASS,
            max_membership_prunes_per_pass: DEFAULT_MAX_MEMBERSHIP_PRUNES_PER_PASS,
            e_auth_sync_enabled: false,
            extra_protected_b3a_roles: BTreeSet::new(),
            extra_protected_b4_roles: BTreeSet::new(),
            login_redirect_uris: DEFAULT_LOGIN_REDIRECT_URIS
                .iter()
                .map(|uri| (*uri).to_owned())
                .collect(),
            kernel_audience: None,
            host_service_audiences: Vec::new(),
            app_domain: None,
            app_entry_port: 443,
            ca_cert_pem: None,
            request_timeout: DEFAULT_KEYCLOAK_REQUEST_TIMEOUT,
            token_refresh_margin: DEFAULT_TOKEN_REFRESH_MARGIN,
            allow_loopback_http: false,
        }
    }

    /// Constructs a production HTTPS-only configuration directly from `installation.yaml` fields
    /// (`identity.adminUrl`, `identity.issuer`, and `controller.identityClientId`, `SPEC.md` §4.2),
    /// deriving the Keycloak token endpoint `<issuer>/protocol/openid-connect/token`.
    #[must_use]
    pub fn from_installation(
        admin_url: impl Into<String>,
        issuer_url: &str,
        controller_client_id: impl Into<String>,
    ) -> Self {
        let trimmed_issuer = issuer_url.trim_end_matches('/');
        let token_endpoint = format!("{trimmed_issuer}/protocol/openid-connect/token");
        Self::new(admin_url, token_endpoint, controller_client_id)
    }

    /// Constructs a production HTTPS-only configuration from a validated [`InstallationSpec`],
    /// wiring `groupClaim`, optional `workloadSubject`, optional `loginRedirectUris`, and optional
    /// inline `certificateAuthority` PEM directly (`SPEC.md` §§4.2, 5.7).
    #[must_use]
    pub fn from_installation_spec(spec: &InstallationSpec) -> Self {
        let mut cfg = Self::from_installation(
            spec.identity.admin_url.clone(),
            &spec.identity.issuer,
            spec.controller.identity_client_id.clone(),
        );
        cfg.group_claim.clone_from(&spec.identity.group_claim);
        cfg.factory_name = Some(spec.factory.clone());
        cfg.group_scheme.clone_from(&spec.identity.group_scheme);
        if let Some(ref subject) = spec.identity.workload_subject {
            cfg.workload_subject.clone_from(subject);
        }
        if let Some(ref subject) = spec.identity.kernel_exchange_subject {
            cfg.kernel_exchange_subject.clone_from(subject);
        }
        if let Some(ref subject) = spec.identity.mcp_exchange_subject {
            cfg.mcp_exchange_subject.clone_from(subject);
        }
        if let Some(lowest_dc) = spec.data_classes.first() {
            cfg.lowest_data_class.clone_from(lowest_dc);
        }
        cfg.hosted_model_clearance
            .clone_from(&spec.hosted_model_clearance);
        if let Some(ref uris) = spec.identity.login_redirect_uris {
            cfg.login_redirect_uris.clone_from(uris);
        }
        if let Some(ref ca_pem) = spec.identity.certificate_authority {
            cfg.ca_cert_pem = Some(ca_pem.as_bytes().to_vec());
        }
        cfg.kernel_audience = spec.core.as_ref().map(|core| core.kernel_audience.clone());
        cfg.host_service_audiences = spec
            .core
            .as_ref()
            .map(|core| {
                core.host_services
                    .iter()
                    .filter_map(|hs| {
                        hs.audience.as_ref().map(|aud| HostServiceAudienceRule {
                            alias: hs.alias.clone(),
                            audience: aud.clone(),
                            streams: hs.streams.clone(),
                            workload_namespace: hs.workload_namespace.clone(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        cfg.app_domain.clone_from(&spec.entry.app_domain);
        if let Some(port) = spec.connect.as_ref().and_then(|c| c.entry_port) {
            cfg.app_entry_port = port;
        }
        cfg
    }

    /// Synchronously validates every configuration field (client ID, timeouts, SA token path,
    /// group claim, login redirect URIs, optional kernel audience, HTTPS endpoints, and optional
    /// PEM CA bundle) without requiring an active Tokio runtime.
    pub fn validate(&self) -> Result<(), IdentityError> {
        validate_client_id(&self.controller_client_id, "controllerClientId")?;
        validate_workload_subject(&self.workload_subject)?;
        validate_kernel_exchange_subject(&self.kernel_exchange_subject)?;
        validate_mcp_exchange_subject(&self.mcp_exchange_subject)?;
        validate_data_class_label(&self.lowest_data_class, "lowestDataClass")?;
        validate_data_class_label(&self.hosted_model_clearance, "hostedModelClearance")?;
        validate_group_claim(&self.group_claim)?;
        if let Some(ref factory) = self.factory_name {
            if is_denied_realm_group_segment(factory) {
                return Err(IdentityError::ForbiddenRealmGroup {
                    target: format!("/{factory}"),
                    reason: "factoryName must never target `/forgejo` or `realm-management`",
                });
            }
            if !is_factory_name(factory) {
                return Err(IdentityError::InvalidConfig {
                    field: "factoryName",
                    reason: "must be a valid RFC 1123 DNS label of at most 30 characters without dots",
                });
            }
        }
        validate_group_scheme(&self.group_scheme).map_err(|reason| {
            IdentityError::InvalidConfig {
                field: "groupScheme",
                reason,
            }
        })?;
        validate_login_redirect_uris(&self.login_redirect_uris)?;
        validate_optional_kernel_audience(self.kernel_audience.as_deref())?;
        validate_optional_app_domain(self.app_domain.as_deref())?;
        if self.app_entry_port == 0 {
            return Err(IdentityError::InvalidConfig {
                field: "appEntryPort",
                reason: "must be between 1 and 65535",
            });
        }
        if self.max_group_prunes_per_pass == 0
            || self.max_group_prunes_per_pass > MAX_ALLOWED_GROUP_PRUNES_PER_PASS
        {
            return Err(IdentityError::InvalidConfig {
                field: "maxGroupPrunesPerPass",
                reason: "must be between 1 and 100",
            });
        }
        if self.max_membership_prunes_per_pass == 0
            || self.max_membership_prunes_per_pass > MAX_ALLOWED_MEMBERSHIP_PRUNES_PER_PASS
        {
            return Err(IdentityError::InvalidConfig {
                field: "maxMembershipPrunesPerPass",
                reason: "must be between 1 and 500",
            });
        }
        validate_host_service_audiences(
            &self.host_service_audiences,
            self.kernel_audience.as_deref(),
            &self.controller_client_id,
            &self.client_id_template,
            self.app_domain.as_deref(),
            self.app_entry_port,
            &self.workload_subject,
            &self.kernel_exchange_subject,
            &self.mcp_exchange_subject,
        )?;
        if self.kernel_audience.is_some() {
            if self.kernel_exchange_subject == self.workload_subject {
                return Err(IdentityError::InvalidConfig {
                    field: "kernelExchangeSubject",
                    reason: "must differ from workloadSubject so Keycloak federated-jwt lookup stays unambiguous",
                });
            }
            if self.mcp_exchange_subject == self.workload_subject
                || self.mcp_exchange_subject == self.kernel_exchange_subject
            {
                return Err(IdentityError::InvalidConfig {
                    field: "mcpExchangeSubject",
                    reason: "must differ from workloadSubject and kernelExchangeSubject so Keycloak federated-jwt lookup stays unambiguous",
                });
            }
        }
        if self.request_timeout.is_zero() {
            return Err(IdentityError::InvalidConfig {
                field: "requestTimeout",
                reason: "must be greater than zero",
            });
        }
        if self.sa_token_path.as_os_str().is_empty() {
            return Err(IdentityError::InvalidConfig {
                field: "saTokenPath",
                reason: "must not be empty",
            });
        }
        let _ = parse_verified_endpoint(&self.admin_url, "adminUrl", self.allow_loopback_http)?;
        let token_ep = parse_verified_endpoint(
            &self.token_endpoint,
            "tokenEndpoint",
            self.allow_loopback_http,
        )?;
        if token_ep.base_path.is_empty() {
            return Err(IdentityError::InvalidConfig {
                field: "tokenEndpoint",
                reason: "token endpoint URL must include a non-empty path",
            });
        }
        if let Some(pem) = self.ca_cert_pem.as_deref() {
            let _ = parse_pem_certificates(pem)?;
        }
        Ok(())
    }

    /// Enables `http://` ONLY for loopback addresses (`127.0.0.1` or `[::1]`) in offline loopback
    /// contract tests. Non-loopback `http://` URLs remain unconditionally refused.
    #[doc(hidden)]
    #[must_use]
    pub const fn allow_loopback_http_for_tests(mut self) -> Self {
        self.allow_loopback_http = true;
        self
    }
}

impl fmt::Debug for KeycloakAdapterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeycloakAdapterConfig")
            .field("admin_url", &self.admin_url)
            .field("token_endpoint", &self.token_endpoint)
            .field("controller_client_id", &self.controller_client_id)
            .field("sa_token_path", &self.sa_token_path)
            .field("client_id_template", &self.client_id_template)
            .field("workload_subject", &self.workload_subject)
            .field("kernel_exchange_subject", &self.kernel_exchange_subject)
            .field("mcp_exchange_subject", &self.mcp_exchange_subject)
            .field("lowest_data_class", &self.lowest_data_class)
            .field("hosted_model_clearance", &self.hosted_model_clearance)
            .field("group_claim", &self.group_claim)
            .field("reconcile_realm_groups", &self.reconcile_realm_groups)
            .field("prune_stale_realm_groups", &self.prune_stale_realm_groups)
            .field("max_group_prunes_per_pass", &self.max_group_prunes_per_pass)
            .field(
                "max_membership_prunes_per_pass",
                &self.max_membership_prunes_per_pass,
            )
            .field("e_auth_sync_enabled", &self.e_auth_sync_enabled)
            .field("login_redirect_uris", &self.login_redirect_uris)
            .field("kernel_audience", &self.kernel_audience)
            .field("has_custom_ca", &self.ca_cert_pem.is_some())
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

#[derive(Clone)]
struct CachedAdminToken {
    access_token: Redacted<String>,
    expires_at: Instant,
}

impl fmt::Debug for CachedAdminToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedAdminToken")
            .field("access_token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    origin: http::Uri,
    base_path: String,
}

/// Production [`IdentityAdapter`] for Keycloak >= 26.6 authenticating via RFC 7523 projected SA
/// client assertion (zero static secrets) over verified TLS.
pub struct KeycloakIdentityAdapter {
    admin_client: kube::Client,
    admin_base_path: String,
    token_client: kube::Client,
    token_path: String,
    controller_client_id: String,
    sa_token_path: PathBuf,
    client_id_template: StreamClientIdTemplate,
    workload_subject: String,
    kernel_exchange_subject: String,
    mcp_exchange_subject: String,
    lowest_data_class: String,
    hosted_model_clearance: String,
    group_claim: String,
    factory_name: Option<String>,
    group_scheme: String,
    reconcile_realm_groups: bool,
    prune_stale_realm_groups: bool,
    max_group_prunes_per_pass: usize,
    max_membership_prunes_per_pass: usize,
    protection_policy: GroupProtectionPolicy,
    authority_projection: Option<Arc<dyn AuthorityProjectionSource>>,
    login_redirect_uris: Vec<String>,
    kernel_audience: Option<String>,
    host_service_audiences: Vec<HostServiceAudienceRule>,
    app_domain: Option<String>,
    app_entry_port: u16,
    request_timeout: Duration,
    token_refresh_margin: Duration,
    token_cache: Mutex<Option<CachedAdminToken>>,
    token_refresh_lock: tokio::sync::Mutex<()>,
}

impl fmt::Debug for KeycloakIdentityAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeycloakIdentityAdapter")
            .field("admin_base_path", &self.admin_base_path)
            .field("token_path", &self.token_path)
            .field("controller_client_id", &self.controller_client_id)
            .field("sa_token_path", &self.sa_token_path)
            .field("client_id_template", &self.client_id_template)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl KeycloakIdentityAdapter {
    /// Validates `config` and constructs verified HTTP/TLS clients for the token endpoint and
    /// Admin REST API.
    pub fn new(config: KeycloakAdapterConfig) -> Result<Self, IdentityError> {
        validate_client_id(&config.controller_client_id, "controllerClientId")?;
        validate_workload_subject(&config.workload_subject)?;
        validate_kernel_exchange_subject(&config.kernel_exchange_subject)?;
        validate_mcp_exchange_subject(&config.mcp_exchange_subject)?;
        validate_data_class_label(&config.lowest_data_class, "lowestDataClass")?;
        validate_data_class_label(&config.hosted_model_clearance, "hostedModelClearance")?;
        validate_group_claim(&config.group_claim)?;
        if let Some(ref factory) = config.factory_name {
            if is_denied_realm_group_segment(factory) {
                return Err(IdentityError::ForbiddenRealmGroup {
                    target: format!("/{factory}"),
                    reason: "factoryName must never target `/forgejo` or `realm-management`",
                });
            }
            if !is_factory_name(factory) {
                return Err(IdentityError::InvalidConfig {
                    field: "factoryName",
                    reason: "must be a valid RFC 1123 DNS label of at most 30 characters without dots",
                });
            }
        }
        validate_group_scheme(&config.group_scheme).map_err(|reason| {
            IdentityError::InvalidConfig {
                field: "groupScheme",
                reason,
            }
        })?;
        validate_login_redirect_uris(&config.login_redirect_uris)?;
        validate_optional_kernel_audience(config.kernel_audience.as_deref())?;
        validate_optional_app_domain(config.app_domain.as_deref())?;
        if config.app_entry_port == 0 {
            return Err(IdentityError::InvalidConfig {
                field: "appEntryPort",
                reason: "must be between 1 and 65535",
            });
        }
        if config.max_group_prunes_per_pass == 0
            || config.max_group_prunes_per_pass > MAX_ALLOWED_GROUP_PRUNES_PER_PASS
        {
            return Err(IdentityError::InvalidConfig {
                field: "maxGroupPrunesPerPass",
                reason: "must be between 1 and 100",
            });
        }
        if config.max_membership_prunes_per_pass == 0
            || config.max_membership_prunes_per_pass > MAX_ALLOWED_MEMBERSHIP_PRUNES_PER_PASS
        {
            return Err(IdentityError::InvalidConfig {
                field: "maxMembershipPrunesPerPass",
                reason: "must be between 1 and 500",
            });
        }
        validate_host_service_audiences(
            &config.host_service_audiences,
            config.kernel_audience.as_deref(),
            &config.controller_client_id,
            &config.client_id_template,
            config.app_domain.as_deref(),
            config.app_entry_port,
            &config.workload_subject,
            &config.kernel_exchange_subject,
            &config.mcp_exchange_subject,
        )?;
        if config.kernel_audience.is_some() {
            if config.kernel_exchange_subject == config.workload_subject {
                return Err(IdentityError::InvalidConfig {
                    field: "kernelExchangeSubject",
                    reason: "must differ from workloadSubject so Keycloak federated-jwt lookup stays unambiguous",
                });
            }
            if config.mcp_exchange_subject == config.workload_subject
                || config.mcp_exchange_subject == config.kernel_exchange_subject
            {
                return Err(IdentityError::InvalidConfig {
                    field: "mcpExchangeSubject",
                    reason: "must differ from workloadSubject and kernelExchangeSubject so Keycloak federated-jwt lookup stays unambiguous",
                });
            }
        }

        if config.request_timeout.is_zero() {
            return Err(IdentityError::InvalidConfig {
                field: "requestTimeout",
                reason: "must be greater than zero",
            });
        }
        if config.sa_token_path.as_os_str().is_empty() {
            return Err(IdentityError::InvalidConfig {
                field: "saTokenPath",
                reason: "must not be empty",
            });
        }

        let admin_ep =
            parse_verified_endpoint(&config.admin_url, "adminUrl", config.allow_loopback_http)?;
        let token_ep = parse_verified_endpoint(
            &config.token_endpoint,
            "tokenEndpoint",
            config.allow_loopback_http,
        )?;
        if token_ep.base_path.is_empty() {
            return Err(IdentityError::InvalidConfig {
                field: "tokenEndpoint",
                reason: "token endpoint URL must include a non-empty path",
            });
        }

        let root_certs = match config.ca_cert_pem.as_deref() {
            Some(pem) => Some(parse_pem_certificates(pem)?),
            None => None,
        };

        let admin_client = build_http_client(
            admin_ep.origin,
            root_certs.clone(),
            config.request_timeout,
            "adminUrl",
        )?;
        let token_client = build_http_client(
            token_ep.origin,
            root_certs,
            config.request_timeout,
            "tokenEndpoint",
        )?;

        Ok(Self {
            admin_client,
            admin_base_path: admin_ep.base_path,
            token_client,
            token_path: token_ep.base_path,
            controller_client_id: config.controller_client_id,
            sa_token_path: config.sa_token_path,
            client_id_template: config.client_id_template,
            workload_subject: config.workload_subject,
            kernel_exchange_subject: config.kernel_exchange_subject,
            mcp_exchange_subject: config.mcp_exchange_subject,
            lowest_data_class: config.lowest_data_class,
            hosted_model_clearance: config.hosted_model_clearance,
            group_claim: config.group_claim,
            factory_name: config.factory_name,
            group_scheme: config.group_scheme,
            reconcile_realm_groups: config.reconcile_realm_groups,
            prune_stale_realm_groups: config.prune_stale_realm_groups,
            max_group_prunes_per_pass: config.max_group_prunes_per_pass,
            max_membership_prunes_per_pass: config.max_membership_prunes_per_pass,
            protection_policy: GroupProtectionPolicy {
                extra_b3a_roles: config.extra_protected_b3a_roles,
                extra_b4_roles: config.extra_protected_b4_roles,
            },
            authority_projection: None,
            login_redirect_uris: config.login_redirect_uris,
            kernel_audience: config.kernel_audience,
            host_service_audiences: config.host_service_audiences,
            app_domain: config.app_domain,
            app_entry_port: config.app_entry_port,
            request_timeout: config.request_timeout,
            token_refresh_margin: config.token_refresh_margin,
            token_cache: Mutex::new(None),
            token_refresh_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Attaches a replaceable live `e_auth` group projection source (`POST /v1/authority/directory`)
    /// for `D-12` desired-set group reconciliation and non-`B3A`/non-`B4` membership sync (`SPEC.md` §7.1).
    #[must_use]
    pub fn with_authority_projection_source(
        mut self,
        source: Arc<dyn AuthorityProjectionSource>,
    ) -> Self {
        self.authority_projection = Some(source);
        self
    }

    /// Renders the Keycloak workload `clientId` bound exclusively to `stream`.
    #[must_use]
    pub fn stream_client_id(&self, stream: &StreamName) -> String {
        self.client_id_template.render(stream)
    }

    /// Renders the Keycloak public PKCE human login `clientId` (`stream-<name>-login`) bound
    /// exclusively to `stream`.
    #[must_use]
    pub fn stream_login_client_id(&self, stream: &StreamName) -> String {
        self.client_id_template.render_login(stream)
    }

    /// Renders the Keycloak confidential RFC 8693 human token-exchange `clientId`
    /// (`stream-<name>-kernel`) bound exclusively to `stream` (`W5`, `D19`).
    #[must_use]
    pub fn stream_kernel_exchange_client_id(&self, stream: &StreamName) -> String {
        self.client_id_template.render_kernel_exchange(stream)
    }

    /// Renders the Keycloak public PKCE application login `clientId` (`stream-<name>-apps`) bound
    /// exclusively to `stream` (`SPEC.md` §§5.7, 5.9).
    #[must_use]
    pub fn stream_apps_client_id(&self, stream: &StreamName) -> String {
        self.client_id_template.render_apps(stream)
    }

    /// Renders the Keycloak public loopback PKCE MCP/CLI `clientId` (`stream-<name>-mcp`).
    #[must_use]
    pub fn stream_mcp_client_id(&self, stream: &StreamName) -> String {
        self.client_id_template.render_mcp(stream)
    }

    /// Renders the Keycloak presenter-bound mTLS managed MCP `clientId` (`stream-<name>-mcp-managed`).
    #[must_use]
    pub fn stream_mcp_managed_client_id(&self, stream: &StreamName) -> String {
        self.client_id_template.render_mcp_managed(stream)
    }

    /// Renders the Keycloak RFC 8693 MCP kernel token-exchange `clientId` (`stream-<name>-mcp-kernel`).
    #[must_use]
    pub fn stream_mcp_kernel_exchange_client_id(&self, stream: &StreamName) -> String {
        self.client_id_template.render_mcp_kernel_exchange(stream)
    }

    /// Renders an opt-in hosted cloud AI connector `clientId` (`stream-<name>-mcp-cloud-<vendor>`).
    #[must_use]
    pub fn stream_mcp_cloud_client_id(&self, stream: &StreamName, vendor: &str) -> String {
        self.client_id_template.render_mcp_cloud(stream, vendor)
    }

    /// Renders the prefix `<workload>-mcp-cloud-` for discovering owned cloud connector clients.
    #[must_use]
    pub fn stream_mcp_cloud_prefix(&self, stream: &StreamName) -> String {
        self.client_id_template.render_mcp_cloud_prefix(stream)
    }

    /// Renders a dedicated host-service RFC 8693 token-exchange `clientId`
    /// (`stream-<name>-host-<alias>`, `SPEC.md` §§5.7, 7.1, `D19`).
    #[must_use]
    pub fn stream_host_service_exchange_client_id(
        &self,
        stream: &StreamName,
        alias: &str,
    ) -> String {
        self.client_id_template
            .render_host_service_exchange(stream, alias)
    }

    /// Renders the prefix `<workload>-host-` for discovering owned host-service exchange clients.
    #[must_use]
    pub fn stream_host_service_exchange_prefix(&self, stream: &StreamName) -> String {
        self.client_id_template
            .render_host_service_exchange_prefix(stream)
    }

    /// Clears the in-memory short-lived admin bearer token cache.
    pub fn invalidate_cached_token(&self) {
        if let Ok(mut guard) = self.token_cache.lock() {
            *guard = None;
        }
    }

    /// Clears the cached admin bearer token ONLY if it still equals `rejected_token`, preventing a
    /// stale concurrent `401` from evicting a fresh token already refreshed by another task.
    fn invalidate_cached_token_if_matches(&self, rejected_token: &str) {
        if let Ok(mut guard) = self.token_cache.lock()
            && guard
                .as_ref()
                .is_some_and(|cached| cached.access_token.expose() == rejected_token)
        {
            *guard = None;
        }
    }

    async fn read_projected_sa_jwt(&self) -> Result<Redacted<String>, IdentityError> {
        let path = self.sa_token_path.clone();
        let raw = tokio::task::spawn_blocking(move || read_bounded_token_file(&path))
            .await
            .map_err(|_| IdentityError::ProjectedTokenUnavailable {
                reason: "token reader task failed",
            })??;

        let trimmed = raw.trim();
        validate_compact_jwt(trimmed)?;
        Ok(Redacted::new(trimmed.to_owned()))
    }

    async fn acquire_admin_token(&self) -> Result<Redacted<String>, IdentityError> {
        let now = Instant::now();
        if let Ok(guard) = self.token_cache.lock()
            && let Some(ref cached) = *guard
            && cached.expires_at > now
        {
            return Ok(cached.access_token.clone());
        }

        // Singleflight token exchange across concurrent callers (webhook Gate handlers + periodic
        // lifecycle reconciler) so simultaneous cache misses never stampede or overwrite a newer
        // token with an older response.
        let _refresh_guard = self.token_refresh_lock.lock().await;
        let now_after_lock = Instant::now();
        if let Ok(guard) = self.token_cache.lock()
            && let Some(ref cached) = *guard
            && cached.expires_at > now_after_lock
        {
            return Ok(cached.access_token.clone());
        }

        let assertion = self.read_projected_sa_jwt().await?;
        let form_body = format!(
            "grant_type=client_credentials&client_id={}&client_assertion_type={}&client_assertion={}&scope={}",
            percent_encode_component(&self.controller_client_id),
            percent_encode_component(RFC7523_JWT_BEARER_ASSERTION_TYPE),
            percent_encode_component(assertion.expose()),
            percent_encode_component(ADMIN_API_SCOPE),
        );

        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(&self.token_path)
            .header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(http::header::ACCEPT, "application/json")
            .body(kube::client::Body::from(form_body.into_bytes()))
            .map_err(|_| IdentityError::TokenExchangeFailed {
                status_code: None,
                reason: "failed to construct token request",
            })?;

        let (status, body) = send_bounded_request(
            &self.token_client,
            request,
            self.request_timeout,
            |status_code| IdentityError::TokenExchangeFailed {
                status_code,
                reason: "token endpoint request failed or timed out",
            },
        )
        .await?;

        if status.is_redirection() {
            return Err(IdentityError::TokenExchangeFailed {
                status_code: Some(status.as_u16()),
                reason: "refused HTTP redirect on token endpoint",
            });
        }
        if status != http::StatusCode::OK {
            return Err(IdentityError::TokenExchangeFailed {
                status_code: Some(status.as_u16()),
                reason: "token endpoint rejected RFC 7523 client assertion",
            });
        }

        let parsed: TokenResponse =
            serde_json::from_slice(&body).map_err(|_| IdentityError::TokenExchangeFailed {
                status_code: Some(status.as_u16()),
                reason: "token endpoint returned malformed JSON",
            })?;

        if let Some(ref token_type) = parsed.token_type
            && !token_type.eq_ignore_ascii_case("bearer")
        {
            return Err(IdentityError::TokenExchangeFailed {
                status_code: Some(status.as_u16()),
                reason: "token endpoint returned unsupported token_type",
            });
        }

        let token_str = parsed.access_token.expose().trim();
        if token_str.is_empty() || token_str.bytes().any(|b| b.is_ascii_control()) {
            return Err(IdentityError::TokenExchangeFailed {
                status_code: Some(status.as_u16()),
                reason: "token endpoint returned empty or malformed access_token",
            });
        }

        let advertised_ttl = parsed
            .expires_in
            .unwrap_or(DEFAULT_FALLBACK_TOKEN_TTL_SECS)
            .min(MAX_CACHED_TOKEN_TTL_SECS);
        let access_token = Redacted::new(token_str.to_owned());

        let effective_ttl =
            Duration::from_secs(advertised_ttl).saturating_sub(self.token_refresh_margin);
        if !effective_ttl.is_zero()
            && let Ok(mut guard) = self.token_cache.lock()
        {
            *guard = Some(CachedAdminToken {
                access_token: access_token.clone(),
                expires_at: Instant::now() + effective_ttl,
            });
        }

        Ok(access_token)
    }

    async fn send_admin_request(
        &self,
        method: http::Method,
        path_and_query: &str,
        json_body: Option<&[u8]>,
        operation: &'static str,
    ) -> Result<(http::StatusCode, Vec<u8>), IdentityError> {
        let mut attempted_refresh = false;
        loop {
            let token = self.acquire_admin_token().await?;
            let mut auth_header =
                http::HeaderValue::from_str(&format!("Bearer {}", token.expose())).map_err(
                    |_| IdentityError::AdminApiFailed {
                        operation,
                        status_code: None,
                        retryable: false,
                    },
                )?;
            // Mark sensitive so lower HTTP/tower middleware never emits the bearer token.
            auth_header.set_sensitive(true);

            let mut builder = http::Request::builder()
                .method(method.clone())
                .uri(path_and_query)
                .header(http::header::AUTHORIZATION, auth_header)
                .header(http::header::ACCEPT, "application/json");
            let body = if let Some(payload) = json_body {
                builder = builder.header(http::header::CONTENT_TYPE, "application/json");
                kube::client::Body::from(payload.to_vec())
            } else {
                kube::client::Body::empty()
            };
            let request = builder
                .body(body)
                .map_err(|_| IdentityError::AdminApiFailed {
                    operation,
                    status_code: None,
                    retryable: false,
                })?;

            let (status, resp_bytes) = send_bounded_request(
                &self.admin_client,
                request,
                self.request_timeout,
                |status_code| IdentityError::AdminApiFailed {
                    operation,
                    status_code,
                    retryable: true,
                },
            )
            .await?;

            if status == http::StatusCode::UNAUTHORIZED && !attempted_refresh {
                self.invalidate_cached_token_if_matches(token.expose());
                attempted_refresh = true;
                continue;
            }

            if status.is_redirection() {
                return Err(IdentityError::AdminApiFailed {
                    operation,
                    status_code: Some(status.as_u16()),
                    retryable: false,
                });
            }

            return Ok((status, resp_bytes));
        }
    }

    async fn find_client_by_id(
        &self,
        client_id: &str,
    ) -> Result<Option<Map<String, Value>>, IdentityError> {
        let path = format!(
            "{}/clients?clientId={}",
            self.admin_base_path,
            percent_encode_component(client_id),
        );
        let (status, body) = self
            .send_admin_request(http::Method::GET, &path, None, "lookup_client")
            .await?;

        if status != http::StatusCode::OK {
            return Err(classify_admin_status("lookup_client", status));
        }

        let list: Vec<Value> =
            serde_json::from_slice(&body).map_err(|_| IdentityError::AdminApiFailed {
                operation: "lookup_client",
                status_code: Some(status.as_u16()),
                retryable: false,
            })?;

        let mut matched: Option<Map<String, Value>> = None;
        for item in list {
            let Value::Object(obj) = item else {
                continue;
            };
            if obj.get("clientId").and_then(Value::as_str) == Some(client_id) {
                if matched.is_some() {
                    return Err(IdentityError::AdminApiFailed {
                        operation: "lookup_client",
                        status_code: Some(status.as_u16()),
                        retryable: false,
                    });
                }
                matched = Some(obj);
            }
        }
        Ok(matched)
    }

    async fn find_clients_by_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<Map<String, Value>>, IdentityError> {
        let path = format!(
            "{}/clients?clientId={}&search=true",
            self.admin_base_path,
            percent_encode_component(prefix),
        );
        let (status, body) = self
            .send_admin_request(http::Method::GET, &path, None, "lookup_clients_by_prefix")
            .await?;
        if status != http::StatusCode::OK {
            return Err(classify_admin_status("lookup_clients_by_prefix", status));
        }
        let list: Vec<Value> =
            serde_json::from_slice(&body).map_err(|_| IdentityError::AdminApiFailed {
                operation: "lookup_clients_by_prefix",
                status_code: Some(status.as_u16()),
                retryable: false,
            })?;
        let mut out = Vec::new();
        for item in list {
            let Value::Object(obj) = item else {
                continue;
            };
            if obj
                .get("clientId")
                .and_then(Value::as_str)
                .is_some_and(|cid| cid.starts_with(prefix))
            {
                out.push(obj);
            }
        }
        out.sort_by(|a, b| {
            a.get("clientId")
                .and_then(Value::as_str)
                .cmp(&b.get("clientId").and_then(Value::as_str))
        });
        Ok(out)
    }

    fn idp_path(&self, alias: &str) -> String {
        format!(
            "{}/identity-provider/instances/{}",
            self.admin_base_path,
            percent_encode_component(alias),
        )
    }

    async fn find_idp(&self, alias: &str) -> Result<Option<Map<String, Value>>, IdentityError> {
        let (status, body) = self
            .send_admin_request(http::Method::GET, &self.idp_path(alias), None, "lookup_idp")
            .await?;
        if status == http::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status != http::StatusCode::OK {
            return Err(classify_admin_status("lookup_idp", status));
        }
        match serde_json::from_slice(&body) {
            Ok(Value::Object(obj)) if obj.get("alias").and_then(Value::as_str) == Some(alias) => {
                Ok(Some(obj))
            }
            _ => Err(IdentityError::AdminApiFailed {
                operation: "lookup_idp",
                status_code: Some(status.as_u16()),
                retryable: false,
            }),
        }
    }

    /// Creates (`POST`) or replaces (`PUT`) one admin object and maps the status.
    async fn write_admin_object(
        &self,
        method: http::Method,
        path: &str,
        obj: Map<String, Value>,
        operation: &'static str,
    ) -> Result<(), IdentityError> {
        let body = serde_json::to_vec(&Value::Object(obj)).map_err(|_| {
            IdentityError::SerializationFailed {
                context: "Keycloak admin payload",
            }
        })?;
        let (status, _) = self
            .send_admin_request(method, path, Some(&body), operation)
            .await?;
        if matches!(
            status,
            http::StatusCode::CREATED | http::StatusCode::NO_CONTENT | http::StatusCode::OK
        ) {
            Ok(())
        } else {
            Err(classify_admin_status(operation, status))
        }
    }

    async fn delete_admin_object(
        &self,
        path: &str,
        operation: &'static str,
    ) -> Result<(), IdentityError> {
        let (status, _) = self
            .send_admin_request(http::Method::DELETE, path, None, operation)
            .await?;
        if matches!(
            status,
            http::StatusCode::NOT_FOUND | http::StatusCode::NO_CONTENT | http::StatusCode::OK
        ) {
            Ok(())
        } else {
            Err(classify_admin_status(operation, status))
        }
    }

    async fn list_client_protocol_mappers(
        &self,
        client_uuid: &str,
    ) -> Result<Vec<Map<String, Value>>, IdentityError> {
        let path = format!(
            "{}/clients/{}/protocol-mappers/models",
            self.admin_base_path,
            percent_encode_component(client_uuid),
        );
        let (status, body) = self
            .send_admin_request(
                http::Method::GET,
                &path,
                None,
                "list_login_protocol_mappers",
            )
            .await?;
        if status != http::StatusCode::OK {
            return Err(classify_admin_status("list_login_protocol_mappers", status));
        }
        let list: Vec<Value> =
            serde_json::from_slice(&body).map_err(|_| IdentityError::AdminApiFailed {
                operation: "list_login_protocol_mappers",
                status_code: Some(status.as_u16()),
                retryable: false,
            })?;
        let mut out = Vec::with_capacity(list.len());
        for item in list {
            let Value::Object(obj) = item else {
                return Err(IdentityError::AdminApiFailed {
                    operation: "list_login_protocol_mappers",
                    status_code: Some(status.as_u16()),
                    retryable: false,
                });
            };
            out.push(obj);
        }
        Ok(out)
    }

    /// Reconciles `stream-<name>-login` protocol mappers via the dedicated Keycloak
    /// `/clients/{id}/protocol-mappers/models` sub-resource (`PUT /clients/{id}` ignores
    /// `protocolMappers` in Keycloak 26.8.2). Deletes any extra, duplicate, or wrong-type mapper
    /// so D19 (`aud: stream-<name>` only) is enforced strictly.
    async fn reconcile_login_protocol_mappers(
        &self,
        client_uuid: &str,
        desired: &[DesiredProtocolMapper],
    ) -> Result<(), IdentityError> {
        let models_path = format!(
            "{}/clients/{}/protocol-mappers/models",
            self.admin_base_path,
            percent_encode_component(client_uuid),
        );
        let existing = self.list_client_protocol_mappers(client_uuid).await?;
        let mut kept_desired: BTreeSet<&str> = BTreeSet::new();

        for mapper in existing {
            let mapper_id = extract_safe_client_uuid(&mapper, "reconcile_login_protocol_mapper")?;
            let mapper_path = format!("{models_path}/{}", percent_encode_component(&mapper_id));
            let name = mapper.get("name").and_then(Value::as_str);
            let target = name.and_then(|n| desired.iter().find(|d| d.name.as_ref() == n));

            let Some(desired_mapper) = target else {
                self.delete_admin_object(&mapper_path, "delete_login_protocol_mapper")
                    .await?;
                continue;
            };

            if !kept_desired.insert(desired_mapper.name.as_ref()) {
                // Duplicate mapper with the same name: remove the extra copy.
                self.delete_admin_object(&mapper_path, "delete_login_protocol_mapper")
                    .await?;
                continue;
            }

            let same_type = mapper.get("protocol").and_then(Value::as_str)
                == Some(desired_mapper.protocol)
                && mapper.get("protocolMapper").and_then(Value::as_str)
                    == Some(desired_mapper.protocol_mapper);

            if !same_type {
                // Replacing protocol/protocolMapper type cleanly via DELETE + re-CREATE below.
                self.delete_admin_object(&mapper_path, "delete_login_protocol_mapper")
                    .await?;
                kept_desired.remove(desired_mapper.name.as_ref());
            } else if !single_protocol_mapper_matches(&mapper, desired_mapper) {
                let mut payload = desired_mapper.to_json_map();
                payload.insert("id".to_owned(), Value::String(mapper_id));
                self.write_admin_object(
                    http::Method::PUT,
                    &mapper_path,
                    payload,
                    "update_login_protocol_mapper",
                )
                .await?;
            }
        }

        for desired_mapper in desired {
            if !kept_desired.contains(desired_mapper.name.as_ref()) {
                self.write_admin_object(
                    http::Method::POST,
                    &models_path,
                    desired_mapper.to_json_map(),
                    "create_login_protocol_mapper",
                )
                .await?;
            }
        }

        Ok(())
    }

    /// Creates or repairs one public PKCE client of `stream` (`stream-<name>-login`,
    /// `stream-<name>-apps`, `stream-<name>-mcp`, or `stream-<name>-mcp-cloud-<vendor>`): fields,
    /// `redirect_uris`, ownership `role`, exactly `desired_mappers`, `defaultClientScopes == ["basic"]`,
    /// and exact `desired_optional_scopes`.
    #[allow(
        clippy::too_many_arguments,
        reason = "one public client's full desired state, shared by -login, -apps, -mcp, and -mcp-cloud-*"
    )]
    async fn upsert_public_client(
        &self,
        existing: Option<Map<String, Value>>,
        client_id: &str,
        redirect_uris: &[String],
        base_url: Option<&str>,
        post_logout_redirect_uri: Option<&str>,
        role: &'static str,
        desired_mappers: &[DesiredProtocolMapper],
        desired_optional_scopes: &[String],
        stream: &StreamName,
        issuer: &StreamSaIssuer,
    ) -> Result<UpsertOutcome, IdentityError> {
        Ok(match existing {
            None => {
                let mut obj = Map::new();
                apply_managed_login_client_fields(
                    &mut obj,
                    client_id,
                    redirect_uris,
                    base_url,
                    post_logout_redirect_uri,
                    role,
                    stream,
                    issuer,
                );
                obj.insert(
                    "defaultClientScopes".to_owned(),
                    Value::Array(vec![Value::String(LOGIN_DEFAULT_CLIENT_SCOPE.to_owned())]),
                );
                obj.insert(
                    "optionalClientScopes".to_owned(),
                    Value::Array(
                        desired_optional_scopes
                            .iter()
                            .map(|s| Value::String(s.clone()))
                            .collect(),
                    ),
                );
                obj.insert(
                    "protocolMappers".to_owned(),
                    Value::Array(
                        desired_mappers
                            .iter()
                            .map(|m| Value::Object(m.to_json_map()))
                            .collect(),
                    ),
                );
                let path = format!("{}/clients", self.admin_base_path);
                self.write_admin_object(http::Method::POST, &path, obj, "create_login_client")
                    .await?;
                UpsertOutcome::Created
            }
            Some(mut obj) => {
                let fields_match = login_client_matches_desired(
                    &obj,
                    client_id,
                    redirect_uris,
                    base_url,
                    post_logout_redirect_uri,
                    role,
                    stream,
                    issuer,
                );
                let scopes_match_from_list =
                    client_scopes_match_desired(&obj, desired_optional_scopes);
                let mappers_match =
                    if let Some(arr) = obj.get("protocolMappers").and_then(Value::as_array) {
                        protocol_mappers_match_desired(arr, desired_mappers)
                    } else {
                        let internal_id =
                            extract_safe_client_uuid(&obj, "list_login_protocol_mappers")?;
                        let fetched = self.list_client_protocol_mappers(&internal_id).await?;
                        let fetched_values: Vec<Value> =
                            fetched.into_iter().map(Value::Object).collect();
                        protocol_mappers_match_desired(&fetched_values, desired_mappers)
                    };

                if fields_match && mappers_match && scopes_match_from_list == Some(true) {
                    UpsertOutcome::Unchanged
                } else {
                    let internal_id = extract_safe_client_uuid(&obj, "update_login_client")?;
                    let mut mutated = false;
                    if !fields_match {
                        apply_managed_login_client_fields(
                            &mut obj,
                            client_id,
                            redirect_uris,
                            base_url,
                            post_logout_redirect_uri,
                            role,
                            stream,
                            issuer,
                        );
                        obj.remove("protocolMappers");
                        obj.remove("defaultClientScopes");
                        obj.remove("optionalClientScopes");
                        let path = format!(
                            "{}/clients/{}",
                            self.admin_base_path,
                            percent_encode_component(&internal_id),
                        );
                        self.write_admin_object(
                            http::Method::PUT,
                            &path,
                            obj,
                            "update_login_client",
                        )
                        .await?;
                        mutated = true;
                    }
                    if !mappers_match {
                        self.reconcile_login_protocol_mappers(&internal_id, desired_mappers)
                            .await?;
                        mutated = true;
                    }
                    if scopes_match_from_list != Some(true)
                        && self
                            .reconcile_client_scopes(&internal_id, desired_optional_scopes)
                            .await?
                    {
                        mutated = true;
                    }
                    if mutated {
                        UpsertOutcome::Updated
                    } else {
                        UpsertOutcome::Unchanged
                    }
                }
            }
        })
    }

    /// Creates or repairs a Phase-1 managed corporate X.509 MCP client (`stream-<name>-mcp-managed`,
    /// `client-x509` with required non-blank exact `subjectDn`, `x509.allow.regex.pattern.comparison: "false"`,
    /// and `tls.client.certificate.bound.access.tokens: "false"` so `stream-<name>-mcp-kernel` can
    /// complete RFC 8693 token exchange in Keycloak `26.8.2`).
    #[allow(
        clippy::too_many_arguments,
        reason = "managed corporate mTLS MCP client full desired state"
    )]
    async fn upsert_managed_mcp_client(
        &self,
        existing: Option<Map<String, Value>>,
        client_id: &str,
        managed: &McpManagedClientSpec,
        desired_mappers: &[DesiredProtocolMapper],
        desired_optional_scopes: &[String],
        stream: &StreamName,
        issuer: &StreamSaIssuer,
    ) -> Result<UpsertOutcome, IdentityError> {
        Ok(match existing {
            None => {
                let mut obj = Map::new();
                apply_managed_mcp_client_fields(&mut obj, client_id, managed, stream, issuer);
                obj.insert(
                    "defaultClientScopes".to_owned(),
                    Value::Array(vec![Value::String(LOGIN_DEFAULT_CLIENT_SCOPE.to_owned())]),
                );
                obj.insert(
                    "optionalClientScopes".to_owned(),
                    Value::Array(
                        desired_optional_scopes
                            .iter()
                            .map(|s| Value::String(s.clone()))
                            .collect(),
                    ),
                );
                obj.insert(
                    "protocolMappers".to_owned(),
                    Value::Array(
                        desired_mappers
                            .iter()
                            .map(|m| Value::Object(m.to_json_map()))
                            .collect(),
                    ),
                );
                let path = format!("{}/clients", self.admin_base_path);
                self.write_admin_object(
                    http::Method::POST,
                    &path,
                    obj,
                    "create_mcp_managed_client",
                )
                .await?;
                UpsertOutcome::Created
            }
            Some(mut obj) => {
                let fields_match =
                    managed_mcp_client_matches_desired(&obj, client_id, managed, stream, issuer);
                let scopes_match_from_list =
                    client_scopes_match_desired(&obj, desired_optional_scopes);
                let mappers_match =
                    if let Some(arr) = obj.get("protocolMappers").and_then(Value::as_array) {
                        protocol_mappers_match_desired(arr, desired_mappers)
                    } else {
                        let internal_id =
                            extract_safe_client_uuid(&obj, "list_mcp_managed_protocol_mappers")?;
                        let fetched = self.list_client_protocol_mappers(&internal_id).await?;
                        let fetched_values: Vec<Value> =
                            fetched.into_iter().map(Value::Object).collect();
                        protocol_mappers_match_desired(&fetched_values, desired_mappers)
                    };

                if fields_match && mappers_match && scopes_match_from_list == Some(true) {
                    UpsertOutcome::Unchanged
                } else {
                    let internal_id = extract_safe_client_uuid(&obj, "update_mcp_managed_client")?;
                    let mut mutated = false;
                    if !fields_match {
                        apply_managed_mcp_client_fields(
                            &mut obj, client_id, managed, stream, issuer,
                        );
                        obj.remove("protocolMappers");
                        obj.remove("defaultClientScopes");
                        obj.remove("optionalClientScopes");
                        let path = format!(
                            "{}/clients/{}",
                            self.admin_base_path,
                            percent_encode_component(&internal_id),
                        );
                        self.write_admin_object(
                            http::Method::PUT,
                            &path,
                            obj,
                            "update_mcp_managed_client",
                        )
                        .await?;
                        mutated = true;
                    }
                    if !mappers_match {
                        self.reconcile_login_protocol_mappers(&internal_id, desired_mappers)
                            .await?;
                        mutated = true;
                    }
                    if scopes_match_from_list != Some(true)
                        && self
                            .reconcile_client_scopes(&internal_id, desired_optional_scopes)
                            .await?
                    {
                        mutated = true;
                    }
                    if mutated {
                        UpsertOutcome::Updated
                    } else {
                        UpsertOutcome::Unchanged
                    }
                }
            }
        })
    }

    /// Creates or repairs one confidential RFC 8693 token-exchange client (`stream-<name>-kernel`
    /// or `stream-<name>-mcp-kernel`).
    #[allow(
        clippy::too_many_arguments,
        reason = "confidential RFC 8693 exchange client full desired state"
    )]
    async fn upsert_kernel_exchange_client(
        &self,
        existing: Option<Map<String, Value>>,
        client_id: &str,
        idp_alias: &str,
        subject: &str,
        role: &'static str,
        desired_mappers: &[DesiredProtocolMapper],
        stream: &StreamName,
        issuer: &StreamSaIssuer,
    ) -> Result<UpsertOutcome, IdentityError> {
        Ok(match existing {
            None => {
                let mut obj = Map::new();
                apply_managed_kernel_exchange_client_fields(
                    &mut obj, client_id, idp_alias, subject, role, stream, issuer,
                );
                // Keycloak 26.8.2 (`RepresentationToModel.createClient`) synthesizes wildcard
                // `redirectUris: ["/*"]` and `webOrigins: ["/*"]` on `POST /clients` whenever
                // `rootUrl` is present (even as `""`) with an empty `redirectUris` array. Omit
                // empty URL fields on initial `POST` so `redirectUris` and `webOrigins` stay `[]`;
                // drift-repair `PUT` still clears tampered URL fields explicitly to `""`.
                for url_key in EMPTY_CLIENT_URL_FIELDS {
                    obj.remove(url_key);
                }
                obj.insert(
                    "defaultClientScopes".to_owned(),
                    Value::Array(vec![Value::String(LOGIN_DEFAULT_CLIENT_SCOPE.to_owned())]),
                );
                obj.insert("optionalClientScopes".to_owned(), Value::Array(Vec::new()));
                obj.insert(
                    "protocolMappers".to_owned(),
                    Value::Array(
                        desired_mappers
                            .iter()
                            .map(|m| Value::Object(m.to_json_map()))
                            .collect(),
                    ),
                );
                let path = format!("{}/clients", self.admin_base_path);
                self.write_admin_object(
                    http::Method::POST,
                    &path,
                    obj,
                    "create_kernel_exchange_client",
                )
                .await?;
                UpsertOutcome::Created
            }
            Some(mut obj) => {
                let fields_match = kernel_exchange_client_matches_desired(
                    &obj, client_id, idp_alias, subject, role, stream, issuer,
                );
                let scopes_match_from_list = client_scopes_match_desired(&obj, &[]);
                let mappers_match = if let Some(arr) =
                    obj.get("protocolMappers").and_then(Value::as_array)
                {
                    protocol_mappers_match_desired(arr, desired_mappers)
                } else {
                    let internal_id =
                        extract_safe_client_uuid(&obj, "list_kernel_exchange_protocol_mappers")?;
                    let fetched = self.list_client_protocol_mappers(&internal_id).await?;
                    let fetched_values: Vec<Value> =
                        fetched.into_iter().map(Value::Object).collect();
                    protocol_mappers_match_desired(&fetched_values, desired_mappers)
                };

                if fields_match && mappers_match && scopes_match_from_list == Some(true) {
                    UpsertOutcome::Unchanged
                } else {
                    let internal_id =
                        extract_safe_client_uuid(&obj, "update_kernel_exchange_client")?;
                    let mut mutated = false;
                    if !fields_match {
                        apply_managed_kernel_exchange_client_fields(
                            &mut obj, client_id, idp_alias, subject, role, stream, issuer,
                        );
                        obj.remove("protocolMappers");
                        obj.remove("defaultClientScopes");
                        obj.remove("optionalClientScopes");
                        let path = format!(
                            "{}/clients/{}",
                            self.admin_base_path,
                            percent_encode_component(&internal_id),
                        );
                        self.write_admin_object(
                            http::Method::PUT,
                            &path,
                            obj,
                            "update_kernel_exchange_client",
                        )
                        .await?;
                        mutated = true;
                    }
                    if !mappers_match {
                        self.reconcile_login_protocol_mappers(&internal_id, desired_mappers)
                            .await?;
                        mutated = true;
                    }
                    if scopes_match_from_list != Some(true)
                        && self.reconcile_client_scopes(&internal_id, &[]).await?
                    {
                        mutated = true;
                    }
                    if mutated {
                        UpsertOutcome::Updated
                    } else {
                        UpsertOutcome::Unchanged
                    }
                }
            }
        })
    }

    async fn list_admin_objects(
        &self,
        path: &str,
        operation: &'static str,
    ) -> Result<Vec<Map<String, Value>>, IdentityError> {
        let (status, body) = self
            .send_admin_request(http::Method::GET, path, None, operation)
            .await?;
        if status != http::StatusCode::OK {
            return Err(classify_admin_status(operation, status));
        }
        let list: Vec<Value> =
            serde_json::from_slice(&body).map_err(|_| IdentityError::AdminApiFailed {
                operation,
                status_code: Some(status.as_u16()),
                retryable: false,
            })?;
        let mut out = Vec::with_capacity(list.len());
        for item in list {
            let Value::Object(obj) = item else {
                return Err(IdentityError::AdminApiFailed {
                    operation,
                    status_code: Some(status.as_u16()),
                    retryable: false,
                });
            };
            out.push(obj);
        }
        Ok(out)
    }

    async fn put_empty_admin_object(
        &self,
        path: &str,
        operation: &'static str,
    ) -> Result<(), IdentityError> {
        let (status, _) = self
            .send_admin_request(http::Method::PUT, path, None, operation)
            .await?;
        if matches!(
            status,
            http::StatusCode::NO_CONTENT | http::StatusCode::OK | http::StatusCode::CREATED
        ) {
            Ok(())
        } else {
            Err(classify_admin_status(operation, status))
        }
    }

    /// Reconciles default and optional client scopes via Keycloak's
    /// `/clients/{id}/{default,optional}-client-scopes` sub-resources (`PUT /clients/{id}` ignores
    /// scope arrays in Keycloak 26.8.2). Enforces `defaultClientScopes == ["basic"]` and
    /// `optionalClientScopes == desired_optional_scopes` strictly.
    ///
    /// Returns `Ok(true)` if any scope binding was added or removed, or `Ok(false)` when already exact.
    async fn reconcile_client_scopes(
        &self,
        client_uuid: &str,
        desired_optional_scopes: &[String],
    ) -> Result<bool, IdentityError> {
        let encoded_uuid = percent_encode_component(client_uuid);
        let default_base = format!(
            "{}/clients/{encoded_uuid}/default-client-scopes",
            self.admin_base_path
        );
        let optional_base = format!(
            "{}/clients/{encoded_uuid}/optional-client-scopes",
            self.admin_base_path
        );

        let default_scopes = self
            .list_admin_objects(&default_base, "list_login_default_client_scopes")
            .await?;
        let optional_scopes = self
            .list_admin_objects(&optional_base, "list_login_optional_client_scopes")
            .await?;

        let mut changed = false;
        let mut has_basic = false;

        for scope in default_scopes {
            let scope_id = extract_safe_client_uuid(&scope, "reconcile_login_client_scope")?;
            let scope_name = scope.get("name").and_then(Value::as_str);
            if scope_name == Some(LOGIN_DEFAULT_CLIENT_SCOPE) && !has_basic {
                has_basic = true;
            } else {
                let path = format!("{default_base}/{}", percent_encode_component(&scope_id));
                self.delete_admin_object(&path, "delete_login_default_client_scope")
                    .await?;
                changed = true;
            }
        }

        let desired_opt_set: BTreeSet<&str> =
            desired_optional_scopes.iter().map(String::as_str).collect();
        let mut present_opt_set: BTreeSet<String> = BTreeSet::new();
        for scope in optional_scopes {
            let scope_id = extract_safe_client_uuid(&scope, "reconcile_login_client_scope")?;
            let scope_name = scope.get("name").and_then(Value::as_str).unwrap_or("");
            if desired_opt_set.contains(scope_name) && present_opt_set.insert(scope_name.to_owned())
            {
                continue;
            }
            let path = format!("{optional_base}/{}", percent_encode_component(&scope_id));
            self.delete_admin_object(&path, "delete_login_optional_client_scope")
                .await?;
            changed = true;
        }

        let missing_opt: Vec<&str> = desired_optional_scopes
            .iter()
            .map(String::as_str)
            .filter(|name| !present_opt_set.contains(*name))
            .collect();

        if !has_basic || !missing_opt.is_empty() {
            let realm_scopes = self
                .list_admin_objects(
                    &format!("{}/client-scopes", self.admin_base_path),
                    "list_realm_client_scopes",
                )
                .await?;
            if !has_basic {
                let basic_scope = realm_scopes.iter().find(|s| {
                    s.get("name").and_then(Value::as_str) == Some(LOGIN_DEFAULT_CLIENT_SCOPE)
                });
                if let Some(basic_obj) = basic_scope {
                    let basic_id =
                        extract_safe_client_uuid(basic_obj, "add_login_default_client_scope")?;
                    let path = format!("{default_base}/{}", percent_encode_component(&basic_id));
                    self.put_empty_admin_object(&path, "add_login_default_client_scope")
                        .await?;
                    changed = true;
                } else {
                    return Err(IdentityError::AdminApiFailed {
                        operation: "add_login_default_client_scope",
                        status_code: Some(404),
                        retryable: false,
                    });
                }
            }
            for scope_name in missing_opt {
                let found = realm_scopes
                    .iter()
                    .find(|s| s.get("name").and_then(Value::as_str) == Some(scope_name));
                if let Some(scope_obj) = found {
                    let scope_id =
                        extract_safe_client_uuid(scope_obj, "add_login_optional_client_scope")?;
                    let path = format!("{optional_base}/{}", percent_encode_component(&scope_id));
                    self.put_empty_admin_object(&path, "add_login_optional_client_scope")
                        .await?;
                    changed = true;
                } else {
                    return Err(IdentityError::AdminApiFailed {
                        operation: "add_login_optional_client_scope",
                        status_code: Some(404),
                        retryable: false,
                    });
                }
            }
        }

        Ok(changed)
    }

    /// Idempotently creates or repairs optional operation-specific realm client scopes
    /// (`nexus:mcp:read`, `nexus:mcp:draft`, `nexus:upload`):
    /// - fails closed (`OwnershipConflict`) if ANY of the three reserved MCP scopes was promoted
    ///   into the realm's default client scopes (`/default-default-client-scopes`), regardless of
    ///   which subset `desired_scopes` declares,
    /// - verifies and repairs `protocol: "openid-connect"`, `include.in.token.scope: "true"`,
    ///   `display.on.consent.screen: "false"` (omitting `consent.screen.text`), and removes any
    ///   stray protocol mappers attached to those scopes (`UX-1a`, `SF-2`).
    async fn ensure_mcp_realm_client_scopes(
        &self,
        stream: &StreamName,
        desired_scopes: &[String],
    ) -> Result<bool, IdentityError> {
        let default_realm_scopes = self
            .list_admin_objects(
                &format!("{}/default-default-client-scopes", self.admin_base_path),
                "list_default_realm_client_scopes",
            )
            .await?;
        let default_realm_names: BTreeSet<&str> = default_realm_scopes
            .iter()
            .filter_map(|s| s.get("name").and_then(Value::as_str))
            .collect();
        for reserved_scope in MCP_ALL_SCOPES {
            if default_realm_names.contains(reserved_scope) {
                return Err(IdentityError::OwnershipConflict {
                    stream: stream.as_str().to_owned(),
                });
            }
        }

        let scopes_path = format!("{}/client-scopes", self.admin_base_path);
        let existing = self
            .list_admin_objects(&scopes_path, "list_realm_client_scopes")
            .await?;
        let existing_by_name: std::collections::BTreeMap<&str, &Map<String, Value>> = existing
            .iter()
            .filter_map(|s| s.get("name").and_then(Value::as_str).map(|n| (n, s)))
            .collect();
        let mut mutated = false;
        for scope_name in desired_scopes {
            let mut desired_attrs = Map::new();
            desired_attrs.insert(
                "include.in.token.scope".to_owned(),
                Value::String("true".to_owned()),
            );
            desired_attrs.insert(
                "display.on.consent.screen".to_owned(),
                Value::String("false".to_owned()),
            );

            if let Some(&scope_obj) = existing_by_name.get(scope_name.as_str()) {
                let scope_id = extract_safe_client_uuid(scope_obj, "update_mcp_client_scope")?;
                let attrs = scope_obj.get("attributes").and_then(Value::as_object);
                let protocol_ok =
                    scope_obj.get("protocol").and_then(Value::as_str) == Some("openid-connect");
                let include_ok = attrs
                    .and_then(|a| a.get("include.in.token.scope"))
                    .and_then(Value::as_str)
                    == Some("true");
                let consent_ok = attrs
                    .and_then(|a| a.get("display.on.consent.screen"))
                    .and_then(Value::as_str)
                    == Some("false");
                let consent_text_empty = match attrs.and_then(|a| a.get("consent.screen.text")) {
                    None | Some(Value::Null) => true,
                    Some(Value::String(s)) => s.is_empty(),
                    Some(_) => false,
                };
                if !(protocol_ok && include_ok && consent_ok && consent_text_empty) {
                    let mut payload = scope_obj.clone();
                    payload.remove("protocolMappers");
                    payload.insert("id".to_owned(), Value::String(scope_id.clone()));
                    payload.insert("name".to_owned(), Value::String(scope_name.clone()));
                    payload.insert(
                        "protocol".to_owned(),
                        Value::String("openid-connect".to_owned()),
                    );
                    let mut repaired_attrs = attrs.cloned().unwrap_or_default();
                    repaired_attrs.insert(
                        "include.in.token.scope".to_owned(),
                        Value::String("true".to_owned()),
                    );
                    repaired_attrs.insert(
                        "display.on.consent.screen".to_owned(),
                        Value::String("false".to_owned()),
                    );
                    repaired_attrs.remove("consent.screen.text");
                    payload.insert("attributes".to_owned(), Value::Object(repaired_attrs));
                    let update_path =
                        format!("{scopes_path}/{}", percent_encode_component(&scope_id));
                    self.write_admin_object(
                        http::Method::PUT,
                        &update_path,
                        payload,
                        "update_mcp_client_scope",
                    )
                    .await?;
                    mutated = true;
                }

                // Remove any stray protocol mappers attached to the operation scope so it stays a
                // pure scope marker and never injects arbitrary claims.
                let mappers_path = format!(
                    "{scopes_path}/{}/protocol-mappers/models",
                    percent_encode_component(&scope_id)
                );
                let scope_mappers = self
                    .list_admin_objects(&mappers_path, "list_mcp_scope_protocol_mappers")
                    .await?;
                for mapper in scope_mappers {
                    let mid =
                        extract_safe_client_uuid(&mapper, "delete_mcp_scope_protocol_mapper")?;
                    let del_path = format!("{mappers_path}/{}", percent_encode_component(&mid));
                    self.delete_admin_object(&del_path, "delete_mcp_scope_protocol_mapper")
                        .await?;
                    mutated = true;
                }
                continue;
            }

            let mut payload = Map::new();
            payload.insert("name".to_owned(), Value::String(scope_name.clone()));
            payload.insert(
                "protocol".to_owned(),
                Value::String("openid-connect".to_owned()),
            );
            payload.insert("attributes".to_owned(), Value::Object(desired_attrs));
            self.write_admin_object(
                http::Method::POST,
                &scopes_path,
                payload,
                "create_mcp_client_scope",
            )
            .await?;
            mutated = true;
        }
        Ok(mutated)
    }

    /// Declaratively reconciles canonical `/{factory}/{stream}/{role}` Keycloak Realm Groups under
    /// the pre-existing installation-base-owned `/{factory}/{stream}` Stream parent group using
    /// FGAP v2 desired-set creation + pruning (`#209`, `#218`, `D-12`, `SPEC.md` §§5.7, 7.1) plus
    /// optional live `e_auth` (`POST /v1/authority/directory`) group & non-`B3A`/non-`B4`
    /// membership synchronization.
    ///
    /// Security & rollout invariants:
    /// - Validates every declared role as a strict lowercase RFC 1123 slug and enforces the
    ///   client-side defense-in-depth denylist (`/forgejo`, `realm-management`, platform bootstrap
    ///   `admin`/`gitops`/`lead`, `B3A` statutory `betriebsrat`/`sbv`/`jav`, `B4` Tier-0 roles,
    ///   and live `e_auth` `B3A`/`B4` roles) BEFORE issuing any Admin API mutation.
    /// - Treats non-canonical `groupScheme` (`!= "/{factory}/{stream}/{role}"`) or unset
    ///   `factoryName` as not applicable (`Ok(false)` + warning) so installations using custom
    ///   schemes keep reconciling JWKS and OIDC clients cleanly.
    /// - Makes ZERO `/groups` API calls when `reconcile_realm_groups` is `false`, when
    ///   `declared_roles` is empty (and no `e_auth` projection is attached), or when only platform
    ///   bootstrap roles are declared and pruning is disabled.
    /// - Verifies `path == "/{factory}/{stream}"`, `name == stream`, AND non-empty `parentId` on
    ///   the `group-by-path` lookup response before reading/mutating any child group.
    /// - Treats HTTP `409 Conflict` on child creation as idempotent `AlreadyExists`, preserving
    ///   compatibility with Keycloak `26.8.2` FGAP v2 setups where `GET /children` returns `[]`.
    /// - Prunes ONLY stale non-protected leaf groups (`subGroupCount == 0`, matching `parentId`,
    ///   exact canonical path) up to `max_group_prunes_per_pass` (failing closed if exceeded).
    /// - When live `e_auth` projection is attached on a `usesKernel: true` Stream, fails closed
    ///   (ZERO pruning or membership mutations) on kernel outage, `self_only=true`, epoch
    ///   rollback, empty accounts against non-empty groups, or `max_membership_prunes_per_pass`
    ///   exceeded, and NEVER touches `B3A` or `B4` memberships.
    async fn reconcile_stream_realm_groups(
        &self,
        stream: &StreamName,
        declared_roles: &[String],
        uses_kernel: bool,
    ) -> Result<bool, IdentityError> {
        // Always enforce slug validation and denylist even when group reconciliation is disabled
        // or no non-platform roles remain.
        validate_declared_stream_roles(stream, declared_roles)?;

        if !self.reconcile_realm_groups {
            return Ok(false);
        }

        if self.group_scheme != CANONICAL_REALM_GROUP_SCHEME {
            tracing::warn!(
                event = "identity_realm_group_reconcile_skipped",
                stream = %stream.as_str(),
                reason = "non_canonical_group_scheme",
                "canonical Realm Group reconciliation is only applicable when identity.groupScheme equals `/{{factory}}/{{stream}}/{{role}}`"
            );
            return Ok(false);
        }

        let Some(ref factory) = self.factory_name else {
            tracing::warn!(
                event = "identity_realm_group_reconcile_skipped",
                stream = %stream.as_str(),
                reason = "missing_factory_name",
                "canonical Realm Group reconciliation skipped because WORKSPACE_CONTROLLER_FACTORY_NAME is unset"
            );
            return Ok(false);
        };

        // Fetch optional live `e_auth` group & membership projection for kernel-integrated Streams.
        // Any `e_auth` fetch/validation failure aborts pruning & membership sync fail-closed!
        let live_projection: Option<StreamAuthorityGroupProjection> = if uses_kernel
            && let Some(ref source) = self.authority_projection
        {
            match source.fetch_stream_projection(factory, stream).await {
                Ok(proj) => Some(proj),
                Err(err) => {
                    tracing::warn!(
                        event = "identity_e_auth_projection_failed",
                        stream = %stream.as_str(),
                        error_code = err.code(),
                        detail = %err,
                        "failing closed on e_auth projection sync; skipping Realm Group pruning and membership mutations"
                    );
                    return Err(IdentityError::AdminApiFailed {
                        operation: "fetch_e_auth_directory",
                        status_code: match err {
                            crate::identity::e_auth::AuthorityProjectionError::Refused {
                                status_code,
                                ..
                            }
                            | crate::identity::e_auth::AuthorityProjectionError::KernelFailure {
                                status_code,
                                ..
                            }
                            | crate::identity::e_auth::AuthorityProjectionError::HttpStatus {
                                status_code,
                            } => Some(status_code),
                            _ => None,
                        },
                        retryable: err.is_retryable(),
                    });
                }
            }
        } else {
            None
        };

        let effective_protection = match live_projection.as_ref() {
            Some(proj) => self.protection_policy.with_dynamic_protected(
                proj.protected_b3a_roles.iter().cloned(),
                proj.protected_b4_roles.iter().cloned(),
            ),
            None => self.protection_policy.clone(),
        };

        // Combine Stream-declared roles with live `e_auth` managed roles (deduplicated & sorted).
        let mut effective_roles_set: BTreeSet<String> = declared_roles.iter().cloned().collect();
        if let Some(ref proj) = live_projection {
            for role in &proj.managed_roles {
                effective_roles_set.insert(role.clone());
            }
        }
        let effective_roles: Vec<String> = effective_roles_set.into_iter().collect();

        if effective_roles.is_empty() && live_projection.is_none() {
            return Ok(false);
        }
        let has_managed_role = effective_roles
            .iter()
            .any(|role| !effective_protection.classify(role).is_protected());
        if !has_managed_role && !self.prune_stale_realm_groups && live_projection.is_none() {
            return Ok(false);
        }

        // Resolve the pre-existing installation-base-owned `/{factory}/{stream}` parent group.
        let parent_path = format!("/{factory}/{}", stream.as_str());
        let lookup_path = format!(
            "{}/group-by-path/{}/{}",
            self.admin_base_path,
            percent_encode_component(factory),
            percent_encode_component(stream.as_str()),
        );
        let (lookup_status, lookup_body) = self
            .send_admin_request(
                http::Method::GET,
                &lookup_path,
                None,
                "lookup_stream_realm_group",
            )
            .await?;
        if lookup_status == http::StatusCode::NOT_FOUND {
            return Err(IdentityError::AdminApiFailed {
                operation: "lookup_stream_realm_group",
                status_code: Some(404),
                retryable: true,
            });
        }
        if lookup_status != http::StatusCode::OK {
            return Err(classify_admin_status(
                "lookup_stream_realm_group",
                lookup_status,
            ));
        }
        let parent_obj: Map<String, Value> =
            serde_json::from_slice(&lookup_body).map_err(|_| IdentityError::AdminApiFailed {
                operation: "lookup_stream_realm_group",
                status_code: Some(lookup_status.as_u16()),
                retryable: false,
            })?;
        let returned_path = parent_obj.get("path").and_then(Value::as_str);
        let returned_name = parent_obj.get("name").and_then(Value::as_str);
        let returned_parent_id = parent_obj
            .get("parentId")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty());
        if returned_path != Some(parent_path.as_str())
            || returned_name != Some(stream.as_str())
            || returned_parent_id.is_none()
        {
            return Err(IdentityError::ForbiddenRealmGroup {
                target: returned_path.unwrap_or("<missing>").to_owned(),
                reason: "Keycloak group-by-path returned a group failing canonical `/{factory}/{stream}` path, name, or parentId checks",
            });
        }
        let parent_gid = extract_safe_client_uuid(&parent_obj, "lookup_stream_realm_group")?;

        // Read all visible child groups under `/{factory}/{stream}` with deterministic pagination.
        let existing_children = self
            .list_stream_realm_group_children(factory, stream, &parent_gid)
            .await?;
        let mut known_child_ids: BTreeMap<String, String> = existing_children
            .iter()
            .map(|c| (c.name.clone(), c.id.clone()))
            .collect();

        let plan = plan_stream_realm_group_desired_set(
            &self.group_scheme,
            factory,
            stream,
            &parent_gid,
            &effective_roles,
            &existing_children,
            &effective_protection,
            self.prune_stale_realm_groups,
        )?;

        let children_base = format!(
            "{}/groups/{}/children",
            self.admin_base_path,
            percent_encode_component(&parent_gid),
        );

        let mut mutated = false;

        // 1. Create missing desired non-protected leaf groups (`POST /groups/{parent_id}/children`).
        for group in &plan.to_create {
            assert_group_mutation_allowed(group)?;
            let mut payload = Map::new();
            payload.insert("name".to_owned(), Value::String(group.role().to_owned()));
            let body =
                serde_json::to_vec(&payload).map_err(|_| IdentityError::SerializationFailed {
                    context: "Keycloak realm group create payload",
                })?;
            let (status, resp_body) = self
                .send_admin_request(
                    http::Method::POST,
                    &children_base,
                    Some(&body),
                    "create_stream_realm_group",
                )
                .await?;
            match status {
                http::StatusCode::CREATED | http::StatusCode::OK | http::StatusCode::NO_CONTENT => {
                    mutated = true;
                    if let Ok(Value::Object(created_obj)) =
                        serde_json::from_slice::<Value>(&resp_body)
                        && let Ok(created_id) =
                            extract_safe_client_uuid(&created_obj, "create_stream_realm_group")
                    {
                        known_child_ids.insert(group.role().to_owned(), created_id);
                    }
                }
                http::StatusCode::CONFLICT => {
                    tracing::debug!(
                        stream = %stream.as_str(),
                        group_path = %group.full_path(),
                        "canonical Stream Realm Group already exists (409 Conflict treated as idempotent)"
                    );
                }
                other => {
                    return Err(classify_admin_status("create_stream_realm_group", other));
                }
            }
        }

        // 2. FGAP v2 desired-set pruning (`D-12`): prune stale non-protected leaf groups up to the
        //    configured blast-radius cap (`max_group_prunes_per_pass`), NEVER touching B3A, B4,
        //    platform bootstrap, `/forgejo`, `realm-management`, or subgroup parents.
        if let Some(ref proj) = live_projection
            && proj.total_accounts_observed == 0
            && !plan.to_prune.is_empty()
        {
            tracing::warn!(
                event = "identity_e_auth_empty_accounts_group_prune_blocked",
                stream = %stream.as_str(),
                auth_epoch = proj.auth_epoch,
                blocked_prunes = plan.to_prune.len(),
                "failing closed: refusing to prune Realm Groups when e_auth returned zero accounts"
            );
            return Err(IdentityError::AdminApiFailed {
                operation: "prune_stream_realm_groups_empty_e_auth_accounts",
                status_code: None,
                retryable: true,
            });
        }
        if plan.to_prune.len() > self.max_group_prunes_per_pass {
            tracing::warn!(
                event = "identity_realm_group_prune_cap_exceeded",
                stream = %stream.as_str(),
                planned_prunes = plan.to_prune.len(),
                max_group_prunes_per_pass = self.max_group_prunes_per_pass,
                "refusing Realm Group pruning pass because stale group count exceeds blast-radius ceiling"
            );
            return Err(IdentityError::AdminApiFailed {
                operation: "prune_stream_realm_groups_cap_exceeded",
                status_code: None,
                retryable: false,
            });
        }
        for stale_child in &plan.to_prune {
            assert_group_prune_allowed(
                factory,
                stream,
                &parent_gid,
                stale_child,
                &effective_protection,
            )?;
            let delete_path = format!(
                "{}/groups/{}",
                self.admin_base_path,
                percent_encode_component(&stale_child.id),
            );
            let (status, _) = self
                .send_admin_request(
                    http::Method::DELETE,
                    &delete_path,
                    None,
                    "delete_stream_realm_group",
                )
                .await?;
            match status {
                http::StatusCode::NO_CONTENT | http::StatusCode::OK => {
                    mutated = true;
                    known_child_ids.remove(&stale_child.name);
                    tracing::info!(
                        event = "identity_realm_group_pruned",
                        stream = %stream.as_str(),
                        group_path = %stale_child.path,
                        "pruned stale non-protected Stream Realm Group"
                    );
                }
                http::StatusCode::NOT_FOUND => {
                    known_child_ids.remove(&stale_child.name);
                }
                other => {
                    return Err(classify_admin_status("delete_stream_realm_group", other));
                }
            }
        }

        // 3. Live `e_auth` managed group membership projection sync (`D-12`): syncs user
        //    memberships strictly for managed non-B3A/non-B4 groups (NEVER touching B3A/B4).
        if let Some(ref proj) = live_projection
            && self
                .sync_e_auth_managed_group_memberships(
                    factory,
                    stream,
                    &parent_gid,
                    proj,
                    &effective_protection,
                    &mut known_child_ids,
                )
                .await?
        {
            mutated = true;
        }

        Ok(mutated)
    }

    /// Reads all direct child Realm Groups under `/{factory}/{stream}` using bounded pagination
    /// (`first`/`max=100`, capped at 2,000 children) and parses canonical leaf metadata fail-closed.
    async fn list_stream_realm_group_children(
        &self,
        factory: &str,
        stream: &StreamName,
        parent_gid: &str,
    ) -> Result<Vec<ExistingStreamChildGroup>, IdentityError> {
        const PAGE_SIZE: usize = 100;
        const MAX_CHILDREN: usize = 2_000;

        let children_base = format!(
            "{}/groups/{}/children",
            self.admin_base_path,
            percent_encode_component(parent_gid),
        );
        let parent_prefix = format!("/{factory}/{}/", stream.as_str());
        let mut seen_ids = BTreeSet::new();
        let mut out = Vec::new();
        let mut first = 0usize;

        while out.len() < MAX_CHILDREN {
            let page_path =
                format!("{children_base}?first={first}&max={PAGE_SIZE}&briefRepresentation=true");
            let page = self
                .list_admin_objects(&page_path, "list_stream_realm_group_children")
                .await?;
            let page_len = page.len();
            let mut added_any = false;

            for child in page {
                let Ok(id) = extract_safe_client_uuid(&child, "list_stream_realm_group_children")
                else {
                    continue;
                };
                if !seen_ids.insert(id.clone()) {
                    continue;
                }
                let Some(name) = child
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                else {
                    continue;
                };
                let path = child
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                // Honor explicit `parentId` when present (failing closed on mismatch); when brief
                // representations omit `parentId`, bind to `parent_gid` ONLY if `path` matches the
                // exact canonical child leaf path under `/{factory}/{stream}/{name}`.
                let expected_leaf_path = format!("{parent_prefix}{name}");
                let parent_id = match child.get("parentId").and_then(Value::as_str) {
                    Some(pid) if !pid.is_empty() => Some(pid.to_owned()),
                    _ if path == expected_leaf_path => Some(parent_gid.to_owned()),
                    _ => None,
                };
                let count_field = child
                    .get("subGroupCount")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let arr_count = child
                    .get("subGroups")
                    .and_then(Value::as_array)
                    .map_or(0, |arr| arr.len() as u64);
                let sub_group_count = count_field.max(arr_count);

                out.push(ExistingStreamChildGroup {
                    id,
                    name,
                    path,
                    parent_id,
                    sub_group_count,
                });
                added_any = true;
                if out.len() >= MAX_CHILDREN {
                    break;
                }
            }

            if page_len < PAGE_SIZE || !added_any {
                break;
            }
            first = first.saturating_add(page_len);
        }

        out.sort();
        Ok(out)
    }

    /// Synchronizes Keycloak user group memberships for managed non-`B3A`/non-`B4` groups from a
    /// validated live `e_auth` projection (`SPEC.md` §7.1, `D-12`).
    async fn sync_e_auth_managed_group_memberships(
        &self,
        factory: &str,
        stream: &StreamName,
        parent_gid: &str,
        projection: &StreamAuthorityGroupProjection,
        protection: &GroupProtectionPolicy,
        known_child_ids: &mut BTreeMap<String, String>,
    ) -> Result<bool, IdentityError> {
        struct PlannedMemberOp {
            group_id: String,
            role: String,
            group_path: String,
            user_id: String,
            subject_hash: String,
        }

        let mut planned_adds: Vec<PlannedMemberOp> = Vec::new();
        let mut planned_removals: Vec<PlannedMemberOp> = Vec::new();

        for (role, desired_subjects) in &projection.managed_group_members {
            if protection.classify(role).is_protected() {
                continue;
            }
            let group_path = format!("/{factory}/{}/{role}", stream.as_str());
            assert_group_membership_sync_allowed(factory, stream, role, &group_path, protection)?;

            let group_id = match known_child_ids.get(role).cloned() {
                Some(gid) => gid,
                None => {
                    let Some(resolved) = self
                        .lookup_canonical_leaf_group_id(factory, stream, role, parent_gid)
                        .await?
                    else {
                        continue;
                    };
                    known_child_ids.insert(role.clone(), resolved.clone());
                    resolved
                }
            };

            let current_members = self.list_group_members_paginated(&group_id).await?;
            let mut present_keys: BTreeSet<String> = BTreeSet::new();
            for (uid, username) in &current_members {
                present_keys.insert(uid.clone());
                if let Some(uname) = username {
                    present_keys.insert(uname.clone());
                }
                let still_desired = desired_subjects.contains(uid)
                    || username
                        .as_deref()
                        .is_some_and(|uname| desired_subjects.contains(uname));
                if !still_desired {
                    let subject_label = username.as_deref().unwrap_or(uid.as_str());
                    planned_removals.push(PlannedMemberOp {
                        group_id: group_id.clone(),
                        role: role.clone(),
                        group_path: group_path.clone(),
                        user_id: uid.clone(),
                        subject_hash: pseudonymous_subject_hash(subject_label),
                    });
                }
            }

            for desired_subject in desired_subjects {
                if present_keys.contains(desired_subject) {
                    continue;
                }
                let Some(user_id) = self.lookup_keycloak_user_id(desired_subject).await? else {
                    tracing::warn!(
                        event = "identity_e_auth_member_user_not_found",
                        stream = %stream.as_str(),
                        group_path = %group_path,
                        auth_epoch = projection.auth_epoch,
                        subject_hash = %pseudonymous_subject_hash(desired_subject),
                        "skipping e_auth group membership add because Keycloak user does not exist yet"
                    );
                    continue;
                };
                if current_members.iter().any(|(uid, _)| uid == &user_id) {
                    continue;
                }
                planned_adds.push(PlannedMemberOp {
                    group_id: group_id.clone(),
                    role: role.clone(),
                    group_path: group_path.clone(),
                    user_id,
                    subject_hash: pseudonymous_subject_hash(desired_subject),
                });
            }
        }

        // Blast-radius guard 1: refuse membership removals if e_auth returned zero accounts while
        // managed Keycloak groups still have active members.
        if projection.total_accounts_observed == 0 && !planned_removals.is_empty() {
            tracing::warn!(
                event = "identity_e_auth_empty_accounts_prune_blocked",
                stream = %stream.as_str(),
                auth_epoch = projection.auth_epoch,
                blocked_removals = planned_removals.len(),
                "failing closed: refusing to remove managed group memberships when e_auth returned zero accounts"
            );
            return Err(IdentityError::AdminApiFailed {
                operation: "sync_e_auth_group_memberships_empty_accounts",
                status_code: None,
                retryable: true,
            });
        }

        // Blast-radius guard 2: refuse mass membership pruning above `max_membership_prunes_per_pass`.
        if planned_removals.len() > self.max_membership_prunes_per_pass {
            tracing::warn!(
                event = "identity_e_auth_membership_prune_cap_exceeded",
                stream = %stream.as_str(),
                auth_epoch = projection.auth_epoch,
                planned_removals = planned_removals.len(),
                max_membership_prunes_per_pass = self.max_membership_prunes_per_pass,
                "failing closed: planned e_auth membership removals exceed blast-radius ceiling"
            );
            return Err(IdentityError::AdminApiFailed {
                operation: "sync_e_auth_group_memberships_cap_exceeded",
                status_code: None,
                retryable: false,
            });
        }

        let mut mutated = false;
        for add in &planned_adds {
            assert_group_membership_sync_allowed(
                factory,
                stream,
                &add.role,
                &add.group_path,
                protection,
            )?;
            let put_path = format!(
                "{}/users/{}/groups/{}",
                self.admin_base_path,
                percent_encode_component(&add.user_id),
                percent_encode_component(&add.group_id),
            );
            let (status, _) = self
                .send_admin_request(
                    http::Method::PUT,
                    &put_path,
                    None,
                    "add_user_to_realm_group",
                )
                .await?;
            match status {
                http::StatusCode::NO_CONTENT | http::StatusCode::OK | http::StatusCode::CREATED => {
                    mutated = true;
                    tracing::info!(
                        event = "identity_e_auth_group_member_added",
                        stream = %stream.as_str(),
                        group_path = %add.group_path,
                        auth_epoch = projection.auth_epoch,
                        subject_hash = %add.subject_hash,
                        "added managed Realm Group membership from e_auth projection"
                    );
                }
                other => {
                    return Err(classify_admin_status("add_user_to_realm_group", other));
                }
            }
        }

        for rem in &planned_removals {
            assert_group_membership_sync_allowed(
                factory,
                stream,
                &rem.role,
                &rem.group_path,
                protection,
            )?;
            let del_path = format!(
                "{}/users/{}/groups/{}",
                self.admin_base_path,
                percent_encode_component(&rem.user_id),
                percent_encode_component(&rem.group_id),
            );
            let (status, _) = self
                .send_admin_request(
                    http::Method::DELETE,
                    &del_path,
                    None,
                    "remove_user_from_realm_group",
                )
                .await?;
            match status {
                http::StatusCode::NO_CONTENT | http::StatusCode::OK => {
                    mutated = true;
                    tracing::info!(
                        event = "identity_e_auth_group_member_removed",
                        stream = %stream.as_str(),
                        group_path = %rem.group_path,
                        auth_epoch = projection.auth_epoch,
                        subject_hash = %rem.subject_hash,
                        "pruned stale managed Realm Group membership from e_auth projection"
                    );
                }
                http::StatusCode::NOT_FOUND => {}
                other => {
                    return Err(classify_admin_status("remove_user_from_realm_group", other));
                }
            }
        }

        Ok(mutated)
    }

    async fn lookup_canonical_leaf_group_id(
        &self,
        factory: &str,
        stream: &StreamName,
        role: &str,
        expected_parent_gid: &str,
    ) -> Result<Option<String>, IdentityError> {
        let expected_path = format!("/{factory}/{}/{role}", stream.as_str());
        let lookup_path = format!(
            "{}/group-by-path/{}/{}/{}",
            self.admin_base_path,
            percent_encode_component(factory),
            percent_encode_component(stream.as_str()),
            percent_encode_component(role),
        );
        let (status, body) = self
            .send_admin_request(
                http::Method::GET,
                &lookup_path,
                None,
                "lookup_leaf_realm_group",
            )
            .await?;
        if status == http::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status != http::StatusCode::OK {
            return Err(classify_admin_status("lookup_leaf_realm_group", status));
        }
        let obj: Map<String, Value> =
            serde_json::from_slice(&body).map_err(|_| IdentityError::AdminApiFailed {
                operation: "lookup_leaf_realm_group",
                status_code: Some(status.as_u16()),
                retryable: false,
            })?;
        let returned_path = obj.get("path").and_then(Value::as_str);
        let returned_name = obj.get("name").and_then(Value::as_str);
        let parent_ok = match obj.get("parentId").and_then(Value::as_str) {
            Some(pid) if !pid.is_empty() => pid == expected_parent_gid,
            _ => true,
        };
        if returned_path != Some(expected_path.as_str())
            || returned_name != Some(role)
            || !parent_ok
        {
            return Err(IdentityError::ForbiddenRealmGroup {
                target: returned_path.unwrap_or("<missing>").to_owned(),
                reason: "Keycloak group-by-path returned a leaf group failing canonical path, name, or parentId checks",
            });
        }
        extract_safe_client_uuid(&obj, "lookup_leaf_realm_group").map(Some)
    }

    async fn list_group_members_paginated(
        &self,
        group_id: &str,
    ) -> Result<Vec<(String, Option<String>)>, IdentityError> {
        const PAGE_SIZE: usize = 100;
        const MAX_MEMBERS: usize = 5_000;

        let members_base = format!(
            "{}/groups/{}/members",
            self.admin_base_path,
            percent_encode_component(group_id),
        );
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut first = 0usize;

        while out.len() < MAX_MEMBERS {
            let page_path = format!("{members_base}?first={first}&max={PAGE_SIZE}");
            let page = self
                .list_admin_objects(&page_path, "list_realm_group_members")
                .await?;
            let page_len = page.len();
            let mut added_any = false;
            for user in page {
                let Ok(uid) = extract_safe_client_uuid(&user, "list_realm_group_members") else {
                    continue;
                };
                if !seen.insert(uid.clone()) {
                    continue;
                }
                let username = user
                    .get("username")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                out.push((uid, username));
                added_any = true;
                if out.len() >= MAX_MEMBERS {
                    break;
                }
            }
            if page_len < PAGE_SIZE || !added_any {
                break;
            }
            first = first.saturating_add(page_len);
        }

        out.sort();
        Ok(out)
    }

    async fn lookup_keycloak_user_id(
        &self,
        subject: &str,
    ) -> Result<Option<String>, IdentityError> {
        let query_path = format!(
            "{}/users?username={}&exact=true",
            self.admin_base_path,
            percent_encode_component(subject),
        );
        let users = self
            .list_admin_objects(&query_path, "lookup_keycloak_user")
            .await?;
        for user in users {
            if user.get("username").and_then(Value::as_str) == Some(subject) {
                return extract_safe_client_uuid(&user, "lookup_keycloak_user").map(Some);
            }
        }
        // Fallback: `subject` may already be a Keycloak user UUID (`sub`).
        if is_safe_uuid_segment(subject) {
            let by_id_path = format!(
                "{}/users/{}",
                self.admin_base_path,
                percent_encode_component(subject),
            );
            let (status, body) = self
                .send_admin_request(
                    http::Method::GET,
                    &by_id_path,
                    None,
                    "lookup_keycloak_user_by_id",
                )
                .await?;
            if status == http::StatusCode::OK
                && let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&body)
            {
                return extract_safe_client_uuid(&obj, "lookup_keycloak_user_by_id").map(Some);
            }
            if status != http::StatusCode::NOT_FOUND && status != http::StatusCode::OK {
                return Err(classify_admin_status("lookup_keycloak_user_by_id", status));
            }
        }
        Ok(None)
    }

    /// Reads the Stream's identity provider, workload client, public PKCE human login client,
    /// confidential RFC 8693 kernel token-exchange client, application login client, and MCP
    /// clients, refusing ANY of them when it is not owned by workspace-controller for this exact
    /// `(stream, issuer)` pair and expected client role.
    #[allow(
        clippy::too_many_arguments,
        reason = "all client names of one Stream and which optional clients are wanted"
    )]
    async fn find_owned_registration(
        &self,
        workload_name: &str,
        login_name: &str,
        kernel_exchange_name: &str,
        apps_name: &str,
        mcp_name: &str,
        mcp_managed_name: &str,
        mcp_kernel_exchange_name: &str,
        mcp_cloud_prefix: &str,
        host_service_prefix: &str,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
        want_kernel_exchange: bool,
        want_apps: bool,
        want_mcp: bool,
        want_mcp_managed: bool,
        want_mcp_kernel_exchange: bool,
        desired_cloud_client_ids: &BTreeSet<String>,
        desired_host_service_client_ids: &BTreeSet<String>,
    ) -> Result<OwnedStreamRegistration, IdentityError> {
        if workload_name == self.controller_client_id
            || login_name == self.controller_client_id
            || kernel_exchange_name == self.controller_client_id
            || apps_name == self.controller_client_id
            || mcp_name == self.controller_client_id
            || mcp_managed_name == self.controller_client_id
            || mcp_kernel_exchange_name == self.controller_client_id
            || desired_cloud_client_ids.contains(&self.controller_client_id)
            || desired_host_service_client_ids.contains(&self.controller_client_id)
            || self
                .controller_client_id
                .strip_prefix(mcp_cloud_prefix)
                .is_some_and(is_mcp_vendor_name)
            || self
                .controller_client_id
                .strip_prefix(host_service_prefix)
                .is_some_and(is_host_service_alias)
        {
            return Err(IdentityError::OwnershipConflict {
                stream: stream.as_str().to_owned(),
            });
        }
        let idp = self.find_idp(workload_name).await?;
        let workload_client = self.find_client_by_id(workload_name).await?;
        let login_client = self.find_client_by_id(login_name).await?;
        let mut kernel_exchange_client = self.find_client_by_id(kernel_exchange_name).await?;
        let mut apps_client = self.find_client_by_id(apps_name).await?;
        let mut mcp_client = self.find_client_by_id(mcp_name).await?;
        let mut mcp_managed_client = self.find_client_by_id(mcp_managed_name).await?;
        let mut mcp_kernel_exchange_client =
            self.find_client_by_id(mcp_kernel_exchange_name).await?;
        let raw_mcp_cloud_clients = self.find_clients_by_prefix(mcp_cloud_prefix).await?;
        let raw_host_service_clients = self.find_clients_by_prefix(host_service_prefix).await?;

        if let Some(ref obj) = idp {
            verify_idp_ownership(obj, stream, issuer)?;
        }
        if let Some(ref obj) = workload_client {
            verify_workload_client_ownership(obj, stream, issuer)?;
        }
        if let Some(ref obj) = login_client {
            verify_public_client_ownership(obj, stream, issuer, CLIENT_ROLE_HUMAN_LOGIN)?;
        }
        if let Some(ref obj) = apps_client
            && let Err(err) =
                verify_public_client_ownership(obj, stream, issuer, CLIENT_ROLE_APP_LOGIN)
        {
            // As for `-kernel`: a sibling Stream keeps any controller-owned client of its own.
            if !want_apps
                && is_controller_owned_sibling_client(
                    obj,
                    stream,
                    issuer,
                    apps_name,
                    &self.client_id_template,
                )
            {
                apps_client = None;
            } else {
                return Err(err);
            }
        }
        if let Some(ref obj) = kernel_exchange_client
            && let Err(err) = verify_kernel_exchange_client_ownership(obj, stream, issuer)
        {
            let is_sibling = !want_kernel_exchange
                && is_controller_owned_sibling_client(
                    obj,
                    stream,
                    issuer,
                    kernel_exchange_name,
                    &self.client_id_template,
                );
            if is_sibling {
                kernel_exchange_client = None;
            } else {
                return Err(err);
            }
        }
        if let Some(ref obj) = mcp_client
            && let Err(err) =
                verify_public_client_ownership(obj, stream, issuer, CLIENT_ROLE_MCP_PUBLIC)
        {
            if !want_mcp
                && is_controller_owned_sibling_client(
                    obj,
                    stream,
                    issuer,
                    mcp_name,
                    &self.client_id_template,
                )
            {
                mcp_client = None;
            } else {
                return Err(err);
            }
        }
        if let Some(ref obj) = mcp_managed_client
            && let Err(err) =
                verify_public_client_ownership(obj, stream, issuer, CLIENT_ROLE_MCP_MANAGED)
        {
            if !want_mcp_managed
                && is_controller_owned_sibling_client(
                    obj,
                    stream,
                    issuer,
                    mcp_managed_name,
                    &self.client_id_template,
                )
            {
                mcp_managed_client = None;
            } else {
                return Err(err);
            }
        }
        if let Some(ref obj) = mcp_kernel_exchange_client
            && let Err(err) =
                verify_public_client_ownership(obj, stream, issuer, CLIENT_ROLE_MCP_KERNEL_EXCHANGE)
        {
            if !want_mcp_kernel_exchange
                && is_controller_owned_sibling_client(
                    obj,
                    stream,
                    issuer,
                    mcp_kernel_exchange_name,
                    &self.client_id_template,
                )
            {
                mcp_kernel_exchange_client = None;
            } else {
                return Err(err);
            }
        }
        let mut mcp_cloud_clients = Vec::new();
        for obj in raw_mcp_cloud_clients {
            let cid = obj
                .get("clientId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            match verify_public_client_ownership(&obj, stream, issuer, CLIENT_ROLE_MCP_CLOUD) {
                Ok(()) => mcp_cloud_clients.push(obj),
                Err(err) => {
                    let wanted = desired_cloud_client_ids.contains(&cid);
                    if !wanted
                        && (is_controller_owned_sibling_client(
                            &obj,
                            stream,
                            issuer,
                            &cid,
                            &self.client_id_template,
                        ) || is_other_installation_owned_client(&obj, issuer))
                    {
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        let mut host_service_exchange_clients = Vec::new();
        for obj in raw_host_service_clients {
            let cid = obj
                .get("clientId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            match verify_public_client_ownership(
                &obj,
                stream,
                issuer,
                CLIENT_ROLE_HOST_SERVICE_EXCHANGE,
            ) {
                Ok(()) => host_service_exchange_clients.push(obj),
                Err(err) => {
                    let wanted = desired_host_service_client_ids.contains(&cid);
                    let in_reserved_host_space = cid
                        .strip_prefix(host_service_prefix)
                        .is_some_and(is_host_service_alias);
                    if !wanted
                        && (!in_reserved_host_space
                            || is_controller_owned_sibling_client(
                                &obj,
                                stream,
                                issuer,
                                &cid,
                                &self.client_id_template,
                            )
                            || is_other_installation_owned_client(&obj, issuer))
                    {
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Ok(OwnedStreamRegistration {
            idp,
            workload_client,
            login_client,
            kernel_exchange_client,
            apps_client,
            mcp_client,
            mcp_managed_client,
            mcp_kernel_exchange_client,
            mcp_cloud_clients,
            host_service_exchange_clients,
        })
    }

    /// Read-only probe inspecting all Keycloak objects belonging to `stream` (IdP, workload,
    /// `-login`, `-kernel`, `-apps`, `-mcp`, `-mcp-managed`, `-mcp-kernel`, `-mcp-cloud-*`, and
    /// `-host-*`) for `issuer`.
    pub async fn find_remaining_stream_registration(
        &self,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
    ) -> Result<Option<String>, IdentityError> {
        let workload_name = self.stream_client_id(stream);
        let login_name = self.stream_login_client_id(stream);
        let kernel_exchange_name = self.stream_kernel_exchange_client_id(stream);
        let apps_name = self.stream_apps_client_id(stream);
        let mcp_name = self.stream_mcp_client_id(stream);
        let mcp_managed_name = self.stream_mcp_managed_client_id(stream);
        let mcp_kernel_exchange_name = self.stream_mcp_kernel_exchange_client_id(stream);
        let mcp_cloud_prefix = self.stream_mcp_cloud_prefix(stream);
        let host_service_prefix = self.stream_host_service_exchange_prefix(stream);

        let idp_owned = match self.find_idp(&workload_name).await? {
            Some(obj) => match verify_idp_ownership(&obj, stream, issuer) {
                Ok(()) => true,
                Err(err) => {
                    let obj_issuer = obj
                        .get("config")
                        .and_then(Value::as_object)
                        .and_then(|c| c.get("issuer"))
                        .and_then(Value::as_str);
                    if obj_issuer == Some(issuer.as_str()) {
                        return Err(err);
                    }
                    false
                }
            },
            None => false,
        };

        let check_client_owned = |obj: Option<Map<String, Value>>,
                                  role: Option<&'static str>|
         -> Result<bool, IdentityError> {
            let Some(obj) = obj else {
                return Ok(false);
            };
            let check = match role {
                None => verify_workload_client_ownership(&obj, stream, issuer),
                Some(r) => verify_public_client_ownership(&obj, stream, issuer, r),
            };
            match check {
                Ok(()) => Ok(true),
                Err(err) => {
                    let obj_issuer = obj
                        .get("attributes")
                        .and_then(Value::as_object)
                        .and_then(|a| a.get(ATTR_WORKSPACE_ISSUER))
                        .and_then(Value::as_str);
                    if obj_issuer == Some(issuer.as_str()) {
                        return Err(err);
                    }
                    Ok(false)
                }
            }
        };

        let workload_owned =
            check_client_owned(self.find_client_by_id(&workload_name).await?, None)?;
        let login_owned = check_client_owned(
            self.find_client_by_id(&login_name).await?,
            Some(CLIENT_ROLE_HUMAN_LOGIN),
        )?;
        let kernel_exchange_owned = check_client_owned(
            self.find_client_by_id(&kernel_exchange_name).await?,
            Some(CLIENT_ROLE_KERNEL_EXCHANGE),
        )?;
        let apps_owned = check_client_owned(
            self.find_client_by_id(&apps_name).await?,
            Some(CLIENT_ROLE_APP_LOGIN),
        )?;
        let mcp_owned = check_client_owned(
            self.find_client_by_id(&mcp_name).await?,
            Some(CLIENT_ROLE_MCP_PUBLIC),
        )?;
        let mcp_managed_owned = check_client_owned(
            self.find_client_by_id(&mcp_managed_name).await?,
            Some(CLIENT_ROLE_MCP_MANAGED),
        )?;
        let mcp_kernel_exchange_owned = check_client_owned(
            self.find_client_by_id(&mcp_kernel_exchange_name).await?,
            Some(CLIENT_ROLE_MCP_KERNEL_EXCHANGE),
        )?;
        let mut remaining_cloud_id: Option<String> = None;
        for obj in self.find_clients_by_prefix(&mcp_cloud_prefix).await? {
            let cid = obj
                .get("clientId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if check_client_owned(Some(obj), Some(CLIENT_ROLE_MCP_CLOUD))?
                && remaining_cloud_id.is_none()
            {
                remaining_cloud_id = Some(cid);
            }
        }
        let mut remaining_host_service_id: Option<String> = None;
        for obj in self.find_clients_by_prefix(&host_service_prefix).await? {
            let cid = obj
                .get("clientId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if check_client_owned(Some(obj), Some(CLIENT_ROLE_HOST_SERVICE_EXCHANGE))?
                && remaining_host_service_id.is_none()
            {
                remaining_host_service_id = Some(cid);
            }
        }

        if idp_owned || workload_owned {
            Ok(Some(workload_name))
        } else if login_owned {
            Ok(Some(login_name))
        } else if kernel_exchange_owned {
            Ok(Some(kernel_exchange_name))
        } else if apps_owned {
            Ok(Some(apps_name))
        } else if mcp_owned {
            Ok(Some(mcp_name))
        } else if mcp_managed_owned {
            Ok(Some(mcp_managed_name))
        } else if mcp_kernel_exchange_owned {
            Ok(Some(mcp_kernel_exchange_name))
        } else if let Some(cloud_id) = remaining_cloud_id {
            Ok(Some(cloud_id))
        } else if let Some(hs_id) = remaining_host_service_id {
            Ok(Some(hs_id))
        } else {
            Ok(None)
        }
    }
}

struct OwnedStreamRegistration {
    idp: Option<Map<String, Value>>,
    workload_client: Option<Map<String, Value>>,
    login_client: Option<Map<String, Value>>,
    kernel_exchange_client: Option<Map<String, Value>>,
    apps_client: Option<Map<String, Value>>,
    mcp_client: Option<Map<String, Value>>,
    mcp_managed_client: Option<Map<String, Value>>,
    mcp_kernel_exchange_client: Option<Map<String, Value>>,
    mcp_cloud_clients: Vec<Map<String, Value>>,
    host_service_exchange_clients: Vec<Map<String, Value>>,
}

impl IdentityAdapter for KeycloakIdentityAdapter {
    async fn upsert_stream_client_jwks(
        &self,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
        jwks: &PublicJwks,
        uses_kernel: bool,
        applications: bool,
        isolated_confirmation_origin: bool,
        application_roles: &[String],
        mcp: Option<&StreamMcpRegistration>,
    ) -> Result<UpsertOutcome, IdentityError> {
        let workload_name = self.stream_client_id(stream);
        let login_name = self.stream_login_client_id(stream);
        let kernel_exchange_name = self.stream_kernel_exchange_client_id(stream);
        let apps_name = self.stream_apps_client_id(stream);
        let mcp_name = self.stream_mcp_client_id(stream);
        let mcp_managed_name = self.stream_mcp_managed_client_id(stream);
        let mcp_kernel_exchange_name = self.stream_mcp_kernel_exchange_client_id(stream);
        let mcp_cloud_prefix = self.stream_mcp_cloud_prefix(stream);
        let host_service_prefix = self.stream_host_service_exchange_prefix(stream);

        let desired_kernel_audience = uses_kernel
            .then_some(())
            .and(self.kernel_audience.as_deref());
        let mut desired_host_service_rules: Vec<&HostServiceAudienceRule> =
            if desired_kernel_audience.is_some() {
                self.host_service_audiences
                    .iter()
                    .filter(|rule| rule.applies_to_stream(stream))
                    .collect()
            } else {
                Vec::new()
            };
        desired_host_service_rules.sort_unstable_by_key(|rule| rule.alias.as_str());
        let desired_host_service_targets: Vec<(&HostServiceAudienceRule, String)> =
            desired_host_service_rules
                .into_iter()
                .map(|rule| {
                    let cid = self.stream_host_service_exchange_client_id(stream, &rule.alias);
                    (rule, cid)
                })
                .collect();
        let desired_host_service_client_ids: BTreeSet<String> = desired_host_service_targets
            .iter()
            .map(|(_, cid)| cid.clone())
            .collect();
        let desired_apps_uris = if applications {
            let app_domain = self.app_domain.as_deref().ok_or(IdentityError::InvalidConfig {
                field: "appDomain",
                reason: "a Stream declares applications but WORKSPACE_CONTROLLER_APP_DOMAIN (installation.entry.appDomain) is not configured",
            })?;
            let app_origin = if self.app_entry_port == 443 {
                format!("https://{}.{app_domain}", stream.as_str())
            } else {
                format!(
                    "https://{}.{app_domain}:{}",
                    stream.as_str(),
                    self.app_entry_port
                )
            };
            let redirect = format!("{app_origin}/oauth2/callback");
            // Target `/oauth2/sign_in` (always routed by HTTPRoute/apps-login even for sub-path
            // apps without a root `/` route; SPEC.md §5.9).
            let post_logout_uri = format!("{app_origin}/oauth2/sign_in");
            // Canonical client `baseUrl` so Keycloak `error.ftl` / `info.ftl` always carries a
            // verified return link back to the Stream's application origin (`SPEC.md` §§5.7, 5.9).
            let base_url = format!("{app_origin}/");
            Some((vec![redirect], base_url, post_logout_uri))
        } else {
            None
        };
        let desired_mcp_resource = if let Some(mcp_reg) = mcp {
            validate_mcp_registration(mcp_reg)?;
            let app_domain = self.app_domain.as_deref().ok_or(IdentityError::InvalidConfig {
                field: "appDomain",
                reason: "a Stream declares mcp but WORKSPACE_CONTROLLER_APP_DOMAIN (installation.entry.appDomain) is not configured",
            })?;
            let resource_uri = mcp_resource_uri(stream, app_domain, self.app_entry_port)?;
            if self.kernel_audience.as_deref() == Some(resource_uri.as_str()) {
                return Err(IdentityError::InvalidConfig {
                    field: "kernelAudience",
                    reason: "core.kernelAudience must not equal a Stream's derived MCP resource URI (would bypass RFC 8693 token exchange)",
                });
            }
            Some(resource_uri)
        } else {
            None
        };
        let desired_cloud_client_ids: BTreeSet<String> = mcp
            .map(|m| {
                m.cloud_connectors
                    .iter()
                    .map(|cc| self.stream_mcp_cloud_client_id(stream, &cc.vendor))
                    .collect()
            })
            .unwrap_or_default();
        let want_mcp_managed = mcp.and_then(|m| m.managed_client.as_ref()).is_some();
        let want_mcp_kernel = mcp.is_some() && desired_kernel_audience.is_some();

        // Collect all declared Stream role slugs (union of namespace `application-roles-json` +
        // optional `terminal-json` + optional `mcp.application_roles`), strictly validated before
        // any Keycloak Admin API call (`#209`).
        let mut combined_roles_set: BTreeSet<String> = BTreeSet::new();
        for role in application_roles {
            combined_roles_set.insert(role.clone());
        }
        if let Some(mcp_reg) = mcp {
            for role in &mcp_reg.application_roles {
                combined_roles_set.insert(role.clone());
            }
        }
        let combined_roles: Vec<String> = combined_roles_set.into_iter().collect();
        validate_declared_stream_roles(stream, &combined_roles)?;

        // Defense in depth: re-serialize canonical validated public JWKS.
        let canonical_jwks = jwks.to_canonical_json()?;
        let reg = self
            .find_owned_registration(
                &workload_name,
                &login_name,
                &kernel_exchange_name,
                &apps_name,
                &mcp_name,
                &mcp_managed_name,
                &mcp_kernel_exchange_name,
                &mcp_cloud_prefix,
                &host_service_prefix,
                stream,
                issuer,
                desired_kernel_audience.is_some(),
                desired_apps_uris.is_some(),
                mcp.is_some(),
                want_mcp_managed,
                want_mcp_kernel,
                &desired_cloud_client_ids,
                &desired_host_service_client_ids,
            )
            .await?;

        let mut outcomes: Vec<UpsertOutcome> = Vec::new();

        // 0. Canonical `/{factory}/{stream}/{role}` Realm Groups FIRST (FGAP v2 desired-set
        //    creation + pruning of stale non-B3A/non-B4 leaf groups plus optional live `e_auth`
        //    projection sync; `#209`, `#218`, `D-12`). Never short-circuit Steps 1–6d on a group
        //    error (e.g. 404 while the installation base bootstraps the parent group or transient
        //    `e_auth` outage) so vCluster JWKS rotation and workload federation never stall;
        //    surface the error after client upsert for bounded retry.
        let group_reconcile_res = self
            .reconcile_stream_realm_groups(stream, &combined_roles, uses_kernel)
            .await;
        match &group_reconcile_res {
            Ok(true) => outcomes.push(UpsertOutcome::Updated),
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(
                    event = "identity_realm_group_reconcile_deferred_error",
                    stream = %stream.as_str(),
                    error_code = err.code(),
                    detail = %err,
                    "continuing Stream IdP JWKS and OIDC client upsert before surfacing Realm Group reconciliation error"
                );
            }
        }

        // 1. Identity Provider
        let idp_outcome = match reg.idp {
            None => {
                let mut obj = Map::new();
                apply_managed_idp_fields(&mut obj, &workload_name, stream, issuer, &canonical_jwks);
                let path = format!("{}/identity-provider/instances", self.admin_base_path);
                self.write_admin_object(http::Method::POST, &path, obj, "create_idp")
                    .await?;
                UpsertOutcome::Created
            }
            Some(obj) if idp_matches_desired(&obj, &workload_name, stream, issuer, jwks) => {
                UpsertOutcome::Unchanged
            }
            Some(mut obj) => {
                apply_managed_idp_fields(&mut obj, &workload_name, stream, issuer, &canonical_jwks);
                self.write_admin_object(
                    http::Method::PUT,
                    &self.idp_path(&workload_name),
                    obj,
                    "update_idp",
                )
                .await?;
                UpsertOutcome::Updated
            }
        };
        outcomes.push(idp_outcome);

        // 2. Workload federated-jwt client (`stream-<name>`)
        let workload_outcome = match reg.workload_client {
            None => {
                let mut obj = Map::new();
                apply_managed_client_fields(
                    &mut obj,
                    &workload_name,
                    &self.workload_subject,
                    stream,
                    issuer,
                );
                // Avoid Keycloak 26.8.2 synthesizing `redirectUris`/`webOrigins: ["/*"]` when
                // `rootUrl: ""` is sent on `POST /clients`.
                for url_key in EMPTY_CLIENT_URL_FIELDS {
                    obj.remove(url_key);
                }
                let path = format!("{}/clients", self.admin_base_path);
                self.write_admin_object(http::Method::POST, &path, obj, "create_client")
                    .await?;
                UpsertOutcome::Created
            }
            Some(obj)
                if client_matches_desired(
                    &obj,
                    &workload_name,
                    &self.workload_subject,
                    stream,
                    issuer,
                ) =>
            {
                UpsertOutcome::Unchanged
            }
            Some(mut obj) => {
                let internal_id = extract_safe_client_uuid(&obj, "update_client")?;
                apply_managed_client_fields(
                    &mut obj,
                    &workload_name,
                    &self.workload_subject,
                    stream,
                    issuer,
                );
                let path = format!(
                    "{}/clients/{}",
                    self.admin_base_path,
                    percent_encode_component(&internal_id),
                );
                self.write_admin_object(http::Method::PUT, &path, obj, "update_client")
                    .await?;
                UpsertOutcome::Updated
            }
        };
        outcomes.push(workload_outcome);

        // 3. Public PKCE kubectl login client (`stream-<name>-login`)
        let desired_mappers = desired_login_protocol_mappers(stream, &self.group_claim);
        outcomes.push(
            self.upsert_public_client(
                reg.login_client,
                &login_name,
                &self.login_redirect_uris,
                None,
                None,
                CLIENT_ROLE_HUMAN_LOGIN,
                &desired_mappers,
                &[],
                stream,
                issuer,
            )
            .await?,
        );

        // 4. Public PKCE browser application login client (`stream-<name>-apps`)
        let desired_apps_host_targets: Vec<(&str, &str)> = desired_host_service_targets
            .iter()
            .map(|(rule, cid)| (rule.alias.as_str(), cid.as_str()))
            .collect();
        let apps_outcome = match (desired_apps_uris, reg.apps_client) {
            (Some((redirect_uris, base_url, post_logout_uri)), existing) => {
                let desired_app_mappers = desired_app_protocol_mappers(
                    &self.group_claim,
                    desired_kernel_audience.map(|_| kernel_exchange_name.as_str()),
                    &desired_apps_host_targets,
                    isolated_confirmation_origin,
                );
                self.upsert_public_client(
                    existing,
                    &apps_name,
                    &redirect_uris,
                    Some(&base_url),
                    Some(&post_logout_uri),
                    CLIENT_ROLE_APP_LOGIN,
                    &desired_app_mappers,
                    &[],
                    stream,
                    issuer,
                )
                .await?
            }
            (None, Some(obj)) => {
                let internal_id = extract_safe_client_uuid(&obj, "delete_apps_client")?;
                let path = format!(
                    "{}/clients/{}",
                    self.admin_base_path,
                    percent_encode_component(&internal_id),
                );
                self.delete_admin_object(&path, "delete_apps_client")
                    .await?;
                UpsertOutcome::Updated
            }
            (None, None) => UpsertOutcome::Unchanged,
        };
        outcomes.push(apps_outcome);

        // 5a. RFC 8693 human kernel token-exchange client (`stream-<name>-kernel`): strictly
        //     kernel-only (`aud: <core.kernelAudience>` even when `audience=` is omitted, `D19`).
        let kernel_exchange_outcome = match (desired_kernel_audience, reg.kernel_exchange_client) {
            (Some(kernel_aud), existing) => {
                let desired_ke_mappers = desired_kernel_exchange_protocol_mappers(
                    kernel_aud,
                    isolated_confirmation_origin,
                );
                self.upsert_kernel_exchange_client(
                    existing,
                    &kernel_exchange_name,
                    &workload_name,
                    &self.kernel_exchange_subject,
                    CLIENT_ROLE_KERNEL_EXCHANGE,
                    &desired_ke_mappers,
                    stream,
                    issuer,
                )
                .await?
            }
            (None, Some(obj)) => {
                let internal_id = extract_safe_client_uuid(&obj, "delete_kernel_exchange_client")?;
                let path = format!(
                    "{}/clients/{}",
                    self.admin_base_path,
                    percent_encode_component(&internal_id),
                );
                self.delete_admin_object(&path, "delete_kernel_exchange_client")
                    .await?;
                UpsertOutcome::Updated
            }
            (None, None) => UpsertOutcome::Unchanged,
        };
        outcomes.push(kernel_exchange_outcome);

        // 5b. Dedicated RFC 8693 host-service token-exchange clients (`stream-<name>-host-<alias>`):
        //     each matching `core.hostServices[].audience` gets its own confidential `federated-jwt`
        //     client with a unique `system:serviceaccount:<ns>:host-exchange-<alias>` subject and
        //     sole audience `<aud>` (zero `kernelAudience` and zero `nexus_channel`, `D19`).
        let mut existing_hs_by_id: std::collections::BTreeMap<String, Map<String, Value>> =
            std::collections::BTreeMap::new();
        for obj in reg.host_service_exchange_clients {
            if let Some(cid) = obj.get("clientId").and_then(Value::as_str) {
                existing_hs_by_id.insert(cid.to_owned(), obj);
            }
        }
        for (rule, hs_cid) in &desired_host_service_targets {
            let hs_subject = rule.exchange_subject(&self.kernel_exchange_subject).ok_or(
                IdentityError::InvalidConfig {
                    field: "hostServiceAudiences",
                    reason: "unable to derive host-service exchange ServiceAccount subject",
                },
            )?;
            let existing = existing_hs_by_id.remove(hs_cid);
            let desired_hs_mappers = desired_host_service_exchange_protocol_mappers(&rule.audience);
            let hs_outcome = self
                .upsert_kernel_exchange_client(
                    existing,
                    hs_cid,
                    &workload_name,
                    &hs_subject,
                    CLIENT_ROLE_HOST_SERVICE_EXCHANGE,
                    &desired_hs_mappers,
                    stream,
                    issuer,
                )
                .await?;
            outcomes.push(hs_outcome);
        }
        for (_stale_cid, stale_obj) in existing_hs_by_id {
            let internal_id =
                extract_safe_client_uuid(&stale_obj, "delete_host_service_exchange_client")?;
            let path = format!(
                "{}/clients/{}",
                self.admin_base_path,
                percent_encode_component(&internal_id),
            );
            self.delete_admin_object(&path, "delete_host_service_exchange_client")
                .await?;
            outcomes.push(UpsertOutcome::Updated);
        }

        // 6. MCP/CLI OAuth 2.1 trust-tier clients, optional scopes, and dedicated MCP RFC 8693
        //    kernel exchange client (`UX-1a`, `SPEC.md` §§5.7, 5.9, `#209`).
        //    All MCP clients map canonical `/{factory}/{stream}/{role}` Realm Groups via
        //    `oidc-group-membership-mapper` (unified with Web `stream-<name>-apps`/`-kernel`);
        //    no new `stream-<name>` client roles or client-role `scope-mappings` are created,
        //    while any pre-existing pre-#209 legacy client roles are left inert so binary
        //    rollback stays lossless.
        if let (Some(mcp_reg), Some(mcp_resource)) = (mcp, desired_mcp_resource.as_deref()) {
            if self
                .ensure_mcp_realm_client_scopes(stream, &mcp_reg.allowed_scopes)
                .await?
            {
                outcomes.push(UpsertOutcome::Updated);
            }

            let mcp_ke_aud = desired_kernel_audience.map(|_| mcp_kernel_exchange_name.as_str());

            // 6a. Public loopback MCP/CLI client (`stream-<name>-mcp`)
            let loopback_redirects = vec![MCP_LOOPBACK_REDIRECT_URI.to_owned()];
            let desired_mcp_public_mappers = desired_mcp_protocol_mappers(
                mcp_resource,
                mcp_ke_aud,
                CHANNEL_MCP_PUBLIC,
                TRUST_TIER_PUBLIC_LOOPBACK,
                &self.lowest_data_class,
            );
            let existing_mcp_present = reg.mcp_client.is_some();
            let mcp_public_outcome = self
                .upsert_public_client(
                    reg.mcp_client,
                    &mcp_name,
                    &loopback_redirects,
                    None,
                    None,
                    CLIENT_ROLE_MCP_PUBLIC,
                    &desired_mcp_public_mappers,
                    &mcp_reg.allowed_scopes,
                    stream,
                    issuer,
                )
                .await?;
            outcomes.push(mcp_public_outcome);
            if !existing_mcp_present {
                let created_obj = self.find_client_by_id(&mcp_name).await?.ok_or(
                    IdentityError::AdminApiFailed {
                        operation: "lookup_client",
                        status_code: Some(404),
                        retryable: true,
                    },
                )?;
                let id = extract_safe_client_uuid(&created_obj, "lookup_client")?;
                if client_scopes_match_desired(&created_obj, &mcp_reg.allowed_scopes) != Some(true)
                {
                    self.reconcile_client_scopes(&id, &mcp_reg.allowed_scopes)
                        .await?;
                }
            }

            // 6b. Optional X.509 mTLS-authenticated managed corporate client (`stream-<name>-mcp-managed`)
            match (&mcp_reg.managed_client, reg.mcp_managed_client) {
                (Some(managed_spec), existing) => {
                    let desired_managed_mappers = desired_mcp_protocol_mappers(
                        mcp_resource,
                        mcp_ke_aud,
                        CHANNEL_MCP_MANAGED,
                        TRUST_TIER_MANAGED_MTLS,
                        &mcp_reg.data_class,
                    );
                    let existing_managed_present = existing.is_some();
                    let managed_outcome = self
                        .upsert_managed_mcp_client(
                            existing,
                            &mcp_managed_name,
                            managed_spec,
                            &desired_managed_mappers,
                            &mcp_reg.allowed_scopes,
                            stream,
                            issuer,
                        )
                        .await?;
                    outcomes.push(managed_outcome);
                    if !existing_managed_present {
                        let created_obj = self.find_client_by_id(&mcp_managed_name).await?.ok_or(
                            IdentityError::AdminApiFailed {
                                operation: "lookup_client",
                                status_code: Some(404),
                                retryable: true,
                            },
                        )?;
                        let id = extract_safe_client_uuid(&created_obj, "lookup_client")?;
                        if client_scopes_match_desired(&created_obj, &mcp_reg.allowed_scopes)
                            != Some(true)
                        {
                            self.reconcile_client_scopes(&id, &mcp_reg.allowed_scopes)
                                .await?;
                        }
                    }
                }
                (None, Some(obj)) => {
                    let internal_id = extract_safe_client_uuid(&obj, "delete_mcp_managed_client")?;
                    let path = format!(
                        "{}/clients/{}",
                        self.admin_base_path,
                        percent_encode_component(&internal_id),
                    );
                    self.delete_admin_object(&path, "delete_mcp_managed_client")
                        .await?;
                    outcomes.push(UpsertOutcome::Updated);
                }
                (None, None) => {}
            }

            // 6c. Optional opt-in hosted cloud AI connectors (`stream-<name>-mcp-cloud-<vendor>`)
            let mut existing_cloud_by_id: std::collections::BTreeMap<String, Map<String, Value>> =
                std::collections::BTreeMap::new();
            for obj in reg.mcp_cloud_clients {
                if let Some(cid) = obj.get("clientId").and_then(Value::as_str) {
                    existing_cloud_by_id.insert(cid.to_owned(), obj);
                }
            }
            let desired_cloud_mappers = desired_mcp_protocol_mappers(
                mcp_resource,
                mcp_ke_aud,
                CHANNEL_MCP_CLOUD,
                TRUST_TIER_CLOUD_CONNECTOR,
                &self.hosted_model_clearance,
            );
            for cc in &mcp_reg.cloud_connectors {
                let cid = self.stream_mcp_cloud_client_id(stream, &cc.vendor);
                let existing = existing_cloud_by_id.remove(&cid);
                let existing_cc_present = existing.is_some();
                let cc_outcome = self
                    .upsert_public_client(
                        existing,
                        &cid,
                        &cc.redirect_uris,
                        None,
                        None,
                        CLIENT_ROLE_MCP_CLOUD,
                        &desired_cloud_mappers,
                        &mcp_reg.allowed_scopes,
                        stream,
                        issuer,
                    )
                    .await?;
                outcomes.push(cc_outcome);
                if !existing_cc_present {
                    let created_obj = self.find_client_by_id(&cid).await?.ok_or(
                        IdentityError::AdminApiFailed {
                            operation: "lookup_client",
                            status_code: Some(404),
                            retryable: true,
                        },
                    )?;
                    let id = extract_safe_client_uuid(&created_obj, "lookup_client")?;
                    if client_scopes_match_desired(&created_obj, &mcp_reg.allowed_scopes)
                        != Some(true)
                    {
                        self.reconcile_client_scopes(&id, &mcp_reg.allowed_scopes)
                            .await?;
                    }
                }
            }
            for (_stale_cid, stale_obj) in existing_cloud_by_id {
                let internal_id = extract_safe_client_uuid(&stale_obj, "delete_mcp_cloud_client")?;
                let path = format!(
                    "{}/clients/{}",
                    self.admin_base_path,
                    percent_encode_component(&internal_id),
                );
                self.delete_admin_object(&path, "delete_mcp_cloud_client")
                    .await?;
                outcomes.push(UpsertOutcome::Updated);
            }

            // 6d. Dedicated MCP RFC 8693 kernel token-exchange client (`stream-<name>-mcp-kernel`)
            match (desired_kernel_audience, reg.mcp_kernel_exchange_client) {
                (Some(kernel_aud), existing) => {
                    let desired_mcp_ke_mappers =
                        desired_mcp_kernel_exchange_protocol_mappers(kernel_aud);
                    let mcp_ke_outcome = self
                        .upsert_kernel_exchange_client(
                            existing,
                            &mcp_kernel_exchange_name,
                            &workload_name,
                            &self.mcp_exchange_subject,
                            CLIENT_ROLE_MCP_KERNEL_EXCHANGE,
                            &desired_mcp_ke_mappers,
                            stream,
                            issuer,
                        )
                        .await?;
                    outcomes.push(mcp_ke_outcome);
                }
                (None, Some(obj)) => {
                    let internal_id =
                        extract_safe_client_uuid(&obj, "delete_mcp_kernel_exchange_client")?;
                    let path = format!(
                        "{}/clients/{}",
                        self.admin_base_path,
                        percent_encode_component(&internal_id),
                    );
                    self.delete_admin_object(&path, "delete_mcp_kernel_exchange_client")
                        .await?;
                    outcomes.push(UpsertOutcome::Updated);
                }
                (None, None) => {}
            }
        } else {
            // `stream.mcp` omitted/removed: delete any owned stale MCP clients cleanly.
            for (stale_opt, op) in [
                (reg.mcp_client, "delete_mcp_client"),
                (reg.mcp_managed_client, "delete_mcp_managed_client"),
                (
                    reg.mcp_kernel_exchange_client,
                    "delete_mcp_kernel_exchange_client",
                ),
            ] {
                if let Some(obj) = stale_opt {
                    let internal_id = extract_safe_client_uuid(&obj, op)?;
                    let path = format!(
                        "{}/clients/{}",
                        self.admin_base_path,
                        percent_encode_component(&internal_id),
                    );
                    self.delete_admin_object(&path, op).await?;
                    outcomes.push(UpsertOutcome::Updated);
                }
            }
            for obj in reg.mcp_cloud_clients {
                let internal_id = extract_safe_client_uuid(&obj, "delete_mcp_cloud_client")?;
                let path = format!(
                    "{}/clients/{}",
                    self.admin_base_path,
                    percent_encode_component(&internal_id),
                );
                self.delete_admin_object(&path, "delete_mcp_cloud_client")
                    .await?;
                outcomes.push(UpsertOutcome::Updated);
            }
        }

        // Surface any deferred Step-0 Realm Group reconciliation error AFTER IdP JWKS rotation
        // and all OIDC clients have reconciled cleanly so JWKS never stalls on group errors.
        let _ = group_reconcile_res?;

        Ok(if outcomes.contains(&UpsertOutcome::Created) {
            UpsertOutcome::Created
        } else if outcomes.contains(&UpsertOutcome::Updated) {
            UpsertOutcome::Updated
        } else {
            UpsertOutcome::Unchanged
        })
    }

    async fn delete_stream_client_jwks(
        &self,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
    ) -> Result<DeleteOutcome, IdentityError> {
        let workload_name = self.stream_client_id(stream);
        let login_name = self.stream_login_client_id(stream);
        let kernel_exchange_name = self.stream_kernel_exchange_client_id(stream);
        let apps_name = self.stream_apps_client_id(stream);
        let mcp_name = self.stream_mcp_client_id(stream);
        let mcp_managed_name = self.stream_mcp_managed_client_id(stream);
        let mcp_kernel_exchange_name = self.stream_mcp_kernel_exchange_client_id(stream);
        let mcp_cloud_prefix = self.stream_mcp_cloud_prefix(stream);
        let host_service_prefix = self.stream_host_service_exchange_prefix(stream);
        let empty_clouds = BTreeSet::new();
        let empty_host_services = BTreeSet::new();
        let reg = self
            .find_owned_registration(
                &workload_name,
                &login_name,
                &kernel_exchange_name,
                &apps_name,
                &mcp_name,
                &mcp_managed_name,
                &mcp_kernel_exchange_name,
                &mcp_cloud_prefix,
                &host_service_prefix,
                stream,
                issuer,
                false,
                false,
                false,
                false,
                false,
                &empty_clouds,
                &empty_host_services,
            )
            .await?;
        if reg.idp.is_none()
            && reg.workload_client.is_none()
            && reg.login_client.is_none()
            && reg.kernel_exchange_client.is_none()
            && reg.apps_client.is_none()
            && reg.mcp_client.is_none()
            && reg.mcp_managed_client.is_none()
            && reg.mcp_kernel_exchange_client.is_none()
            && reg.mcp_cloud_clients.is_empty()
            && reg.host_service_exchange_clients.is_empty()
        {
            return Ok(DeleteOutcome::NotFound);
        }
        // Clients first: without them neither workload assertions, human logins, MCP logins, nor
        // kernel/host-service token exchanges are accepted.
        for (client_opt, op) in [
            (reg.mcp_client, "delete_mcp_client"),
            (reg.mcp_managed_client, "delete_mcp_managed_client"),
            (
                reg.mcp_kernel_exchange_client,
                "delete_mcp_kernel_exchange_client",
            ),
            (reg.workload_client, "delete_client"),
            (reg.login_client, "delete_login_client"),
            (reg.kernel_exchange_client, "delete_kernel_exchange_client"),
            (reg.apps_client, "delete_apps_client"),
        ] {
            if let Some(obj) = client_opt {
                let internal_id = extract_safe_client_uuid(&obj, op)?;
                let path = format!(
                    "{}/clients/{}",
                    self.admin_base_path,
                    percent_encode_component(&internal_id),
                );
                self.delete_admin_object(&path, op).await?;
            }
        }
        for obj in reg.mcp_cloud_clients {
            let internal_id = extract_safe_client_uuid(&obj, "delete_mcp_cloud_client")?;
            let path = format!(
                "{}/clients/{}",
                self.admin_base_path,
                percent_encode_component(&internal_id),
            );
            self.delete_admin_object(&path, "delete_mcp_cloud_client")
                .await?;
        }
        for obj in reg.host_service_exchange_clients {
            let internal_id =
                extract_safe_client_uuid(&obj, "delete_host_service_exchange_client")?;
            let path = format!(
                "{}/clients/{}",
                self.admin_base_path,
                percent_encode_component(&internal_id),
            );
            self.delete_admin_object(&path, "delete_host_service_exchange_client")
                .await?;
        }
        if reg.idp.is_some() {
            self.delete_admin_object(&self.idp_path(&workload_name), "delete_idp")
                .await?;
        }
        Ok(DeleteOutcome::Deleted)
    }

    async fn has_stream_client_jwks(
        &self,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
    ) -> Result<bool, IdentityError> {
        self.find_remaining_stream_registration(stream, issuer)
            .await
            .map(|found| found.is_some())
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: Redacted<String>,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

/// Top-level fields and `attributes` of a client representation.
type ClientFields = ([(&'static str, Value); 11], [(&'static str, String); 5]);

/// Desired top-level fields and `attributes` of a Stream's `federated-jwt` client.
fn desired_client_fields(
    alias: &str,
    subject: &str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> ClientFields {
    (
        [
            ("clientId", Value::String(alias.to_owned())),
            ("enabled", Value::Bool(true)),
            ("protocol", Value::String("openid-connect".to_owned())),
            ("publicClient", Value::Bool(false)),
            ("bearerOnly", Value::Bool(false)),
            ("serviceAccountsEnabled", Value::Bool(true)),
            ("standardFlowEnabled", Value::Bool(false)),
            ("implicitFlowEnabled", Value::Bool(false)),
            ("directAccessGrantsEnabled", Value::Bool(false)),
            // Keycloak 26.8.2 warns on every token request of a client with full scope.
            ("fullScopeAllowed", Value::Bool(false)),
            (
                "clientAuthenticatorType",
                Value::String(FEDERATED_JWT_AUTHENTICATOR.to_owned()),
            ),
        ],
        [
            (ATTR_JWT_CREDENTIAL_ISSUER, alias.to_owned()),
            (ATTR_JWT_CREDENTIAL_SUB, subject.to_owned()),
            (ATTR_WORKSPACE_STREAM, stream.as_str().to_owned()),
            (ATTR_WORKSPACE_ISSUER, issuer.as_str().to_owned()),
            (
                ATTR_WORKSPACE_MANAGED_BY,
                WORKSPACE_CONTROLLER_OWNER.to_owned(),
            ),
        ],
    )
}

/// Desired `config` of a Stream's identity provider, without its key set.
fn desired_idp_config(stream: &StreamName, issuer: &StreamSaIssuer) -> [(&'static str, String); 9] {
    [
        ("issuer", issuer.as_str().to_owned()),
        ("useJwksUrl", "false".to_owned()),
        ("validateSignature", "true".to_owned()),
        // Pinned so a drifted skew cannot stretch the assertion's activity window.
        ("allowedClockSkew", "0".to_owned()),
        ("supportsClientAssertions", "true".to_owned()),
        // A projected token lives at least 600 s and stays the same for 480 s, so it is presented
        // again on every access-token refresh and restart; its age bounds the reuse (SPEC.md §5.7).
        ("supportsClientAssertionReuse", "true".to_owned()),
        (
            "fedClientAssertionMaxExp",
            CLIENT_ASSERTION_MAX_AGE_SECS.to_owned(),
        ),
        (ATTR_WORKSPACE_STREAM, stream.as_str().to_owned()),
        (
            ATTR_WORKSPACE_MANAGED_BY,
            WORKSPACE_CONTROLLER_OWNER.to_owned(),
        ),
    ]
}

/// Top-level fields and `attributes` of a human PKCE login client representation.
type LoginClientFields = ([(&'static str, Value); 11], [(&'static str, String); 6]);

/// Desired top-level fields and `attributes` of a Stream's public PKCE human login client
/// (`stream-<name>-login`, `SPEC.md` §§5.7, 7.1, `D19`, `W15`).
fn desired_login_client_fields(
    login_client_id: &str,
    role: &'static str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> LoginClientFields {
    (
        [
            ("clientId", Value::String(login_client_id.to_owned())),
            ("protocol", Value::String("openid-connect".to_owned())),
            ("enabled", Value::Bool(true)),
            ("publicClient", Value::Bool(true)),
            ("standardFlowEnabled", Value::Bool(true)),
            ("implicitFlowEnabled", Value::Bool(false)),
            ("directAccessGrantsEnabled", Value::Bool(false)),
            ("serviceAccountsEnabled", Value::Bool(false)),
            ("bearerOnly", Value::Bool(false)),
            ("consentRequired", Value::Bool(false)),
            ("fullScopeAllowed", Value::Bool(false)),
        ],
        [
            (
                ATTR_PKCE_CODE_CHALLENGE_METHOD,
                LOGIN_PKCE_METHOD.to_owned(),
            ),
            (
                ATTR_ACCESS_TOKEN_LIFESPAN,
                LOGIN_ACCESS_TOKEN_LIFESPAN_SECS.to_owned(),
            ),
            (
                ATTR_WORKSPACE_MANAGED_BY,
                WORKSPACE_CONTROLLER_OWNER.to_owned(),
            ),
            (ATTR_WORKSPACE_STREAM, stream.as_str().to_owned()),
            (ATTR_WORKSPACE_ISSUER, issuer.as_str().to_owned()),
            (ATTR_WORKSPACE_CLIENT_ROLE, role.to_owned()),
        ],
    )
}

struct DesiredProtocolMapper {
    name: Cow<'static, str>,
    protocol: &'static str,
    protocol_mapper: &'static str,
    config: Vec<(&'static str, String)>,
}

impl DesiredProtocolMapper {
    fn to_json_map(&self) -> Map<String, Value> {
        let mut cfg = Map::new();
        for (k, v) in &self.config {
            cfg.insert((*k).to_owned(), Value::String(v.clone()));
        }
        let mut obj = Map::new();
        obj.insert(
            "name".to_owned(),
            Value::String(self.name.as_ref().to_owned()),
        );
        obj.insert(
            "protocol".to_owned(),
            Value::String(self.protocol.to_owned()),
        );
        obj.insert(
            "protocolMapper".to_owned(),
            Value::String(self.protocol_mapper.to_owned()),
        );
        obj.insert("consentRequired".to_owned(), Value::Bool(false));
        obj.insert("config".to_owned(), Value::Object(cfg));
        obj
    }
}

/// Desired three protocol mappers for `stream-<name>-login` (`D19`, `W15`, `SPEC.md` §§5.7, 7.1):
/// 1. `stream-audience`: maps `aud: stream-<name>` onto BOTH ID token (consumed by `kubelogin` /
///    Kubernetes API server) and access token; NEVER another Stream or `core.kernelAudience`.
/// 2. `stream-groups`: maps full group paths into `installation.identity.groupClaim`.
/// 3. `stream-human`: emits boolean `human: true` matching `oidc-auth.yaml` CEL rules.
fn desired_login_protocol_mappers(
    stream: &StreamName,
    group_claim: &str,
) -> [DesiredProtocolMapper; 3] {
    [
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_STREAM_AUDIENCE),
            protocol: "openid-connect",
            protocol_mapper: "oidc-audience-mapper",
            config: vec![
                ("included.custom.audience", stream.namespace()),
                ("id.token.claim", "true".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("lightweight.claim", "false".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_STREAM_GROUPS),
            protocol: "openid-connect",
            protocol_mapper: "oidc-group-membership-mapper",
            config: vec![
                ("claim.name", group_claim.to_owned()),
                ("full.path", "true".to_owned()),
                ("id.token.claim", "true".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "true".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_STREAM_HUMAN),
            protocol: "openid-connect",
            protocol_mapper: "oidc-hardcoded-claim-mapper",
            config: vec![
                ("claim.name", "human".to_owned()),
                ("claim.value", "true".to_owned()),
                ("jsonType.label", "boolean".to_owned()),
                ("id.token.claim", "true".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "true".to_owned()),
            ],
        },
    ]
}

/// Desired protocol mappers for `stream-<name>-apps` (`SPEC.md` §§5.7, 5.9): group paths for the
/// login proxy's `--allowed-group`, `human: true`, `preferred_username` (standard OIDC display
/// identity and Git-author attribution mapped from the user's `username` onto ID token, access
/// token, and userinfo while keeping `defaultClientScopes: ["basic"]` — never used for
/// authorization), — exclusively when `isolated_confirmation_origin == true` —
/// `nexus_channel: "first-party"`, and — only while `stream-<name>-kernel` is reconciled —
/// `aud: stream-<name>-kernel` on the access token so that client may exchange it. Never
/// `aud: stream-<name>` nor `<core.kernelAudience>` (`D19`).
fn desired_app_protocol_mappers(
    group_claim: &str,
    kernel_exchange_client: Option<&str>,
    host_service_exchange_clients: &[(&str, &str)],
    isolated_confirmation_origin: bool,
) -> Vec<DesiredProtocolMapper> {
    let mut mappers = vec![
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_APP_GROUPS),
            protocol: "openid-connect",
            protocol_mapper: "oidc-group-membership-mapper",
            config: vec![
                ("claim.name", group_claim.to_owned()),
                ("full.path", "true".to_owned()),
                // oauth2-proxy takes `--allowed-group` from the ID token; the access token goes to the
                // application and stays free of the person's other groups (SPEC.md section 5.9).
                ("id.token.claim", "true".to_owned()),
                ("access.token.claim", "false".to_owned()),
                ("userinfo.token.claim", "true".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_APP_HUMAN),
            protocol: "openid-connect",
            protocol_mapper: "oidc-hardcoded-claim-mapper",
            config: vec![
                ("claim.name", "human".to_owned()),
                ("claim.value", "true".to_owned()),
                ("jsonType.label", "boolean".to_owned()),
                ("id.token.claim", "true".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "true".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_APP_PREFERRED_USERNAME),
            protocol: "openid-connect",
            protocol_mapper: "oidc-usermodel-property-mapper",
            config: vec![
                ("user.attribute", "username".to_owned()),
                ("claim.name", "preferred_username".to_owned()),
                ("jsonType.label", "String".to_owned()),
                ("id.token.claim", "true".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "true".to_owned()),
            ],
        },
    ];
    if isolated_confirmation_origin {
        mappers.push(DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_APP_CHANNEL),
            protocol: "openid-connect",
            protocol_mapper: "oidc-hardcoded-claim-mapper",
            config: vec![
                ("claim.name", "nexus_channel".to_owned()),
                ("claim.value", CHANNEL_FIRST_PARTY.to_owned()),
                ("jsonType.label", "String".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        });
    }
    if let Some(kernel_client) = kernel_exchange_client {
        mappers.push(DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_APP_KERNEL_EXCHANGE_AUDIENCE),
            protocol: "openid-connect",
            protocol_mapper: "oidc-audience-mapper",
            config: vec![
                ("included.custom.audience", kernel_client.to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("lightweight.claim", "false".to_owned()),
            ],
        });
    }
    for (alias, hs_client_id) in host_service_exchange_clients {
        mappers.push(DesiredProtocolMapper {
            name: Cow::Owned(format!(
                "{MAPPER_APP_HOST_SERVICE_EXCHANGE_AUDIENCE_PREFIX}{alias}"
            )),
            protocol: "openid-connect",
            protocol_mapper: "oidc-audience-mapper",
            config: vec![
                ("included.custom.audience", (*hs_client_id).to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("lightweight.claim", "false".to_owned()),
            ],
        });
    }
    mappers
}

/// Desired protocol mappers for `stream-<name>-mcp`, `stream-<name>-mcp-managed`, and
/// `stream-<name>-mcp-cloud-<vendor>` (`UX-1a`, `SPEC.md` §§5.7, 5.9, `#209`):
/// - maps `aud: <mcp_resource_uri>` (and `aud: stream-<name>-mcp-kernel` when `usesKernel`),
/// - stamps `human: true`, tier-specific `nexus_channel` (`"mcp-public"`, `"mcp-managed"`, or
///   `"mcp-cloud"`), `client_trust_tier`, and `destination_clearance`,
/// - maps canonical `/{factory}/{stream}/{role}` Realm Groups via `oidc-group-membership-mapper`
///   into `applicationRoles` (unified with Web `stream-<name>-apps` onto the single canonical
///   Realm Group plane, retiring duplicate `stream-<name>` client roles; `groups` and `roles`
///   remain absent on MCP frontend access tokens, and the MCP admission gate scopes matching
///   strictly to `/{factory}/{stream}/`).
fn desired_mcp_protocol_mappers(
    mcp_resource_uri: &str,
    mcp_kernel_exchange_client: Option<&str>,
    channel: &str,
    trust_tier: &str,
    destination_clearance: &str,
) -> Vec<DesiredProtocolMapper> {
    let mut mappers = vec![
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_MCP_RESOURCE_AUDIENCE),
            protocol: "openid-connect",
            protocol_mapper: "oidc-audience-mapper",
            config: vec![
                ("included.custom.audience", mcp_resource_uri.to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("lightweight.claim", "false".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_MCP_HUMAN),
            protocol: "openid-connect",
            protocol_mapper: "oidc-hardcoded-claim-mapper",
            config: vec![
                ("claim.name", "human".to_owned()),
                ("claim.value", "true".to_owned()),
                ("jsonType.label", "boolean".to_owned()),
                ("id.token.claim", "true".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "true".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_MCP_CHANNEL),
            protocol: "openid-connect",
            protocol_mapper: "oidc-hardcoded-claim-mapper",
            config: vec![
                ("claim.name", "nexus_channel".to_owned()),
                ("claim.value", channel.to_owned()),
                ("jsonType.label", "String".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_MCP_TRUST_TIER),
            protocol: "openid-connect",
            protocol_mapper: "oidc-hardcoded-claim-mapper",
            config: vec![
                ("claim.name", "client_trust_tier".to_owned()),
                ("claim.value", trust_tier.to_owned()),
                ("jsonType.label", "String".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_MCP_DESTINATION_CLEARANCE),
            protocol: "openid-connect",
            protocol_mapper: "oidc-hardcoded-claim-mapper",
            config: vec![
                ("claim.name", "destination_clearance".to_owned()),
                ("claim.value", destination_clearance.to_owned()),
                ("jsonType.label", "String".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_MCP_APPLICATION_ROLES),
            protocol: "openid-connect",
            protocol_mapper: "oidc-group-membership-mapper",
            config: vec![
                ("claim.name", "applicationRoles".to_owned()),
                ("full.path", "true".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        },
    ];
    if let Some(mcp_ke_client) = mcp_kernel_exchange_client {
        mappers.push(DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_MCP_KERNEL_EXCHANGE_AUDIENCE),
            protocol: "openid-connect",
            protocol_mapper: "oidc-audience-mapper",
            config: vec![
                ("included.custom.audience", mcp_ke_client.to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("lightweight.claim", "false".to_owned()),
            ],
        });
    }
    mappers
}

/// Top-level fields and `attributes` of a Stream's confidential RFC 8693 token-exchange
/// client representation (`stream-<name>-kernel` or `stream-<name>-mcp-kernel`).
type KernelExchangeClientFields = ([(&'static str, Value); 12], [(&'static str, String); 9]);

/// Desired top-level fields and `attributes` of a Stream's confidential RFC 8693 token-exchange
/// client (`stream-<name>-kernel` or `stream-<name>-mcp-kernel`, `SPEC.md` §§5.7, 7.1, `D19`, `W5`).
fn desired_kernel_exchange_client_fields(
    kernel_client_id: &str,
    idp_alias: &str,
    subject: &str,
    role: &'static str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> KernelExchangeClientFields {
    (
        [
            ("clientId", Value::String(kernel_client_id.to_owned())),
            ("protocol", Value::String("openid-connect".to_owned())),
            ("enabled", Value::Bool(true)),
            ("publicClient", Value::Bool(false)),
            ("standardFlowEnabled", Value::Bool(false)),
            ("implicitFlowEnabled", Value::Bool(false)),
            ("directAccessGrantsEnabled", Value::Bool(false)),
            // CRITICAL: `serviceAccountsEnabled: false` ensures `grant_type=client_credentials`
            // can never mint a `human: true` kernel token without a human `subject_token`.
            ("serviceAccountsEnabled", Value::Bool(false)),
            ("bearerOnly", Value::Bool(false)),
            ("consentRequired", Value::Bool(false)),
            ("fullScopeAllowed", Value::Bool(false)),
            (
                "clientAuthenticatorType",
                Value::String(FEDERATED_JWT_AUTHENTICATOR.to_owned()),
            ),
        ],
        [
            (ATTR_JWT_CREDENTIAL_ISSUER, idp_alias.to_owned()),
            (ATTR_JWT_CREDENTIAL_SUB, subject.to_owned()),
            (ATTR_STANDARD_TOKEN_EXCHANGE_ENABLED, "true".to_owned()),
            (ATTR_USE_REFRESH_TOKENS, "false".to_owned()),
            (
                ATTR_ACCESS_TOKEN_LIFESPAN,
                KERNEL_EXCHANGE_ACCESS_TOKEN_LIFESPAN_SECS.to_owned(),
            ),
            (
                ATTR_WORKSPACE_MANAGED_BY,
                WORKSPACE_CONTROLLER_OWNER.to_owned(),
            ),
            (ATTR_WORKSPACE_STREAM, stream.as_str().to_owned()),
            (ATTR_WORKSPACE_ISSUER, issuer.as_str().to_owned()),
            (ATTR_WORKSPACE_CLIENT_ROLE, role.to_owned()),
        ],
    )
}

/// Desired protocol mappers for `stream-<name>-kernel` (`D19`, `W5`, `UX-1a`):
/// 1. `kernel-audience`: exact single `aud: <core.kernelAudience>`
/// 2. `kernel-roles`: full group paths into `roles`
/// 3. `kernel-human`: boolean `human: true`
/// 4. `kernel-channel` (ONLY when `isolated_confirmation_origin == true`):
///    `nexus_channel: "first-party"`
///
/// Strictly kernel-only: never attaches host-service audiences so even an exchange request omitting
/// `audience=` always yields exact single `aud: <core.kernelAudience>` (`D19`).
fn desired_kernel_exchange_protocol_mappers(
    kernel_audience: &str,
    isolated_confirmation_origin: bool,
) -> Vec<DesiredProtocolMapper> {
    let mut mappers = vec![
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_KERNEL_AUDIENCE),
            protocol: "openid-connect",
            protocol_mapper: "oidc-audience-mapper",
            config: vec![
                ("included.custom.audience", kernel_audience.to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("lightweight.claim", "false".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_KERNEL_ROLES),
            protocol: "openid-connect",
            protocol_mapper: "oidc-group-membership-mapper",
            config: vec![
                ("claim.name", "roles".to_owned()),
                ("full.path", "true".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_KERNEL_HUMAN),
            protocol: "openid-connect",
            protocol_mapper: "oidc-hardcoded-claim-mapper",
            config: vec![
                ("claim.name", "human".to_owned()),
                ("claim.value", "true".to_owned()),
                ("jsonType.label", "boolean".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        },
    ];
    if isolated_confirmation_origin {
        mappers.push(DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_KERNEL_CHANNEL),
            protocol: "openid-connect",
            protocol_mapper: "oidc-hardcoded-claim-mapper",
            config: vec![
                ("claim.name", "nexus_channel".to_owned()),
                ("claim.value", CHANNEL_FIRST_PARTY.to_owned()),
                ("jsonType.label", "String".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        });
    }
    mappers
}

/// Desired protocol mappers for a dedicated host-service RFC 8693 token-exchange client
/// (`stream-<name>-host-<alias>`, `SPEC.md` §§5.7, 7.1, `D19`):
/// 1. `host-service-audience`: exact single `aud: <core.hostServices[].audience>` (zero
///    `kernelAudience` even if the caller omits `audience=`)
/// 2. `host-service-roles`: full group paths into `roles` for Stream/installation authorization
/// 3. `host-service-human`: boolean `human: true`
///
/// Intentionally omits `nexus_channel` (kernel confirmation-channel proof stays exclusively on
/// `stream-<name>-kernel`) and never attaches `kernelAudience` or any other host service's audience.
fn desired_host_service_exchange_protocol_mappers(
    host_service_audience: &str,
) -> Vec<DesiredProtocolMapper> {
    vec![
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_HOST_SERVICE_AUDIENCE),
            protocol: "openid-connect",
            protocol_mapper: "oidc-audience-mapper",
            config: vec![
                ("included.custom.audience", host_service_audience.to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("lightweight.claim", "false".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_HOST_SERVICE_ROLES),
            protocol: "openid-connect",
            protocol_mapper: "oidc-group-membership-mapper",
            config: vec![
                ("claim.name", "roles".to_owned()),
                ("full.path", "true".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_HOST_SERVICE_HUMAN),
            protocol: "openid-connect",
            protocol_mapper: "oidc-hardcoded-claim-mapper",
            config: vec![
                ("claim.name", "human".to_owned()),
                ("claim.value", "true".to_owned()),
                ("jsonType.label", "boolean".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        },
    ]
}

/// Desired protocol mappers for `stream-<name>-mcp-kernel` (`UX-1a`, `W5`, `D19`, `#209`):
/// mirrors `stream-<name>-kernel` (`desired_kernel_exchange_protocol_mappers`), stamping:
/// 1. `mcp-kernel-audience`: exact single `aud: <core.kernelAudience>`
/// 2. `mcp-kernel-roles`: canonical `/{factory}/{stream}/{role}` Realm Group paths into `roles`
///    via `oidc-group-membership-mapper` (`full.path: "true"`, unified with `stream-<name>-kernel`)
/// 3. `mcp-kernel-human`: boolean `human: true`
/// 4. `mcp-kernel-channel`: `nexus_channel: "mcp"` (never `"first-party"`).
fn desired_mcp_kernel_exchange_protocol_mappers(
    kernel_audience: &str,
) -> Vec<DesiredProtocolMapper> {
    vec![
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_MCP_KERNEL_AUDIENCE),
            protocol: "openid-connect",
            protocol_mapper: "oidc-audience-mapper",
            config: vec![
                ("included.custom.audience", kernel_audience.to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("lightweight.claim", "false".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_MCP_KERNEL_ROLES),
            protocol: "openid-connect",
            protocol_mapper: "oidc-group-membership-mapper",
            config: vec![
                ("claim.name", "roles".to_owned()),
                ("full.path", "true".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_MCP_KERNEL_HUMAN),
            protocol: "openid-connect",
            protocol_mapper: "oidc-hardcoded-claim-mapper",
            config: vec![
                ("claim.name", "human".to_owned()),
                ("claim.value", "true".to_owned()),
                ("jsonType.label", "boolean".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        },
        DesiredProtocolMapper {
            name: Cow::Borrowed(MAPPER_MCP_KERNEL_CHANNEL),
            protocol: "openid-connect",
            protocol_mapper: "oidc-hardcoded-claim-mapper",
            config: vec![
                ("claim.name", "nexus_channel".to_owned()),
                ("claim.value", CHANNEL_MCP.to_owned()),
                ("jsonType.label", "String".to_owned()),
                ("id.token.claim", "false".to_owned()),
                ("access.token.claim", "true".to_owned()),
                ("userinfo.token.claim", "false".to_owned()),
            ],
        },
    ]
}

fn apply_managed_kernel_exchange_client_fields(
    obj: &mut Map<String, Value>,
    kernel_client_id: &str,
    idp_alias: &str,
    subject: &str,
    role: &'static str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) {
    // Keycloak returns a generated `secret` on every confidential client and refuses it while the
    // authenticator is `federated-jwt` (U5); never send it back (SPEC.md §5.7, W5, W16).
    obj.remove("secret");
    let (fields, attributes) = desired_kernel_exchange_client_fields(
        kernel_client_id,
        idp_alias,
        subject,
        role,
        stream,
        issuer,
    );
    for (key, value) in fields {
        obj.insert(key.to_owned(), value);
    }
    // Reset authorizationServicesEnabled explicitly so disabling serviceAccountsEnabled on drift
    // repair is never rejected by Keycloak (`400`: authorization services require service accounts).
    obj.insert(
        "authorizationServicesEnabled".to_owned(),
        Value::Bool(false),
    );
    obj.insert("redirectUris".to_owned(), Value::Array(Vec::new()));
    obj.insert("webOrigins".to_owned(), Value::Array(Vec::new()));
    for url_key in EMPTY_CLIENT_URL_FIELDS {
        obj.insert(url_key.to_owned(), Value::String(String::new()));
    }
    let mut attrs = match obj.remove("attributes") {
        Some(Value::Object(existing)) => existing,
        _ => Map::new(),
    };
    for (key, value) in attributes {
        attrs.insert(key.to_owned(), Value::String(value));
    }
    attrs.insert(
        ATTR_STANDARD_TOKEN_EXCHANGE_REFRESH_ENABLED.to_owned(),
        Value::String("NO".to_owned()),
    );
    attrs.insert(
        ATTR_STANDARD_TOKEN_EXCHANGE_ALLOW_EXPIRATION_AFTER_SUBJECT.to_owned(),
        Value::String("false".to_owned()),
    );
    attrs.insert(
        ATTR_USE_LIGHTWEIGHT_ACCESS_TOKEN.to_owned(),
        Value::String("false".to_owned()),
    );
    for grant_attr in FORBIDDEN_KERNEL_EXCHANGE_GRANT_ATTRS {
        attrs.insert(grant_attr.to_owned(), Value::String("false".to_owned()));
    }
    obj.insert("attributes".to_owned(), Value::Object(attrs));
}

/// Top-level fields and `attributes` of an X.509 mTLS-authenticated managed corporate MCP client
/// (`stream-<name>-mcp-managed`, `UX-1a`).
type ManagedMcpClientFields = ([(&'static str, Value); 12], [(&'static str, String); 7]);

fn desired_managed_mcp_client_fields(
    client_id: &str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> ManagedMcpClientFields {
    (
        [
            ("clientId", Value::String(client_id.to_owned())),
            ("protocol", Value::String("openid-connect".to_owned())),
            ("enabled", Value::Bool(true)),
            ("publicClient", Value::Bool(false)),
            ("standardFlowEnabled", Value::Bool(true)),
            ("implicitFlowEnabled", Value::Bool(false)),
            ("directAccessGrantsEnabled", Value::Bool(false)),
            ("serviceAccountsEnabled", Value::Bool(false)),
            ("bearerOnly", Value::Bool(false)),
            ("consentRequired", Value::Bool(false)),
            ("fullScopeAllowed", Value::Bool(false)),
            (
                "clientAuthenticatorType",
                Value::String(CLIENT_AUTH_X509.to_owned()),
            ),
        ],
        [
            (
                ATTR_PKCE_CODE_CHALLENGE_METHOD,
                LOGIN_PKCE_METHOD.to_owned(),
            ),
            (
                ATTR_ACCESS_TOKEN_LIFESPAN,
                LOGIN_ACCESS_TOKEN_LIFESPAN_SECS.to_owned(),
            ),
            (ATTR_X509_ALLOW_REGEX, "false".to_owned()),
            (
                ATTR_WORKSPACE_MANAGED_BY,
                WORKSPACE_CONTROLLER_OWNER.to_owned(),
            ),
            (ATTR_WORKSPACE_STREAM, stream.as_str().to_owned()),
            (ATTR_WORKSPACE_ISSUER, issuer.as_str().to_owned()),
            (
                ATTR_WORKSPACE_CLIENT_ROLE,
                CLIENT_ROLE_MCP_MANAGED.to_owned(),
            ),
        ],
    )
}

fn apply_managed_mcp_client_fields(
    obj: &mut Map<String, Value>,
    client_id: &str,
    managed: &McpManagedClientSpec,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) {
    obj.remove("secret");
    let (fields, attributes) = desired_managed_mcp_client_fields(client_id, stream, issuer);
    for (key, value) in fields {
        obj.insert(key.to_owned(), value);
    }
    obj.insert(
        "authorizationServicesEnabled".to_owned(),
        Value::Bool(false),
    );
    obj.insert(
        "redirectUris".to_owned(),
        Value::Array(
            managed
                .redirect_uris
                .iter()
                .map(|uri| Value::String(uri.clone()))
                .collect(),
        ),
    );
    obj.insert("webOrigins".to_owned(), Value::Array(Vec::new()));
    for url_key in EMPTY_CLIENT_URL_FIELDS {
        obj.insert(url_key.to_owned(), Value::String(String::new()));
    }
    let mut attrs = match obj.remove("attributes") {
        Some(Value::Object(existing)) => existing,
        _ => Map::new(),
    };
    for (key, value) in attributes {
        attrs.insert(key.to_owned(), Value::String(value));
    }
    // Phase 1: authenticate client via mandatory `client-x509` + exact `x509.subjectdn` while
    // keeping `tls.client.certificate.bound.access.tokens: "false"` so Keycloak 26.8.2
    // `StandardTokenExchangeProvider` admits RFC 8693 exchange via `stream-<name>-mcp-kernel`.
    attrs.insert(
        ATTR_TLS_CLIENT_CERT_BOUND_ACCESS_TOKENS.to_owned(),
        Value::String("false".to_owned()),
    );
    attrs.insert(
        ATTR_X509_SUBJECTDN.to_owned(),
        Value::String(managed.subject_dn.clone()),
    );
    for grant_attr in FORBIDDEN_GRANT_ATTRS {
        attrs.insert(grant_attr.to_owned(), Value::String("false".to_owned()));
    }
    obj.insert("attributes".to_owned(), Value::Object(attrs));
}

#[allow(
    clippy::too_many_arguments,
    reason = "applies full managed public client representation for -login and -apps"
)]
fn apply_managed_login_client_fields(
    obj: &mut Map<String, Value>,
    login_client_id: &str,
    redirect_uris: &[String],
    base_url: Option<&str>,
    post_logout_redirect_uri: Option<&str>,
    role: &'static str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) {
    // Public PKCE client never carries a client secret.
    obj.remove("secret");
    let (fields, attributes) = desired_login_client_fields(login_client_id, role, stream, issuer);
    for (key, value) in fields {
        obj.insert(key.to_owned(), value);
    }
    obj.insert(
        "redirectUris".to_owned(),
        Value::Array(
            redirect_uris
                .iter()
                .map(|uri| Value::String(uri.clone()))
                .collect(),
        ),
    );
    obj.insert("webOrigins".to_owned(), Value::Array(Vec::new()));
    for url_key in EMPTY_NON_BASE_CLIENT_URL_FIELDS {
        obj.insert(url_key.to_owned(), Value::String(String::new()));
    }
    obj.insert(
        "baseUrl".to_owned(),
        Value::String(base_url.unwrap_or_default().to_owned()),
    );
    let mut attrs = match obj.remove("attributes") {
        Some(Value::Object(existing)) => existing,
        _ => Map::new(),
    };
    for (key, value) in attributes {
        attrs.insert(key.to_owned(), Value::String(value));
    }
    if let Some(uri) = post_logout_redirect_uri {
        attrs.insert(
            ATTR_POST_LOGOUT_REDIRECT_URIS.to_owned(),
            Value::String(uri.to_owned()),
        );
    } else {
        attrs.remove(ATTR_POST_LOGOUT_REDIRECT_URIS);
    }
    for grant_attr in FORBIDDEN_GRANT_ATTRS {
        attrs.insert(grant_attr.to_owned(), Value::String("false".to_owned()));
    }
    obj.insert("attributes".to_owned(), Value::Object(attrs));
}

fn apply_managed_client_fields(
    obj: &mut Map<String, Value>,
    alias: &str,
    subject: &str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) {
    // Keycloak returns a generated `secret` on every confidential client and refuses it while the
    // authenticator is `federated-jwt` (U5); never send it back (SPEC.md §5.7, W16).
    obj.remove("secret");
    let (fields, attributes) = desired_client_fields(alias, subject, stream, issuer);
    for (key, value) in fields {
        obj.insert(key.to_owned(), value);
    }
    for url_key in EMPTY_CLIENT_URL_FIELDS {
        obj.insert(url_key.to_owned(), Value::String(String::new()));
    }
    let mut attrs = match obj.remove("attributes") {
        Some(Value::Object(existing)) => existing,
        _ => Map::new(),
    };
    for (key, value) in attributes {
        attrs.insert(key.to_owned(), Value::String(value));
    }
    for grant_attr in FORBIDDEN_GRANT_ATTRS {
        attrs.insert(grant_attr.to_owned(), Value::String("false".to_owned()));
    }
    obj.insert("attributes".to_owned(), Value::Object(attrs));
}

fn apply_managed_idp_fields(
    obj: &mut Map<String, Value>,
    alias: &str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
    canonical_jwks: &str,
) {
    obj.insert("alias".to_owned(), Value::String(alias.to_owned()));
    obj.insert(
        "providerId".to_owned(),
        Value::String(IDP_PROVIDER_ID.to_owned()),
    );
    obj.insert("enabled".to_owned(), Value::Bool(true));
    obj.insert("hideOnLogin".to_owned(), Value::Bool(true));
    let mut config = match obj.remove("config") {
        Some(Value::Object(existing)) => existing,
        _ => Map::new(),
    };
    for (key, value) in desired_idp_config(stream, issuer) {
        config.insert(key.to_owned(), Value::String(value));
    }
    // With `useJwksUrl=false` Keycloak reads a JSON Web Key Set from this field.
    config.insert(
        "publicKeySignatureVerifier".to_owned(),
        Value::String(canonical_jwks.to_owned()),
    );
    obj.insert("config".to_owned(), Value::Object(config));
}

/// Requires `markers` (attributes of a client, `config` of an identity provider) to carry the
/// owner, Stream and issuer recorded by workspace-controller.
///
/// Used identically by upsert, delete and the presence probe so the controller can neither take
/// over an unmanaged operator/built-in object nor overwrite/delete another installation's Stream
/// registration when two installations share a Keycloak realm (e.g., during a §10.4 Stream move).
fn verify_markers(
    markers: Option<&Map<String, Value>>,
    issuer_key: &str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> Result<(), IdentityError> {
    let get = |key: &str| markers.and_then(|m| m.get(key)).and_then(Value::as_str);
    if get(ATTR_WORKSPACE_MANAGED_BY) != Some(WORKSPACE_CONTROLLER_OWNER)
        || get(ATTR_WORKSPACE_STREAM) != Some(stream.as_str())
        || get(issuer_key) != Some(issuer.as_str())
    {
        return Err(IdentityError::OwnershipConflict {
            stream: stream.as_str().to_owned(),
        });
    }
    Ok(())
}

fn verify_workload_client_ownership(
    obj: &Map<String, Value>,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> Result<(), IdentityError> {
    let attrs = obj.get("attributes").and_then(Value::as_object);
    verify_markers(attrs, ATTR_WORKSPACE_ISSUER, stream, issuer)?;
    if attrs
        .and_then(|a| a.get(ATTR_WORKSPACE_CLIENT_ROLE))
        .and_then(Value::as_str)
        .is_some_and(|role| !role.is_empty())
    {
        return Err(IdentityError::OwnershipConflict {
            stream: stream.as_str().to_owned(),
        });
    }
    Ok(())
}

fn verify_public_client_ownership(
    obj: &Map<String, Value>,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
    role: &'static str,
) -> Result<(), IdentityError> {
    let attrs = obj.get("attributes").and_then(Value::as_object);
    verify_markers(attrs, ATTR_WORKSPACE_ISSUER, stream, issuer)?;
    if attrs
        .and_then(|a| a.get(ATTR_WORKSPACE_CLIENT_ROLE))
        .and_then(Value::as_str)
        != Some(role)
    {
        return Err(IdentityError::OwnershipConflict {
            stream: stream.as_str().to_owned(),
        });
    }
    Ok(())
}

fn verify_kernel_exchange_client_ownership(
    obj: &Map<String, Value>,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> Result<(), IdentityError> {
    let attrs = obj.get("attributes").and_then(Value::as_object);
    verify_markers(attrs, ATTR_WORKSPACE_ISSUER, stream, issuer)?;
    if attrs
        .and_then(|a| a.get(ATTR_WORKSPACE_CLIENT_ROLE))
        .and_then(Value::as_str)
        != Some(CLIENT_ROLE_KERNEL_EXCHANGE)
    {
        return Err(IdentityError::OwnershipConflict {
            stream: stream.as_str().to_owned(),
        });
    }
    Ok(())
}

/// Returns `true` iff `obj` is any valid controller-owned client belonging to a different sibling
/// Stream (e.g., `alpha-mcp`'s own workload client `stream-alpha-mcp` or `stream-alpha-mcp-kernel`
/// inspected while `alpha` has `mcp: None`, or `alpha-mcp-cloud-foo`'s `-login` client matched by
/// the prefix query `stream-alpha-mcp-cloud-`).
fn is_controller_owned_sibling_client(
    obj: &Map<String, Value>,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
    probed_client_id: &str,
    template: &StreamClientIdTemplate,
) -> bool {
    let Some(attrs) = obj.get("attributes").and_then(Value::as_object) else {
        return false;
    };
    let get = |key: &str| attrs.get(key).and_then(Value::as_str);
    if get(ATTR_WORKSPACE_MANAGED_BY) != Some(WORKSPACE_CONTROLLER_OWNER) {
        return false;
    }
    let Some(sib_name) = get(ATTR_WORKSPACE_STREAM) else {
        return false;
    };
    if sib_name == stream.as_str() {
        return false;
    }
    let Ok(sib) = StreamName::parse(sib_name) else {
        return false;
    };
    if !get(ATTR_WORKSPACE_ISSUER).is_some_and(|i| !i.is_empty() && i != issuer.as_str()) {
        return false;
    }
    let sib_base = template.render(&sib);
    match get(ATTR_WORKSPACE_CLIENT_ROLE) {
        None | Some("") => probed_client_id == sib_base,
        Some(CLIENT_ROLE_HUMAN_LOGIN) => probed_client_id == format!("{sib_base}-login"),
        Some(CLIENT_ROLE_APP_LOGIN) => probed_client_id == format!("{sib_base}-apps"),
        Some(CLIENT_ROLE_KERNEL_EXCHANGE) => probed_client_id == format!("{sib_base}-kernel"),
        Some(CLIENT_ROLE_MCP_PUBLIC) => probed_client_id == format!("{sib_base}-mcp"),
        Some(CLIENT_ROLE_MCP_MANAGED) => probed_client_id == format!("{sib_base}-mcp-managed"),
        Some(CLIENT_ROLE_MCP_KERNEL_EXCHANGE) => {
            probed_client_id == format!("{sib_base}-mcp-kernel")
        }
        Some(CLIENT_ROLE_MCP_CLOUD) => probed_client_id
            .strip_prefix(&format!("{sib_base}-mcp-cloud-"))
            .is_some_and(is_mcp_vendor_name),
        Some(CLIENT_ROLE_HOST_SERVICE_EXCHANGE) => probed_client_id
            .strip_prefix(&format!("{sib_base}-host-"))
            .is_some_and(is_host_service_alias),
        Some(_) => false,
    }
}

fn is_other_installation_owned_client(obj: &Map<String, Value>, issuer: &StreamSaIssuer) -> bool {
    let Some(attrs) = obj.get("attributes").and_then(Value::as_object) else {
        return false;
    };
    let get = |key: &str| attrs.get(key).and_then(Value::as_str);
    get(ATTR_WORKSPACE_MANAGED_BY) == Some(WORKSPACE_CONTROLLER_OWNER)
        && get(ATTR_WORKSPACE_ISSUER).is_some_and(|i| !i.is_empty() && i != issuer.as_str())
}

fn verify_idp_ownership(
    obj: &Map<String, Value>,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> Result<(), IdentityError> {
    let config = obj.get("config").and_then(Value::as_object);
    verify_markers(config, "issuer", stream, issuer)
}

fn forbidden_grants_disabled(attrs: Option<&Map<String, Value>>) -> bool {
    FORBIDDEN_GRANT_ATTRS
        .iter()
        .all(|key| match attrs.and_then(|a| a.get(*key)) {
            None | Some(Value::Null) => true,
            Some(Value::String(v)) => v == "false",
            Some(_) => false,
        })
}

fn forbidden_kernel_exchange_grants_disabled(attrs: Option<&Map<String, Value>>) -> bool {
    FORBIDDEN_KERNEL_EXCHANGE_GRANT_ATTRS
        .iter()
        .all(|key| match attrs.and_then(|a| a.get(*key)) {
            None | Some(Value::Null) => true,
            Some(Value::String(v)) => v == "false",
            Some(_) => false,
        })
}

fn optional_empty_string_array(obj: &Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::Array(arr)) => arr.is_empty(),
        Some(_) => false,
    }
}

fn kernel_exchange_client_matches_desired(
    obj: &Map<String, Value>,
    kernel_client_id: &str,
    idp_alias: &str,
    subject: &str,
    role: &'static str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> bool {
    let (fields, attributes) = desired_kernel_exchange_client_fields(
        kernel_client_id,
        idp_alias,
        subject,
        role,
        stream,
        issuer,
    );
    let attrs = obj.get("attributes").and_then(Value::as_object);
    if !fields
        .iter()
        .all(|(key, value)| obj.get(*key) == Some(value))
    {
        return false;
    }
    if !attributes.iter().all(|(key, value)| {
        attrs.and_then(|a| a.get(*key)).and_then(Value::as_str) == Some(value.as_str())
    }) {
        return false;
    }
    // Keycloak 26.8.2 (`OIDCAdvancedConfigWrapper`) treats null/absent refresh mode as `NO` and
    // null/absent expiration-after-subject as `false`; any other value triggers drift repair.
    let refresh_disabled =
        match attrs.and_then(|a| a.get(ATTR_STANDARD_TOKEN_EXCHANGE_REFRESH_ENABLED)) {
            None | Some(Value::Null) => true,
            Some(Value::String(v)) => v == "NO",
            Some(_) => false,
        };
    let expiration_capped = match attrs
        .and_then(|a| a.get(ATTR_STANDARD_TOKEN_EXCHANGE_ALLOW_EXPIRATION_AFTER_SUBJECT))
    {
        None | Some(Value::Null) => true,
        Some(Value::String(v)) => v == "false",
        Some(_) => false,
    };
    let lightweight_disabled = match attrs.and_then(|a| a.get(ATTR_USE_LIGHTWEIGHT_ACCESS_TOKEN)) {
        None | Some(Value::Null) => true,
        Some(Value::String(v)) => v == "false",
        Some(_) => false,
    };
    let authz_services_disabled = matches!(
        obj.get("authorizationServicesEnabled"),
        None | Some(Value::Null) | Some(Value::Bool(false))
    );
    refresh_disabled
        && expiration_capped
        && lightweight_disabled
        && authz_services_disabled
        && forbidden_kernel_exchange_grants_disabled(attrs)
        && client_urls_empty(obj)
        && optional_empty_string_array(obj, "redirectUris")
        && optional_empty_string_array(obj, "webOrigins")
}

fn managed_mcp_client_matches_desired(
    obj: &Map<String, Value>,
    client_id: &str,
    managed: &McpManagedClientSpec,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> bool {
    let (fields, attributes) = desired_managed_mcp_client_fields(client_id, stream, issuer);
    let attrs = obj.get("attributes").and_then(Value::as_object);
    if !fields
        .iter()
        .all(|(key, value)| obj.get(*key) == Some(value))
    {
        return false;
    }
    if !attributes.iter().all(|(key, value)| {
        attrs.and_then(|a| a.get(*key)).and_then(Value::as_str) == Some(value.as_str())
    }) {
        return false;
    }
    let dn_ok = attrs
        .and_then(|a| a.get(ATTR_X509_SUBJECTDN))
        .and_then(Value::as_str)
        == Some(managed.subject_dn.as_str());
    let cert_bound_disabled = attrs
        .and_then(|a| a.get(ATTR_TLS_CLIENT_CERT_BOUND_ACCESS_TOKENS))
        .and_then(Value::as_str)
        == Some("false");
    let authz_services_disabled = matches!(
        obj.get("authorizationServicesEnabled"),
        None | Some(Value::Null) | Some(Value::Bool(false))
    );
    if !dn_ok
        || !cert_bound_disabled
        || !authz_services_disabled
        || !forbidden_grants_disabled(attrs)
        || !client_urls_empty(obj)
    {
        return false;
    }
    let Some(actual_redirects) = obj.get("redirectUris").and_then(Value::as_array) else {
        return false;
    };
    if actual_redirects.len() != managed.redirect_uris.len() {
        return false;
    }
    let mut actual_set = BTreeSet::new();
    for item in actual_redirects {
        let Some(s) = item.as_str() else {
            return false;
        };
        if !actual_set.insert(s) {
            return false;
        }
    }
    let desired_set: BTreeSet<&str> = managed.redirect_uris.iter().map(String::as_str).collect();
    actual_set == desired_set && optional_empty_string_array(obj, "webOrigins")
}

fn client_urls_empty(obj: &Map<String, Value>) -> bool {
    client_urls_match_desired(obj, None)
}

fn client_urls_match_desired(obj: &Map<String, Value>, desired_base_url: Option<&str>) -> bool {
    let non_base_empty = EMPTY_NON_BASE_CLIENT_URL_FIELDS
        .iter()
        .all(|key| match obj.get(*key) {
            None | Some(Value::Null) => true,
            Some(Value::String(v)) => v.is_empty(),
            Some(_) => false,
        });
    if !non_base_empty {
        return false;
    }
    match (desired_base_url, obj.get("baseUrl")) {
        (Some(expected), Some(Value::String(actual))) => actual == expected,
        (Some(_), _) => false,
        (None, None | Some(Value::Null)) => true,
        (None, Some(Value::String(actual))) => actual.is_empty(),
        (None, Some(_)) => false,
    }
}

/// Checks `defaultClientScopes == ["basic"]` and `optionalClientScopes == desired_optional_scopes`
/// when present on a client listing response; returns `None` if either array is omitted so the
/// caller reconciles via sub-resources.
fn client_scopes_match_desired(
    obj: &Map<String, Value>,
    desired_optional_scopes: &[String],
) -> Option<bool> {
    let default_arr = obj.get("defaultClientScopes")?.as_array()?;
    let optional_arr = obj.get("optionalClientScopes")?.as_array()?;
    let default_ok = default_arr.len() == 1
        && default_arr.first().and_then(Value::as_str) == Some(LOGIN_DEFAULT_CLIENT_SCOPE);
    if !default_ok || optional_arr.len() != desired_optional_scopes.len() {
        return Some(false);
    }
    let mut actual_opt = BTreeSet::new();
    for item in optional_arr {
        let Some(s) = item.as_str() else {
            return Some(false);
        };
        if !actual_opt.insert(s) {
            return Some(false);
        }
    }
    let desired_opt: BTreeSet<&str> = desired_optional_scopes.iter().map(String::as_str).collect();
    Some(actual_opt == desired_opt)
}

#[allow(
    clippy::too_many_arguments,
    reason = "compares full managed public client representation for -login and -apps"
)]
fn login_client_matches_desired(
    obj: &Map<String, Value>,
    login_client_id: &str,
    desired_redirect_uris: &[String],
    desired_base_url: Option<&str>,
    post_logout_redirect_uri: Option<&str>,
    role: &'static str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> bool {
    let (fields, attributes) = desired_login_client_fields(login_client_id, role, stream, issuer);
    let attrs = obj.get("attributes").and_then(Value::as_object);
    if !fields
        .iter()
        .all(|(key, value)| obj.get(*key) == Some(value))
    {
        return false;
    }
    if !attributes.iter().all(|(key, value)| {
        attrs.and_then(|a| a.get(*key)).and_then(Value::as_str) == Some(value.as_str())
    }) {
        return false;
    }
    let post_logout_ok = match (
        post_logout_redirect_uri,
        attrs.and_then(|a| a.get(ATTR_POST_LOGOUT_REDIRECT_URIS)),
    ) {
        (Some(expected), Some(Value::String(actual))) => actual == expected,
        (Some(_), _) => false,
        (None, None | Some(Value::Null)) => true,
        (None, Some(Value::String(actual))) => actual.is_empty(),
        (None, Some(_)) => false,
    };
    if !post_logout_ok {
        return false;
    }
    if !forbidden_grants_disabled(attrs) || !client_urls_match_desired(obj, desired_base_url) {
        return false;
    }

    // Keycloak persists redirectUris in a Set and may return them in arbitrary order.
    let Some(actual_redirects) = obj.get("redirectUris").and_then(Value::as_array) else {
        return false;
    };
    if actual_redirects.len() != desired_redirect_uris.len() {
        return false;
    }
    let mut actual_set = BTreeSet::new();
    for item in actual_redirects {
        let Some(s) = item.as_str() else {
            return false;
        };
        if !actual_set.insert(s) {
            return false;
        }
    }
    let desired_set: BTreeSet<&str> = desired_redirect_uris.iter().map(String::as_str).collect();
    if actual_set != desired_set {
        return false;
    }

    // webOrigins must remain empty (Keycloak returns [] or omits when empty).
    match obj.get("webOrigins") {
        None | Some(Value::Null) => true,
        Some(Value::Array(arr)) => arr.is_empty(),
        Some(_) => false,
    }
}

fn single_protocol_mapper_matches(
    actual: &Map<String, Value>,
    desired: &DesiredProtocolMapper,
) -> bool {
    if actual.get("name").and_then(Value::as_str) != Some(desired.name.as_ref())
        || actual.get("protocol").and_then(Value::as_str) != Some(desired.protocol)
        || actual.get("protocolMapper").and_then(Value::as_str) != Some(desired.protocol_mapper)
    {
        return false;
    }
    let Some(cfg) = actual.get("config").and_then(Value::as_object) else {
        return false;
    };
    if !desired
        .config
        .iter()
        .all(|(k, v)| cfg.get(*k).and_then(Value::as_str) == Some(v.as_str()))
    {
        return false;
    }
    // D19 guard: never allow an injected `included.client.audience` alongside custom audience
    // (reject both non-empty strings and unexpected non-string JSON types) on any audience mapper.
    if desired.protocol_mapper == "oidc-audience-mapper" {
        match cfg.get("included.client.audience") {
            None | Some(Value::Null) => {}
            Some(Value::String(v)) if v.is_empty() => {}
            Some(_) => return false,
        }
    }
    true
}

fn protocol_mappers_match_desired(
    actual_list: &[Value],
    desired: &[DesiredProtocolMapper],
) -> bool {
    if actual_list.len() != desired.len() {
        return false;
    }
    let mut matched = BTreeSet::new();
    for item in actual_list {
        let Some(obj) = item.as_object() else {
            return false;
        };
        let Some(name) = obj.get("name").and_then(Value::as_str) else {
            return false;
        };
        let Some(expected) = desired.iter().find(|d| d.name.as_ref() == name) else {
            return false;
        };
        if !matched.insert(expected.name.as_ref()) || !single_protocol_mapper_matches(obj, expected)
        {
            return false;
        }
    }
    matched.len() == desired.len()
}

fn client_matches_desired(
    obj: &Map<String, Value>,
    alias: &str,
    subject: &str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> bool {
    let (fields, attributes) = desired_client_fields(alias, subject, stream, issuer);
    let attrs = obj.get("attributes").and_then(Value::as_object);
    fields
        .iter()
        .all(|(key, value)| obj.get(*key) == Some(value))
        && attributes.iter().all(|(key, value)| {
            attrs.and_then(|a| a.get(*key)).and_then(Value::as_str) == Some(value.as_str())
        })
        && forbidden_grants_disabled(attrs)
        && client_urls_empty(obj)
}

fn idp_matches_desired(
    obj: &Map<String, Value>,
    alias: &str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
    desired_jwks: &PublicJwks,
) -> bool {
    let Some(config) = obj.get("config").and_then(Value::as_object) else {
        return false;
    };
    let config_str = |key: &str| config.get(key).and_then(Value::as_str);
    obj.get("alias").and_then(Value::as_str) == Some(alias)
        && obj.get("providerId").and_then(Value::as_str) == Some(IDP_PROVIDER_ID)
        && obj.get("enabled").and_then(Value::as_bool) == Some(true)
        && obj.get("hideOnLogin").and_then(Value::as_bool) == Some(true)
        && desired_idp_config(stream, issuer)
            .iter()
            .all(|(key, value)| config_str(key) == Some(value.as_str()))
        && config_str("publicKeySignatureVerifier")
            .and_then(|raw| PublicJwks::parse_and_validate(raw.as_bytes()).ok())
            .is_some_and(|existing| &existing == desired_jwks)
}

fn is_safe_uuid_segment(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains('?')
        && !id.contains('#')
        && !id
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn extract_safe_client_uuid(
    obj: &Map<String, Value>,
    operation: &'static str,
) -> Result<String, IdentityError> {
    let Some(id) = obj.get("id").and_then(Value::as_str) else {
        return Err(IdentityError::AdminApiFailed {
            operation,
            status_code: None,
            retryable: false,
        });
    };
    if !is_safe_uuid_segment(id) {
        return Err(IdentityError::AdminApiFailed {
            operation,
            status_code: None,
            retryable: false,
        });
    }
    Ok(id.to_owned())
}

fn classify_admin_status(operation: &'static str, status: http::StatusCode) -> IdentityError {
    let code = status.as_u16();
    let retryable = status.is_server_error() || code == 408 || code == 409 || code == 429;
    IdentityError::AdminApiFailed {
        operation,
        status_code: Some(code),
        retryable,
    }
}

async fn send_bounded_request<F>(
    client: &kube::Client,
    request: http::Request<kube::client::Body>,
    timeout: Duration,
    map_transport_err: F,
) -> Result<(http::StatusCode, Vec<u8>), IdentityError>
where
    F: Fn(Option<u16>) -> IdentityError,
{
    tokio::time::timeout(timeout, async {
        let response = client
            .send(request)
            .await
            .map_err(|_| map_transport_err(None))?;
        let status = response.status();

        if let Some(cl_val) = response.headers().get(http::header::CONTENT_LENGTH) {
            let Ok(cl_str) = cl_val.to_str() else {
                return Err(map_transport_err(Some(status.as_u16())));
            };
            let Ok(cl_len) = cl_str.trim().parse::<usize>() else {
                return Err(map_transport_err(Some(status.as_u16())));
            };
            if cl_len > MAX_ADMIN_RESPONSE_BYTES {
                return Err(IdentityError::ResponseTooLarge {
                    limit_bytes: MAX_ADMIN_RESPONSE_BYTES,
                });
            }
        }

        // shortcut: using `client.send()` preserves explicit 3xx redirect rejection and prevents
        // `kube`'s `handle_api_errors` from debug-logging error bodies, but `kube::client::Body`
        // only exposes `collect_bytes()` without adding `http-body` (below the 1,000-star gate).
        // Chunked responses without Content-Length are therefore bounded by `read_timeout` plus a
        // post-collect 1 MiB check; swap to frame-level streaming cap if `http-body` is admitted.
        let body = response
            .into_body()
            .collect_bytes()
            .await
            .map_err(|_| map_transport_err(Some(status.as_u16())))?;
        if body.len() > MAX_ADMIN_RESPONSE_BYTES {
            return Err(IdentityError::ResponseTooLarge {
                limit_bytes: MAX_ADMIN_RESPONSE_BYTES,
            });
        }
        Ok((status, body.to_vec()))
    })
    .await
    .map_err(|_| map_transport_err(None))?
}

fn build_http_client(
    origin: http::Uri,
    root_certs: Option<Vec<Vec<u8>>>,
    timeout: Duration,
    field: &'static str,
) -> Result<kube::Client, IdentityError> {
    let mut config = kube::Config::new(origin);
    config.accept_invalid_certs = false;
    config.root_cert = root_certs;
    config.connect_timeout = Some(timeout.min(Duration::from_secs(4)));
    config.read_timeout = Some(timeout);
    config.write_timeout = Some(timeout.min(Duration::from_secs(4)));
    config.reset_reader_on_write = true;
    config.default_retry = false;

    kube::Client::try_from(config).map_err(|_| IdentityError::InvalidConfig {
        field,
        reason: "failed to construct verified TLS HTTP client",
    })
}

fn validate_client_id(value: &str, field: &'static str) -> Result<(), IdentityError> {
    if value.is_empty()
        || value.len() > MAX_CLIENT_ID_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
    {
        return Err(IdentityError::InvalidConfig {
            field,
            reason: "must be 1..=128 printable non-whitespace ASCII characters",
        });
    }
    Ok(())
}

/// Requires one exact virtual service account outside `kube-system`, whose service accounts (such
/// as host-side CoreDNS's `vc-<name>-coredns` reader) must never act as a Stream's client.
fn validate_workload_subject(value: &str) -> Result<(), IdentityError> {
    if workspace_model::quantities::is_workload_subject(value) {
        Ok(())
    } else {
        Err(IdentityError::InvalidConfig {
            field: "workloadSubject",
            reason: "must be system:serviceaccount:<namespace>:<name> outside kube-system",
        })
    }
}

fn validate_kernel_exchange_subject(value: &str) -> Result<(), IdentityError> {
    if workspace_model::quantities::is_workload_subject(value) {
        Ok(())
    } else {
        Err(IdentityError::InvalidConfig {
            field: "kernelExchangeSubject",
            reason: "must be system:serviceaccount:<namespace>:<name> outside kube-system",
        })
    }
}

fn validate_mcp_exchange_subject(value: &str) -> Result<(), IdentityError> {
    if workspace_model::quantities::is_workload_subject(value) {
        Ok(())
    } else {
        Err(IdentityError::InvalidConfig {
            field: "mcpExchangeSubject",
            reason: "must be system:serviceaccount:<namespace>:<name> outside kube-system",
        })
    }
}

fn validate_data_class_label(value: &str, field: &'static str) -> Result<(), IdentityError> {
    if is_dns_label(value) {
        Ok(())
    } else {
        Err(IdentityError::InvalidConfig {
            field,
            reason: "must be a valid lowercase DNS label (1..=63)",
        })
    }
}

fn mcp_resource_uri(
    stream: &StreamName,
    app_domain: &str,
    entry_port: u16,
) -> Result<String, IdentityError> {
    let host = format!("{}-mcp.{app_domain}", stream.as_str());
    if host.len() > 253 {
        return Err(IdentityError::InvalidConfig {
            field: "appDomain",
            reason: "derived MCP hostname <stream>-mcp.<appDomain> exceeds 253 characters",
        });
    }
    if entry_port == 443 {
        Ok(format!("https://{host}/mcp"))
    } else {
        Ok(format!("https://{host}:{entry_port}/mcp"))
    }
}

fn validate_declared_stream_roles(
    stream: &StreamName,
    declared_roles: &[String],
) -> Result<(), IdentityError> {
    if is_denied_realm_group_segment(stream.as_str()) {
        return Err(IdentityError::ForbiddenRealmGroup {
            target: stream.as_str().to_owned(),
            reason: "stream name must never target `forgejo` or `realm-management`",
        });
    }
    for role in declared_roles {
        if is_denied_realm_group_segment(role) {
            return Err(IdentityError::ForbiddenRealmGroup {
                target: role.clone(),
                reason: "declared role must never target `forgejo` or `realm-management`",
            });
        }
        if !is_dns_label(role) {
            return Err(IdentityError::InvalidConfig {
                field: "applicationRoles",
                reason: "must contain strict lowercase RFC 1123 DNS labels",
            });
        }
    }
    Ok(())
}

fn validate_mcp_registration(reg: &StreamMcpRegistration) -> Result<(), IdentityError> {
    if reg.application_roles.is_empty() {
        return Err(IdentityError::InvalidConfig {
            field: "mcp.applicationRoles",
            reason: "must contain at least one role",
        });
    }
    let mut seen_roles = BTreeSet::new();
    for role in &reg.application_roles {
        if !is_dns_label(role) || !seen_roles.insert(role.as_str()) {
            return Err(IdentityError::InvalidConfig {
                field: "mcp.applicationRoles",
                reason: "must contain unique lowercase DNS labels",
            });
        }
    }
    validate_data_class_label(&reg.data_class, "mcp.dataClass")?;
    if reg.allowed_scopes.is_empty() || reg.allowed_scopes.len() > MCP_ALL_SCOPES.len() {
        return Err(IdentityError::InvalidConfig {
            field: "mcp.allowedScopes",
            reason: "must contain 1..=3 unique allowed MCP scopes",
        });
    }
    let mut seen_scopes = BTreeSet::new();
    for scope in &reg.allowed_scopes {
        if !is_mcp_scope(scope) || !seen_scopes.insert(scope.as_str()) {
            return Err(IdentityError::InvalidConfig {
                field: "mcp.allowedScopes",
                reason: "every scope must be one of nexus:mcp:read, nexus:mcp:draft, nexus:upload without duplicates",
            });
        }
    }
    if let Some(ref managed) = reg.managed_client {
        if !managed.enabled
            || managed.redirect_uris.is_empty()
            || managed.redirect_uris.len() > MAX_MCP_MANAGED_REDIRECT_URIS
        {
            return Err(IdentityError::InvalidConfig {
                field: "mcp.managedClient",
                reason: "managedClient must be enabled with 1..=16 redirect URIs",
            });
        }
        let mut seen_uris = BTreeSet::new();
        for uri in &managed.redirect_uris {
            if !is_login_redirect_uri(uri) || !seen_uris.insert(uri.as_str()) {
                return Err(IdentityError::InvalidConfig {
                    field: "mcp.managedClient.redirectUris",
                    reason: "must contain unique https:// or loopback http:// redirect URIs without wildcards",
                });
            }
        }
        if !is_mcp_subject_dn(&managed.subject_dn) {
            return Err(IdentityError::InvalidConfig {
                field: "mcp.managedClient.subjectDn",
                reason: "must be a non-blank X.509 subject DN (1..=256)",
            });
        }
    }
    if reg.cloud_connectors.len() > MAX_MCP_CLOUD_CONNECTORS {
        return Err(IdentityError::InvalidConfig {
            field: "mcp.cloudConnectors",
            reason: "may contain at most 8 cloud connectors",
        });
    }
    let mut seen_vendors = BTreeSet::new();
    for cc in &reg.cloud_connectors {
        if !is_mcp_vendor_name(&cc.vendor) || !seen_vendors.insert(cc.vendor.as_str()) {
            return Err(IdentityError::InvalidConfig {
                field: "mcp.cloudConnectors.vendor",
                reason: "must contain unique 1..=20 character lowercase vendor names",
            });
        }
        if cc.redirect_uris.is_empty() || cc.redirect_uris.len() > MAX_MCP_CLOUD_REDIRECT_URIS {
            return Err(IdentityError::InvalidConfig {
                field: "mcp.cloudConnectors.redirectUris",
                reason: "must contain 1..=8 https:// redirect URIs",
            });
        }
        let mut seen_uris = BTreeSet::new();
        for uri in &cc.redirect_uris {
            if !is_https_redirect_uri(uri) || !seen_uris.insert(uri.as_str()) {
                return Err(IdentityError::InvalidConfig {
                    field: "mcp.cloudConnectors.redirectUris",
                    reason: "cloud connector redirect URIs must be unique strictly https:// URLs without wildcards",
                });
            }
        }
    }
    Ok(())
}

fn validate_optional_kernel_audience(value: Option<&str>) -> Result<(), IdentityError> {
    let Some(aud) = value else {
        return Ok(());
    };
    if !is_kernel_audience(aud) {
        return Err(IdentityError::InvalidConfig {
            field: "kernelAudience",
            reason: "must match allowed kernel audience syntax (1..=256 characters of [A-Za-z0-9._:@/-])",
        });
    }
    if aud.starts_with("stream-") {
        return Err(IdentityError::InvalidConfig {
            field: "kernelAudience",
            reason: "D19 violation: kernelAudience must never start with `stream-`",
        });
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "validates host-service audience rules against all installation D19 and subject invariants"
)]
fn validate_host_service_audiences(
    rules: &[HostServiceAudienceRule],
    kernel_audience: Option<&str>,
    controller_client_id: &str,
    client_id_template: &StreamClientIdTemplate,
    app_domain: Option<&str>,
    app_entry_port: u16,
    workload_subject: &str,
    kernel_exchange_subject: &str,
    mcp_exchange_subject: &str,
) -> Result<(), IdentityError> {
    if rules.is_empty() {
        return Ok(());
    }
    let Some(kernel_aud) = kernel_audience else {
        return Err(IdentityError::InvalidConfig {
            field: "hostServiceAudiences",
            reason: "hostServiceAudiences requires kernelAudience to be configured",
        });
    };
    if rules.len() > MAX_CORE_HOST_SERVICES {
        return Err(IdentityError::InvalidConfig {
            field: "hostServiceAudiences",
            reason: "hostServiceAudiences must contain at most 16 entries",
        });
    }
    let mut seen_aliases = BTreeSet::new();
    let mut seen_audiences = BTreeSet::new();
    for rule in rules {
        if !is_host_service_alias(&rule.alias) {
            return Err(IdentityError::InvalidConfig {
                field: "hostServiceAudiences",
                reason: "alias must be a 1..=32 char RFC 1035 label distinct from gateway, telemetry, and kernel",
            });
        }
        if client_id_template.max_rendered_host_service_client_id_len(&rule.alias)
            > super::adapter::MAX_CLIENT_ID_LEN
        {
            return Err(IdentityError::InvalidConfig {
                field: "hostServiceAudiences",
                reason: "rendered host-service exchange client id may exceed 128 characters for a 35-character Stream name",
            });
        }
        if !seen_aliases.insert(rule.alias.as_str()) {
            return Err(IdentityError::InvalidConfig {
                field: "hostServiceAudiences",
                reason: "duplicate host service alias",
            });
        }
        if !is_host_service_audience(&rule.audience) {
            return Err(IdentityError::InvalidConfig {
                field: "hostServiceAudiences",
                reason: "D19 violation: audience must be 1..=256 visible ASCII chars, never starting with `stream-` and never `forgejo` or a built-in Keycloak client",
            });
        }
        if rule.audience == kernel_aud || rule.audience == controller_client_id {
            return Err(IdentityError::InvalidConfig {
                field: "hostServiceAudiences",
                reason: "D19 violation: host service audience must be distinct from kernelAudience and controllerClientId",
            });
        }
        if let Some(dom) = app_domain
            && is_derived_mcp_resource_uri_for_app_domain(&rule.audience, dom, Some(app_entry_port))
        {
            return Err(IdentityError::InvalidConfig {
                field: "hostServiceAudiences",
                reason: "D19 violation: host service audience must not equal a derived Stream MCP resource URI",
            });
        }
        if !seen_audiences.insert(rule.audience.as_str()) {
            return Err(IdentityError::InvalidConfig {
                field: "hostServiceAudiences",
                reason: "duplicate host service audience",
            });
        }
        if let Some(ref wl_ns) = rule.workload_namespace
            && (!is_dns_label(wl_ns) || wl_ns == "kube-system")
        {
            return Err(IdentityError::InvalidConfig {
                field: "hostServiceAudiences",
                reason: "workloadNamespace must be a valid DNS-1123 label outside kube-system",
            });
        }
        let Some(derived_sub) = rule.exchange_subject(kernel_exchange_subject) else {
            return Err(IdentityError::InvalidConfig {
                field: "hostServiceAudiences",
                reason: "unable to derive host-service exchange ServiceAccount subject",
            });
        };
        if !is_workload_subject(&derived_sub)
            || derived_sub == workload_subject
            || derived_sub == kernel_exchange_subject
            || derived_sub == mcp_exchange_subject
        {
            return Err(IdentityError::InvalidConfig {
                field: "hostServiceAudiences",
                reason: "derived host-service exchange subject must be a valid virtual ServiceAccount distinct from workloadSubject, kernelExchangeSubject, and mcpExchangeSubject",
            });
        }
        if let Some(ref streams) = rule.streams {
            if streams.is_empty() || streams.len() > MAX_CORE_HOST_SERVICE_STREAMS {
                return Err(IdentityError::InvalidConfig {
                    field: "hostServiceAudiences",
                    reason: "streams must contain 1..=64 unique Stream names when present",
                });
            }
            let mut seen_streams = BTreeSet::new();
            for s in streams {
                if StreamName::parse(s).is_err() || !seen_streams.insert(s.as_str()) {
                    return Err(IdentityError::InvalidConfig {
                        field: "hostServiceAudiences",
                        reason: "streams must contain unique valid Stream names",
                    });
                }
            }
        }
    }
    Ok(())
}

fn validate_optional_app_domain(value: Option<&str>) -> Result<(), IdentityError> {
    value.map_or(Ok(()), |domain| {
        crate::identity::validate_entry_domain(domain).map_err(|_| IdentityError::InvalidConfig {
            field: "appDomain",
            reason: "must be a lowercase DNS name of at most 214 characters",
        })
    })
}

fn validate_group_claim(value: &str) -> Result<(), IdentityError> {
    if is_group_claim(value) {
        Ok(())
    } else {
        Err(IdentityError::InvalidConfig {
            field: "groupClaim",
            reason: "must match allowed group claim identifier syntax (1..=128)",
        })
    }
}

fn validate_login_redirect_uris(uris: &[String]) -> Result<(), IdentityError> {
    if uris.is_empty() || uris.len() > MAX_LOGIN_REDIRECT_URIS {
        return Err(IdentityError::InvalidConfig {
            field: "loginRedirectUris",
            reason: "must contain 1..=16 redirect URIs",
        });
    }
    let mut seen = BTreeSet::new();
    for uri in uris {
        if !is_login_redirect_uri(uri) {
            return Err(IdentityError::InvalidConfig {
                field: "loginRedirectUris",
                reason: "every redirect URI must be https:// or loopback http:// with no wildcards, userinfo, query, fragment, or path traversal",
            });
        }
        if !seen.insert(uri.as_str()) {
            return Err(IdentityError::InvalidConfig {
                field: "loginRedirectUris",
                reason: "redirect URIs must not contain duplicates",
            });
        }
    }
    Ok(())
}

fn parse_verified_endpoint(
    raw: &str,
    field: &'static str,
    allow_loopback_http: bool,
) -> Result<ParsedEndpoint, IdentityError> {
    if raw.is_empty()
        || raw.len() > 2048
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(IdentityError::InvalidConfig {
            field,
            reason: "URL must be 1..=2048 printable characters with no whitespace",
        });
    }
    if raw.contains('#') || raw.contains('?') {
        return Err(IdentityError::InvalidConfig {
            field,
            reason: "endpoint URL must not contain query parameters or fragments",
        });
    }

    let uri: http::Uri = raw.parse().map_err(|_| IdentityError::InvalidConfig {
        field,
        reason: "must be a valid HTTP/HTTPS URI",
    })?;

    let scheme = uri.scheme_str().ok_or(IdentityError::InvalidConfig {
        field,
        reason: "endpoint URL must include an explicit scheme",
    })?;
    let authority = uri.authority().ok_or(IdentityError::InvalidConfig {
        field,
        reason: "endpoint URL must include a host authority",
    })?;
    if authority.as_str().contains('@') {
        return Err(IdentityError::InvalidConfig {
            field,
            reason: "endpoint URL must not embed userinfo credentials",
        });
    }

    let host = authority.host();
    match scheme {
        "https" => {}
        "http" if allow_loopback_http && (host == "127.0.0.1" || host == "[::1]") => {}
        "http" => {
            return Err(IdentityError::InsecureTlsConfig {
                reason: "identity service endpoints must use `https://`",
            });
        }
        _ => {
            return Err(IdentityError::InvalidConfig {
                field,
                reason: "endpoint URL scheme must be `https`",
            });
        }
    }

    let raw_path = uri.path();
    for segment in raw_path.split('/') {
        if segment == ".." || segment == "." {
            return Err(IdentityError::InvalidConfig {
                field,
                reason: "endpoint URL path must not contain `.` or `..` traversal segments",
            });
        }
    }

    let base_path = raw_path.trim_end_matches('/').to_owned();
    let origin = http::Uri::builder()
        .scheme(scheme)
        .authority(authority.as_str())
        .path_and_query("/")
        .build()
        .map_err(|_| IdentityError::InvalidConfig {
            field,
            reason: "failed to construct endpoint origin URI",
        })?;

    Ok(ParsedEndpoint { origin, base_path })
}

fn read_bounded_token_file(path: &PathBuf) -> Result<String, IdentityError> {
    let file = File::open(path).map_err(|_| IdentityError::ProjectedTokenUnavailable {
        reason: "could not open projected ServiceAccount token file",
    })?;
    let mut buf = Vec::new();
    let mut limited = file.take(MAX_PROJECTED_TOKEN_BYTES.saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|_| IdentityError::ProjectedTokenUnavailable {
            reason: "could not read projected ServiceAccount token file",
        })?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_PROJECTED_TOKEN_BYTES {
        return Err(IdentityError::ProjectedTokenUnavailable {
            reason: "projected ServiceAccount token file exceeds 64 KiB limit",
        });
    }
    String::from_utf8(buf).map_err(|_| IdentityError::ProjectedTokenUnavailable {
        reason: "projected ServiceAccount token file is not valid UTF-8",
    })
}

fn validate_compact_jwt(token: &str) -> Result<(), IdentityError> {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(IdentityError::ProjectedTokenUnavailable {
            reason: "projected ServiceAccount token is not a compact 3-segment JWT",
        });
    };
    if !is_valid_base64url(header) || !is_valid_base64url(payload) || !is_valid_base64url(sig) {
        return Err(IdentityError::ProjectedTokenUnavailable {
            reason: "projected ServiceAccount JWT segments must be non-empty base64url",
        });
    }
    Ok(())
}

/// Percent-encodes a value for `application/x-www-form-urlencoded`, query parameters, and path
/// segments (RFC 3986 unreserved characters kept literal).
fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0F)]));
        }
    }
    out
}

/// Extracts and validates DER-encoded X.509 certificates from a PEM CA bundle (zero private keys,
/// strict RFC 7468 PEM + RFC 5280 ASN.1 DER validation shared with `workspace-model`).
fn parse_pem_certificates(pem_bytes: &[u8]) -> Result<Vec<Vec<u8>>, IdentityError> {
    let pem_text = core::str::from_utf8(pem_bytes).map_err(|_| IdentityError::InvalidConfig {
        field: "caCertPem",
        reason: "CA certificate bundle must be valid UTF-8 PEM",
    })?;
    parse_pem_ca_bundle_with_limit(pem_text, MAX_CA_CERT_PEM_BYTES).map_err(|reason| {
        IdentityError::InvalidConfig {
            field: "caCertPem",
            reason,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CA_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----
MIIBnjCCAUSgAwIBAgIUExel+ntbpzNpVhh9sgrZTpmszqIwCgYIKoZIzj0EAwIw
LTEZMBcGA1UEAwwQVGVzdCBJbnRlcm5hbCBDQTEQMA4GA1UECgwHRXhhbXBsZTAe
Fw0yNjExMjQyMTExNDdaFw0zNjExMjEyMTExNDdaMC0xGTAXBgNVBAMMEFRlc3Qg
SW50ZXJuYWwgQ0ExEDAOBgNVBAoMB0V4YW1wbGUwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASmuPJvKoXmpoEVANXMJwtxvAkzrcjVRDa2fBIS3uU+TxHmQXYJxf+r
qVfa7tJV2tBoIzQTPbsOCjG7bx27hkcSo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4G
A1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUO/Oq4X5vv5qM9yHR8wnZrrpiqRkwCgYI
KoZIzj0EAwIDSAAwRQIhAIS+vYcZoZkfUzeO+Y6hOW/Bq8TTjqMGQXEj5TGtyfPX
AiBxrNxUCO3Glx6iPwD/3li9HoZ+R75Y24Ijm/G+HCBhoQ==
-----END CERTIFICATE-----
";

    #[test]
    fn workload_subject_is_configurable_but_never_in_kube_system() {
        let mut cfg = KeycloakAdapterConfig::from_installation(
            "https://id.example.org/admin/realms/demo",
            "https://id.example.org/realms/demo",
            "workspace-controller",
        );
        assert_eq!(cfg.workload_subject, STREAM_WORKLOAD_SUBJECT);
        assert_eq!(cfg.group_claim, DEFAULT_GROUP_CLAIM);
        assert_eq!(
            cfg.login_redirect_uris,
            vec![
                "http://localhost:8000".to_owned(),
                "http://localhost:18000".to_owned(),
            ]
        );
        cfg.workload_subject = "system:serviceaccount:lager:lager-api".to_owned();
        assert!(cfg.validate().is_ok());
        cfg.workload_subject = "system:serviceaccount:kube-system:coredns".to_owned();
        assert!(cfg.validate().is_err());
        assert!(KeycloakIdentityAdapter::new(cfg).is_err());
    }

    #[test]
    fn validates_group_claim_and_login_redirect_uris_fail_closed() {
        let base = || {
            KeycloakAdapterConfig::from_installation(
                "https://id.example.org/admin/realms/demo",
                "https://id.example.org/realms/demo",
                "workspace-controller",
            )
        };

        let mut ok_cfg = base();
        ok_cfg.group_claim = "entitlements".to_owned();
        ok_cfg.login_redirect_uris = vec![
            "http://localhost:8000".to_owned(),
            "http://127.0.0.1:18000/cb".to_owned(),
            "http://[::1]:8000".to_owned(),
            "https://connect.example.org/callback".to_owned(),
        ];
        assert!(ok_cfg.validate().is_ok());

        // Bad group claim
        let mut bad_claim = base();
        bad_claim.group_claim = "groups with spaces".to_owned();
        assert!(bad_claim.validate().is_err());

        // Bad redirect URIs: empty, wildcard, non-loopback http, duplicate, >16, query, fragment, userinfo
        for bad_uris in [
            vec![],
            vec!["http://localhost:*".to_owned()],
            vec!["http://connect.example.org/cb".to_owned()],
            vec![
                "http://localhost:8000".to_owned(),
                "http://localhost:8000".to_owned(),
            ],
            vec!["https://connect.example.org/cb?next=/".to_owned()],
            vec!["https://connect.example.org/cb#frag".to_owned()],
            vec!["https://user:pass@connect.example.org/cb".to_owned()],
            (1..=17)
                .map(|i| format!("http://localhost:{}", 8000 + i))
                .collect(),
        ] {
            let mut cfg = base();
            cfg.login_redirect_uris = bad_uris;
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn from_installation_derives_keycloak_token_endpoint_from_issuer() {
        let cfg = KeycloakAdapterConfig::from_installation(
            "https://id.example.org/admin/realms/demo",
            "https://id.example.org/realms/demo/",
            "ctrl-client",
        );
        assert_eq!(
            cfg.token_endpoint,
            "https://id.example.org/realms/demo/protocol/openid-connect/token"
        );
    }

    #[test]
    fn rejects_non_https_endpoints_userinfo_and_path_traversal() {
        assert_eq!(
            parse_verified_endpoint("http://id.example.org/admin/realms/demo", "adminUrl", false)
                .unwrap_err()
                .code(),
            "identity-insecure-tls-rejected"
        );
        // Even with allow_loopback_http=true, non-loopback http:// is STILL refused!
        assert_eq!(
            parse_verified_endpoint("http://id.example.org/admin/realms/demo", "adminUrl", true)
                .unwrap_err()
                .code(),
            "identity-insecure-tls-rejected"
        );
        // Loopback http:// allowed ONLY when explicitly enabled.
        let lo =
            parse_verified_endpoint("http://127.0.0.1:8080/admin/realms/demo/", "adminUrl", true)
                .unwrap();
        assert_eq!(lo.base_path, "/admin/realms/demo");

        // Embedded credentials rejected.
        assert_eq!(
            parse_verified_endpoint(
                "https://admin:secret@id.example.org/admin/realms/demo",
                "adminUrl",
                false
            )
            .unwrap_err()
            .code(),
            "identity-config-invalid"
        );
        // Path traversal rejected.
        assert_eq!(
            parse_verified_endpoint(
                "https://id.example.org/admin/realms/../master",
                "adminUrl",
                false
            )
            .unwrap_err()
            .code(),
            "identity-config-invalid"
        );
    }

    #[test]
    fn parses_pem_certificate_bundle_and_rejects_malformed_pem() {
        let ders = parse_pem_certificates(TEST_CA_PEM).unwrap();
        assert_eq!(ders.len(), 1);
        assert_eq!(ders[0][0], 0x30);

        // Synthetic non-X.509 DER (`MAMBAf8=`) is rejected fail-closed.
        assert_eq!(
            parse_pem_certificates(
                b"-----BEGIN CERTIFICATE-----\nMAMBAf8=\n-----END CERTIFICATE-----\n"
            )
            .unwrap_err()
            .code(),
            "identity-config-invalid"
        );
        assert_eq!(
            parse_pem_certificates(b"not a pem").unwrap_err().code(),
            "identity-config-invalid"
        );
        assert_eq!(
            parse_pem_certificates(b"-----BEGIN CERTIFICATE-----\nMAMBAf8=")
                .unwrap_err()
                .code(),
            "identity-config-invalid"
        );
        let pk_pem = format!(
            "{}\nMIIBVQ==\n{}\n",
            concat!("-----BEGIN ", "PRIVATE KEY-----"),
            concat!("-----END ", "PRIVATE KEY-----"),
        );
        assert_eq!(
            parse_pem_certificates(pk_pem.as_bytes())
                .unwrap_err()
                .code(),
            "identity-config-invalid"
        );
    }

    #[test]
    fn validates_kernel_audience_and_exchange_subject_fail_closed() {
        let base = || {
            KeycloakAdapterConfig::from_installation(
                "https://id.example.org/admin/realms/demo",
                "https://id.example.org/realms/demo",
                "workspace-controller",
            )
        };

        // Default standalone: kernel_audience is None, distinct default kernel_exchange_subject.
        let standalone = base();
        assert_eq!(standalone.kernel_audience, None);
        assert_eq!(
            standalone.kernel_exchange_subject,
            STREAM_KERNEL_EXCHANGE_SUBJECT
        );
        assert_ne!(
            standalone.kernel_exchange_subject,
            standalone.workload_subject
        );
        assert!(standalone.validate().is_ok());

        // Valid kernel audience and custom distinct exchange subject pass.
        let mut ok_cfg = base();
        ok_cfg.kernel_audience = Some("demo-kernel-api".to_owned());
        ok_cfg.kernel_exchange_subject = "system:serviceaccount:app:bff".to_owned();
        assert!(ok_cfg.validate().is_ok());

        // D19 & syntax rejections on kernelAudience.
        for bad_aud in [
            "",
            "stream-alpha",
            "kernel api",
            "kernel\napi",
            &"k".repeat(257),
        ] {
            let mut cfg = base();
            cfg.kernel_audience = Some(bad_aud.to_owned());
            assert!(
                cfg.validate().is_err(),
                "kernelAudience={bad_aud:?} must fail closed"
            );
            assert!(KeycloakIdentityAdapter::new(cfg).is_err());
        }

        // kube-system kernelExchangeSubject rejected even in standalone.
        let mut bad_sub = base();
        bad_sub.kernel_exchange_subject = "system:serviceaccount:kube-system:coredns".to_owned();
        assert!(bad_sub.validate().is_err());

        // Collision between workloadSubject and kernelExchangeSubject when kernel_audience is set
        // MUST fail closed so Keycloak 26.8.2 federated-jwt lookup stays unambiguous.
        let mut colliding = base();
        colliding.kernel_audience = Some("demo-kernel-api".to_owned());
        colliding.kernel_exchange_subject = colliding.workload_subject.clone();
        assert!(colliding.validate().is_err());
        assert!(KeycloakIdentityAdapter::new(colliding).is_err());
    }

    #[test]
    fn validates_factory_denylist_length_and_unified_mcp_group_mappers() {
        let mut cfg = KeycloakAdapterConfig::from_installation(
            "https://id.example.org/admin/realms/kestrel",
            "https://id.example.org/realms/kestrel",
            "workspace-controller",
        );
        cfg.factory_name = Some("kestrel".to_owned());
        cfg.group_scheme = "/{factory}/{stream}/{role}".to_owned();
        assert!(cfg.validate().is_ok());

        // Defense-in-depth denylist: forbidden factory names fail closed in validate() and new().
        for denied_factory in ["forgejo", "Forgejo", "realm-management"] {
            let mut bad = cfg.clone();
            bad.factory_name = Some(denied_factory.to_owned());
            assert_eq!(
                bad.validate().unwrap_err().code(),
                "identity-forbidden-realm-group"
            );
            assert_eq!(
                KeycloakIdentityAdapter::new(bad).unwrap_err().code(),
                "identity-forbidden-realm-group"
            );
        }

        // Factory length > 30 (model MAX_FACTORY_NAME_LEN) is rejected fail-closed.
        cfg.factory_name = Some("a".repeat(31));
        assert!(cfg.validate().is_err());
        assert!(KeycloakIdentityAdapter::new(cfg).is_err());

        // Unified Web + MCP OIDC mappers: ZERO `oidc-usermodel-client-role-mapper` anywhere.
        let mcp_mappers = desired_mcp_protocol_mappers(
            "https://orchard-mcp.apps.example.org/mcp",
            Some("stream-orchard-mcp-kernel"),
            CHANNEL_MCP_PUBLIC,
            TRUST_TIER_PUBLIC_LOOPBACK,
            "normal",
        );
        assert!(
            mcp_mappers
                .iter()
                .all(|m| m.protocol_mapper != "oidc-usermodel-client-role-mapper")
        );
        let app_roles = mcp_mappers
            .iter()
            .find(|m| m.name.as_ref() == MAPPER_MCP_APPLICATION_ROLES)
            .expect("mcp-application-roles mapper");
        assert_eq!(app_roles.protocol_mapper, "oidc-group-membership-mapper");
        assert!(
            app_roles
                .config
                .contains(&("claim.name", "applicationRoles".to_owned()))
        );
        assert!(app_roles.config.contains(&("full.path", "true".to_owned())));

        let mcp_ke_mappers = desired_mcp_kernel_exchange_protocol_mappers("kestrel-kernel");
        assert!(
            mcp_ke_mappers
                .iter()
                .all(|m| m.protocol_mapper != "oidc-usermodel-client-role-mapper")
        );
        let ke_roles = mcp_ke_mappers
            .iter()
            .find(|m| m.name.as_ref() == MAPPER_MCP_KERNEL_ROLES)
            .expect("mcp-kernel-roles mapper");
        assert_eq!(ke_roles.protocol_mapper, "oidc-group-membership-mapper");
        assert!(
            ke_roles
                .config
                .contains(&("claim.name", "roles".to_owned()))
        );
        assert!(ke_roles.config.contains(&("full.path", "true".to_owned())));
    }

    #[test]
    fn percent_encodes_rfc7523_assertion_type_properly() {
        assert_eq!(
            percent_encode_component(RFC7523_JWT_BEARER_ASSERTION_TYPE),
            "urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"
        );
    }
}
