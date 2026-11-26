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
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Map, Value};
use workspace_model::declarations::InstallationSpec;
use workspace_model::domain::StreamName;
use workspace_model::error::Redacted;
use workspace_model::quantities::{
    MAX_LOGIN_REDIRECT_URIS, is_group_claim, is_kernel_audience, is_login_redirect_uri,
    parse_pem_ca_bundle_with_limit,
};

use crate::identity::adapter::{
    DeleteOutcome, IdentityAdapter, MAX_CLIENT_ID_LEN, StreamClientIdTemplate, UpsertOutcome,
};
use crate::identity::jwks::{PublicJwks, is_valid_base64url};
use crate::identity::{IdentityError, StreamSaIssuer};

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
pub const STREAM_WORKLOAD_SUBJECT: &str = "system:serviceaccount:default:workload";

/// Default subject of the virtual service account whose token a Stream's RFC 8693 human
/// token-exchange client (`stream-<name>-kernel`, `W5`) accepts *(Vorschlag)*.
///
/// Strictly distinct from [`STREAM_WORKLOAD_SUBJECT`] because Keycloak 26.8.2's
/// `DefaultClientAssertionStrategy` / `DefaultAlternativeLookupProvider` resolves `federated-jwt`
/// clients uniquely by `(jwt.credential.issuer, jwt.credential.sub)` and returns `401` if two
/// enabled clients in the same realm share the same pair.
pub const STREAM_KERNEL_EXCHANGE_SUBJECT: &str = "system:serviceaccount:default:kernel-exchange";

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

/// Protocol mapper name on `stream-<name>-apps` emitting `aud: stream-<name>-kernel` on the access
/// token only, which Keycloak's standard token exchange requires of the `subject_token` that
/// `stream-<name>-kernel` exchanges (`SPEC.md` §5.9).
pub const MAPPER_APP_KERNEL_EXCHANGE_AUDIENCE: &str = "app-kernel-exchange-audience";

/// Protocol mapper name on `stream-<name>-kernel` emitting `aud: <core.kernelAudience>` onto
/// exchanged access tokens (`D19`, `W5`).
pub const MAPPER_KERNEL_AUDIENCE: &str = "kernel-audience";

/// Protocol mapper name on `stream-<name>-kernel` emitting full group paths under `roles` onto
/// exchanged access tokens (`W5`, `nexus_v2` `edge.rs`).
pub const MAPPER_KERNEL_ROLES: &str = "kernel-roles";

/// Protocol mapper name on `stream-<name>-kernel` emitting boolean `human: true` onto exchanged
/// access tokens (`W5`, `nexus_v2` `edge.rs`).
pub const MAPPER_KERNEL_HUMAN: &str = "kernel-human";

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
    /// OIDC claim name carrying group paths (`installation.identity.groupClaim`), mapped onto each
    /// Stream's public PKCE login client (`stream-<name>-login`).
    pub group_claim: String,
    /// OAuth 2.0 redirect URIs configured on each Stream's public PKCE login client
    /// (`installation.identity.loginRedirectUris`, defaulting to [`DEFAULT_LOGIN_REDIRECT_URIS`]).
    pub login_redirect_uris: Vec<String>,
    /// Optional kernel Client API edge audience (`installation.core.kernelAudience`, `D19`, `W5`).
    /// `None` in standalone mode (`installation.core` omitted), preventing creation of any
    /// `stream-<name>-kernel` token-exchange client.
    pub kernel_audience: Option<String>,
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
            group_claim: DEFAULT_GROUP_CLAIM.to_owned(),
            login_redirect_uris: DEFAULT_LOGIN_REDIRECT_URIS
                .iter()
                .map(|uri| (*uri).to_owned())
                .collect(),
            kernel_audience: None,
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
        if let Some(ref subject) = spec.identity.workload_subject {
            cfg.workload_subject.clone_from(subject);
        }
        if let Some(ref subject) = spec.identity.kernel_exchange_subject {
            cfg.kernel_exchange_subject.clone_from(subject);
        }
        if let Some(ref uris) = spec.identity.login_redirect_uris {
            cfg.login_redirect_uris.clone_from(uris);
        }
        if let Some(ref ca_pem) = spec.identity.certificate_authority {
            cfg.ca_cert_pem = Some(ca_pem.as_bytes().to_vec());
        }
        cfg.kernel_audience = spec.core.as_ref().map(|core| core.kernel_audience.clone());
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
        validate_group_claim(&self.group_claim)?;
        validate_login_redirect_uris(&self.login_redirect_uris)?;
        validate_optional_kernel_audience(self.kernel_audience.as_deref())?;
        validate_optional_app_domain(self.app_domain.as_deref())?;
        if self.app_entry_port == 0 {
            return Err(IdentityError::InvalidConfig {
                field: "appEntryPort",
                reason: "must be between 1 and 65535",
            });
        }
        if self.kernel_audience.is_some() && self.kernel_exchange_subject == self.workload_subject {
            return Err(IdentityError::InvalidConfig {
                field: "kernelExchangeSubject",
                reason: "must differ from workloadSubject so Keycloak federated-jwt lookup stays unambiguous",
            });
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
            .field("group_claim", &self.group_claim)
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
    group_claim: String,
    login_redirect_uris: Vec<String>,
    kernel_audience: Option<String>,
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
        validate_group_claim(&config.group_claim)?;
        validate_login_redirect_uris(&config.login_redirect_uris)?;
        validate_optional_kernel_audience(config.kernel_audience.as_deref())?;
        validate_optional_app_domain(config.app_domain.as_deref())?;
        if config.app_entry_port == 0 {
            return Err(IdentityError::InvalidConfig {
                field: "appEntryPort",
                reason: "must be between 1 and 65535",
            });
        }
        if config.kernel_audience.is_some()
            && config.kernel_exchange_subject == config.workload_subject
        {
            return Err(IdentityError::InvalidConfig {
                field: "kernelExchangeSubject",
                reason: "must differ from workloadSubject so Keycloak federated-jwt lookup stays unambiguous",
            });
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
            group_claim: config.group_claim,
            login_redirect_uris: config.login_redirect_uris,
            kernel_audience: config.kernel_audience,
            app_domain: config.app_domain,
            app_entry_port: config.app_entry_port,
            request_timeout: config.request_timeout,
            token_refresh_margin: config.token_refresh_margin,
            token_cache: Mutex::new(None),
            token_refresh_lock: tokio::sync::Mutex::new(()),
        })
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
        let mut kept_desired: BTreeSet<&'static str> = BTreeSet::new();

        for mapper in existing {
            let mapper_id = extract_safe_client_uuid(&mapper, "reconcile_login_protocol_mapper")?;
            let mapper_path = format!("{models_path}/{}", percent_encode_component(&mapper_id));
            let name = mapper.get("name").and_then(Value::as_str);
            let target = name.and_then(|n| desired.iter().find(|d| d.name == n));

            let Some(desired_mapper) = target else {
                self.delete_admin_object(&mapper_path, "delete_login_protocol_mapper")
                    .await?;
                continue;
            };

            if !kept_desired.insert(desired_mapper.name) {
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
                kept_desired.remove(desired_mapper.name);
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
            if !kept_desired.contains(desired_mapper.name) {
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

    /// Creates or repairs one public PKCE client of `stream` (`stream-<name>-login` or
    /// `stream-<name>-apps`): fields, `redirect_uris`, ownership `role`, exactly `desired_mappers`,
    /// and the single default client scope `basic`.
    #[allow(
        clippy::too_many_arguments,
        reason = "one public client's full desired state, shared by -login and -apps"
    )]
    async fn upsert_public_client(
        &self,
        existing: Option<Map<String, Value>>,
        client_id: &str,
        redirect_uris: &[String],
        post_logout_redirect_uri: Option<&str>,
        role: &'static str,
        desired_mappers: &[DesiredProtocolMapper],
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
                    post_logout_redirect_uri,
                    role,
                    stream,
                    issuer,
                );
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
                self.write_admin_object(http::Method::POST, &path, obj, "create_login_client")
                    .await?;
                UpsertOutcome::Created
            }
            Some(mut obj) => {
                let fields_match = login_client_matches_desired(
                    &obj,
                    client_id,
                    redirect_uris,
                    post_logout_redirect_uri,
                    role,
                    stream,
                    issuer,
                );
                let scopes_match_from_list = login_client_scopes_match_desired(&obj);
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
                        && self.reconcile_login_client_scopes(&internal_id).await?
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

    /// Reconciles `stream-<name>-login` default and optional client scopes via Keycloak's
    /// `/clients/{id}/{default,optional}-client-scopes` sub-resources (`PUT /clients/{id}` ignores
    /// scope arrays in Keycloak 26.8.2). Enforces `defaultClientScopes == ["basic"]` and
    /// `optionalClientScopes == []` so no realm-default or manually attached scope (such as
    /// `kc-admin-api`, `roles`, or a custom kernel audience scope) can violate D19.
    ///
    /// Returns `Ok(true)` if any scope binding was added or removed, or `Ok(false)` when already exact.
    async fn reconcile_login_client_scopes(
        &self,
        client_uuid: &str,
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

        if !has_basic {
            let realm_scopes = self
                .list_admin_objects(
                    &format!("{}/client-scopes", self.admin_base_path),
                    "list_realm_client_scopes",
                )
                .await?;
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

        for scope in optional_scopes {
            let scope_id = extract_safe_client_uuid(&scope, "reconcile_login_client_scope")?;
            let path = format!("{optional_base}/{}", percent_encode_component(&scope_id));
            self.delete_admin_object(&path, "delete_login_optional_client_scope")
                .await?;
            changed = true;
        }

        Ok(changed)
    }

    /// Reads the Stream's identity provider, workload client, public PKCE human login client, and
    /// confidential RFC 8693 kernel token-exchange client, refusing ANY of them when it is not
    /// owned by workspace-controller for this exact `(stream, issuer)` pair and expected client
    /// role (prevents hijacking unmanaged objects, prevents `stream-<name>` vs
    /// `stream-<other>-login` / `stream-<other>-kernel` collisions, and isolates installations
    /// sharing a realm during §10.4 Stream moves).
    #[allow(
        clippy::too_many_arguments,
        reason = "the four client names of one Stream and which optional clients are wanted"
    )]
    async fn find_owned_registration(
        &self,
        workload_name: &str,
        login_name: &str,
        kernel_exchange_name: &str,
        apps_name: &str,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
        want_kernel_exchange: bool,
        want_apps: bool,
    ) -> Result<OwnedStreamRegistration, IdentityError> {
        if workload_name == self.controller_client_id
            || login_name == self.controller_client_id
            || kernel_exchange_name == self.controller_client_id
            || apps_name == self.controller_client_id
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
            // As for `-kernel`: a sibling Stream named `<stream>-apps` keeps its own workload client.
            if !want_apps
                && is_controller_owned_sibling_workload(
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
        if let Some(ref obj) = kernel_exchange_client {
            match verify_kernel_exchange_client_ownership(obj, stream, issuer) {
                Ok(()) => {}
                Err(err) => {
                    // When this Stream does NOT require a `-kernel` exchange client (standalone
                    // mode, `usesKernel: false`, or detach cleanup), do not collide with a
                    // controller-managed sibling Stream whose own name happens to be
                    // `<stream>-kernel` (whose workload client carries its own stream/issuer and
                    // no `workspace.client-role`). All unmanaged, tampered, or same-Stream foreign
                    // objects still fail closed.
                    let is_sibling_workload = !want_kernel_exchange
                        && is_controller_owned_sibling_workload(
                            obj,
                            stream,
                            issuer,
                            kernel_exchange_name,
                            &self.client_id_template,
                        );
                    if is_sibling_workload {
                        kernel_exchange_client = None;
                    } else {
                        return Err(err);
                    }
                }
            }
        }
        Ok(OwnedStreamRegistration {
            idp,
            workload_client,
            login_client,
            kernel_exchange_client,
            apps_client,
        })
    }

    /// Read-only probe inspecting all four Keycloak objects belonging to `stream` (`stream-<name>`
    /// IdP, `stream-<name>` workload client, `stream-<name>-login` PKCE login client, and
    /// `stream-<name>-kernel` RFC 8693 kernel token-exchange client) for `issuer`.
    ///
    /// - Returns `Ok(Some(id))` naming the remaining owned registration (`stream-<name>` if the
    ///   IdP or workload client remains, `stream-<name>-login` if only the login client remains,
    ///   or `stream-<name>-kernel` if only the kernel token-exchange client remains).
    /// - Returns `Ok(None)` when all four are absent or belong cleanly to a different
    ///   installation's issuer in a shared realm (`SPEC.md` §10.4).
    /// - Fails closed with [`IdentityError::OwnershipConflict`] if any of the four objects still
    ///   carries *this* installation's `issuer` while its ownership markers drifted/were stripped
    ///   (matching `delete_stream_client_jwks` so Gate never passes a tombstone PR while our
    ///   issuer remains live in Keycloak).
    pub async fn find_remaining_stream_registration(
        &self,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
    ) -> Result<Option<String>, IdentityError> {
        let workload_name = self.stream_client_id(stream);
        let login_name = self.stream_login_client_id(stream);
        let kernel_exchange_name = self.stream_kernel_exchange_client_id(stream);
        let apps_name = self.stream_apps_client_id(stream);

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

        let workload_owned = match self.find_client_by_id(&workload_name).await? {
            Some(obj) => match verify_workload_client_ownership(&obj, stream, issuer) {
                Ok(()) => true,
                Err(err) => {
                    let obj_issuer = obj
                        .get("attributes")
                        .and_then(Value::as_object)
                        .and_then(|a| a.get(ATTR_WORKSPACE_ISSUER))
                        .and_then(Value::as_str);
                    if obj_issuer == Some(issuer.as_str()) {
                        return Err(err);
                    }
                    false
                }
            },
            None => false,
        };

        let login_owned = match self.find_client_by_id(&login_name).await? {
            Some(obj) => {
                match verify_public_client_ownership(&obj, stream, issuer, CLIENT_ROLE_HUMAN_LOGIN)
                {
                    Ok(()) => true,
                    Err(err) => {
                        let obj_issuer = obj
                            .get("attributes")
                            .and_then(Value::as_object)
                            .and_then(|a| a.get(ATTR_WORKSPACE_ISSUER))
                            .and_then(Value::as_str);
                        if obj_issuer == Some(issuer.as_str()) {
                            return Err(err);
                        }
                        false
                    }
                }
            }
            None => false,
        };

        let kernel_exchange_owned = match self.find_client_by_id(&kernel_exchange_name).await? {
            Some(obj) => match verify_kernel_exchange_client_ownership(&obj, stream, issuer) {
                Ok(()) => true,
                Err(err) => {
                    let obj_issuer = obj
                        .get("attributes")
                        .and_then(Value::as_object)
                        .and_then(|a| a.get(ATTR_WORKSPACE_ISSUER))
                        .and_then(Value::as_str);
                    if obj_issuer == Some(issuer.as_str()) {
                        return Err(err);
                    }
                    false
                }
            },
            None => false,
        };

        let apps_owned = match self.find_client_by_id(&apps_name).await? {
            Some(obj) => {
                match verify_public_client_ownership(&obj, stream, issuer, CLIENT_ROLE_APP_LOGIN) {
                    Ok(()) => true,
                    Err(err) => {
                        let obj_issuer = obj
                            .get("attributes")
                            .and_then(Value::as_object)
                            .and_then(|a| a.get(ATTR_WORKSPACE_ISSUER))
                            .and_then(Value::as_str);
                        if obj_issuer == Some(issuer.as_str()) {
                            return Err(err);
                        }
                        false
                    }
                }
            }
            None => false,
        };

        if idp_owned || workload_owned {
            Ok(Some(workload_name))
        } else if login_owned {
            Ok(Some(login_name))
        } else if kernel_exchange_owned {
            Ok(Some(kernel_exchange_name))
        } else if apps_owned {
            Ok(Some(apps_name))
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
}

impl IdentityAdapter for KeycloakIdentityAdapter {
    async fn upsert_stream_client_jwks(
        &self,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
        jwks: &PublicJwks,
        uses_kernel: bool,
        applications: bool,
    ) -> Result<UpsertOutcome, IdentityError> {
        // One base name per Stream: the workload client id is also the alias of its identity
        // provider, `<workload>-login` is its paired public PKCE human login client, and
        // `<workload>-kernel` is its conditional RFC 8693 human token-exchange client (`W5`).
        let workload_name = self.stream_client_id(stream);
        let login_name = self.stream_login_client_id(stream);
        let kernel_exchange_name = self.stream_kernel_exchange_client_id(stream);
        let apps_name = self.stream_apps_client_id(stream);
        let desired_kernel_audience = uses_kernel
            .then_some(())
            .and(self.kernel_audience.as_deref());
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
            Some((vec![redirect], post_logout_uri))
        } else {
            None
        };
        // Defense in depth: re-serialize canonical validated public JWKS.
        let canonical_jwks = jwks.to_canonical_json()?;
        let reg = self
            .find_owned_registration(
                &workload_name,
                &login_name,
                &kernel_exchange_name,
                &apps_name,
                stream,
                issuer,
                desired_kernel_audience.is_some(),
                desired_apps_uris.is_some(),
            )
            .await?;

        // shortcut: the Keycloak Admin REST API exposes no optimistic-concurrency ETag, and an
        // upsert across IdP + workload client + login client + kernel exchange client/mappers can
        // outlast `serve.rs` `WORKER_STEPDOWN_TIMEOUT` (2 s), so a step-down can abort it between
        // writes. Each write is idempotent and the next pass re-reads all objects, so an aborted
        // upsert or delete is resumed and two leaders writing at once converge to the same state;
        // replace with ETags if Keycloak offers them.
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

        let desired_mappers = desired_login_protocol_mappers(stream, &self.group_claim);
        let login_outcome = self
            .upsert_public_client(
                reg.login_client,
                &login_name,
                &self.login_redirect_uris,
                None,
                CLIENT_ROLE_HUMAN_LOGIN,
                &desired_mappers,
                stream,
                issuer,
            )
            .await?;

        let apps_outcome = match (desired_apps_uris, reg.apps_client) {
            (Some((redirect_uris, post_logout_uri)), existing) => {
                let desired_app_mappers = desired_app_protocol_mappers(
                    &self.group_claim,
                    desired_kernel_audience.map(|_| kernel_exchange_name.as_str()),
                );
                self.upsert_public_client(
                    existing,
                    &apps_name,
                    &redirect_uris,
                    Some(&post_logout_uri),
                    CLIENT_ROLE_APP_LOGIN,
                    &desired_app_mappers,
                    stream,
                    issuer,
                )
                .await?
            }
            (None, Some(obj)) => {
                // `applications` became empty: remove the owned application login client only.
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

        let kernel_exchange_outcome = match (desired_kernel_audience, reg.kernel_exchange_client) {
            (Some(kernel_aud), None) => {
                let desired_ke_mappers = desired_kernel_exchange_protocol_mappers(kernel_aud);
                let mut obj = Map::new();
                apply_managed_kernel_exchange_client_fields(
                    &mut obj,
                    &kernel_exchange_name,
                    &workload_name,
                    &self.kernel_exchange_subject,
                    stream,
                    issuer,
                );
                obj.insert(
                    "defaultClientScopes".to_owned(),
                    Value::Array(vec![Value::String(LOGIN_DEFAULT_CLIENT_SCOPE.to_owned())]),
                );
                obj.insert("optionalClientScopes".to_owned(), Value::Array(Vec::new()));
                obj.insert(
                    "protocolMappers".to_owned(),
                    Value::Array(
                        desired_ke_mappers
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
            (Some(kernel_aud), Some(mut obj)) => {
                let desired_ke_mappers = desired_kernel_exchange_protocol_mappers(kernel_aud);
                let fields_match = kernel_exchange_client_matches_desired(
                    &obj,
                    &kernel_exchange_name,
                    &workload_name,
                    &self.kernel_exchange_subject,
                    stream,
                    issuer,
                );
                let scopes_match_from_list = login_client_scopes_match_desired(&obj);
                let mappers_match = if let Some(arr) =
                    obj.get("protocolMappers").and_then(Value::as_array)
                {
                    protocol_mappers_match_desired(arr, &desired_ke_mappers)
                } else {
                    let internal_id =
                        extract_safe_client_uuid(&obj, "list_kernel_exchange_protocol_mappers")?;
                    let fetched = self.list_client_protocol_mappers(&internal_id).await?;
                    let fetched_values: Vec<Value> =
                        fetched.into_iter().map(Value::Object).collect();
                    protocol_mappers_match_desired(&fetched_values, &desired_ke_mappers)
                };

                if fields_match && mappers_match && scopes_match_from_list == Some(true) {
                    UpsertOutcome::Unchanged
                } else {
                    let internal_id =
                        extract_safe_client_uuid(&obj, "update_kernel_exchange_client")?;
                    let mut mutated = false;
                    if !fields_match {
                        apply_managed_kernel_exchange_client_fields(
                            &mut obj,
                            &kernel_exchange_name,
                            &workload_name,
                            &self.kernel_exchange_subject,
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
                            "update_kernel_exchange_client",
                        )
                        .await?;
                        mutated = true;
                    }
                    if !mappers_match {
                        self.reconcile_login_protocol_mappers(&internal_id, &desired_ke_mappers)
                            .await?;
                        mutated = true;
                    }
                    if scopes_match_from_list != Some(true)
                        && self.reconcile_login_client_scopes(&internal_id).await?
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
            (None, Some(obj)) => {
                // Stream switched `usesKernel: true -> false` (or installation dropped `core`):
                // cleanly remove the owned token-exchange client while preserving `stream-<name>`
                // and `stream-<name>-login`.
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

        let outcomes = [
            idp_outcome,
            workload_outcome,
            login_outcome,
            kernel_exchange_outcome,
            apps_outcome,
        ];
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
        let reg = self
            .find_owned_registration(
                &workload_name,
                &login_name,
                &kernel_exchange_name,
                &apps_name,
                stream,
                issuer,
                false,
                false,
            )
            .await?;
        if reg.idp.is_none()
            && reg.workload_client.is_none()
            && reg.login_client.is_none()
            && reg.kernel_exchange_client.is_none()
            && reg.apps_client.is_none()
        {
            return Ok(DeleteOutcome::NotFound);
        }
        // Clients first: without them neither workload assertions, human logins, nor kernel token
        // exchanges are accepted.
        if let Some(obj) = reg.workload_client {
            let internal_id = extract_safe_client_uuid(&obj, "delete_client")?;
            let path = format!(
                "{}/clients/{}",
                self.admin_base_path,
                percent_encode_component(&internal_id),
            );
            self.delete_admin_object(&path, "delete_client").await?;
        }
        if let Some(obj) = reg.login_client {
            let internal_id = extract_safe_client_uuid(&obj, "delete_login_client")?;
            let path = format!(
                "{}/clients/{}",
                self.admin_base_path,
                percent_encode_component(&internal_id),
            );
            self.delete_admin_object(&path, "delete_login_client")
                .await?;
        }
        if let Some(obj) = reg.kernel_exchange_client {
            let internal_id = extract_safe_client_uuid(&obj, "delete_kernel_exchange_client")?;
            let path = format!(
                "{}/clients/{}",
                self.admin_base_path,
                percent_encode_component(&internal_id),
            );
            self.delete_admin_object(&path, "delete_kernel_exchange_client")
                .await?;
        }
        if let Some(obj) = reg.apps_client {
            let internal_id = extract_safe_client_uuid(&obj, "delete_apps_client")?;
            let path = format!(
                "{}/clients/{}",
                self.admin_base_path,
                percent_encode_component(&internal_id),
            );
            self.delete_admin_object(&path, "delete_apps_client")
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
    name: &'static str,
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
        obj.insert("name".to_owned(), Value::String(self.name.to_owned()));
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
            name: MAPPER_STREAM_AUDIENCE,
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
            name: MAPPER_STREAM_GROUPS,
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
            name: MAPPER_STREAM_HUMAN,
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
/// login proxy's `--allowed-group`, `human: true`, and — only while `stream-<name>-kernel` is
/// reconciled — `aud: stream-<name>-kernel` on the access token so that client may exchange it.
/// Never `aud: stream-<name>` nor `<core.kernelAudience>` (`D19`).
fn desired_app_protocol_mappers(
    group_claim: &str,
    kernel_exchange_client: Option<&str>,
) -> Vec<DesiredProtocolMapper> {
    let mut mappers = vec![
        DesiredProtocolMapper {
            name: MAPPER_APP_GROUPS,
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
            name: MAPPER_APP_HUMAN,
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
    ];
    if let Some(kernel_client) = kernel_exchange_client {
        mappers.push(DesiredProtocolMapper {
            name: MAPPER_APP_KERNEL_EXCHANGE_AUDIENCE,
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
    mappers
}

/// Top-level fields and `attributes` of a Stream's confidential RFC 8693 human token-exchange
/// client representation (`stream-<name>-kernel`, `SPEC.md` §§5.7, 7.1, `D19`, `W5`).
type KernelExchangeClientFields = ([(&'static str, Value); 12], [(&'static str, String); 9]);

/// Desired top-level fields and `attributes` of a Stream's confidential RFC 8693 human
/// token-exchange client (`stream-<name>-kernel`, `SPEC.md` §§5.7, 7.1, `D19`, `W5`).
fn desired_kernel_exchange_client_fields(
    kernel_client_id: &str,
    idp_alias: &str,
    subject: &str,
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
            (
                ATTR_WORKSPACE_CLIENT_ROLE,
                CLIENT_ROLE_KERNEL_EXCHANGE.to_owned(),
            ),
        ],
    )
}

/// Desired three protocol mappers for `stream-<name>-kernel` (`D19`, `W5`, `SPEC.md` §§5.7, 7.1):
/// 1. `kernel-audience`: maps `aud: <core.kernelAudience>` onto exchanged access tokens (never
///    `stream-<name>`, and never `included.client.audience`).
/// 2. `kernel-roles`: maps full group paths into `roles` on exchanged access tokens (matching
///    `nexus_v2` `edge.rs`).
/// 3. `kernel-human`: emits JSON boolean `human: true` on exchanged access tokens (matching
///    `nexus_v2` `edge.rs`).
fn desired_kernel_exchange_protocol_mappers(kernel_audience: &str) -> [DesiredProtocolMapper; 3] {
    [
        DesiredProtocolMapper {
            name: MAPPER_KERNEL_AUDIENCE,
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
            name: MAPPER_KERNEL_ROLES,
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
            name: MAPPER_KERNEL_HUMAN,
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

fn apply_managed_kernel_exchange_client_fields(
    obj: &mut Map<String, Value>,
    kernel_client_id: &str,
    idp_alias: &str,
    subject: &str,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) {
    // Keycloak returns a generated `secret` on every confidential client and refuses it while the
    // authenticator is `federated-jwt` (U5); never send it back (SPEC.md §5.7, W5, W16).
    obj.remove("secret");
    let (fields, attributes) =
        desired_kernel_exchange_client_fields(kernel_client_id, idp_alias, subject, stream, issuer);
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

#[allow(
    clippy::too_many_arguments,
    reason = "applies full managed public client representation for -login and -apps"
)]
fn apply_managed_login_client_fields(
    obj: &mut Map<String, Value>,
    login_client_id: &str,
    redirect_uris: &[String],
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

/// Returns `true` iff `obj` is a controller-owned workload client belonging to a different sibling
/// Stream (e.g., Stream `alpha-kernel`'s own workload client `stream-alpha-kernel` inspected while
/// Stream `alpha` has `usesKernel: false` or is detaching).
fn is_controller_owned_sibling_workload(
    obj: &Map<String, Value>,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
    kernel_exchange_name: &str,
    template: &StreamClientIdTemplate,
) -> bool {
    let Some(attrs) = obj.get("attributes").and_then(Value::as_object) else {
        return false;
    };
    let get = |key: &str| attrs.get(key).and_then(Value::as_str);
    get(ATTR_WORKSPACE_MANAGED_BY) == Some(WORKSPACE_CONTROLLER_OWNER)
        && get(ATTR_WORKSPACE_STREAM).is_some_and(|s| {
            s != stream.as_str()
                && StreamName::parse(s)
                    .is_ok_and(|sib| template.render(&sib) == kernel_exchange_name)
        })
        && get(ATTR_WORKSPACE_ISSUER).is_some_and(|i| i != issuer.as_str())
        && get(ATTR_WORKSPACE_CLIENT_ROLE).is_none_or(str::is_empty)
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
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> bool {
    let (fields, attributes) =
        desired_kernel_exchange_client_fields(kernel_client_id, idp_alias, subject, stream, issuer);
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

fn client_urls_empty(obj: &Map<String, Value>) -> bool {
    EMPTY_CLIENT_URL_FIELDS
        .iter()
        .all(|key| match obj.get(*key) {
            None | Some(Value::Null) => true,
            Some(Value::String(v)) => v.is_empty(),
            Some(_) => false,
        })
}

/// Checks `defaultClientScopes` and `optionalClientScopes` when present on a client listing
/// response; returns `None` if either array is omitted so the caller checks via sub-resources.
fn login_client_scopes_match_desired(obj: &Map<String, Value>) -> Option<bool> {
    let default_arr = obj.get("defaultClientScopes")?.as_array()?;
    let optional_arr = obj.get("optionalClientScopes")?.as_array()?;
    let default_ok = default_arr.len() == 1
        && default_arr.first().and_then(Value::as_str) == Some(LOGIN_DEFAULT_CLIENT_SCOPE);
    let optional_ok = optional_arr.is_empty();
    Some(default_ok && optional_ok)
}

#[allow(
    clippy::too_many_arguments,
    reason = "compares full managed public client representation for -login and -apps"
)]
fn login_client_matches_desired(
    obj: &Map<String, Value>,
    login_client_id: &str,
    desired_redirect_uris: &[String],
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
    if !forbidden_grants_disabled(attrs) || !client_urls_empty(obj) {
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
    if actual.get("name").and_then(Value::as_str) != Some(desired.name)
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
    // (reject both non-empty strings and unexpected non-string JSON types) on either login or
    // kernel exchange audience mappers.
    if desired.name == MAPPER_STREAM_AUDIENCE || desired.name == MAPPER_KERNEL_AUDIENCE {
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
        let Some(expected) = desired.iter().find(|d| d.name == name) else {
            return false;
        };
        if !matched.insert(expected.name) || !single_protocol_mapper_matches(obj, expected) {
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
    if id.is_empty()
        || id.len() > 128
        || id == "."
        || id == ".."
        || id.contains('/')
        || id.contains('\\')
        || id.contains('?')
        || id.contains('#')
        || id
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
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
    fn percent_encodes_rfc7523_assertion_type_properly() {
        assert_eq!(
            percent_encode_component(RFC7523_JWT_BEARER_ASSERTION_TYPE),
            "urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"
        );
    }
}
