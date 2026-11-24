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
use std::fs::File;
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Map, Value};
use workspace_model::domain::StreamName;
use workspace_model::error::Redacted;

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

    /// Synchronously validates every configuration field (client ID, timeouts, SA token path,
    /// HTTPS endpoints, and optional PEM CA bundle) without requiring an active Tokio runtime.
    pub fn validate(&self) -> Result<(), IdentityError> {
        validate_client_id(&self.controller_client_id, "controllerClientId")?;
        validate_workload_subject(&self.workload_subject)?;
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
    request_timeout: Duration,
    token_refresh_margin: Duration,
    token_cache: Mutex<Option<CachedAdminToken>>,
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
            request_timeout: config.request_timeout,
            token_refresh_margin: config.token_refresh_margin,
            token_cache: Mutex::new(None),
        })
    }

    /// Renders the Keycloak `clientId` bound exclusively to `stream`.
    #[must_use]
    pub fn stream_client_id(&self, stream: &StreamName) -> String {
        self.client_id_template.render(stream)
    }

    /// Clears the in-memory short-lived admin bearer token cache.
    pub fn invalidate_cached_token(&self) {
        if let Ok(mut guard) = self.token_cache.lock() {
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
                self.invalidate_cached_token();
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

    /// Reads the Stream's identity provider and client, refusing either one when it is not owned
    /// by workspace-controller for this exact `(stream, issuer)` pair (prevents hijacking
    /// unmanaged objects and isolates installations sharing a realm during §10.4 Stream moves).
    async fn find_owned_registration(
        &self,
        name: &str,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
    ) -> Result<(Option<Map<String, Value>>, Option<Map<String, Value>>), IdentityError> {
        if name == self.controller_client_id {
            return Err(IdentityError::OwnershipConflict {
                stream: stream.as_str().to_owned(),
            });
        }
        let idp = self.find_idp(name).await?;
        let client = self.find_client_by_id(name).await?;
        if let Some(ref obj) = idp {
            verify_idp_ownership(obj, stream, issuer)?;
        }
        if let Some(ref obj) = client {
            verify_client_ownership(obj, stream, issuer)?;
        }
        Ok((idp, client))
    }
}

impl IdentityAdapter for KeycloakIdentityAdapter {
    async fn upsert_stream_client_jwks(
        &self,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
        jwks: &PublicJwks,
    ) -> Result<UpsertOutcome, IdentityError> {
        // One name per Stream: the client id is also the alias of its identity provider.
        let name = self.stream_client_id(stream);
        // Defense in depth: re-serialize canonical validated public JWKS.
        let canonical_jwks = jwks.to_canonical_json()?;
        let (idp, client) = self.find_owned_registration(&name, stream, issuer).await?;

        // shortcut: the Keycloak Admin REST API exposes no optimistic-concurrency ETag, and an
        // upsert of up to five requests outlasts `serve.rs` `WORKER_STEPDOWN_TIMEOUT` (2 s), so a
        // step-down can abort it between writes. Each write is idempotent and the next pass
        // re-reads both objects, so an aborted upsert or delete is resumed and two leaders
        // writing at once converge to the same objects; replace with ETags if Keycloak offers them.
        let idp_outcome = match idp {
            None => {
                let mut obj = Map::new();
                apply_managed_idp_fields(&mut obj, &name, stream, issuer, &canonical_jwks);
                let path = format!("{}/identity-provider/instances", self.admin_base_path);
                self.write_admin_object(http::Method::POST, &path, obj, "create_idp")
                    .await?;
                UpsertOutcome::Created
            }
            Some(obj) if idp_matches_desired(&obj, &name, stream, issuer, jwks) => {
                UpsertOutcome::Unchanged
            }
            Some(mut obj) => {
                apply_managed_idp_fields(&mut obj, &name, stream, issuer, &canonical_jwks);
                self.write_admin_object(
                    http::Method::PUT,
                    &self.idp_path(&name),
                    obj,
                    "update_idp",
                )
                .await?;
                UpsertOutcome::Updated
            }
        };

        let client_outcome = match client {
            None => {
                let mut obj = Map::new();
                apply_managed_client_fields(
                    &mut obj,
                    &name,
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
                if client_matches_desired(&obj, &name, &self.workload_subject, stream, issuer) =>
            {
                UpsertOutcome::Unchanged
            }
            Some(mut obj) => {
                let internal_id = extract_safe_client_uuid(&obj, "update_client")?;
                apply_managed_client_fields(
                    &mut obj,
                    &name,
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

        Ok(match (idp_outcome, client_outcome) {
            (UpsertOutcome::Created, _) | (_, UpsertOutcome::Created) => UpsertOutcome::Created,
            (UpsertOutcome::Updated, _) | (_, UpsertOutcome::Updated) => UpsertOutcome::Updated,
            _ => UpsertOutcome::Unchanged,
        })
    }

    async fn delete_stream_client_jwks(
        &self,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
    ) -> Result<DeleteOutcome, IdentityError> {
        let name = self.stream_client_id(stream);
        let (idp, client) = self.find_owned_registration(&name, stream, issuer).await?;
        if idp.is_none() && client.is_none() {
            return Ok(DeleteOutcome::NotFound);
        }
        // The client first: without it no assertion of the Stream is accepted.
        if let Some(obj) = client {
            let internal_id = extract_safe_client_uuid(&obj, "delete_client")?;
            let path = format!(
                "{}/clients/{}",
                self.admin_base_path,
                percent_encode_component(&internal_id),
            );
            self.delete_admin_object(&path, "delete_client").await?;
        }
        if idp.is_some() {
            self.delete_admin_object(&self.idp_path(&name), "delete_idp")
                .await?;
        }
        Ok(DeleteOutcome::Deleted)
    }

    async fn has_stream_client_jwks(
        &self,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
    ) -> Result<bool, IdentityError> {
        let name = self.stream_client_id(stream);
        let idp_owned = self
            .find_idp(&name)
            .await?
            .is_some_and(|obj| verify_idp_ownership(&obj, stream, issuer).is_ok());
        let client_owned = self
            .find_client_by_id(&name)
            .await?
            .is_some_and(|obj| verify_client_ownership(&obj, stream, issuer).is_ok());
        Ok(idp_owned || client_owned)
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
    let mut attrs = match obj.remove("attributes") {
        Some(Value::Object(existing)) => existing,
        _ => Map::new(),
    };
    for (key, value) in attributes {
        attrs.insert(key.to_owned(), Value::String(value));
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

fn verify_client_ownership(
    obj: &Map<String, Value>,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> Result<(), IdentityError> {
    let attrs = obj.get("attributes").and_then(Value::as_object);
    verify_markers(attrs, ATTR_WORKSPACE_ISSUER, stream, issuer)
}

fn verify_idp_ownership(
    obj: &Map<String, Value>,
    stream: &StreamName,
    issuer: &StreamSaIssuer,
) -> Result<(), IdentityError> {
    let config = obj.get("config").and_then(Value::as_object);
    verify_markers(config, "issuer", stream, issuer)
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

/// Extracts DER-encoded X.509 certificates from a PEM bundle.
///
/// Kept local because `kube::config::certs` is `pub(crate)` in `kube-client 5.1.0` and we avoid
/// adding a new PEM crate solely for optional custom CA bundles.
fn parse_pem_certificates(pem_bytes: &[u8]) -> Result<Vec<Vec<u8>>, IdentityError> {
    let pem_text = core::str::from_utf8(pem_bytes).map_err(|_| IdentityError::InvalidConfig {
        field: "caCertPem",
        reason: "CA certificate bundle must be valid UTF-8 PEM",
    })?;

    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut certs = Vec::new();
    let mut rest = pem_text;
    while let Some(start_idx) = rest.find(BEGIN) {
        let after_begin = &rest[start_idx + BEGIN.len()..];
        let Some(end_idx) = after_begin.find(END) else {
            return Err(IdentityError::InvalidConfig {
                field: "caCertPem",
                reason: "unterminated PEM certificate block",
            });
        };
        let b64_block = &after_begin[..end_idx];
        let der = decode_standard_base64_ignoring_ws(b64_block)?;
        if der.is_empty() {
            return Err(IdentityError::InvalidConfig {
                field: "caCertPem",
                reason: "empty PEM certificate block",
            });
        }
        certs.push(der);
        rest = &after_begin[end_idx + END.len()..];
    }

    if certs.is_empty() {
        return Err(IdentityError::InvalidConfig {
            field: "caCertPem",
            reason: "CA PEM bundle contains zero CERTIFICATE blocks",
        });
    }
    Ok(certs)
}

fn decode_standard_base64_ignoring_ws(input: &str) -> Result<Vec<u8>, IdentityError> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return Err(IdentityError::InvalidConfig {
            field: "caCertPem",
            reason: "invalid base64 length inside PEM certificate",
        });
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (idx, chunk) in clean.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(IdentityError::InvalidConfig {
                    field: "caCertPem",
                    reason: "invalid base64 padding inside PEM certificate",
                });
            }
            break;
        }
        let c = b64_val(chunk[2])?;
        out.push((b << 4) | (c >> 2));

        if chunk[3] == b'=' {
            if !is_last {
                return Err(IdentityError::InvalidConfig {
                    field: "caCertPem",
                    reason: "invalid base64 padding inside PEM certificate",
                });
            }
            break;
        }
        let d = b64_val(chunk[3])?;
        out.push((c << 6) | d);
    }
    Ok(out)
}

fn b64_val(byte: u8) -> Result<u8, IdentityError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(IdentityError::InvalidConfig {
            field: "caCertPem",
            reason: "invalid base64 character inside PEM certificate",
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workload_subject_is_configurable_but_never_in_kube_system() {
        let mut cfg = KeycloakAdapterConfig::from_installation(
            "https://id.example.org/admin/realms/demo",
            "https://id.example.org/realms/demo",
            "workspace-controller",
        );
        assert_eq!(cfg.workload_subject, STREAM_WORKLOAD_SUBJECT);
        cfg.workload_subject = "system:serviceaccount:lager:lager-api".to_owned();
        assert!(cfg.validate().is_ok());
        cfg.workload_subject = "system:serviceaccount:kube-system:coredns".to_owned();
        assert!(cfg.validate().is_err());
        assert!(KeycloakIdentityAdapter::new(cfg).is_err());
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
        // Synthetic DER bytes [0x30, 0x03, 0x01, 0x01, 0xff] base64 = "MAMBAf8="
        let pem = b"-----BEGIN CERTIFICATE-----\nMAMBAf8=\n-----END CERTIFICATE-----\n";
        let ders = parse_pem_certificates(pem).unwrap();
        assert_eq!(ders, vec![vec![0x30, 0x03, 0x01, 0x01, 0xff]]);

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
    }

    #[test]
    fn percent_encodes_rfc7523_assertion_type_properly() {
        assert_eq!(
            percent_encode_component(RFC7523_JWT_BEARER_ASSERTION_TYPE),
            "urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"
        );
    }
}
