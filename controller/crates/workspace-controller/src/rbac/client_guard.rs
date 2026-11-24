//! Virtual-cluster RBAC write-scope guard and strict-YAML kubeconfig client factory (`SPEC.md`
//! §§4.4, 5.7; `W8`, `W15`, `W31`, `U6`).
//!
//! Feature: WS7
//!
//! Enforces `W8` both structurally and at runtime: inside any virtual cluster, the controller may
//! read and write ONLY `ClusterRole/workspace-members` and `ClusterRoleBinding/workspace-members`.
//! Any attempt to create, patch, update, or delete any other object kind or object name fails
//! closed with [`RbacError::VirtualWriteScopeViolation`].
//!
//! Exported `vc-<name>-access` kubeconfigs are parsed via
//! `workspace_model::strict_yaml::parse_strict_yaml` (`D20`), rejecting file-path credential
//! references, external exec/auth plugins, insecure TLS (`insecure-skip-tls-verify: true`), and
//! unexpected server URLs, while redacting all certificate, private-key, and bearer-token material
//! from `Debug`, `Display`, and logs.

use core::fmt;
use core::future::Future;
use std::collections::BTreeMap;
use std::time::Duration;

use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding};
use kube::Api;
use kube::api::{Patch, PatchParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use serde_json::{Map, Value, json};
use workspace_model::domain::StreamName;
use workspace_model::error::{ErrorClass, Redacted};
use workspace_model::strict_yaml::parse_strict_yaml;

/// Sole RBAC object name the controller may read or write inside any virtual cluster (`W8`, `W15`).
pub const WORKSPACE_MEMBERS_OBJECT_NAME: &str = "workspace-members";

/// Kubernetes RBAC API group for `ClusterRole`, `ClusterRoleBinding`, and `Group` subjects.
pub const RBAC_API_GROUP: &str = "rbac.authorization.k8s.io";

/// Kubernetes `ClusterRole` kind identifier.
pub const CLUSTER_ROLE_KIND: &str = "ClusterRole";

/// Kubernetes `ClusterRoleBinding` kind identifier.
pub const CLUSTER_ROLE_BINDING_KIND: &str = "ClusterRoleBinding";

/// Kubernetes `Group` RBAC subject kind identifier.
pub const GROUP_SUBJECT_KIND: &str = "Group";

/// Server-Side Apply field manager and ownership label value (`W6`).
pub const VIRTUAL_RBAC_FIELD_MANAGER: &str = "workspace-controller";

/// Key holding the exported kubeconfig YAML inside `vc-<name>-access` (`SPEC.md` §4.4, U6).
pub const KUBECONFIG_SECRET_KEY: &str = "config";

/// Maximum permitted kubeconfig YAML byte size in `vc-<name>-access` (1 MiB DoS bound *(Vorschlag)*).
const MAX_KUBECONFIG_BYTES: usize = 1024 * 1024;

/// Bounded per-request HTTP timeouts for virtual-cluster API calls *(Vorschlag)*.
const VIRTUAL_CLIENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const VIRTUAL_CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(15);
const VIRTUAL_CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(15);

/// Policy controlling which API server URL is accepted in an exported virtual kubeconfig (`W31`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ServerUrlPolicy {
    /// Production policy (`SPEC.md` §§4.4, 7.3): accepts ONLY the Stream's fixed in-cluster
    /// virtual API server URL `https://vc-<name>.stream-<name>.svc:443` (or `:443` omitted).
    #[default]
    InClusterStream,
    /// Exact HTTPS URL match for sandbox/live-cluster tests connecting to a real vCluster over an
    /// explicit HTTPS endpoint while still enforcing strict TLS CA verification.
    ExactHttps(String),
}

impl ServerUrlPolicy {
    /// Returns the fixed in-cluster virtual API server URL for `stream`.
    #[must_use]
    pub fn in_cluster_url(stream: &StreamName) -> String {
        format!(
            "https://vc-{}.stream-{}.svc:443",
            stream.as_str(),
            stream.as_str()
        )
    }

    fn validate_url(&self, stream: &StreamName, raw_server: &str) -> Result<String, RbacError> {
        let trimmed = raw_server.trim().trim_end_matches('/');
        match self {
            Self::InClusterStream => {
                let canonical = Self::in_cluster_url(stream);
                let default_port = format!(
                    "https://vc-{}.stream-{}.svc",
                    stream.as_str(),
                    stream.as_str()
                );
                if trimmed == canonical || trimmed == default_port {
                    Ok(canonical)
                } else {
                    Err(RbacError::ServerUrlMismatch {
                        stream: stream.as_str().to_owned(),
                    })
                }
            }
            Self::ExactHttps(expected) => {
                let expected_trimmed = expected.trim().trim_end_matches('/');
                if !expected_trimmed.starts_with("https://") {
                    return Err(RbacError::InvalidConfig {
                        field: "serverUrlPolicy",
                        reason: "exact virtual API server URL must use https://",
                    });
                }
                if trimmed == expected_trimmed {
                    Ok(expected_trimmed.to_owned())
                } else {
                    Err(RbacError::ServerUrlMismatch {
                        stream: stream.as_str().to_owned(),
                    })
                }
            }
        }
    }
}

/// Client authentication credentials extracted from `vc-<name>-access`.
///
/// All sensitive material is wrapped in [`Redacted`] and never exposed by [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub enum VirtualClusterAuth {
    /// Mutual TLS client certificate and private key (canonical single-line standard base64).
    ClientCert {
        cert_data: Redacted<String>,
        key_data: Redacted<String>,
    },
    /// Bearer token paired with strictly verified CA certificate data.
    BearerToken { token: Redacted<String> },
}

impl fmt::Debug for VirtualClusterAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientCert { .. } => f
                .debug_struct("ClientCert")
                .field("cert_data", &"[REDACTED]")
                .field("key_data", &"[REDACTED]")
                .finish(),
            Self::BearerToken { .. } => f
                .debug_struct("BearerToken")
                .field("token", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Validated virtual-cluster connection credentials ready to construct a TLS-verified client.
///
/// TLS verification is strictly enabled (`insecure-skip-tls-verify: false`); `ca_data` and `auth`
/// are redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct VirtualClusterCredentials {
    pub stream: StreamName,
    pub server: String,
    pub ca_data: Redacted<String>,
    pub auth: VirtualClusterAuth,
}

impl fmt::Debug for VirtualClusterCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualClusterCredentials")
            .field("stream", &self.stream)
            .field("server", &self.server)
            .field("ca_data", &"[REDACTED]")
            .field("auth", &self.auth)
            .finish()
    }
}

/// Typed error for virtual-cluster RBAC reconciliation and `W8` write-scope enforcement.
///
/// Every variant omits raw kubeconfig text, certificates, keys, tokens, and untrusted URLs so
/// credential material can never enter structured logs or error reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RbacError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    InvalidKubeconfig {
        stream: String,
        reason: &'static str,
    },
    ServerUrlMismatch {
        stream: String,
    },
    InsecureTlsForbidden {
        stream: String,
    },
    /// `W8` fail-closed rejection whenever code attempts to access or write any virtual-cluster
    /// object other than `ClusterRole/workspace-members` or `ClusterRoleBinding/workspace-members`.
    VirtualWriteScopeViolation {
        kind: String,
        name: String,
    },
    /// `SPEC.md` §5.7 fail-closed rejection when an existing `ClusterRoleBinding/workspace-members`
    /// points its immutable `roleRef` at a target other than `ClusterRole/workspace-members`.
    ImmutableRoleRefDrift {
        stream: String,
        expected: String,
        found: String,
    },
    VirtualClientInitFailed {
        stream: String,
        reason: &'static str,
    },
    StoreConflict {
        operation: &'static str,
    },
    StoreRejected {
        operation: &'static str,
        status_code: u16,
        reason: String,
    },
    StoreUnavailable {
        operation: &'static str,
        status_code: Option<u16>,
    },
}

impl RbacError {
    /// Stable machine-readable error code for structured logs.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "rbac-config-invalid",
            Self::InvalidKubeconfig { .. } => "rbac-kubeconfig-invalid",
            Self::ServerUrlMismatch { .. } => "rbac-server-url-mismatch",
            Self::InsecureTlsForbidden { .. } => "rbac-insecure-tls-forbidden",
            Self::VirtualWriteScopeViolation { .. } => "rbac-virtual-write-scope-violation",
            Self::ImmutableRoleRefDrift { .. } => "rbac-immutable-roleref-drift",
            Self::VirtualClientInitFailed { .. } => "rbac-virtual-client-init-failed",
            Self::StoreConflict { .. } => "rbac-store-conflict",
            Self::StoreRejected { .. } => "rbac-store-rejected",
            Self::StoreUnavailable { .. } => "rbac-store-unavailable",
        }
    }

    /// Classifies non-retryable violations (`Invalid`) vs transient failures (`Unavailable`).
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfig { .. }
            | Self::InvalidKubeconfig { .. }
            | Self::ServerUrlMismatch { .. }
            | Self::InsecureTlsForbidden { .. }
            | Self::VirtualWriteScopeViolation { .. }
            | Self::ImmutableRoleRefDrift { .. }
            | Self::StoreRejected { .. } => ErrorClass::Invalid,
            Self::VirtualClientInitFailed { .. }
            | Self::StoreConflict { .. }
            | Self::StoreUnavailable { .. } => ErrorClass::Unavailable,
        }
    }

    /// Returns `true` when the error represents a forbidden scope or authorization rejection.
    #[must_use]
    pub const fn is_forbidden(&self) -> bool {
        matches!(
            self,
            Self::VirtualWriteScopeViolation { .. }
                | Self::StoreRejected {
                    status_code: 403,
                    ..
                }
        )
    }
}

impl fmt::Display for RbacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid virtual RBAC configuration `{field}`: {reason}")
            }
            Self::InvalidKubeconfig { stream, reason } => {
                write!(
                    f,
                    "invalid exported virtual kubeconfig for stream `{stream}`: {reason}"
                )
            }
            Self::ServerUrlMismatch { stream } => write!(
                f,
                "exported kubeconfig server URL for stream `{stream}` does not match expected virtual API server URL"
            ),
            Self::InsecureTlsForbidden { stream } => write!(
                f,
                "exported kubeconfig for stream `{stream}` requests insecure TLS verification, which is forbidden"
            ),
            Self::VirtualWriteScopeViolation { kind, name } => write!(
                f,
                "W8 scope guard refused virtual-cluster operation on `{kind}/{name}`; only `{CLUSTER_ROLE_KIND}/{WORKSPACE_MEMBERS_OBJECT_NAME}` and `{CLUSTER_ROLE_BINDING_KIND}/{WORKSPACE_MEMBERS_OBJECT_NAME}` are permitted"
            ),
            Self::ImmutableRoleRefDrift {
                stream,
                expected,
                found,
            } => write!(
                f,
                "existing ClusterRoleBinding/{WORKSPACE_MEMBERS_OBJECT_NAME} in stream `{stream}` has immutable roleRef `{found}` instead of `{expected}`"
            ),
            Self::VirtualClientInitFailed { stream, reason } => write!(
                f,
                "failed to initialize TLS-verified virtual-cluster client for stream `{stream}`: {reason}"
            ),
            Self::StoreConflict { operation } => {
                write!(f, "Kubernetes RBAC store conflict during `{operation}`")
            }
            Self::StoreRejected {
                operation,
                status_code,
                reason,
            } => write!(
                f,
                "Kubernetes RBAC store operation `{operation}` rejected ({status_code} {reason})"
            ),
            Self::StoreUnavailable {
                operation,
                status_code: Some(code),
            } => write!(
                f,
                "Kubernetes RBAC store operation `{operation}` unavailable (HTTP {code})"
            ),
            Self::StoreUnavailable {
                operation,
                status_code: None,
            } => write!(
                f,
                "Kubernetes RBAC store operation `{operation}` unavailable"
            ),
        }
    }
}

impl core::error::Error for RbacError {}

/// Validates that `(kind, name)` lies strictly within the `W8` virtual-cluster scope:
/// `ClusterRole/workspace-members` or `ClusterRoleBinding/workspace-members` ONLY.
pub fn validate_virtual_scope(kind: &str, name: &str) -> Result<(), RbacError> {
    let kind_allowed = kind == CLUSTER_ROLE_KIND || kind == CLUSTER_ROLE_BINDING_KIND;
    if kind_allowed && name == WORKSPACE_MEMBERS_OBJECT_NAME {
        Ok(())
    } else {
        Err(RbacError::VirtualWriteScopeViolation {
            kind: kind.to_owned(),
            name: name.to_owned(),
        })
    }
}

/// Narrow storage boundary inside a virtual cluster exposing ONLY `ClusterRole` and
/// `ClusterRoleBinding` get/apply operations (`W8`).
///
/// Intentionally exposes ZERO `delete` operations and ZERO APIs for `Secret`, `ConfigMap`, `Pod`,
/// `Namespace`, `Role`, `RoleBinding`, `ServiceAccount`, or custom resources.
pub trait VirtualClusterRbacStore: Send + Sync {
    /// Fetches a `ClusterRole` by name inside the virtual cluster (`Ok(None)` on `404 Not Found`).
    fn get_cluster_role(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<ClusterRole>, RbacError>> + Send;

    /// Applies a `ClusterRole` via Server-Side Apply inside the virtual cluster.
    ///
    /// When `clear_aggregation_rule` is `true`, explicitly sends `"aggregationRule": null` so any
    /// externally injected aggregation rule is cleared alongside restoring `rules`.
    fn apply_cluster_role(
        &self,
        name: &str,
        role: &ClusterRole,
        clear_aggregation_rule: bool,
    ) -> impl Future<Output = Result<ClusterRole, RbacError>> + Send;

    /// Fetches a `ClusterRoleBinding` by name inside the virtual cluster (`Ok(None)` on `404`).
    fn get_cluster_role_binding(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<ClusterRoleBinding>, RbacError>> + Send;

    /// Applies a `ClusterRoleBinding` via Server-Side Apply inside the virtual cluster.
    fn apply_cluster_role_binding(
        &self,
        name: &str,
        binding: &ClusterRoleBinding,
    ) -> impl Future<Output = Result<ClusterRoleBinding, RbacError>> + Send;
}

/// Typed `W8` write-scope guard wrapping any [`VirtualClusterRbacStore`].
///
/// Structurally permits ONLY `ClusterRole/workspace-members` and
/// `ClusterRoleBinding/workspace-members` inside any virtual cluster. Every call re-checks object
/// kind, object name, cluster-scoped metadata (`namespace == None`), and immutable `roleRef`
/// target before reaching the inner store.
#[derive(Clone)]
pub struct VirtualRbacGuard<S> {
    store: S,
}

impl<S> VirtualRbacGuard<S> {
    /// Wraps `store` behind the `W8` virtual-cluster scope guard.
    #[must_use]
    pub const fn new(store: S) -> Self {
        Self { store }
    }

    /// Validates a requested virtual-cluster write target `(kind, name)` against `W8`.
    ///
    /// Returns `Err(RbacError::VirtualWriteScopeViolation)` for any object other than
    /// `ClusterRole/workspace-members` or `ClusterRoleBinding/workspace-members`.
    pub fn guard_write(&self, kind: &str, name: &str) -> Result<(), RbacError> {
        validate_virtual_scope(kind, name)
    }

    /// Borrows the underlying store (primarily for inspection in tests).
    #[must_use]
    pub const fn inner(&self) -> &S {
        &self.store
    }
}

impl<S> VirtualRbacGuard<S>
where
    S: VirtualClusterRbacStore,
{
    /// Reads `ClusterRole/<name>`, refusing any name other than `workspace-members` (`W8`).
    pub async fn get_cluster_role(&self, name: &str) -> Result<Option<ClusterRole>, RbacError> {
        validate_virtual_scope(CLUSTER_ROLE_KIND, name)?;
        self.store.get_cluster_role(name).await
    }

    /// Applies `role`, refusing any object not named `workspace-members` or carrying a namespace
    /// (`W8`).
    pub async fn apply_cluster_role(
        &self,
        role: &ClusterRole,
        clear_aggregation_rule: bool,
    ) -> Result<ClusterRole, RbacError> {
        let name = role.metadata.name.as_deref().unwrap_or("");
        validate_virtual_scope(CLUSTER_ROLE_KIND, name)?;
        if role.metadata.namespace.is_some() {
            return Err(RbacError::VirtualWriteScopeViolation {
                kind: CLUSTER_ROLE_KIND.to_owned(),
                name: name.to_owned(),
            });
        }
        self.store
            .apply_cluster_role(name, role, clear_aggregation_rule)
            .await
    }

    /// Reads `ClusterRoleBinding/<name>`, refusing any name other than `workspace-members` (`W8`).
    pub async fn get_cluster_role_binding(
        &self,
        name: &str,
    ) -> Result<Option<ClusterRoleBinding>, RbacError> {
        validate_virtual_scope(CLUSTER_ROLE_BINDING_KIND, name)?;
        self.store.get_cluster_role_binding(name).await
    }

    /// Applies `binding`, refusing any object not named `workspace-members`, carrying a namespace,
    /// or referencing a `roleRef` other than `ClusterRole/workspace-members` (`W8`, `SPEC.md` §5.7).
    pub async fn apply_cluster_role_binding(
        &self,
        binding: &ClusterRoleBinding,
    ) -> Result<ClusterRoleBinding, RbacError> {
        let name = binding.metadata.name.as_deref().unwrap_or("");
        validate_virtual_scope(CLUSTER_ROLE_BINDING_KIND, name)?;
        if binding.metadata.namespace.is_some() {
            return Err(RbacError::VirtualWriteScopeViolation {
                kind: CLUSTER_ROLE_BINDING_KIND.to_owned(),
                name: name.to_owned(),
            });
        }
        if binding.role_ref.api_group != RBAC_API_GROUP
            || binding.role_ref.kind != CLUSTER_ROLE_KIND
            || binding.role_ref.name != WORKSPACE_MEMBERS_OBJECT_NAME
        {
            return Err(RbacError::VirtualWriteScopeViolation {
                kind: CLUSTER_ROLE_BINDING_KIND.to_owned(),
                name: format!(
                    "{name}->roleRef:{}/{}/{}",
                    binding.role_ref.api_group, binding.role_ref.kind, binding.role_ref.name
                ),
            });
        }
        self.store.apply_cluster_role_binding(name, binding).await
    }
}

/// Production [`VirtualClusterRbacStore`] backed by `kube::Api<ClusterRole>` and
/// `kube::Api<ClusterRoleBinding>` ONLY (`W8`).
#[derive(Clone)]
pub struct KubeVirtualRbacStore {
    cluster_roles: Api<ClusterRole>,
    cluster_role_bindings: Api<ClusterRoleBinding>,
}

impl KubeVirtualRbacStore {
    /// Creates a scoped virtual-cluster RBAC store from a TLS-verified `kube::Client`.
    #[must_use]
    pub fn new(client: kube::Client) -> Self {
        Self {
            cluster_roles: Api::all(client.clone()),
            cluster_role_bindings: Api::all(client),
        }
    }
}

impl VirtualClusterRbacStore for KubeVirtualRbacStore {
    async fn get_cluster_role(&self, name: &str) -> Result<Option<ClusterRole>, RbacError> {
        validate_virtual_scope(CLUSTER_ROLE_KIND, name)?;
        self.cluster_roles
            .get_opt(name)
            .await
            .map_err(|err| classify_rbac_kube_error("get_virtual_cluster_role", &err))
    }

    async fn apply_cluster_role(
        &self,
        name: &str,
        role: &ClusterRole,
        clear_aggregation_rule: bool,
    ) -> Result<ClusterRole, RbacError> {
        validate_virtual_scope(CLUSTER_ROLE_KIND, name)?;
        if clear_aggregation_rule {
            // In Kubernetes SSA, `"aggregationRule": null` only clears the field if our field
            // manager is the sole owner; a rogue `aggregationRule` injected by another manager
            // must be removed via Merge Patch before applying our desired `rules` via SSA.
            let clear_patch = json!({ "aggregationRule": Value::Null });
            let merge_params = PatchParams::default();
            self.cluster_roles
                .patch(name, &merge_params, &Patch::Merge(&clear_patch))
                .await
                .map_err(|err| {
                    classify_rbac_kube_error("clear_virtual_cluster_role_aggregation_rule", &err)
                })?;
        }
        let params = PatchParams::apply(VIRTUAL_RBAC_FIELD_MANAGER).force();
        self.cluster_roles
            .patch(name, &params, &Patch::Apply(role))
            .await
            .map_err(|err| classify_rbac_kube_error("apply_virtual_cluster_role", &err))
    }

    async fn get_cluster_role_binding(
        &self,
        name: &str,
    ) -> Result<Option<ClusterRoleBinding>, RbacError> {
        validate_virtual_scope(CLUSTER_ROLE_BINDING_KIND, name)?;
        self.cluster_role_bindings
            .get_opt(name)
            .await
            .map_err(|err| classify_rbac_kube_error("get_virtual_cluster_role_binding", &err))
    }

    async fn apply_cluster_role_binding(
        &self,
        name: &str,
        binding: &ClusterRoleBinding,
    ) -> Result<ClusterRoleBinding, RbacError> {
        validate_virtual_scope(CLUSTER_ROLE_BINDING_KIND, name)?;
        let params = PatchParams::apply(VIRTUAL_RBAC_FIELD_MANAGER).force();
        self.cluster_role_bindings
            .patch(name, &params, &Patch::Apply(binding))
            .await
            .map_err(|err| classify_rbac_kube_error("apply_virtual_cluster_role_binding", &err))
    }
}

/// Factory opening a `W8`-guarded RBAC handle into an awake virtual cluster.
pub trait VirtualClientFactory: Send + Sync {
    type Store: VirtualClusterRbacStore;

    /// Connects to the virtual cluster described by `creds`, enforcing strict TLS verification.
    fn connect(
        &self,
        creds: &VirtualClusterCredentials,
    ) -> impl Future<Output = Result<VirtualRbacGuard<Self::Store>, RbacError>> + Send;
}

/// Production [`VirtualClientFactory`] building a rustls-verified `kube::Client` from validated
/// inline kubeconfig credentials without ever skipping TLS verification.
#[derive(Debug, Clone, Default)]
pub struct KubeVirtualClientFactory;

impl KubeVirtualClientFactory {
    /// Creates a new TLS-verified virtual-cluster client factory.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl VirtualClientFactory for KubeVirtualClientFactory {
    type Store = KubeVirtualRbacStore;

    async fn connect(
        &self,
        creds: &VirtualClusterCredentials,
    ) -> Result<VirtualRbacGuard<Self::Store>, RbacError> {
        let kube_config = build_kube_config_from_credentials(creds).await?;
        let client = kube::Client::try_from(kube_config).map_err(|_| {
            RbacError::VirtualClientInitFailed {
                stream: creds.stream.as_str().to_owned(),
                reason: "failed to construct rustls Kubernetes client for virtual cluster",
            }
        })?;
        Ok(VirtualRbacGuard::new(KubeVirtualRbacStore::new(client)))
    }
}

/// Builds a strictly TLS-verified [`kube::Config`] from validated [`VirtualClusterCredentials`].
///
/// Explicitly sets `insecure-skip-tls-verify: false`, attaches the inline CA bundle, refuses any
/// resulting config lacking root CA certificates or accepting invalid certificates, and applies
/// bounded request timeouts.
pub async fn build_kube_config_from_credentials(
    creds: &VirtualClusterCredentials,
) -> Result<kube::Config, RbacError> {
    let context_name = format!("vc-{}", creds.stream.as_str());
    let user_value = match &creds.auth {
        VirtualClusterAuth::ClientCert {
            cert_data,
            key_data,
        } => json!({
            "client-certificate-data": cert_data.expose(),
            "client-key-data": key_data.expose(),
        }),
        VirtualClusterAuth::BearerToken { token } => json!({
            "token": token.expose(),
        }),
    };

    let sanitized_kubeconfig = json!({
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": context_name,
        "clusters": [{
            "name": context_name,
            "cluster": {
                "server": creds.server,
                "certificate-authority-data": creds.ca_data.expose(),
                "insecure-skip-tls-verify": false,
            }
        }],
        "contexts": [{
            "name": context_name,
            "context": {
                "cluster": context_name,
                "user": context_name,
            }
        }],
        "users": [{
            "name": context_name,
            "user": user_value,
        }]
    });

    let kubeconfig: Kubeconfig =
        serde_json::from_value(sanitized_kubeconfig).map_err(|_| RbacError::InvalidKubeconfig {
            stream: creds.stream.as_str().to_owned(),
            reason: "failed to encode validated credentials into kubeconfig structure",
        })?;

    let mut config =
        kube::Config::from_custom_kubeconfig(kubeconfig, &KubeConfigOptions::default())
            .await
            .map_err(|_| RbacError::VirtualClientInitFailed {
                stream: creds.stream.as_str().to_owned(),
                reason: "failed to load TLS CA or client credentials into kube::Config",
            })?;

    // Defense-in-depth: never allow a virtual-cluster client with TLS verification disabled or
    // missing CA trust anchors.
    if config.accept_invalid_certs {
        return Err(RbacError::InsecureTlsForbidden {
            stream: creds.stream.as_str().to_owned(),
        });
    }
    if config
        .root_cert
        .as_ref()
        .is_none_or(|certs| certs.is_empty())
    {
        return Err(RbacError::InvalidKubeconfig {
            stream: creds.stream.as_str().to_owned(),
            reason: "TLS certificate authority bundle yielded zero root certificates",
        });
    }

    config.connect_timeout = Some(VIRTUAL_CLIENT_CONNECT_TIMEOUT);
    config.read_timeout = Some(VIRTUAL_CLIENT_READ_TIMEOUT);
    config.write_timeout = Some(VIRTUAL_CLIENT_WRITE_TIMEOUT);
    Ok(config)
}

/// Extracts and validates [`VirtualClusterCredentials`] from a Stream's exported
/// `vc-<name>-access` Secret (`SPEC.md` §4.4 item 2, U6).
pub fn extract_virtual_credentials_from_secret(
    stream: &StreamName,
    secret: &Secret,
    url_policy: &ServerUrlPolicy,
) -> Result<VirtualClusterCredentials, RbacError> {
    let Some(data) = secret.data.as_ref() else {
        return Err(RbacError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "exported access Secret contains no data map",
        });
    };

    let Some(raw_bytes) = data.get(KUBECONFIG_SECRET_KEY) else {
        return Err(RbacError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "exported access Secret is missing required `config` entry",
        });
    };

    if raw_bytes.0.is_empty() {
        return Err(RbacError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "exported kubeconfig `config` entry is empty",
        });
    }
    if raw_bytes.0.len() > MAX_KUBECONFIG_BYTES {
        return Err(RbacError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "exported kubeconfig exceeds maximum allowed size",
        });
    }

    let yaml_text =
        core::str::from_utf8(&raw_bytes.0).map_err(|_| RbacError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "exported kubeconfig is not valid UTF-8",
        })?;

    parse_virtual_kubeconfig_yaml(stream, yaml_text, url_policy)
}

/// Parses an exported virtual-cluster kubeconfig YAML via
/// `workspace_model::strict_yaml::parse_strict_yaml` (`SPEC.md` D20), strictly enforcing:
/// - inline `certificate-authority-data` (valid RFC 4648 base64),
/// - `insecure-skip-tls-verify` never `true`,
/// - zero local file-path credential references and zero `exec` / `auth-provider` plugins,
/// - server URL permitted by `url_policy` (`W31`).
pub fn parse_virtual_kubeconfig_yaml(
    stream: &StreamName,
    yaml_text: &str,
    url_policy: &ServerUrlPolicy,
) -> Result<VirtualClusterCredentials, RbacError> {
    if yaml_text.len() > MAX_KUBECONFIG_BYTES {
        return Err(RbacError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "exported kubeconfig exceeds maximum allowed size",
        });
    }

    let root = parse_strict_yaml(yaml_text).map_err(|_| RbacError::InvalidKubeconfig {
        stream: stream.as_str().to_owned(),
        reason: "exported kubeconfig failed strict YAML validation",
    })?;

    let root_map = root
        .as_object()
        .ok_or_else(|| RbacError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig root must be a YAML mapping",
        })?;

    let clusters = parse_named_entries(root_map, "clusters", "cluster", stream)?;
    let users = parse_named_entries(root_map, "users", "user", stream)?;
    let contexts = parse_optional_named_entries(root_map, "contexts", "context", stream)?;

    let current_context = match root_map.get("current-context") {
        None | Some(Value::Null) => None,
        Some(node) => {
            let s = node.as_str().ok_or_else(|| RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "`current-context` must be a string",
            })?;
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
    };

    let (cluster_map, user_map) =
        resolve_cluster_and_user(&clusters, &users, &contexts, current_context, stream)?;

    // Refuse local filesystem path credential references and external exec/auth plugins.
    for forbidden_key in [
        "certificate-authority",
        "client-certificate",
        "client-key",
        "tokenFile",
        "exec",
        "auth-provider",
    ] {
        let in_cluster = cluster_map.get(forbidden_key).is_some_and(|v| !v.is_null());
        let in_user = user_map.get(forbidden_key).is_some_and(|v| !v.is_null());
        if in_cluster || in_user {
            return Err(RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "file-path credentials and external auth plugins are forbidden; inline base64 data is required",
            });
        }
    }

    if let Some(insecure_node) = cluster_map.get("insecure-skip-tls-verify") {
        let is_insecure = match insecure_node {
            Value::Bool(b) => *b,
            Value::Null => false,
            _ => {
                return Err(RbacError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "`insecure-skip-tls-verify` must be a boolean",
                });
            }
        };
        if is_insecure {
            return Err(RbacError::InsecureTlsForbidden {
                stream: stream.as_str().to_owned(),
            });
        }
    }

    let raw_server = cluster_map
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RbacError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig cluster is missing `server` URL",
        })?;
    let server = url_policy.validate_url(stream, raw_server)?;

    let raw_ca = cluster_map
        .get("certificate-authority-data")
        .and_then(Value::as_str)
        .ok_or_else(|| RbacError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig cluster is missing required `certificate-authority-data`",
        })?;
    let ca_data = canonicalize_std_base64(raw_ca).map_err(|_| RbacError::InvalidKubeconfig {
        stream: stream.as_str().to_owned(),
        reason: "`certificate-authority-data` is not valid RFC 4648 base64",
    })?;

    let raw_cert = optional_non_empty_str(user_map, "client-certificate-data", stream)?;
    let raw_key = optional_non_empty_str(user_map, "client-key-data", stream)?;
    let raw_token = optional_non_empty_str(user_map, "token", stream)?;

    let auth = match (raw_cert, raw_key, raw_token) {
        (Some(cert), Some(key), _) => {
            let clean_cert =
                canonicalize_std_base64(cert).map_err(|_| RbacError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "`client-certificate-data` is not valid RFC 4648 base64",
                })?;
            let clean_key =
                canonicalize_std_base64(key).map_err(|_| RbacError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "`client-key-data` is not valid RFC 4648 base64",
                })?;
            VirtualClusterAuth::ClientCert {
                cert_data: Redacted::new(clean_cert),
                key_data: Redacted::new(clean_key),
            }
        }
        (Some(_), None, _) | (None, Some(_), _) => {
            return Err(RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "mTLS requires both `client-certificate-data` and `client-key-data`",
            });
        }
        (None, None, Some(token)) => {
            if token.bytes().any(|b| b.is_ascii_control()) || token.trim().is_empty() {
                return Err(RbacError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "bearer token must be non-empty and free of control characters",
                });
            }
            VirtualClusterAuth::BearerToken {
                token: Redacted::new(token.to_owned()),
            }
        }
        (None, None, None) => {
            return Err(RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig user must provide client certificate/key or bearer token",
            });
        }
    };

    Ok(VirtualClusterCredentials {
        stream: stream.clone(),
        server,
        ca_data: Redacted::new(ca_data),
        auth,
    })
}

/// Classifies a `kube::Error` into a typed [`RbacError`] without leaking Secret or token payloads.
pub(crate) fn classify_rbac_kube_error(operation: &'static str, err: &kube::Error) -> RbacError {
    if let kube::Error::Api(status) = err {
        if status.is_conflict() || status.is_already_exists() || status.code == 412 {
            return RbacError::StoreConflict { operation };
        }
        if status.is_forbidden() || status.is_invalid() || status.code == 401 {
            return RbacError::StoreRejected {
                operation,
                status_code: status.code,
                reason: status.reason.clone(),
            };
        }
        return RbacError::StoreUnavailable {
            operation,
            status_code: Some(status.code),
        };
    }
    RbacError::StoreUnavailable {
        operation,
        status_code: None,
    }
}

type JsonMap = Map<String, Value>;
type NamedSectionMap<'a> = BTreeMap<&'a str, &'a JsonMap>;

fn optional_non_empty_str<'a>(
    map: &'a JsonMap,
    key: &'static str,
    stream: &StreamName,
) -> Result<Option<&'a str>, RbacError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(node) => {
            let s = node.as_str().ok_or_else(|| RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig credential field must be a string",
            })?;
            if s.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(s))
            }
        }
    }
}

fn parse_named_entries<'a>(
    root: &'a JsonMap,
    list_key: &'static str,
    inner_key: &'static str,
    stream: &StreamName,
) -> Result<NamedSectionMap<'a>, RbacError> {
    let Some(list_node) = root.get(list_key) else {
        return Err(RbacError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig is missing required section",
        });
    };
    parse_named_entry_sequence(list_node, inner_key, stream)
}

fn parse_optional_named_entries<'a>(
    root: &'a JsonMap,
    list_key: &'static str,
    inner_key: &'static str,
    stream: &StreamName,
) -> Result<NamedSectionMap<'a>, RbacError> {
    match root.get(list_key) {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(list_node) => parse_named_entry_sequence(list_node, inner_key, stream),
    }
}

fn parse_named_entry_sequence<'a>(
    list_node: &'a Value,
    inner_key: &'static str,
    stream: &StreamName,
) -> Result<NamedSectionMap<'a>, RbacError> {
    let items = list_node
        .as_array()
        .ok_or_else(|| RbacError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig section must be a YAML sequence",
        })?;
    let mut map = BTreeMap::new();
    for item in items {
        let entry = item
            .as_object()
            .ok_or_else(|| RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig list entry must be a YAML mapping",
            })?;
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig list entry is missing string `name`",
            })?;
        let inner = entry
            .get(inner_key)
            .and_then(Value::as_object)
            .ok_or_else(|| RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig list entry is missing nested mapping",
            })?;
        if map.insert(name, inner).is_some() {
            return Err(RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "duplicate named entry in kubeconfig section",
            });
        }
    }
    Ok(map)
}

fn resolve_cluster_and_user<'a>(
    clusters: &NamedSectionMap<'a>,
    users: &NamedSectionMap<'a>,
    contexts: &NamedSectionMap<'a>,
    current_context: Option<&'a str>,
    stream: &StreamName,
) -> Result<(&'a JsonMap, &'a JsonMap), RbacError> {
    let selected_context = match current_context {
        Some(name) => {
            let ctx = contexts
                .get(name)
                .copied()
                .ok_or_else(|| RbacError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "`current-context` does not exist in `contexts`",
                })?;
            Some(ctx)
        }
        None if contexts.len() == 1 => contexts.values().next().copied(),
        None if contexts.is_empty() => None,
        None => {
            return Err(RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "multiple contexts present without `current-context`",
            });
        }
    };

    if let Some(ctx) = selected_context {
        let cluster_name = ctx
            .get("cluster")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "selected kubeconfig context is missing `cluster`",
            })?;
        let user_name = ctx
            .get("user")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "selected kubeconfig context is missing `user`",
            })?;
        let cluster =
            clusters
                .get(cluster_name)
                .copied()
                .ok_or_else(|| RbacError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "selected context references unknown cluster",
                })?;
        let user = users
            .get(user_name)
            .copied()
            .ok_or_else(|| RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "selected context references unknown user",
            })?;
        return Ok((cluster, user));
    }

    if clusters.len() == 1 && users.len() == 1 {
        let cluster =
            clusters
                .values()
                .next()
                .copied()
                .ok_or_else(|| RbacError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "kubeconfig has no clusters",
                })?;
        let user = users
            .values()
            .next()
            .copied()
            .ok_or_else(|| RbacError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig has no users",
            })?;
        Ok((cluster, user))
    } else {
        Err(RbacError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig must define unambiguous cluster and user entries",
        })
    }
}

/// Validates and canonicalizes standard RFC 4648 base64 (stripping ASCII whitespace and rejecting
/// invalid alphabet characters, length mod 4 != 0, or non-zero trailing pad bits).
fn canonicalize_std_base64(raw: &str) -> Result<String, &'static str> {
    let mut cleaned = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        cleaned.push(char::from(byte));
    }
    let bytes = cleaned.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err("base64 length must be a positive multiple of 4");
    }

    let mut pad_started = false;
    let mut pad_count = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'=' {
            pad_started = true;
            pad_count += 1;
            if idx < bytes.len() - 2 || pad_count > 2 {
                return Err("invalid base64 padding position");
            }
            continue;
        }
        if pad_started {
            return Err("non-padding base64 character after padding");
        }
        if decode_b64_sextet(b).is_none() {
            return Err("invalid base64 character");
        }
    }

    // Verify canonical zero trailing bits on padded final quantum (RFC 4648 §3.5).
    if pad_count == 1 {
        let third = bytes
            .get(bytes.len() - 2)
            .and_then(|&b| decode_b64_sextet(b))
            .ok_or("invalid base64 character")?;
        if (third & 0b0000_0011) != 0 {
            return Err("non-canonical base64 padding bits");
        }
    } else if pad_count == 2 {
        let second = bytes
            .get(bytes.len() - 3)
            .and_then(|&b| decode_b64_sextet(b))
            .ok_or("invalid base64 character")?;
        if (second & 0b0000_1111) != 0 {
            return Err("non-canonical base64 padding bits");
        }
    }

    Ok(cleaned)
}

const fn decode_b64_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CA_B64: &str = "U1lOVEhFVElDLUNBLUNFUlQtVjE=";
    const SAMPLE_CERT_B64: &str = "U1lOVEhFVElDLUNMSUVOVC1DRVJULVYx";
    const SAMPLE_KEY_B64: &str = "U1lOVEhFVElDLUNMSUVOVC1LRVktVjE=";

    #[test]
    fn scope_guard_allows_only_workspace_members_cluster_rbac() {
        assert!(validate_virtual_scope("ClusterRole", "workspace-members").is_ok());
        assert!(validate_virtual_scope("ClusterRoleBinding", "workspace-members").is_ok());

        for (kind, name) in [
            ("ClusterRole", "cluster-admin"),
            ("ClusterRole", "workspace-members-extra"),
            ("ClusterRoleBinding", "workspace-members-2"),
            ("Role", "workspace-members"),
            ("RoleBinding", "workspace-members"),
            ("Secret", "workspace-members"),
            ("Pod", "workspace-members"),
            ("Namespace", "workspace-members"),
            ("CustomResourceDefinition", "workspace-members"),
            ("ClusterRole", ""),
        ] {
            let err = validate_virtual_scope(kind, name).unwrap_err();
            assert_eq!(err.code(), "rbac-virtual-write-scope-violation");
            assert_eq!(err.class(), ErrorClass::Invalid);
            assert!(err.is_forbidden());
        }
    }

    #[test]
    fn strict_kubeconfig_parser_rejects_insecure_tls_file_paths_exec_and_wrong_server() {
        let stream = StreamName::parse("harbor").unwrap();

        let insecure_yaml = format!(
            r#"apiVersion: v1
kind: Config
current-context: vc-harbor
clusters:
  - name: vc-harbor
    cluster:
      server: https://vc-harbor.stream-harbor.svc:443
      insecure-skip-tls-verify: true
      certificate-authority-data: {SAMPLE_CA_B64}
contexts:
  - name: vc-harbor
    context:
      cluster: vc-harbor
      user: vc-harbor
users:
  - name: vc-harbor
    user:
      client-certificate-data: {SAMPLE_CERT_B64}
      client-key-data: {SAMPLE_KEY_B64}
"#
        );
        assert_eq!(
            parse_virtual_kubeconfig_yaml(
                &stream,
                &insecure_yaml,
                &ServerUrlPolicy::InClusterStream
            )
            .unwrap_err()
            .code(),
            "rbac-insecure-tls-forbidden"
        );

        let wrong_server_yaml = format!(
            r#"apiVersion: v1
kind: Config
current-context: vc-harbor
clusters:
  - name: vc-harbor
    cluster:
      server: https://vc-other.stream-other.svc:443
      certificate-authority-data: {SAMPLE_CA_B64}
contexts:
  - name: vc-harbor
    context:
      cluster: vc-harbor
      user: vc-harbor
users:
  - name: vc-harbor
    user:
      client-certificate-data: {SAMPLE_CERT_B64}
      client-key-data: {SAMPLE_KEY_B64}
"#
        );
        assert_eq!(
            parse_virtual_kubeconfig_yaml(
                &stream,
                &wrong_server_yaml,
                &ServerUrlPolicy::InClusterStream
            )
            .unwrap_err()
            .code(),
            "rbac-server-url-mismatch"
        );

        let exec_yaml = format!(
            r#"apiVersion: v1
kind: Config
current-context: vc-harbor
clusters:
  - name: vc-harbor
    cluster:
      server: https://vc-harbor.stream-harbor.svc:443
      certificate-authority-data: {SAMPLE_CA_B64}
contexts:
  - name: vc-harbor
    context:
      cluster: vc-harbor
      user: vc-harbor
users:
  - name: vc-harbor
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1beta1
        command: /bin/true
"#
        );
        assert_eq!(
            parse_virtual_kubeconfig_yaml(&stream, &exec_yaml, &ServerUrlPolicy::InClusterStream)
                .unwrap_err()
                .code(),
            "rbac-kubeconfig-invalid"
        );
    }

    #[test]
    fn virtual_credentials_debug_redacts_all_secret_fields() {
        let creds = VirtualClusterCredentials {
            stream: StreamName::parse("harbor").unwrap(),
            server: "https://vc-harbor.stream-harbor.svc:443".to_owned(),
            ca_data: Redacted::new("SYNTHETIC_CA_SECRET_112233".to_owned()),
            auth: VirtualClusterAuth::ClientCert {
                cert_data: Redacted::new("SYNTHETIC_CERT_SECRET_445566".to_owned()),
                key_data: Redacted::new("SYNTHETIC_KEY_SECRET_778899".to_owned()),
            },
        };
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("SYNTHETIC_CA_SECRET_112233"));
        assert!(!dbg.contains("SYNTHETIC_CERT_SECRET_445566"));
        assert!(!dbg.contains("SYNTHETIC_KEY_SECRET_778899"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
