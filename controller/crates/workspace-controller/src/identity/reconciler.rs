//! Virtual ServiceAccount JWKS reconciliation loop (`SPEC.md` §§4.6, 5.7, 5.10, 7.1, 10.4).
//!
//! Feature: WS6, WS-UX-3a
//!
//! Reconciles Stream identity registrations across all four lifecycle states:
//! - `active` / `draining`: fetches `/openid/v1/jwks` from the virtual API server via
//!   `vc-<name>-access`, validates strict public JWKS (Invariant 3), and upserts per-Stream static
//!   JWKS at the replaceable [`IdentityAdapter`] (`W16`, `W18`).
//! - `sleeping`: preserves existing registration intact for fast wake (§4.6).
//! - `detached`: removes the Stream's registration cleanly (`W16`, §4.6), matching both Stream
//!   and installation issuer so installations sharing a realm never delete each other's clients.
//!
//! Runs event-driven on wake / `vc-<name>-access` changes, retries `ErrorClass::Unavailable`
//! failures per Stream with bounded exponential backoff (so newly waking Streams converge in
//! seconds rather than waiting an hour), plus a 1-hour periodic resync (§7.1).

use core::fmt;
use core::future::Future;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::join_all;
use k8s_openapi::api::core::v1::{Namespace, Pod, Secret};
use kube::Api;
use kube::api::ListParams;
use opentelemetry::trace::{
    FutureExt as _, SpanKind, Status as OtelStatus, TraceContextExt, Tracer,
};
use opentelemetry::{Context, KeyValue, global};
use tokio::sync::{Mutex as AsyncMutex, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::config::ControllerConfig;
use workspace_model::declarations::parse_stream_mcp_json;
use workspace_model::domain::{Lifecycle, StreamName};
use workspace_model::error::ErrorClass;
use workspace_model::quantities::is_dns_label;

use crate::delivery::adapter::validate_dns_subdomain;
use crate::identity::adapter::{
    DeleteOutcome, IdentityAdapter, StreamClientIdTemplate, StreamMcpRegistration, UpsertOutcome,
};
use crate::identity::e_auth::AuthorityProjectionSource;
use crate::identity::groups::{
    MAX_ALLOWED_GROUP_PRUNES_PER_PASS, MAX_ALLOWED_MEMBERSHIP_PRUNES_PER_PASS,
};
use crate::identity::jwks::{KubeVirtualJwksFetcher, VirtualJwksFetcher};
use crate::identity::keycloak::{
    DEFAULT_SA_TOKEN_PATH, HostServiceAudienceRule, KeycloakAdapterConfig, KeycloakIdentityAdapter,
};
use crate::identity::{IdentityError, StreamSaIssuer, validate_entry_domain};
use crate::lifecycle::{IdentityPruneCheckFn, LifecycleError, ObjectRef};
use crate::logging::{active_span_id, active_trace_id};
use crate::serve::LeaderWorker;

/// Default periodic resync interval for awake Stream `/openid/v1/jwks` (`SPEC.md` §7.1: 1 hour,
/// *(Vorschlag)*).
pub const DEFAULT_JWKS_RESYNC_INTERVAL: Duration = Duration::from_secs(3_600);

/// Initial per-Stream retry backoff after an `ErrorClass::Unavailable` failure (e.g., a waking
/// Stream whose virtual API server is still starting, *(Vorschlag)*).
pub const DEFAULT_INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(2);

/// Maximum per-Stream retry backoff for consecutive `ErrorClass::Unavailable` failures
/// (*(Vorschlag)*).
pub const DEFAULT_MAX_RETRY_BACKOFF: Duration = Duration::from_secs(60);

/// Configuration for [`IdentityReconciler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityReconcilerConfig {
    /// Installation `entry.domain` used to derive `https://sa.<stream>.<entry.domain>`.
    pub entry_domain: String,
    /// Periodic full-resync interval (`SPEC.md` §7.1 default: 1 hour).
    pub resync_interval: Duration,
    /// Initial exponential retry delay for retryable (`ErrorClass::Unavailable`) failures.
    pub initial_retry_backoff: Duration,
    /// Maximum exponential retry delay for retryable (`ErrorClass::Unavailable`) failures.
    pub max_retry_backoff: Duration,
}

impl IdentityReconcilerConfig {
    /// Creates and validates an [`IdentityReconcilerConfig`] with the default 1-hour resync period
    /// and 2 s..=60 s bounded retry backoff.
    pub fn new(entry_domain: impl Into<String>) -> Result<Self, IdentityError> {
        let entry_domain = entry_domain.into();
        validate_entry_domain(&entry_domain)?;
        Ok(Self {
            entry_domain,
            resync_interval: DEFAULT_JWKS_RESYNC_INTERVAL,
            initial_retry_backoff: DEFAULT_INITIAL_RETRY_BACKOFF,
            max_retry_backoff: DEFAULT_MAX_RETRY_BACKOFF,
        })
    }

    /// Overrides the periodic resync interval (must be non-zero).
    pub fn with_resync_interval(mut self, interval: Duration) -> Result<Self, IdentityError> {
        if interval.is_zero() {
            return Err(IdentityError::InvalidConfig {
                field: "resyncInterval",
                reason: "must be greater than zero",
            });
        }
        self.resync_interval = interval;
        Ok(self)
    }

    /// Overrides the bounded exponential retry backoff for `ErrorClass::Unavailable` errors.
    pub fn with_retry_backoff(
        mut self,
        initial: Duration,
        max: Duration,
    ) -> Result<Self, IdentityError> {
        if initial.is_zero() || max < initial {
            return Err(IdentityError::InvalidConfig {
                field: "retryBackoff",
                reason: "initial backoff must be > 0 and max backoff must be >= initial",
            });
        }
        self.initial_retry_backoff = initial;
        self.max_retry_backoff = max;
        Ok(self)
    }
}

/// Snapshot of a Stream's lifecycle state relevant to identity JWKS reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamIdentityTarget {
    pub stream: StreamName,
    pub lifecycle: Lifecycle,
    /// Whether the Stream declares `usesKernel: true` (`<labelPrefix>/uses-kernel: "true"`).
    /// Controls conditional reconciliation of the `stream-<name>-kernel` RFC 8693 human
    /// token-exchange client (`W5`, `D19`) when `installation.core` is present.
    pub uses_kernel: bool,
    /// Whether the Stream declares `applications` (`<labelPrefix>/applications: "true"`), which
    /// controls the `stream-<name>-apps` application login client (`SPEC.md` §5.9).
    pub applications: bool,
    /// Whether the Stream declares `isolatedConfirmationOrigin: true`
    /// (`<labelPrefix>/isolated-confirmation-origin: "true"`), gating `nexus_channel: "first-party"`
    /// on `stream-<name>-apps` and `stream-<name>-kernel` (`W5`, `UX-1a`).
    pub isolated_confirmation_origin: bool,
    /// Declared Stream role slugs (`<labelPrefix>/application-roles-json`, plus any non-platform
    /// roles from `<labelPrefix>/terminal-json`) used to reconcile canonical
    /// `/{factory}/{stream}/{role}` Keycloak Realm Groups (`SPEC.md` §§5.7, 7.1, `#209`).
    pub application_roles: Vec<String>,
    /// Optional MCP/CLI OAuth 2.1 registration inputs parsed from `<labelPrefix>/mcp`,
    /// `<labelPrefix>/mcp-config-json`, `<labelPrefix>/application-roles-json`, and
    /// `<labelPrefix>/data-class` (`SPEC.md` §§5.7, 5.9, `UX-1a`).
    pub mcp: Option<StreamMcpRegistration>,
    /// Optional opaque revision of `vc-<name>-access` (e.g. Secret `resourceVersion`) observed on
    /// wake or control-plane restart.
    pub access_revision: Option<String>,
}

impl StreamIdentityTarget {
    /// Constructs a target without a Secret revision token (`uses_kernel = false` by default so
    /// standalone callers never reconcile kernel token-exchange clients accidentally).
    #[must_use]
    pub const fn new(stream: StreamName, lifecycle: Lifecycle) -> Self {
        Self {
            stream,
            lifecycle,
            uses_kernel: false,
            applications: false,
            isolated_confirmation_origin: false,
            application_roles: Vec::new(),
            mcp: None,
            access_revision: None,
        }
    }

    /// Sets whether the Stream declares `usesKernel: true`.
    #[must_use]
    pub const fn with_uses_kernel(mut self, uses_kernel: bool) -> Self {
        self.uses_kernel = uses_kernel;
        self
    }

    /// Sets whether the Stream declares `applications`.
    #[must_use]
    pub const fn with_applications(mut self, applications: bool) -> Self {
        self.applications = applications;
        self
    }

    /// Sets whether the Stream declares `isolatedConfirmationOrigin: true` (`W5`, `UX-1a`).
    #[must_use]
    pub const fn with_isolated_confirmation_origin(mut self, isolated: bool) -> Self {
        self.isolated_confirmation_origin = isolated;
        self
    }

    /// Attaches declared Stream role slugs (`<labelPrefix>/application-roles-json`, `#209`).
    #[must_use]
    pub fn with_application_roles(mut self, roles: Vec<String>) -> Self {
        self.application_roles = roles;
        self
    }

    /// Attaches optional MCP/CLI OAuth 2.1 registration inputs (`UX-1a`).
    #[must_use]
    pub fn with_mcp(mut self, mcp: Option<StreamMcpRegistration>) -> Self {
        self.mcp = mcp;
        self
    }

    /// Attaches the observed `vc-<name>-access` Secret revision.
    #[must_use]
    pub fn with_access_revision(mut self, revision: impl Into<String>) -> Self {
        self.access_revision = Some(revision.into());
        self
    }
}

/// Source of current Stream lifecycle targets on the host cluster (`SPEC.md` §§4.4, 5.6).
pub trait StreamIdentitySource: Send + Sync {
    /// Returns every declared Stream currently represented on the host cluster.
    fn list_streams(
        &self,
    ) -> impl Future<Output = Result<Vec<StreamIdentityTarget>, IdentityError>> + Send;

    /// Observes the access revision of each awake Stream in `targets` for the change trigger
    /// ([`send_access_changes`]): `Ok(None)` while its access Secret is absent. A Stream mapped to
    /// an error, or missing, was not observed in this poll. The default reports the revision each
    /// target already carries.
    fn observe_access(
        &self,
        targets: &[StreamIdentityTarget],
    ) -> impl Future<Output = BTreeMap<StreamName, Result<Option<String>, IdentityError>>> + Send
    {
        let observed = targets
            .iter()
            .map(|target| (target.stream.clone(), Ok(target.access_revision.clone())))
            .collect();
        async move { observed }
    }
}

/// Production [`StreamIdentitySource`] reading Stream-labelled host `Namespace`s via the
/// controller's read-only cluster `Namespace` watch/list permission (`SPEC.md` §5.6).
#[derive(Clone)]
pub struct KubeStreamNamespaceSource {
    client: kube::Client,
    api: Api<Namespace>,
    stream_label_key: String,
    lifecycle_label_key: String,
    uses_kernel_label_key: String,
    applications_label_key: String,
    terminal_label_key: String,
    isolated_confirmation_origin_label_key: String,
    mcp_label_key: String,
    mcp_config_ann_key: String,
    application_roles_ann_key: String,
    terminal_json_ann_key: String,
    data_class_ann_key: String,
}

impl KubeStreamNamespaceSource {
    /// Creates a namespace inventory reader using `<label_prefix>/stream`,
    /// `<label_prefix>/lifecycle`, `<label_prefix>/uses-kernel`, `<label_prefix>/applications`,
    /// `<label_prefix>/isolated-confirmation-origin`, and `<label_prefix>/mcp` (`SPEC.md` §4.4 item 1).
    pub fn new(host_client: kube::Client, label_prefix: &str) -> Result<Self, IdentityError> {
        validate_entry_domain(label_prefix).map_err(|_| IdentityError::InvalidConfig {
            field: "labelPrefix",
            reason: "must be a valid lowercase DNS name with at least two labels",
        })?;
        Ok(Self {
            api: Api::all(host_client.clone()),
            client: host_client,
            stream_label_key: format!("{label_prefix}/stream"),
            lifecycle_label_key: format!("{label_prefix}/lifecycle"),
            uses_kernel_label_key: format!("{label_prefix}/uses-kernel"),
            applications_label_key: format!("{label_prefix}/applications"),
            terminal_label_key: format!("{label_prefix}/terminal"),
            isolated_confirmation_origin_label_key: format!(
                "{label_prefix}/isolated-confirmation-origin"
            ),
            mcp_label_key: format!("{label_prefix}/mcp"),
            mcp_config_ann_key: format!("{label_prefix}/mcp-config-json"),
            application_roles_ann_key: format!("{label_prefix}/application-roles-json"),
            terminal_json_ann_key: format!("{label_prefix}/terminal-json"),
            data_class_ann_key: format!("{label_prefix}/data-class"),
        })
    }
}

impl fmt::Debug for KubeStreamNamespaceSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubeStreamNamespaceSource")
            .field("stream_label_key", &self.stream_label_key)
            .field("lifecycle_label_key", &self.lifecycle_label_key)
            .field("uses_kernel_label_key", &self.uses_kernel_label_key)
            .field("applications_label_key", &self.applications_label_key)
            .field("terminal_label_key", &self.terminal_label_key)
            .field(
                "isolated_confirmation_origin_label_key",
                &self.isolated_confirmation_origin_label_key,
            )
            .field("mcp_label_key", &self.mcp_label_key)
            .finish()
    }
}

/// `<Secret resourceVersion>/<uid>:<ready>:<restarts>,...` over the control-plane pods, sorted;
/// `None` without the Secret. A restarted control plane, whether a new pod or a container
/// restarted in place, may serve a new key set while the Secret stays the same.
pub(crate) fn access_observation(
    secret_revision: Option<&str>,
    control_plane: &[&Pod],
) -> Option<String> {
    let secret_revision = secret_revision?;
    let mut pods: Vec<String> = control_plane
        .iter()
        .map(|pod| {
            let status = pod.status.as_ref();
            let ready = status
                .and_then(|status| status.conditions.as_ref())
                .is_some_and(|conditions| {
                    conditions
                        .iter()
                        .any(|c| c.type_ == "Ready" && c.status == "True")
                });
            let restarts: i64 = status
                .and_then(|status| status.container_statuses.as_ref())
                .map_or(0, |containers| {
                    containers.iter().map(|c| i64::from(c.restart_count)).sum()
                });
            format!(
                "{}:{ready}:{restarts}",
                pod.metadata.uid.as_deref().unwrap_or("")
            )
        })
        .collect();
    pods.sort();
    Some(format!("{secret_revision}/{}", pods.join(",")))
}

impl KubeStreamNamespaceSource {
    fn parse_namespace_target(&self, ns: &Namespace) -> Option<StreamIdentityTarget> {
        parse_stream_namespace_target_with_keys(
            ns,
            &self.stream_label_key,
            &self.lifecycle_label_key,
            &self.uses_kernel_label_key,
            &self.applications_label_key,
            &self.terminal_label_key,
            &self.isolated_confirmation_origin_label_key,
            &self.mcp_label_key,
            &self.mcp_config_ann_key,
            &self.application_roles_ann_key,
            &self.terminal_json_ann_key,
            &self.data_class_ann_key,
        )
    }
}

#[cfg(test)]
fn parse_stream_namespace_target_for_prefix(
    label_prefix: &str,
    ns: &Namespace,
) -> Option<StreamIdentityTarget> {
    parse_stream_namespace_target_with_keys(
        ns,
        &format!("{label_prefix}/stream"),
        &format!("{label_prefix}/lifecycle"),
        &format!("{label_prefix}/uses-kernel"),
        &format!("{label_prefix}/applications"),
        &format!("{label_prefix}/terminal"),
        &format!("{label_prefix}/isolated-confirmation-origin"),
        &format!("{label_prefix}/mcp"),
        &format!("{label_prefix}/mcp-config-json"),
        &format!("{label_prefix}/application-roles-json"),
        &format!("{label_prefix}/terminal-json"),
        &format!("{label_prefix}/data-class"),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "pure helper mirrors KubeStreamNamespaceSource precomputed label and annotation keys"
)]
fn parse_stream_namespace_target_with_keys(
    ns: &Namespace,
    stream_label_key: &str,
    lifecycle_label_key: &str,
    uses_kernel_label_key: &str,
    applications_label_key: &str,
    terminal_label_key: &str,
    isolated_confirmation_origin_label_key: &str,
    mcp_label_key: &str,
    mcp_config_ann_key: &str,
    application_roles_ann_key: &str,
    terminal_json_ann_key: &str,
    data_class_ann_key: &str,
) -> Option<StreamIdentityTarget> {
    let ns_name = ns.metadata.name.as_deref()?;
    let labels = ns.metadata.labels.as_ref()?;
    let raw_stream = labels.get(stream_label_key)?;
    let Ok(stream) = StreamName::parse(raw_stream) else {
        tracing::warn!(
            event = "identity_stream_namespace_skipped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            reason = "invalid_stream_label",
            namespace = %ns_name,
        );
        return None;
    };
    if ns_name != stream.namespace() {
        tracing::warn!(
            event = "identity_stream_namespace_skipped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            reason = "namespace_name_mismatch",
            namespace = %ns_name,
            stream = %stream,
        );
        return None;
    }
    let Some(raw_lifecycle) = labels.get(lifecycle_label_key) else {
        tracing::warn!(
            event = "identity_stream_namespace_skipped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            reason = "missing_lifecycle_label",
            namespace = %ns_name,
            stream = %stream,
        );
        return None;
    };
    let Ok(lifecycle) = raw_lifecycle.parse::<Lifecycle>() else {
        tracing::warn!(
            event = "identity_stream_namespace_skipped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            reason = "invalid_lifecycle_label",
            namespace = %ns_name,
            stream = %stream,
        );
        return None;
    };
    let uses_kernel = match labels.get(uses_kernel_label_key).map(String::as_str) {
        Some("true") => true,
        Some("false") | None => false,
        Some(_) => {
            tracing::warn!(
                event = "identity_stream_namespace_skipped",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                reason = "invalid_uses_kernel_label",
                namespace = %ns_name,
                stream = %stream,
            );
            return None;
        }
    };
    let applications = match labels.get(applications_label_key).map(String::as_str) {
        Some("true") => true,
        Some("false") | None => false,
        Some(_) => {
            tracing::warn!(
                event = "identity_stream_namespace_skipped",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                reason = "invalid_applications_label",
                namespace = %ns_name,
                stream = %stream,
            );
            return None;
        }
    };
    let terminal = match labels.get(terminal_label_key).map(String::as_str) {
        Some("true") => true,
        Some("false") | None => false,
        Some(_) => {
            tracing::warn!(
                event = "identity_stream_namespace_skipped",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                reason = "invalid_terminal_label",
                namespace = %ns_name,
                stream = %stream,
            );
            return None;
        }
    };
    let isolated_confirmation_origin = match labels
        .get(isolated_confirmation_origin_label_key)
        .map(String::as_str)
    {
        Some("true") => true,
        Some("false") | None => false,
        Some(_) => {
            tracing::warn!(
                event = "identity_stream_namespace_skipped",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                reason = "invalid_isolated_confirmation_origin_label",
                namespace = %ns_name,
                stream = %stream,
            );
            return None;
        }
    };
    if terminal && isolated_confirmation_origin {
        tracing::warn!(
            event = "identity_stream_namespace_skipped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            reason = "terminal_conflicts_with_isolated_confirmation_origin",
            namespace = %ns_name,
            stream = %stream,
        );
        return None;
    }
    let annotations = ns.metadata.annotations.as_ref();
    let parsed_app_roles: Option<Vec<String>> =
        match annotations.and_then(|a| a.get(application_roles_ann_key)) {
            Some(raw_roles) => match serde_json::from_str::<Vec<String>>(raw_roles) {
                Ok(parsed_roles) => {
                    let unique_roles: BTreeSet<&str> =
                        parsed_roles.iter().map(String::as_str).collect();
                    if parsed_roles.is_empty()
                        || unique_roles.len() != parsed_roles.len()
                        || !parsed_roles.iter().all(|r| {
                            is_dns_label(r) && !crate::identity::is_denied_realm_group_segment(r)
                        })
                    {
                        tracing::warn!(
                            event = "identity_stream_roles_ignored",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            reason = "invalid_application_roles_annotation",
                            namespace = %ns_name,
                            stream = %stream,
                        );
                        None
                    } else {
                        Some(parsed_roles)
                    }
                }
                Err(_) => {
                    tracing::warn!(
                        event = "identity_stream_roles_ignored",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        reason = "invalid_application_roles_annotation",
                        namespace = %ns_name,
                        stream = %stream,
                    );
                    None
                }
            },
            None => None,
        };
    let parsed_terminal_roles: Vec<String> = if terminal {
        match annotations.and_then(|a| a.get(terminal_json_ann_key)) {
            Some(raw_terminal) => match serde_json::from_str::<serde_json::Value>(raw_terminal) {
                Ok(val) => match val.get("roles") {
                    None | Some(serde_json::Value::Null) => Vec::new(),
                    Some(serde_json::Value::Array(arr)) => {
                        let mut out = Vec::with_capacity(arr.len());
                        let mut all_valid = true;
                        for item in arr {
                            match item.as_str().filter(|r| {
                                is_dns_label(r)
                                    && !crate::identity::is_denied_realm_group_segment(r)
                            }) {
                                Some(role) => out.push(role.to_owned()),
                                None => {
                                    tracing::warn!(
                                        event = "identity_stream_roles_ignored",
                                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                        reason = "invalid_terminal_roles_annotation",
                                        namespace = %ns_name,
                                        stream = %stream,
                                    );
                                    all_valid = false;
                                    break;
                                }
                            }
                        }
                        if all_valid { out } else { Vec::new() }
                    }
                    Some(_) => {
                        tracing::warn!(
                            event = "identity_stream_roles_ignored",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            reason = "invalid_terminal_roles_annotation",
                            namespace = %ns_name,
                            stream = %stream,
                        );
                        Vec::new()
                    }
                },
                Err(_) => {
                    tracing::warn!(
                        event = "identity_stream_roles_ignored",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        reason = "invalid_terminal_annotation",
                        namespace = %ns_name,
                        stream = %stream,
                    );
                    Vec::new()
                }
            },
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let mcp = match labels.get(mcp_label_key).map(String::as_str) {
        Some("true") => {
            if let (Some(raw_mcp), Some(parsed_roles), Some(data_class)) = (
                annotations.and_then(|a| a.get(mcp_config_ann_key)),
                parsed_app_roles.as_ref(),
                annotations
                    .and_then(|a| a.get(data_class_ann_key))
                    .filter(|dc| is_dns_label(dc)),
            ) {
                if let Ok(parsed_mcp) = parse_stream_mcp_json(raw_mcp) {
                    let allowed_scopes = parsed_mcp.allowed_scopes.unwrap_or_else(|| {
                        workspace_model::MCP_ALLOWED_SCOPES
                            .iter()
                            .map(|s| (*s).to_owned())
                            .collect()
                    });
                    Some(StreamMcpRegistration {
                        application_roles: parsed_roles.clone(),
                        data_class: data_class.clone(),
                        allowed_scopes,
                        managed_client: parsed_mcp.managed_client,
                        cloud_connectors: parsed_mcp.cloud_connectors,
                    })
                } else {
                    tracing::warn!(
                        event = "identity_stream_mcp_disabled_on_invalid_annotation",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        reason = "invalid_mcp_config_annotation",
                        namespace = %ns_name,
                        stream = %stream,
                    );
                    None
                }
            } else {
                tracing::warn!(
                    event = "identity_stream_mcp_disabled_on_invalid_annotation",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    reason = "missing_or_invalid_mcp_annotations",
                    namespace = %ns_name,
                    stream = %stream,
                );
                None
            }
        }
        Some("false") | None => None,
        Some(_) => {
            tracing::warn!(
                event = "identity_stream_namespace_skipped",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                reason = "invalid_mcp_label",
                namespace = %ns_name,
                stream = %stream,
            );
            return None;
        }
    };
    let mut combined_roles: BTreeSet<String> = BTreeSet::new();
    if let Some(roles) = parsed_app_roles {
        combined_roles.extend(roles);
    }
    combined_roles.extend(parsed_terminal_roles);
    Some(
        StreamIdentityTarget::new(stream, lifecycle)
            .with_uses_kernel(uses_kernel)
            .with_applications(applications || terminal)
            .with_isolated_confirmation_origin(isolated_confirmation_origin)
            .with_application_roles(combined_roles.into_iter().collect())
            .with_mcp(mcp),
    )
}

impl StreamIdentitySource for KubeStreamNamespaceSource {
    async fn list_streams(&self) -> Result<Vec<StreamIdentityTarget>, IdentityError> {
        let lp = ListParams::default().labels(&self.stream_label_key);
        let list = self.api.list(&lp).await.map_err(|err| {
            let status_code = match &err {
                kube::Error::Api(status) => Some(status.code),
                _ => None,
            };
            IdentityError::StreamInventoryFailed { status_code }
        })?;

        let mut targets = Vec::new();
        for ns in &list.items {
            if let Some(target) = self.parse_namespace_target(ns) {
                targets.push(target);
            }
        }

        targets.sort_by(|a, b| a.stream.cmp(&b.stream));
        Ok(targets)
    }

    /// One cluster-wide list of vCluster control-plane pods, then a metadata-only read of each
    /// awake Stream's `vc-<name>-access` (the only Secret the controller may read, by name).
    async fn observe_access(
        &self,
        targets: &[StreamIdentityTarget],
    ) -> BTreeMap<StreamName, Result<Option<String>, IdentityError>> {
        let awake: Vec<&StreamName> = targets
            .iter()
            .filter(|t| matches!(t.lifecycle, Lifecycle::Active | Lifecycle::Draining))
            .map(|t| &t.stream)
            .collect();
        if awake.is_empty() {
            return BTreeMap::new();
        }
        let control_planes = ListParams::default().labels("app=vcluster");
        let pods = match Api::<Pod>::all(self.client.clone())
            .list(&control_planes)
            .await
        {
            Ok(list) => list.items,
            Err(err) => {
                let status_code = kube_status_code(&err);
                return awake
                    .into_iter()
                    .map(|s| {
                        (
                            s.clone(),
                            Err(IdentityError::StreamInventoryFailed { status_code }),
                        )
                    })
                    .collect();
            }
        };
        let reads = awake.into_iter().map(|stream| {
            let secrets: Api<Secret> = Api::namespaced(self.client.clone(), &stream.namespace());
            let name = format!("{}-access", stream.vcluster_release());
            async move { (stream, secrets.get_metadata_opt(&name).await) }
        });
        join_all(reads)
            .await
            .into_iter()
            .map(|(stream, secret)| {
                let observed = match secret {
                    Ok(secret) => {
                        let namespace = stream.namespace();
                        let release = stream.vcluster_release();
                        let own: Vec<&Pod> = pods
                            .iter()
                            .filter(|pod| {
                                pod.metadata.namespace.as_deref() == Some(namespace.as_str())
                                    && pod
                                        .metadata
                                        .labels
                                        .as_ref()
                                        .and_then(|labels| labels.get("release"))
                                        .is_some_and(|r| *r == release)
                            })
                            .collect();
                        Ok(access_observation(
                            secret
                                .and_then(|meta| meta.metadata.resource_version)
                                .as_deref(),
                            &own,
                        ))
                    }
                    Err(err) => Err(IdentityError::VirtualAccessSecretUnavailable {
                        stream: stream.as_str().to_owned(),
                        status_code: kube_status_code(&err),
                    }),
                };
                (stream.clone(), observed)
            })
            .collect()
    }
}

fn kube_status_code(err: &kube::Error) -> Option<u16> {
    match err {
        kube::Error::Api(status) => Some(status.code),
        _ => None,
    }
}

/// Concrete reconciliation action taken for a single Stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileAction {
    Created,
    Updated,
    Unchanged,
    PreservedSleeping,
    Deleted,
    AlreadyAbsent,
}

impl ReconcileAction {
    /// Stable lowercase identifier for structured JSON logs and OTel span attributes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Unchanged => "unchanged",
            Self::PreservedSleeping => "preserved_sleeping",
            Self::Deleted => "deleted",
            Self::AlreadyAbsent => "already_absent",
        }
    }
}

/// Result of reconciling a single Stream's identity registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileOutcome {
    pub stream: StreamName,
    pub lifecycle: Lifecycle,
    pub issuer: Option<StreamSaIssuer>,
    pub action: ReconcileAction,
    pub key_count: usize,
}

/// Aggregate counters from a full reconciliation pass across all discovered Streams.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcilePassSummary {
    pub reconciled: usize,
    pub created: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub preserved_sleeping: usize,
    pub deleted: usize,
    pub already_absent: usize,
    pub errors: usize,
}

impl ReconcilePassSummary {
    fn record_outcome(&mut self, action: ReconcileAction) {
        self.reconciled += 1;
        match action {
            ReconcileAction::Created => self.created += 1,
            ReconcileAction::Updated => self.updated += 1,
            ReconcileAction::Unchanged => self.unchanged += 1,
            ReconcileAction::PreservedSleeping => self.preserved_sleeping += 1,
            ReconcileAction::Deleted => self.deleted += 1,
            ReconcileAction::AlreadyAbsent => self.already_absent += 1,
        }
    }
}

/// Event-driven trigger sent into [`IdentityReconciler::run_loop`] on wake, `vc-<name>-access`
/// rotation, or explicit resync request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityTrigger {
    /// Reconcile a single Stream immediately (e.g., wake transition or `vc-<name>-access` change).
    Stream(Box<StreamIdentityTarget>),
    /// Reconcile every Stream reported by [`StreamIdentitySource`].
    FullResync,
    /// The Stream is no longer listed: drop its pending retries.
    Gone(StreamName),
}

/// Interval at which [`send_access_changes`] polls Stream lifecycles and `vc-<name>-access`
/// revisions *(Vorschlag)*.
pub const DEFAULT_ACCESS_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Last observation per Stream: its lifecycle, `usesKernel` flag, `applications` flag,
/// `isolatedConfirmationOrigin` flag, declared `applicationRoles`, optional MCP registration
/// inputs, and access revision.
pub type AccessSeen = BTreeMap<
    StreamName,
    (
        Lifecycle,
        bool,
        bool,
        bool,
        Vec<String>,
        Option<StreamMcpRegistration>,
        Option<String>,
    ),
>;

/// The first observation of every Stream, sending nothing: taken before the reconciler's initial
/// full pass, so a change after it is sent and no Stream is reconciled twice at start.
pub async fn seed_access<S: StreamIdentitySource>(source: &S) -> AccessSeen {
    let mut seen = AccessSeen::new();
    send_changed_streams(source, None, &mut seen).await;
    seen
}

/// Polls every `poll_interval` from `seen` on, and sends an [`IdentityTrigger::Stream`] for every Stream whose
/// lifecycle or access revision (the `vc-<name>-access` Secret and the control-plane pods)
/// differs from the previous poll, and an [`IdentityTrigger::Gone`] for a Stream no longer
/// listed. So a changed Secret, a restarted control plane, a new Stream, a wake or a detach is
/// re-read at once instead of on the next resync (`SPEC.md` §§4.6, 7.1). A Stream whose reads
/// fail keeps its last observation and is tried again on the next poll. Returns when
/// `cancel_rx` signals `true` or the receiver is gone.
// shortcut: one cluster-wide control-plane pod list and one Secret metadata GET per awake Stream
// and poll; replace with watches when the Stream count makes that load visible on the host API.
pub async fn send_access_changes<S: StreamIdentitySource>(
    source: &S,
    trigger_tx: &mpsc::Sender<IdentityTrigger>,
    poll_interval: Duration,
    mut seen: AccessSeen,
    cancel_rx: &mut watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval_at(Instant::now() + poll_interval, poll_interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        let open = tokio::select! {
            biased;
            () = wait_for_cancel(cancel_rx) => false,
            open = async {
                ticker.tick().await;
                send_changed_streams(source, Some(trigger_tx), &mut seen).await
            } => open,
        };
        if !open {
            return;
        }
    }
}

/// One poll; with `trigger_tx` `None` it only records. Returns `false` once the receiver is gone.
async fn send_changed_streams<S: StreamIdentitySource>(
    source: &S,
    trigger_tx: Option<&mpsc::Sender<IdentityTrigger>>,
    seen: &mut AccessSeen,
) -> bool {
    let targets = match source.list_streams().await {
        Ok(targets) => targets,
        Err(err) => {
            tracing::warn!(
                event = "identity_access_poll_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                error_code = err.code(),
            );
            return true;
        }
    };
    let mut observed = source.observe_access(&targets).await;
    let listed: BTreeSet<StreamName> = targets.iter().map(|t| t.stream.clone()).collect();
    let mut triggers = Vec::new();
    let mut next = AccessSeen::new();
    for mut target in targets {
        let revision = match target.lifecycle {
            Lifecycle::Active | Lifecycle::Draining => match observed.remove(&target.stream) {
                Some(Ok(revision)) => revision,
                failed => {
                    if let Some(Err(err)) = failed {
                        tracing::warn!(
                            event = "identity_access_observation_failed",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            stream = %target.stream,
                            error_code = err.code(),
                            detail = %err,
                        );
                    }
                    // Not observed in this poll: what was seen stays, the next poll tries again.
                    if let Some(previous) = seen.get(&target.stream) {
                        next.insert(target.stream.clone(), previous.clone());
                    }
                    continue;
                }
            },
            Lifecycle::Sleeping | Lifecycle::Detached => None,
        };
        target.access_revision.clone_from(&revision);
        let observation = (
            target.lifecycle,
            target.uses_kernel,
            target.applications,
            target.isolated_confirmation_origin,
            target.application_roles.clone(),
            target.mcp.clone(),
            revision,
        );
        if seen.get(&target.stream) != Some(&observation) {
            triggers.push(IdentityTrigger::Stream(Box::new(target.clone())));
        }
        next.insert(target.stream, observation);
    }
    triggers.extend(
        seen.keys()
            .filter(|stream| !listed.contains(*stream))
            .cloned()
            .map(IdentityTrigger::Gone),
    );
    *seen = next;
    if let Some(tx) = trigger_tx {
        for trigger in triggers {
            if tx.send(trigger).await.is_err() {
                return false;
            }
        }
    }
    true
}

#[derive(Debug, Clone)]
struct PendingRetry {
    target: StreamIdentityTarget,
    next_at: Instant,
    backoff: Duration,
}

/// Reconciler coordinating virtual cluster `/openid/v1/jwks` fetches and per-Stream static JWKS
/// registrations at the Zentrale identity service (`SPEC.md` §§4.6, 5.7, 7.1).
pub struct IdentityReconciler<F, A> {
    config: IdentityReconcilerConfig,
    fetcher: F,
    adapter: A,
}

impl<F, A> fmt::Debug for IdentityReconciler<F, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityReconciler")
            .field("config", &self.config)
            .finish()
    }
}

impl<F, A> IdentityReconciler<F, A>
where
    F: VirtualJwksFetcher,
    A: IdentityAdapter,
{
    /// Constructs a new [`IdentityReconciler`] from validated configuration, JWKS fetcher, and
    /// identity service adapter.
    #[must_use]
    pub const fn new(config: IdentityReconcilerConfig, fetcher: F, adapter: A) -> Self {
        Self {
            config,
            fetcher,
            adapter,
        }
    }

    /// Borrows the underlying identity adapter (useful for read-only detached-prune checks).
    #[must_use]
    pub const fn adapter(&self) -> &A {
        &self.adapter
    }

    /// Borrows the reconciler configuration.
    #[must_use]
    pub const fn config(&self) -> &IdentityReconcilerConfig {
        &self.config
    }

    /// Reconciles a single Stream according to its declared [`Lifecycle`].
    pub async fn reconcile_stream(
        &self,
        target: &StreamIdentityTarget,
    ) -> Result<ReconcileOutcome, IdentityError> {
        let tracer = global::tracer("workspace-controller");
        let span = tracer
            .span_builder("identity.reconcile_stream")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![
                KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                KeyValue::new("workspace.stream", target.stream.as_str().to_owned()),
                KeyValue::new("workspace.lifecycle", target.lifecycle.as_str()),
                KeyValue::new("workspace.uses_kernel", target.uses_kernel),
            ])
            .start(&tracer);
        let cx = Context::current_with_span(span);

        let result = self
            .reconcile_stream_inner(target)
            .with_context(cx.clone())
            .await;

        let span_ref = cx.span();
        match &result {
            Ok(outcome) => {
                if let Some(ref issuer) = outcome.issuer {
                    span_ref.set_attribute(KeyValue::new(
                        "workspace.identity.issuer",
                        issuer.as_str().to_owned(),
                    ));
                }
                span_ref.set_attribute(KeyValue::new(
                    "workspace.identity.action",
                    outcome.action.as_str(),
                ));
                span_ref.set_attribute(KeyValue::new(
                    "workspace.identity.key_count",
                    i64::try_from(outcome.key_count).unwrap_or(i64::MAX),
                ));
                let _guard = cx.clone().attach();
                tracing::info!(
                    event = "identity_jwks_reconciled",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    stream = %outcome.stream,
                    lifecycle = %outcome.lifecycle,
                    issuer = outcome.issuer.as_ref().map_or("", StreamSaIssuer::as_str),
                    action = outcome.action.as_str(),
                    key_count = outcome.key_count,
                    trace_id = %active_trace_id(),
                    span_id = %active_span_id(),
                );
            }
            Err(err) => {
                span_ref.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                span_ref.set_status(OtelStatus::error(err.code()));
                let _guard = cx.clone().attach();
                tracing::error!(
                    event = "identity_jwks_reconcile_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    stream = %target.stream,
                    lifecycle = %target.lifecycle,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                    trace_id = %active_trace_id(),
                    span_id = %active_span_id(),
                );
            }
        }

        result
    }

    async fn reconcile_stream_inner(
        &self,
        target: &StreamIdentityTarget,
    ) -> Result<ReconcileOutcome, IdentityError> {
        let issuer = StreamSaIssuer::for_stream(&target.stream, &self.config.entry_domain)?;
        match target.lifecycle {
            Lifecycle::Active | Lifecycle::Draining => {
                let jwks = self.fetcher.fetch_stream_jwks(&target.stream).await?;
                let key_count = jwks.keys().len();
                let upsert = self
                    .adapter
                    .upsert_stream_client_jwks(
                        &target.stream,
                        &issuer,
                        &jwks,
                        target.uses_kernel,
                        target.applications,
                        target.isolated_confirmation_origin,
                        &target.application_roles,
                        target.mcp.as_ref(),
                    )
                    .await?;
                let action = match upsert {
                    UpsertOutcome::Created => ReconcileAction::Created,
                    UpsertOutcome::Updated => ReconcileAction::Updated,
                    UpsertOutcome::Unchanged => ReconcileAction::Unchanged,
                };
                Ok(ReconcileOutcome {
                    stream: target.stream.clone(),
                    lifecycle: target.lifecycle,
                    issuer: Some(issuer),
                    action,
                    key_count,
                })
            }
            Lifecycle::Sleeping => {
                // Keep existing identity registration intact for fast wake (SPEC.md §4.6).
                Ok(ReconcileOutcome {
                    stream: target.stream.clone(),
                    lifecycle: target.lifecycle,
                    issuer: None,
                    action: ReconcileAction::PreservedSleeping,
                    key_count: 0,
                })
            }
            Lifecycle::Detached => {
                let deletion = self
                    .adapter
                    .delete_stream_client_jwks(&target.stream, &issuer)
                    .await?;
                let action = match deletion {
                    DeleteOutcome::Deleted => ReconcileAction::Deleted,
                    DeleteOutcome::NotFound => ReconcileAction::AlreadyAbsent,
                };
                Ok(ReconcileOutcome {
                    stream: target.stream.clone(),
                    lifecycle: target.lifecycle,
                    issuer: Some(issuer),
                    action,
                    key_count: 0,
                })
            }
        }
    }

    /// Reconciles every Stream returned by `source`, isolating per-Stream errors so one failing
    /// Stream never blocks healthy Streams.
    pub async fn reconcile_all<S: StreamIdentitySource>(
        &self,
        source: &S,
    ) -> Result<ReconcilePassSummary, IdentityError> {
        let targets = source.list_streams().await?;
        let mut summary = ReconcilePassSummary::default();
        for target in &targets {
            match self.reconcile_stream(target).await {
                Ok(outcome) => summary.record_outcome(outcome.action),
                Err(_) => summary.errors += 1,
            }
        }
        log_pass_summary(&summary);
        Ok(summary)
    }

    /// Runs the event-driven + bounded-backoff retry + periodic resync reconciliation loop until
    /// `cancel_rx` signals `true` (on `SIGTERM` or leadership loss).
    pub async fn run_loop<S: StreamIdentitySource>(
        &self,
        source: &S,
        trigger_rx: &mut mpsc::Receiver<IdentityTrigger>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) {
        if *cancel_rx.borrow() {
            return;
        }

        tracing::info!(
            event = "identity_reconcile_loop_started",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            resync_interval_secs = self.config.resync_interval.as_secs(),
        );

        let mut pending_retries = BTreeMap::<StreamName, PendingRetry>::new();

        // Initial full reconciliation immediately upon leadership acquisition (also covers moved
        // Streams waking for the first time, SPEC.md §§4.6, 10.4).
        if !self
            .run_cancellable_full_pass(source, &mut pending_retries, cancel_rx)
            .await
        {
            tracing::info!(
                event = "identity_reconcile_loop_stopped",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            );
            return;
        }

        let mut ticker = tokio::time::interval_at(
            Instant::now() + self.config.resync_interval,
            self.config.resync_interval,
        );
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut triggers_open = true;

        loop {
            if *cancel_rx.borrow() {
                break;
            }

            let next_retry = next_retry_deadline(&pending_retries);

            tokio::select! {
                biased;
                () = wait_for_cancel(cancel_rx) => {
                    break;
                }
                maybe_trigger = trigger_rx.recv(), if triggers_open => {
                    match maybe_trigger {
                        Some(IdentityTrigger::Stream(target)) => {
                            if !self
                                .reconcile_one_cancellable(&target, &mut pending_retries, cancel_rx)
                                .await
                            {
                                break;
                            }
                        }
                        Some(IdentityTrigger::Gone(stream)) => {
                            pending_retries.remove(&stream);
                            tracing::info!(
                                event = "identity_stream_gone",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                stream = %stream,
                            );
                        }
                        Some(IdentityTrigger::FullResync) => {
                            if !self
                                .run_cancellable_full_pass(source, &mut pending_retries, cancel_rx)
                                .await
                            {
                                break;
                            }
                        }
                        None => {
                            triggers_open = false;
                        }
                    }
                }
                () = sleep_until_optional(next_retry), if next_retry.is_some() => {
                    let now = Instant::now();
                    let due: Vec<StreamIdentityTarget> = pending_retries
                        .values()
                        .filter(|entry| entry.next_at <= now)
                        .map(|entry| entry.target.clone())
                        .collect();
                    for target in due {
                        if !self
                            .reconcile_one_cancellable(&target, &mut pending_retries, cancel_rx)
                            .await
                        {
                            tracing::info!(
                                event = "identity_reconcile_loop_stopped",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            );
                            return;
                        }
                    }
                }
                _ = ticker.tick() => {
                    if !self
                        .run_cancellable_full_pass(source, &mut pending_retries, cancel_rx)
                        .await
                    {
                        break;
                    }
                }
            }
        }

        tracing::info!(
            event = "identity_reconcile_loop_stopped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        );
    }

    async fn reconcile_one_cancellable(
        &self,
        target: &StreamIdentityTarget,
        pending_retries: &mut BTreeMap<StreamName, PendingRetry>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> bool {
        if *cancel_rx.borrow() {
            return false;
        }
        tokio::select! {
            biased;
            () = wait_for_cancel(cancel_rx) => false,
            res = self.reconcile_stream(target) => {
                self.update_retry_schedule(target, &res, pending_retries);
                true
            }
        }
    }

    fn update_retry_schedule(
        &self,
        target: &StreamIdentityTarget,
        result: &Result<ReconcileOutcome, IdentityError>,
        pending_retries: &mut BTreeMap<StreamName, PendingRetry>,
    ) {
        match result {
            Ok(_) => {
                pending_retries.remove(&target.stream);
            }
            Err(err) if err.class() == ErrorClass::Unavailable => {
                let next_backoff = match pending_retries.get(&target.stream) {
                    Some(prev) => prev
                        .backoff
                        .saturating_mul(2)
                        .min(self.config.max_retry_backoff),
                    None => self.config.initial_retry_backoff,
                };
                pending_retries.insert(
                    target.stream.clone(),
                    PendingRetry {
                        target: target.clone(),
                        next_at: Instant::now() + next_backoff,
                        backoff: next_backoff,
                    },
                );
            }
            Err(_) => {
                // Non-retryable contract/policy failure (e.g., PrivateKeyMaterialRejected or
                // OwnershipConflict): do not spin-retry until the next explicit change or hourly pass.
                pending_retries.remove(&target.stream);
            }
        }
    }

    async fn run_cancellable_full_pass<S: StreamIdentitySource>(
        &self,
        source: &S,
        pending_retries: &mut BTreeMap<StreamName, PendingRetry>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> bool {
        let targets = tokio::select! {
            biased;
            () = wait_for_cancel(cancel_rx) => return false,
            res = source.list_streams() => match res {
                Ok(list) => list,
                Err(err) => {
                    tracing::error!(
                        event = "identity_stream_inventory_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    return true;
                }
            }
        };

        pending_retries.retain(|stream, _| targets.iter().any(|t| &t.stream == stream));
        let mut summary = ReconcilePassSummary::default();
        for target in &targets {
            if *cancel_rx.borrow() {
                return false;
            }
            let outcome_opt = tokio::select! {
                biased;
                () = wait_for_cancel(cancel_rx) => None,
                res = self.reconcile_stream(target) => {
                    self.update_retry_schedule(target, &res, pending_retries);
                    Some(res)
                }
            };
            let Some(res) = outcome_opt else {
                return false;
            };
            match res {
                Ok(outcome) => summary.record_outcome(outcome.action),
                Err(_) => summary.errors += 1,
            }
        }
        log_pass_summary(&summary);
        true
    }
}

/// Resolves ONLY when `cancel_rx` holds `true` or its sender has been dropped, never returning
/// early on a spurious `false` notification.
async fn wait_for_cancel(cancel_rx: &mut watch::Receiver<bool>) {
    loop {
        if *cancel_rx.borrow() {
            return;
        }
        if cancel_rx.changed().await.is_err() {
            return;
        }
    }
}

fn next_retry_deadline(pending: &BTreeMap<StreamName, PendingRetry>) -> Option<Instant> {
    pending.values().map(|entry| entry.next_at).min()
}

async fn sleep_until_optional(deadline: Option<Instant>) {
    if let Some(at) = deadline {
        tokio::time::sleep_until(at).await;
    } else {
        core::future::pending::<()>().await;
    }
}

fn log_pass_summary(summary: &ReconcilePassSummary) {
    tracing::info!(
        event = "identity_jwks_resync_pass_completed",
        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        reconciled = summary.reconciled,
        created = summary.created,
        updated = summary.updated,
        unchanged = summary.unchanged,
        preserved_sleeping = summary.preserved_sleeping,
        deleted = summary.deleted,
        already_absent = summary.already_absent,
        errors = summary.errors,
    );
}

/// [`LeaderWorker`] adapter wiring [`IdentityReconciler::run_loop`] into `serve.rs` leader
/// election so identity reconciliation runs ONLY while this controller holds the leader Lease
/// and stops cleanly on leadership loss or `SIGTERM`.
pub struct IdentityLeaderWorker<S, F, A> {
    reconciler: Arc<IdentityReconciler<F, A>>,
    source: Arc<S>,
    trigger_rx: Arc<AsyncMutex<mpsc::Receiver<IdentityTrigger>>>,
}

impl<S, F, A> IdentityLeaderWorker<S, F, A>
where
    S: StreamIdentitySource + 'static,
    F: VirtualJwksFetcher + 'static,
    A: IdentityAdapter + 'static,
{
    /// Constructs a leader-gated worker wrapping `reconciler`, `source`, and an event trigger
    /// receiver.
    #[must_use]
    pub fn new(
        reconciler: Arc<IdentityReconciler<F, A>>,
        source: Arc<S>,
        trigger_rx: mpsc::Receiver<IdentityTrigger>,
    ) -> Self {
        Self {
            reconciler,
            source,
            trigger_rx: Arc::new(AsyncMutex::new(trigger_rx)),
        }
    }
}

impl<S, F, A> LeaderWorker for IdentityLeaderWorker<S, F, A>
where
    S: StreamIdentitySource + 'static,
    F: VirtualJwksFetcher + 'static,
    A: IdentityAdapter + 'static,
{
    fn spawn_leader_loop(&self, mut cancel_rx: watch::Receiver<bool>) -> JoinHandle<()> {
        let reconciler = Arc::clone(&self.reconciler);
        let source = Arc::clone(&self.source);
        let trigger_rx = Arc::clone(&self.trigger_rx);
        tokio::spawn(async move {
            let mut guard = trigger_rx.lock().await;
            reconciler
                .run_loop(source.as_ref(), &mut guard, &mut cancel_rx)
                .await;
        })
    }
}

/// Concrete in-cluster [`IdentityLeaderWorker`] type wired to Kubernetes namespaces,
/// `vc-<name>-access` virtual `/openid/v1/jwks`, and [`KeycloakIdentityAdapter`].
pub type InClusterIdentityWorker = IdentityLeaderWorker<
    KubeStreamNamespaceSource,
    KubeVirtualJwksFetcher,
    KeycloakIdentityAdapter,
>;

/// Production assembly helper returning a ready-to-run [`InClusterIdentityWorker`] and its trigger
/// sender over the in-cluster host `kube::Client` and validated Keycloak/reconciler configs.
pub fn build_in_cluster_identity_worker(
    host_client: kube::Client,
    label_prefix: &str,
    reconciler_config: IdentityReconcilerConfig,
    keycloak_config: KeycloakAdapterConfig,
    trigger_buffer: usize,
) -> Result<(InClusterIdentityWorker, mpsc::Sender<IdentityTrigger>), IdentityError> {
    let source = Arc::new(KubeStreamNamespaceSource::new(
        host_client.clone(),
        label_prefix,
    )?);
    let fetcher = KubeVirtualJwksFetcher::new(host_client);
    let adapter = KeycloakIdentityAdapter::new(keycloak_config)?;
    let reconciler = Arc::new(IdentityReconciler::new(reconciler_config, fetcher, adapter));
    let (tx, rx) = mpsc::channel(trigger_buffer.max(1));
    let worker = IdentityLeaderWorker::new(reconciler, source, rx);
    Ok((worker, tx))
}

/// Default bounded capacity of the identity trigger channel *(Vorschlag)*.
pub const DEFAULT_IDENTITY_TRIGGER_BUFFER: usize = 64;

/// Maximum permitted identity periodic resync interval in seconds (24 hours, *(Vorschlag)*).
pub const MAX_IDENTITY_RESYNC_SECS: u64 = 86_400;

/// Maximum permitted identity CA bundle PEM size read from disk (1 MiB, *(Vorschlag)*).
const MAX_IDENTITY_CA_PEM_BYTES: u64 = 1024 * 1024;

/// Unified runtime configuration for the leader-scoped `WS6` identity JWKS reconciler inside
/// `workspace-controller serve` (`SPEC.md` §§4.2, 5.7, 7.1, `W7`, `W16`).
///
/// Requires zero kernel configuration and works identically in standalone and kernel-connected
/// installations.
#[derive(Debug, Clone)]
pub struct IdentityRuntimeConfig {
    label_prefix: String,
    reconciler: IdentityReconcilerConfig,
    keycloak: KeycloakAdapterConfig,
    trigger_buffer: usize,
}

impl IdentityRuntimeConfig {
    /// Constructs and validates an [`IdentityRuntimeConfig`], verifying `label_prefix`,
    /// `reconciler`, and `keycloak` endpoints/CA fail-closed without performing any network I/O.
    pub fn new(
        label_prefix: impl Into<String>,
        reconciler: IdentityReconcilerConfig,
        keycloak: KeycloakAdapterConfig,
    ) -> Result<Self, IdentityError> {
        let label_prefix = label_prefix.into();
        validate_dns_subdomain(&label_prefix).map_err(|reason| IdentityError::InvalidConfig {
            field: "labelPrefix",
            reason,
        })?;
        // Fail closed on malformed URLs, empty client IDs, or unparseable CA PEMs immediately at
        // configuration load time without requiring an active Tokio runtime.
        keycloak.validate()?;
        Ok(Self {
            label_prefix,
            reconciler,
            keycloak,
            trigger_buffer: DEFAULT_IDENTITY_TRIGGER_BUFFER,
        })
    }

    /// Loads optional `WS6` identity reconciler configuration from [`ControllerConfig`] and
    /// environment variables mirroring `installation.yaml` (`SPEC.md` §4.2, `W7`).
    ///
    /// Returns `Ok(None)` when `WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL` is unset (or
    /// `WORKSPACE_CONTROLLER_IDENTITY_ENABLED=false`) so minimal startup runs without identity
    /// reconciliation. Fails closed on partial or invalid configuration.
    pub fn from_controller_config_and_env<F>(
        _controller: &ControllerConfig,
        env_lookup: F,
    ) -> Result<Option<Self>, IdentityError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |key: &str| -> Option<String> {
            env_lookup(key).and_then(|raw| {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            })
        };

        let explicit_toggle = match non_empty("WORKSPACE_CONTROLLER_IDENTITY_ENABLED") {
            None => None,
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => {
                    return Err(IdentityError::InvalidConfig {
                        field: "identityEnabled",
                        reason: "must be a boolean (`true` or `false`)",
                    });
                }
            },
        };
        if explicit_toggle == Some(false) {
            return Ok(None);
        }

        let raw_admin_url = non_empty("WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL");
        if explicit_toggle.is_none() && raw_admin_url.is_none() {
            return Ok(None);
        }

        let admin_url = raw_admin_url.ok_or(IdentityError::InvalidConfig {
            field: "adminUrl",
            reason: "must be configured via WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL when identity reconciliation is enabled",
        })?;
        let label_prefix =
            non_empty("WORKSPACE_CONTROLLER_LABEL_PREFIX").ok_or(IdentityError::InvalidConfig {
                field: "labelPrefix",
                reason: "must be configured via WORKSPACE_CONTROLLER_LABEL_PREFIX when identity reconciliation is enabled",
            })?;
        let entry_domain =
            non_empty("WORKSPACE_CONTROLLER_ENTRY_DOMAIN").ok_or(IdentityError::InvalidConfig {
                field: "entryDomain",
                reason: "must be configured via WORKSPACE_CONTROLLER_ENTRY_DOMAIN when identity reconciliation is enabled",
            })?;
        let controller_client_id = non_empty("WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID").ok_or(
            IdentityError::InvalidConfig {
                field: "controllerClientId",
                reason: "must be configured via WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID when identity reconciliation is enabled",
            },
        )?;

        let mut keycloak = if let Some(token_endpoint) =
            non_empty("WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT")
        {
            KeycloakAdapterConfig::new(admin_url, token_endpoint, controller_client_id)
        } else if let Some(issuer) = non_empty("WORKSPACE_CONTROLLER_IDENTITY_ISSUER") {
            KeycloakAdapterConfig::from_installation(admin_url, &issuer, controller_client_id)
        } else {
            return Err(IdentityError::InvalidConfig {
                field: "tokenEndpoint",
                reason: "must configure WORKSPACE_CONTROLLER_IDENTITY_ISSUER or WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT when identity reconciliation is enabled",
            });
        };

        if let Some(sa_path) = non_empty("WORKSPACE_CONTROLLER_SA_TOKEN_FILE") {
            keycloak.sa_token_path = PathBuf::from(sa_path);
        } else {
            keycloak.sa_token_path = PathBuf::from(DEFAULT_SA_TOKEN_PATH);
        }

        if let Some(subject) = non_empty("WORKSPACE_CONTROLLER_IDENTITY_WORKLOAD_SUBJECT") {
            keycloak.workload_subject = subject;
        }

        let explicit_kernel_exchange_subject =
            non_empty("WORKSPACE_CONTROLLER_IDENTITY_KERNEL_EXCHANGE_SUBJECT");
        if let Some(ref subject) = explicit_kernel_exchange_subject {
            keycloak.kernel_exchange_subject.clone_from(subject);
        }

        let explicit_mcp_exchange_subject =
            non_empty("WORKSPACE_CONTROLLER_IDENTITY_MCP_EXCHANGE_SUBJECT");
        if let Some(ref subject) = explicit_mcp_exchange_subject {
            keycloak.mcp_exchange_subject.clone_from(subject);
        }

        if let Some(lowest_dc) = non_empty("WORKSPACE_CONTROLLER_LOWEST_DATA_CLASS") {
            keycloak.lowest_data_class = lowest_dc;
        }
        if let Some(hosted_clearance) = non_empty("WORKSPACE_CONTROLLER_HOSTED_MODEL_CLEARANCE") {
            keycloak.hosted_model_clearance = hosted_clearance;
        }

        if let Some(group_claim) = non_empty("WORKSPACE_CONTROLLER_IDENTITY_GROUP_CLAIM") {
            keycloak.group_claim = group_claim;
        }
        keycloak.factory_name = non_empty("WORKSPACE_CONTROLLER_FACTORY_NAME");
        if let Some(group_scheme) = non_empty("WORKSPACE_CONTROLLER_GROUP_SCHEME") {
            keycloak.group_scheme = group_scheme;
        }
        if let Some(raw_reconcile_groups) =
            non_empty("WORKSPACE_CONTROLLER_IDENTITY_RECONCILE_GROUPS")
        {
            keycloak.reconcile_realm_groups = match raw_reconcile_groups
                .to_ascii_lowercase()
                .as_str()
            {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(IdentityError::InvalidConfig {
                        field: "reconcileRealmGroups",
                        reason: "WORKSPACE_CONTROLLER_IDENTITY_RECONCILE_GROUPS must be a boolean (`true` or `false`)",
                    });
                }
            };
        }
        if let Some(raw_prune_groups) =
            non_empty("WORKSPACE_CONTROLLER_IDENTITY_PRUNE_STALE_GROUPS")
        {
            keycloak.prune_stale_realm_groups = match raw_prune_groups.to_ascii_lowercase().as_str()
            {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(IdentityError::InvalidConfig {
                        field: "pruneStaleRealmGroups",
                        reason: "WORKSPACE_CONTROLLER_IDENTITY_PRUNE_STALE_GROUPS must be a boolean (`true` or `false`)",
                    });
                }
            };
        }
        if let Some(raw_max_prunes) =
            non_empty("WORKSPACE_CONTROLLER_IDENTITY_MAX_GROUP_PRUNES_PER_PASS")
        {
            let parsed = raw_max_prunes
                .parse::<usize>()
                .ok()
                .filter(|v| (1..=MAX_ALLOWED_GROUP_PRUNES_PER_PASS).contains(v))
                .ok_or(IdentityError::InvalidConfig {
                    field: "maxGroupPrunesPerPass",
                    reason: "WORKSPACE_CONTROLLER_IDENTITY_MAX_GROUP_PRUNES_PER_PASS must be an integer in 1..=100",
                })?;
            keycloak.max_group_prunes_per_pass = parsed;
        }
        if let Some(raw_e_auth_sync) =
            non_empty("WORKSPACE_CONTROLLER_IDENTITY_E_AUTH_SYNC_ENABLED")
        {
            keycloak.e_auth_sync_enabled = match raw_e_auth_sync.to_ascii_lowercase().as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(IdentityError::InvalidConfig {
                        field: "eAuthSyncEnabled",
                        reason: "WORKSPACE_CONTROLLER_IDENTITY_E_AUTH_SYNC_ENABLED must be a boolean (`true` or `false`)",
                    });
                }
            };
        }
        if let Some(raw_max_member_prunes) =
            non_empty("WORKSPACE_CONTROLLER_IDENTITY_MAX_MEMBERSHIP_PRUNES_PER_PASS")
        {
            let parsed = raw_max_member_prunes
                .parse::<usize>()
                .ok()
                .filter(|v| (1..=MAX_ALLOWED_MEMBERSHIP_PRUNES_PER_PASS).contains(v))
                .ok_or(IdentityError::InvalidConfig {
                    field: "maxMembershipPrunesPerPass",
                    reason: "WORKSPACE_CONTROLLER_IDENTITY_MAX_MEMBERSHIP_PRUNES_PER_PASS must be an integer in 1..=500",
                })?;
            keycloak.max_membership_prunes_per_pass = parsed;
        }

        if let Some(raw_redirect_uris) =
            non_empty("WORKSPACE_CONTROLLER_IDENTITY_LOGIN_REDIRECT_URIS_JSON")
        {
            let parsed: Vec<String> = serde_json::from_str(&raw_redirect_uris).map_err(|_| {
                IdentityError::InvalidConfig {
                    field: "loginRedirectUris",
                    reason: "WORKSPACE_CONTROLLER_IDENTITY_LOGIN_REDIRECT_URIS_JSON must be a JSON array of redirect URI strings",
                }
            })?;
            keycloak.login_redirect_uris = parsed;
        }

        if let Some(tpl_raw) = non_empty("WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID_TEMPLATE") {
            keycloak.client_id_template = StreamClientIdTemplate::parse(&tpl_raw)?;
        }

        keycloak.app_domain = non_empty("WORKSPACE_CONTROLLER_APP_DOMAIN");
        if let Some(raw_port) = non_empty("WORKSPACE_CONTROLLER_CONNECT_ENTRY_PORT") {
            let port = raw_port.parse::<u16>().ok().filter(|&p| p >= 1).ok_or(
                IdentityError::InvalidConfig {
                    field: "appEntryPort",
                    reason: "WORKSPACE_CONTROLLER_CONNECT_ENTRY_PORT must be an integer between 1 and 65535",
                },
            )?;
            keycloak.app_entry_port = port;
        }

        if let Some(kernel_audience) = non_empty("WORKSPACE_CONTROLLER_KERNEL_AUDIENCE") {
            keycloak.kernel_audience = Some(kernel_audience);
        } else if explicit_kernel_exchange_subject.is_some() {
            return Err(IdentityError::InvalidConfig {
                field: "kernelExchangeSubject",
                reason: "WORKSPACE_CONTROLLER_IDENTITY_KERNEL_EXCHANGE_SUBJECT requires WORKSPACE_CONTROLLER_KERNEL_AUDIENCE",
            });
        } else if explicit_mcp_exchange_subject.is_some() {
            return Err(IdentityError::InvalidConfig {
                field: "mcpExchangeSubject",
                reason: "WORKSPACE_CONTROLLER_IDENTITY_MCP_EXCHANGE_SUBJECT requires WORKSPACE_CONTROLLER_KERNEL_AUDIENCE",
            });
        }

        if let Some(raw_host_service_audiences) =
            non_empty("WORKSPACE_CONTROLLER_HOST_SERVICE_AUDIENCES_JSON")
        {
            let parsed: Vec<HostServiceAudienceRule> =
                serde_json::from_str(&raw_host_service_audiences).map_err(|_| {
                    IdentityError::InvalidConfig {
                        field: "hostServiceAudiences",
                        reason: "WORKSPACE_CONTROLLER_HOST_SERVICE_AUDIENCES_JSON must be a JSON array of {alias, audience, streams?, workloadNamespace?} objects",
                    }
                })?;
            if keycloak.kernel_audience.is_none() && !parsed.is_empty() {
                return Err(IdentityError::InvalidConfig {
                    field: "hostServiceAudiences",
                    reason: "WORKSPACE_CONTROLLER_HOST_SERVICE_AUDIENCES_JSON requires WORKSPACE_CONTROLLER_KERNEL_AUDIENCE",
                });
            }
            keycloak.host_service_audiences = parsed;
        }

        if let Some(ca_path) = non_empty("WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE") {
            let file = File::open(&ca_path).map_err(|_| IdentityError::InvalidConfig {
                field: "caCertPem",
                reason: "identity CA bundle file could not be read",
            })?;
            let meta = file.metadata().map_err(|_| IdentityError::InvalidConfig {
                field: "caCertPem",
                reason: "identity CA bundle file could not be read",
            })?;
            if !meta.file_type().is_file() {
                return Err(IdentityError::InvalidConfig {
                    field: "caCertPem",
                    reason: "identity CA bundle path must be a regular file",
                });
            }
            if meta.len() > MAX_IDENTITY_CA_PEM_BYTES {
                return Err(IdentityError::InvalidConfig {
                    field: "caCertPem",
                    reason: "identity CA bundle file must be non-empty and <= 1 MiB",
                });
            }
            let mut bytes = Vec::new();
            file.take(MAX_IDENTITY_CA_PEM_BYTES.saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(|_| IdentityError::InvalidConfig {
                    field: "caCertPem",
                    reason: "identity CA bundle file could not be read",
                })?;
            if bytes.is_empty() || bytes.len() as u64 > MAX_IDENTITY_CA_PEM_BYTES {
                return Err(IdentityError::InvalidConfig {
                    field: "caCertPem",
                    reason: "identity CA bundle file must be non-empty and <= 1 MiB",
                });
            }
            keycloak.ca_cert_pem = Some(bytes);
        } else if let Some(raw_inline_pem) = env_lookup("WORKSPACE_CONTROLLER_IDENTITY_CA_PEM")
            && !raw_inline_pem.trim().is_empty()
        {
            if raw_inline_pem.len() > workspace_model::quantities::MAX_CA_BUNDLE_BYTES {
                return Err(IdentityError::InvalidConfig {
                    field: "caCertPem",
                    reason: "inline identity CA PEM exceeds 65536 bytes",
                });
            }
            keycloak.ca_cert_pem = Some(raw_inline_pem.into_bytes());
        }

        let mut reconciler = IdentityReconcilerConfig::new(entry_domain)?;
        if let Some(raw_secs) = non_empty("WORKSPACE_CONTROLLER_IDENTITY_RESYNC_SECS") {
            let secs = raw_secs
                .parse::<u64>()
                .map_err(|_| IdentityError::InvalidConfig {
                    field: "resyncInterval",
                    reason: "must be an integer between 1 and 86400 seconds",
                })?;
            if secs == 0 || secs > MAX_IDENTITY_RESYNC_SECS {
                return Err(IdentityError::InvalidConfig {
                    field: "resyncInterval",
                    reason: "must be an integer between 1 and 86400 seconds",
                });
            }
            reconciler = reconciler.with_resync_interval(Duration::from_secs(secs))?;
        }

        Self::new(label_prefix, reconciler, keycloak).map(Some)
    }

    /// Layer label prefix (`installation.labelPrefix`).
    #[must_use]
    pub fn label_prefix(&self) -> &str {
        &self.label_prefix
    }

    /// Validated reconciler configuration.
    #[must_use]
    pub const fn reconciler(&self) -> &IdentityReconcilerConfig {
        &self.reconciler
    }

    /// Validated Keycloak adapter configuration.
    #[must_use]
    pub const fn keycloak(&self) -> &KeycloakAdapterConfig {
        &self.keycloak
    }

    /// Event trigger channel capacity.
    #[must_use]
    pub const fn trigger_buffer(&self) -> usize {
        self.trigger_buffer
    }
}

/// Maps an [`IdentityError`] into [`LifecycleError::IdentityCheckFailed`], preserving its
/// [`ErrorClass`] (`Invalid` vs `Unavailable`) and optional HTTP status code without embedding any
/// secrets, bearer tokens, or raw response bodies.
fn identity_error_to_lifecycle_error(err: &IdentityError) -> LifecycleError {
    let status_code = match err {
        IdentityError::VirtualAccessSecretUnavailable { status_code, .. }
        | IdentityError::VirtualJwksFetchFailed { status_code, .. }
        | IdentityError::TokenExchangeFailed { status_code, .. }
        | IdentityError::AdminApiFailed { status_code, .. }
        | IdentityError::StreamInventoryFailed { status_code } => *status_code,
        IdentityError::InvalidConfig { .. }
        | IdentityError::PrivateKeyMaterialRejected { .. }
        | IdentityError::InvalidJwks { .. }
        | IdentityError::InsecureTlsConfig { .. }
        | IdentityError::ResponseTooLarge { .. }
        | IdentityError::VirtualAccessSecretInvalid { .. }
        | IdentityError::ProjectedTokenUnavailable { .. }
        | IdentityError::OwnershipConflict { .. }
        | IdentityError::ForbiddenRealmGroup { .. }
        | IdentityError::SerializationFailed { .. } => None,
    };
    LifecycleError::IdentityCheckFailed {
        code: err.code(),
        class: err.class(),
        status_code,
    }
}

/// Builds a read-only [`IdentityPruneCheckFn`] backed by [`KeycloakIdentityAdapter`] for `WS7`
/// detached-prune verification (`SPEC.md` §§4.6, 5.7, 7.1, 10.4; `W16`, `W36`).
///
/// Validates `config` and constructs the verified TLS Keycloak client eagerly so invalid identity
/// configuration fails closed at startup. On each inspection, checks all three owned Keycloak
/// registrations (`stream-<name>` IdP, `stream-<name>` workload client, and `stream-<name>-login`
/// PKCE login client) for `https://sa.<stream>.<entry.domain>`:
/// - returns `Ok(Some(ObjectRef::cluster("IdentityRegistration", client_id)))` when any owned
///   registration is still present;
/// - returns `Ok(None)` when all owned registrations are absent (including when another
///   installation's issuer owns same-named objects in a shared realm per §10.4);
/// - returns `Err(LifecycleError::IdentityCheckFailed { .. })` on any identity-service error,
///   failing closed with the underlying `ErrorClass` preserved and zero secrets in error text.
pub fn build_keycloak_identity_prune_checker(
    config: &IdentityRuntimeConfig,
) -> Result<IdentityPruneCheckFn, IdentityError> {
    let adapter = Arc::new(KeycloakIdentityAdapter::new(config.keycloak().clone())?);
    let entry_domain = Arc::<str>::from(config.reconciler().entry_domain.as_str());
    Ok(Arc::new(move |stream: StreamName| {
        let adapter = Arc::clone(&adapter);
        let entry_domain = Arc::clone(&entry_domain);
        Box::pin(async move {
            let issuer = StreamSaIssuer::for_stream(&stream, &entry_domain)
                .map_err(|err| identity_error_to_lifecycle_error(&err))?;
            let remaining_id = adapter
                .find_remaining_stream_registration(&stream, &issuer)
                .await
                .map_err(|err| identity_error_to_lifecycle_error(&err))?;
            Ok(remaining_id.map(|id| ObjectRef::cluster("IdentityRegistration", id)))
        })
    }))
}

/// Spawns the leader-scoped Kubernetes `WS6` identity JWKS reconciler task.
///
/// Exits cleanly as soon as `shutdown_rx` signals `true` or closes (on `SIGTERM` or leadership
/// step-down).
pub fn spawn_kube_identity_reconciler(
    host_client: kube::Client,
    config: IdentityRuntimeConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, IdentityError> {
    spawn_kube_identity_reconciler_with_authority_projection(host_client, config, None, shutdown_rx)
}

/// Spawns the leader-scoped Kubernetes `WS6` identity JWKS reconciler task with an optional live
/// `e_auth` authority projection client (`POST /v1/authority/directory`, `SPEC.md` §7.1, `D-12`).
///
/// Fails closed if `config.keycloak().e_auth_sync_enabled` is `true` while `authority_projection`
/// is `None`.
pub fn spawn_kube_identity_reconciler_with_authority_projection(
    host_client: kube::Client,
    config: IdentityRuntimeConfig,
    authority_projection: Option<Arc<dyn AuthorityProjectionSource>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, IdentityError> {
    if config.keycloak().e_auth_sync_enabled && authority_projection.is_none() {
        return Err(IdentityError::InvalidConfig {
            field: "eAuthSyncEnabled",
            reason: "e_auth group projection sync requires an authority projection client",
        });
    }
    let source = KubeStreamNamespaceSource::new(host_client.clone(), config.label_prefix())?;
    let fetcher = KubeVirtualJwksFetcher::new(host_client);
    let mut adapter = KeycloakIdentityAdapter::new(config.keycloak().clone())?;
    if let Some(projection_source) = authority_projection {
        adapter = adapter.with_authority_projection_source(projection_source);
    }
    let reconciler = IdentityReconciler::new(config.reconciler().clone(), fetcher, adapter);
    let (trigger_tx, mut trigger_rx) = mpsc::channel(config.trigger_buffer().max(1));
    let mut poll_cancel_rx = shutdown_rx.clone();

    tracing::info!(
        event = "identity_reconciler_started",
        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        entry_domain = %config.reconciler().entry_domain,
        resync_secs = config.reconciler().resync_interval.as_secs(),
        prune_stale_realm_groups = config.keycloak().prune_stale_realm_groups,
        e_auth_sync_enabled = config.keycloak().e_auth_sync_enabled,
    );

    Ok(tokio::spawn(async move {
        let seen = tokio::select! {
            biased;
            () = wait_for_cancel(&mut poll_cancel_rx) => return,
            seen = seed_access(&source) => seen,
        };
        tokio::join!(
            send_access_changes(
                &source,
                &trigger_tx,
                DEFAULT_ACCESS_POLL_INTERVAL,
                seen,
                &mut poll_cancel_rx,
            ),
            reconciler.run_loop(&source, &mut trigger_rx, &mut shutdown_rx),
        );
    }))
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::{ContainerStatus, PodCondition, PodStatus};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use super::*;

    fn control_plane_pod(uid: &str, ready: &str, restarts: i32) -> Pod {
        Pod {
            metadata: ObjectMeta {
                uid: Some(uid.to_owned()),
                ..ObjectMeta::default()
            },
            status: Some(PodStatus {
                conditions: Some(vec![PodCondition {
                    type_: "Ready".to_owned(),
                    status: ready.to_owned(),
                    ..PodCondition::default()
                }]),
                container_statuses: Some(vec![ContainerStatus {
                    name: "syncer".to_owned(),
                    restart_count: restarts,
                    ..ContainerStatus::default()
                }]),
                ..PodStatus::default()
            }),
            ..Pod::default()
        }
    }

    #[test]
    fn access_observation_changes_on_restart_and_readiness_but_not_otherwise() {
        let pod = control_plane_pod;
        let before = access_observation(Some("7"), &[&pod("u1", "True", 0)]);
        assert_eq!(before.as_deref(), Some("7/u1:true:0"));
        assert_eq!(
            access_observation(Some("7"), &[&pod("u1", "True", 0)]),
            before
        );
        // A container restarted in place keeps the pod and counts up.
        let in_place = access_observation(Some("7"), &[&pod("u1", "True", 1)]);
        assert_ne!(in_place, before);
        // A restarted control plane is a new pod, first not ready, then ready.
        let starting = access_observation(Some("7"), &[&pod("u2", "False", 0)]);
        let restarted = access_observation(Some("7"), &[&pod("u2", "True", 0)]);
        assert_ne!(starting, before);
        assert_ne!(restarted, starting);
        assert_ne!(
            access_observation(Some("8"), &[&pod("u2", "True", 0)]),
            restarted
        );
        assert_eq!(access_observation(None, &[&pod("u2", "True", 0)]), None);
        assert_eq!(access_observation(Some("8"), &[]).as_deref(), Some("8/"));
    }

    #[test]
    fn terminal_label_enables_apps_login_client_reconciliation() {
        let mut labels = BTreeMap::new();
        labels.insert("ws.kestrel.example/stream".to_owned(), "orchard".to_owned());
        labels.insert(
            "ws.kestrel.example/lifecycle".to_owned(),
            "active".to_owned(),
        );
        labels.insert("ws.kestrel.example/terminal".to_owned(), "true".to_owned());
        let ns = Namespace {
            metadata: ObjectMeta {
                name: Some("stream-orchard".to_owned()),
                labels: Some(labels.clone()),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };
        let target = parse_stream_namespace_target_for_prefix("ws.kestrel.example", &ns).unwrap();
        assert!(target.applications);
        assert_eq!(target.stream.as_str(), "orchard");

        let mut bad_labels = labels.clone();
        bad_labels.insert("ws.kestrel.example/terminal".to_owned(), "bogus".to_owned());
        let bad_ns = Namespace {
            metadata: ObjectMeta {
                name: Some("stream-orchard".to_owned()),
                labels: Some(bad_labels),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };
        assert!(parse_stream_namespace_target_for_prefix("ws.kestrel.example", &bad_ns).is_none());

        // W5 fail-closed guard: terminal: true + isolated-confirmation-origin: true must be skipped.
        let mut conflict_labels = labels;
        conflict_labels.insert(
            "ws.kestrel.example/isolated-confirmation-origin".to_owned(),
            "true".to_owned(),
        );
        let conflict_ns = Namespace {
            metadata: ObjectMeta {
                name: Some("stream-orchard".to_owned()),
                labels: Some(conflict_labels),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };
        assert!(
            parse_stream_namespace_target_for_prefix("ws.kestrel.example", &conflict_ns).is_none()
        );
    }

    #[test]
    fn parses_application_roles_and_terminal_roles_for_realm_group_reconciliation() {
        let mut labels = BTreeMap::new();
        labels.insert("ws.kestrel.example/stream".to_owned(), "orchard".to_owned());
        labels.insert(
            "ws.kestrel.example/lifecycle".to_owned(),
            "active".to_owned(),
        );
        labels.insert(
            "ws.kestrel.example/applications".to_owned(),
            "true".to_owned(),
        );
        let mut anns = BTreeMap::new();
        anns.insert(
            "ws.kestrel.example/application-roles-json".to_owned(),
            r#"["admin","reviewer","analyst"]"#.to_owned(),
        );
        let ns = Namespace {
            metadata: ObjectMeta {
                name: Some("stream-orchard".to_owned()),
                labels: Some(labels.clone()),
                annotations: Some(anns),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };
        let target = parse_stream_namespace_target_for_prefix("ws.kestrel.example", &ns).unwrap();
        assert!(target.applications);
        assert!(target.mcp.is_none());
        assert_eq!(
            target.application_roles,
            vec![
                "admin".to_owned(),
                "analyst".to_owned(),
                "reviewer".to_owned()
            ]
        );

        // Terminal-only Stream extracts terminal-json roles for canonical Realm Group reconciliation.
        let mut term_labels = BTreeMap::new();
        term_labels.insert("ws.kestrel.example/stream".to_owned(), "orchard".to_owned());
        term_labels.insert(
            "ws.kestrel.example/lifecycle".to_owned(),
            "active".to_owned(),
        );
        term_labels.insert("ws.kestrel.example/terminal".to_owned(), "true".to_owned());
        let mut term_anns = BTreeMap::new();
        term_anns.insert(
            "ws.kestrel.example/terminal-json".to_owned(),
            r#"{"service":"shell","roles":["admin","operator"]}"#.to_owned(),
        );
        let term_ns = Namespace {
            metadata: ObjectMeta {
                name: Some("stream-orchard".to_owned()),
                labels: Some(term_labels),
                annotations: Some(term_anns),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };
        let term_target =
            parse_stream_namespace_target_for_prefix("ws.kestrel.example", &term_ns).unwrap();
        assert_eq!(
            term_target.application_roles,
            vec!["admin".to_owned(), "operator".to_owned()]
        );

        // Free-string path, traversal, or denied role in application-roles-json keeps the Stream
        // in inventory for workload JWKS rotation while failing MCP and role reconciliation closed.
        for bad_raw in [
            r#"["../forgejo"]"#,
            r#"["forgejo"]"#,
            r#"["realm-management"]"#,
        ] {
            let mut bad_anns = BTreeMap::new();
            bad_anns.insert(
                "ws.kestrel.example/application-roles-json".to_owned(),
                bad_raw.to_owned(),
            );
            let mut mcp_labels = labels.clone();
            mcp_labels.insert("ws.kestrel.example/mcp".to_owned(), "true".to_owned());
            let bad_ns = Namespace {
                metadata: ObjectMeta {
                    name: Some("stream-orchard".to_owned()),
                    labels: Some(mcp_labels),
                    annotations: Some(bad_anns),
                    ..ObjectMeta::default()
                },
                ..Namespace::default()
            };
            let degraded = parse_stream_namespace_target_for_prefix("ws.kestrel.example", &bad_ns)
                .expect("Stream must remain in identity inventory so JWKS rotation never stalls");
            assert!(degraded.application_roles.is_empty());
            assert!(degraded.mcp.is_none());
        }
    }
}
