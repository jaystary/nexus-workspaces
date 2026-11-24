//! Sleeping/detached synced-pod cleanup reconciler and `W37` RBAC guard (`SPEC.md` §§4.4, 4.6,
//! 5.5 A7, 5.6; `W33`, `W36`, `W37`, `U2`, `U3`).
//!
//! Feature: WS7
//!
//! Enforces three safety invariants:
//! 1. **Zero-control-plane gate:** while a Stream is `sleeping` or `detached`, synced host pods
//!    are deleted ONLY after zero active control-plane pods (`vc-<name>-*`) remain in
//!    `stream-<name>`, preventing the syncer from immediately recreating deleted pods.
//! 2. **Strict syncer-marker scoping (`U3`, `A7`):** deletes ONLY pods in `stream-<name>`
//!    carrying `vcluster.loft.sh/managed-by: vc-<name>` (never bare `<name>`, never control-plane
//!    pods, never host-side CoreDNS or snapshot jobs) with `grace_period_seconds <= 30`.
//! 3. **Hard structural `W37` protection:** [`HostCleanupStore`] and [`KubeHostCleanupStore`]
//!    expose exclusively `list_pods` and `delete_pod` — structurally impossible to delete
//!    `Namespace`, `PersistentVolumeClaim`, `PersistentVolume`, `Service`, or `Secret` — and
//!    [`verify_rbac_rules_w37`] verifies zero `delete` verbs on `namespaces`,
//!    `persistentvolumeclaims`, or `persistentvolumes`.

use core::fmt;
use core::future::Future;
use core::str::FromStr;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Namespace, Pod};
use k8s_openapi::api::rbac::v1::PolicyRule;
use kube::Api;
use kube::api::{DeleteParams, ListParams, Preconditions};
use opentelemetry::trace::{Span, SpanKind, Tracer};
use opentelemetry::{KeyValue, global};
use workspace_model::config::ControllerConfig;
use workspace_model::domain::{DnsLabel, Lifecycle, StreamName, validate_dns_label};
use workspace_model::{LOCAL_OPERATIONAL_TASK_LABEL, STREAM_NAMESPACE_PREFIX};

/// vCluster syncer marker label placed on every synced workload pod (`SPEC.md` §4.4, `U3`).
pub const VCLUSTER_MANAGED_BY_LABEL_KEY: &str = "vcluster.loft.sh/managed-by";

/// vCluster virtual-namespace label placed on every synced workload pod (`SPEC.md` §4.4, `U3`).
pub const VCLUSTER_NAMESPACE_LABEL_KEY: &str = "vcluster.loft.sh/namespace";

/// Maximum termination grace period allowed by admission rule `A7` (`SPEC.md` §5.5 *(Vorschlag)*).
pub const MAX_POD_GRACE_PERIOD_SECS: u32 = 30;

/// Default termination grace period passed to pod deletion (`<= MAX_POD_GRACE_PERIOD_SECS`).
pub const DEFAULT_POD_GRACE_PERIOD_SECS: u32 = 30;

/// Default periodic lifecycle cleanup & prune-status interval in seconds *(Vorschlag)*.
pub const DEFAULT_LIFECYCLE_RESYNC_SECS: u64 = 30;

/// Minimum permitted lifecycle resync interval in seconds *(Vorschlag)*.
pub const MIN_LIFECYCLE_RESYNC_SECS: u64 = 5;

/// Maximum permitted lifecycle resync interval in seconds *(Vorschlag)*.
pub const MAX_LIFECYCLE_RESYNC_SECS: u64 = 3_600;

/// Default requeue delay when a sleeping/detached Stream still has an active control-plane pod
/// *(Vorschlag)*.
pub const DEFAULT_CONTROL_PLANE_REQUEUE_SECS: u64 = 5;

/// Maximum permitted requeue delay in seconds *(Vorschlag)*.
pub const MAX_CONTROL_PLANE_REQUEUE_SECS: u64 = 300;

/// Maximum DNS subdomain length in Kubernetes label prefixes (`<= 253` bytes).
const MAX_LABEL_PREFIX_LEN: usize = 253;

/// Typed error for lifecycle pod cleanup, detached-prune inspection, and `W37` RBAC verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    ScopeViolation {
        namespace: String,
        reason: &'static str,
    },
    GracePeriodExceeded {
        requested: u32,
        max: u32,
    },
    ForbiddenRbacVerb {
        resource: String,
        verb: String,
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

impl LifecycleError {
    /// Stable machine-readable error code for structured logs.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "lifecycle-config-invalid",
            Self::ScopeViolation { .. } => "lifecycle-scope-violation",
            Self::GracePeriodExceeded { .. } => "lifecycle-grace-period-exceeded",
            Self::ForbiddenRbacVerb { .. } => "lifecycle-w37-forbidden-rbac-verb",
            Self::StoreRejected { .. } => "lifecycle-store-rejected",
            Self::StoreUnavailable { .. } => "lifecycle-store-unavailable",
        }
    }

    /// Classifies non-retryable violations (`Invalid`) vs transient API failures (`Unavailable`).
    #[must_use]
    pub const fn class(&self) -> workspace_model::error::ErrorClass {
        match self {
            Self::InvalidConfig { .. }
            | Self::ScopeViolation { .. }
            | Self::GracePeriodExceeded { .. }
            | Self::ForbiddenRbacVerb { .. }
            | Self::StoreRejected { .. } => workspace_model::error::ErrorClass::Invalid,
            Self::StoreUnavailable { .. } => workspace_model::error::ErrorClass::Unavailable,
        }
    }
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid lifecycle configuration `{field}`: {reason}")
            }
            Self::ScopeViolation { namespace, reason } => {
                write!(
                    f,
                    "lifecycle pod cleanup refused targeting namespace `{namespace}`: {reason}"
                )
            }
            Self::GracePeriodExceeded { requested, max } => write!(
                f,
                "requested pod termination grace period {requested}s exceeds rule A7 maximum {max}s"
            ),
            Self::ForbiddenRbacVerb { resource, verb } => write!(
                f,
                "W37 violation: controller RBAC grants forbidden verb `{verb}` on protected resource `{resource}`"
            ),
            Self::StoreRejected {
                operation,
                status_code,
                reason,
            } => write!(
                f,
                "Kubernetes lifecycle store operation `{operation}` rejected ({status_code} {reason})"
            ),
            Self::StoreUnavailable {
                operation,
                status_code: Some(code),
            } => write!(
                f,
                "Kubernetes lifecycle store operation `{operation}` unavailable (HTTP {code})"
            ),
            Self::StoreUnavailable {
                operation,
                status_code: None,
            } => write!(
                f,
                "Kubernetes lifecycle store operation `{operation}` unavailable"
            ),
        }
    }
}

impl core::error::Error for LifecycleError {}

/// Universal configuration for sleeping/detached pod cleanup and detached prune reporting (`W7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleConfig {
    installation_name: DnsLabel,
    label_prefix: String,
    delivery_namespace: Option<DnsLabel>,
    pod_grace_period_secs: u32,
    resync_interval: Duration,
    requeue_delay: Duration,
    check_delivery_cluster_secret: bool,
    allow_missing_crds: bool,
}

impl LifecycleConfig {
    /// Constructs and validates a [`LifecycleConfig`], enforcing `pod_grace_period_secs <= 30`
    /// (`SPEC.md` §5.5 rule `A7`).
    pub fn new(
        installation_name: DnsLabel,
        label_prefix: impl Into<String>,
        delivery_namespace: Option<DnsLabel>,
        pod_grace_period_secs: u32,
        resync_interval: Duration,
        requeue_delay: Duration,
    ) -> Result<Self, LifecycleError> {
        let label_prefix = label_prefix.into();
        validate_dns_subdomain(&label_prefix).map_err(|reason| LifecycleError::InvalidConfig {
            field: "labelPrefix",
            reason,
        })?;

        if pod_grace_period_secs > MAX_POD_GRACE_PERIOD_SECS {
            return Err(LifecycleError::GracePeriodExceeded {
                requested: pod_grace_period_secs,
                max: MAX_POD_GRACE_PERIOD_SECS,
            });
        }

        let resync_secs = resync_interval.as_secs();
        if resync_interval.subsec_nanos() != 0
            || !(MIN_LIFECYCLE_RESYNC_SECS..=MAX_LIFECYCLE_RESYNC_SECS).contains(&resync_secs)
        {
            return Err(LifecycleError::InvalidConfig {
                field: "resyncInterval",
                reason: "must be a whole number of seconds between 5 and 3600",
            });
        }

        let requeue_secs = requeue_delay.as_secs();
        if requeue_delay.is_zero() || requeue_secs > MAX_CONTROL_PLANE_REQUEUE_SECS {
            return Err(LifecycleError::InvalidConfig {
                field: "requeueDelay",
                reason: "must be greater than zero and at most 300 seconds",
            });
        }

        Ok(Self {
            installation_name,
            label_prefix,
            delivery_namespace,
            pod_grace_period_secs,
            resync_interval,
            requeue_delay,
            // Under SPEC.md §5.6 item (3) the controller holds no `get`/`list` on Secrets in
            // `delivery.namespace`; disabled by default so live checks never hit 403 Forbidden.
            check_delivery_cluster_secret: false,
            allow_missing_crds: false,
        })
    }

    /// Configures whether the detached prune inspector also reads `workspace-cluster-<name>`
    /// Secrets in `delivery.namespace` (defaults to `false` per `SPEC.md` §5.6 item 3).
    #[must_use]
    pub const fn with_check_delivery_cluster_secret(mut self, enabled: bool) -> Self {
        self.check_delivery_cluster_secret = enabled;
        self
    }

    /// Configures whether missing optional CRD groups (`404 Not Found` on CRD API paths) are
    /// treated as having zero objects (defaults to `false` — fail closed).
    #[must_use]
    pub const fn with_allow_missing_crds(mut self, allow: bool) -> Self {
        self.allow_missing_crds = allow;
        self
    }

    /// Loads optional lifecycle reconciler configuration from [`ControllerConfig`] and environment
    /// variables.
    ///
    /// Returns `Ok(None)` when `WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED` is unset or `"false"`.
    /// When enabled, fails closed if `installation_name`, `WORKSPACE_CONTROLLER_LABEL_PREFIX`, or
    /// timing/grace-period bounds are missing or invalid (`W7`, `A7`).
    pub fn from_controller_config_and_env<F>(
        controller: &ControllerConfig,
        env_lookup: F,
    ) -> Result<Option<Self>, LifecycleError>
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

        let enabled = match non_empty("WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED") {
            None => false,
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(LifecycleError::InvalidConfig {
                        field: "lifecycleEnabled",
                        reason: "must be a boolean (`true` or `false`)",
                    });
                }
            },
        };
        if !enabled {
            return Ok(None);
        }

        let installation_name = match controller.installation_name.clone() {
            Some(name) => name,
            None => {
                let raw = non_empty("WORKSPACE_CONTROLLER_INSTALLATION_NAME").ok_or(
                    LifecycleError::InvalidConfig {
                        field: "installationName",
                        reason: "must be configured when lifecycle reconciliation is enabled",
                    },
                )?;
                DnsLabel::parse(&raw, "installationName").map_err(|_| {
                    LifecycleError::InvalidConfig {
                        field: "installationName",
                        reason: "must be a valid lowercase RFC 1123 DNS label (1..=63 characters)",
                    }
                })?
            }
        };

        let label_prefix =
            non_empty("WORKSPACE_CONTROLLER_LABEL_PREFIX").ok_or(LifecycleError::InvalidConfig {
                field: "labelPrefix",
                reason: "must be configured via WORKSPACE_CONTROLLER_LABEL_PREFIX when lifecycle reconciliation is enabled",
            })?;

        let delivery_namespace = match non_empty("WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE") {
            Some(raw) => Some(DnsLabel::parse(&raw, "deliveryNamespace").map_err(|_| {
                LifecycleError::InvalidConfig {
                    field: "deliveryNamespace",
                    reason: "must be a valid lowercase RFC 1123 DNS label (1..=63 characters)",
                }
            })?),
            None => None,
        };

        let grace_secs = match non_empty("WORKSPACE_CONTROLLER_POD_GRACE_PERIOD_SECS") {
            Some(raw) => raw
                .parse::<u32>()
                .map_err(|_| LifecycleError::InvalidConfig {
                    field: "podGracePeriodSecs",
                    reason: "must be an integer between 0 and 30 seconds",
                })?,
            None => DEFAULT_POD_GRACE_PERIOD_SECS,
        };

        let resync_secs = match non_empty("WORKSPACE_CONTROLLER_LIFECYCLE_RESYNC_SECS") {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| LifecycleError::InvalidConfig {
                    field: "resyncInterval",
                    reason: "must be an integer between 5 and 3600 seconds",
                })?,
            None => DEFAULT_LIFECYCLE_RESYNC_SECS,
        };

        let requeue_secs = match non_empty("WORKSPACE_CONTROLLER_LIFECYCLE_REQUEUE_SECS") {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| LifecycleError::InvalidConfig {
                    field: "requeueDelay",
                    reason: "must be an integer between 1 and 300 seconds",
                })?,
            None => DEFAULT_CONTROL_PLANE_REQUEUE_SECS,
        };

        let cfg = Self::new(
            installation_name,
            label_prefix,
            delivery_namespace,
            grace_secs,
            Duration::from_secs(resync_secs),
            Duration::from_secs(requeue_secs),
        )?;
        Ok(Some(cfg))
    }

    /// Installation identifier (`installation.name`).
    #[must_use]
    pub const fn installation_name(&self) -> &DnsLabel {
        &self.installation_name
    }

    /// Configured layer label prefix (`installation.labelPrefix`).
    #[must_use]
    pub fn label_prefix(&self) -> &str {
        &self.label_prefix
    }

    /// Optional delivery namespace for cross-namespace `Application`/`AppProject` prune checks.
    #[must_use]
    pub const fn delivery_namespace(&self) -> Option<&DnsLabel> {
        self.delivery_namespace.as_ref()
    }

    /// Bounded pod termination grace period (`<= 30`s per rule `A7`).
    #[must_use]
    pub const fn pod_grace_period_secs(&self) -> u32 {
        self.pod_grace_period_secs
    }

    /// Periodic full reconciliation interval.
    #[must_use]
    pub const fn resync_interval(&self) -> Duration {
        self.resync_interval
    }

    /// Requeue delay when waiting for a control-plane pod to stop.
    #[must_use]
    pub const fn requeue_delay(&self) -> Duration {
        self.requeue_delay
    }

    /// Whether detached prune inspection checks `delivery.namespace` cluster Secrets.
    #[must_use]
    pub const fn check_delivery_cluster_secret(&self) -> bool {
        self.check_delivery_cluster_secret
    }

    /// Whether detached prune inspection treats missing optional CRDs (`404`) as absent.
    #[must_use]
    pub const fn allow_missing_crds(&self) -> bool {
        self.allow_missing_crds
    }

    /// Stream label key: `<labelPrefix>/stream`.
    #[must_use]
    pub fn stream_label_key(&self) -> String {
        format!("{}/stream", self.label_prefix)
    }

    /// Installation label key: `<labelPrefix>/installation`.
    #[must_use]
    pub fn installation_label_key(&self) -> String {
        format!("{}/installation", self.label_prefix)
    }

    /// Lifecycle label key: `<labelPrefix>/lifecycle`.
    #[must_use]
    pub fn lifecycle_label_key(&self) -> String {
        format!("{}/lifecycle", self.label_prefix)
    }
}

fn validate_dns_subdomain(value: &str) -> Result<(), &'static str> {
    if value.is_empty() || value.len() > MAX_LABEL_PREFIX_LEN {
        return Err("must be a non-empty DNS subdomain of at most 253 characters");
    }
    for label in value.split('.') {
        if validate_dns_label(label, 63).is_err() {
            return Err("every dot-separated segment must be a valid lowercase RFC 1123 DNS label");
        }
    }
    Ok(())
}

/// Observed runtime state of a declared Stream namespace on the host cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleStreamSnapshot {
    pub name: StreamName,
    pub namespace: String,
    pub lifecycle: Lifecycle,
}

/// Read-only discovery boundary for Stream namespaces on the host cluster (`SPEC.md` §5.6).
pub trait LifecycleStreamDiscovery: Send + Sync {
    /// Lists all valid Stream namespaces belonging to this installation.
    fn list_streams(
        &self,
    ) -> impl Future<Output = Result<Vec<LifecycleStreamSnapshot>, LifecycleError>> + Send;

    /// Fetches a single Stream's snapshot, or `Ok(None)` if absent, terminating, or invalid.
    fn get_stream(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<Option<LifecycleStreamSnapshot>, LifecycleError>> + Send;
}

/// Production read-only [`LifecycleStreamDiscovery`] backed by cluster-scoped `Api<Namespace>`.
#[derive(Clone)]
pub struct KubeLifecycleStreamDiscovery {
    namespaces: Api<Namespace>,
    config: LifecycleConfig,
}

impl KubeLifecycleStreamDiscovery {
    /// Creates a read-only Stream namespace discovery client for `config`.
    #[must_use]
    pub fn new(client: kube::Client, config: LifecycleConfig) -> Self {
        Self {
            namespaces: Api::all(client),
            config,
        }
    }
}

impl LifecycleStreamDiscovery for KubeLifecycleStreamDiscovery {
    async fn list_streams(&self) -> Result<Vec<LifecycleStreamSnapshot>, LifecycleError> {
        let selector = self.config.stream_label_key();
        let list = self
            .namespaces
            .list(&ListParams::default().labels(&selector))
            .await
            .map_err(|err| classify_lifecycle_kube_error("list_stream_namespaces", &err))?;

        let mut snapshots = Vec::new();
        for ns in &list.items {
            if let Some(snap) = parse_lifecycle_stream_namespace(&self.config, ns) {
                snapshots.push(snap);
            }
        }
        snapshots.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(snapshots)
    }

    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<LifecycleStreamSnapshot>, LifecycleError> {
        let ns_name = stream.namespace();
        let maybe_ns = self
            .namespaces
            .get_opt(&ns_name)
            .await
            .map_err(|err| classify_lifecycle_kube_error("get_stream_namespace", &err))?;

        Ok(maybe_ns
            .as_ref()
            .and_then(|ns| parse_lifecycle_stream_namespace(&self.config, ns))
            .filter(|snap| snap.name == *stream))
    }
}

/// Parses and validates a host [`Namespace`] into a [`LifecycleStreamSnapshot`], rejecting
/// terminating namespaces, mismatched namespace names, foreign installations, or invalid labels.
#[must_use]
pub fn parse_lifecycle_stream_namespace(
    config: &LifecycleConfig,
    ns: &Namespace,
) -> Option<LifecycleStreamSnapshot> {
    if ns.metadata.deletion_timestamp.is_some() {
        return None;
    }

    let labels = ns.metadata.labels.as_ref()?;
    let ns_name = ns.metadata.name.as_deref()?;

    let stream_key = config.stream_label_key();
    let raw_stream = labels.get(&stream_key)?;
    let Ok(stream) = StreamName::parse(raw_stream) else {
        tracing::warn!(
            event = "lifecycle_stream_namespace_ignored",
            reason = "invalid_stream_label",
            namespace = ns_name,
        );
        return None;
    };

    let expected_ns = stream.namespace();
    if ns_name != expected_ns {
        tracing::warn!(
            event = "lifecycle_stream_namespace_ignored",
            reason = "namespace_name_mismatch",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    }

    let inst_key = config.installation_label_key();
    if let Some(found_inst) = labels.get(&inst_key)
        && found_inst != config.installation_name().as_str()
    {
        tracing::warn!(
            event = "lifecycle_stream_namespace_ignored",
            reason = "installation_mismatch",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    }

    let lifecycle_key = config.lifecycle_label_key();
    let Some(raw_lifecycle) = labels.get(&lifecycle_key) else {
        tracing::warn!(
            event = "lifecycle_stream_namespace_ignored",
            reason = "missing_lifecycle_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };
    let Ok(lifecycle) = Lifecycle::from_str(raw_lifecycle) else {
        tracing::warn!(
            event = "lifecycle_stream_namespace_ignored",
            reason = "invalid_lifecycle_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };

    Some(LifecycleStreamSnapshot {
        name: stream,
        namespace: expected_ns,
        lifecycle,
    })
}

/// Returns `true` if `pod` is a synced workload pod belonging to `stream` (`SPEC.md` §4.4, `U3`):
/// - resides in `stream-<name>` (when `metadata.namespace` is set), and
/// - carries `vcluster.loft.sh/managed-by: vc-<name>` (Helm release name `vc-<name>`, NEVER bare
///   `<name>`).
#[must_use]
pub fn is_synced_workload_pod(stream: &StreamName, pod: &Pod) -> bool {
    if let Some(ref ns) = pod.metadata.namespace
        && ns != &stream.namespace()
    {
        return false;
    }
    let expected_marker = stream.vcluster_release();
    pod.metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(VCLUSTER_MANAGED_BY_LABEL_KEY))
        .is_some_and(|val| val == &expected_marker)
}

/// Returns `true` if `pod` is an active (non-terminal) vCluster control-plane pod for `stream`
/// (`vc-<name>-*`).
///
/// A synced workload pod (carrying `vcluster.loft.sh/managed-by: vc-<name>`) NEVER counts as a
/// control-plane pod so tenant workloads cannot wedge sleep cleanup. Any non-synced pod matching
/// `vc-<name>` control-plane labels, StatefulSet owner reference, or `vc-<name>-<ordinal>` naming
/// whose phase is not terminal (`Succeeded` / `Failed` with zero running containers) blocks
/// synced-pod deletion until the control plane stops cleanly.
#[must_use]
pub fn is_active_control_plane_pod(stream: &StreamName, pod: &Pod) -> bool {
    if is_synced_workload_pod(stream, pod) {
        return false;
    }
    if let Some(ref ns) = pod.metadata.namespace
        && ns != &stream.namespace()
    {
        return false;
    }

    let release = stream.vcluster_release();
    let is_cp_identity = matches_control_plane_identity(&release, pod);
    if !is_cp_identity {
        return false;
    }

    !is_pod_terminal_stopped(pod)
}

fn matches_control_plane_identity(release: &str, pod: &Pod) -> bool {
    if let Some(labels) = pod.metadata.labels.as_ref() {
        let app_release_match = labels.get("app").map(String::as_str) == Some("vcluster")
            && labels.get("release").map(String::as_str) == Some(release);
        let k8s_label_match = labels.get("app.kubernetes.io/name").map(String::as_str)
            == Some("vcluster")
            && labels.get("app.kubernetes.io/instance").map(String::as_str) == Some(release);
        let sts_pod_label_match = labels
            .get("statefulset.kubernetes.io/pod-name")
            .is_some_and(|pod_name| is_statefulset_ordinal_name(release, pod_name));
        if app_release_match || k8s_label_match || sts_pod_label_match {
            return true;
        }
    }

    if let Some(name) = pod.metadata.name.as_deref()
        && is_statefulset_ordinal_name(release, name)
    {
        return true;
    }

    if let Some(owners) = pod.metadata.owner_references.as_ref()
        && owners
            .iter()
            .any(|owner| owner.kind == "StatefulSet" && owner.name == release)
    {
        return true;
    }

    false
}

fn is_statefulset_ordinal_name(release: &str, pod_name: &str) -> bool {
    let Some(rest) = pod_name.strip_prefix(release) else {
        return false;
    };
    let Some(ordinal) = rest.strip_prefix('-') else {
        return false;
    };
    !ordinal.is_empty() && ordinal.bytes().all(|b| b.is_ascii_digit())
}

fn is_pod_terminal_stopped(pod: &Pod) -> bool {
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    let phase_terminal = matches!(status.phase.as_deref(), Some("Succeeded" | "Failed"));
    if !phase_terminal {
        return false;
    }

    let any_running = status
        .container_statuses
        .iter()
        .flatten()
        .chain(status.init_container_statuses.iter().flatten())
        .any(|cs| cs.state.as_ref().is_some_and(|st| st.running.is_some()));

    !any_running
}

/// Hard `W37`-scoped host pod cleanup storage boundary.
///
/// Intentionally exposes ONLY [`Self::list_pods`] and [`Self::delete_pod`]. It is structurally
/// impossible through this trait to delete or mutate `Namespace`, `PersistentVolumeClaim`,
/// `PersistentVolume`, `Service`, or `Secret`.
pub trait HostCleanupStore: Send + Sync {
    /// Lists all `Pod` objects inside `namespace` (`stream-<name>`).
    fn list_pods(
        &self,
        namespace: &str,
    ) -> impl Future<Output = Result<Vec<Pod>, LifecycleError>> + Send;

    /// Deletes a single `Pod` inside `namespace` with bounded `grace_period_seconds` (`<= 30`s)
    /// and optional UID precondition. Returns `Ok(true)` when deleted and `Ok(false)` on `404`.
    fn delete_pod(
        &self,
        namespace: &str,
        pod_name: &str,
        grace_period_seconds: u32,
        expected_uid: Option<&str>,
    ) -> impl Future<Output = Result<bool, LifecycleError>> + Send;
}

/// Production [`HostCleanupStore`] backed solely by namespaced `kube::Api<Pod>` (`W37`).
#[derive(Clone)]
pub struct KubeHostCleanupStore {
    client: kube::Client,
}

impl KubeHostCleanupStore {
    /// Creates a pod-only cleanup store bound to `client`.
    #[must_use]
    pub const fn new(client: kube::Client) -> Self {
        Self { client }
    }
}

fn validate_stream_namespace(namespace: &str) -> Result<StreamName, LifecycleError> {
    let Some(raw_stream) = namespace.strip_prefix(STREAM_NAMESPACE_PREFIX) else {
        return Err(LifecycleError::ScopeViolation {
            namespace: namespace.to_owned(),
            reason: "namespace does not carry the `stream-` prefix",
        });
    };
    StreamName::parse(raw_stream).map_err(|_| LifecycleError::ScopeViolation {
        namespace: namespace.to_owned(),
        reason: "namespace suffix is not a valid Stream name",
    })
}

impl HostCleanupStore for KubeHostCleanupStore {
    async fn list_pods(&self, namespace: &str) -> Result<Vec<Pod>, LifecycleError> {
        validate_stream_namespace(namespace)?;
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
        let list = api
            .list(&ListParams::default())
            .await
            .map_err(|err| classify_lifecycle_kube_error("list_stream_pods", &err))?;
        Ok(list.items)
    }

    async fn delete_pod(
        &self,
        namespace: &str,
        pod_name: &str,
        grace_period_seconds: u32,
        expected_uid: Option<&str>,
    ) -> Result<bool, LifecycleError> {
        validate_stream_namespace(namespace)?;
        if grace_period_seconds > MAX_POD_GRACE_PERIOD_SECS {
            return Err(LifecycleError::GracePeriodExceeded {
                requested: grace_period_seconds,
                max: MAX_POD_GRACE_PERIOD_SECS,
            });
        }

        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
        let preconditions = expected_uid.map(|uid| Preconditions {
            uid: Some(uid.to_owned()),
            resource_version: None,
        });
        let params = DeleteParams {
            grace_period_seconds: Some(grace_period_seconds),
            preconditions,
            ..DeleteParams::default()
        };

        match api.delete(pod_name, &params).await {
            Ok(_) => Ok(true),
            Err(kube::Error::Api(status)) if status.is_not_found() => Ok(false),
            Err(err) => Err(classify_lifecycle_kube_error("delete_synced_pod", &err)),
        }
    }
}

/// Result of reconciling sleeping/detached pod cleanup for one Stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PodCleanupOutcome {
    /// Stream is `active` or `draining`; cleanup does not touch awake workloads.
    SkippedAwake {
        stream: StreamName,
        lifecycle: Lifecycle,
    },
    /// Stream is `sleeping` or `detached`, but at least one control-plane pod is still running or
    /// pending; synced-pod deletion was refused and must be requeued.
    WaitingForControlPlaneStop {
        stream: StreamName,
        lifecycle: Lifecycle,
        active_control_plane_pods: Vec<String>,
    },
    /// Zero control-plane pods remain and synced workload pods were deleted (and/or are already
    /// terminating).
    Cleaned {
        stream: StreamName,
        lifecycle: Lifecycle,
        removed_pods: Vec<String>,
        already_terminating_pods: Vec<String>,
    },
    /// Stream is `sleeping` or `detached` with zero control-plane pods and zero synced pods.
    Noop {
        stream: StreamName,
        lifecycle: Lifecycle,
    },
    /// Stream namespace is absent or ignored.
    StreamAbsent { stream: StreamName },
}

/// Summary of a full pod-cleanup reconciliation pass across all Streams.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodCleanupPassReport {
    pub outcomes: Vec<PodCleanupOutcome>,
    pub needs_requeue: bool,
    pub errors: Vec<(StreamName, LifecycleError)>,
}

/// Reconciler removing orphaned synced workload pods when a Stream is `sleeping` or `detached`
/// (`SPEC.md` §4.6; `W33`, `W36`, `W37`, `U3`).
pub struct PodCleanupReconciler<D, S> {
    config: LifecycleConfig,
    discovery: D,
    store: S,
}

impl<D, S> PodCleanupReconciler<D, S>
where
    D: LifecycleStreamDiscovery,
    S: HostCleanupStore,
{
    /// Constructs a new [`PodCleanupReconciler`].
    #[must_use]
    pub const fn new(config: LifecycleConfig, discovery: D, store: S) -> Self {
        Self {
            config,
            discovery,
            store,
        }
    }

    /// Borrows the validated [`LifecycleConfig`].
    #[must_use]
    pub const fn config(&self) -> &LifecycleConfig {
        &self.config
    }

    /// Reconciles sleeping/detached pod cleanup for a single Stream by name.
    pub async fn reconcile_stream(
        &self,
        stream: &StreamName,
    ) -> Result<PodCleanupOutcome, LifecycleError> {
        let Some(snapshot) = self.discovery.get_stream(stream).await? else {
            return Ok(PodCleanupOutcome::StreamAbsent {
                stream: stream.clone(),
            });
        };
        self.reconcile_snapshot(&snapshot).await
    }

    /// Reconciles sleeping/detached pod cleanup for a discovered [`LifecycleStreamSnapshot`].
    pub async fn reconcile_snapshot(
        &self,
        snapshot: &LifecycleStreamSnapshot,
    ) -> Result<PodCleanupOutcome, LifecycleError> {
        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("lifecycle.pod_cleanup")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![
                KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                KeyValue::new("workspace.stream", snapshot.name.as_str().to_owned()),
                KeyValue::new(
                    "workspace.lifecycle",
                    snapshot.lifecycle.as_str().to_owned(),
                ),
            ])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        let result = self
            .reconcile_snapshot_inner(snapshot, &mut span, &trace_id, &span_id)
            .await;
        if let Err(ref err) = result {
            span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
            tracing::error!(
                event = "pod_cleanup_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %snapshot.name,
                lifecycle = snapshot.lifecycle.as_str(),
                error_code = err.code(),
                error_class = err.class().as_str(),
                detail = %err,
                trace_id = %trace_id,
                span_id = %span_id,
            );
        }
        span.end();
        result
    }

    async fn reconcile_snapshot_inner<Sp: Span>(
        &self,
        snapshot: &LifecycleStreamSnapshot,
        span: &mut Sp,
        trace_id: &str,
        span_id: &str,
    ) -> Result<PodCleanupOutcome, LifecycleError> {
        match snapshot.lifecycle {
            Lifecycle::Active | Lifecycle::Draining => {
                return Ok(PodCleanupOutcome::SkippedAwake {
                    stream: snapshot.name.clone(),
                    lifecycle: snapshot.lifecycle,
                });
            }
            Lifecycle::Sleeping | Lifecycle::Detached => {}
        }

        let pods = self.store.list_pods(&snapshot.namespace).await?;

        // Zero-control-plane gate: NEVER delete synced pods while any control-plane pod is active.
        let mut active_cp: Vec<String> = pods
            .iter()
            .filter(|pod| is_active_control_plane_pod(&snapshot.name, pod))
            .filter_map(|pod| pod.metadata.name.clone())
            .collect();
        active_cp.sort();

        if !active_cp.is_empty() {
            span.set_attribute(KeyValue::new(
                "workspace.cleanup.deferred_control_plane",
                true,
            ));
            let cp_json = serde_json::to_string(&active_cp).unwrap_or_else(|_| "[]".to_owned());
            tracing::info!(
                event = "pod_cleanup_deferred_control_plane_running",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %snapshot.name,
                lifecycle = snapshot.lifecycle.as_str(),
                active_control_plane_count = active_cp.len(),
                active_control_plane_pods = %cp_json,
                trace_id = trace_id,
                span_id = span_id,
            );
            return Ok(PodCleanupOutcome::WaitingForControlPlaneStop {
                stream: snapshot.name.clone(),
                lifecycle: snapshot.lifecycle,
                active_control_plane_pods: active_cp,
            });
        }

        let mut synced_pods: Vec<&Pod> = pods
            .iter()
            .filter(|pod| is_synced_workload_pod(&snapshot.name, pod))
            .collect();
        synced_pods.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));

        if synced_pods.is_empty() {
            return Ok(PodCleanupOutcome::Noop {
                stream: snapshot.name.clone(),
                lifecycle: snapshot.lifecycle,
            });
        }

        let grace_secs = self.config.pod_grace_period_secs();
        let mut removed_pods = Vec::new();
        let mut already_terminating_pods = Vec::new();

        for pod in synced_pods {
            let Some(pod_name) = pod.metadata.name.as_deref() else {
                continue;
            };
            if pod.metadata.deletion_timestamp.is_some() {
                already_terminating_pods.push(pod_name.to_owned());
                continue;
            }
            let deleted = self
                .store
                .delete_pod(
                    &snapshot.namespace,
                    pod_name,
                    grace_secs,
                    pod.metadata.uid.as_deref(),
                )
                .await?;
            if deleted {
                removed_pods.push(pod_name.to_owned());
            }
        }

        span.set_attribute(KeyValue::new(
            "workspace.cleanup.removed_count",
            i64::try_from(removed_pods.len()).unwrap_or(i64::MAX),
        ));
        let removed_json = serde_json::to_string(&removed_pods).unwrap_or_else(|_| "[]".to_owned());
        tracing::info!(
            event = "synced_pods_cleaned",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            stream = %snapshot.name,
            lifecycle = snapshot.lifecycle.as_str(),
            removed_count = removed_pods.len(),
            removed_pods = %removed_json,
            already_terminating_count = already_terminating_pods.len(),
            grace_period_secs = grace_secs,
            trace_id = trace_id,
            span_id = span_id,
        );

        Ok(PodCleanupOutcome::Cleaned {
            stream: snapshot.name.clone(),
            lifecycle: snapshot.lifecycle,
            removed_pods,
            already_terminating_pods,
        })
    }

    /// Reconciles pod cleanup across every discovered Stream namespace.
    pub async fn reconcile_all(&self) -> Result<PodCleanupPassReport, LifecycleError> {
        let streams = self.discovery.list_streams().await?;
        let mut report = PodCleanupPassReport::default();

        for snapshot in &streams {
            match self.reconcile_snapshot(snapshot).await {
                Ok(outcome) => {
                    if matches!(
                        outcome,
                        PodCleanupOutcome::WaitingForControlPlaneStop { .. }
                            | PodCleanupOutcome::Cleaned { .. }
                    ) {
                        report.needs_requeue = true;
                    }
                    report.outcomes.push(outcome);
                }
                Err(err) => {
                    report.needs_requeue = true;
                    report.errors.push((snapshot.name.clone(), err));
                }
            }
        }

        Ok(report)
    }
}

/// Complete RBAC permission specification of `workspace-controller` matching `SPEC.md` §5.6 items
/// (1)–(4), used to enforce `W37` (zero `delete` verbs on `namespaces`, `persistentvolumeclaims`,
/// or `persistentvolumes`).
#[derive(Debug, Clone, PartialEq)]
pub struct ControllerRbacSpec {
    /// Item (1): per-Stream namespace-scoped `Role` in `stream-<name>`.
    pub stream_namespace_role_rules: Vec<PolicyRule>,
    /// Item (2): cluster-wide read-only `ClusterRole` (`get`/`list`/`watch` only).
    pub cluster_readonly_rules: Vec<PolicyRule>,
    /// Item (3): `delivery.namespace` `Role` (`Application`/`AppProject` read; write-only Secrets).
    pub delivery_namespace_role_rules: Vec<PolicyRule>,
    /// Item (4): `controller.namespace` `Role` (`Lease` leader election + webhook Secret read).
    pub controller_namespace_role_rules: Vec<PolicyRule>,
}

/// Builds the normative `SPEC.md` §5.6 RBAC rule set for `workspace-controller` (`W37`).
#[must_use]
pub fn spec_controller_rbac(stream: &StreamName, webhook_secret_name: &str) -> ControllerRbacSpec {
    let access_secret = format!("vc-{}-access", stream.as_str());

    let stream_namespace_role_rules = vec![
        PolicyRule {
            api_groups: Some(vec![String::new()]),
            resources: Some(vec!["secrets".to_owned()]),
            resource_names: Some(vec![access_secret]),
            verbs: vec!["get".to_owned(), "watch".to_owned()],
            ..PolicyRule::default()
        },
        PolicyRule {
            api_groups: Some(vec![String::new()]),
            resources: Some(vec!["pods".to_owned()]),
            verbs: vec!["get".to_owned(), "list".to_owned(), "delete".to_owned()],
            ..PolicyRule::default()
        },
    ];

    let read_only = || vec!["get".to_owned(), "list".to_owned(), "watch".to_owned()];
    let cluster_readonly_rules = vec![
        PolicyRule {
            api_groups: Some(vec![String::new()]),
            resources: Some(vec![
                "namespaces".to_owned(),
                "nodes".to_owned(),
                "persistentvolumes".to_owned(),
                "persistentvolumeclaims".to_owned(),
            ]),
            verbs: read_only(),
            ..PolicyRule::default()
        },
        PolicyRule {
            api_groups: Some(vec!["rbac.authorization.k8s.io".to_owned()]),
            resources: Some(vec![
                "clusterroles".to_owned(),
                "clusterrolebindings".to_owned(),
            ]),
            verbs: read_only(),
            ..PolicyRule::default()
        },
        PolicyRule {
            api_groups: Some(vec!["flowcontrol.apiserver.k8s.io".to_owned()]),
            resources: Some(vec!["flowschemas".to_owned()]),
            verbs: read_only(),
            ..PolicyRule::default()
        },
        PolicyRule {
            api_groups: Some(vec!["karpenter.sh".to_owned()]),
            resources: Some(vec!["nodepools".to_owned()]),
            verbs: read_only(),
            ..PolicyRule::default()
        },
        PolicyRule {
            api_groups: Some(vec!["spire.spiffe.io".to_owned()]),
            resources: Some(vec!["clusterspiffeids".to_owned()]),
            verbs: read_only(),
            ..PolicyRule::default()
        },
        PolicyRule {
            api_groups: Some(vec!["gateway.networking.k8s.io".to_owned()]),
            resources: Some(vec!["tlsroutes".to_owned()]),
            verbs: read_only(),
            ..PolicyRule::default()
        },
    ];

    let delivery_namespace_role_rules = vec![
        PolicyRule {
            api_groups: Some(vec!["argoproj.io".to_owned()]),
            resources: Some(vec!["applications".to_owned(), "appprojects".to_owned()]),
            verbs: vec!["get".to_owned(), "list".to_owned()],
            ..PolicyRule::default()
        },
        PolicyRule {
            api_groups: Some(vec![String::new()]),
            resources: Some(vec!["secrets".to_owned()]),
            verbs: vec!["create".to_owned(), "patch".to_owned(), "delete".to_owned()],
            ..PolicyRule::default()
        },
    ];

    let controller_namespace_role_rules = vec![
        PolicyRule {
            api_groups: Some(vec!["coordination.k8s.io".to_owned()]),
            resources: Some(vec!["leases".to_owned()]),
            verbs: vec!["get".to_owned(), "create".to_owned(), "update".to_owned()],
            ..PolicyRule::default()
        },
        PolicyRule {
            api_groups: Some(vec![String::new()]),
            resources: Some(vec!["secrets".to_owned()]),
            resource_names: Some(vec![webhook_secret_name.to_owned()]),
            verbs: vec!["get".to_owned(), "watch".to_owned()],
            ..PolicyRule::default()
        },
    ];

    ControllerRbacSpec {
        stream_namespace_role_rules,
        cluster_readonly_rules,
        delivery_namespace_role_rules,
        controller_namespace_role_rules,
    }
}

/// Verifies `W37` over an arbitrary RBAC rule list: fails closed if ANY rule grants `delete`,
/// `deletecollection`, or `*` on `namespaces`, `persistentvolumeclaims`, `persistentvolumes`, or
/// `*` (including any subresource) in the core API group (`""` or `"*"`).
pub fn verify_rbac_rules_w37(rules: &[PolicyRule]) -> Result<(), LifecycleError> {
    const PROTECTED_RESOURCES: [&str; 4] = [
        "namespaces",
        "persistentvolumeclaims",
        "persistentvolumes",
        "*",
    ];
    const FORBIDDEN_VERBS: [&str; 3] = ["delete", "deletecollection", "*"];

    for rule in rules {
        let covers_core_group = rule
            .api_groups
            .as_deref()
            .is_some_and(|groups| groups.iter().any(|g| g.is_empty() || g == "*"));
        if !covers_core_group {
            continue;
        }

        let forbidden_verb = rule
            .verbs
            .iter()
            .find(|v| FORBIDDEN_VERBS.contains(&v.as_str()));
        let Some(verb) = forbidden_verb else {
            continue;
        };

        for resource in rule.resources.as_deref().unwrap_or(&[]) {
            let base_resource = resource.split('/').next().unwrap_or(resource.as_str());
            if PROTECTED_RESOURCES.contains(&base_resource) {
                return Err(LifecycleError::ForbiddenRbacVerb {
                    resource: resource.clone(),
                    verb: verb.clone(),
                });
            }
        }
    }

    Ok(())
}

/// Verifies `W37` across all four scopes of a [`ControllerRbacSpec`].
pub fn verify_controller_rbac_spec_w37(spec: &ControllerRbacSpec) -> Result<(), LifecycleError> {
    verify_rbac_rules_w37(&spec.stream_namespace_role_rules)?;
    verify_rbac_rules_w37(&spec.cluster_readonly_rules)?;
    verify_rbac_rules_w37(&spec.delivery_namespace_role_rules)?;
    verify_rbac_rules_w37(&spec.controller_namespace_role_rules)?;
    Ok(())
}

/// Classifies a `kube::Error` into a typed [`LifecycleError`].
pub(crate) fn classify_lifecycle_kube_error(
    operation: &'static str,
    err: &kube::Error,
) -> LifecycleError {
    if let kube::Error::Api(status) = err {
        if status.is_forbidden() || status.is_invalid() || status.code == 401 {
            return LifecycleError::StoreRejected {
                operation,
                status_code: status.code,
                reason: status.reason.clone(),
            };
        }
        return LifecycleError::StoreUnavailable {
            operation,
            status_code: Some(status.code),
        };
    }
    LifecycleError::StoreUnavailable {
        operation,
        status_code: None,
    }
}

pub(crate) fn span_ids<S: Span>(span: &S) -> (String, String) {
    let sc = span.span_context();
    if sc.is_valid() {
        (sc.trace_id().to_string(), sc.span_id().to_string())
    } else {
        (String::new(), String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::core::v1::PodStatus;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use std::collections::BTreeMap;

    #[test]
    fn synced_pod_matching_requires_vc_release_prefix_never_bare_stream_name() {
        let stream = StreamName::parse("harbor").unwrap();

        let synced = Pod {
            metadata: ObjectMeta {
                name: Some("api-x-default-x-vc-harbor".to_owned()),
                namespace: Some("stream-harbor".to_owned()),
                labels: Some(BTreeMap::from([(
                    VCLUSTER_MANAGED_BY_LABEL_KEY.to_owned(),
                    "vc-harbor".to_owned(),
                )])),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        };
        assert!(is_synced_workload_pod(&stream, &synced));
        assert!(!is_active_control_plane_pod(&stream, &synced));

        // Bare `<name>` MUST NOT match per SPEC.md v3 §4.4!
        let bare = Pod {
            metadata: ObjectMeta {
                name: Some("bare-label-pod".to_owned()),
                namespace: Some("stream-harbor".to_owned()),
                labels: Some(BTreeMap::from([(
                    VCLUSTER_MANAGED_BY_LABEL_KEY.to_owned(),
                    "harbor".to_owned(),
                )])),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        };
        assert!(!is_synced_workload_pod(&stream, &bare));

        // Control-plane pod `vc-harbor-0` counts as active control plane while Running/Pending.
        let cp_running = Pod {
            metadata: ObjectMeta {
                name: Some("vc-harbor-0".to_owned()),
                namespace: Some("stream-harbor".to_owned()),
                labels: Some(BTreeMap::from([
                    ("app".to_owned(), "vcluster".to_owned()),
                    ("release".to_owned(), "vc-harbor".to_owned()),
                ])),
                ..ObjectMeta::default()
            },
            status: Some(PodStatus {
                phase: Some("Running".to_owned()),
                ..PodStatus::default()
            }),
            ..Pod::default()
        };
        assert!(!is_synced_workload_pod(&stream, &cp_running));
        assert!(is_active_control_plane_pod(&stream, &cp_running));
    }

    #[test]
    fn spec_controller_rbac_passes_w37_and_rejects_planted_delete_verbs() {
        let stream = StreamName::parse("harbor").unwrap();
        let spec = spec_controller_rbac(&stream, "webhook-hmac");
        assert!(verify_controller_rbac_spec_w37(&spec).is_ok());

        for protected in [
            "namespaces",
            "persistentvolumeclaims",
            "persistentvolumes",
            "*",
        ] {
            let planted = vec![PolicyRule {
                api_groups: Some(vec![String::new()]),
                resources: Some(vec![protected.to_owned()]),
                verbs: vec!["get".to_owned(), "delete".to_owned()],
                ..PolicyRule::default()
            }];
            let err = verify_rbac_rules_w37(&planted).unwrap_err();
            assert_eq!(err.code(), "lifecycle-w37-forbidden-rbac-verb");
        }
    }
}
