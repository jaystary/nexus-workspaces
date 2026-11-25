//! Sleeping/detached synced-pod cleanup reconciler and `W37` RBAC guard (`SPEC.md` §§4.4, 4.6,
//! 5.5 A7, 5.6; `W33`, `W36`, `W37`, `U2`, `U3`).
//!
//! Feature: WS7
//!
//! Enforces four safety invariants:
//! 1. **Zero-control-plane gate:** while a Stream is `sleeping` or `detached`, synced host pods
//!    are deleted ONLY after zero active control-plane pods (`vc-<name>-*`) remain in
//!    `stream-<name>`, preventing the syncer from immediately recreating deleted pods.
//! 2. **Wake-race (TOCTOU) re-verification:** re-checks the Stream's current lifecycle right
//!    before deleting synced pods so a concurrent wake transition aborts deletion cleanly.
//! 3. **Strict syncer-marker & grace-period scoping (`U3`, `A7`):** deletes ONLY pods in
//!    `stream-<name>` carrying `vcluster.loft.sh/managed-by: vc-<name>` (never bare `<name>`,
//!    never control-plane pods, never host-side CoreDNS or snapshot jobs) with bounded grace
//!    period `1..=30`s (never force-deleting with `0`s and never extending a shorter pod spec
//!    grace period), while emitting a complete audit log even on partial failures.
//! 4. **Hard structural `W37` protection:** [`HostCleanupStore`] and [`KubeHostCleanupStore`]
//!    expose exclusively `list_pods` and `delete_pod` — structurally impossible to delete
//!    `Namespace`, `PersistentVolumeClaim`, `PersistentVolume`, `Service`, or `Secret` — and
//!    [`verify_rbac_rules_w37`] verifies zero `delete` verbs on protected resources and zero
//!    RBAC privilege-escalation paths.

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
use workspace_model::domain::{DnsLabel, Lifecycle, StreamName};
use workspace_model::{LOCAL_OPERATIONAL_TASK_LABEL, STREAM_NAMESPACE_PREFIX};

use crate::delivery::adapter::validate_dns_subdomain;

/// vCluster syncer marker label placed on every synced workload pod (`SPEC.md` §4.4, `U3`).
pub const VCLUSTER_MANAGED_BY_LABEL_KEY: &str = "vcluster.loft.sh/managed-by";

/// vCluster virtual-namespace label placed on every synced workload pod (`SPEC.md` §4.4, `U3`).
pub const VCLUSTER_NAMESPACE_LABEL_KEY: &str = "vcluster.loft.sh/namespace";

/// Minimum termination grace period (`1`s — `0`s would force-delete pods without graceful drain).
pub const MIN_POD_GRACE_PERIOD_SECS: u32 = 1;

/// Maximum termination grace period allowed by admission rule `A7` (`SPEC.md` §5.5 *(Vorschlag)*).
pub const MAX_POD_GRACE_PERIOD_SECS: u32 = 30;

/// Default termination grace period cap passed to pod deletion (`1..=30`s).
pub const DEFAULT_POD_GRACE_PERIOD_SECS: u32 = 30;

/// Default periodic lifecycle cleanup & prune-status interval in seconds *(Vorschlag)*.
pub const DEFAULT_LIFECYCLE_RESYNC_SECS: u64 = 30;

/// Minimum permitted lifecycle resync interval in seconds *(Vorschlag)*.
pub const MIN_LIFECYCLE_RESYNC_SECS: u64 = 5;

/// Maximum permitted lifecycle resync interval in seconds *(Vorschlag)*.
pub const MAX_LIFECYCLE_RESYNC_SECS: u64 = 3_600;

/// Default initial requeue delay when waiting for a control-plane pod to stop *(Vorschlag)*.
pub const DEFAULT_CONTROL_PLANE_REQUEUE_SECS: u64 = 5;

/// Maximum permitted initial requeue delay in seconds *(Vorschlag)*.
pub const MAX_CONTROL_PLANE_REQUEUE_SECS: u64 = 300;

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
    GracePeriodOutOfBounds {
        requested: u32,
        min: u32,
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
    IdentityCheckFailed {
        code: &'static str,
        class: workspace_model::error::ErrorClass,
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
            Self::GracePeriodOutOfBounds { .. } => "lifecycle-grace-period-out-of-bounds",
            Self::ForbiddenRbacVerb { .. } => "lifecycle-w37-forbidden-rbac-verb",
            Self::StoreRejected { .. } => "lifecycle-store-rejected",
            Self::StoreUnavailable { .. } => "lifecycle-store-unavailable",
            Self::IdentityCheckFailed { .. } => "lifecycle-identity-check-failed",
        }
    }

    /// Classifies non-retryable violations (`Invalid`) vs transient API failures (`Unavailable`).
    #[must_use]
    pub const fn class(&self) -> workspace_model::error::ErrorClass {
        match self {
            Self::InvalidConfig { .. }
            | Self::ScopeViolation { .. }
            | Self::GracePeriodOutOfBounds { .. }
            | Self::ForbiddenRbacVerb { .. }
            | Self::StoreRejected { .. } => workspace_model::error::ErrorClass::Invalid,
            Self::StoreUnavailable { .. } => workspace_model::error::ErrorClass::Unavailable,
            Self::IdentityCheckFailed { class, .. } => *class,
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
            Self::GracePeriodOutOfBounds {
                requested,
                min,
                max,
            } => write!(
                f,
                "requested pod termination grace period {requested}s must be within {min}..={max}s (rule A7, zero force-delete)"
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
            Self::IdentityCheckFailed {
                code,
                status_code: Some(status),
                ..
            } => write!(
                f,
                "identity-service detached prune check failed (`{code}`, HTTP {status})"
            ),
            Self::IdentityCheckFailed {
                code,
                status_code: None,
                ..
            } => write!(f, "identity-service detached prune check failed (`{code}`)"),
        }
    }
}

impl core::error::Error for LifecycleError {}

/// Universal configuration for sleeping/detached pod cleanup and detached prune reporting (`W7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleConfig {
    installation_name: DnsLabel,
    label_prefix: String,
    delivery_namespace: DnsLabel,
    gateway_namespace: Option<DnsLabel>,
    pod_grace_period_secs: u32,
    resync_interval: Duration,
    requeue_delay: Duration,
    allow_missing_crds: bool,
    spire_enabled: bool,
}

impl LifecycleConfig {
    /// Constructs and validates a [`LifecycleConfig`], enforcing `pod_grace_period_secs` within
    /// `1..=30` (`SPEC.md` §5.5 rule `A7`; never force-deleting with `0`s) and requiring
    /// `delivery_namespace` so cross-namespace delivery objects are always inspected.
    pub fn new(
        installation_name: DnsLabel,
        label_prefix: impl Into<String>,
        delivery_namespace: DnsLabel,
        pod_grace_period_secs: u32,
        resync_interval: Duration,
        requeue_delay: Duration,
    ) -> Result<Self, LifecycleError> {
        let label_prefix = label_prefix.into();
        validate_dns_subdomain(&label_prefix).map_err(|reason| LifecycleError::InvalidConfig {
            field: "labelPrefix",
            reason,
        })?;

        if !(MIN_POD_GRACE_PERIOD_SECS..=MAX_POD_GRACE_PERIOD_SECS).contains(&pod_grace_period_secs)
        {
            return Err(LifecycleError::GracePeriodOutOfBounds {
                requested: pod_grace_period_secs,
                min: MIN_POD_GRACE_PERIOD_SECS,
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
            gateway_namespace: None,
            pod_grace_period_secs,
            resync_interval,
            requeue_delay,
            allow_missing_crds: false,
            spire_enabled: true,
        })
    }

    /// Configures the host namespace holding per-Stream declarative `agentgateway` `HTTPRoute`
    /// and `AgentgatewayPolicy` resources (`installation.core.gateway.service`'s namespace;
    /// `SPEC.md` §§4.4 item 6, 4.6; `WS2c`).
    #[must_use]
    pub fn with_gateway_namespace(mut self, gateway_namespace: Option<DnsLabel>) -> Self {
        self.gateway_namespace = gateway_namespace;
        self
    }

    /// Configures whether missing optional CRD groups (`404 Not Found` on CRD API paths) are
    /// treated as having zero objects (defaults to `false` — fail closed).
    #[must_use]
    pub const fn with_allow_missing_crds(mut self, allow: bool) -> Self {
        self.allow_missing_crds = allow;
        self
    }

    /// Configures whether detached prune inspection queries `spire.spiffe.io/v1alpha1`
    /// `ClusterSPIFFEID` resources (defaults to `true` — fail closed; set `false` in standalone
    /// installations where `installation.core` and SPIRE are absent so standalone RBAC omits
    /// `spire.spiffe.io` cleanly).
    #[must_use]
    pub const fn with_spire_enabled(mut self, enabled: bool) -> Self {
        self.spire_enabled = enabled;
        self
    }

    /// Loads lifecycle reconciler configuration from [`ControllerConfig`] and environment
    /// variables mirroring `installation.yaml` (`SPEC.md` §4.2).
    ///
    /// Automatically activates whenever `WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE` is configured
    /// (preventing `W33` sleeping pod cleanup from silently remaining off in a configured
    /// installation), unless explicitly opted out via `WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED=false`.
    /// Fails closed on partial or invalid configuration (`W7`, `A7`).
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

        let explicit_toggle = match non_empty("WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED") {
            None => None,
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => {
                    return Err(LifecycleError::InvalidConfig {
                        field: "lifecycleEnabled",
                        reason: "must be a boolean (`true` or `false`)",
                    });
                }
            },
        };
        if explicit_toggle == Some(false) {
            return Ok(None);
        }

        let raw_delivery_ns = non_empty("WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE");
        if explicit_toggle.is_none() && raw_delivery_ns.is_none() {
            return Ok(None);
        }

        let raw_delivery_ns = raw_delivery_ns.ok_or(LifecycleError::InvalidConfig {
            field: "deliveryNamespace",
            reason: "must be configured via WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE when lifecycle reconciliation is enabled",
        })?;
        let delivery_namespace =
            DnsLabel::parse(&raw_delivery_ns, "deliveryNamespace").map_err(|_| {
                LifecycleError::InvalidConfig {
                    field: "deliveryNamespace",
                    reason: "must be a valid lowercase RFC 1123 DNS label (1..=63 characters)",
                }
            })?;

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

        let grace_secs = match non_empty("WORKSPACE_CONTROLLER_POD_GRACE_PERIOD_SECS") {
            Some(raw) => raw
                .parse::<u32>()
                .map_err(|_| LifecycleError::InvalidConfig {
                    field: "podGracePeriodSecs",
                    reason: "must be an integer between 1 and 30 seconds",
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

        let gateway_namespace = match non_empty("WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE") {
            Some(raw) => Some(DnsLabel::parse(&raw, "gatewayNamespace").map_err(|_| {
                LifecycleError::InvalidConfig {
                    field: "gatewayNamespace",
                    reason: "must be a valid lowercase RFC 1123 DNS label (1..=63 characters)",
                }
            })?),
            None => None,
        };

        let cfg = Self::new(
            installation_name,
            label_prefix,
            delivery_namespace,
            grace_secs,
            Duration::from_secs(resync_secs),
            Duration::from_secs(requeue_secs),
        )?
        .with_gateway_namespace(gateway_namespace);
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

    /// Delivery namespace for cross-namespace `Application`/`AppProject` prune checks.
    #[must_use]
    pub const fn delivery_namespace(&self) -> &DnsLabel {
        &self.delivery_namespace
    }

    /// Optional core gateway namespace for cross-namespace `HTTPRoute`/`AgentgatewayPolicy`
    /// detached prune checks (`SPEC.md` §§4.4 item 6, 4.6; `WS2c`).
    #[must_use]
    pub const fn gateway_namespace(&self) -> Option<&DnsLabel> {
        self.gateway_namespace.as_ref()
    }

    /// Bounded pod termination grace period cap (`1..=30`s per rule `A7`).
    #[must_use]
    pub const fn pod_grace_period_secs(&self) -> u32 {
        self.pod_grace_period_secs
    }

    /// Periodic full reconciliation interval.
    #[must_use]
    pub const fn resync_interval(&self) -> Duration {
        self.resync_interval
    }

    /// Initial requeue delay when waiting for a control-plane pod to stop.
    #[must_use]
    pub const fn requeue_delay(&self) -> Duration {
        self.requeue_delay
    }

    /// Whether detached prune inspection treats missing optional CRDs (`404`) as absent.
    #[must_use]
    pub const fn allow_missing_crds(&self) -> bool {
        self.allow_missing_crds
    }

    /// Whether detached prune inspection queries `spire.spiffe.io/v1alpha1` `ClusterSPIFFEID`
    /// objects (`true` when `installation.core` is present, `false` in standalone mode).
    #[must_use]
    pub const fn spire_enabled(&self) -> bool {
        self.spire_enabled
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
    if !matches_control_plane_identity(&release, pod) {
        return false;
    }

    !is_pod_terminal_stopped(pod)
}

/// Computes the effective termination grace period for `pod`, bounded to `1..=max_grace_secs`:
/// preserves any shorter positive grace period already declared in `pod.spec` while clamping
/// longer or unset values to `max_grace_secs` (never force-deleting with `0`s).
#[must_use]
pub fn effective_pod_grace_period(pod: &Pod, max_grace_secs: u32) -> u32 {
    let capped_max = max_grace_secs.clamp(MIN_POD_GRACE_PERIOD_SECS, MAX_POD_GRACE_PERIOD_SECS);
    let pod_grace = pod
        .spec
        .as_ref()
        .and_then(|spec| spec.termination_grace_period_seconds)
        .and_then(|secs| u32::try_from(secs).ok());

    match pod_grace {
        Some(secs) if secs >= MIN_POD_GRACE_PERIOD_SECS => secs.min(capped_max),
        _ => capped_max,
    }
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

/// Outcome of a single pod deletion request against [`HostCleanupStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeletePodOutcome {
    /// Pod existed with matching UID and deletion was accepted.
    Deleted,
    /// Pod was already absent (`404 Not Found`).
    NotFound,
    /// UID precondition did not match (`409 Conflict` / `412 PreconditionFailed`, e.g. pod was
    /// recreated under the same name); skip safely and relist on the next pass.
    PreconditionMismatch,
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

    /// Deletes a single `Pod` inside `namespace` with bounded `grace_period_seconds` (`1..=30`s)
    /// and optional UID precondition.
    fn delete_pod(
        &self,
        namespace: &str,
        pod_name: &str,
        grace_period_seconds: u32,
        expected_uid: Option<&str>,
    ) -> impl Future<Output = Result<DeletePodOutcome, LifecycleError>> + Send;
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
    ) -> Result<DeletePodOutcome, LifecycleError> {
        validate_stream_namespace(namespace)?;
        if !(MIN_POD_GRACE_PERIOD_SECS..=MAX_POD_GRACE_PERIOD_SECS).contains(&grace_period_seconds)
        {
            return Err(LifecycleError::GracePeriodOutOfBounds {
                requested: grace_period_seconds,
                min: MIN_POD_GRACE_PERIOD_SECS,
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
            Ok(_) => Ok(DeletePodOutcome::Deleted),
            Err(kube::Error::Api(status)) if status.is_not_found() => {
                Ok(DeletePodOutcome::NotFound)
            }
            Err(kube::Error::Api(status)) if status.is_conflict() || status.code == 412 => {
                Ok(DeletePodOutcome::PreconditionMismatch)
            }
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
    /// Zero control-plane pods remain and synced workload pods were processed.
    Cleaned {
        stream: StreamName,
        lifecycle: Lifecycle,
        removed_pods: Vec<String>,
        already_terminating_pods: Vec<String>,
        skipped_precondition_pods: Vec<String>,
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
    pub made_progress: bool,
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

        // Wake-race (TOCTOU) re-check: verify the Stream is still `sleeping` or `detached` right
        // before issuing any `delete_pod` calls.
        let current_lifecycle = match self.discovery.get_stream(&snapshot.name).await? {
            None => {
                return Ok(PodCleanupOutcome::StreamAbsent {
                    stream: snapshot.name.clone(),
                });
            }
            Some(fresh) => match fresh.lifecycle {
                Lifecycle::Active | Lifecycle::Draining => {
                    tracing::info!(
                        event = "pod_cleanup_aborted_stream_woke",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        stream = %snapshot.name,
                        lifecycle = fresh.lifecycle.as_str(),
                        trace_id = trace_id,
                        span_id = span_id,
                    );
                    return Ok(PodCleanupOutcome::SkippedAwake {
                        stream: snapshot.name.clone(),
                        lifecycle: fresh.lifecycle,
                    });
                }
                lc @ (Lifecycle::Sleeping | Lifecycle::Detached) => lc,
            },
        };

        let max_grace_secs = self.config.pod_grace_period_secs();
        let mut removed_pods = Vec::new();
        let mut already_terminating_pods = Vec::new();
        let mut skipped_precondition_pods = Vec::new();
        let mut first_error: Option<LifecycleError> = None;

        for pod in synced_pods {
            let Some(pod_name) = pod.metadata.name.as_deref() else {
                continue;
            };
            if pod.metadata.deletion_timestamp.is_some() {
                already_terminating_pods.push(pod_name.to_owned());
                continue;
            }
            let grace_secs = effective_pod_grace_period(pod, max_grace_secs);
            match self
                .store
                .delete_pod(
                    &snapshot.namespace,
                    pod_name,
                    grace_secs,
                    pod.metadata.uid.as_deref(),
                )
                .await
            {
                Ok(DeletePodOutcome::Deleted) => {
                    removed_pods.push(pod_name.to_owned());
                }
                Ok(DeletePodOutcome::NotFound) => {}
                Ok(DeletePodOutcome::PreconditionMismatch) => {
                    skipped_precondition_pods.push(pod_name.to_owned());
                }
                Err(err) => {
                    tracing::error!(
                        event = "synced_pod_delete_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        stream = %snapshot.name,
                        pod = pod_name,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                        trace_id = trace_id,
                        span_id = span_id,
                    );
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }

        // Always emit the structured audit log for any pods actually removed in this pass, even if
        // a later pod in the batch failed to delete.
        if !removed_pods.is_empty()
            || !already_terminating_pods.is_empty()
            || !skipped_precondition_pods.is_empty()
        {
            span.set_attribute(KeyValue::new(
                "workspace.cleanup.removed_count",
                i64::try_from(removed_pods.len()).unwrap_or(i64::MAX),
            ));
            let removed_json =
                serde_json::to_string(&removed_pods).unwrap_or_else(|_| "[]".to_owned());
            tracing::info!(
                event = "synced_pods_cleaned",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %snapshot.name,
                lifecycle = current_lifecycle.as_str(),
                removed_count = removed_pods.len(),
                removed_pods = %removed_json,
                already_terminating_count = already_terminating_pods.len(),
                skipped_precondition_count = skipped_precondition_pods.len(),
                max_grace_period_secs = max_grace_secs,
                trace_id = trace_id,
                span_id = span_id,
            );
        }

        if let Some(err) = first_error {
            return Err(err);
        }

        Ok(PodCleanupOutcome::Cleaned {
            stream: snapshot.name.clone(),
            lifecycle: current_lifecycle,
            removed_pods,
            already_terminating_pods,
            skipped_precondition_pods,
        })
    }

    /// Reconciles pod cleanup across every discovered Stream namespace.
    pub async fn reconcile_all(&self) -> Result<PodCleanupPassReport, LifecycleError> {
        let streams = self.discovery.list_streams().await?;
        let mut report = PodCleanupPassReport::default();

        for snapshot in &streams {
            match self.reconcile_snapshot(snapshot).await {
                Ok(outcome) => {
                    match &outcome {
                        PodCleanupOutcome::WaitingForControlPlaneStop { .. } => {
                            report.needs_requeue = true;
                        }
                        PodCleanupOutcome::Cleaned {
                            removed_pods,
                            already_terminating_pods,
                            skipped_precondition_pods,
                            ..
                        } => {
                            if !removed_pods.is_empty() {
                                report.made_progress = true;
                            }
                            if !removed_pods.is_empty()
                                || !already_terminating_pods.is_empty()
                                || !skipped_precondition_pods.is_empty()
                            {
                                report.needs_requeue = true;
                            }
                        }
                        PodCleanupOutcome::SkippedAwake { .. }
                        | PodCleanupOutcome::Noop { .. }
                        | PodCleanupOutcome::StreamAbsent { .. } => {}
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
/// (1)–(4), used to verify `W37` (zero `delete` verbs on `namespaces`, `persistentvolumeclaims`,
/// or `persistentvolumes` and zero privilege-escalation verbs).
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
            verbs: vec![
                "get".to_owned(),
                "list".to_owned(),
                "watch".to_owned(),
                "delete".to_owned(),
            ],
            ..PolicyRule::default()
        },
        PolicyRule {
            api_groups: Some(vec![String::new()]),
            resources: Some(vec!["persistentvolumeclaims".to_owned()]),
            verbs: vec!["get".to_owned(), "list".to_owned(), "watch".to_owned()],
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
            resources: Some(vec!["tlsroutes".to_owned(), "httproutes".to_owned()]),
            verbs: read_only(),
            ..PolicyRule::default()
        },
        PolicyRule {
            api_groups: Some(vec!["agentgateway.dev".to_owned()]),
            resources: Some(vec!["agentgatewaypolicies".to_owned()]),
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

/// Verifies `W37` over an arbitrary RBAC rule list (e.g. rendered installation/boundary chart RBAC
/// manifests): fails closed if ANY rule grants:
/// - `delete`, `deletecollection`, or `*` on `namespaces`, `persistentvolumeclaims`,
///   `persistentvolumes`, or `*` (including subresources) in the core API group (`""` or `"*"`), or
/// - privilege-escalation paths (`bind`, `escalate`, `impersonate`, or write verbs on `roles`,
///   `rolebindings`, `clusterroles`, `clusterrolebindings`) that could bypass `W37`.
pub fn verify_rbac_rules_w37(rules: &[PolicyRule]) -> Result<(), LifecycleError> {
    const PROTECTED_RESOURCES: [&str; 4] = [
        "namespaces",
        "persistentvolumeclaims",
        "persistentvolumes",
        "*",
    ];
    const DELETE_VERBS: [&str; 3] = ["delete", "deletecollection", "*"];
    const ESCALATION_VERBS: [&str; 3] = ["bind", "escalate", "impersonate"];
    const RBAC_WRITE_VERBS: [&str; 6] = [
        "create",
        "update",
        "patch",
        "delete",
        "deletecollection",
        "*",
    ];
    const RBAC_RESOURCES: [&str; 5] = [
        "roles",
        "rolebindings",
        "clusterroles",
        "clusterrolebindings",
        "*",
    ];

    for rule in rules {
        // 1. Direct escalation verbs (`bind`, `escalate`, `impersonate`) are forbidden anywhere.
        if let Some(verb) = rule
            .verbs
            .iter()
            .find(|v| ESCALATION_VERBS.contains(&v.as_str()))
        {
            let resource = rule
                .resources
                .as_deref()
                .and_then(|r| r.first())
                .cloned()
                .unwrap_or_else(|| "*".to_owned());
            return Err(LifecycleError::ForbiddenRbacVerb {
                resource,
                verb: verb.clone(),
            });
        }

        // 2. Direct delete verbs on protected core resources (`namespaces`, `persistentvolumeclaims`,
        //    `persistentvolumes`, or `*`).
        let covers_core_group = rule
            .api_groups
            .as_deref()
            .is_some_and(|groups| groups.iter().any(|g| g.is_empty() || g == "*"));
        if covers_core_group
            && let Some(verb) = rule
                .verbs
                .iter()
                .find(|v| DELETE_VERBS.contains(&v.as_str()))
        {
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

        // 3. Mutating verbs on host RBAC resources could escalate to namespace/PVC/PV deletion.
        let covers_rbac_group = rule.api_groups.as_deref().is_some_and(|groups| {
            groups
                .iter()
                .any(|g| g == "rbac.authorization.k8s.io" || g == "*")
        });
        if covers_rbac_group
            && let Some(verb) = rule
                .verbs
                .iter()
                .find(|v| RBAC_WRITE_VERBS.contains(&v.as_str()))
        {
            for resource in rule.resources.as_deref().unwrap_or(&[]) {
                let base_resource = resource.split('/').next().unwrap_or(resource.as_str());
                if RBAC_RESOURCES.contains(&base_resource) {
                    return Err(LifecycleError::ForbiddenRbacVerb {
                        resource: resource.clone(),
                        verb: verb.clone(),
                    });
                }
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
    use k8s_openapi::api::core::v1::{PodSpec, PodStatus};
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
    fn effective_grace_period_preserves_shorter_pod_spec_and_caps_longer_or_zero() {
        let short_pod = Pod {
            spec: Some(PodSpec {
                termination_grace_period_seconds: Some(5),
                ..PodSpec::default()
            }),
            ..Pod::default()
        };
        assert_eq!(effective_pod_grace_period(&short_pod, 30), 5);

        let long_pod = Pod {
            spec: Some(PodSpec {
                termination_grace_period_seconds: Some(120),
                ..PodSpec::default()
            }),
            ..Pod::default()
        };
        assert_eq!(effective_pod_grace_period(&long_pod, 25), 25);

        let zero_pod = Pod {
            spec: Some(PodSpec {
                termination_grace_period_seconds: Some(0),
                ..PodSpec::default()
            }),
            ..Pod::default()
        };
        assert_eq!(effective_pod_grace_period(&zero_pod, 30), 30);
    }

    #[test]
    fn spec_controller_rbac_passes_w37_and_rejects_planted_delete_or_escalation_verbs() {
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

        // Escalation paths (impersonate / bind / RBAC writes) are also refused.
        let escalation = vec![PolicyRule {
            api_groups: Some(vec!["rbac.authorization.k8s.io".to_owned()]),
            resources: Some(vec!["clusterrolebindings".to_owned()]),
            verbs: vec!["create".to_owned()],
            ..PolicyRule::default()
        }];
        assert_eq!(
            verify_rbac_rules_w37(&escalation).unwrap_err().code(),
            "lifecycle-w37-forbidden-rbac-verb"
        );
    }
}
