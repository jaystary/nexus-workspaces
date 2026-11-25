//! Virtual-cluster `workspace-members` RBAC reconciler (`SPEC.md` §§4.2, 4.4, 4.5, 5.7; `W7`,
//! `W8`, `W15`).
//!
//! Feature: WS7
//!
//! Connects to every awake (`active` / `draining`) Stream's virtual API server via its exported
//! `vc-<name>-access` Secret (`U6`) behind [`VirtualRbacGuard`] and idempotently reconciles:
//! - `ClusterRole/workspace-members`: full `cluster-admin` rules for `access: admin`, or
//!   Kubernetes built-in read-only `view` rules (explicitly excluding `secrets` and all write
//!   verbs) for `access: gitops`.
//! - `ClusterRoleBinding/workspace-members`: binds the Stream's `Group` subject rendered from
//!   `installation.identity.groupScheme` (`{factory}`, `{stream}`, `{role}`) to the immutable
//!   `roleRef: ClusterRole/workspace-members`.

use core::fmt;
use core::future::Future;
use core::str::FromStr;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use futures_util::future::join_all;
use k8s_openapi::api::core::v1::{Namespace, Pod, Secret};
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding, PolicyRule, RoleRef, Subject};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::Api;
use kube::api::ListParams;
use opentelemetry::trace::{Span, SpanKind, Tracer};
use opentelemetry::{KeyValue, global};
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior};
use workspace_model::config::ControllerConfig;
use workspace_model::domain::{AccessMode, DnsLabel, Lifecycle, StreamName};
use workspace_model::error::ErrorClass;
use workspace_model::{LOCAL_OPERATIONAL_TASK_LABEL, MAX_FACTORY_NAME_LEN};

use crate::delivery::adapter::validate_dns_subdomain;
use crate::identity::reconciler::access_observation;
use crate::lifecycle::VCLUSTER_MANAGED_BY_LABEL_KEY;
use crate::rbac::client_guard::{
    CLUSTER_ROLE_KIND, GROUP_SUBJECT_KIND, RBAC_API_GROUP, RbacError, ServerUrlPolicy,
    VIRTUAL_RBAC_FIELD_MANAGER, VirtualClientFactory, VirtualClusterRbacStore, VirtualRbacGuard,
    WORKSPACE_MEMBERS_OBJECT_NAME, classify_rbac_kube_error,
    extract_virtual_credentials_from_secret,
};

/// Default periodic resync interval for virtual `workspace-members` RBAC *(Vorschlag)*.
pub const DEFAULT_RBAC_RESYNC_SECS: u64 = 300;

/// Minimum permitted periodic resync interval in seconds *(Vorschlag)*.
pub const MIN_RBAC_RESYNC_SECS: u64 = 30;

/// Maximum permitted periodic resync interval in seconds *(Vorschlag)*.
pub const MAX_RBAC_RESYNC_SECS: u64 = 3_600;

/// Interval at which [`send_rbac_access_changes`] polls Stream lifecycle, access-mode,
/// `vc-<name>-access` Secret metadata, and control-plane pod state *(Vorschlag)*.
pub const DEFAULT_RBAC_ACCESS_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Initial per-Stream retry backoff when an awake Stream's `vc-<name>-access` Secret is still
/// absent or its virtual API server is still starting (`ErrorClass::Unavailable`) *(Vorschlag)*.
pub const DEFAULT_RBAC_INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(2);

/// Maximum per-Stream retry backoff for consecutive retryable virtual RBAC failures
/// *(Vorschlag)*.
pub const DEFAULT_RBAC_MAX_RETRY_BACKOFF: Duration = Duration::from_secs(60);

/// Default bounded capacity of the virtual RBAC event trigger channel *(Vorschlag)*.
pub const DEFAULT_RBAC_TRIGGER_BUFFER: usize = 64;

/// Operation label for reading a Stream's host `vc-<name>-access` Secret.
const OP_GET_SOURCE_ACCESS_SECRET: &str = "get_source_access_secret";

/// Upper bound applied to poll and retry-backoff configuration durations so `Instant` arithmetic
/// cannot overflow.
const MAX_RBAC_TUNING_DURATION: Duration = Duration::from_secs(MAX_RBAC_RESYNC_SECS);

/// Maximum permitted `groupScheme` string length (`schemas/installation.schema.json`).
pub const MAX_GROUP_SCHEME_LEN: usize = 256;

/// Universal configuration for the virtual `workspace-members` RBAC reconciler (`W7`, `W15`).
///
/// Contains zero hardcoded installation, Factory, Stream, label-prefix, or group-scheme strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualRbacConfig {
    installation_name: DnsLabel,
    factory_name: DnsLabel,
    label_prefix: String,
    group_scheme: String,
    resync_interval: Duration,
    access_poll_interval: Duration,
    initial_retry_backoff: Duration,
    max_retry_backoff: Duration,
    server_url_policy: ServerUrlPolicy,
}

impl VirtualRbacConfig {
    /// Constructs and validates a [`VirtualRbacConfig`] against `SPEC.md` §4.2 and
    /// `schemas/installation.schema.json`.
    pub fn new(
        installation_name: DnsLabel,
        factory_name: DnsLabel,
        label_prefix: impl Into<String>,
        group_scheme: impl Into<String>,
        resync_interval: Duration,
    ) -> Result<Self, RbacError> {
        if factory_name.as_str().len() > MAX_FACTORY_NAME_LEN {
            return Err(RbacError::InvalidConfig {
                field: "factory",
                reason: "must be a DNS label of 1..=30 characters",
            });
        }

        let label_prefix = label_prefix.into();
        validate_dns_subdomain(&label_prefix).map_err(|reason| RbacError::InvalidConfig {
            field: "labelPrefix",
            reason,
        })?;

        let group_scheme = group_scheme.into();
        validate_group_scheme(&group_scheme).map_err(|reason| RbacError::InvalidConfig {
            field: "groupScheme",
            reason,
        })?;

        let resync_secs = resync_interval.as_secs();
        if resync_interval.subsec_nanos() != 0
            || !(MIN_RBAC_RESYNC_SECS..=MAX_RBAC_RESYNC_SECS).contains(&resync_secs)
        {
            return Err(RbacError::InvalidConfig {
                field: "resyncInterval",
                reason: "must be a whole number of seconds between 30 and 3600",
            });
        }

        Ok(Self {
            installation_name,
            factory_name,
            label_prefix,
            group_scheme,
            resync_interval,
            access_poll_interval: DEFAULT_RBAC_ACCESS_POLL_INTERVAL,
            initial_retry_backoff: DEFAULT_RBAC_INITIAL_RETRY_BACKOFF,
            max_retry_backoff: DEFAULT_RBAC_MAX_RETRY_BACKOFF,
            server_url_policy: ServerUrlPolicy::InClusterStream,
        })
    }

    /// Overrides the access-change polling interval (must be > 0 and <= 3600 s).
    pub fn with_access_poll_interval(mut self, interval: Duration) -> Result<Self, RbacError> {
        if interval.is_zero() || interval > MAX_RBAC_TUNING_DURATION {
            return Err(RbacError::InvalidConfig {
                field: "accessPollInterval",
                reason: "must be greater than zero and at most 3600 seconds",
            });
        }
        self.access_poll_interval = interval;
        Ok(self)
    }

    /// Overrides the bounded exponential retry backoff for pending virtual-access readiness and
    /// `ErrorClass::Unavailable` errors (must satisfy `0 < initial <= max <= 3600 s`).
    pub fn with_retry_backoff(
        mut self,
        initial: Duration,
        max: Duration,
    ) -> Result<Self, RbacError> {
        if initial.is_zero() || max < initial || max > MAX_RBAC_TUNING_DURATION {
            return Err(RbacError::InvalidConfig {
                field: "retryBackoff",
                reason: "initial backoff must be > 0 and max backoff must be in initial..=3600s",
            });
        }
        self.initial_retry_backoff = initial;
        self.max_retry_backoff = max;
        Ok(self)
    }

    /// Overrides the virtual API server URL verification policy (production defaults to
    /// [`ServerUrlPolicy::InClusterStream`]).
    #[must_use]
    pub fn with_server_url_policy(mut self, policy: ServerUrlPolicy) -> Self {
        self.server_url_policy = policy;
        self
    }

    /// Loads optional virtual RBAC reconciler configuration from [`ControllerConfig`] and
    /// environment variables mirroring `installation.yaml` (`SPEC.md` §4.2).
    ///
    /// Returns `Ok(None)` when `WORKSPACE_CONTROLLER_GROUP_SCHEME` is unset so minimal startup
    /// runs without virtual RBAC reconciliation unless configured. Fails closed on partial or
    /// invalid configuration (`W7`).
    pub fn from_controller_config_and_env<F>(
        controller: &ControllerConfig,
        env_lookup: F,
    ) -> Result<Option<Self>, RbacError>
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

        let Some(group_scheme) = non_empty("WORKSPACE_CONTROLLER_GROUP_SCHEME") else {
            return Ok(None);
        };

        let installation_name = match controller.installation_name.clone() {
            Some(name) => name,
            None => {
                let raw = non_empty("WORKSPACE_CONTROLLER_INSTALLATION_NAME").ok_or(
                    RbacError::InvalidConfig {
                        field: "installationName",
                        reason: "must be configured when virtual RBAC reconciliation is enabled",
                    },
                )?;
                DnsLabel::parse(&raw, "installationName").map_err(|_| RbacError::InvalidConfig {
                    field: "installationName",
                    reason: "must be a valid lowercase RFC 1123 DNS label (1..=63 characters)",
                })?
            }
        };

        let raw_factory =
            non_empty("WORKSPACE_CONTROLLER_FACTORY_NAME").ok_or(RbacError::InvalidConfig {
                field: "factory",
                reason: "must be configured via WORKSPACE_CONTROLLER_FACTORY_NAME when virtual RBAC reconciliation is enabled",
            })?;
        let factory_name =
            DnsLabel::parse(&raw_factory, "factory").map_err(|_| RbacError::InvalidConfig {
                field: "factory",
                reason: "must be a valid lowercase RFC 1123 DNS label (1..=30 characters)",
            })?;

        let label_prefix =
            non_empty("WORKSPACE_CONTROLLER_LABEL_PREFIX").ok_or(RbacError::InvalidConfig {
                field: "labelPrefix",
                reason: "must be configured via WORKSPACE_CONTROLLER_LABEL_PREFIX when virtual RBAC reconciliation is enabled",
            })?;

        let resync_secs = match non_empty("WORKSPACE_CONTROLLER_RBAC_RESYNC_SECS") {
            Some(raw) => raw.parse::<u64>().map_err(|_| RbacError::InvalidConfig {
                field: "resyncInterval",
                reason: "must be an integer between 30 and 3600 seconds",
            })?,
            None => DEFAULT_RBAC_RESYNC_SECS,
        };

        let cfg = Self::new(
            installation_name,
            factory_name,
            label_prefix,
            group_scheme,
            Duration::from_secs(resync_secs),
        )?;

        Ok(Some(cfg))
    }

    /// Installation identifier (`installation.name`).
    #[must_use]
    pub const fn installation_name(&self) -> &DnsLabel {
        &self.installation_name
    }

    /// Single Factory identifier (`installation.factory`, `D10`).
    #[must_use]
    pub const fn factory_name(&self) -> &DnsLabel {
        &self.factory_name
    }

    /// Layer label prefix (`installation.labelPrefix`).
    #[must_use]
    pub fn label_prefix(&self) -> &str {
        &self.label_prefix
    }

    /// Identity group scheme template (`installation.identity.groupScheme`).
    #[must_use]
    pub fn group_scheme(&self) -> &str {
        &self.group_scheme
    }

    /// Periodic resync interval.
    #[must_use]
    pub const fn resync_interval(&self) -> Duration {
        self.resync_interval
    }

    /// Access-change polling interval (`send_rbac_access_changes`).
    #[must_use]
    pub const fn access_poll_interval(&self) -> Duration {
        self.access_poll_interval
    }

    /// Initial exponential retry delay for pending virtual access / transient unavailability.
    #[must_use]
    pub const fn initial_retry_backoff(&self) -> Duration {
        self.initial_retry_backoff
    }

    /// Maximum exponential retry delay for consecutive retryable virtual RBAC failures.
    #[must_use]
    pub const fn max_retry_backoff(&self) -> Duration {
        self.max_retry_backoff
    }

    /// Virtual API server URL verification policy.
    #[must_use]
    pub const fn server_url_policy(&self) -> &ServerUrlPolicy {
        &self.server_url_policy
    }

    /// Ownership label key: `<labelPrefix>/managed-by`.
    #[must_use]
    pub fn managed_by_label_key(&self) -> String {
        format!("{}/managed-by", self.label_prefix)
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

    /// Access-mode label key: `<labelPrefix>/access`.
    #[must_use]
    pub fn access_label_key(&self) -> String {
        format!("{}/access", self.label_prefix)
    }

    /// Exported virtual-cluster access Secret name in `stream-<name>` (`SPEC.md` §4.4, U6).
    #[must_use]
    pub fn source_access_secret_name(stream: &StreamName) -> String {
        format!("vc-{}-access", stream.as_str())
    }

    /// Renders an OIDC group name from `installation.identity.groupScheme` using `{factory}`,
    /// `{stream}`, and `{role}` with zero hardcoded paths (`W7`).
    #[must_use]
    pub fn render_group_name(&self, stream: &StreamName, role: &str) -> String {
        self.group_scheme
            .replace("{factory}", self.factory_name.as_str())
            .replace("{stream}", stream.as_str())
            .replace("{role}", role)
    }

    /// Computes the deterministic Kubernetes RBAC `Group` subject list bound to
    /// `ClusterRoleBinding/workspace-members` for `(stream, access)`.
    #[must_use]
    pub fn group_subjects_for(&self, stream: &StreamName, access: AccessMode) -> Vec<Subject> {
        vec![Subject {
            api_group: Some(RBAC_API_GROUP.to_owned()),
            kind: GROUP_SUBJECT_KIND.to_owned(),
            name: self.render_group_name(stream, access.as_str()),
            namespace: None,
        }]
    }
}

/// Validates `installation.identity.groupScheme` against `schemas/installation.schema.json`.
pub fn validate_group_scheme(scheme: &str) -> Result<(), &'static str> {
    if scheme.is_empty() || scheme.len() > MAX_GROUP_SCHEME_LEN {
        return Err("must be between 1 and 256 characters");
    }

    let mut has_factory = false;
    let mut has_stream = false;
    let mut has_role = false;

    let bytes = scheme.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'{' {
            let rest = &scheme[i..];
            if rest.starts_with("{factory}") {
                has_factory = true;
                i += "{factory}".len();
            } else if rest.starts_with("{stream}") {
                has_stream = true;
                i += "{stream}".len();
            } else if rest.starts_with("{role}") {
                has_role = true;
                i += "{role}".len();
            } else {
                return Err(
                    "contains unknown or unclosed placeholder; allowed placeholders are {factory}, {stream}, {role}",
                );
            }
        } else if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'-') {
            i += 1;
        } else {
            return Err("contains invalid character outside [A-Za-z0-9_./:-] and placeholders");
        }
    }

    if !(has_factory && has_stream && has_role) {
        return Err("must include all three placeholders: {factory}, {stream}, and {role}");
    }
    Ok(())
}

/// Builds the fixed `RoleRef` targeting `ClusterRole/workspace-members` (`SPEC.md` §5.7).
#[must_use]
pub fn workspace_members_role_ref() -> RoleRef {
    RoleRef {
        api_group: RBAC_API_GROUP.to_owned(),
        kind: CLUSTER_ROLE_KIND.to_owned(),
        name: WORKSPACE_MEMBERS_OBJECT_NAME.to_owned(),
    }
}

/// Returns the deterministic `PolicyRule` list for `ClusterRole/workspace-members` (`SPEC.md` §5.7,
/// `D13`, `W15`):
/// - [`AccessMode::Admin`]: full Kubernetes `cluster-admin` rules (`*` API groups/resources/verbs
///   and `*` non-resource URLs).
/// - [`AccessMode::Gitops`]: explicit Kubernetes 1.35 built-in read-only `view` rules (`get`,
///   `list`, `watch` on non-Secret core, `apps`, `autoscaling`, `batch`, `discovery.k8s.io`,
///   `events.k8s.io`, `networking.k8s.io`, and `policy` resources — explicitly excluding `secrets`,
///   `pods/exec`, `pods/attach`, `pods/portforward`, `serviceaccounts/token`, and all mutating
///   verbs).
///
/// shortcut: static Kubernetes 1.35 `view` rule list is applied directly instead of an
/// `aggregationRule` (`rbac.authorization.k8s.io/aggregate-to-view`) so in-cluster charts or
/// ClusterRoles carrying `aggregate-to-view: "true"` cannot silently widen `gitops` grants to
/// `secrets` or write verbs and so `clusterrole-aggregation-controller` cannot race SSA ownership
/// of `rules`, review and update rules alongside ring Kubernetes minor version upgrades and align
/// `SPEC.md` §5.7 wording.
#[must_use]
pub fn workspace_members_policy_rules(access: AccessMode) -> Vec<PolicyRule> {
    match access {
        AccessMode::Admin => vec![
            PolicyRule {
                api_groups: Some(vec!["*".to_owned()]),
                resources: Some(vec!["*".to_owned()]),
                verbs: vec!["*".to_owned()],
                ..PolicyRule::default()
            },
            PolicyRule {
                non_resource_urls: Some(vec!["*".to_owned()]),
                verbs: vec!["*".to_owned()],
                ..PolicyRule::default()
            },
        ],
        AccessMode::Gitops => {
            let read_verbs = || vec!["get".to_owned(), "list".to_owned(), "watch".to_owned()];
            let rule = |api_group: &str, resources: &[&str]| PolicyRule {
                api_groups: Some(vec![api_group.to_owned()]),
                resources: Some(resources.iter().map(|&r| r.to_owned()).collect()),
                verbs: read_verbs(),
                ..PolicyRule::default()
            };

            vec![
                // Core v1 read-only resources matching Kubernetes built-in `view` ClusterRole.
                // Explicitly omits `secrets`, `pods/exec`, `pods/attach`, `pods/portforward`,
                // `pods/proxy`, `services/proxy`, and `serviceaccounts/token`.
                rule(
                    "",
                    &[
                        "bindings",
                        "configmaps",
                        "endpoints",
                        "events",
                        "limitranges",
                        "namespaces",
                        "namespaces/status",
                        "persistentvolumeclaims",
                        "persistentvolumeclaims/status",
                        "pods",
                        "pods/log",
                        "pods/status",
                        "replicationcontrollers",
                        "replicationcontrollers/scale",
                        "replicationcontrollers/status",
                        "resourcequotas",
                        "resourcequotas/status",
                        "serviceaccounts",
                        "services",
                        "services/status",
                    ],
                ),
                rule(
                    "apps",
                    &[
                        "controllerrevisions",
                        "daemonsets",
                        "daemonsets/status",
                        "deployments",
                        "deployments/scale",
                        "deployments/status",
                        "replicasets",
                        "replicasets/scale",
                        "replicasets/status",
                        "statefulsets",
                        "statefulsets/scale",
                        "statefulsets/status",
                    ],
                ),
                rule(
                    "autoscaling",
                    &[
                        "horizontalpodautoscalers",
                        "horizontalpodautoscalers/status",
                    ],
                ),
                rule(
                    "batch",
                    &["cronjobs", "cronjobs/status", "jobs", "jobs/status"],
                ),
                rule("discovery.k8s.io", &["endpointslices"]),
                rule("events.k8s.io", &["events"]),
                rule(
                    "networking.k8s.io",
                    &["ingresses", "ingresses/status", "networkpolicies"],
                ),
                rule(
                    "policy",
                    &["poddisruptionbudgets", "poddisruptionbudgets/status"],
                ),
            ]
        }
    }
}

/// Builds the desired `ClusterRole/workspace-members` object ready for Server-Side Apply inside
/// `stream`'s virtual cluster (`W7`, `W8`, `W15`).
#[must_use]
pub fn build_workspace_members_cluster_role(
    config: &VirtualRbacConfig,
    stream: &StreamName,
    access: AccessMode,
) -> ClusterRole {
    ClusterRole {
        metadata: ObjectMeta {
            name: Some(WORKSPACE_MEMBERS_OBJECT_NAME.to_owned()),
            labels: Some(desired_rbac_labels(config, stream, access)),
            ..ObjectMeta::default()
        },
        aggregation_rule: None,
        rules: Some(workspace_members_policy_rules(access)),
    }
}

/// Builds the desired `ClusterRoleBinding/workspace-members` object ready for Server-Side Apply
/// inside `stream`'s virtual cluster (`W7`, `W8`, `W15`).
#[must_use]
pub fn build_workspace_members_cluster_role_binding(
    config: &VirtualRbacConfig,
    stream: &StreamName,
    access: AccessMode,
) -> ClusterRoleBinding {
    ClusterRoleBinding {
        metadata: ObjectMeta {
            name: Some(WORKSPACE_MEMBERS_OBJECT_NAME.to_owned()),
            labels: Some(desired_rbac_labels(config, stream, access)),
            ..ObjectMeta::default()
        },
        role_ref: workspace_members_role_ref(),
        subjects: Some(config.group_subjects_for(stream, access)),
    }
}

fn desired_rbac_labels(
    config: &VirtualRbacConfig,
    stream: &StreamName,
    access: AccessMode,
) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    labels.insert(
        config.managed_by_label_key(),
        VIRTUAL_RBAC_FIELD_MANAGER.to_owned(),
    );
    labels.insert(config.stream_label_key(), stream.as_str().to_owned());
    labels.insert(
        config.installation_label_key(),
        config.installation_name().as_str().to_owned(),
    );
    labels.insert(config.access_label_key(), access.as_str().to_owned());
    labels
}

fn labels_contain_desired(
    existing: Option<&BTreeMap<String, String>>,
    desired: &ObjectMeta,
) -> bool {
    let Some(desired_labels) = desired.labels.as_ref() else {
        return true;
    };
    let Some(existing_labels) = existing else {
        return false;
    };
    desired_labels
        .iter()
        .all(|(k, v)| existing_labels.get(k) == Some(v))
}

fn cluster_role_in_sync(existing: &ClusterRole, desired: &ClusterRole) -> bool {
    existing.aggregation_rule.is_none()
        && existing.rules == desired.rules
        && labels_contain_desired(existing.metadata.labels.as_ref(), &desired.metadata)
}

fn cluster_role_binding_in_sync(
    existing: &ClusterRoleBinding,
    desired: &ClusterRoleBinding,
) -> bool {
    existing.role_ref == desired.role_ref
        && existing.subjects == desired.subjects
        && labels_contain_desired(existing.metadata.labels.as_ref(), &desired.metadata)
}

/// Observed runtime state of a Stream namespace needed for virtual RBAC reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RbacStreamSnapshot {
    pub name: StreamName,
    pub namespace: String,
    pub lifecycle: Lifecycle,
    pub access: AccessMode,
}

/// Read-only host Namespace discovery boundary for virtual RBAC reconciliation (`SPEC.md` §5.6).
pub trait RbacStreamDiscovery: Send + Sync {
    /// Lists all valid Stream namespaces belonging to this installation.
    fn list_streams(
        &self,
    ) -> impl Future<Output = Result<Vec<RbacStreamSnapshot>, RbacError>> + Send;

    /// Fetches a single Stream's snapshot, or `Ok(None)` if absent, terminating, or invalid.
    fn get_stream(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<Option<RbacStreamSnapshot>, RbacError>> + Send;

    /// Observes the virtual-access revision (`vc-<name>-access` Secret metadata + control-plane
    /// pod readiness/restart state) for each awake Stream in `snapshots` for change detection
    /// ([`send_rbac_access_changes`]): `Ok(None)` while its access Secret is absent. A Stream
    /// mapped to an error, or omitted, was not observed in this poll and retains its previous
    /// observation.
    fn observe_access(
        &self,
        snapshots: &[RbacStreamSnapshot],
    ) -> impl Future<Output = BTreeMap<StreamName, Result<Option<String>, RbacError>>> + Send {
        let observed = snapshots
            .iter()
            .filter(|s| matches!(s.lifecycle, Lifecycle::Active | Lifecycle::Draining))
            .map(|s| (s.name.clone(), Ok(None)))
            .collect();
        async move { observed }
    }
}

/// Read-only reader for a Stream's exported virtual kubeconfig Secret (`vc-<name>-access`) in
/// `stream-<name>` (`SPEC.md` §5.6 item 1, U6).
pub trait SourceAccessSecretReader: Send + Sync {
    /// Fetches `secret_name` from `source_namespace` (`Ok(None)` on `404 Not Found`).
    fn get_source_access_secret(
        &self,
        source_namespace: &str,
        secret_name: &str,
    ) -> impl Future<Output = Result<Option<Secret>, RbacError>> + Send;
}

/// Production read-only [`RbacStreamDiscovery`] backed by cluster-scoped `Api<Namespace>`.
///
/// Resolves each Stream's `access` mode strictly from the `<labelPrefix>/access` host namespace
/// label emitted by `charts/boundary` (`SPEC.md` §4.4 item 1), failing closed whenever the label
/// is missing or invalid rather than guessing `admin` or silently downgrading.
#[derive(Clone)]
pub struct KubeRbacStreamDiscovery {
    client: kube::Client,
    namespaces: Api<Namespace>,
    config: VirtualRbacConfig,
}

impl KubeRbacStreamDiscovery {
    /// Creates a read-only host Stream namespace discovery client for `config`.
    #[must_use]
    pub fn new(client: kube::Client, config: VirtualRbacConfig) -> Self {
        Self {
            namespaces: Api::all(client.clone()),
            client,
            config,
        }
    }
}

fn stream_control_plane_pods<'a>(stream: &StreamName, pods: &'a [Pod]) -> Vec<&'a Pod> {
    let namespace = stream.namespace();
    let release = stream.vcluster_release();
    pods.iter()
        .filter(|pod| {
            pod.metadata.namespace.as_deref() == Some(namespace.as_str())
                && pod.metadata.labels.as_ref().is_some_and(|labels| {
                    labels.get("app").is_some_and(|app| app == "vcluster")
                        && !labels.contains_key(VCLUSTER_MANAGED_BY_LABEL_KEY)
                        && labels.get("release").is_some_and(|r| *r == release)
                })
        })
        .collect()
}

impl RbacStreamDiscovery for KubeRbacStreamDiscovery {
    async fn list_streams(&self) -> Result<Vec<RbacStreamSnapshot>, RbacError> {
        let selector = self.config.stream_label_key();
        let list = self
            .namespaces
            .list(&ListParams::default().labels(&selector))
            .await
            .map_err(|err| classify_rbac_kube_error("list_stream_namespaces", &err))?;

        let mut snapshots = Vec::new();
        for ns in &list.items {
            if let Some(snap) = parse_rbac_stream_namespace(&self.config, ns) {
                snapshots.push(snap);
            }
        }
        snapshots.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(snapshots)
    }

    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<RbacStreamSnapshot>, RbacError> {
        let ns_name = stream.namespace();
        let maybe_ns = self
            .namespaces
            .get_opt(&ns_name)
            .await
            .map_err(|err| classify_rbac_kube_error("get_stream_namespace", &err))?;

        Ok(maybe_ns
            .as_ref()
            .and_then(|ns| parse_rbac_stream_namespace(&self.config, ns))
            .filter(|snap| snap.name == *stream))
    }

    /// One cluster-wide list of vCluster control-plane pods (excluding synced tenant pods), then
    /// a metadata-only read of each awake Stream's `vc-<name>-access` Secret (the sole Secret
    /// granted by per-Stream RBAC, by name).
    async fn observe_access(
        &self,
        snapshots: &[RbacStreamSnapshot],
    ) -> BTreeMap<StreamName, Result<Option<String>, RbacError>> {
        let awake: Vec<&StreamName> = snapshots
            .iter()
            .filter(|s| matches!(s.lifecycle, Lifecycle::Active | Lifecycle::Draining))
            .map(|s| &s.name)
            .collect();
        if awake.is_empty() {
            return BTreeMap::new();
        }
        let selector = format!("app=vcluster,!{VCLUSTER_MANAGED_BY_LABEL_KEY}");
        let control_planes = ListParams::default().labels(&selector);
        let pods = match Api::<Pod>::all(self.client.clone())
            .list(&control_planes)
            .await
        {
            Ok(list) => list.items,
            Err(err) => {
                let err = classify_rbac_kube_error("list_control_plane_pods", &err);
                tracing::warn!(
                    event = "rbac_control_plane_pod_list_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                // Omit all awake Streams so each preserves its previous observation and is
                // retried on the next poll without emitting N duplicate warnings.
                return BTreeMap::new();
            }
        };
        let reads = awake.into_iter().map(|stream| {
            let secrets: Api<Secret> = Api::namespaced(self.client.clone(), &stream.namespace());
            let name = VirtualRbacConfig::source_access_secret_name(stream);
            async move { (stream, secrets.get_metadata_opt(&name).await) }
        });
        join_all(reads)
            .await
            .into_iter()
            .map(|(stream, secret)| {
                let observed = match secret {
                    Ok(secret) => {
                        let own = stream_control_plane_pods(stream, &pods);
                        Ok(access_observation(
                            secret
                                .and_then(|meta| meta.metadata.resource_version)
                                .as_deref(),
                            &own,
                        ))
                    }
                    Err(err) => Err(classify_rbac_kube_error(
                        "observe_source_access_secret",
                        &err,
                    )),
                };
                (stream.clone(), observed)
            })
            .collect()
    }
}

/// Production read-only [`SourceAccessSecretReader`] backed by namespaced `Api<Secret>::get_opt`.
#[derive(Clone)]
pub struct KubeSourceAccessSecretReader {
    client: kube::Client,
}

impl KubeSourceAccessSecretReader {
    /// Creates a read-only exported access Secret reader.
    #[must_use]
    pub const fn new(client: kube::Client) -> Self {
        Self { client }
    }
}

impl SourceAccessSecretReader for KubeSourceAccessSecretReader {
    async fn get_source_access_secret(
        &self,
        source_namespace: &str,
        secret_name: &str,
    ) -> Result<Option<Secret>, RbacError> {
        let api: Api<Secret> = Api::namespaced(self.client.clone(), source_namespace);
        api.get_opt(secret_name)
            .await
            .map_err(|err| classify_rbac_kube_error(OP_GET_SOURCE_ACCESS_SECRET, &err))
    }
}

/// Parses and validates a host [`Namespace`] into an [`RbacStreamSnapshot`], failing closed on
/// terminating namespaces, name/installation mismatches, or missing/invalid `lifecycle` or
/// `<labelPrefix>/access` labels (`SPEC.md` §4.4 item 1).
#[must_use]
pub fn parse_rbac_stream_namespace(
    config: &VirtualRbacConfig,
    ns: &Namespace,
) -> Option<RbacStreamSnapshot> {
    if ns.metadata.deletion_timestamp.is_some() {
        return None;
    }

    let labels = ns.metadata.labels.as_ref()?;
    let ns_name = ns.metadata.name.as_deref()?;

    let stream_key = config.stream_label_key();
    let raw_stream = labels.get(&stream_key)?;
    let Ok(stream) = StreamName::parse(raw_stream) else {
        tracing::warn!(
            event = "rbac_stream_namespace_ignored",
            reason = "invalid_stream_label",
            namespace = ns_name,
        );
        return None;
    };

    let expected_ns = stream.namespace();
    if ns_name != expected_ns {
        tracing::warn!(
            event = "rbac_stream_namespace_ignored",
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
            event = "rbac_stream_namespace_ignored",
            reason = "installation_mismatch",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    }

    let lifecycle_key = config.lifecycle_label_key();
    let Some(raw_lifecycle) = labels.get(&lifecycle_key) else {
        tracing::warn!(
            event = "rbac_stream_namespace_ignored",
            reason = "missing_lifecycle_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };
    let Ok(lifecycle) = Lifecycle::from_str(raw_lifecycle) else {
        tracing::warn!(
            event = "rbac_stream_namespace_ignored",
            reason = "invalid_lifecycle_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };

    let access_key = config.access_label_key();
    let Some(raw_access) = labels.get(&access_key) else {
        tracing::warn!(
            event = "rbac_stream_namespace_ignored",
            reason = "missing_access_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };
    let Ok(access) = AccessMode::from_str(raw_access) else {
        tracing::warn!(
            event = "rbac_stream_namespace_ignored",
            reason = "invalid_access_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };

    Some(RbacStreamSnapshot {
        name: stream,
        namespace: expected_ns,
        lifecycle,
        access,
    })
}

/// Concrete reconciliation action performed on `ClusterRole/workspace-members` or
/// `ClusterRoleBinding/workspace-members`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RbacObjectAction {
    Created,
    Updated,
    Noop,
}

impl RbacObjectAction {
    /// Stable structured-log string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "create",
            Self::Updated => "update",
            Self::Noop => "noop",
        }
    }
}

impl fmt::Display for RbacObjectAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of reconciling virtual RBAC for one Stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VirtualRbacOutcome {
    Reconciled {
        stream: StreamName,
        access: AccessMode,
        role_action: RbacObjectAction,
        binding_action: RbacObjectAction,
    },
    SkippedNotAwake {
        stream: StreamName,
        lifecycle: Lifecycle,
    },
    WaitingForAccessSecret {
        stream: StreamName,
    },
    StreamAbsent {
        stream: StreamName,
    },
}

/// Summary of a full virtual RBAC reconciliation pass across all discovered Streams.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VirtualRbacPassReport {
    pub outcomes: Vec<VirtualRbacOutcome>,
    pub errors: Vec<(StreamName, RbacError)>,
}

/// Event-driven trigger sent into [`VirtualRbacReconciler::run_loop`] when a Stream's lifecycle,
/// declared access mode, exported `vc-<name>-access` Secret, or control-plane pod state changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RbacTrigger {
    /// Reconcile a single Stream immediately (and reset any pending retry backoff).
    Stream(StreamName),
    /// Reconcile every Stream reported by [`RbacStreamDiscovery`].
    FullResync,
    /// The Stream is no longer listed: drop its pending retries.
    Gone(StreamName),
}

/// Last observation per Stream: lifecycle, declared access mode, and virtual-access revision.
pub type RbacAccessSeen = BTreeMap<StreamName, (Lifecycle, AccessMode, Option<String>)>;

/// Initial observation of every Stream, sending nothing: taken before the reconciler's startup
/// full pass so changes after startup are delivered immediately without reconciling healthy
/// Streams twice at boot.
pub async fn seed_rbac_access<D: RbacStreamDiscovery>(discovery: &D) -> RbacAccessSeen {
    let mut seen = RbacAccessSeen::new();
    send_changed_rbac_streams(discovery, None, &mut seen).await;
    seen
}

/// Polls every `poll_interval` from `seen` onward and sends an [`RbacTrigger::Stream`] for every
/// Stream whose lifecycle, access mode, or virtual-access observation (`vc-<name>-access` Secret
/// metadata and control-plane pod readiness/restarts) differs from the previous poll, and an
/// [`RbacTrigger::Gone`] when a previously seen Stream disappears.
///
/// A Stream whose observation read fails (e.g. `403` before per-Stream RBAC finishes syncing or a
/// transient API error) keeps its previous observation (or stays unseen if new) and is retried on
/// the next poll, so virtual RBAC is written as soon as the Stream's virtual access becomes
/// available instead of waiting for the next 5-minute periodic resync (`SPEC.md` §5.7). Returns
/// cleanly when `cancel_rx` signals `true` or closes, or when the trigger receiver is dropped.
// shortcut: one cluster-wide control-plane pod list and one Secret metadata GET per awake Stream
// and poll; replace with watches when the Stream count makes that load visible on the host API.
pub async fn send_rbac_access_changes<D: RbacStreamDiscovery>(
    discovery: &D,
    trigger_tx: &mpsc::Sender<RbacTrigger>,
    poll_interval: Duration,
    mut seen: RbacAccessSeen,
    cancel_rx: &mut watch::Receiver<bool>,
) {
    if *cancel_rx.borrow() {
        return;
    }
    let poll_interval = if poll_interval.is_zero() {
        DEFAULT_RBAC_ACCESS_POLL_INTERVAL
    } else {
        poll_interval.min(MAX_RBAC_TUNING_DURATION)
    };
    let start = Instant::now()
        .checked_add(poll_interval)
        .unwrap_or_else(Instant::now);
    let mut ticker = tokio::time::interval_at(start, poll_interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        let open = tokio::select! {
            biased;
            () = wait_for_cancel(cancel_rx) => false,
            open = async {
                ticker.tick().await;
                send_changed_rbac_streams(discovery, Some(trigger_tx), &mut seen).await
            } => open,
        };
        if !open {
            return;
        }
    }
}

/// Splits an `access_observation` token (`"<secret_rv>/<uid>:<ready>:<restarts>,..."`) into the
/// Secret `resourceVersion` and whether at least one control-plane pod is currently `Ready=True`.
fn parse_access_revision(revision: &str) -> (&str, bool) {
    let (secret_rv, pods) = revision.split_once('/').unwrap_or((revision, ""));
    let any_ready = pods.split(',').any(|entry| {
        let mut parts = entry.split(':');
        let _uid = parts.next();
        parts.next() == Some("true")
    });
    (secret_rv, any_ready)
}

/// Decides whether an observation transition for a Stream warrants sending an immediate
/// [`RbacTrigger::Stream`] (and resetting any pending retry backoff).
///
/// Triggers on:
/// - newly discovered Streams (`previous == None`),
/// - any `lifecycle` or `access` label change,
/// - `vc-<name>-access` Secret creation (`None -> Some`) or `resourceVersion` rotation,
/// - control-plane pod state changes where at least one control-plane pod is `Ready=True`
///   (becoming Ready, new Ready pod, or Ready pod restart).
///
/// Suppresses immediate reconnect triggers when ONLY control-plane pod state changed while zero
/// pods are `Ready=True` (e.g., `Ready=True -> Ready=False` flapping or `Ready=False` crash loops)
/// or when the Secret disappeared (`Some -> None`), updating `seen` cleanly without resetting
/// bounded `pending_retries` backoff.
fn should_trigger_on_observation_change(
    previous: Option<&(Lifecycle, AccessMode, Option<String>)>,
    current: &(Lifecycle, AccessMode, Option<String>),
) -> bool {
    let Some(prev) = previous else {
        return true;
    };
    if prev == current {
        return false;
    }
    if prev.0 != current.0 || prev.1 != current.1 {
        return true;
    }
    match (prev.2.as_deref(), current.2.as_deref()) {
        (None, Some(_)) => true,
        (Some(_), None) | (None, None) => false,
        (Some(prev_rev), Some(cur_rev)) => {
            let (prev_secret_rv, _) = parse_access_revision(prev_rev);
            let (cur_secret_rv, cur_any_ready) = parse_access_revision(cur_rev);
            prev_secret_rv != cur_secret_rv || cur_any_ready
        }
    }
}

/// One poll; with `trigger_tx` `None` it only records. Returns `false` once the receiver is gone.
async fn send_changed_rbac_streams<D: RbacStreamDiscovery>(
    discovery: &D,
    trigger_tx: Option<&mpsc::Sender<RbacTrigger>>,
    seen: &mut RbacAccessSeen,
) -> bool {
    let snapshots = match discovery.list_streams().await {
        Ok(snapshots) => snapshots,
        Err(err) => {
            tracing::warn!(
                event = "rbac_access_poll_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                error_code = err.code(),
                error_class = err.class().as_str(),
                detail = %err,
            );
            return true;
        }
    };
    let mut observed = discovery.observe_access(&snapshots).await;
    let listed: BTreeSet<StreamName> = snapshots.iter().map(|s| s.name.clone()).collect();
    let mut triggers = Vec::new();
    let mut next = RbacAccessSeen::new();
    for snapshot in snapshots {
        let revision = match snapshot.lifecycle {
            Lifecycle::Active | Lifecycle::Draining => match observed.remove(&snapshot.name) {
                Some(Ok(revision)) => revision,
                failed => {
                    if let Some(Err(err)) = failed {
                        tracing::warn!(
                            event = "rbac_access_observation_failed",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            stream = %snapshot.name,
                            error_code = err.code(),
                            error_class = err.class().as_str(),
                            detail = %err,
                        );
                    }
                    // Not observed in this poll: preserve prior observation and retry on next poll.
                    if let Some(previous) = seen.get(&snapshot.name) {
                        next.insert(snapshot.name, previous.clone());
                    }
                    continue;
                }
            },
            Lifecycle::Sleeping | Lifecycle::Detached => None,
        };
        let observation = (snapshot.lifecycle, snapshot.access, revision);
        if should_trigger_on_observation_change(seen.get(&snapshot.name), &observation) {
            triggers.push(RbacTrigger::Stream(snapshot.name.clone()));
        }
        next.insert(snapshot.name, observation);
    }
    triggers.extend(
        seen.keys()
            .filter(|stream| !listed.contains(*stream))
            .cloned()
            .map(RbacTrigger::Gone),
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
    next_at: Instant,
    backoff: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FullPassStatus {
    Completed,
    ListFailed,
    Cancelled,
}

impl<D, R, F> VirtualRbacReconciler<D, R, F>
where
    D: RbacStreamDiscovery,
    R: SourceAccessSecretReader,
    F: VirtualClientFactory,
{
    fn schedule_full_resync_retry(&self, pending_full_resync: &mut Option<PendingRetry>) {
        let next_backoff = match pending_full_resync {
            Some(prev) => prev
                .backoff
                .saturating_mul(2)
                .min(self.config.max_retry_backoff()),
            None => self.config.initial_retry_backoff(),
        };
        let next_at = Instant::now()
            .checked_add(next_backoff)
            .unwrap_or_else(Instant::now);
        *pending_full_resync = Some(PendingRetry {
            next_at,
            backoff: next_backoff,
        });
    }
}

/// Virtual `workspace-members` RBAC reconciler (`SPEC.md` §5.7, `W8`, `W15`).
pub struct VirtualRbacReconciler<D, R, F> {
    config: VirtualRbacConfig,
    discovery: D,
    secret_reader: R,
    client_factory: F,
}

impl<D, R, F> VirtualRbacReconciler<D, R, F>
where
    D: RbacStreamDiscovery,
    R: SourceAccessSecretReader,
    F: VirtualClientFactory,
{
    /// Constructs a new [`VirtualRbacReconciler`].
    #[must_use]
    pub const fn new(
        config: VirtualRbacConfig,
        discovery: D,
        secret_reader: R,
        client_factory: F,
    ) -> Self {
        Self {
            config,
            discovery,
            secret_reader,
            client_factory,
        }
    }

    /// Borrows the validated [`VirtualRbacConfig`].
    #[must_use]
    pub const fn config(&self) -> &VirtualRbacConfig {
        &self.config
    }

    /// Directly reconciles `ClusterRole/workspace-members` and
    /// `ClusterRoleBinding/workspace-members` against an already-connected [`VirtualRbacGuard`].
    ///
    /// Guarantees:
    /// - Writes ONLY `ClusterRole/workspace-members` and `ClusterRoleBinding/workspace-members`
    ///   through `guard` (`W8`).
    /// - Performs zero writes (`Noop`) when rules, labels, and subjects already match desired state.
    /// - Repairs drifted rules, rogue `aggregationRule`, drifted labels, or drifted subjects in
    ///   place via Server-Side Apply without mutating `ClusterRoleBinding.roleRef` (`SPEC.md` §5.7).
    /// - Fails closed with [`RbacError::ImmutableRoleRefDrift`] if an existing binding points to
    ///   any `roleRef` other than `ClusterRole/workspace-members`.
    pub async fn reconcile_virtual_cluster<S: VirtualClusterRbacStore>(
        &self,
        stream: &StreamName,
        access: AccessMode,
        guard: &VirtualRbacGuard<S>,
    ) -> Result<VirtualRbacOutcome, RbacError> {
        let desired_role = build_workspace_members_cluster_role(&self.config, stream, access);
        let desired_binding =
            build_workspace_members_cluster_role_binding(&self.config, stream, access);

        let role_action = match guard
            .get_cluster_role(WORKSPACE_MEMBERS_OBJECT_NAME)
            .await?
        {
            None => {
                guard.apply_cluster_role(&desired_role, false).await?;
                RbacObjectAction::Created
            }
            Some(existing) => {
                if cluster_role_in_sync(&existing, &desired_role) {
                    RbacObjectAction::Noop
                } else {
                    let clear_agg = existing.aggregation_rule.is_some();
                    guard.apply_cluster_role(&desired_role, clear_agg).await?;
                    RbacObjectAction::Updated
                }
            }
        };

        let binding_action = match guard
            .get_cluster_role_binding(WORKSPACE_MEMBERS_OBJECT_NAME)
            .await?
        {
            None => {
                guard.apply_cluster_role_binding(&desired_binding).await?;
                RbacObjectAction::Created
            }
            Some(existing) => {
                if existing.role_ref != desired_binding.role_ref {
                    return Err(RbacError::ImmutableRoleRefDrift {
                        stream: stream.as_str().to_owned(),
                        expected: format!(
                            "{}/{}/{}",
                            desired_binding.role_ref.api_group,
                            desired_binding.role_ref.kind,
                            desired_binding.role_ref.name
                        ),
                        found: format!(
                            "{}/{}/{}",
                            existing.role_ref.api_group,
                            existing.role_ref.kind,
                            existing.role_ref.name
                        ),
                    });
                }
                if cluster_role_binding_in_sync(&existing, &desired_binding) {
                    RbacObjectAction::Noop
                } else {
                    guard.apply_cluster_role_binding(&desired_binding).await?;
                    RbacObjectAction::Updated
                }
            }
        };

        Ok(VirtualRbacOutcome::Reconciled {
            stream: stream.clone(),
            access,
            role_action,
            binding_action,
        })
    }

    /// Reconciles virtual RBAC for a single Stream by name, emitting an OpenTelemetry span and
    /// structured JSON log (`task_id = "betrieb"`).
    pub async fn reconcile_stream(
        &self,
        stream: &StreamName,
    ) -> Result<VirtualRbacOutcome, RbacError> {
        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("rbac.reconcile_stream")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![
                KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                KeyValue::new("workspace.stream", stream.as_str().to_owned()),
            ])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        let result = match self.discovery.get_stream(stream).await {
            Ok(Some(snapshot)) => self.reconcile_snapshot(&snapshot).await,
            Ok(None) => Ok(VirtualRbacOutcome::StreamAbsent {
                stream: stream.clone(),
            }),
            Err(err) => Err(err),
        };

        log_rbac_outcome(stream, &result, &mut span, &trace_id, &span_id);
        span.end();
        result
    }

    /// Reconciles virtual RBAC for an already-discovered [`RbacStreamSnapshot`].
    pub async fn reconcile_snapshot(
        &self,
        snapshot: &RbacStreamSnapshot,
    ) -> Result<VirtualRbacOutcome, RbacError> {
        match snapshot.lifecycle {
            Lifecycle::Sleeping | Lifecycle::Detached => {
                return Ok(VirtualRbacOutcome::SkippedNotAwake {
                    stream: snapshot.name.clone(),
                    lifecycle: snapshot.lifecycle,
                });
            }
            Lifecycle::Active | Lifecycle::Draining => {}
        }

        let secret_name = VirtualRbacConfig::source_access_secret_name(&snapshot.name);
        let Some(secret) = self
            .secret_reader
            .get_source_access_secret(&snapshot.namespace, &secret_name)
            .await?
        else {
            return Ok(VirtualRbacOutcome::WaitingForAccessSecret {
                stream: snapshot.name.clone(),
            });
        };

        let creds = extract_virtual_credentials_from_secret(
            &snapshot.name,
            &secret,
            self.config.server_url_policy(),
        )?;
        let guard = self.client_factory.connect(&creds).await?;
        self.reconcile_virtual_cluster(&snapshot.name, snapshot.access, &guard)
            .await
    }

    /// Reconciles every discovered Stream namespace, continuing past per-Stream errors so one
    /// unreachable virtual cluster never blocks healthy Streams.
    pub async fn reconcile_all(&self) -> Result<VirtualRbacPassReport, RbacError> {
        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("rbac.reconcile_all")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![KeyValue::new(
                "workspace.task_id",
                LOCAL_OPERATIONAL_TASK_LABEL,
            )])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        let streams = match self.discovery.list_streams().await {
            Ok(list) => list,
            Err(err) => {
                span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                tracing::error!(
                    event = "rbac_resync_list_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                    trace_id = %trace_id,
                    span_id = %span_id,
                );
                span.end();
                return Err(err);
            }
        };

        let mut report = VirtualRbacPassReport::default();
        for snapshot in &streams {
            let mut stream_span = tracer
                .span_builder("rbac.reconcile_stream")
                .with_kind(SpanKind::Internal)
                .with_attributes(vec![
                    KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                    KeyValue::new("workspace.stream", snapshot.name.as_str().to_owned()),
                ])
                .start(&tracer);
            let (st_trace, st_span) = span_ids(&stream_span);
            let res = self.reconcile_snapshot(snapshot).await;
            log_rbac_outcome(&snapshot.name, &res, &mut stream_span, &st_trace, &st_span);
            stream_span.end();

            match res {
                Ok(outcome) => report.outcomes.push(outcome),
                Err(err) => report.errors.push((snapshot.name.clone(), err)),
            }
        }

        tracing::info!(
            event = "rbac_resync_complete",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            streams_processed = report.outcomes.len(),
            error_count = report.errors.len(),
            trace_id = %trace_id,
            span_id = %span_id,
        );
        span.end();
        Ok(report)
    }

    /// Runs the event-driven + bounded-backoff retry + periodic resync reconciliation loop until
    /// `shutdown` signals `true` or closes (on `SIGTERM` or leadership step-down).
    pub async fn run_loop(
        &self,
        trigger_rx: &mut mpsc::Receiver<RbacTrigger>,
        shutdown: &mut watch::Receiver<bool>,
    ) {
        if *shutdown.borrow() {
            tracing::info!(
                event = "rbac_reconciler_stopped",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            );
            return;
        }

        let mut pending_retries = BTreeMap::<StreamName, PendingRetry>::new();
        let mut pending_full_resync: Option<PendingRetry> = None;

        match self
            .run_cancellable_full_pass(&mut pending_retries, shutdown)
            .await
        {
            FullPassStatus::Completed => {}
            FullPassStatus::ListFailed => {
                self.schedule_full_resync_retry(&mut pending_full_resync);
            }
            FullPassStatus::Cancelled => {
                tracing::info!(
                    event = "rbac_reconciler_stopped",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                );
                return;
            }
        }

        let resync_start = Instant::now()
            .checked_add(self.config.resync_interval())
            .unwrap_or_else(Instant::now);
        let mut ticker = tokio::time::interval_at(resync_start, self.config.resync_interval());
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut triggers_open = true;

        loop {
            if *shutdown.borrow() {
                break;
            }

            let next_retry = next_retry_deadline(&pending_retries, pending_full_resync.as_ref());

            tokio::select! {
                biased;
                () = wait_for_cancel(shutdown) => {
                    break;
                }
                maybe_trigger = trigger_rx.recv(), if triggers_open => {
                    match maybe_trigger {
                        Some(RbacTrigger::Stream(stream)) => {
                            if !self
                                .reconcile_one_cancellable(
                                    &stream,
                                    true,
                                    &mut pending_retries,
                                    shutdown,
                                )
                                .await
                            {
                                break;
                            }
                        }
                        Some(RbacTrigger::Gone(stream)) => {
                            pending_retries.remove(&stream);
                            tracing::info!(
                                event = "virtual_rbac_stream_gone",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                stream = %stream,
                            );
                        }
                        Some(RbacTrigger::FullResync) => {
                            match self
                                .run_cancellable_full_pass(&mut pending_retries, shutdown)
                                .await
                            {
                                FullPassStatus::Completed => {
                                    pending_full_resync = None;
                                }
                                FullPassStatus::ListFailed => {
                                    self.schedule_full_resync_retry(&mut pending_full_resync);
                                }
                                FullPassStatus::Cancelled => {
                                    break;
                                }
                            }
                        }
                        None => {
                            triggers_open = false;
                        }
                    }
                }
                () = sleep_until_optional(next_retry), if next_retry.is_some() => {
                    let now = Instant::now();
                    if pending_full_resync
                        .as_ref()
                        .is_some_and(|entry| entry.next_at <= now)
                    {
                        match self
                            .run_cancellable_full_pass(&mut pending_retries, shutdown)
                            .await
                        {
                            FullPassStatus::Completed => {
                                pending_full_resync = None;
                                continue;
                            }
                            FullPassStatus::ListFailed => {
                                self.schedule_full_resync_retry(&mut pending_full_resync);
                            }
                            FullPassStatus::Cancelled => {
                                break;
                            }
                        }
                    }
                    let due: Vec<StreamName> = pending_retries
                        .iter()
                        .filter(|(_, entry)| entry.next_at <= now)
                        .map(|(stream, _)| stream.clone())
                        .collect();
                    let mut cancelled = false;
                    for stream in due {
                        if !self
                            .reconcile_one_cancellable(
                                &stream,
                                false,
                                &mut pending_retries,
                                shutdown,
                            )
                            .await
                        {
                            cancelled = true;
                            break;
                        }
                    }
                    if cancelled {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    match self
                        .run_cancellable_full_pass(&mut pending_retries, shutdown)
                        .await
                    {
                        FullPassStatus::Completed => {
                            pending_full_resync = None;
                        }
                        FullPassStatus::ListFailed => {
                            self.schedule_full_resync_retry(&mut pending_full_resync);
                        }
                        FullPassStatus::Cancelled => {
                            break;
                        }
                    }
                }
            }
        }

        tracing::info!(
            event = "rbac_reconciler_stopped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        );
    }

    /// Runs the full production virtual RBAC reconciler: seeds initial access observations, polls
    /// Stream/Secret/control-plane changes via [`send_rbac_access_changes`], and reconciles
    /// event-driven triggers, bounded retries, and periodic full resyncs until `shutdown` signals
    /// `true` or closes.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        if *shutdown.borrow() {
            tracing::info!(
                event = "rbac_reconciler_stopped",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            );
            return;
        }

        let mut poll_shutdown = shutdown.clone();
        let seen = tokio::select! {
            biased;
            () = wait_for_cancel(&mut poll_shutdown) => {
                tracing::info!(
                    event = "rbac_reconciler_stopped",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                );
                return;
            }
            seen = seed_rbac_access(&self.discovery) => seen,
        };

        let (trigger_tx, mut trigger_rx) = mpsc::channel(DEFAULT_RBAC_TRIGGER_BUFFER);
        let discovery = &self.discovery;
        let poll_interval = self.config.access_poll_interval();
        let reconciler = &self;

        tokio::join!(
            async {
                send_rbac_access_changes(
                    discovery,
                    &trigger_tx,
                    poll_interval,
                    seen,
                    &mut poll_shutdown,
                )
                .await;
                drop(trigger_tx);
            },
            async {
                reconciler.run_loop(&mut trigger_rx, &mut shutdown).await;
                drop(trigger_rx);
            },
        );
    }

    async fn reconcile_one_cancellable(
        &self,
        stream: &StreamName,
        reset_backoff: bool,
        pending_retries: &mut BTreeMap<StreamName, PendingRetry>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> bool {
        if *shutdown.borrow() {
            return false;
        }
        tokio::select! {
            biased;
            () = wait_for_cancel(shutdown) => false,
            res = self.reconcile_stream(stream) => {
                self.update_retry_schedule(stream, &res, reset_backoff, pending_retries);
                true
            }
        }
    }

    fn update_retry_schedule(
        &self,
        stream: &StreamName,
        result: &Result<VirtualRbacOutcome, RbacError>,
        reset_backoff: bool,
        pending_retries: &mut BTreeMap<StreamName, PendingRetry>,
    ) {
        let should_retry = match result {
            Ok(
                VirtualRbacOutcome::Reconciled { .. }
                | VirtualRbacOutcome::SkippedNotAwake { .. }
                | VirtualRbacOutcome::StreamAbsent { .. },
            ) => false,
            Ok(VirtualRbacOutcome::WaitingForAccessSecret { .. }) => true,
            // On multi-apiserver host clusters (e.g. EKS), reading `vc-<name>-access` can
            // transiently return 403 right after per-Stream RoleBinding creation while RBAC
            // caches propagate across apiserver replicas; retry with bounded backoff while
            // keeping virtual-cluster 403/422 and policy rejections strictly non-retryable.
            Err(RbacError::StoreRejected {
                operation: OP_GET_SOURCE_ACCESS_SECRET,
                status_code: 403,
                ..
            }) => true,
            Err(err) => err.class() == ErrorClass::Unavailable,
        };

        if !should_retry {
            pending_retries.remove(stream);
            return;
        }

        let next_backoff = if reset_backoff {
            self.config.initial_retry_backoff()
        } else {
            match pending_retries.get(stream) {
                Some(prev) => prev
                    .backoff
                    .saturating_mul(2)
                    .min(self.config.max_retry_backoff()),
                None => self.config.initial_retry_backoff(),
            }
        };
        let next_at = Instant::now()
            .checked_add(next_backoff)
            .unwrap_or_else(Instant::now);
        pending_retries.insert(
            stream.clone(),
            PendingRetry {
                next_at,
                backoff: next_backoff,
            },
        );
    }

    async fn run_cancellable_full_pass(
        &self,
        pending_retries: &mut BTreeMap<StreamName, PendingRetry>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> FullPassStatus {
        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("rbac.reconcile_all")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![KeyValue::new(
                "workspace.task_id",
                LOCAL_OPERATIONAL_TASK_LABEL,
            )])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        let streams = tokio::select! {
            biased;
            () = wait_for_cancel(shutdown) => {
                span.end();
                return FullPassStatus::Cancelled;
            }
            res = self.discovery.list_streams() => match res {
                Ok(list) => list,
                Err(err) => {
                    span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                    tracing::error!(
                        event = "rbac_resync_list_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                        trace_id = %trace_id,
                        span_id = %span_id,
                    );
                    span.end();
                    return FullPassStatus::ListFailed;
                }
            }
        };

        let listed: BTreeSet<&StreamName> = streams.iter().map(|s| &s.name).collect();
        pending_retries.retain(|stream, _| listed.contains(stream));

        let mut streams_processed = 0usize;
        let mut error_count = 0usize;

        for snapshot in &streams {
            if *shutdown.borrow() {
                span.end();
                return FullPassStatus::Cancelled;
            }
            let mut stream_span = tracer
                .span_builder("rbac.reconcile_stream")
                .with_kind(SpanKind::Internal)
                .with_attributes(vec![
                    KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                    KeyValue::new("workspace.stream", snapshot.name.as_str().to_owned()),
                ])
                .start(&tracer);
            let (st_trace, st_span) = span_ids(&stream_span);
            let outcome_opt = tokio::select! {
                biased;
                () = wait_for_cancel(shutdown) => None,
                res = self.reconcile_snapshot(snapshot) => Some(res),
            };
            let Some(res) = outcome_opt else {
                stream_span.end();
                span.end();
                return FullPassStatus::Cancelled;
            };
            log_rbac_outcome(&snapshot.name, &res, &mut stream_span, &st_trace, &st_span);
            stream_span.end();
            self.update_retry_schedule(&snapshot.name, &res, false, pending_retries);

            match res {
                Ok(_) => streams_processed += 1,
                Err(_) => error_count += 1,
            }
        }

        tracing::info!(
            event = "rbac_resync_complete",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            streams_processed = streams_processed,
            error_count = error_count,
            trace_id = %trace_id,
            span_id = %span_id,
        );
        span.end();
        FullPassStatus::Completed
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

fn next_retry_deadline(
    pending: &BTreeMap<StreamName, PendingRetry>,
    full_resync: Option<&PendingRetry>,
) -> Option<Instant> {
    pending
        .values()
        .map(|entry| entry.next_at)
        .chain(full_resync.map(|entry| entry.next_at))
        .min()
}

async fn sleep_until_optional(deadline: Option<Instant>) {
    if let Some(at) = deadline {
        tokio::time::sleep_until(at).await;
    } else {
        core::future::pending::<()>().await;
    }
}

fn span_ids<S: Span>(span: &S) -> (String, String) {
    let sc = span.span_context();
    if sc.is_valid() {
        (sc.trace_id().to_string(), sc.span_id().to_string())
    } else {
        (String::new(), String::new())
    }
}

fn log_rbac_outcome<S: Span>(
    stream: &StreamName,
    result: &Result<VirtualRbacOutcome, RbacError>,
    span: &mut S,
    trace_id: &str,
    span_id: &str,
) {
    match result {
        Ok(VirtualRbacOutcome::Reconciled {
            access,
            role_action,
            binding_action,
            ..
        }) => {
            span.set_attribute(KeyValue::new("workspace.rbac.access", access.as_str()));
            span.set_attribute(KeyValue::new(
                "workspace.rbac.role_action",
                role_action.as_str(),
            ));
            span.set_attribute(KeyValue::new(
                "workspace.rbac.binding_action",
                binding_action.as_str(),
            ));
            tracing::info!(
                event = "virtual_rbac_reconciled",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %stream,
                access = access.as_str(),
                role_action = role_action.as_str(),
                binding_action = binding_action.as_str(),
                trace_id = trace_id,
                span_id = span_id,
            );
        }
        Ok(VirtualRbacOutcome::SkippedNotAwake { lifecycle, .. }) => {
            tracing::debug!(
                event = "virtual_rbac_skipped_not_awake",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %stream,
                lifecycle = lifecycle.as_str(),
                trace_id = trace_id,
                span_id = span_id,
            );
        }
        Ok(VirtualRbacOutcome::WaitingForAccessSecret { .. }) => {
            tracing::info!(
                event = "virtual_rbac_waiting_access_secret",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %stream,
                trace_id = trace_id,
                span_id = span_id,
            );
        }
        Ok(VirtualRbacOutcome::StreamAbsent { .. }) => {
            tracing::debug!(
                event = "virtual_rbac_stream_absent",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %stream,
                trace_id = trace_id,
                span_id = span_id,
            );
        }
        Err(err @ RbacError::ImmutableRoleRefDrift { .. }) => {
            span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
            span.set_attribute(KeyValue::new(
                "workspace.alert",
                "manual_remediation_required",
            ));
            tracing::error!(
                event = "virtual_rbac_immutable_roleref_drift",
                alert = "manual_remediation_required",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %stream,
                error_code = err.code(),
                error_class = err.class().as_str(),
                detail = %err,
                trace_id = trace_id,
                span_id = span_id,
            );
        }
        Err(err) => {
            span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
            tracing::error!(
                event = "virtual_rbac_reconcile_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %stream,
                error_code = err.code(),
                error_class = err.class().as_str(),
                detail = %err,
                trace_id = trace_id,
                span_id = span_id,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_scheme_validation_matches_installation_schema() {
        assert!(validate_group_scheme("/{factory}/{stream}/{role}").is_ok());
        assert!(validate_group_scheme("/org/{factory}/ws/{stream}/role/{role}").is_ok());
        assert!(validate_group_scheme("{factory}:{stream}:{role}").is_ok());

        // Missing placeholders or unknown placeholders fail closed.
        assert!(validate_group_scheme("/{factory}/{stream}").is_err());
        assert!(validate_group_scheme("/{factory}/{stream}/{other}").is_err());
        assert!(validate_group_scheme("").is_err());
        assert!(validate_group_scheme("/{factory}/{stream}/{role} invalid").is_err());
    }

    #[test]
    fn gitops_view_rules_exclude_secrets_and_write_verbs() {
        let rules = workspace_members_policy_rules(AccessMode::Gitops);
        assert!(!rules.is_empty());

        for rule in &rules {
            assert!(
                rule.non_resource_urls.is_none(),
                "gitops view must not grant nonResourceURLs"
            );
            for verb in &rule.verbs {
                assert!(
                    matches!(verb.as_str(), "get" | "list" | "watch"),
                    "unexpected verb `{verb}` in gitops view ClusterRole"
                );
            }
            for resource in rule.resources.as_deref().unwrap_or(&[]) {
                assert_ne!(resource, "secrets");
                assert_ne!(resource, "*");
                assert_ne!(resource, "pods/exec");
                assert_ne!(resource, "pods/attach");
                assert_ne!(resource, "pods/portforward");
                assert_ne!(resource, "serviceaccounts/token");
            }
        }
    }

    #[test]
    fn admin_rules_match_cluster_admin() {
        let rules = workspace_members_policy_rules(AccessMode::Admin);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].api_groups.as_deref(), Some(&["*".to_owned()][..]));
        assert_eq!(rules[0].resources.as_deref(), Some(&["*".to_owned()][..]));
        assert_eq!(rules[0].verbs, vec!["*".to_owned()]);
        assert_eq!(
            rules[1].non_resource_urls.as_deref(),
            Some(&["*".to_owned()][..])
        );
        assert_eq!(rules[1].verbs, vec!["*".to_owned()]);
    }

    #[test]
    fn rbac_config_validates_access_poll_interval_and_retry_backoff() {
        let cfg = VirtualRbacConfig::new(
            DnsLabel::parse("inst-a", "installationName").unwrap(),
            DnsLabel::parse("fac-a", "factory").unwrap(),
            "ws.example.org",
            "/{factory}/{stream}/{role}",
            Duration::from_secs(DEFAULT_RBAC_RESYNC_SECS),
        )
        .unwrap();
        assert_eq!(
            cfg.access_poll_interval(),
            DEFAULT_RBAC_ACCESS_POLL_INTERVAL
        );
        assert_eq!(
            cfg.initial_retry_backoff(),
            DEFAULT_RBAC_INITIAL_RETRY_BACKOFF
        );
        assert_eq!(cfg.max_retry_backoff(), DEFAULT_RBAC_MAX_RETRY_BACKOFF);

        assert_eq!(
            cfg.clone()
                .with_access_poll_interval(Duration::ZERO)
                .unwrap_err()
                .code(),
            "rbac-config-invalid"
        );
        assert_eq!(
            cfg.clone()
                .with_access_poll_interval(Duration::from_secs(MAX_RBAC_RESYNC_SECS + 1))
                .unwrap_err()
                .code(),
            "rbac-config-invalid"
        );
        assert_eq!(
            cfg.clone()
                .with_retry_backoff(Duration::ZERO, Duration::from_secs(1))
                .unwrap_err()
                .code(),
            "rbac-config-invalid"
        );
        assert_eq!(
            cfg.clone()
                .with_retry_backoff(Duration::from_secs(5), Duration::from_secs(2))
                .unwrap_err()
                .code(),
            "rbac-config-invalid"
        );
        assert_eq!(
            cfg.clone()
                .with_retry_backoff(
                    Duration::from_secs(1),
                    Duration::from_secs(MAX_RBAC_RESYNC_SECS + 1)
                )
                .unwrap_err()
                .code(),
            "rbac-config-invalid"
        );

        let tuned = cfg
            .with_access_poll_interval(Duration::from_millis(50))
            .unwrap()
            .with_retry_backoff(Duration::from_millis(25), Duration::from_secs(5))
            .unwrap();
        assert_eq!(tuned.access_poll_interval(), Duration::from_millis(50));
        assert_eq!(tuned.initial_retry_backoff(), Duration::from_millis(25));
        assert_eq!(tuned.max_retry_backoff(), Duration::from_secs(5));
    }

    #[test]
    fn control_plane_pod_filter_excludes_synced_workload_pods() {
        let stream = StreamName::parse("alpha").unwrap();
        let cp_pod = Pod {
            metadata: ObjectMeta {
                name: Some("vc-alpha-0".to_owned()),
                namespace: Some("stream-alpha".to_owned()),
                uid: Some("uid-cp".to_owned()),
                labels: Some(BTreeMap::from([
                    ("app".to_owned(), "vcluster".to_owned()),
                    ("release".to_owned(), "vc-alpha".to_owned()),
                ])),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        };
        let wrong_app_pod = Pod {
            metadata: ObjectMeta {
                name: Some("coredns-0".to_owned()),
                namespace: Some("stream-alpha".to_owned()),
                uid: Some("uid-coredns".to_owned()),
                labels: Some(BTreeMap::from([
                    ("app".to_owned(), "coredns".to_owned()),
                    ("release".to_owned(), "vc-alpha".to_owned()),
                ])),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        };
        let spoofed_synced_pod = Pod {
            metadata: ObjectMeta {
                name: Some("tenant-pod-x-default-x-vc-alpha".to_owned()),
                namespace: Some("stream-alpha".to_owned()),
                uid: Some("uid-synced".to_owned()),
                labels: Some(BTreeMap::from([
                    ("app".to_owned(), "vcluster".to_owned()),
                    ("release".to_owned(), "vc-alpha".to_owned()),
                    (
                        VCLUSTER_MANAGED_BY_LABEL_KEY.to_owned(),
                        "vc-alpha".to_owned(),
                    ),
                ])),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        };
        let other_stream_pod = Pod {
            metadata: ObjectMeta {
                name: Some("vc-beta-0".to_owned()),
                namespace: Some("stream-beta".to_owned()),
                uid: Some("uid-other".to_owned()),
                labels: Some(BTreeMap::from([
                    ("app".to_owned(), "vcluster".to_owned()),
                    ("release".to_owned(), "vc-beta".to_owned()),
                ])),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        };

        let pods = vec![cp_pod, wrong_app_pod, spoofed_synced_pod, other_stream_pod];
        let matched = stream_control_plane_pods(&stream, &pods);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].metadata.uid.as_deref(), Some("uid-cp"));
    }

    #[test]
    fn observation_trigger_suppresses_not_ready_flapping_but_fires_on_ready_and_secret_changes() {
        let obs =
            |lifecycle, access, rev: Option<&str>| (lifecycle, access, rev.map(ToOwned::to_owned));
        let active_none = obs(Lifecycle::Active, AccessMode::Admin, None);
        let not_ready_0 = obs(Lifecycle::Active, AccessMode::Admin, Some("10/u1:false:0"));
        let not_ready_1 = obs(Lifecycle::Active, AccessMode::Admin, Some("10/u1:false:1"));
        let ready_0 = obs(Lifecycle::Active, AccessMode::Admin, Some("10/u1:true:0"));
        let ready_1 = obs(Lifecycle::Active, AccessMode::Admin, Some("10/u1:true:1"));
        let rotated_not_ready = obs(Lifecycle::Active, AccessMode::Admin, Some("11/u1:false:1"));
        let sleeping = obs(Lifecycle::Sleeping, AccessMode::Admin, None);
        let gitops_ready = obs(Lifecycle::Active, AccessMode::Gitops, Some("10/u1:true:0"));

        // New Stream discovered -> trigger.
        assert!(should_trigger_on_observation_change(None, &active_none));
        // Unchanged -> no trigger.
        assert!(!should_trigger_on_observation_change(
            Some(&ready_0),
            &ready_0
        ));
        // Secret appears -> trigger even before pod is Ready.
        assert!(should_trigger_on_observation_change(
            Some(&active_none),
            &not_ready_0
        ));
        // Crash-loop while Ready=False -> suppress trigger so backoff saturates.
        assert!(!should_trigger_on_observation_change(
            Some(&not_ready_0),
            &not_ready_1
        ));
        // Ready=True -> Ready=False flap -> suppress doomed reconnect.
        assert!(!should_trigger_on_observation_change(
            Some(&ready_0),
            &not_ready_0
        ));
        // Secret disappears -> suppress trigger (update seen; next creation triggers).
        assert!(!should_trigger_on_observation_change(
            Some(&ready_0),
            &active_none
        ));
        // Pod becomes Ready -> trigger immediately.
        assert!(should_trigger_on_observation_change(
            Some(&not_ready_1),
            &ready_0
        ));
        // Ready pod restarts in place -> trigger immediately.
        assert!(should_trigger_on_observation_change(
            Some(&ready_0),
            &ready_1
        ));
        // Secret resourceVersion rotates -> trigger immediately even if pod NotReady.
        assert!(should_trigger_on_observation_change(
            Some(&not_ready_1),
            &rotated_not_ready
        ));
        // Lifecycle or access change -> trigger immediately.
        assert!(should_trigger_on_observation_change(
            Some(&ready_0),
            &sleeping
        ));
        assert!(should_trigger_on_observation_change(
            Some(&gitops_ready),
            &ready_0
        ));
    }
}
