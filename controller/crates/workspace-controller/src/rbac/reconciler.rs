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
use std::collections::BTreeMap;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Namespace, Secret};
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding, PolicyRule, RoleRef, Subject};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::Api;
use kube::api::ListParams;
use opentelemetry::trace::{Span, SpanKind, Tracer};
use opentelemetry::{KeyValue, global};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use workspace_model::config::ControllerConfig;
use workspace_model::domain::{AccessMode, DnsLabel, Lifecycle, StreamName};
use workspace_model::{LOCAL_OPERATIONAL_TASK_LABEL, MAX_FACTORY_NAME_LEN};

use crate::delivery::adapter::validate_dns_subdomain;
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
            server_url_policy: ServerUrlPolicy::InClusterStream,
        })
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
/// shortcut: resolves each Stream's `access` mode from an explicit declaration-backed map when
/// supplied or from the `<labelPrefix>/access` host namespace label (failing closed if neither is
/// present rather than guessing `admin` or silently downgrading); emit `<labelPrefix>/access` in
/// the boundary chart (`WS3b`) and `SPEC.md` §4.4 item 1 or attach the Git declaration reader in
/// `WS8a`.
#[derive(Clone)]
pub struct KubeRbacStreamDiscovery {
    namespaces: Api<Namespace>,
    config: VirtualRbacConfig,
    declared_access: BTreeMap<StreamName, AccessMode>,
}

impl KubeRbacStreamDiscovery {
    /// Creates a read-only host Stream namespace discovery client for `config`.
    #[must_use]
    pub fn new(client: kube::Client, config: VirtualRbacConfig) -> Self {
        Self {
            namespaces: Api::all(client),
            config,
            declared_access: BTreeMap::new(),
        }
    }

    /// Supplies authoritative per-Stream `access` modes read from Stream declarations (used when a
    /// host `stream-<name>` Namespace does not carry `<labelPrefix>/access`).
    #[must_use]
    pub fn with_declared_access(
        mut self,
        declared_access: BTreeMap<StreamName, AccessMode>,
    ) -> Self {
        self.declared_access = declared_access;
        self
    }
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
            if let Some(snap) =
                parse_rbac_stream_namespace_with_fallback(&self.config, ns, &self.declared_access)
            {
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
            .and_then(|ns| {
                parse_rbac_stream_namespace_with_fallback(&self.config, ns, &self.declared_access)
            })
            .filter(|snap| snap.name == *stream))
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
            .map_err(|err| classify_rbac_kube_error("get_source_access_secret", &err))
    }
}

/// Parses and validates a host [`Namespace`] into an [`RbacStreamSnapshot`], failing closed on
/// terminating namespaces, name/installation mismatches, or missing/invalid `lifecycle` or
/// `access` labels.
#[must_use]
pub fn parse_rbac_stream_namespace(
    config: &VirtualRbacConfig,
    ns: &Namespace,
) -> Option<RbacStreamSnapshot> {
    parse_rbac_stream_namespace_with_fallback(config, ns, &BTreeMap::new())
}

/// Parses a host [`Namespace`] into an [`RbacStreamSnapshot`], resolving `access` from
/// `<labelPrefix>/access` or falling back to `declared_access` when the namespace carries only
/// `SPEC.md` §4.4 item 1 labels (failing closed if both disagree or neither provides a valid mode).
#[must_use]
pub fn parse_rbac_stream_namespace_with_fallback(
    config: &VirtualRbacConfig,
    ns: &Namespace,
    declared_access: &BTreeMap<StreamName, AccessMode>,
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
    let label_access = match labels.get(&access_key) {
        Some(raw) => match AccessMode::from_str(raw) {
            Ok(mode) => Some(mode),
            Err(_) => {
                tracing::warn!(
                    event = "rbac_stream_namespace_ignored",
                    reason = "invalid_access_label",
                    namespace = ns_name,
                    stream = %stream,
                );
                return None;
            }
        },
        None => None,
    };

    let access = match (label_access, declared_access.get(&stream).copied()) {
        (Some(lbl), Some(decl)) if lbl != decl => {
            tracing::warn!(
                event = "rbac_stream_namespace_ignored",
                reason = "access_label_declaration_mismatch",
                namespace = ns_name,
                stream = %stream,
            );
            return None;
        }
        (Some(mode), _) | (None, Some(mode)) => mode,
        (None, None) => {
            tracing::warn!(
                event = "rbac_stream_namespace_ignored",
                reason = "missing_access_mode",
                namespace = ns_name,
                stream = %stream,
            );
            return None;
        }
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

    /// Runs the periodic virtual RBAC reconciliation loop until `shutdown` signals `true` or
    /// closes.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        if *shutdown.borrow() {
            return;
        }

        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            _ = self.reconcile_all() => {}
        }

        let mut ticker = tokio::time::interval(self.config.resync_interval());
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticker.tick().await;

        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    tokio::select! {
                        biased;
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                        _ = self.reconcile_all() => {}
                    }
                }
            }
        }

        tracing::info!(
            event = "rbac_reconciler_stopped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        );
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
}
