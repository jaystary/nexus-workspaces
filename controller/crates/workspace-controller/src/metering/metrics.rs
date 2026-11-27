//! Telemetry `MetricsSource`, Prometheus/Kubernetes readers, strict pod Task filtering, and
//! checked integer usage aggregation (`SPEC.md` §§4.2, 5.4, 5.5 A5, 5.6, 9, 12 `W7`/`W12`/`W14`/`W21`).
//!
//! Feature: WS8c
//!
//! All usage aggregation and Prometheus decimal conversions execute strictly in checked `u128`/`u64`
//! integer arithmetic (zero floating-point drift on usage totals, zero price or currency fields,
//! zero hardcoded usage kind names).

use core::future::Future;
use core::str::FromStr;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Node, PersistentVolumeClaim, Pod};
use kube::Api;
use kube::api::ListParams;
use rustls::ClientConfig;
use serde::Deserialize;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::declarations::UsageKindsSpec;
use workspace_model::domain::{PoolKind, StreamName};
use workspace_model::quantities::ExactBytes;

use crate::gate::mtls::build_https_client_config_from_ca_bundle;
use crate::lifecycle::VCLUSTER_MANAGED_BY_LABEL_KEY;
use crate::metering::buffer::{SECONDS_PER_HOUR, UtcHourBucket};
use crate::metering::client::{UsageEntry, http1, validate_http_timeout};
use crate::metering::{MeteringConfig, MeteringError, StreamMeteringTarget, classify_kube_error};

/// Exact byte size of one binary mebibyte (`2^20`).
const BYTES_PER_MIB: u128 = 1_u128 << 20;

/// Exact byte size of one binary gibibyte (`2^30`).
const BYTES_PER_GIB: u128 = 1_u128 << 30;

/// Exact number of seconds in one hour as `u128`.
const SECONDS_PER_HOUR_U128: u128 = 3_600;

/// Ownership classification of a pod observed in a Stream's host namespace (`SPEC.md` §§4.4, 5.5, 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PodOwnership {
    /// Confirmed layer-owned non-synced pod (control plane, host-side CoreDNS, snapshot job)
    /// without `vcluster.loft.sh/managed-by: vc-<stream>`.
    LayerOwned,
    /// Confirmed vCluster-synced workload pod carrying `vcluster.loft.sh/managed-by: vc-<stream>`.
    SyncedWorkload,
    /// Pod observed in telemetry whose labels were absent from both live Kubernetes Pods and
    /// historical `kube_pod_labels` metrics for the UTC hour bucket. Fails closed to
    /// `betrieb/<stream>` with an explicit operational warning rather than pretending to be
    /// layer-owned.
    Unknown,
}

/// Hourly CPU and memory measurement for one pod in a Stream's host namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodMetricSample {
    pub pod_name: String,
    /// Value of `<labelPrefix>/task` on the pod, if observed in live Pods or `kube_pod_labels`.
    pub task_label: Option<String>,
    /// Confirmed ownership classification of this pod (layer-owned, synced workload, or unknown).
    pub ownership: PodOwnership,
    /// Non-negative integer CPU usage in millicore-seconds over the completed UTC hour.
    pub cpu_millicore_seconds: u64,
    /// Non-negative integer memory usage in MiB-seconds over the completed UTC hour.
    pub memory_mib_seconds: u64,
}

/// Hourly storage allocation sample for one PersistentVolumeClaim in a Stream's host namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PvcStorageSample {
    pub pvc_name: String,
    /// Non-negative integer GiB-hours for the completed UTC hour (proportional to active overlap
    /// within the bucket and ceiling-rounded from exact bytes).
    pub storage_gib_hours: u64,
}

/// Hourly active runtime sample for one `pool: own` host Node belonging to a Stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnPoolNodeSample {
    pub node_name: String,
    /// Active node-seconds within the completed UTC hour (`0..=3600` per node).
    pub node_seconds: u64,
}

/// Raw non-aggregated host telemetry snapshot for a single `(Stream, UtcHourBucket)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamHostMetrics {
    pub pods: Vec<PodMetricSample>,
    pub pvcs: Vec<PvcStorageSample>,
    pub own_pool_nodes: Vec<OwnPoolNodeSample>,
}

/// Deterministic attribution decision for a single pod during hourly standing-Task metering
/// (`SPEC.md` §§5.5 A5, 9; `D14`, `D18`, `W12`, `W14`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PodTaskDisposition {
    /// Confirmed layer-owned pod (control plane, host-side CoreDNS, snapshot job) -> always booked
    /// under `betrieb/<stream>`.
    IncludedLayerOwned {
        unexpected_task_label: Option<String>,
    },
    /// Pod in a `usesKernel: false` Stream -> always booked under `betrieb/<stream>` regardless of
    /// any `<labelPrefix>/task` label (`D18`, `SPEC.md` §9).
    IncludedNonKernelStream,
    /// Synced workload pod in a `usesKernel: true` Stream whose `<labelPrefix>/task` matches a
    /// verified active application Task returned by K3 `stream-tasks` -> excluded from
    /// `betrieb/<stream>` so application-Task usage is never double-booked (`W14`).
    ExcludedVerifiedApplicationTask { task_id: String },
    /// Synced workload pod in a `usesKernel: true` Stream carrying no `<labelPrefix>/task` label
    /// -> booked under `betrieb/<stream>` with warning (`W12`, defense-in-depth behind rule `A5`).
    IncludedMissingTaskLabel,
    /// Synced workload pod in a `usesKernel: true` Stream carrying `betrieb` / `betrieb/<stream>`
    /// -> booked under `betrieb/<stream>` with warning (`A5`, `W12`).
    IncludedStandingTaskLabel { task_label: String },
    /// Synced workload pod in a `usesKernel: true` Stream carrying an unverified, nonexistent, or
    /// foreign-Stream Task label not present in K3 `stream-tasks` -> booked under `betrieb/<stream>`
    /// with warning (`SPEC.md` v3 Task-label spoofing loophole closure).
    IncludedUnverifiedTaskLabel { task_label: String },
    /// Pod observed in telemetry for a `usesKernel: true` Stream whose ownership/Task metadata was
    /// unavailable in both live Kubernetes Pods and historical `kube_pod_labels` -> booked
    /// fail-closed under `betrieb/<stream>` with an explicit operational warning.
    IncludedUnknownPodMetadata,
    /// Synced workload pod in a `usesKernel: true` Stream when optional task-lookup filtering is
    /// not attached (default per `nexus_v2#138`, which provides no `/v1/stream-tasks` call) ->
    /// booked under `betrieb/<stream>` in host usage kinds.
    IncludedHostUsageDefault,
}

impl PodTaskDisposition {
    /// Returns `true` when this pod's CPU and memory count under `betrieb/<stream>`.
    #[must_use]
    pub const fn counts_in_standing_task(&self) -> bool {
        !matches!(self, Self::ExcludedVerifiedApplicationTask { .. })
    }

    /// Returns `true` when the pod carries a missing, forbidden, unverified/spoofed, or unknown
    /// metadata condition warranting a structured operational warning.
    #[must_use]
    pub const fn is_warning_anomaly(&self) -> bool {
        matches!(
            self,
            Self::IncludedMissingTaskLabel
                | Self::IncludedStandingTaskLabel { .. }
                | Self::IncludedUnverifiedTaskLabel { .. }
                | Self::IncludedUnknownPodMetadata
                | Self::IncludedLayerOwned {
                    unexpected_task_label: Some(_)
                }
        )
    }
}

/// Classifies whether a pod's CPU/memory counts under `betrieb/<stream>` (`W12`, `W14`, `D14`, `D18`).
///
/// A pod is excluded from `betrieb/<stream>` **ONLY IF**:
/// 1. `uses_kernel == true`,
/// 2. `pod.ownership == PodOwnership::SyncedWorkload` (never a control-plane, CoreDNS, snapshot,
///    or metadata-missing pod),
/// 3. `pod.task_label` is `Some(label)` where `!label.is_empty()`, `label != "betrieb"`,
///    `label != "betrieb/<stream>"`, AND
/// 4. `valid_stream_tasks` contains `label` (verified via K3 `stream-tasks` for this exact Stream
///    and UTC hour bucket).
#[must_use]
pub fn classify_pod_task(
    uses_kernel: bool,
    stream: &StreamName,
    pod: &PodMetricSample,
    valid_stream_tasks: Option<&BTreeSet<String>>,
) -> PodTaskDisposition {
    if !uses_kernel {
        return match pod.ownership {
            PodOwnership::LayerOwned => {
                let unexpected = pod
                    .task_label
                    .as_deref()
                    .filter(|label| !label.is_empty() && *label != LOCAL_OPERATIONAL_TASK_LABEL)
                    .map(str::to_owned);
                PodTaskDisposition::IncludedLayerOwned {
                    unexpected_task_label: unexpected,
                }
            }
            PodOwnership::SyncedWorkload | PodOwnership::Unknown => {
                PodTaskDisposition::IncludedNonKernelStream
            }
        };
    }

    match pod.ownership {
        PodOwnership::LayerOwned => {
            let unexpected = pod
                .task_label
                .as_deref()
                .filter(|label| !label.is_empty() && *label != LOCAL_OPERATIONAL_TASK_LABEL)
                .map(str::to_owned);
            return PodTaskDisposition::IncludedLayerOwned {
                unexpected_task_label: unexpected,
            };
        }
        PodOwnership::Unknown => {
            return PodTaskDisposition::IncludedUnknownPodMetadata;
        }
        PodOwnership::SyncedWorkload => {}
    }

    // shortcut: no kernel `/v1/stream-tasks` endpoint exists in `nexus_v2#138`; when optional
    // task-lookup filtering is absent, book every host pod under `betrieb/<stream>` until the
    // owner decides on host-vs-run usage kind separation (2026-11-24 kernel coordinator note).
    let Some(known_tasks) = valid_stream_tasks else {
        return PodTaskDisposition::IncludedHostUsageDefault;
    };

    let Some(raw_label) = pod.task_label.as_deref() else {
        return PodTaskDisposition::IncludedMissingTaskLabel;
    };
    if raw_label.is_empty() {
        return PodTaskDisposition::IncludedMissingTaskLabel;
    }

    if raw_label == LOCAL_OPERATIONAL_TASK_LABEL
        || raw_label
            .strip_prefix(workspace_model::STANDING_TASK_PREFIX)
            .is_some_and(|rest| rest == stream.as_str())
    {
        return PodTaskDisposition::IncludedStandingTaskLabel {
            task_label: raw_label.to_owned(),
        };
    }

    if !known_tasks.is_empty() && known_tasks.contains(raw_label) {
        PodTaskDisposition::ExcludedVerifiedApplicationTask {
            task_id: raw_label.to_owned(),
        }
    } else {
        PodTaskDisposition::IncludedUnverifiedTaskLabel {
            task_label: raw_label.to_owned(),
        }
    }
}

/// Checked integer aggregation result mapped onto declared `installation.core.usageKinds` names (`W7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregatedUsage {
    /// Positive non-zero usage entries sorted deterministically by declared kind name.
    pub entries: Vec<UsageEntry>,
    pub cpu_quantity: u64,
    pub memory_quantity: u64,
    pub storage_quantity: u64,
    pub own_node_quantity: u64,
    pub included_pod_count: usize,
    pub excluded_app_task_pod_count: usize,
    pub spoofed_or_unverified_pod_count: usize,
}

/// Aggregates a Stream's hourly [`StreamHostMetrics`] into strictly checked integer [`UsageEntry`]
/// items keyed solely from `usage_kinds` (`W7`, `W12`, `W14`, `W21`).
///
/// When `valid_stream_tasks` is `None` (the default because `nexus_v2#138` provides no
/// `/v1/stream-tasks` call), all host pod, PVC, and `pool: own` node usage kinds are booked under
/// `betrieb/<stream>`. When `Some(known)` is supplied by an optional task-lookup provider,
/// verified application-Task synced pods are excluded and unverified/spoofed labels are booked
/// fail-closed with a warning.
pub fn aggregate_stream_usage(
    target: &StreamMeteringTarget,
    metrics: &StreamHostMetrics,
    usage_kinds: &UsageKindsSpec,
    valid_stream_tasks: Option<&BTreeSet<String>>,
) -> Result<AggregatedUsage, MeteringError> {
    let mut cpu_total: u128 = 0;
    let mut mem_total: u128 = 0;
    let mut storage_total: u128 = 0;
    let mut own_node_total: u128 = 0;

    let mut included_pod_count: usize = 0;
    let mut excluded_app_task_pod_count: usize = 0;
    let mut spoofed_or_unverified_pod_count: usize = 0;

    for pod in &metrics.pods {
        let disposition =
            classify_pod_task(target.uses_kernel, &target.stream, pod, valid_stream_tasks);

        match &disposition {
            PodTaskDisposition::ExcludedVerifiedApplicationTask { .. } => {
                excluded_app_task_pod_count = excluded_app_task_pod_count.saturating_add(1);
            }
            PodTaskDisposition::IncludedUnverifiedTaskLabel { task_label } => {
                spoofed_or_unverified_pod_count = spoofed_or_unverified_pod_count.saturating_add(1);
                tracing::warn!(
                    event = "metering_unverified_task_label_booked_to_standing_task",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    stream = %target.stream,
                    pod = %pod.pod_name,
                    claimed_task = %task_label,
                    booked_task = %target.stream.standing_task(),
                );
            }
            PodTaskDisposition::IncludedMissingTaskLabel => {
                spoofed_or_unverified_pod_count = spoofed_or_unverified_pod_count.saturating_add(1);
                tracing::warn!(
                    event = "metering_missing_task_label_booked_to_standing_task",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    stream = %target.stream,
                    pod = %pod.pod_name,
                    booked_task = %target.stream.standing_task(),
                );
            }
            PodTaskDisposition::IncludedStandingTaskLabel { task_label } => {
                spoofed_or_unverified_pod_count = spoofed_or_unverified_pod_count.saturating_add(1);
                tracing::warn!(
                    event = "metering_standing_task_label_on_workload_pod",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    stream = %target.stream,
                    pod = %pod.pod_name,
                    claimed_task = %task_label,
                    booked_task = %target.stream.standing_task(),
                );
            }
            PodTaskDisposition::IncludedUnknownPodMetadata => {
                spoofed_or_unverified_pod_count = spoofed_or_unverified_pod_count.saturating_add(1);
                tracing::warn!(
                    event = "metering_unknown_pod_metadata_booked_to_standing_task",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    stream = %target.stream,
                    pod = %pod.pod_name,
                    booked_task = %target.stream.standing_task(),
                );
            }
            PodTaskDisposition::IncludedLayerOwned {
                unexpected_task_label: Some(task_label),
            } => {
                tracing::warn!(
                    event = "metering_layer_owned_pod_unexpected_task_label",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    stream = %target.stream,
                    pod = %pod.pod_name,
                    observed_task = %task_label,
                    booked_task = %target.stream.standing_task(),
                );
            }
            PodTaskDisposition::IncludedLayerOwned {
                unexpected_task_label: None,
            }
            | PodTaskDisposition::IncludedNonKernelStream
            | PodTaskDisposition::IncludedHostUsageDefault => {}
        }

        if disposition.counts_in_standing_task() {
            included_pod_count = included_pod_count.saturating_add(1);
            cpu_total = cpu_total
                .checked_add(u128::from(pod.cpu_millicore_seconds))
                .ok_or(MeteringError::QuantityOverflow { category: "cpu" })?;
            mem_total = mem_total
                .checked_add(u128::from(pod.memory_mib_seconds))
                .ok_or(MeteringError::QuantityOverflow { category: "memory" })?;
        }
    }

    for pvc in &metrics.pvcs {
        storage_total = storage_total
            .checked_add(u128::from(pvc.storage_gib_hours))
            .ok_or(MeteringError::QuantityOverflow {
                category: "storage",
            })?;
    }

    // Only `pool: own` Streams carry dedicated node-seconds (`SPEC.md` §9: shared-pool idle
    // capacity is not attributed to individual Streams).
    if target.pool == PoolKind::Own {
        for node in &metrics.own_pool_nodes {
            own_node_total = own_node_total
                .checked_add(u128::from(node.node_seconds))
                .ok_or(MeteringError::QuantityOverflow {
                    category: "ownNode",
                })?;
        }
    }

    let cpu_quantity = u64::try_from(cpu_total)
        .map_err(|_| MeteringError::QuantityOverflow { category: "cpu" })?;
    let memory_quantity = u64::try_from(mem_total)
        .map_err(|_| MeteringError::QuantityOverflow { category: "memory" })?;
    let storage_quantity =
        u64::try_from(storage_total).map_err(|_| MeteringError::QuantityOverflow {
            category: "storage",
        })?;
    let own_node_quantity =
        u64::try_from(own_node_total).map_err(|_| MeteringError::QuantityOverflow {
            category: "ownNode",
        })?;

    let mut entries = Vec::with_capacity(4);
    if cpu_quantity > 0 {
        entries.push(UsageEntry {
            kind: usage_kinds.cpu.name.clone(),
            quantity: cpu_quantity,
        });
    }
    if memory_quantity > 0 {
        entries.push(UsageEntry {
            kind: usage_kinds.memory.name.clone(),
            quantity: memory_quantity,
        });
    }
    if storage_quantity > 0 {
        entries.push(UsageEntry {
            kind: usage_kinds.storage.name.clone(),
            quantity: storage_quantity,
        });
    }
    if own_node_quantity > 0 {
        entries.push(UsageEntry {
            kind: usage_kinds.own_node.name.clone(),
            quantity: own_node_quantity,
        });
    }
    entries.sort_by(|a, b| a.kind.cmp(&b.kind));

    Ok(AggregatedUsage {
        entries,
        cpu_quantity,
        memory_quantity,
        storage_quantity,
        own_node_quantity,
        included_pod_count,
        excluded_app_task_pod_count,
        spoofed_or_unverified_pod_count,
    })
}

/// Telemetry & host resource query boundary for hourly Stream usage collection (`SPEC.md` §9).
pub trait MetricsSource: Send + Sync {
    /// Collects raw pod CPU/memory, PVC storage, and `pool: own` node-seconds for `(target, bucket)`.
    fn collect_stream_metrics(
        &self,
        target: &StreamMeteringTarget,
        bucket: UtcHourBucket,
    ) -> impl Future<Output = Result<StreamHostMetrics, MeteringError>> + Send;
}

/// Strictly read-only Kubernetes API reader for Pod labels, PVC sizes, and own-pool Nodes
/// (`SPEC.md` §5.6 items 1 & 2, `W37`).
pub trait HostClusterMetricsReader: Send + Sync {
    /// Lists live Pods in `namespace` (read-only).
    fn list_stream_pods(
        &self,
        namespace: &str,
    ) -> impl Future<Output = Result<Vec<Pod>, MeteringError>> + Send;

    /// Lists PersistentVolumeClaims in `namespace` (read-only).
    fn list_stream_pvcs(
        &self,
        namespace: &str,
    ) -> impl Future<Output = Result<Vec<PersistentVolumeClaim>, MeteringError>> + Send;

    /// Lists cluster Nodes matching `label_selector` (read-only).
    fn list_own_pool_nodes(
        &self,
        label_selector: &str,
    ) -> impl Future<Output = Result<Vec<Node>, MeteringError>> + Send;
}

/// Production strictly read-only [`HostClusterMetricsReader`] backed by `kube::Client` (`W37`).
#[derive(Clone)]
pub struct KubeHostClusterMetricsReader {
    client: kube::Client,
}

impl KubeHostClusterMetricsReader {
    /// Creates a read-only Kubernetes metrics state reader.
    #[must_use]
    pub const fn new(client: kube::Client) -> Self {
        Self { client }
    }
}

impl HostClusterMetricsReader for KubeHostClusterMetricsReader {
    async fn list_stream_pods(&self, namespace: &str) -> Result<Vec<Pod>, MeteringError> {
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
        api.list(&ListParams::default())
            .await
            .map(|list| list.items)
            .map_err(|err| classify_kube_error("list_stream_pods", &err))
    }

    async fn list_stream_pvcs(
        &self,
        namespace: &str,
    ) -> Result<Vec<PersistentVolumeClaim>, MeteringError> {
        let api: Api<PersistentVolumeClaim> = Api::namespaced(self.client.clone(), namespace);
        api.list(&ListParams::default())
            .await
            .map(|list| list.items)
            .map_err(|err| classify_kube_error("list_stream_pvcs", &err))
    }

    async fn list_own_pool_nodes(&self, label_selector: &str) -> Result<Vec<Node>, MeteringError> {
        let api: Api<Node> = Api::all(self.client.clone());
        api.list(&ListParams::default().labels(label_selector))
            .await
            .map(|list| list.items)
            .map_err(|err| classify_kube_error("list_own_pool_nodes", &err))
    }
}

/// Prometheus HTTP instant-query + Kubernetes read-only [`MetricsSource`] (`SPEC.md` §§4.2, 9).
///
/// Queries `installation.core.metricsQuery` for:
/// 1. Hourly pod CPU seconds (`increase(container_cpu_usage_seconds_total[1h])`),
/// 2. Hourly pod memory byte-seconds via fixed 60s subquery integration
///    (`sum_over_time((sum by (pod) (container_memory_working_set_bytes))[1h:60s]) * 60`,
///    avoiding partial-hour and container-restart over-counting),
/// 3. Historical pod labels over the bucket (`max_over_time(kube_pod_labels[1h])`) so short-lived
///    application-Task pods that terminated before the hourly pass retain their verified labels.
///
/// Production Prometheus (`http://` and `https://` via `rustls` + `aws-lc-rs`) + Kubernetes API
/// metrics source.
///
/// Also reads Kubernetes Pods, PVCs (clamped to `[creationTimestamp, deletionTimestamp)` overlap
/// with the UTC hour), and `pool: own` Nodes (requiring explicit `<labelPrefix>/pool=own`).
#[derive(Clone)]
pub struct PrometheusKubeMetricsSource<R> {
    endpoint: http1::ParsedHttpEndpoint,
    tls_config: Option<Arc<ClientConfig>>,
    timeout: Duration,
    label_prefix: String,
    cluster_reader: R,
}

impl<R> PrometheusKubeMetricsSource<R> {
    /// Builds a Prometheus + Kubernetes metrics source from [`MeteringConfig`].
    pub fn from_config(config: &MeteringConfig, cluster_reader: R) -> Result<Self, MeteringError> {
        Self::new_with_ca_bundle(
            config.metrics_query_url(),
            config.metrics_ca_bundle_path(),
            config.http_timeout(),
            config.label_prefix(),
            cluster_reader,
        )
    }

    /// Builds a Prometheus + Kubernetes metrics source for explicit endpoint, timeout, and label
    /// prefix, loading `/etc/ssl/certs/ca-certificates.crt` when `metrics_query_url` uses `https://`.
    pub fn new(
        metrics_query_url: &str,
        timeout: Duration,
        label_prefix: impl Into<String>,
        cluster_reader: R,
    ) -> Result<Self, MeteringError> {
        Self::new_with_ca_bundle(
            metrics_query_url,
            None,
            timeout,
            label_prefix,
            cluster_reader,
        )
    }

    /// Builds a Prometheus + Kubernetes metrics source with an optional PEM CA bundle path for
    /// `https://` endpoints (defaulting to `/etc/ssl/certs/ca-certificates.crt`).
    pub fn new_with_ca_bundle(
        metrics_query_url: &str,
        ca_bundle_path: Option<&Path>,
        timeout: Duration,
        label_prefix: impl Into<String>,
        cluster_reader: R,
    ) -> Result<Self, MeteringError> {
        validate_http_timeout(timeout)?;
        let endpoint =
            http1::ParsedHttpEndpoint::parse_base_url(metrics_query_url, "metricsQuery")?;
        let tls_config = if endpoint.is_https() {
            let ca_path =
                ca_bundle_path.unwrap_or_else(|| Path::new("/etc/ssl/certs/ca-certificates.crt"));
            let cfg = build_https_client_config_from_ca_bundle(ca_path).map_err(|_| {
                MeteringError::InvalidConfig {
                    field: "metricsCaBundleFile",
                    reason: "failed to load PEM CA trust bundle for HTTPS Prometheus metrics endpoint",
                }
            })?;
            Some(cfg)
        } else {
            None
        };
        Ok(Self {
            endpoint,
            tls_config,
            timeout,
            label_prefix: label_prefix.into(),
            cluster_reader,
        })
    }

    /// Overrides the `rustls::ClientConfig` used for `https://` Prometheus queries (useful for
    /// tests with ephemeral self-signed CA roots).
    #[must_use]
    pub fn with_tls_config(mut self, tls_config: Arc<ClientConfig>) -> Self {
        self.tls_config = Some(tls_config);
        self
    }

    async fn query_prom_vector(
        &self,
        promql: &str,
        eval_time_unix_secs: i64,
    ) -> Result<Vec<PromVectorItem>, MeteringError> {
        let query_param = http1::percent_encode_query_component(promql);
        let target = format!(
            "{}?query={query_param}&time={eval_time_unix_secs}",
            self.endpoint.base_path()
        );
        let resp = http1::send_request(
            &self.endpoint,
            "GET",
            &target,
            &[("Accept", "application/json")],
            &[],
            self.timeout,
            self.tls_config.as_ref(),
        )
        .await
        .map_err(|_| MeteringError::MetricsUnavailable {
            source: "prometheus",
            status_code: None,
        })?;

        if !(200..=299).contains(&resp.status) {
            return Err(MeteringError::MetricsUnavailable {
                source: "prometheus",
                status_code: Some(resp.status),
            });
        }

        let parsed: PromQueryResponse = serde_json::from_slice(&resp.body).map_err(|_| {
            MeteringError::MetricsInvalidResponse {
                reason: "Prometheus query response is not valid JSON",
            }
        })?;

        if parsed.status != "success" {
            return Err(MeteringError::MetricsUnavailable {
                source: "prometheus",
                status_code: Some(resp.status),
            });
        }
        let Some(data) = parsed.data else {
            return Err(MeteringError::MetricsInvalidResponse {
                reason: "Prometheus success response missing `data` field",
            });
        };
        if data.result_type != "vector" {
            return Err(MeteringError::MetricsInvalidResponse {
                reason: "Prometheus response `resultType` must be `vector`",
            });
        }
        Ok(data.result)
    }
}

#[derive(Debug, Deserialize)]
struct PromQueryResponse {
    status: String,
    #[serde(default)]
    data: Option<PromQueryData>,
}

#[derive(Debug, Deserialize)]
struct PromQueryData {
    #[serde(rename = "resultType")]
    result_type: String,
    result: Vec<PromVectorItem>,
}

#[derive(Debug, Deserialize)]
struct PromVectorItem {
    metric: BTreeMap<String, String>,
    value: (serde_json::Value, String),
}

impl<R: HostClusterMetricsReader> MetricsSource for PrometheusKubeMetricsSource<R> {
    async fn collect_stream_metrics(
        &self,
        target: &StreamMeteringTarget,
        bucket: UtcHourBucket,
    ) -> Result<StreamHostMetrics, MeteringError> {
        let ns = target.stream.namespace();
        let expected_managed_by = target.stream.vcluster_release();
        let eval_time = bucket.end_unix_secs();

        let cpu_promql = format!(
            "sum by (pod) (increase(container_cpu_usage_seconds_total{{namespace=\"{ns}\",pod!=\"\",container!=\"\",container!=\"POD\"}}[1h]))"
        );
        // Fixed 60-second step subquery integrates byte-seconds over the actual lifetime of each
        // pod within the hour and deduplicates restarted containers inside the same pod.
        let mem_promql = format!(
            "sum by (pod) (sum_over_time((sum by (pod) (container_memory_working_set_bytes{{namespace=\"{ns}\",pod!=\"\",container!=\"\",container!=\"POD\"}}))[1h:60s])) * 60"
        );
        // Historical kube-state-metrics pod labels preserve `<labelPrefix>/task` and
        // `vcluster.loft.sh/managed-by` even for short-lived pods terminated before pass time.
        let pod_labels_promql =
            format!("max_over_time(kube_pod_labels{{namespace=\"{ns}\",pod!=\"\"}}[1h])");

        let cpu_series = self.query_prom_vector(&cpu_promql, eval_time).await?;
        let mem_series = self.query_prom_vector(&mem_promql, eval_time).await?;
        let pod_label_series = self
            .query_prom_vector(&pod_labels_promql, eval_time)
            .await?;

        let live_pods = self.cluster_reader.list_stream_pods(&ns).await?;
        let live_pvcs = self.cluster_reader.list_stream_pvcs(&ns).await?;

        let task_label_key = format!("{}/task", self.label_prefix);
        let prom_sanitized_task_key =
            format!("label_{}", sanitize_prom_label_name(&task_label_key));
        let prom_sanitized_managed_by_key = format!(
            "label_{}",
            sanitize_prom_label_name(VCLUSTER_MANAGED_BY_LABEL_KEY)
        );

        // Historical `kube_pod_labels` metadata forms the baseline (covering terminated pods),
        // and live Kubernetes Pod metadata overrides when the pod is still present.
        let mut pod_meta: BTreeMap<String, (Option<String>, PodOwnership)> = BTreeMap::new();
        for item in &pod_label_series {
            let pod_name = extract_required_pod_name(&item.metric)?;
            let task = item
                .metric
                .get(&prom_sanitized_task_key)
                .or_else(|| item.metric.get(&task_label_key))
                .cloned();
            let is_synced = item
                .metric
                .get(&prom_sanitized_managed_by_key)
                .or_else(|| item.metric.get(VCLUSTER_MANAGED_BY_LABEL_KEY))
                .is_some_and(|v| v == &expected_managed_by);
            let ownership = if is_synced {
                PodOwnership::SyncedWorkload
            } else {
                PodOwnership::LayerOwned
            };
            pod_meta.insert(pod_name, (task, ownership));
        }

        for pod in &live_pods {
            let Some(name) = pod.metadata.name.as_deref() else {
                continue;
            };
            let labels = pod.metadata.labels.as_ref();
            let task = labels.and_then(|m| m.get(&task_label_key).cloned());
            let is_synced = labels
                .and_then(|m| m.get(VCLUSTER_MANAGED_BY_LABEL_KEY))
                .is_some_and(|v| v == &expected_managed_by);
            let ownership = if is_synced {
                PodOwnership::SyncedWorkload
            } else {
                PodOwnership::LayerOwned
            };
            pod_meta.insert(name.to_owned(), (task, ownership));
        }

        let mut pods_by_name: BTreeMap<String, PodMetricSample> = BTreeMap::new();

        for item in cpu_series {
            let pod_name = extract_required_pod_name(&item.metric)?;
            let cpu_ms = parse_prom_cpu_seconds_to_millicore_seconds(&item.value.1)?;
            let entry = pods_by_name
                .entry(pod_name.clone())
                .or_insert_with(|| build_pod_sample_metadata(&pod_name, &pod_meta));
            entry.cpu_millicore_seconds = entry
                .cpu_millicore_seconds
                .checked_add(cpu_ms)
                .ok_or(MeteringError::QuantityOverflow { category: "cpu" })?;
        }

        for item in mem_series {
            let pod_name = extract_required_pod_name(&item.metric)?;
            let mem_mib_s = parse_prom_memory_byte_seconds_to_mib_seconds(&item.value.1)?;
            let entry = pods_by_name
                .entry(pod_name.clone())
                .or_insert_with(|| build_pod_sample_metadata(&pod_name, &pod_meta));
            entry.memory_mib_seconds = entry
                .memory_mib_seconds
                .checked_add(mem_mib_s)
                .ok_or(MeteringError::QuantityOverflow { category: "memory" })?;
        }

        let mut pvcs = Vec::with_capacity(live_pvcs.len());
        for pvc in &live_pvcs {
            let storage_gib_hours = pvc_storage_gib_hours_in_bucket(pvc, bucket)?;
            if storage_gib_hours > 0 {
                pvcs.push(PvcStorageSample {
                    pvc_name: pvc.metadata.name.clone().unwrap_or_default(),
                    storage_gib_hours,
                });
            }
        }

        let mut own_pool_nodes = Vec::new();
        if target.pool == PoolKind::Own {
            let stream_label_key = format!("{}/stream", self.label_prefix);
            let pool_label_key = format!("{}/pool", self.label_prefix);
            let selector = format!("{stream_label_key}={}", target.stream.as_str());
            let nodes = self.cluster_reader.list_own_pool_nodes(&selector).await?;
            for node in &nodes {
                let is_explicit_own_pool = node
                    .metadata
                    .labels
                    .as_ref()
                    .and_then(|m| m.get(&pool_label_key))
                    .is_some_and(|pool_val| PoolKind::from_str(pool_val) == Ok(PoolKind::Own));
                if !is_explicit_own_pool {
                    continue;
                }
                let seconds = node_active_seconds_in_bucket(node, bucket);
                if seconds > 0 {
                    own_pool_nodes.push(OwnPoolNodeSample {
                        node_name: node.metadata.name.clone().unwrap_or_default(),
                        node_seconds: seconds,
                    });
                }
            }
        }

        Ok(StreamHostMetrics {
            pods: pods_by_name.into_values().collect(),
            pvcs,
            own_pool_nodes,
        })
    }
}

fn build_pod_sample_metadata(
    pod_name: &str,
    pod_meta: &BTreeMap<String, (Option<String>, PodOwnership)>,
) -> PodMetricSample {
    if let Some((task_label, ownership)) = pod_meta.get(pod_name) {
        return PodMetricSample {
            pod_name: pod_name.to_owned(),
            task_label: task_label.clone(),
            ownership: *ownership,
            cpu_millicore_seconds: 0,
            memory_mib_seconds: 0,
        };
    }

    // Absent from both live Pods and historical `kube_pod_labels`: record explicitly as `Unknown`
    // (never silently disguised as `LayerOwned`).
    PodMetricSample {
        pod_name: pod_name.to_owned(),
        task_label: None,
        ownership: PodOwnership::Unknown,
        cpu_millicore_seconds: 0,
        memory_mib_seconds: 0,
    }
}

fn extract_required_pod_name(metric: &BTreeMap<String, String>) -> Result<String, MeteringError> {
    match metric.get("pod") {
        Some(pod) if !pod.is_empty() && !pod.bytes().any(|b| b.is_ascii_control()) => {
            Ok(pod.clone())
        }
        _ => Err(MeteringError::MetricsInvalidResponse {
            reason: "Prometheus vector sample missing valid `pod` label",
        }),
    }
}

fn sanitize_prom_label_name(label_key: &str) -> String {
    label_key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Computes exact overlap seconds `[0..=3600]` between an object's `[creation, deletion)` lifetime
/// and `bucket`.
fn object_active_seconds_in_bucket(
    creation_timestamp: Option<&k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    deletion_timestamp: Option<&k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
    bucket: UtcHourBucket,
) -> u64 {
    let bucket_start = bucket.start_unix_secs();
    let bucket_end = bucket.end_unix_secs();
    let start = creation_timestamp.map_or(bucket_start, |t| t.0.as_second());
    let end = deletion_timestamp.map_or(bucket_end, |t| t.0.as_second());

    let overlap_start = start.max(bucket_start);
    let overlap_end = end.min(bucket_end);
    if overlap_end <= overlap_start {
        return 0;
    }
    let secs = overlap_end - overlap_start;
    u64::try_from(secs.min(SECONDS_PER_HOUR)).unwrap_or(0)
}

/// Computes exact overlap seconds `[0..=3600]` between a Kubernetes `Node`'s lifetime and `bucket`.
#[must_use]
pub fn node_active_seconds_in_bucket(node: &Node, bucket: UtcHourBucket) -> u64 {
    object_active_seconds_in_bucket(
        node.metadata.creation_timestamp.as_ref(),
        node.metadata.deletion_timestamp.as_ref(),
        bucket,
    )
}

/// Computes exact overlap seconds `[0..=3600]` between a Kubernetes `PersistentVolumeClaim`'s
/// lifetime and `bucket` (preventing newly created PVCs from being billed to prior backfill hours).
#[must_use]
pub fn pvc_active_seconds_in_bucket(pvc: &PersistentVolumeClaim, bucket: UtcHourBucket) -> u64 {
    object_active_seconds_in_bucket(
        pvc.metadata.creation_timestamp.as_ref(),
        pvc.metadata.deletion_timestamp.as_ref(),
        bucket,
    )
}

/// Computes exact integer GiB-hours (`ceil(bytes * active_secs / (2^30 * 3600))`) for a PVC in
/// `bucket`, returning `0` when the PVC did not exist during `bucket` or has 0 storage.
pub fn pvc_storage_gib_hours_in_bucket(
    pvc: &PersistentVolumeClaim,
    bucket: UtcHourBucket,
) -> Result<u64, MeteringError> {
    let active_secs = pvc_active_seconds_in_bucket(pvc, bucket);
    if active_secs == 0 {
        return Ok(0);
    }
    let raw_qty = pvc
        .status
        .as_ref()
        .and_then(|s| s.capacity.as_ref())
        .and_then(|cap| cap.get("storage"))
        .or_else(|| {
            pvc.spec
                .as_ref()
                .and_then(|s| s.resources.as_ref())
                .and_then(|r| r.requests.as_ref())
                .and_then(|req| req.get("storage"))
        });
    let Some(qty) = raw_qty else {
        return Ok(0);
    };
    let bytes = parse_k8s_storage_bytes(&qty.0)?;
    if bytes == 0 {
        return Ok(0);
    }
    let byte_seconds =
        bytes
            .checked_mul(u128::from(active_secs))
            .ok_or(MeteringError::QuantityOverflow {
                category: "storage",
            })?;
    let gib_seconds = BYTES_PER_GIB * SECONDS_PER_HOUR_U128;
    let gib_hours_u128 = byte_seconds.div_ceil(gib_seconds);
    u64::try_from(gib_hours_u128).map_err(|_| MeteringError::QuantityOverflow {
        category: "storage",
    })
}

/// Parses a Kubernetes storage quantity (either suffixed via [`ExactBytes`] or plain canonical
/// whole bytes) into exact `u128` bytes.
pub fn parse_k8s_storage_bytes(raw: &str) -> Result<u128, MeteringError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MeteringError::MetricsInvalidResponse {
            reason: "empty PVC storage quantity",
        });
    }
    if trimmed == "0" {
        return Ok(0);
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed
            .parse::<u128>()
            .map_err(|_| MeteringError::QuantityOverflow {
                category: "storage",
            });
    }
    ExactBytes::parse(trimmed)
        .map(ExactBytes::whole_bytes)
        .map_err(|_| MeteringError::MetricsInvalidResponse {
            reason: "invalid Kubernetes PVC storage quantity",
        })
}

/// Exact non-negative decimal decomposed into significant digits + signed base-10 exponent.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExactDecimal {
    digits: Vec<u8>,
    /// Power of 10 multiplying the integer formed by `digits`: value = digits * 10^exp10.
    exp10: i32,
}

fn parse_non_negative_decimal(raw: &str) -> Result<ExactDecimal, MeteringError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(MeteringError::MetricsInvalidResponse {
            reason: "Prometheus numeric value must be 1..=64 characters",
        });
    }
    let (unsigned, is_negative) = if let Some(rest) = trimmed.strip_prefix('-') {
        (rest, true)
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        (rest, false)
    } else {
        (trimmed, false)
    };
    if unsigned.is_empty() {
        return Err(MeteringError::MetricsInvalidResponse {
            reason: "Prometheus numeric value missing digits",
        });
    }

    let (mantissa_str, exp_part) = match unsigned.find(['e', 'E']) {
        Some(idx) => (&unsigned[..idx], Some(&unsigned[idx + 1..])),
        None => (unsigned, None),
    };

    let (int_str, frac_str) = match mantissa_str.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (mantissa_str, None),
    };

    if int_str.is_empty() && frac_str.is_none_or(str::is_empty) {
        return Err(MeteringError::MetricsInvalidResponse {
            reason: "Prometheus numeric value contains no digits",
        });
    }
    if !int_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MeteringError::MetricsInvalidResponse {
            reason: "Prometheus numeric value contains non-digit characters (NaN/Inf rejected)",
        });
    }
    let frac_len: i32 = match frac_str {
        Some(f) => {
            if !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err(MeteringError::MetricsInvalidResponse {
                    reason: "Prometheus fractional part contains non-digit characters",
                });
            }
            i32::try_from(f.len()).map_err(|_| MeteringError::MetricsInvalidResponse {
                reason: "Prometheus fractional precision out of range",
            })?
        }
        None => 0,
    };

    let explicit_exp: i32 = match exp_part {
        Some(e) => {
            if e.is_empty() {
                return Err(MeteringError::MetricsInvalidResponse {
                    reason: "Prometheus scientific notation missing exponent",
                });
            }
            e.parse::<i32>()
                .map_err(|_| MeteringError::MetricsInvalidResponse {
                    reason: "invalid exponent in Prometheus numeric value",
                })?
        }
        None => 0,
    };

    let mut digits = Vec::with_capacity(int_str.len() + usize::try_from(frac_len).unwrap_or(0));
    for b in int_str.bytes() {
        digits.push(b - b'0');
    }
    if let Some(f) = frac_str {
        for b in f.bytes() {
            digits.push(b - b'0');
        }
    }

    // Strip leading zeros.
    let first_nonzero = digits.iter().position(|&d| d != 0);
    let Some(start) = first_nonzero else {
        // Exact zero (even `-0` or `0.0e+5` is zero).
        return Ok(ExactDecimal {
            digits: Vec::new(),
            exp10: 0,
        });
    };

    if is_negative {
        return Err(MeteringError::MetricsInvalidResponse {
            reason: "Prometheus usage metric must be non-negative",
        });
    }

    let mut trimmed_digits = digits[start..].to_vec();
    let mut exp10 =
        explicit_exp
            .checked_sub(frac_len)
            .ok_or(MeteringError::MetricsInvalidResponse {
                reason: "Prometheus decimal exponent overflow",
            })?;
    while trimmed_digits.last() == Some(&0) {
        trimmed_digits.pop();
        exp10 = exp10
            .checked_add(1)
            .ok_or(MeteringError::MetricsInvalidResponse {
                reason: "Prometheus decimal exponent overflow",
            })?;
    }

    Ok(ExactDecimal {
        digits: trimmed_digits,
        exp10,
    })
}

/// Converts an exact Prometheus CPU core-seconds decimal string into integer millicore-seconds
/// (`ceil(cpu_seconds * 1000)`) using strictly checked `u128`/`u64` integer math (zero floats!).
pub fn parse_prom_cpu_seconds_to_millicore_seconds(raw: &str) -> Result<u64, MeteringError> {
    let dec = parse_non_negative_decimal(raw)?;
    if dec.digits.is_empty() {
        return Ok(0);
    }

    // Multiply by 10^3 (seconds -> millicore-seconds).
    let shifted_exp = dec
        .exp10
        .checked_add(3)
        .ok_or(MeteringError::QuantityOverflow { category: "cpu" })?;

    let val = ceil_decimal_to_u128(&dec.digits, shifted_exp, "cpu")?;
    u64::try_from(val).map_err(|_| MeteringError::QuantityOverflow { category: "cpu" })
}

/// Converts an exact Prometheus integrated memory byte-seconds decimal string over a 1-hour
/// bucket into integer MiB-seconds (`ceil(byte_seconds / 1_048_576)`) using strictly checked
/// `u128`/`u64` integer math (zero floats, mathematically exact for arbitrary fractional digits!).
pub fn parse_prom_memory_byte_seconds_to_mib_seconds(raw: &str) -> Result<u64, MeteringError> {
    let dec = parse_non_negative_decimal(raw)?;
    if dec.digits.is_empty() {
        return Ok(0);
    }

    // Because `BYTES_PER_MIB` is a positive integer, for any non-negative real `x = W + f` with
    // integer `W` and `0 <= f < 1`, `ceil(x / D) == ceil(ceil(x) / D)` identically!
    let whole_byte_seconds = ceil_decimal_to_u128(&dec.digits, dec.exp10, "memory")?;
    let mib_seconds = whole_byte_seconds.div_ceil(BYTES_PER_MIB);
    u64::try_from(mib_seconds).map_err(|_| MeteringError::QuantityOverflow { category: "memory" })
}

/// Computes exact `ceil(digits * 10^exp10)` in `u128`.
fn ceil_decimal_to_u128(
    digits: &[u8],
    exp10: i32,
    category: &'static str,
) -> Result<u128, MeteringError> {
    if digits.is_empty() {
        return Ok(0);
    }
    if exp10 >= 0 {
        let mut acc = digits_to_u128(digits, category)?;
        let zeros =
            u32::try_from(exp10).map_err(|_| MeteringError::QuantityOverflow { category })?;
        if zeros > 38 {
            return Err(MeteringError::QuantityOverflow { category });
        }
        let mult = 10_u128
            .checked_pow(zeros)
            .ok_or(MeteringError::QuantityOverflow { category })?;
        acc = acc
            .checked_mul(mult)
            .ok_or(MeteringError::QuantityOverflow { category })?;
        return Ok(acc);
    }

    let frac_count = usize::try_from(exp10.unsigned_abs()).unwrap_or(usize::MAX);
    if frac_count >= digits.len() {
        // Strictly between 0 and 1 (`digits` is non-empty with no leading/trailing zeros).
        return Ok(1);
    }
    let split = digits.len() - frac_count;
    let whole = digits_to_u128(&digits[..split], category)?;
    let has_frac = digits[split..].iter().any(|&d| d != 0);
    if has_frac {
        whole
            .checked_add(1)
            .ok_or(MeteringError::QuantityOverflow { category })
    } else {
        Ok(whole)
    }
}

fn digits_to_u128(digits: &[u8], category: &'static str) -> Result<u128, MeteringError> {
    let mut acc: u128 = 0;
    for &d in digits {
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u128::from(d)))
            .ok_or(MeteringError::QuantityOverflow { category })?;
    }
    Ok(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::core::v1::{
        PersistentVolumeClaimSpec, PersistentVolumeClaimStatus, VolumeResourceRequirements,
    };
    use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
    use workspace_model::declarations::UsageKindSpec;
    use workspace_model::domain::Lifecycle;

    fn test_usage_kinds() -> UsageKindsSpec {
        UsageKindsSpec {
            cpu: UsageKindSpec {
                name: "k_cpu".to_owned(),
                unit: "mcpu-s".to_owned(),
            },
            memory: UsageKindSpec {
                name: "k_mem".to_owned(),
                unit: "mib-s".to_owned(),
            },
            storage: UsageKindSpec {
                name: "k_vol".to_owned(),
                unit: "gib-h".to_owned(),
            },
            own_node: UsageKindSpec {
                name: "k_node".to_owned(),
                unit: "node-s".to_owned(),
            },
        }
    }

    #[test]
    fn exact_decimal_prom_conversions_have_zero_float_drift_and_exact_ceil_boundary() {
        assert_eq!(parse_prom_cpu_seconds_to_millicore_seconds("0").unwrap(), 0);
        assert_eq!(
            parse_prom_cpu_seconds_to_millicore_seconds("-0.0").unwrap(),
            0
        );
        assert_eq!(
            parse_prom_cpu_seconds_to_millicore_seconds("3600").unwrap(),
            3_600_000
        );
        assert_eq!(
            parse_prom_cpu_seconds_to_millicore_seconds("12.345").unwrap(),
            12_345
        );
        assert_eq!(
            parse_prom_cpu_seconds_to_millicore_seconds("0.0001").unwrap(),
            1
        );
        assert_eq!(
            parse_prom_cpu_seconds_to_millicore_seconds("1.25e+02").unwrap(),
            125_000
        );
        assert!(parse_prom_cpu_seconds_to_millicore_seconds("-1.5").is_err());
        assert!(parse_prom_cpu_seconds_to_millicore_seconds("NaN").is_err());
        assert!(parse_prom_cpu_seconds_to_millicore_seconds("+Inf").is_err());

        // 1 MiB for 3600s = 3_774_873_600 byte-seconds = 3_600 MiB-seconds.
        assert_eq!(
            parse_prom_memory_byte_seconds_to_mib_seconds("3774873600").unwrap(),
            3_600
        );
        // Partial hour: 1 MiB for 10 min (600s) = 629_145_600 byte-seconds = 600 MiB-seconds.
        assert_eq!(
            parse_prom_memory_byte_seconds_to_mib_seconds("629145600").unwrap(),
            600
        );
        // Exact boundary + tiny fractional epsilon (arbitrary precision):
        assert_eq!(
            parse_prom_memory_byte_seconds_to_mib_seconds("1048576").unwrap(),
            1
        );
        assert_eq!(
            parse_prom_memory_byte_seconds_to_mib_seconds("1048576.00000032").unwrap(),
            2
        );
        assert_eq!(
            parse_prom_memory_byte_seconds_to_mib_seconds("0.0000000000001").unwrap(),
            1
        );
        assert_eq!(
            parse_prom_memory_byte_seconds_to_mib_seconds("0").unwrap(),
            0
        );
        assert!(parse_prom_memory_byte_seconds_to_mib_seconds("-5").is_err());
    }

    #[test]
    fn pod_task_classification_closes_spoofing_and_distinguishes_unknown_metadata() {
        let stream = StreamName::parse("kern").unwrap();
        let known = BTreeSet::from(["task-valid-1".to_owned()]);

        let cp_pod = PodMetricSample {
            pod_name: "vc-kern-0".to_owned(),
            task_label: Some("betrieb".to_owned()),
            ownership: PodOwnership::LayerOwned,
            cpu_millicore_seconds: 500,
            memory_mib_seconds: 1000,
        };
        assert_eq!(
            classify_pod_task(true, &stream, &cp_pod, Some(&known)),
            PodTaskDisposition::IncludedLayerOwned {
                unexpected_task_label: None
            }
        );

        let app_pod = PodMetricSample {
            pod_name: "worker-1".to_owned(),
            task_label: Some("task-valid-1".to_owned()),
            ownership: PodOwnership::SyncedWorkload,
            cpu_millicore_seconds: 900,
            memory_mib_seconds: 2000,
        };
        assert_eq!(
            classify_pod_task(true, &stream, &app_pod, Some(&known)),
            PodTaskDisposition::ExcludedVerifiedApplicationTask {
                task_id: "task-valid-1".to_owned()
            }
        );
        assert_eq!(
            classify_pod_task(false, &stream, &app_pod, None),
            PodTaskDisposition::IncludedNonKernelStream
        );

        // Unknown metadata pod is NEVER misclassified as LayerOwned in usesKernel: true.
        let unknown_pod = PodMetricSample {
            pod_name: "gone-pod".to_owned(),
            task_label: None,
            ownership: PodOwnership::Unknown,
            cpu_millicore_seconds: 300,
            memory_mib_seconds: 600,
        };
        assert_eq!(
            classify_pod_task(true, &stream, &unknown_pod, Some(&known)),
            PodTaskDisposition::IncludedUnknownPodMetadata
        );

        // Spoofed / foreign-Stream Task label is INCLUDED in betrieb/<stream>:
        let spoofed_pod = PodMetricSample {
            pod_name: "worker-spoof".to_owned(),
            task_label: Some("foreign-stream-task".to_owned()),
            ownership: PodOwnership::SyncedWorkload,
            cpu_millicore_seconds: 400,
            memory_mib_seconds: 800,
        };
        let disp = classify_pod_task(true, &stream, &spoofed_pod, Some(&known));
        assert!(disp.counts_in_standing_task());
        assert!(disp.is_warning_anomaly());

        // Even if stream-tasks erroneously returned "betrieb", never exclude "betrieb":
        let poisoned = BTreeSet::from(["betrieb".to_owned(), "betrieb/kern".to_owned()]);
        let betrieb_workload = PodMetricSample {
            pod_name: "worker-betrieb".to_owned(),
            task_label: Some("betrieb".to_owned()),
            ownership: PodOwnership::SyncedWorkload,
            cpu_millicore_seconds: 100,
            memory_mib_seconds: 200,
        };
        assert!(
            classify_pod_task(true, &stream, &betrieb_workload, Some(&poisoned))
                .counts_in_standing_task()
        );
    }

    #[test]
    fn aggregate_stream_usage_defaults_to_all_host_pods_without_stream_tasks_and_detects_overflow()
    {
        let stream = StreamName::parse("alpha").unwrap();
        let target = StreamMeteringTarget {
            namespace: stream.namespace(),
            stream,
            lifecycle: Lifecycle::Active,
            pool: PoolKind::Shared,
            uses_kernel: true,
        };
        let kinds = test_usage_kinds();
        let normal_metrics = StreamHostMetrics {
            pods: vec![
                PodMetricSample {
                    pod_name: "cp-0".to_owned(),
                    task_label: Some("betrieb".to_owned()),
                    ownership: PodOwnership::LayerOwned,
                    cpu_millicore_seconds: 100,
                    memory_mib_seconds: 200,
                },
                PodMetricSample {
                    pod_name: "app-0".to_owned(),
                    task_label: Some("c-cap".to_owned()),
                    ownership: PodOwnership::SyncedWorkload,
                    cpu_millicore_seconds: 300,
                    memory_mib_seconds: 400,
                },
            ],
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        };
        // Without optional task-lookup filtering (`None`), all host pods book under betrieb/<stream>.
        let agg = aggregate_stream_usage(&target, &normal_metrics, &kinds, None).unwrap();
        assert_eq!(agg.cpu_quantity, 400);
        assert_eq!(agg.memory_quantity, 600);
        assert_eq!(agg.included_pod_count, 2);
        assert_eq!(agg.excluded_app_task_pod_count, 0);

        let overflow_metrics = StreamHostMetrics {
            pods: vec![
                PodMetricSample {
                    pod_name: "p1".to_owned(),
                    task_label: Some("betrieb".to_owned()),
                    ownership: PodOwnership::LayerOwned,
                    cpu_millicore_seconds: u64::MAX,
                    memory_mib_seconds: 1,
                },
                PodMetricSample {
                    pod_name: "p2".to_owned(),
                    task_label: Some("betrieb".to_owned()),
                    ownership: PodOwnership::LayerOwned,
                    cpu_millicore_seconds: 1,
                    memory_mib_seconds: 1,
                },
            ],
            pvcs: Vec::new(),
            own_pool_nodes: vec![OwnPoolNodeSample {
                node_name: "ignored-shared".to_owned(),
                node_seconds: 3600,
            }],
        };

        let empty_tasks = BTreeSet::new();
        assert!(matches!(
            aggregate_stream_usage(&target, &overflow_metrics, &kinds, Some(&empty_tasks)),
            Err(MeteringError::QuantityOverflow { category: "cpu" })
        ));
    }

    #[test]
    fn pvc_and_node_active_overlap_respect_creation_and_deletion_timestamps() {
        let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();
        let start = bucket.start_unix_secs();

        let make_node = |created: i64, deleted: Option<i64>| Node {
            metadata: ObjectMeta {
                name: Some("n-1".to_owned()),
                creation_timestamp: Some(Time(
                    k8s_openapi::jiff::Timestamp::from_second(created).unwrap(),
                )),
                deletion_timestamp: deleted
                    .map(|d| Time(k8s_openapi::jiff::Timestamp::from_second(d).unwrap())),
                ..ObjectMeta::default()
            },
            ..Node::default()
        };

        assert_eq!(
            node_active_seconds_in_bucket(&make_node(start - 500, None), bucket),
            3_600
        );
        assert_eq!(
            node_active_seconds_in_bucket(&make_node(start + 1000, Some(start + 2500)), bucket),
            1_500
        );
        assert_eq!(
            node_active_seconds_in_bucket(&make_node(start + 3600, None), bucket),
            0
        );

        let make_pvc = |size: &str, created: i64, deleted: Option<i64>| PersistentVolumeClaim {
            metadata: ObjectMeta {
                name: Some("pvc-1".to_owned()),
                creation_timestamp: Some(Time(
                    k8s_openapi::jiff::Timestamp::from_second(created).unwrap(),
                )),
                deletion_timestamp: deleted
                    .map(|d| Time(k8s_openapi::jiff::Timestamp::from_second(d).unwrap())),
                ..ObjectMeta::default()
            },
            spec: Some(PersistentVolumeClaimSpec {
                resources: Some(VolumeResourceRequirements {
                    requests: Some(BTreeMap::from([(
                        "storage".to_owned(),
                        Quantity(size.to_owned()),
                    )])),
                    ..VolumeResourceRequirements::default()
                }),
                ..PersistentVolumeClaimSpec::default()
            }),
            status: Some(PersistentVolumeClaimStatus {
                capacity: Some(BTreeMap::from([(
                    "storage".to_owned(),
                    Quantity(size.to_owned()),
                )])),
                ..PersistentVolumeClaimStatus::default()
            }),
        };

        // Full hour 10Gi -> 10 GiB-h.
        assert_eq!(
            pvc_storage_gib_hours_in_bucket(&make_pvc("10Gi", start - 600, None), bucket).unwrap(),
            10
        );
        // Half hour 10Gi -> 5 GiB-h.
        assert_eq!(
            pvc_storage_gib_hours_in_bucket(&make_pvc("10Gi", start + 1800, None), bucket).unwrap(),
            5
        );
        // Created after bucket ended -> 0 GiB-h (never falsely billed to past backfill hours!).
        assert_eq!(
            pvc_storage_gib_hours_in_bucket(&make_pvc("10Gi", start + 3600, None), bucket).unwrap(),
            0
        );
    }
}
