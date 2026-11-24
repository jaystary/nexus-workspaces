//! Telemetry `MetricsSource`, Prometheus/Kubernetes readers, strict pod Task filtering, and
//! checked integer usage aggregation (`SPEC.md` §§4.2, 5.4, 5.5 A5, 5.6, 9, 12 `W7`/`W12`/`W14`/`W21`).
//!
//! Feature: WS8c
//!
//! All usage aggregation and Prometheus decimal conversions execute strictly in checked `u128`/`u64`
//! integer arithmetic (zero floating-point drift on usage totals, zero price or currency fields,
//! zero hardcoded usage kind names).

use core::future::Future;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use k8s_openapi::api::core::v1::{Node, PersistentVolumeClaim, Pod};
use kube::Api;
use kube::api::ListParams;
use serde::Deserialize;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::declarations::UsageKindsSpec;
use workspace_model::domain::{PoolKind, StreamName};
use workspace_model::quantities::ExactBytes;

use crate::lifecycle::VCLUSTER_MANAGED_BY_LABEL_KEY;
use crate::metering::buffer::{SECONDS_PER_HOUR, UtcHourBucket};
use crate::metering::client::{UsageEntry, http1, validate_http_timeout};
use crate::metering::{MeteringConfig, MeteringError, StreamMeteringTarget, classify_kube_error};

/// Exact byte size of one binary gibibyte (`2^30`).
const BYTES_PER_GIB: u128 = 1_u128 << 30;

/// Reduced numerator of `3600 / 1_048_576` (`3600 / 16 = 225`) for exact memory byte -> MiB-s conversion.
const MEM_MIB_SEC_NUM: u128 = 225;

/// Reduced denominator of `3600 / 1_048_576` (`1_048_576 / 16 = 65_536`).
const MEM_MIB_SEC_DEN: u128 = 65_536;

/// Hourly CPU and memory measurement for one pod in a Stream's host namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodMetricSample {
    pub pod_name: String,
    /// Value of `<labelPrefix>/task` on the pod, if present.
    pub task_label: Option<String>,
    /// `true` iff the pod carries `vcluster.loft.sh/managed-by: vc-<stream>` (synced workload pod).
    /// Layer-owned pods (control plane, host-side CoreDNS, snapshot jobs) have `false`.
    pub is_synced_workload: bool,
    /// Non-negative integer CPU usage in millicore-seconds over the completed UTC hour.
    pub cpu_millicore_seconds: u64,
    /// Non-negative integer memory usage in MiB-seconds over the completed UTC hour.
    pub memory_mib_seconds: u64,
}

/// Hourly storage allocation sample for one PersistentVolumeClaim in a Stream's host namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PvcStorageSample {
    pub pvc_name: String,
    /// Non-negative integer GiB-hours for the completed UTC hour (ceiling-rounded from exact bytes).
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
    /// Layer-owned pod (control plane, host-side CoreDNS, snapshot job) -> always booked under
    /// `betrieb/<stream>`.
    IncludedLayerOwned {
        unexpected_task_label: Option<String>,
    },
    /// Workload pod in a `usesKernel: false` Stream -> always booked under `betrieb/<stream>`
    /// regardless of any `<labelPrefix>/task` label (`D18`, `SPEC.md` §9).
    IncludedNonKernelStream,
    /// Synced workload pod in a `usesKernel: true` Stream whose `<labelPrefix>/task` matches a
    /// verified application Task returned by K3 `stream-tasks` -> excluded from `betrieb/<stream>`
    /// so application-Task usage is never double-booked (`W14`).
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
}

impl PodTaskDisposition {
    /// Returns `true` when this pod's CPU and memory count under `betrieb/<stream>`.
    #[must_use]
    pub const fn counts_in_standing_task(&self) -> bool {
        !matches!(self, Self::ExcludedVerifiedApplicationTask { .. })
    }

    /// Returns `true` when the pod carries a missing, forbidden, or unverified/spoofed Task label
    /// warranting a structured operational warning.
    #[must_use]
    pub const fn is_warning_anomaly(&self) -> bool {
        matches!(
            self,
            Self::IncludedMissingTaskLabel
                | Self::IncludedStandingTaskLabel { .. }
                | Self::IncludedUnverifiedTaskLabel { .. }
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
/// 2. `pod.is_synced_workload == true` (never a control-plane, CoreDNS, or snapshot pod),
/// 3. `pod.task_label` is `Some(label)` where `!label.is_empty()`, `label != "betrieb"`,
///    `label != "betrieb/<stream>"`, AND
/// 4. `valid_stream_tasks` contains `label` (verified via K3 `stream-tasks` for this exact Stream).
#[must_use]
pub fn classify_pod_task(
    uses_kernel: bool,
    stream: &StreamName,
    pod: &PodMetricSample,
    valid_stream_tasks: Option<&BTreeSet<String>>,
) -> PodTaskDisposition {
    if !pod.is_synced_workload {
        let unexpected = pod
            .task_label
            .as_deref()
            .filter(|label| !label.is_empty() && *label != LOCAL_OPERATIONAL_TASK_LABEL)
            .map(str::to_owned);
        return PodTaskDisposition::IncludedLayerOwned {
            unexpected_task_label: unexpected,
        };
    }

    if !uses_kernel {
        return PodTaskDisposition::IncludedNonKernelStream;
    }

    let Some(raw_label) = pod.task_label.as_deref() else {
        return PodTaskDisposition::IncludedMissingTaskLabel;
    };
    if raw_label.is_empty() {
        return PodTaskDisposition::IncludedMissingTaskLabel;
    }

    let standing = stream.standing_task();
    if raw_label == LOCAL_OPERATIONAL_TASK_LABEL || raw_label == standing {
        return PodTaskDisposition::IncludedStandingTaskLabel {
            task_label: raw_label.to_owned(),
        };
    }

    if valid_stream_tasks.is_some_and(|known| known.contains(raw_label)) {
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
/// Fails closed if `target.uses_kernel == true` and `valid_stream_tasks` is `None`.
pub fn aggregate_stream_usage(
    target: &StreamMeteringTarget,
    metrics: &StreamHostMetrics,
    usage_kinds: &UsageKindsSpec,
    valid_stream_tasks: Option<&BTreeSet<String>>,
) -> Result<AggregatedUsage, MeteringError> {
    if target.uses_kernel && valid_stream_tasks.is_none() {
        return Err(MeteringError::MissingStreamTasksVerification {
            stream: target.stream.clone(),
        });
    }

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
            | PodTaskDisposition::IncludedNonKernelStream => {}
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
/// Queries `installation.core.metricsQuery` for hourly pod CPU and memory and reads Kubernetes
/// Pods (for label enrichment), PVCs (storage GiB-hours), and `pool: own` Nodes (node-seconds).
///
/// shortcut: plaintext HTTP/1.1 Prometheus transport until rustls HTTP client or K7 connector is wired
#[derive(Clone)]
pub struct PrometheusKubeMetricsSource<R> {
    endpoint: http1::ParsedHttpEndpoint,
    timeout: Duration,
    label_prefix: String,
    cluster_reader: R,
}

impl<R> PrometheusKubeMetricsSource<R> {
    /// Builds a Prometheus + Kubernetes metrics source from [`MeteringConfig`].
    pub fn from_config(config: &MeteringConfig, cluster_reader: R) -> Result<Self, MeteringError> {
        Self::new(
            config.metrics_query_url(),
            config.http_timeout(),
            config.label_prefix(),
            cluster_reader,
        )
    }

    /// Builds a Prometheus + Kubernetes metrics source for explicit endpoint, timeout, and label prefix.
    pub fn new(
        metrics_query_url: &str,
        timeout: Duration,
        label_prefix: impl Into<String>,
        cluster_reader: R,
    ) -> Result<Self, MeteringError> {
        validate_http_timeout(timeout)?;
        let endpoint =
            http1::ParsedHttpEndpoint::parse_base_url(metrics_query_url, "metricsQuery")?;
        Ok(Self {
            endpoint,
            timeout,
            label_prefix: label_prefix.into(),
            cluster_reader,
        })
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
        let mem_promql = format!(
            "sum by (pod) (avg_over_time(container_memory_working_set_bytes{{namespace=\"{ns}\",pod!=\"\",container!=\"\",container!=\"POD\"}}[1h]))"
        );

        let cpu_series = self.query_prom_vector(&cpu_promql, eval_time).await?;
        let mem_series = self.query_prom_vector(&mem_promql, eval_time).await?;

        let live_pods = self.cluster_reader.list_stream_pods(&ns).await?;
        let live_pvcs = self.cluster_reader.list_stream_pvcs(&ns).await?;

        let task_label_key = format!("{}/task", self.label_prefix);
        let prom_sanitized_task_key =
            format!("label_{}", sanitize_prom_label_name(&task_label_key));
        let prom_sanitized_managed_by_key = format!(
            "label_{}",
            sanitize_prom_label_name(VCLUSTER_MANAGED_BY_LABEL_KEY)
        );

        let mut live_pod_meta: BTreeMap<String, (Option<String>, bool)> = BTreeMap::new();
        for pod in &live_pods {
            let Some(name) = pod.metadata.name.as_deref() else {
                continue;
            };
            let labels = pod.metadata.labels.as_ref();
            let task = labels.and_then(|m| m.get(&task_label_key).cloned());
            let is_synced = labels
                .and_then(|m| m.get(VCLUSTER_MANAGED_BY_LABEL_KEY))
                .is_some_and(|v| v == &expected_managed_by);
            live_pod_meta.insert(name.to_owned(), (task, is_synced));
        }

        let mut pods_by_name: BTreeMap<String, PodMetricSample> = BTreeMap::new();

        for item in cpu_series {
            let pod_name = extract_required_pod_name(&item.metric)?;
            let cpu_ms = parse_prom_cpu_seconds_to_millicore_seconds(&item.value.1)?;
            let entry = pods_by_name.entry(pod_name.clone()).or_insert_with(|| {
                build_pod_sample_metadata(
                    &pod_name,
                    &item.metric,
                    &live_pod_meta,
                    &task_label_key,
                    &prom_sanitized_task_key,
                    &prom_sanitized_managed_by_key,
                    &expected_managed_by,
                )
            });
            entry.cpu_millicore_seconds = entry
                .cpu_millicore_seconds
                .checked_add(cpu_ms)
                .ok_or(MeteringError::QuantityOverflow { category: "cpu" })?;
        }

        for item in mem_series {
            let pod_name = extract_required_pod_name(&item.metric)?;
            let mem_mib_s = parse_prom_memory_bytes_to_mib_seconds(&item.value.1)?;
            let entry = pods_by_name.entry(pod_name.clone()).or_insert_with(|| {
                build_pod_sample_metadata(
                    &pod_name,
                    &item.metric,
                    &live_pod_meta,
                    &task_label_key,
                    &prom_sanitized_task_key,
                    &prom_sanitized_managed_by_key,
                    &expected_managed_by,
                )
            });
            entry.memory_mib_seconds = entry
                .memory_mib_seconds
                .checked_add(mem_mib_s)
                .ok_or(MeteringError::QuantityOverflow { category: "memory" })?;
        }

        let mut pvcs = Vec::with_capacity(live_pvcs.len());
        for pvc in &live_pvcs {
            let pvc_name = pvc.metadata.name.clone().unwrap_or_default();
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
            if let Some(qty) = raw_qty {
                let bytes = parse_k8s_storage_bytes(&qty.0)?;
                let gib_hours_u128 = bytes.div_ceil(BYTES_PER_GIB);
                let storage_gib_hours =
                    u64::try_from(gib_hours_u128).map_err(|_| MeteringError::QuantityOverflow {
                        category: "storage",
                    })?;
                if storage_gib_hours > 0 {
                    pvcs.push(PvcStorageSample {
                        pvc_name,
                        storage_gib_hours,
                    });
                }
            }
        }

        let mut own_pool_nodes = Vec::new();
        if target.pool == PoolKind::Own {
            let stream_label_key = format!("{}/stream", self.label_prefix);
            let pool_label_key = format!("{}/pool", self.label_prefix);
            let selector = format!("{stream_label_key}={}", target.stream.as_str());
            let nodes = self.cluster_reader.list_own_pool_nodes(&selector).await?;
            for node in &nodes {
                let labels = node.metadata.labels.as_ref();
                // Skip any node explicitly marked shared or control-plane.
                if let Some(pool_val) = labels.and_then(|m| m.get(&pool_label_key))
                    && pool_val != "own"
                {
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
    prom_metric: &BTreeMap<String, String>,
    live_pod_meta: &BTreeMap<String, (Option<String>, bool)>,
    task_label_key: &str,
    prom_sanitized_task_key: &str,
    prom_sanitized_managed_by_key: &str,
    expected_managed_by: &str,
) -> PodMetricSample {
    if let Some((task_label, is_synced_workload)) = live_pod_meta.get(pod_name) {
        return PodMetricSample {
            pod_name: pod_name.to_owned(),
            task_label: task_label.clone(),
            is_synced_workload: *is_synced_workload,
            cpu_millicore_seconds: 0,
            memory_mib_seconds: 0,
        };
    }

    let task_label = prom_metric
        .get(task_label_key)
        .or_else(|| prom_metric.get(prom_sanitized_task_key))
        .cloned();
    let is_synced_workload = prom_metric
        .get(VCLUSTER_MANAGED_BY_LABEL_KEY)
        .or_else(|| prom_metric.get(prom_sanitized_managed_by_key))
        .is_some_and(|v| v == expected_managed_by);

    PodMetricSample {
        pod_name: pod_name.to_owned(),
        task_label,
        is_synced_workload,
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

/// Computes exact overlap seconds `[0..=3600]` between a Kubernetes `Node`'s lifetime and `bucket`.
#[must_use]
pub fn node_active_seconds_in_bucket(node: &Node, bucket: UtcHourBucket) -> u64 {
    let bucket_start = bucket.start_unix_secs();
    let bucket_end = bucket.end_unix_secs();
    let node_start = node
        .metadata
        .creation_timestamp
        .as_ref()
        .map_or(bucket_start, |t| t.0.as_second());
    let node_end = node
        .metadata
        .deletion_timestamp
        .as_ref()
        .map_or(bucket_end, |t| t.0.as_second());

    let overlap_start = node_start.max(bucket_start);
    let overlap_end = node_end.min(bucket_end);
    if overlap_end <= overlap_start {
        return 0;
    }
    let secs = overlap_end - overlap_start;
    u64::try_from(secs.min(SECONDS_PER_HOUR)).unwrap_or(0)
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

/// Converts an exact Prometheus average memory working-set bytes decimal string over a 1-hour
/// bucket into integer MiB-seconds (`ceil(avg_bytes * 3600 / 1_048_576)`) using strictly checked
/// `u128`/`u64` integer math (zero floats!).
pub fn parse_prom_memory_bytes_to_mib_seconds(raw: &str) -> Result<u64, MeteringError> {
    let dec = parse_non_negative_decimal(raw)?;
    if dec.digits.is_empty() {
        return Ok(0);
    }

    // Keep up to 6 fractional digits so any truncated tail `eps < 10^-6` satisfies
    // `eps * 225 < 1`, preserving exact ceiling equality:
    // ceil((M * 225 + eps * 225) / D) == ceil((M * 225 + 1) / D).
    const MAX_FRAC_DIGITS: u32 = 6;

    let (mantissa, neg_scale, has_truncated_nonzero) =
        quantize_decimal_for_rational(&dec.digits, dec.exp10, MAX_FRAC_DIGITS, "memory")?;

    let scaled_num = mantissa
        .checked_mul(MEM_MIB_SEC_NUM)
        .ok_or(MeteringError::QuantityOverflow { category: "memory" })?;
    let numerator = if has_truncated_nonzero {
        scaled_num
            .checked_add(1)
            .ok_or(MeteringError::QuantityOverflow { category: "memory" })?
    } else {
        scaled_num
    };

    let pow10 = 10_u128
        .checked_pow(neg_scale)
        .ok_or(MeteringError::QuantityOverflow { category: "memory" })?;
    let denominator = MEM_MIB_SEC_DEN
        .checked_mul(pow10)
        .ok_or(MeteringError::QuantityOverflow { category: "memory" })?;

    let result = numerator.div_ceil(denominator);
    u64::try_from(result).map_err(|_| MeteringError::QuantityOverflow { category: "memory" })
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
        // Strictly between 0 and 1 (digits has no leading/trailing zeros and is non-empty).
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

/// Represents `digits * 10^exp10` as `(mantissa / 10^neg_scale) + eps` where `0 <= neg_scale <= max_frac`,
/// `eps == 0` iff `!has_truncated_nonzero`, and `0 < eps < 10^-max_frac` when `has_truncated_nonzero`.
fn quantize_decimal_for_rational(
    digits: &[u8],
    exp10: i32,
    max_frac: u32,
    category: &'static str,
) -> Result<(u128, u32, bool), MeteringError> {
    if exp10 >= 0 {
        let whole = ceil_decimal_to_u128(digits, exp10, category)?;
        return Ok((whole, 0, false));
    }

    let neg_exp = exp10.unsigned_abs();
    if neg_exp <= max_frac {
        let m = digits_to_u128(digits, category)?;
        return Ok((m, neg_exp, false));
    }

    let drop_count = usize::try_from(neg_exp - max_frac).unwrap_or(usize::MAX);
    if drop_count >= digits.len() {
        // Strictly between 0 and 10^-max_frac -> mantissa = 0, neg_scale = max_frac, truncated_nonzero = true.
        return Ok((0, max_frac, true));
    }
    let keep = digits.len() - drop_count;
    let m = digits_to_u128(&digits[..keep], category)?;
    let has_tail = digits[keep..].iter().any(|&d| d != 0);
    Ok((m, max_frac, has_tail))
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
    fn exact_decimal_prom_conversions_have_zero_float_drift_and_reject_bad_inputs() {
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

        // 1 MiB average over 1h = 3600 MiB-seconds; 0.5 MiB = 1800 MiB-seconds.
        assert_eq!(
            parse_prom_memory_bytes_to_mib_seconds("1048576").unwrap(),
            3_600
        );
        assert_eq!(
            parse_prom_memory_bytes_to_mib_seconds("524288").unwrap(),
            1_800
        );
        assert_eq!(
            parse_prom_memory_bytes_to_mib_seconds("1048576.0000000001").unwrap(),
            3_601
        );
        assert_eq!(parse_prom_memory_bytes_to_mib_seconds("1").unwrap(), 1);
        assert_eq!(parse_prom_memory_bytes_to_mib_seconds("0").unwrap(), 0);
        assert!(parse_prom_memory_bytes_to_mib_seconds("-5").is_err());
    }

    #[test]
    fn pod_task_classification_closes_spoofing_loophole_and_handles_both_stream_modes() {
        let stream = StreamName::parse("kern").unwrap();
        let known = BTreeSet::from(["task-valid-1".to_owned()]);

        let cp_pod = PodMetricSample {
            pod_name: "vc-kern-0".to_owned(),
            task_label: Some("betrieb".to_owned()),
            is_synced_workload: false,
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
            is_synced_workload: true,
            cpu_millicore_seconds: 900,
            memory_mib_seconds: 2000,
        };
        // Excluded in usesKernel: true when verified by stream-tasks:
        assert_eq!(
            classify_pod_task(true, &stream, &app_pod, Some(&known)),
            PodTaskDisposition::ExcludedVerifiedApplicationTask {
                task_id: "task-valid-1".to_owned()
            }
        );
        // Included in usesKernel: false even when carrying a Task label:
        assert_eq!(
            classify_pod_task(false, &stream, &app_pod, None),
            PodTaskDisposition::IncludedNonKernelStream
        );

        // Spoofed / foreign-Stream Task label is INCLUDED in betrieb/<stream>:
        let spoofed_pod = PodMetricSample {
            pod_name: "worker-spoof".to_owned(),
            task_label: Some("foreign-stream-task".to_owned()),
            is_synced_workload: true,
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
            is_synced_workload: true,
            cpu_millicore_seconds: 100,
            memory_mib_seconds: 200,
        };
        assert!(
            classify_pod_task(true, &stream, &betrieb_workload, Some(&poisoned))
                .counts_in_standing_task()
        );
    }

    #[test]
    fn aggregate_stream_usage_fails_closed_on_missing_tasks_and_detects_u64_overflow() {
        let stream = StreamName::parse("alpha").unwrap();
        let target = StreamMeteringTarget {
            namespace: stream.namespace(),
            stream,
            lifecycle: Lifecycle::Active,
            pool: PoolKind::Shared,
            uses_kernel: true,
        };
        let kinds = test_usage_kinds();
        let metrics = StreamHostMetrics {
            pods: vec![
                PodMetricSample {
                    pod_name: "p1".to_owned(),
                    task_label: Some("betrieb".to_owned()),
                    is_synced_workload: false,
                    cpu_millicore_seconds: u64::MAX,
                    memory_mib_seconds: 1,
                },
                PodMetricSample {
                    pod_name: "p2".to_owned(),
                    task_label: Some("betrieb".to_owned()),
                    is_synced_workload: false,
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

        // Missing valid_stream_tasks for usesKernel: true fails closed.
        assert!(matches!(
            aggregate_stream_usage(&target, &metrics, &kinds, None),
            Err(MeteringError::MissingStreamTasksVerification { .. })
        ));

        // Checked integer addition catches u64 overflow cleanly without wrapping.
        let empty_tasks = BTreeSet::new();
        assert!(matches!(
            aggregate_stream_usage(&target, &metrics, &kinds, Some(&empty_tasks)),
            Err(MeteringError::QuantityOverflow { category: "cpu" })
        ));
    }

    #[test]
    fn node_active_seconds_clamps_exact_overlap_to_utc_hour() {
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

        // Alive entire hour -> 3600s
        assert_eq!(
            node_active_seconds_in_bucket(&make_node(start - 500, None), bucket),
            3_600
        );
        // Created 1000s into hour, deleted 2500s into hour -> 1500s
        assert_eq!(
            node_active_seconds_in_bucket(&make_node(start + 1000, Some(start + 2500)), bucket),
            1_500
        );
        // Created after hour ended -> 0s
        assert_eq!(
            node_active_seconds_in_bucket(&make_node(start + 3600, None), bucket),
            0
        );
    }
}
