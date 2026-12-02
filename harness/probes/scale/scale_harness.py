#!/usr/bin/env python3
# Feature: WS10b
"""Incremental Stream load-ceiling harness for SPEC.md §10.5 and U14.

Plans and (on an explicitly confirmed throwaway host cluster) executes incremental
active-Stream scaling steps while collecting all six SPEC.md §10.5 host ceiling
metrics plus vCluster control-plane CPU/memory and SQLite write latency (U14):

  1. Delivery controller memory ratio and p95 reconciliation duration (Argo CD 16s bucket cap)
  2. Host kube-apiserver watch cache p99 read-wait latency
  3. Control-plane share of allocatable host CPU and memory capacity
  4. Host node VPC CNI pod-IP utilization and pod-IP exhaustion failures (aws-node :61678/metrics)
  5. Count of `own` node pools and share of their nodes below 50% utilization
  6. Active Stream count and wake/sync convergence latency
  +  Per-size-class vCluster control-plane CPU/memory and SQLite write latency (U14)

Cloud-gate safety (AGENTS.md):
  - `--dry-run` runs strictly offline with zero cluster or cloud calls.
  - `--live` is refused unless:
      1. `--confirm-throwaway-host` is explicitly passed,
      2. `--throwaway-context` positively carries a `throwaway` marker segment and no
         production/standing/zentrale substrings,
      3. `--throwaway-metrics-url` is explicitly supplied and differs from `installation.core.metricsQuery`,
      4. the target cluster carries ConfigMap `workspace-ci/workspace-throwaway-host-marker`
         with `data.throwaway == "true"`, and
      5. a live Stream rollout driver is supplied.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import contextlib
from dataclasses import asdict, dataclass
import importlib.util
import json
import math
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterator

import yaml

# Load sibling alert_eval module cleanly whether imported as package or standalone file.
_ALERT_EVAL_PATH = Path(__file__).resolve().with_name("alert_eval.py")
_ALERT_EVAL_SPEC = importlib.util.spec_from_file_location("nexus_ws10b_scale_alert_eval", _ALERT_EVAL_PATH)
assert _ALERT_EVAL_SPEC is not None and _ALERT_EVAL_SPEC.loader is not None
_ALERT_EVAL = importlib.util.module_from_spec(_ALERT_EVAL_SPEC)
sys.modules.setdefault("nexus_ws10b_scale_alert_eval", _ALERT_EVAL)
_ALERT_EVAL_SPEC.loader.exec_module(_ALERT_EVAL)

# Starting alert thresholds (Vorschlag, aligned 1:1 with charts/installation/templates/alerts.yaml).
# Replaced only after real throwaway-host U14 measurements run on the owner's go.
DEFAULT_CEILING_THRESHOLDS: dict[str, float] = {
    "delivery_memory_ratio_max": 0.80,
    "delivery_sync_lag_p95_seconds_max": 8.0,  # strictly below Argo CD's 16s top finite bucket
    "host_apiserver_watch_latency_p99_seconds_max": 0.5,
    "control_plane_capacity_share_max": 0.20,
    "host_node_pod_ip_utilization_max": 0.80,
    "host_pod_ip_exhaustion_5m_max": 0.0,
    "own_node_pools_count_max": 20.0,
    "own_node_pools_underutilized_share_max": 0.50,
    "active_streams_ceiling": 20.0,
}

# Mapping from rendered PrometheusRule alert name to harness query & threshold keys (M8).
ALERT_TO_QUERY_AND_THRESHOLD: dict[str, tuple[str, str]] = {
    "WorkspaceDeliveryControllerMemoryHigh": ("delivery_memory_ratio", "delivery_memory_ratio_max"),
    "WorkspaceDeliverySyncLagHigh": ("delivery_sync_lag_p95_seconds", "delivery_sync_lag_p95_seconds_max"),
    "WorkspaceHostApiserverWatchLatencyHigh": (
        "host_apiserver_watch_latency_p99_seconds",
        "host_apiserver_watch_latency_p99_seconds_max",
    ),
    "WorkspaceControlPlaneCapacityShareHigh": ("control_plane_capacity_share", "control_plane_capacity_share_max"),
    "WorkspaceHostNodePodIpUtilizationHigh": (
        "host_node_pod_ip_utilization",
        "host_node_pod_ip_utilization_max",
    ),
    "WorkspaceHostPodIpExhausted": (
        "host_pod_ip_exhaustion_5m",
        "host_pod_ip_exhaustion_5m_max",
    ),
    "WorkspaceOwnNodePoolsCountHigh": ("own_node_pools_count", "own_node_pools_count_max"),
    "WorkspaceOwnNodePoolsUnderutilized": (
        "own_node_pools_underutilized_share",
        "own_node_pools_underutilized_share_max",
    ),
    "WorkspaceActiveStreamsCeilingNear": ("active_streams_count", "active_streams_ceiling"),
}

DEFAULT_STEPS: tuple[int, ...] = (1, 5, 10, 15, 20, 25, 30)  # Vorschlag
DEFAULT_OWN_POOL_RATIO: float = 0.25  # Vorschlag
DEFAULT_HEADROOM_FACTOR: float = 1.25  # Vorschlag: 25% headroom over observed p99
DEFAULT_SQLITE_WRITE_OPS_PER_STREAM: int = 20  # Vorschlag
DEFAULT_SQLITE_WRITE_CONCURRENCY: int = 4  # Vorschlag
SQLITE_PROBE_PREFIX = "ws-u14-probe"
SQLITE_LOCK_ERROR_TOKENS: tuple[str, ...] = (
    "database is locked",
    "sqlite_busy",
    "sqlite_locked",
    "too many requests",
    "storage error",
    "context deadline exceeded",
)
THROWAWAY_MARKER_NAMESPACE = "workspace-ci"  # SPEC.md §13
THROWAWAY_MARKER_CONFIGMAP = "workspace-throwaway-host-marker"  # Vorschlag

STREAM_NAME_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,33}[a-z0-9])?$")
THROWAWAY_SEGMENT_RE = re.compile(r"(?:^|[^a-z0-9])throwaway(?:[^a-z0-9]|$)")
FORBIDDEN_LIVE_SUBSTRINGS: tuple[str, ...] = (
    "prod",
    "standing",
    "main",
    "central",
    "zentrale",
)


class ThrowawayHostGuardError(RuntimeError):
    """Raised when live execution is requested without positive throwaway-host proof."""


class MissingMetricError(RuntimeError):
    """Raised fail-closed whenever a required live U14 metric is absent or empty."""


def _sanitize_prom_label_prefix(label_prefix: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", label_prefix)


def compute_percentile(values: list[float] | tuple[float, ...], pct: float) -> float:
    """Linear-interpolated percentile over a non-empty numeric sequence (fail-closed on empty)."""
    if not values:
        raise ValueError("cannot compute percentile of empty sample sequence")
    ordered = sorted(float(v) for v in values)
    if any(math.isnan(v) for v in ordered):
        raise ValueError("cannot compute percentile over NaN values")
    if len(ordered) == 1:
        return ordered[0]
    pos = (pct / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


@dataclass(frozen=True)
class ScaleHarnessConfig:
    installation_name: str
    factory: str
    label_prefix: str
    delivery_namespace: str
    delivery_pod_selector: dict[str, str]
    telemetry_namespace: str
    metrics_query_url: str
    entry_domain: str
    size_classes: tuple[str, ...]
    default_ring: int
    steps: tuple[int, ...] = DEFAULT_STEPS
    own_pool_ratio: float = DEFAULT_OWN_POOL_RATIO
    headroom_factor: float = DEFAULT_HEADROOM_FACTOR
    sqlite_write_ops_per_stream: int = DEFAULT_SQLITE_WRITE_OPS_PER_STREAM
    sqlite_write_concurrency: int = DEFAULT_SQLITE_WRITE_CONCURRENCY
    run_id: str = "u14"


@dataclass(frozen=True)
class PlannedStream:
    name: str
    namespace: str
    size: str
    pool: str
    runtime: str
    uses_kernel: bool
    ring: int


@dataclass(frozen=True)
class StepPlan:
    step_active_streams: int
    streams_to_add: tuple[PlannedStream, ...]
    total_own_pools: int
    size_distribution: dict[str, int]
    promql_queries: dict[str, str]
    sqlite_probe_ops_per_stream: int
    sqlite_probe_concurrency: int = DEFAULT_SQLITE_WRITE_CONCURRENCY


@dataclass(frozen=True)
class VirtualApiStorageSnapshot:
    db_size_bytes: float | None
    etcd_create_buckets: dict[str, float]
    etcd_create_sum_seconds: float
    etcd_create_count: float
    etcd_error_count: float


@dataclass(frozen=True)
class VirtualApiStorageDelta:
    db_size_bytes_before: float | None
    db_size_bytes_after: float | None
    etcd_create_count_delta: int
    etcd_create_mean_ms: float | None
    etcd_create_p50_ms: float | None
    etcd_create_p95_ms: float | None
    etcd_create_p99_ms: float | None
    etcd_error_delta: float


@dataclass(frozen=True)
class SqliteWriteBenchmarkResult:
    stream_name: str
    concurrency: int
    total_ops: int
    successful_ops: int
    failed_ops: int
    lock_contention_errors: int
    client_write_latencies_ms: tuple[float, ...]
    storage_delta: VirtualApiStorageDelta | None
    cleaned_up_objects: int
    leftover_objects: int


@dataclass(frozen=True)
class ControlPlaneRequestBreakdown:
    namespace: str
    pod: str
    container: str
    cpu_millicores: float
    memory_mib: float


@dataclass(frozen=True)
class ControlPlaneSizeMetrics:
    size_class: str
    sample_count: int
    cpu_p99_millicores: float
    memory_p99_mib: float
    sqlite_write_p50_ms: float
    sqlite_write_p95_ms: float
    sqlite_write_p99_ms: float
    etcd_storage_write_p50_ms: float | None = None
    etcd_storage_write_p95_ms: float | None = None
    etcd_storage_write_p99_ms: float | None = None
    etcd_storage_write_mean_ms: float | None = None
    storage_db_size_bytes: float | None = None
    sqlite_write_concurrency: int = 1
    sqlite_lock_contention_errors: int = 0


@dataclass(frozen=True)
class StepMeasurement:
    active_streams: int
    delivery_memory_ratio: float
    delivery_sync_lag_p95_seconds: float
    host_apiserver_watch_latency_p99_seconds: float
    control_plane_cpu_share: float
    control_plane_memory_share: float
    host_node_pod_ip_utilization_max: float
    host_pod_ip_exhaustion_failures_5m: float
    own_node_pools_count: int
    own_node_pools_underutilized_share: float
    wake_convergence_p95_seconds: float
    control_plane_by_size: tuple[ControlPlaneSizeMetrics, ...]
    control_plane_request_breakdown: tuple[ControlPlaneRequestBreakdown, ...] = ()


@dataclass(frozen=True)
class SizeRecommendation:
    size_class: str
    observed_cpu_p99_millicores: float
    observed_memory_p99_mib: float
    recommended_cpu_request: str
    recommended_memory_request: str
    sqlite_write_p99_ms: float


@dataclass(frozen=True)
class CeilingAnalysis:
    empirical_safe_active_streams: int | None
    first_saturation_breach_step: int | None
    first_saturation_breaches: tuple[str, ...]
    per_step_saturation_breaches: dict[int, tuple[str, ...]]
    per_step_advisory_count_crossings: dict[int, tuple[str, ...]]
    size_recommendations: tuple[SizeRecommendation, ...]
    thresholds_used: dict[str, float]


@dataclass(frozen=True)
class ScaleRunReport:
    mode: str  # "dry-run" | "live-throwaway"
    installation_name: str
    factory: str
    label_prefix: str
    delivery_namespace: str
    telemetry_namespace: str
    metrics_query_url: str
    cluster_context: str
    spec_update_ready: bool
    step_plans: tuple[StepPlan, ...]
    measurements: tuple[StepMeasurement, ...]
    analysis: CeilingAnalysis | None


def config_from_installation_file(
    installation_path: Path,
    *,
    steps: tuple[int, ...] = DEFAULT_STEPS,
    own_pool_ratio: float = DEFAULT_OWN_POOL_RATIO,
    headroom_factor: float = DEFAULT_HEADROOM_FACTOR,
    sqlite_write_ops_per_stream: int = DEFAULT_SQLITE_WRITE_OPS_PER_STREAM,
    sqlite_write_concurrency: int = DEFAULT_SQLITE_WRITE_CONCURRENCY,
    run_id: str = "u14",
) -> ScaleHarnessConfig:
    """Builds a ScaleHarnessConfig purely from a declaration installation.yaml file (W7)."""
    doc = yaml.safe_load(installation_path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("installation"), dict):
        raise ValueError(f"{installation_path} does not contain top-level `installation` mapping")
    inst = doc["installation"]

    if not steps or any(s <= 0 for s in steps) or list(steps) != sorted(set(steps)):
        raise ValueError(f"steps must be strictly increasing positive integers, got {steps!r}")
    if not (0.0 <= own_pool_ratio <= 1.0):
        raise ValueError(f"own_pool_ratio must be in [0.0, 1.0], got {own_pool_ratio!r}")
    if headroom_factor < 1.0:
        raise ValueError(f"headroom_factor must be >= 1.0, got {headroom_factor!r}")
    if sqlite_write_ops_per_stream < 1:
        raise ValueError(
            f"sqlite_write_ops_per_stream must be >= 1, got {sqlite_write_ops_per_stream!r}"
        )
    if sqlite_write_concurrency < 1:
        raise ValueError(
            f"sqlite_write_concurrency must be >= 1, got {sqlite_write_concurrency!r}"
        )
    if not re.match(r"^[a-z][a-z0-9-]{0,12}$", run_id):
        raise ValueError(f"run_id must be a short lowercase RFC 1035 prefix (<= 13 chars), got {run_id!r}")

    tel_svc = str(inst["core"]["telemetry"]["service"])
    if "/" not in tel_svc:
        raise ValueError(f"installation.core.telemetry.service must be namespace/service, got {tel_svc!r}")
    tel_ns = tel_svc.split("/", 1)[0]

    size_classes = tuple(sorted(inst["sizes"].keys()))
    if not size_classes:
        raise ValueError("installation.sizes must declare at least one size class")
    rings = sorted(int(k) for k in inst["rings"].keys())
    if not rings:
        raise ValueError("installation.rings must declare at least one ring")

    return ScaleHarnessConfig(
        installation_name=str(inst["name"]),
        factory=str(inst["factory"]),
        label_prefix=str(inst["labelPrefix"]),
        delivery_namespace=str(inst["delivery"]["namespace"]),
        delivery_pod_selector={str(k): str(v) for k, v in sorted(inst["delivery"]["podSelector"].items())},
        telemetry_namespace=tel_ns,
        metrics_query_url=str(inst["core"]["metricsQuery"]),
        entry_domain=str(inst["entry"]["domain"]),
        size_classes=size_classes,
        default_ring=rings[0],
        steps=tuple(steps),
        own_pool_ratio=own_pool_ratio,
        headroom_factor=headroom_factor,
        sqlite_write_ops_per_stream=sqlite_write_ops_per_stream,
        sqlite_write_concurrency=sqlite_write_concurrency,
        run_id=run_id,
    )


def extract_queries_and_thresholds_from_prometheus_rule(
    prom_rule_doc: dict[str, Any],
) -> tuple[dict[str, str], dict[str, float]]:
    """Derives measurement PromQL queries and thresholds directly from a rendered PrometheusRule (M8)."""
    queries: dict[str, str] = {}
    thresholds: dict[str, float] = {}
    groups = prom_rule_doc.get("spec", {}).get("groups", [])
    for grp in groups:
        for rule in grp.get("rules", []):
            alert_name = rule.get("alert")
            if alert_name not in ALERT_TO_QUERY_AND_THRESHOLD:
                continue
            q_key, t_key = ALERT_TO_QUERY_AND_THRESHOLD[alert_name]
            metric_expr, _op, thresh_val = _ALERT_EVAL.strip_top_level_threshold(rule["expr"])
            queries[q_key] = metric_expr
            thresholds[t_key] = thresh_val

    missing = sorted(set(ALERT_TO_QUERY_AND_THRESHOLD) - {
        a for a, (qk, _) in ALERT_TO_QUERY_AND_THRESHOLD.items() if qk in queries
    })
    if missing:
        raise ValueError(f"PrometheusRule is missing required W42 alert rules: {missing}")
    return queries, thresholds


def build_metric_queries(
    cfg: ScaleHarnessConfig,
    *,
    prom_rule_doc: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Returns parameterized PromQL queries for all six §10.5 metrics plus U14 CP metrics.

    When `prom_rule_doc` (rendered charts/installation/templates/alerts.yaml) is supplied,
    all §10.5 queries are derived directly from the rendered PrometheusRule (M8).
    """
    extra_cp_queries = {
        "vcluster_cp_cpu_millicores": (
            'sum by (namespace) (rate(container_cpu_usage_seconds_total{namespace=~"stream-.*",pod=~"vc-.*",container!=""}[5m])) * 1000'
        ),
        "vcluster_cp_memory_mib": (
            'sum by (namespace) (container_memory_working_set_bytes{namespace=~"stream-.*",pod=~"vc-.*",container!=""}) / (1024 * 1024)'
        ),
    }
    if prom_rule_doc is not None:
        derived, _ = extract_queries_and_thresholds_from_prometheus_rule(prom_rule_doc)
        return {**derived, **extra_cp_queries}

    del_ns = cfg.delivery_namespace
    prom_prefix = _sanitize_prom_label_prefix(cfg.label_prefix)
    del_matchers = [f'namespace="{del_ns}"']
    for k, v in sorted(cfg.delivery_pod_selector.items()):
        del_matchers.append(f'label_{_sanitize_prom_label_prefix(k)}="{v}"')
    del_pod_sel = ",".join(del_matchers)

    return {
        "delivery_memory_ratio": (
            f'(max by (namespace, pod, container) (container_memory_working_set_bytes{{namespace="{del_ns}",container!="",image!=""}} '
            f"* on(namespace, pod) group_left() max by (namespace, pod) (kube_pod_labels{{{del_pod_sel}}})) "
            f'/ on(namespace, pod, container) ((max by (namespace, pod, container) (kube_pod_container_resource_limits{{namespace="{del_ns}",resource="memory"}}) > 0) '
            f'or on(namespace, pod, container) (4294967296 * (max by (namespace, pod, container) (container_memory_working_set_bytes{{namespace="{del_ns}",container!="",image!=""}}) >= bool 0))))'
        ),
        "delivery_sync_lag_p95_seconds": (
            f'histogram_quantile(0.95, sum by (le, namespace) (rate(argocd_app_reconcile_bucket{{namespace="{del_ns}"}}[5m])))'
        ),
        "host_apiserver_watch_latency_p99_seconds": (
            "histogram_quantile(0.99, sum by (le, resource) (rate(apiserver_watch_cache_read_wait_seconds_bucket[5m])))"
        ),
        "control_plane_capacity_share": (
            '(sum by (resource) (max by (namespace, pod, container, resource) (kube_pod_container_resource_requests{namespace=~"stream-.*",resource=~"cpu|memory"}) '
            '* on(namespace, pod) group_left() max by (namespace, pod) (kube_pod_info{namespace=~"stream-.*",priority_class="workspace-control-plane"})) '
            '/ on(resource) clamp_min(sum by (resource) (max by (node, resource) (kube_node_status_allocatable{resource=~"cpu|memory"})), 1))'
        ),
        "host_node_pod_ip_utilization": (
            '(max by (node) (awscni_assigned_ip_addresses{node!=""}) '
            '/ on(node) clamp_min((max by (node) (awscni_ip_max{node!=""}) > 0), 1))'
        ),
        "host_pod_ip_exhaustion_5m": (
            'sum by (node) (increase(awscni_no_available_ip_addresses{node!=""}[5m]))'
        ),
        "own_node_pools_count": (
            f'count(max by (namespace) (kube_namespace_labels{{namespace=~"stream-.*",label_{prom_prefix}_pool="own",label_{prom_prefix}_lifecycle=~"active|draining|sleeping"}}))'
        ),
        "own_node_pools_underutilized_share": (
            "(count((max by (node) ((sum by (node, resource) (max by (namespace, pod, container, resource) "
            '(kube_pod_container_resource_requests{resource=~"cpu|memory"}) * on(namespace, pod) group_left(node) '
            'max by (namespace, pod, node) (kube_pod_info{node!=""})) / on(node, resource) '
            'clamp_min(max by (node, resource) (kube_node_status_allocatable{resource=~"cpu|memory"}), 1)) '
            f'or on(node) (0 * max by (node) (kube_node_labels{{label_{prom_prefix}_pool!="",label_karpenter_sh_nodepool=~"workspace-own-.*"}}))) < 0.50) '
            f'and on(node) max by (node) (kube_node_labels{{label_{prom_prefix}_pool!="",label_karpenter_sh_nodepool=~"workspace-own-.*"}})) '
            f'/ clamp_min(count(max by (node) (kube_node_labels{{label_{prom_prefix}_pool!="",label_karpenter_sh_nodepool=~"workspace-own-.*"}})), 1))'
        ),
        "active_streams_count": (
            f'count(max by (namespace) (kube_namespace_labels{{namespace=~"stream-.*",label_{prom_prefix}_stream!="",label_{prom_prefix}_lifecycle=~"active|draining"}}))'
        ),
        **extra_cp_queries,
    }


def build_diagnostic_metric_queries() -> dict[str, str]:
    """Returns diagnostic PromQL queries for Ceiling 3 per-pod request breakdown and virtual-API storage."""
    return {
        "control_plane_request_breakdown": (
            'max by (namespace, pod, container, resource) '
            '(kube_pod_container_resource_requests{namespace=~"stream-.*",resource=~"cpu|memory"}) '
            '* on(namespace, pod) group_left() max by (namespace, pod) '
            '(kube_pod_info{namespace=~"stream-.*",priority_class="workspace-control-plane"})'
        ),
        "control_plane_init_container_requests": (
            'max by (namespace, pod, container, resource) '
            '(kube_pod_init_container_resource_requests{namespace=~"stream-.*",resource=~"cpu|memory"}) '
            '* on(namespace, pod) group_left() max by (namespace, pod) '
            '(kube_pod_info{namespace=~"stream-.*",priority_class="workspace-control-plane"})'
        ),
        "host_allocatable_total": (
            'sum by (resource) (max by (node, resource) (kube_node_status_allocatable{resource=~"cpu|memory"}))'
        ),
        "vcluster_apiserver_storage_size_bytes": (
            'max by (namespace) (apiserver_storage_size_bytes{namespace=~"stream-.*"} '
            'or apiserver_storage_db_total_size_in_bytes{namespace=~"stream-.*"})'
        ),
        "vcluster_etcd_create_p99_seconds": (
            'histogram_quantile(0.99, sum by (le, namespace) '
            '(rate(etcd_request_duration_seconds_bucket{namespace=~"stream-.*",operation="create",resource="configmaps"}[5m])))'
        ),
    }


def collect_control_plane_request_breakdown(
    query_fn: Callable[[str], list[tuple[dict[str, str], float]]],
) -> tuple[ControlPlaneRequestBreakdown, ...]:
    """Collects per-(namespace, pod, container) Ceiling 3 regular-container requests from Prometheus/Mimir."""
    diag = build_diagnostic_metric_queries()
    rows = query_fn(diag["control_plane_request_breakdown"])
    by_key: dict[tuple[str, str, str], dict[str, float]] = {}
    for lbls, val in rows:
        key = (
            str(lbls.get("namespace", "")),
            str(lbls.get("pod", "")),
            str(lbls.get("container", "")),
        )
        res = str(lbls.get("resource", ""))
        entry = by_key.setdefault(key, {"cpu": 0.0, "memory": 0.0})
        if res == "cpu":
            entry["cpu"] = val * 1000.0
        elif res == "memory":
            entry["memory"] = val / (1024.0 * 1024.0)
    return tuple(
        ControlPlaneRequestBreakdown(
            namespace=ns,
            pod=pod,
            container=container,
            cpu_millicores=round(vals["cpu"], 2),
            memory_mib=round(vals["memory"], 2),
        )
        for (ns, pod, container), vals in sorted(by_key.items())
    )


def reconcile_control_plane_capacity_share(
    breakdown: tuple[ControlPlaneRequestBreakdown, ...] | list[ControlPlaneRequestBreakdown],
    *,
    total_allocatable_cpu_cores: float,
    total_allocatable_memory_bytes: float,
) -> dict[str, float]:
    """Reconciles exact Ceiling 3 numerator/denominator shares from regular-container breakdown entries."""
    if total_allocatable_cpu_cores <= 0 or total_allocatable_memory_bytes <= 0:
        raise ValueError("total allocatable CPU and memory must be positive")
    total_cpu_mcpu = sum(item.cpu_millicores for item in breakdown)
    total_mem_mib = sum(item.memory_mib for item in breakdown)
    cpu_share = (total_cpu_mcpu / 1000.0) / total_allocatable_cpu_cores
    mem_share = (total_mem_mib * 1024.0 * 1024.0) / total_allocatable_memory_bytes
    return {
        "total_cpu_millicores": round(total_cpu_mcpu, 2),
        "total_memory_mib": round(total_mem_mib, 2),
        "cpu_share": cpu_share,
        "memory_share": mem_share,
    }


def make_stream_name(run_id: str, index: int) -> str:
    """Produces a deterministic RFC 1035 Stream name <= 35 characters (SPEC.md §4.3)."""
    name = f"s-{run_id}-{index:03d}"
    if len(name) > 35 or not STREAM_NAME_RE.match(name):
        raise ValueError(f"generated Stream name {name!r} violates SPEC.md §4.3 RFC 1035 <= 35 char rule")
    return name


def build_scale_plan(
    cfg: ScaleHarnessConfig,
    *,
    prom_rule_doc: dict[str, Any] | None = None,
) -> tuple[StepPlan, ...]:
    """Builds the deterministic incremental Stream scaling plan across all configured steps."""
    queries = build_metric_queries(cfg, prom_rule_doc=prom_rule_doc)
    plans: list[StepPlan] = []
    created_count = 0
    own_count = 0
    size_dist: dict[str, int] = {sz: 0 for sz in cfg.size_classes}

    for target_total in cfg.steps:
        added: list[PlannedStream] = []
        while created_count < target_total:
            created_count += 1
            size = cfg.size_classes[(created_count - 1) % len(cfg.size_classes)]
            desired_own = math.floor(created_count * cfg.own_pool_ratio)
            pool = "own" if own_count < desired_own else "shared"
            if pool == "own":
                own_count += 1
            s_name = make_stream_name(cfg.run_id, created_count)
            added.append(
                PlannedStream(
                    name=s_name,
                    namespace=f"stream-{s_name}",
                    size=size,
                    pool=pool,
                    runtime="default",
                    uses_kernel=(created_count % 2 == 1),
                    ring=cfg.default_ring,
                )
            )
            size_dist[size] += 1

        plans.append(
            StepPlan(
                step_active_streams=target_total,
                streams_to_add=tuple(added),
                total_own_pools=own_count,
                size_distribution=dict(size_dist),
                promql_queries=queries,
                sqlite_probe_ops_per_stream=cfg.sqlite_write_ops_per_stream,
                sqlite_probe_concurrency=cfg.sqlite_write_concurrency,
            )
        )
    return tuple(plans)


def _round_cpu_millicores(mcpu: float) -> str:
    rounded = max(100, int(math.ceil(mcpu / 50.0) * 50))
    if rounded % 1000 == 0:
        return str(rounded // 1000)
    return f"{rounded}m"


def _round_memory_mib(mib: float) -> str:
    rounded = max(256, int(math.ceil(mib / 128.0) * 128))
    if rounded % 1024 == 0:
        return f"{rounded // 1024}Gi"
    return f"{rounded}Mi"


def evaluate_step_saturation_breaches(
    m: StepMeasurement,
    thresholds: dict[str, float] | None = None,
) -> tuple[str, ...]:
    """Checks a step against physical/operational saturation ceilings (ceilings 1-4 & 5b, non-circular M9)."""
    t = thresholds or DEFAULT_CEILING_THRESHOLDS
    breaches: list[str] = []
    if m.delivery_memory_ratio > t["delivery_memory_ratio_max"]:
        breaches.append("ceiling-1-delivery-controller:memory")
    if m.delivery_sync_lag_p95_seconds > t["delivery_sync_lag_p95_seconds_max"]:
        breaches.append("ceiling-1-delivery-controller:sync-lag")
    if m.host_apiserver_watch_latency_p99_seconds > t["host_apiserver_watch_latency_p99_seconds_max"]:
        breaches.append("ceiling-2-host-apiserver-watch-latency")
    if max(m.control_plane_cpu_share, m.control_plane_memory_share) > t["control_plane_capacity_share_max"]:
        breaches.append("ceiling-3-control-plane-capacity-share")
    if m.host_node_pod_ip_utilization_max > t["host_node_pod_ip_utilization_max"]:
        breaches.append("ceiling-4-host-node-pod-ips:utilization")
    if m.host_pod_ip_exhaustion_failures_5m > t["host_pod_ip_exhaustion_5m_max"]:
        breaches.append("ceiling-4-host-node-pod-ips:exhausted")
    if m.own_node_pools_underutilized_share > t["own_node_pools_underutilized_share_max"]:
        breaches.append("ceiling-5-own-node-pools:underutilized")
    return tuple(sorted(breaches))


def evaluate_step_advisory_count_crossings(
    m: StepMeasurement,
    thresholds: dict[str, float] | None = None,
) -> tuple[str, ...]:
    """Reports crossings of current Vorschlag count thresholds separately so U14 isn't circular (M9)."""
    t = thresholds or DEFAULT_CEILING_THRESHOLDS
    crossings: list[str] = []
    if m.own_node_pools_count > t["own_node_pools_count_max"]:
        crossings.append("ceiling-5-own-node-pools:count")
    if m.active_streams > t["active_streams_ceiling"]:
        crossings.append("ceiling-6-active-streams")
    return tuple(sorted(crossings))


def analyze_scale_measurements(
    measurements: list[StepMeasurement] | tuple[StepMeasurement, ...],
    *,
    headroom_factor: float = DEFAULT_HEADROOM_FACTOR,
    thresholds: dict[str, float] | None = None,
) -> CeilingAnalysis:
    """Computes empirical safe Stream ceiling (from real saturation only, M9) and CP sizing."""
    used_thresholds = dict(thresholds or DEFAULT_CEILING_THRESHOLDS)
    ordered = sorted(measurements, key=lambda m: m.active_streams)
    per_step_sat: dict[int, tuple[str, ...]] = {}
    per_step_adv: dict[int, tuple[str, ...]] = {}
    safe_ceiling: int | None = None
    first_breach_step: int | None = None
    first_breach_reasons: tuple[str, ...] = ()

    by_size_cpu: dict[str, list[float]] = {}
    by_size_mem: dict[str, list[float]] = {}
    by_size_sqlite: dict[str, list[float]] = {}

    for step in ordered:
        sat_breaches = evaluate_step_saturation_breaches(step, used_thresholds)
        adv_crossings = evaluate_step_advisory_count_crossings(step, used_thresholds)
        per_step_sat[step.active_streams] = sat_breaches
        per_step_adv[step.active_streams] = adv_crossings
        if first_breach_step is None:
            if sat_breaches:
                first_breach_step = step.active_streams
                first_breach_reasons = sat_breaches
            else:
                safe_ceiling = step.active_streams

        for cp in step.control_plane_by_size:
            by_size_cpu.setdefault(cp.size_class, []).append(cp.cpu_p99_millicores)
            by_size_mem.setdefault(cp.size_class, []).append(cp.memory_p99_mib)
            by_size_sqlite.setdefault(cp.size_class, []).append(cp.sqlite_write_p99_ms)

    recs: list[SizeRecommendation] = []
    for sz in sorted(by_size_cpu.keys()):
        max_cpu = max(by_size_cpu[sz])
        max_mem = max(by_size_mem[sz])
        max_sql = max(by_size_sqlite[sz])
        recs.append(
            SizeRecommendation(
                size_class=sz,
                observed_cpu_p99_millicores=round(max_cpu, 1),
                observed_memory_p99_mib=round(max_mem, 1),
                recommended_cpu_request=_round_cpu_millicores(max_cpu * headroom_factor),
                recommended_memory_request=_round_memory_mib(max_mem * headroom_factor),
                sqlite_write_p99_ms=round(max_sql, 2),
            )
        )

    return CeilingAnalysis(
        empirical_safe_active_streams=safe_ceiling,
        first_saturation_breach_step=first_breach_step,
        first_saturation_breaches=first_breach_reasons,
        per_step_saturation_breaches=per_step_sat,
        per_step_advisory_count_crossings=per_step_adv,
        size_recommendations=tuple(recs),
        thresholds_used=used_thresholds,
    )


def render_markdown_report(report: ScaleRunReport) -> str:
    """Renders a Markdown curve table template or real throwaway-host measurement report."""
    lines: list[str] = [
        f"# Scale-Ceiling Report ({report.installation_name} / {report.factory})",
        "",
    ]
    if report.mode != "live-throwaway" or not report.spec_update_ready:
        lines.extend(
            [
                "> **STATUS: DRY-RUN TEMPLATE — NO LIVE THROWAWAY-HOST MEASUREMENTS COLLECTED.**",
                "> Do NOT remove `*(Vorschlag)*` marks from `SPEC.md` until a live throwaway-host run completes.",
                "",
            ]
        )
    else:
        lines.extend(
            [
                f"- **Mode:** `{report.mode}`",
                f"- **Cluster context:** `{report.cluster_context}`",
                f"- **Metrics endpoint:** `{report.metrics_query_url}`",
                "",
            ]
        )

    lines.extend(
        [
            "## Planned / Measured Scaling Steps (`SPEC.md` §10.5 & `U14`)",
            "",
            "| Active Streams | Delivery Mem Ratio | Delivery Sync p95 (s) | Host API Watch p99 (s) | CP CPU Share | CP Mem Share | Max Node Pod IP Util | Pod IP Exhaustion (5m) | Own Pools | Own Nodes <50% | Wake p95 (s) | Saturation Breaches |",
            "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
        ]
    )

    if report.measurements:
        per_step_sat = report.analysis.per_step_saturation_breaches if report.analysis else {}
        for m in report.measurements:
            b_list = ", ".join(per_step_sat.get(m.active_streams, ())) or "none"
            exh_str = (
                f"{m.host_pod_ip_exhaustion_failures_5m:.6g}"
                if 0.0 < m.host_pod_ip_exhaustion_failures_5m < 0.01
                else f"{m.host_pod_ip_exhaustion_failures_5m:.2f}"
            )
            lines.append(
                f"| {m.active_streams} | {m.delivery_memory_ratio:.3f} | {m.delivery_sync_lag_p95_seconds:.2f} | "
                f"{m.host_apiserver_watch_latency_p99_seconds:.3f} | {m.control_plane_cpu_share:.3f} | "
                f"{m.control_plane_memory_share:.3f} | {m.host_node_pod_ip_utilization_max:.3f} | "
                f"{exh_str} | {m.own_node_pools_count} | "
                f"{m.own_node_pools_underutilized_share:.3f} | "
                f"{m.wake_convergence_p95_seconds:.2f} | {b_list} |"
            )
    else:
        for plan in report.step_plans:
            lines.append(
                f"| {plan.step_active_streams} | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | "
                f"_pending_ | _pending_ | {plan.total_own_pools} (planned) | _pending_ | _pending_ | _dry-run_ |"
            )

    lines.extend(
        [
            "",
            "## Control-Plane Sizing & SQLite Write Latency (`U14`)",
            "",
            "| Size Class | Observed CPU p99 (mCPU) | Observed Mem p99 (MiB) | SQLite Write p99 (ms) | Recommended CPU Request | Recommended Mem Request |",
            "|---|---:|---:|---:|---|---|",
        ]
    )
    if report.analysis and report.analysis.size_recommendations:
        for rec in report.analysis.size_recommendations:
            lines.append(
                f"| `{rec.size_class}` | {rec.observed_cpu_p99_millicores:.1f} | "
                f"{rec.observed_memory_p99_mib:.1f} | {rec.sqlite_write_p99_ms:.2f} | "
                f"`{rec.recommended_cpu_request}` | `{rec.recommended_memory_request}` |"
            )
    else:
        for sz in sorted(report.step_plans[-1].size_distribution.keys()) if report.step_plans else ():
            lines.append(f"| `{sz}` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ |")

    if report.measurements and any(
        cp.etcd_storage_write_p99_ms is not None or cp.storage_db_size_bytes is not None
        for m in report.measurements
        for cp in m.control_plane_by_size
    ):
        lines.extend(
            [
                "",
                "### Virtual-API Storage Metrics (`etcd_request_duration_seconds` & DB Size)",
                "",
                "| Active Streams | Size Class | Concurrency | Storage Create p50 (ms) | Storage Create p95 (ms) | Storage Create p99 (ms) | Storage Mean (ms) | DB Size (MiB) | Lock Errors |",
                "|---:|---|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for m in report.measurements:
            for cp in m.control_plane_by_size:
                if cp.etcd_storage_write_p99_ms is None and cp.storage_db_size_bytes is None:
                    continue
                p50 = f"{cp.etcd_storage_write_p50_ms:.2f}" if cp.etcd_storage_write_p50_ms is not None else "—"
                p95 = f"{cp.etcd_storage_write_p95_ms:.2f}" if cp.etcd_storage_write_p95_ms is not None else "—"
                p99 = f"{cp.etcd_storage_write_p99_ms:.2f}" if cp.etcd_storage_write_p99_ms is not None else "—"
                mean = f"{cp.etcd_storage_write_mean_ms:.2f}" if cp.etcd_storage_write_mean_ms is not None else "—"
                db_mib = (
                    f"{cp.storage_db_size_bytes / (1024.0 * 1024.0):.2f}"
                    if cp.storage_db_size_bytes is not None
                    else "—"
                )
                lines.append(
                    f"| {m.active_streams} | `{cp.size_class}` | {cp.sqlite_write_concurrency} | "
                    f"{p50} | {p95} | {p99} | {mean} | {db_mib} | {cp.sqlite_lock_contention_errors} |"
                )

    if report.analysis:
        lines.extend(
            [
                "",
                "## Empirical Ceiling Summary",
                "",
                f"- **Safe active-Stream ceiling (highest step without saturation breach):** `{report.analysis.empirical_safe_active_streams}`",
                f"- **First saturation breach step:** `{report.analysis.first_saturation_breach_step}`",
                f"- **First saturation breach(es):** `{', '.join(report.analysis.first_saturation_breaches) or 'none'}`",
            ]
        )

    return "\n".join(lines) + "\n"


def _normalize_url(url: str) -> str:
    return url.strip().rstrip("/").lower()


def enforce_throwaway_host_guard(
    *,
    live: bool,
    confirm_throwaway_host: bool,
    throwaway_context: str | None,
    throwaway_metrics_url: str | None,
    installation_metrics_url: str,
) -> None:
    """Fail-closed positive guard preventing live execution outside a confirmed throwaway host (H6)."""
    if not live:
        return
    if not confirm_throwaway_host:
        raise ThrowawayHostGuardError(
            "refusing --live scale run without explicit --confirm-throwaway-host flag (AGENTS.md cloud gate)"
        )
    if not throwaway_context or not throwaway_context.strip():
        raise ThrowawayHostGuardError(
            "refusing --live scale run without explicit --throwaway-context kubeconfig context name"
        )
    lowered = throwaway_context.strip().lower()
    if THROWAWAY_SEGMENT_RE.search(lowered) is None:
        raise ThrowawayHostGuardError(
            f"refusing --live scale run: context {throwaway_context!r} must positively carry a 'throwaway' segment"
        )
    for forbidden in FORBIDDEN_LIVE_SUBSTRINGS:
        if forbidden in lowered:
            raise ThrowawayHostGuardError(
                f"refusing --live scale run against non-throwaway context {throwaway_context!r} (matched {forbidden!r})"
            )
    if not throwaway_metrics_url or not throwaway_metrics_url.strip():
        raise ThrowawayHostGuardError(
            "refusing --live scale run without explicit --throwaway-metrics-url distinct from installation.core.metricsQuery"
        )
    if not throwaway_metrics_url.startswith(("http://", "https://")):
        raise ThrowawayHostGuardError(
            f"--throwaway-metrics-url must be an http:// or https:// URL, got {throwaway_metrics_url!r}"
        )
    if _normalize_url(throwaway_metrics_url) == _normalize_url(installation_metrics_url):
        raise ThrowawayHostGuardError(
            "refusing --live scale run: --throwaway-metrics-url must not equal installation.core.metricsQuery"
        )


def verify_cluster_throwaway_marker(throwaway_context: str) -> None:
    """Checks positive cluster-side marker ConfigMap workspace-ci/workspace-throwaway-host-marker (H6)."""
    proc = subprocess.run(
        [
            "kubectl",
            "--context",
            throwaway_context,
            "-n",
            THROWAWAY_MARKER_NAMESPACE,
            "get",
            "configmap",
            THROWAWAY_MARKER_CONFIGMAP,
            "-o",
            "jsonpath={.data.throwaway}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or proc.stdout.strip().lower() != "true":
        raise ThrowawayHostGuardError(
            f"refusing --live scale run: cluster context {throwaway_context!r} lacks positive marker "
            f"ConfigMap {THROWAWAY_MARKER_NAMESPACE}/{THROWAWAY_MARKER_CONFIGMAP} with data.throwaway=true"
        )


def parse_prometheus_vector(payload: dict[str, Any]) -> list[tuple[dict[str, str], float]]:
    """Extracts `(metric_labels, float_value)` pairs from a Prometheus instant-query response (fail-closed on NaN)."""
    if payload.get("status") != "success":
        raise RuntimeError(f"Prometheus query failed: {payload}")
    results = payload.get("data", {}).get("result", [])
    out: list[tuple[dict[str, str], float]] = []
    for item in results:
        if not isinstance(item, dict) or "value" not in item:
            continue
        raw_val = float(item["value"][1])
        if math.isnan(raw_val) or math.isinf(raw_val):
            raise MissingMetricError(f"non-finite Prometheus sample returned: {item!r}")
        labels = {str(k): str(v) for k, v in (item.get("metric") or {}).items()}
        out.append((labels, raw_val))
    return out


def query_prometheus_vector(
    metrics_query_url: str,
    promql: str,
    *,
    timeout_sec: float = 15.0,
) -> list[tuple[dict[str, str], float]]:
    """Executes an instant PromQL query against a confirmed throwaway Prometheus endpoint."""
    qs = urllib.parse.urlencode({"query": promql})
    sep = "&" if "?" in metrics_query_url else "?"
    url = f"{metrics_query_url}{sep}{qs}"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:  # noqa: S310 - validated http/https URL
        payload = json.loads(resp.read().decode("utf-8"))
    return parse_prometheus_vector(payload)


_PROM_METRIC_LINE_RE = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|[+-]?Inf|NaN)(?:\s+\S+)?$"
)
_PROM_LABEL_PAIR_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')


def _parse_prom_text_line(line: str) -> tuple[str, dict[str, str], float] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    m = _PROM_METRIC_LINE_RE.match(stripped)
    if m is None:
        return None
    name, raw_labels, raw_val = m.group(1), m.group(2), m.group(3)
    try:
        val = float(raw_val)
    except ValueError:
        return None
    if math.isnan(val):
        return None
    labels: dict[str, str] = {}
    if raw_labels:
        for lm in _PROM_LABEL_PAIR_RE.finditer(raw_labels):
            lval = (
                lm.group(2)
                .replace(r"\\", "\\")
                .replace(r"\"", '"')
                .replace(r"\n", "\n")
            )
            labels[lm.group(1)] = lval
    return name, labels, val


def compute_histogram_quantile_from_buckets(
    bucket_counts: dict[str, float],
    phi: float,
) -> float | None:
    """Computes Prometheus-compatible linear-interpolated quantile (seconds) from cumulative buckets."""
    if not bucket_counts or not (0.0 <= phi <= 1.0):
        return None
    parsed: list[tuple[float, float]] = []
    for le_raw, cnt in bucket_counts.items():
        if math.isnan(cnt):
            continue
        le_val = math.inf if le_raw == "+Inf" else float(le_raw)
        parsed.append((le_val, max(0.0, float(cnt))))
    if not parsed:
        return None
    parsed.sort(key=lambda item: item[0])
    if not math.isinf(parsed[-1][0]):
        return None
    # Enforce cumulative monotonicity against minor scrape rounding.
    mono: list[tuple[float, float]] = []
    running = 0.0
    for le_val, cnt in parsed:
        running = max(running, cnt)
        mono.append((le_val, running))
    total = mono[-1][1]
    if total <= 0.0:
        return None
    finite = [(le, cnt) for le, cnt in mono if not math.isinf(le)]
    if not finite:
        return None
    rank = phi * total
    prev_le = 0.0
    prev_cnt = 0.0
    for le_bound, cnt in finite:
        if cnt >= rank:
            bucket_delta = cnt - prev_cnt
            if bucket_delta <= 0.0:
                return le_bound
            return prev_le + (le_bound - prev_le) * ((rank - prev_cnt) / bucket_delta)
        prev_le = le_bound
        prev_cnt = cnt
    return finite[-1][0]


def _matches_storage_resource(labels: dict[str, str], resource: str | None) -> bool:
    if resource is None:
        return True
    if labels.get("resource") == resource:
        return True
    raw_type = labels.get("type", "").lower()
    if not raw_type:
        return False
    singular = resource[:-1] if resource.endswith("s") else resource
    return resource.lower() in raw_type or singular.lower() in raw_type


def parse_virtual_apiserver_storage_metrics(
    metrics_text: str,
    *,
    operation: str = "create",
    resource: str | None = "configmaps",
) -> VirtualApiStorageSnapshot:
    """Parses virtual kube-apiserver /metrics for DB size, etcd/SQLite request latency, and errors."""
    db_size_new: float | None = None
    db_size_legacy: float | None = None
    buckets: dict[str, float] = {}
    sum_sec = 0.0
    count_ops = 0.0
    err_total = 0.0

    error_metric_names = {
        "etcd_request_errors_total",
        "apiserver_storage_data_key_generation_failures_total",
        "kine_sql_errors_total",
        "sqlite_busy_total",
        "sqlite_lock_errors_total",
    }

    for line in metrics_text.splitlines():
        parsed = _parse_prom_text_line(line)
        if parsed is None:
            continue
        name, labels, val = parsed
        if name == "apiserver_storage_size_bytes" and math.isfinite(val):
            db_size_new = val if db_size_new is None else max(db_size_new, val)
        elif name == "apiserver_storage_db_total_size_in_bytes" and math.isfinite(val):
            db_size_legacy = val if db_size_legacy is None else max(db_size_legacy, val)
        elif name == "etcd_request_duration_seconds_bucket":
            if labels.get("operation") == operation and _matches_storage_resource(labels, resource):
                le = labels.get("le")
                if le is not None:
                    buckets[le] = buckets.get(le, 0.0) + val
        elif name == "etcd_request_duration_seconds_sum":
            if labels.get("operation") == operation and _matches_storage_resource(labels, resource):
                sum_sec += val
        elif name == "etcd_request_duration_seconds_count":
            if labels.get("operation") == operation and _matches_storage_resource(labels, resource):
                count_ops += val
        elif name in error_metric_names and math.isfinite(val):
            err_total += val

    db_size = db_size_new if db_size_new is not None else db_size_legacy
    return VirtualApiStorageSnapshot(
        db_size_bytes=db_size,
        etcd_create_buckets=buckets,
        etcd_create_sum_seconds=sum_sec,
        etcd_create_count=count_ops,
        etcd_error_count=err_total,
    )


def compute_virtual_apiserver_storage_delta(
    before: VirtualApiStorageSnapshot,
    after: VirtualApiStorageSnapshot,
) -> VirtualApiStorageDelta:
    """Computes exact in-pod virtual-API storage latency delta across a benchmark burst."""
    reset = after.etcd_create_count < before.etcd_create_count
    count_delta_f = after.etcd_create_count if reset else (after.etcd_create_count - before.etcd_create_count)
    sum_delta = after.etcd_create_sum_seconds if reset else max(0.0, after.etcd_create_sum_seconds - before.etcd_create_sum_seconds)
    err_delta = after.etcd_error_count if after.etcd_error_count < before.etcd_error_count else (after.etcd_error_count - before.etcd_error_count)

    bucket_deltas: dict[str, float] = {}
    for le, after_cnt in after.etcd_create_buckets.items():
        prev_cnt = 0.0 if reset else before.etcd_create_buckets.get(le, 0.0)
        bucket_deltas[le] = max(0.0, after_cnt - prev_cnt)

    count_delta = int(round(count_delta_f))
    mean_ms = round((sum_delta / count_delta_f) * 1000.0, 3) if count_delta_f > 0.0 else None
    p50_s = compute_histogram_quantile_from_buckets(bucket_deltas, 0.50) if count_delta > 0 else None
    p95_s = compute_histogram_quantile_from_buckets(bucket_deltas, 0.95) if count_delta > 0 else None
    p99_s = compute_histogram_quantile_from_buckets(bucket_deltas, 0.99) if count_delta > 0 else None

    return VirtualApiStorageDelta(
        db_size_bytes_before=before.db_size_bytes,
        db_size_bytes_after=after.db_size_bytes,
        etcd_create_count_delta=count_delta,
        etcd_create_mean_ms=mean_ms,
        etcd_create_p50_ms=round(p50_s * 1000.0, 3) if p50_s is not None else None,
        etcd_create_p95_ms=round(p95_s * 1000.0, 3) if p95_s is not None else None,
        etcd_create_p99_ms=round(p99_s * 1000.0, 3) if p99_s is not None else None,
        etcd_error_delta=round(err_delta, 3),
    )


@contextlib.contextmanager
def _build_kubeconfig_ssl_client(
    kubeconfig_bytes: bytes,
    *,
    server_override: str | None = None,
) -> Iterator[tuple[str, ssl.SSLContext, dict[str, str]]]:
    """Extracts HTTPS server URL, verified TLS client context, and auth headers from a kubeconfig."""
    kc = yaml.safe_load(kubeconfig_bytes.decode("utf-8"))
    if not isinstance(kc, dict):
        raise ValueError("exported kubeconfig must be a YAML mapping")

    clusters = {c["name"]: c["cluster"] for c in (kc.get("clusters") or []) if isinstance(c, dict) and "cluster" in c}
    users = {u["name"]: u["user"] for u in (kc.get("users") or []) if isinstance(u, dict) and "user" in u}
    contexts = {c["name"]: c["context"] for c in (kc.get("contexts") or []) if isinstance(c, dict) and "context" in c}

    curr_name = kc.get("current-context")
    ctx_obj = contexts.get(curr_name) if curr_name in contexts else (next(iter(contexts.values())) if contexts else {})
    cluster_obj = clusters.get(ctx_obj.get("cluster")) if ctx_obj else (next(iter(clusters.values())) if clusters else None)
    user_obj = users.get(ctx_obj.get("user")) if ctx_obj else (next(iter(users.values())) if users else None)
    if not isinstance(cluster_obj, dict) or not isinstance(user_obj, dict):
        raise ValueError("kubeconfig is missing cluster or user credentials")

    base_url = (server_override or str(cluster_obj.get("server", ""))).strip().rstrip("/")
    if not base_url.startswith(("http://", "https://")):
        raise ValueError(f"kubeconfig server must be http:// or https://, got {base_url!r}")

    headers: dict[str, str] = {"Accept": "application/json"}
    if user_obj.get("token"):
        headers["Authorization"] = f"Bearer {user_obj['token']}"

    with tempfile.TemporaryDirectory(prefix="ws-u14-tls-") as tls_dir:
        tls_root = Path(tls_dir)
        ssl_ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        if cluster_obj.get("certificate-authority-data"):
            ca_path = tls_root / "ca.crt"
            ca_path.write_bytes(base64.b64decode(cluster_obj["certificate-authority-data"]))
            ssl_ctx.load_verify_locations(cafile=str(ca_path))
        elif cluster_obj.get("certificate-authority"):
            ssl_ctx.load_verify_locations(cafile=str(cluster_obj["certificate-authority"]))

        if server_override:
            parsed_ov = urllib.parse.urlparse(base_url)
            if parsed_ov.hostname in {"127.0.0.1", "localhost", "::1"}:
                ssl_ctx.check_hostname = False

        if user_obj.get("client-certificate-data") and user_obj.get("client-key-data"):
            cert_path = tls_root / "client.crt"
            key_path = tls_root / "client.key"
            cert_path.write_bytes(base64.b64decode(user_obj["client-certificate-data"]))
            key_path.write_bytes(base64.b64decode(user_obj["client-key-data"]))
            ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        elif user_obj.get("client-certificate") and user_obj.get("client-key"):
            ssl_ctx.load_cert_chain(
                certfile=str(user_obj["client-certificate"]),
                keyfile=str(user_obj["client-key"]),
            )

        yield base_url, ssl_ctx, headers


def _kube_http_request(
    base_url: str,
    ssl_ctx: ssl.SSLContext,
    headers: dict[str, str],
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    content_type: str | None = None,
    timeout_sec: float = 15.0,
) -> tuple[int, str]:
    req_headers = dict(headers)
    if content_type is not None:
        req_headers["Content-Type"] = content_type
    if path == "/metrics":
        req_headers["Accept"] = "text/plain; version=0.0.4; charset=utf-8, */*"
    req = urllib.request.Request(f"{base_url}{path}", data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ssl_ctx, timeout=timeout_sec) as resp:  # noqa: S310
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace") if exc.fp is not None else str(exc)
        return int(exc.code), err_body


def scrape_virtual_apiserver_metrics(
    kubeconfig_bytes: bytes,
    *,
    server_override: str | None = None,
    timeout_sec: float = 15.0,
) -> str:
    """Directly scrapes `/metrics` from a Stream's virtual kube-apiserver using its exported kubeconfig."""
    with _build_kubeconfig_ssl_client(kubeconfig_bytes, server_override=server_override) as (base_url, ssl_ctx, headers):
        status, body = _kube_http_request(
            base_url, ssl_ctx, headers, "GET", "/metrics", timeout_sec=timeout_sec
        )
    if status != 200:
        raise RuntimeError(f"failed to scrape virtual kube-apiserver /metrics (HTTP {status}): {body[:300]}")
    return body


def _is_lock_contention_error(status: int, body: str) -> bool:
    if status in {409, 429, 503}:
        return True
    lowered = body.lower()
    return any(tok in lowered for tok in SQLITE_LOCK_ERROR_TOKENS)


def run_concurrent_sqlite_write_probe(
    stream: PlannedStream,
    *,
    kubeconfig_bytes: bytes | None = None,
    ops: int = DEFAULT_SQLITE_WRITE_OPS_PER_STREAM,
    concurrency: int = DEFAULT_SQLITE_WRITE_CONCURRENCY,
    probe_namespace: str = "default",
    create_ephemeral_namespace: bool = False,
    run_tag: str | None = None,
    server_override: str | None = None,
    scrape_metrics: bool = True,
    timeout_sec: float = 15.0,
    request_fn: Callable[[str, str, bytes | None], tuple[int, str]] | None = None,
) -> SqliteWriteBenchmarkResult:
    """Runs a bounded concurrent virtual-API ConfigMap write benchmark with /metrics diff and guaranteed cleanup.

    Measures both direct concurrent HTTPS write latencies (eliminating serial `kubectl` subprocess
    overhead) and bare in-pod virtual-apiserver storage latency via `/metrics` deltas
    (`etcd_request_duration_seconds` + `apiserver_storage_size_bytes` / `apiserver_storage_db_total_size_in_bytes`).
    Every created probe object (and ephemeral probe namespace if requested) is unconditionally
    deleted in `finally`, followed by a zero-leftover verification list.
    """
    if ops < 1:
        raise ValueError(f"ops must be >= 1, got {ops!r}")
    if concurrency < 1:
        raise ValueError(f"concurrency must be >= 1, got {concurrency!r}")
    if request_fn is None and kubeconfig_bytes is None:
        raise ValueError("either kubeconfig_bytes or request_fn must be supplied")

    effective_tag = run_tag or f"{int(time.time()) % 1000000:06d}"
    label_key = f"{SQLITE_PROBE_PREFIX}-run"
    workers = min(concurrency, ops)

    @contextlib.contextmanager
    def _client_scope() -> Iterator[Callable[[str, str, bytes | None], tuple[int, str]]]:
        if request_fn is not None:
            yield request_fn
            return
        assert kubeconfig_bytes is not None
        with _build_kubeconfig_ssl_client(kubeconfig_bytes, server_override=server_override) as (
            base_url,
            ssl_ctx,
            headers,
        ):
            def _do_req(method: str, path: str, body: bytes | None) -> tuple[int, str]:
                ct = "application/json" if body is not None else None
                return _kube_http_request(
                    base_url,
                    ssl_ctx,
                    headers,
                    method,
                    path,
                    body=body,
                    content_type=ct,
                    timeout_sec=timeout_sec,
                )

            yield _do_req

    with _client_scope() as do_req:
        created_names: list[str] = []
        created_lock = threading.Lock()
        latencies_ms: list[float] = []
        failed_ops = 0
        lock_errors = 0
        ns_created = False
        before_snap: VirtualApiStorageSnapshot | None = None
        after_snap: VirtualApiStorageSnapshot | None = None
        cleaned_up = 0
        leftover = 0

        try:
            if create_ephemeral_namespace:
                ns_body = json.dumps(
                    {
                        "apiVersion": "v1",
                        "kind": "Namespace",
                        "metadata": {
                            "name": probe_namespace,
                            "labels": {
                                SQLITE_PROBE_PREFIX: "true",
                                label_key: effective_tag,
                            },
                        },
                    }
                ).encode("utf-8")
                ns_status, ns_resp = do_req("POST", "/api/v1/namespaces", ns_body)
                if ns_status not in {200, 201, 409}:
                    raise RuntimeError(
                        f"failed to create ephemeral probe namespace {probe_namespace!r} "
                        f"(HTTP {ns_status}): {ns_resp[:300]}"
                    )
                ns_created = ns_status in {200, 201}

            if scrape_metrics:
                m_status, m_body = do_req("GET", "/metrics", None)
                if m_status == 200:
                    before_snap = parse_virtual_apiserver_storage_metrics(
                        m_body, operation="create", resource="configmaps"
                    )

            barrier = threading.Barrier(workers)

            def _write_one(idx: int) -> tuple[bool, bool, float | None, str]:
                cm_name = f"{SQLITE_PROBE_PREFIX}-{effective_tag}-{idx:04d}"
                payload = json.dumps(
                    {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {
                            "name": cm_name,
                            "namespace": probe_namespace,
                            "labels": {
                                SQLITE_PROBE_PREFIX: "true",
                                label_key: effective_tag,
                            },
                        },
                        "data": {
                            "seq": str(idx),
                            "stream": stream.name,
                            "payload": "x" * 256,
                        },
                    }
                ).encode("utf-8")
                if idx < workers:
                    try:
                        barrier.wait(timeout=min(timeout_sec, 10.0))
                    except threading.BrokenBarrierError:
                        pass
                t0 = time.monotonic()
                status, resp_body = do_req(
                    "POST", f"/api/v1/namespaces/{probe_namespace}/configmaps", payload
                )
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                if status in {200, 201}:
                    with created_lock:
                        created_names.append(cm_name)
                    return True, False, elapsed_ms, ""
                is_lock = _is_lock_contention_error(status, resp_body)
                return False, is_lock, None, f"HTTP {status}: {resp_body[:200]}"

            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(_write_one, idx) for idx in range(ops)]
                last_err = ""
                for fut in concurrent.futures.as_completed(futures):
                    ok, is_lock, lat_ms, err_msg = fut.result()
                    if ok and lat_ms is not None:
                        latencies_ms.append(lat_ms)
                    else:
                        failed_ops += 1
                        if is_lock:
                            lock_errors += 1
                        if err_msg:
                            last_err = err_msg

            if scrape_metrics:
                m_status, m_body = do_req("GET", "/metrics", None)
                if m_status == 200:
                    after_snap = parse_virtual_apiserver_storage_metrics(
                        m_body, operation="create", resource="configmaps"
                    )
        finally:
            def _delete_cm(cm_name: str) -> bool:
                d_status, _ = do_req(
                    "DELETE",
                    f"/api/v1/namespaces/{probe_namespace}/configmaps/{cm_name}",
                    None,
                )
                return d_status in {200, 202, 404}

            if created_names:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(created_names))) as del_pool:
                    for deleted in del_pool.map(_delete_cm, list(created_names)):
                        if deleted:
                            cleaned_up += 1

            # Verify zero leftover probe ConfigMaps by label selector; retry delete once if needed.
            selector = urllib.parse.urlencode({"labelSelector": f"{label_key}={effective_tag}"})
            l_status, l_body = do_req(
                "GET", f"/api/v1/namespaces/{probe_namespace}/configmaps?{selector}", None
            )
            if l_status == 200:
                try:
                    items = json.loads(l_body).get("items") or []
                except json.JSONDecodeError:
                    items = []
                if items:
                    for item in items:
                        rem_name = (item.get("metadata") or {}).get("name")
                        if rem_name:
                            _delete_cm(str(rem_name))
                    l_status2, l_body2 = do_req(
                        "GET", f"/api/v1/namespaces/{probe_namespace}/configmaps?{selector}", None
                    )
                    if l_status2 == 200:
                        try:
                            leftover = len(json.loads(l_body2).get("items") or [])
                        except json.JSONDecodeError:
                            leftover = len(items)
                    else:
                        leftover = len(items)
                else:
                    leftover = 0

            if ns_created:
                do_req("DELETE", f"/api/v1/namespaces/{probe_namespace}", None)

        if not latencies_ms:
            raise RuntimeError(
                f"concurrent SQLite write probe failed for {stream.name}: "
                f"0/{ops} writes succeeded (last_error={last_err!r})"
            )

        storage_delta = (
            compute_virtual_apiserver_storage_delta(before_snap, after_snap)
            if before_snap is not None and after_snap is not None
            else None
        )
        return SqliteWriteBenchmarkResult(
            stream_name=stream.name,
            concurrency=workers,
            total_ops=ops,
            successful_ops=len(latencies_ms),
            failed_ops=failed_ops,
            lock_contention_errors=lock_errors,
            client_write_latencies_ms=tuple(round(v, 3) for v in latencies_ms),
            storage_delta=storage_delta,
            cleaned_up_objects=cleaned_up,
            leftover_objects=leftover,
        )


def collect_step_measurement_from_prometheus(
    plan: StepPlan,
    active_streams: list[PlannedStream],
    *,
    query_fn: Callable[[str], list[tuple[dict[str, str], float]]],
    sqlite_latencies_ms_by_stream: dict[str, list[float]],
    wake_convergence_seconds: list[float],
    sqlite_benchmarks_by_stream: dict[str, SqliteWriteBenchmarkResult] | None = None,
    control_plane_request_breakdown: tuple[ControlPlaneRequestBreakdown, ...] = (),
) -> StepMeasurement:
    """Collects all six §10.5 metrics and per-size CP metrics; fails closed on missing data (H5)."""
    q = plan.promql_queries
    if not wake_convergence_seconds:
        raise MissingMetricError("wake_convergence_seconds must be non-empty for a live step measurement")

    def _require_max(name: str, promql: str) -> float:
        vals = [v for _, v in query_fn(promql)]
        if not vals:
            raise MissingMetricError(f"required metric {name!r} returned empty Prometheus vector")
        if any(math.isnan(v) or math.isinf(v) for v in vals):
            raise MissingMetricError(f"required metric {name!r} returned non-finite value")
        return max(vals)

    delivery_mem = _require_max("delivery_memory_ratio", q["delivery_memory_ratio"])
    delivery_lag = _require_max("delivery_sync_lag_p95_seconds", q["delivery_sync_lag_p95_seconds"])
    api_watch = _require_max("host_apiserver_watch_latency_p99_seconds", q["host_apiserver_watch_latency_p99_seconds"])

    cp_shares = query_fn(q["control_plane_capacity_share"])
    cpu_shares = [v for lbls, v in cp_shares if lbls.get("resource") == "cpu"]
    mem_shares = [v for lbls, v in cp_shares if lbls.get("resource") == "memory"]
    if not cpu_shares or not mem_shares:
        raise MissingMetricError("control_plane_capacity_share must report both resource='cpu' and resource='memory'")
    cp_cpu_share = max(cpu_shares)
    cp_mem_share = max(mem_shares)

    node_pod_ip_util = _require_max("host_node_pod_ip_utilization", q["host_node_pod_ip_utilization"])
    pod_ip_exhaustion_5m = _require_max("host_pod_ip_exhaustion_5m", q["host_pod_ip_exhaustion_5m"])
    observed_active = int(round(_require_max("active_streams_count", q["active_streams_count"])))
    if observed_active <= 0:
        raise MissingMetricError(f"observed active_streams_count must be > 0, got {observed_active}")

    if plan.total_own_pools > 0:
        own_pools = int(round(_require_max("own_node_pools_count", q["own_node_pools_count"])))
        own_underutil_vals = [v for _, v in query_fn(q["own_node_pools_underutilized_share"])]
        own_underutil = max(own_underutil_vals) if own_underutil_vals else 0.0
    else:
        own_pool_vals = [v for _, v in query_fn(q["own_node_pools_count"])]
        own_pools = int(round(max(own_pool_vals))) if own_pool_vals else 0
        own_underutil = 0.0

    cpu_by_ns = {lbls.get("namespace", ""): v for lbls, v in query_fn(q["vcluster_cp_cpu_millicores"])}
    mem_by_ns = {lbls.get("namespace", ""): v for lbls, v in query_fn(q["vcluster_cp_memory_mib"])}

    streams_by_size: dict[str, list[PlannedStream]] = {}
    for st in active_streams:
        streams_by_size.setdefault(st.size, []).append(st)

    cp_by_size: list[ControlPlaneSizeMetrics] = []
    for size_class in sorted(streams_by_size.keys()):
        st_list = streams_by_size[size_class]
        cpus = [cpu_by_ns[st.namespace] for st in st_list if st.namespace in cpu_by_ns]
        mems = [mem_by_ns[st.namespace] for st in st_list if st.namespace in mem_by_ns]
        sql_lat: list[float] = []
        storage_p50s: list[float] = []
        storage_p95s: list[float] = []
        storage_p99s: list[float] = []
        storage_means: list[float] = []
        db_sizes: list[float] = []
        max_concurrency = 1
        total_lock_errors = 0

        for st in st_list:
            sql_lat.extend(sqlite_latencies_ms_by_stream.get(st.name, ()))
            if sqlite_benchmarks_by_stream and st.name in sqlite_benchmarks_by_stream:
                bench = sqlite_benchmarks_by_stream[st.name]
                max_concurrency = max(max_concurrency, bench.concurrency)
                total_lock_errors += bench.lock_contention_errors
                if bench.storage_delta is not None:
                    sd = bench.storage_delta
                    if sd.etcd_create_p50_ms is not None:
                        storage_p50s.append(sd.etcd_create_p50_ms)
                    if sd.etcd_create_p95_ms is not None:
                        storage_p95s.append(sd.etcd_create_p95_ms)
                    if sd.etcd_create_p99_ms is not None:
                        storage_p99s.append(sd.etcd_create_p99_ms)
                    if sd.etcd_create_mean_ms is not None:
                        storage_means.append(sd.etcd_create_mean_ms)
                    if sd.db_size_bytes_after is not None:
                        db_sizes.append(sd.db_size_bytes_after)

        if len(cpus) != len(st_list) or len(mems) != len(st_list):
            raise MissingMetricError(
                f"incomplete control-plane CPU/memory samples for size class {size_class!r}: "
                f"expected {len(st_list)}, got cpu={len(cpus)}, mem={len(mems)}"
            )
        if not sql_lat:
            raise MissingMetricError(f"missing SQLite write latency samples for size class {size_class!r}")
        cp_by_size.append(
            ControlPlaneSizeMetrics(
                size_class=size_class,
                sample_count=len(st_list),
                cpu_p99_millicores=round(compute_percentile(cpus, 99.0), 2),
                memory_p99_mib=round(compute_percentile(mems, 99.0), 2),
                sqlite_write_p50_ms=round(compute_percentile(sql_lat, 50.0), 2),
                sqlite_write_p95_ms=round(compute_percentile(sql_lat, 95.0), 2),
                sqlite_write_p99_ms=round(compute_percentile(sql_lat, 99.0), 2),
                etcd_storage_write_p50_ms=round(max(storage_p50s), 3) if storage_p50s else None,
                etcd_storage_write_p95_ms=round(max(storage_p95s), 3) if storage_p95s else None,
                etcd_storage_write_p99_ms=round(max(storage_p99s), 3) if storage_p99s else None,
                etcd_storage_write_mean_ms=round(max(storage_means), 3) if storage_means else None,
                storage_db_size_bytes=round(max(db_sizes), 1) if db_sizes else None,
                sqlite_write_concurrency=max_concurrency,
                sqlite_lock_contention_errors=total_lock_errors,
            )
        )

    return StepMeasurement(
        active_streams=observed_active,
        delivery_memory_ratio=round(delivery_mem, 4),
        delivery_sync_lag_p95_seconds=round(delivery_lag, 3),
        host_apiserver_watch_latency_p99_seconds=round(api_watch, 4),
        control_plane_cpu_share=round(cp_cpu_share, 4),
        control_plane_memory_share=round(cp_mem_share, 4),
        host_node_pod_ip_utilization_max=round(node_pod_ip_util, 4),
        host_pod_ip_exhaustion_failures_5m=float(pod_ip_exhaustion_5m),
        own_node_pools_count=own_pools,
        own_node_pools_underutilized_share=round(own_underutil, 4),
        wake_convergence_p95_seconds=round(compute_percentile(wake_convergence_seconds, 95.0), 3),
        control_plane_by_size=tuple(cp_by_size),
        control_plane_request_breakdown=tuple(control_plane_request_breakdown),
    )


def run_dry_run(
    cfg: ScaleHarnessConfig,
    *,
    prom_rule_doc: dict[str, Any] | None = None,
) -> ScaleRunReport:
    """Executes offline dry-run planning with zero cluster/cloud side effects."""
    plans = build_scale_plan(cfg, prom_rule_doc=prom_rule_doc)
    return ScaleRunReport(
        mode="dry-run",
        installation_name=cfg.installation_name,
        factory=cfg.factory,
        label_prefix=cfg.label_prefix,
        delivery_namespace=cfg.delivery_namespace,
        telemetry_namespace=cfg.telemetry_namespace,
        metrics_query_url=cfg.metrics_query_url,
        cluster_context="uncollected (dry-run)",
        spec_update_ready=False,
        step_plans=plans,
        measurements=(),
        analysis=None,
    )


def _fetch_stream_kubeconfig(context: str, stream: PlannedStream) -> bytes:
    sec_proc = subprocess.run(
        [
            "kubectl",
            "--context",
            context,
            "-n",
            stream.namespace,
            "get",
            "secret",
            f"vc-{stream.name}-access",
            "-o",
            "jsonpath={.data.config}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if sec_proc.returncode != 0 or not sec_proc.stdout.strip():
        raise RuntimeError(
            f"failed to fetch exported kubeconfig Secret vc-{stream.name}-access: {sec_proc.stderr.strip()}"
        )
    return base64.b64decode(sec_proc.stdout.strip())


def _default_sqlite_write_probe(
    context: str,
    stream: PlannedStream,
    ops: int,
    *,
    concurrency: int = DEFAULT_SQLITE_WRITE_CONCURRENCY,
    server_override: str | None = None,
    probe_namespace: str = "default",
    create_ephemeral_namespace: bool = False,
) -> SqliteWriteBenchmarkResult:
    """Measures concurrent virtual-API write/lock latency and in-pod /metrics storage deltas (U6, U14)."""
    kubeconfig_bytes = _fetch_stream_kubeconfig(context, stream)
    return run_concurrent_sqlite_write_probe(
        stream,
        kubeconfig_bytes=kubeconfig_bytes,
        ops=ops,
        concurrency=concurrency,
        probe_namespace=probe_namespace,
        create_ephemeral_namespace=create_ephemeral_namespace,
        server_override=server_override,
    )


def run_live_throwaway(
    cfg: ScaleHarnessConfig,
    *,
    confirm_throwaway_host: bool,
    throwaway_context: str | None,
    throwaway_metrics_url: str | None,
    step_apply_fn: Callable[[StepPlan], list[float]] | None,
    prom_rule_doc: dict[str, Any] | None = None,
    cluster_guard_fn: Callable[[str], None] | None = None,
    query_fn: Callable[[str], list[tuple[dict[str, str], float]]] | None = None,
    sqlite_probe_fn: Callable[[PlannedStream, int], list[float] | SqliteWriteBenchmarkResult] | None = None,
    collect_breakdown: bool = False,
) -> ScaleRunReport:
    """Executes incremental U14 measurements against a positively verified throwaway host cluster."""
    enforce_throwaway_host_guard(
        live=True,
        confirm_throwaway_host=confirm_throwaway_host,
        throwaway_context=throwaway_context,
        throwaway_metrics_url=throwaway_metrics_url,
        installation_metrics_url=cfg.metrics_query_url,
    )
    assert throwaway_context is not None and throwaway_metrics_url is not None

    if step_apply_fn is None:
        raise ThrowawayHostGuardError(
            "refusing --live scale run without a Stream rollout driver (step_apply_fn); "
            "pass --rollout-driver in-repo (with pinned --vcluster-chart) or supply step_apply_fn programmatically"
        )

    guard = cluster_guard_fn if cluster_guard_fn is not None else verify_cluster_throwaway_marker
    guard(throwaway_context)

    active_query_fn: Callable[[str], list[tuple[dict[str, str], float]]] = (
        query_fn
        if query_fn is not None
        else (lambda promql: query_prometheus_vector(throwaway_metrics_url, promql))
    )
    active_probe_fn: Callable[[PlannedStream, int], list[float] | SqliteWriteBenchmarkResult] = (
        sqlite_probe_fn
        if sqlite_probe_fn is not None
        else (
            lambda st, ops: _default_sqlite_write_probe(
                throwaway_context,
                st,
                ops,
                concurrency=cfg.sqlite_write_concurrency,
            )
        )
    )

    thresholds = dict(DEFAULT_CEILING_THRESHOLDS)
    if prom_rule_doc is not None:
        _, thresholds = extract_queries_and_thresholds_from_prometheus_rule(prom_rule_doc)

    plans = build_scale_plan(cfg, prom_rule_doc=prom_rule_doc)
    active_streams: list[PlannedStream] = []
    measurements: list[StepMeasurement] = []

    for plan in plans:
        active_streams.extend(plan.streams_to_add)
        wake_times = step_apply_fn(plan)
        sql_latencies: dict[str, list[float]] = {}
        sql_benchmarks: dict[str, SqliteWriteBenchmarkResult] = {}
        for st in active_streams:
            probe_out = active_probe_fn(st, plan.sqlite_probe_ops_per_stream)
            if isinstance(probe_out, SqliteWriteBenchmarkResult):
                sql_benchmarks[st.name] = probe_out
                sql_latencies[st.name] = list(probe_out.client_write_latencies_ms)
            else:
                sql_latencies[st.name] = list(probe_out)

        breakdown: tuple[ControlPlaneRequestBreakdown, ...] = ()
        if collect_breakdown:
            breakdown = collect_control_plane_request_breakdown(active_query_fn)

        measurements.append(
            collect_step_measurement_from_prometheus(
                plan,
                active_streams,
                query_fn=active_query_fn,
                sqlite_latencies_ms_by_stream=sql_latencies,
                wake_convergence_seconds=wake_times,
                sqlite_benchmarks_by_stream=sql_benchmarks or None,
                control_plane_request_breakdown=breakdown,
            )
        )

    analysis = analyze_scale_measurements(
        measurements,
        headroom_factor=cfg.headroom_factor,
        thresholds=thresholds,
    )
    all_steps_complete = len(measurements) == len(plans) and all(
        m.active_streams > 0
        and len(m.control_plane_by_size) == len({sz for sz, cnt in p.size_distribution.items() if cnt > 0})
        and all(cp.sample_count > 0 and cp.cpu_p99_millicores > 0 and cp.memory_p99_mib > 0 for cp in m.control_plane_by_size)
        for p, m in zip(plans, measurements)
    )
    return ScaleRunReport(
        mode="live-throwaway",
        installation_name=cfg.installation_name,
        factory=cfg.factory,
        label_prefix=cfg.label_prefix,
        delivery_namespace=cfg.delivery_namespace,
        telemetry_namespace=cfg.telemetry_namespace,
        metrics_query_url=throwaway_metrics_url,
        cluster_context=throwaway_context,
        spec_update_ready=all_steps_complete,
        step_plans=plans,
        measurements=tuple(measurements),
        analysis=analysis,
    )


def _parse_steps_arg(raw: str) -> tuple[int, ...]:
    try:
        parts = tuple(int(p.strip()) for p in raw.split(",") if p.strip())
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid --steps list {raw!r}: {exc}") from exc
    if not parts:
        raise argparse.ArgumentTypeError("--steps must specify at least one positive integer")
    return parts


def _load_throwaway_driver_module() -> Any:
    driver_path = Path(__file__).resolve().with_name("throwaway_driver.py")
    mod_name = "nexus_ws10b_scale_throwaway_driver"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, driver_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="U14 load-ceiling harness for SPEC.md §10.5 (defaults to offline --dry-run)."
    )
    parser.add_argument("--installation", type=Path, required=True, help="Path to installation.yaml declaration.")
    parser.add_argument(
        "--rules",
        type=Path,
        default=None,
        help="Optional rendered PrometheusRule YAML from which to derive PromQL queries and thresholds.",
    )
    parser.add_argument(
        "--steps",
        type=_parse_steps_arg,
        default=DEFAULT_STEPS,
        help="Comma-separated active-Stream step counts (default: 1,5,10,15,20,25,30).",
    )
    parser.add_argument(
        "--own-pool-ratio",
        type=float,
        default=DEFAULT_OWN_POOL_RATIO,
        help="Fraction of Streams assigned pool=own (default: 0.25).",
    )
    parser.add_argument(
        "--sqlite-ops",
        type=int,
        default=DEFAULT_SQLITE_WRITE_OPS_PER_STREAM,
        help="Number of ConfigMap write ops per Stream during SQLite benchmark (default: 20).",
    )
    parser.add_argument(
        "--sqlite-concurrency",
        type=int,
        default=DEFAULT_SQLITE_WRITE_CONCURRENCY,
        help="Concurrent virtual-API write workers per Stream during SQLite benchmark (default: 4).",
    )
    parser.add_argument("--run-id", type=str, default="u14", help="Short RFC 1035 run prefix (<= 13 chars).")
    parser.add_argument("--dry-run", action="store_true", default=False, help="Run offline planning only (default).")
    parser.add_argument(
        "--live",
        action="store_true",
        default=False,
        help="Execute against a confirmed throwaway host cluster (requires --confirm-throwaway-host).",
    )
    parser.add_argument(
        "--confirm-throwaway-host",
        action="store_true",
        default=False,
        help="Explicit acknowledgement that target cluster is an owner-approved throwaway host.",
    )
    parser.add_argument(
        "--throwaway-context",
        type=str,
        default=None,
        help="Kubeconfig context carrying a 'throwaway' segment (required with --live).",
    )
    parser.add_argument(
        "--throwaway-metrics-url",
        type=str,
        default=None,
        help="Throwaway Prometheus metrics query URL distinct from installation.core.metricsQuery (required with --live).",
    )
    parser.add_argument(
        "--rollout-driver",
        choices=("none", "in-repo"),
        default="none",
        help="Rollout driver for --live runs: 'none' (default fail-closed) or 'in-repo' (sanitized throwaway_driver.py).",
    )
    parser.add_argument(
        "--vcluster-chart",
        type=str,
        default="",
        help="Pinned OSS vCluster chart path or OCI ref (required with --rollout-driver in-repo).",
    )
    parser.add_argument(
        "--own-pool-workload-image",
        type=str,
        default="",
        help="Digest-pinned (@sha256:...) workload image for own-pool Streams when using --rollout-driver in-repo.",
    )
    parser.add_argument(
        "--own-pool-workload-cpu",
        type=str,
        default="1100m",
        help="CPU request for own-pool Stream load pods (default: 1100m).",
    )
    parser.add_argument(
        "--own-pool-workload-memory",
        type=str,
        default="300Mi",
        help="Memory request for own-pool Stream load pods (default: 300Mi).",
    )
    parser.add_argument(
        "--disable-own-pool-workload",
        action="store_true",
        default=False,
        help="Skip deploying synthetic own-pool load pods during --rollout-driver in-repo.",
    )
    parser.add_argument(
        "--skip-teardown",
        action="store_true",
        default=False,
        help="Keep throwaway Streams deployed after --rollout-driver in-repo finishes (default: tear down in finally).",
    )
    parser.add_argument("--meta-out", type=Path, default=None, help="Optional path to write per-step driver metadata JSON.")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write JSON report.")
    parser.add_argument("--markdown-out", type=Path, default=None, help="Optional path to write Markdown report.")
    args = parser.parse_args(argv)

    if args.live and args.dry_run:
        print("error: --live and --dry-run are mutually exclusive", file=sys.stderr)
        return 2

    cfg = config_from_installation_file(
        args.installation,
        steps=args.steps,
        own_pool_ratio=args.own_pool_ratio,
        sqlite_write_ops_per_stream=args.sqlite_ops,
        sqlite_write_concurrency=args.sqlite_concurrency,
        run_id=args.run_id,
    )
    prom_rule_doc = _ALERT_EVAL.load_prometheus_rule_from_yaml(args.rules) if args.rules is not None else None

    try:
        if args.live:
            step_apply_fn: Callable[[StepPlan], list[float]] | None = None
            driver: Any = None
            if args.rollout_driver == "in-repo":
                enforce_throwaway_host_guard(
                    live=True,
                    confirm_throwaway_host=args.confirm_throwaway_host,
                    throwaway_context=args.throwaway_context,
                    throwaway_metrics_url=args.throwaway_metrics_url,
                    installation_metrics_url=cfg.metrics_query_url,
                )
                assert args.throwaway_context is not None and args.throwaway_metrics_url is not None
                driver_mod = _load_throwaway_driver_module()
                try:
                    driver_cfg = driver_mod.ThrowawayDriverConfig(
                        throwaway_context=args.throwaway_context,
                        throwaway_metrics_url=args.throwaway_metrics_url,
                        installation_path=args.installation,
                        vcluster_chart_ref=args.vcluster_chart,
                        own_pool_workload_enabled=not args.disable_own_pool_workload,
                        own_pool_workload_image=args.own_pool_workload_image,
                        own_pool_workload_cpu=args.own_pool_workload_cpu,
                        own_pool_workload_memory=args.own_pool_workload_memory,
                        teardown_on_exit=not args.skip_teardown,
                        meta_out=args.meta_out,
                    )
                    driver = driver_mod.ThrowawayRolloutDriver(driver_cfg)
                except ValueError as exc:
                    raise ThrowawayHostGuardError(str(exc)) from exc
                step_apply_fn = driver.apply_step

            try:
                report = run_live_throwaway(
                    cfg,
                    confirm_throwaway_host=args.confirm_throwaway_host,
                    throwaway_context=args.throwaway_context,
                    throwaway_metrics_url=args.throwaway_metrics_url,
                    step_apply_fn=step_apply_fn,
                    prom_rule_doc=prom_rule_doc,
                    collect_breakdown=(driver is not None),
                )
            finally:
                if driver is not None and driver.config.teardown_on_exit and driver.deployed_streams:
                    driver.teardown_streams(run_id_prefix=f"s-{cfg.run_id}-")
        else:
            report = run_dry_run(cfg, prom_rule_doc=prom_rule_doc)
    except (ThrowawayHostGuardError, MissingMetricError) as exc:
        print(f"GUARD BLOCKED: {exc}", file=sys.stderr)
        return 3

    payload = json.dumps(asdict(report), indent=2, sort_keys=True)
    md = render_markdown_report(report)

    if args.json_out is not None:
        args.json_out.write_text(payload + "\n", encoding="utf-8")
    if args.markdown_out is not None:
        args.markdown_out.write_text(md, encoding="utf-8")
    if args.json_out is None and args.markdown_out is None:
        print(payload)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
