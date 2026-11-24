#!/usr/bin/env python3
# Feature: WS10b
"""Incremental Stream load-ceiling harness for SPEC.md §10.5 and U14.

Plans and (on an explicitly confirmed throwaway host cluster) executes incremental
active-Stream scaling steps while collecting all six SPEC.md §10.5 host ceiling
metrics plus vCluster control-plane CPU/memory and SQLite write latency (U14):

  1. Delivery controller memory ratio and p95 reconciliation/sync lag
  2. Host kube-apiserver watch cache p99 read-wait latency
  3. Control-plane share of allocatable host CPU and memory capacity
  4. Minimum free VPC subnet pod IP addresses
  5. Count of `own` node pools and share of their nodes below 50% utilization
  6. Active Stream count and wake/sync convergence latency
  +  Per-size-class vCluster control-plane CPU/memory and SQLite write latency (U14)

Cloud-gate safety (AGENTS.md):
  - `--dry-run` runs strictly offline with zero cluster or cloud calls.
  - `--live` is refused unless `--confirm-throwaway-host` and a non-production
    `--throwaway-context` are explicitly passed on the command line.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from typing import Any, Callable

import yaml

# Starting alert thresholds (Vorschlag, aligned with charts/installation/templates/alerts.yaml).
# Replaced only after real throwaway-host U14 measurements run on the owner's go.
DEFAULT_CEILING_THRESHOLDS: dict[str, float] = {
    "delivery_memory_ratio_max": 0.80,
    "delivery_sync_lag_p95_seconds_max": 30.0,
    "host_apiserver_watch_latency_p99_seconds_max": 0.5,
    "control_plane_capacity_share_max": 0.20,
    "host_subnet_free_pod_ips_min": 256.0,
    "own_node_pools_count_max": 20.0,
    "own_node_pools_underutilized_share_max": 0.50,
    "active_streams_ceiling": 20.0,
}

DEFAULT_STEPS: tuple[int, ...] = (1, 5, 10, 15, 20, 25, 30)  # Vorschlag
DEFAULT_OWN_POOL_RATIO: float = 0.25  # Vorschlag
DEFAULT_HEADROOM_FACTOR: float = 1.25  # Vorschlag: 25% headroom over observed p99
DEFAULT_SQLITE_WRITE_OPS_PER_STREAM: int = 20  # Vorschlag

STREAM_NAME_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,33}[a-z0-9])?$")
FORBIDDEN_LIVE_CONTEXT_TOKENS: tuple[str, ...] = (
    "prod",
    "production",
    "standing",
    "main",
    "central",
    "zentrale",
)


class ThrowawayHostGuardError(RuntimeError):
    """Raised when live execution is requested without explicit throwaway-host confirmation."""


def _sanitize_prom_label_prefix(label_prefix: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", label_prefix)


def compute_percentile(values: list[float] | tuple[float, ...], pct: float) -> float:
    """Nearest-rank linear-interpolated percentile over a non-empty numeric sequence."""
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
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
    telemetry_namespace: str
    metrics_query_url: str
    entry_domain: str
    size_classes: tuple[str, ...]
    default_ring: int
    steps: tuple[int, ...] = DEFAULT_STEPS
    own_pool_ratio: float = DEFAULT_OWN_POOL_RATIO
    headroom_factor: float = DEFAULT_HEADROOM_FACTOR
    sqlite_write_ops_per_stream: int = DEFAULT_SQLITE_WRITE_OPS_PER_STREAM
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


@dataclass(frozen=True)
class ControlPlaneSizeMetrics:
    size_class: str
    sample_count: int
    cpu_p99_millicores: float
    memory_p99_mib: float
    sqlite_write_p50_ms: float
    sqlite_write_p95_ms: float
    sqlite_write_p99_ms: float


@dataclass(frozen=True)
class StepMeasurement:
    active_streams: int
    delivery_memory_ratio: float
    delivery_sync_lag_p95_seconds: float
    host_apiserver_watch_latency_p99_seconds: float
    control_plane_cpu_share: float
    control_plane_memory_share: float
    host_subnet_free_pod_ips_min: int
    own_node_pools_count: int
    own_node_pools_underutilized_share: float
    wake_convergence_p95_seconds: float
    control_plane_by_size: tuple[ControlPlaneSizeMetrics, ...]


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
    first_breach_step: int | None
    breached_ceilings: tuple[str, ...]
    per_step_breaches: dict[int, tuple[str, ...]]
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
        telemetry_namespace=tel_ns,
        metrics_query_url=str(inst["core"]["metricsQuery"]),
        entry_domain=str(inst["entry"]["domain"]),
        size_classes=size_classes,
        default_ring=rings[0],
        steps=tuple(steps),
        own_pool_ratio=own_pool_ratio,
        headroom_factor=headroom_factor,
        run_id=run_id,
    )


def build_metric_queries(cfg: ScaleHarnessConfig) -> dict[str, str]:
    """Returns parameterized PromQL queries for all six SPEC.md §10.5 metrics plus U14 CP metrics."""
    del_ns = cfg.delivery_namespace
    prom_prefix = _sanitize_prom_label_prefix(cfg.label_prefix)
    return {
        "delivery_memory_ratio": (
            f'max by (namespace, pod, container) (container_memory_working_set_bytes{{namespace="{del_ns}",container!="",image!=""}}) '
            f'/ on(namespace, pod, container) (max by (namespace, pod, container) (kube_pod_container_resource_limits{{namespace="{del_ns}",resource="memory"}}) > 0)'
        ),
        "delivery_sync_lag_p95_seconds": (
            f'histogram_quantile(0.95, sum by (le, namespace) (rate(argocd_app_reconcile_bucket{{namespace="{del_ns}"}}[5m])))'
        ),
        "host_apiserver_watch_latency_p99_seconds": (
            "histogram_quantile(0.99, sum by (le, resource) (rate(apiserver_watch_cache_read_wait_seconds_bucket[5m])))"
        ),
        "control_plane_capacity_share": (
            'sum by (resource) (max by (namespace, pod, container, resource) (kube_pod_container_resource_requests{namespace=~"stream-.*",resource=~"cpu|memory"}) '
            '* on(namespace, pod) group_left() max by (namespace, pod) (kube_pod_info{namespace=~"stream-.*",priority_class="workspace-control-plane"})) '
            '/ on(resource) clamp_min(sum by (resource) (max by (node, resource) (kube_node_status_allocatable{resource=~"cpu|memory"})), 1)'
        ),
        "host_subnet_free_pod_ips_min": "min by (subnet_id) (aws_vpc_subnet_available_ip_addresses)",
        "own_node_pools_count": (
            f'count(max by (namespace) (kube_namespace_labels{{namespace=~"stream-.*",label_{prom_prefix}_pool="own",label_{prom_prefix}_lifecycle=~"active|draining|sleeping"}}))'
        ),
        "own_node_pools_underutilized_share": (
            "(count((max by (node) ((sum by (node, resource) (max by (namespace, pod, container, resource) "
            '(kube_pod_container_resource_requests{resource=~"cpu|memory"}) * on(namespace, pod) group_left(node) '
            'max by (namespace, pod, node) (kube_pod_info{node!=""})) / on(node, resource) '
            'clamp_min(max by (node, resource) (kube_node_status_allocatable{resource=~"cpu|memory"}), 1)) '
            f'or on(node) (0 * max by (node) (kube_node_labels{{label_{prom_prefix}_stream!="",label_karpenter_sh_nodepool=~"stream-.*"}}))) < 0.50) '
            f'and on(node) max by (node) (kube_node_labels{{label_{prom_prefix}_stream!="",label_karpenter_sh_nodepool=~"stream-.*"}})) '
            f'/ clamp_min(count(max by (node) (kube_node_labels{{label_{prom_prefix}_stream!="",label_karpenter_sh_nodepool=~"stream-.*"}})), 1))'
        ),
        "active_streams_count": (
            f'count(max by (namespace) (kube_namespace_labels{{namespace=~"stream-.*",label_{prom_prefix}_stream!="",label_{prom_prefix}_lifecycle=~"active|draining"}}))'
        ),
        "vcluster_cp_cpu_millicores": (
            'sum by (namespace) (rate(container_cpu_usage_seconds_total{namespace=~"stream-.*",pod=~"vc-.*",container!=""}[5m])) * 1000'
        ),
        "vcluster_cp_memory_mib": (
            'sum by (namespace) (container_memory_working_set_bytes{namespace=~"stream-.*",pod=~"vc-.*",container!=""}) / (1024 * 1024)'
        ),
    }


def make_stream_name(run_id: str, index: int) -> str:
    """Produces a deterministic RFC 1035 Stream name <= 35 characters (SPEC.md §4.3)."""
    name = f"s-{run_id}-{index:03d}"
    if len(name) > 35 or not STREAM_NAME_RE.match(name):
        raise ValueError(f"generated Stream name {name!r} violates SPEC.md §4.3 RFC 1035 <= 35 char rule")
    return name


def build_scale_plan(cfg: ScaleHarnessConfig) -> tuple[StepPlan, ...]:
    """Builds the deterministic incremental Stream scaling plan across all configured steps."""
    queries = build_metric_queries(cfg)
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


def evaluate_step_breaches(
    m: StepMeasurement,
    thresholds: dict[str, float] | None = None,
) -> tuple[str, ...]:
    """Checks a single StepMeasurement against all six SPEC.md §10.5 thresholds."""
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
    if m.host_subnet_free_pod_ips_min < t["host_subnet_free_pod_ips_min"]:
        breaches.append("ceiling-4-host-subnet-free-pod-ips")
    if m.own_node_pools_count > t["own_node_pools_count_max"]:
        breaches.append("ceiling-5-own-node-pools:count")
    if m.own_node_pools_underutilized_share > t["own_node_pools_underutilized_share_max"]:
        breaches.append("ceiling-5-own-node-pools:underutilized")
    if m.active_streams >= t["active_streams_ceiling"]:
        breaches.append("ceiling-6-active-streams")
    return tuple(sorted(breaches))


def analyze_scale_measurements(
    measurements: list[StepMeasurement] | tuple[StepMeasurement, ...],
    *,
    headroom_factor: float = DEFAULT_HEADROOM_FACTOR,
    thresholds: dict[str, float] | None = None,
) -> CeilingAnalysis:
    """Computes empirical safe Stream ceiling and control-plane request recommendations."""
    used_thresholds = dict(thresholds or DEFAULT_CEILING_THRESHOLDS)
    ordered = sorted(measurements, key=lambda m: m.active_streams)
    per_step: dict[int, tuple[str, ...]] = {}
    safe_ceiling: int | None = None
    first_breach_step: int | None = None
    first_breach_reasons: tuple[str, ...] = ()

    by_size_cpu: dict[str, list[float]] = {}
    by_size_mem: dict[str, list[float]] = {}
    by_size_sqlite: dict[str, list[float]] = {}

    for step in ordered:
        breaches = evaluate_step_breaches(step, used_thresholds)
        per_step[step.active_streams] = breaches
        if first_breach_step is None:
            if breaches:
                first_breach_step = step.active_streams
                first_breach_reasons = breaches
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
        first_breach_step=first_breach_step,
        breached_ceilings=first_breach_reasons,
        per_step_breaches=per_step,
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
            "| Active Streams | Delivery Mem Ratio | Delivery Sync p95 (s) | Host API Watch p99 (s) | CP CPU Share | CP Mem Share | Min Free Subnet IPs | Own Pools | Own Nodes <50% | Wake p95 (s) | Breached Ceilings |",
            "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
        ]
    )

    if report.measurements:
        per_step_breaches = report.analysis.per_step_breaches if report.analysis else {}
        for m in report.measurements:
            b_list = ", ".join(per_step_breaches.get(m.active_streams, ())) or "none"
            lines.append(
                f"| {m.active_streams} | {m.delivery_memory_ratio:.3f} | {m.delivery_sync_lag_p95_seconds:.2f} | "
                f"{m.host_apiserver_watch_latency_p99_seconds:.3f} | {m.control_plane_cpu_share:.3f} | "
                f"{m.control_plane_memory_share:.3f} | {m.host_subnet_free_pod_ips_min} | "
                f"{m.own_node_pools_count} | {m.own_node_pools_underutilized_share:.3f} | "
                f"{m.wake_convergence_p95_seconds:.2f} | {b_list} |"
            )
    else:
        for plan in report.step_plans:
            lines.append(
                f"| {plan.step_active_streams} | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | "
                f"_pending_ | {plan.total_own_pools} (planned) | _pending_ | _pending_ | _dry-run_ |"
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

    if report.analysis:
        lines.extend(
            [
                "",
                "## Empirical Ceiling Summary",
                "",
                f"- **Safe active-Stream ceiling (highest step without breach):** `{report.analysis.empirical_safe_active_streams}`",
                f"- **First breach step:** `{report.analysis.first_breach_step}`",
                f"- **First breached ceiling(s):** `{', '.join(report.analysis.breached_ceilings) or 'none'}`",
            ]
        )

    return "\n".join(lines) + "\n"


def enforce_throwaway_host_guard(
    *,
    live: bool,
    confirm_throwaway_host: bool,
    throwaway_context: str | None,
) -> None:
    """Fail-closed guard preventing accidental live execution outside a confirmed throwaway host."""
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
    lowered = throwaway_context.lower()
    for token in FORBIDDEN_LIVE_CONTEXT_TOKENS:
        if re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", lowered):
            raise ThrowawayHostGuardError(
                f"refusing --live scale run against non-throwaway context {throwaway_context!r} (matched {token!r})"
            )


def parse_prometheus_vector(payload: dict[str, Any]) -> list[tuple[dict[str, str], float]]:
    """Extracts `(metric_labels, float_value)` pairs from a Prometheus instant-query response."""
    if payload.get("status") != "success":
        raise RuntimeError(f"Prometheus query failed: {payload}")
    results = payload.get("data", {}).get("result", [])
    out: list[tuple[dict[str, str], float]] = []
    for item in results:
        if not isinstance(item, dict) or "value" not in item:
            continue
        raw_val = float(item["value"][1])
        if math.isnan(raw_val):
            continue
        labels = {str(k): str(v) for k, v in (item.get("metric") or {}).items()}
        out.append((labels, raw_val))
    return out


def query_prometheus_vector(
    metrics_query_url: str,
    promql: str,
    *,
    timeout_sec: float = 15.0,
) -> list[tuple[dict[str, str], float]]:
    """Executes an instant PromQL query against `core.metricsQuery` (live mode only)."""
    qs = urllib.parse.urlencode({"query": promql})
    sep = "&" if "?" in metrics_query_url else "?"
    url = f"{metrics_query_url}{sep}{qs}"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:  # noqa: S310 - validated URL from installation.yaml
        payload = json.loads(resp.read().decode("utf-8"))
    return parse_prometheus_vector(payload)


def collect_step_measurement_from_prometheus(
    plan: StepPlan,
    active_streams: list[PlannedStream],
    *,
    query_fn: Callable[[str], list[tuple[dict[str, str], float]]],
    sqlite_latencies_ms_by_stream: dict[str, list[float]],
    wake_convergence_seconds: list[float],
) -> StepMeasurement:
    """Collects all six §10.5 metrics and per-size control-plane metrics for one scaling step."""
    q = plan.promql_queries

    def _max_or_zero(promql: str) -> float:
        vals = [v for _, v in query_fn(promql)]
        return max(vals) if vals else 0.0

    def _min_or_zero(promql: str) -> float:
        vals = [v for _, v in query_fn(promql)]
        return min(vals) if vals else 0.0

    delivery_mem = _max_or_zero(q["delivery_memory_ratio"])
    delivery_lag = _max_or_zero(q["delivery_sync_lag_p95_seconds"])
    api_watch = _max_or_zero(q["host_apiserver_watch_latency_p99_seconds"])

    cp_shares = query_fn(q["control_plane_capacity_share"])
    cp_cpu_share = max((v for lbls, v in cp_shares if lbls.get("resource") == "cpu"), default=0.0)
    cp_mem_share = max((v for lbls, v in cp_shares if lbls.get("resource") == "memory"), default=0.0)

    free_ips_min = int(round(_min_or_zero(q["host_subnet_free_pod_ips_min"])))
    own_pools = int(round(_max_or_zero(q["own_node_pools_count"])))
    own_underutil = _max_or_zero(q["own_node_pools_underutilized_share"])
    observed_active = int(round(_max_or_zero(q["active_streams_count"]))) or plan.step_active_streams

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
        for st in st_list:
            sql_lat.extend(sqlite_latencies_ms_by_stream.get(st.name, ()))
        cp_by_size.append(
            ControlPlaneSizeMetrics(
                size_class=size_class,
                sample_count=len(st_list),
                cpu_p99_millicores=round(compute_percentile(cpus, 99.0), 2),
                memory_p99_mib=round(compute_percentile(mems, 99.0), 2),
                sqlite_write_p50_ms=round(compute_percentile(sql_lat, 50.0), 2),
                sqlite_write_p95_ms=round(compute_percentile(sql_lat, 95.0), 2),
                sqlite_write_p99_ms=round(compute_percentile(sql_lat, 99.0), 2),
            )
        )

    return StepMeasurement(
        active_streams=observed_active,
        delivery_memory_ratio=round(delivery_mem, 4),
        delivery_sync_lag_p95_seconds=round(delivery_lag, 3),
        host_apiserver_watch_latency_p99_seconds=round(api_watch, 4),
        control_plane_cpu_share=round(cp_cpu_share, 4),
        control_plane_memory_share=round(cp_mem_share, 4),
        host_subnet_free_pod_ips_min=free_ips_min,
        own_node_pools_count=own_pools,
        own_node_pools_underutilized_share=round(own_underutil, 4),
        wake_convergence_p95_seconds=round(compute_percentile(wake_convergence_seconds, 95.0), 3),
        control_plane_by_size=tuple(cp_by_size),
    )


def run_dry_run(cfg: ScaleHarnessConfig) -> ScaleRunReport:
    """Executes offline dry-run planning with zero cluster/cloud side effects."""
    plans = build_scale_plan(cfg)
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


def _default_sqlite_write_probe(context: str, stream: PlannedStream, ops: int) -> list[float]:
    """Measures SQLite-backed ConfigMap create/delete write latency against a live Stream control plane."""
    latencies_ms: list[float] = []
    for idx in range(ops):
        cm_name = f"u14-write-probe-{idx}"
        t_start = time.monotonic()
        create_proc = subprocess.run(
            [
                "kubectl",
                "--context",
                context,
                "-n",
                stream.namespace,
                "exec",
                f"vc-{stream.name}-0",
                "--",
                "kubectl",
                "--kubeconfig=/data/vcluster/admin.conf",
                "create",
                "configmap",
                cm_name,
                f"--from-literal=seq={idx}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        elapsed_ms = (time.monotonic() - t_start) * 1000.0
        if create_proc.returncode != 0:
            raise RuntimeError(
                f"SQLite write probe failed for {stream.name} ({cm_name}): {create_proc.stderr.strip()}"
            )
        latencies_ms.append(elapsed_ms)
        subprocess.run(
            [
                "kubectl",
                "--context",
                context,
                "-n",
                stream.namespace,
                "exec",
                f"vc-{stream.name}-0",
                "--",
                "kubectl",
                "--kubeconfig=/data/vcluster/admin.conf",
                "delete",
                "configmap",
                cm_name,
                "--ignore-not-found=true",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    return latencies_ms


def run_live_throwaway(
    cfg: ScaleHarnessConfig,
    *,
    confirm_throwaway_host: bool,
    throwaway_context: str | None,
    step_apply_fn: Callable[[StepPlan], list[float]] | None = None,
    query_fn: Callable[[str], list[tuple[dict[str, str], float]]] | None = None,
    sqlite_probe_fn: Callable[[PlannedStream, int], list[float]] | None = None,
) -> ScaleRunReport:
    """Executes incremental U14 measurements against a confirmed throwaway host cluster."""
    enforce_throwaway_host_guard(
        live=True,
        confirm_throwaway_host=confirm_throwaway_host,
        throwaway_context=throwaway_context,
    )
    assert throwaway_context is not None

    if query_fn is None:
        proc = subprocess.run(
            ["kubectl", "--context", throwaway_context, "get", "ns", cfg.delivery_namespace, "-o", "name"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"throwaway context {throwaway_context!r} unreachable or missing delivery namespace "
                f"{cfg.delivery_namespace!r}: {proc.stderr.strip()}"
            )
        active_query_fn: Callable[[str], list[tuple[dict[str, str], float]]] = (
            lambda promql: query_prometheus_vector(cfg.metrics_query_url, promql)
        )
    else:
        active_query_fn = query_fn

    active_probe_fn: Callable[[PlannedStream, int], list[float]] = (
        sqlite_probe_fn
        if sqlite_probe_fn is not None
        else (lambda st, ops: _default_sqlite_write_probe(throwaway_context, st, ops))
    )

    plans = build_scale_plan(cfg)
    active_streams: list[PlannedStream] = []
    measurements: list[StepMeasurement] = []

    for plan in plans:
        active_streams.extend(plan.streams_to_add)
        wake_times = step_apply_fn(plan) if step_apply_fn is not None else [0.0]
        sql_latencies: dict[str, list[float]] = {
            st.name: active_probe_fn(st, plan.sqlite_probe_ops_per_stream) for st in active_streams
        }
        measurements.append(
            collect_step_measurement_from_prometheus(
                plan,
                active_streams,
                query_fn=active_query_fn,
                sqlite_latencies_ms_by_stream=sql_latencies,
                wake_convergence_seconds=wake_times,
            )
        )

    analysis = analyze_scale_measurements(measurements, headroom_factor=cfg.headroom_factor)
    return ScaleRunReport(
        mode="live-throwaway",
        installation_name=cfg.installation_name,
        factory=cfg.factory,
        label_prefix=cfg.label_prefix,
        delivery_namespace=cfg.delivery_namespace,
        telemetry_namespace=cfg.telemetry_namespace,
        metrics_query_url=cfg.metrics_query_url,
        cluster_context=throwaway_context,
        spec_update_ready=len(measurements) == len(plans),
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="U14 load-ceiling harness for SPEC.md §10.5 (defaults to offline --dry-run)."
    )
    parser.add_argument("--installation", type=Path, required=True, help="Path to installation.yaml declaration.")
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
        help="Kubeconfig context of the confirmed throwaway host cluster (required with --live).",
    )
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
        run_id=args.run_id,
    )

    try:
        if args.live:
            report = run_live_throwaway(
                cfg,
                confirm_throwaway_host=args.confirm_throwaway_host,
                throwaway_context=args.throwaway_context,
            )
        else:
            report = run_dry_run(cfg)
    except ThrowawayHostGuardError as exc:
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
