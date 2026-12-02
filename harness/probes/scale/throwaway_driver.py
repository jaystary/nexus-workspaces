#!/usr/bin/env python3
# Feature: WS10b
"""Sanitized, domain-neutral (W7) in-repo throwaway rollout driver for U14 scale_harness.

Drives incremental Stream rollouts (`N = 1..30+`) for `scale_harness.run_live_throwaway()`
against an owner-approved, pre-provisioned throwaway host cluster carrying ConfigMap
`workspace-ci/workspace-throwaway-host-marker` (`data.throwaway == "true"`).

Strictly never provisions cloud infrastructure (no Terraform/OpenTofu/AWS API calls),
contains zero installation/Factory/Stream proper names (W7), deploys restricted-PSS
configurable own-pool workloads (avoiding synthetic underutilization artifacts), and
persists per-step alert snapshots including `activeAt` timestamps alongside node counts
and Ceiling 3 per-pod request breakdowns.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from typing import Any, Callable, Sequence

import yaml

# Load sibling scale_harness cleanly whether imported as package or standalone file.
_SCALE_HARNESS_PATH = Path(__file__).resolve().with_name("scale_harness.py")
if "nexus_ws10b_h_scale_harness" in sys.modules:
    _SCALE_HARNESS = sys.modules["nexus_ws10b_h_scale_harness"]
elif "scale_harness" in sys.modules:
    _SCALE_HARNESS = sys.modules["scale_harness"]
else:
    _SPEC = importlib.util.spec_from_file_location("nexus_ws10b_driver_scale_harness", _SCALE_HARNESS_PATH)
    assert _SPEC is not None and _SPEC.loader is not None
    _SCALE_HARNESS = importlib.util.module_from_spec(_SPEC)
    sys.modules.setdefault("nexus_ws10b_driver_scale_harness", _SCALE_HARNESS)
    _SPEC.loader.exec_module(_SCALE_HARNESS)

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_BOUNDARY_CHART = REPO_ROOT / "charts" / "boundary"
DEFAULT_VCLUSTER_VALUES_CHART = REPO_ROOT / "charts" / "vcluster-values"
DEFAULT_OWN_POOL_WORKLOAD_CPU = "1100m"  # Vorschlag: >50% of 2-vCPU own-pool node allocatable CPU
DEFAULT_OWN_POOL_WORKLOAD_MEMORY = "300Mi"  # Vorschlag: fits 1 GiB micro / larger own-pool nodes
DIGEST_PIN_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
K8S_QUANTITY_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?(?:m|Ki|Mi|Gi|Ti|k|M|G|T)?$")


@dataclass(frozen=True)
class ThrowawayDriverConfig:
    throwaway_context: str
    throwaway_metrics_url: str
    installation_path: Path
    vcluster_chart_ref: str = ""
    boundary_chart: Path = DEFAULT_BOUNDARY_CHART
    vcluster_values_chart: Path = DEFAULT_VCLUSTER_VALUES_CHART
    own_pool_workload_enabled: bool = True
    own_pool_workload_image: str = ""
    own_pool_workload_cpu: str = DEFAULT_OWN_POOL_WORKLOAD_CPU
    own_pool_workload_memory: str = DEFAULT_OWN_POOL_WORKLOAD_MEMORY
    own_pool_workload_replicas: int = 1
    board_item: int = 1
    ready_timeout_seconds: float = 600.0
    poll_interval_seconds: float = 5.0
    settle_seconds: float = 30.0
    teardown_on_exit: bool = True
    meta_out: Path | None = None


@dataclass(frozen=True)
class StepExecutionMetadata:
    step_active_streams: int
    recorded_at_utc: str
    total_nodes: int
    node_counts_by_instance_type: dict[str, int]
    alerts_snapshot: tuple[dict[str, Any], ...]
    control_plane_request_breakdown: tuple[dict[str, Any], ...]


def render_stream_declaration(
    stream: Any,
    installation: dict[str, Any],
    *,
    board_item: int = 1,
) -> dict[str, Any]:
    """Renders a strictly schemas/stream.schema.json-valid workspaces/v1 declaration (W7)."""
    if board_item < 1:
        raise ValueError(f"board_item must be >= 1, got {board_item!r}")
    data_classes = installation.get("dataClasses") or []
    if not isinstance(data_classes, list) or not data_classes:
        raise ValueError("installation.dataClasses must declare at least one data class")
    if stream.size not in (installation.get("sizes") or {}):
        raise ValueError(f"stream size {stream.size!r} is not declared in installation.sizes")
    if str(stream.ring) not in {str(k) for k in (installation.get("rings") or {}).keys()}:
        raise ValueError(f"stream ring {stream.ring!r} is not declared in installation.rings")

    has_core = isinstance(installation.get("core"), dict) and bool(installation.get("core"))
    uses_kernel = bool(stream.uses_kernel) and has_core

    return {
        "schema": "workspaces/v1",
        "stream": {
            "name": str(stream.name),
            "lifecycle": "active",
            "size": str(stream.size),
            "pool": str(stream.pool),
            "runtime": str(stream.runtime),
            "access": "gitops",
            "usesKernel": uses_kernel,
            "dataClass": str(data_classes[0]),
            "modelTokensPerDay": 0,
            "offers": [],
            "reaches": [],
            "ring": int(stream.ring),
            "boardItem": int(board_item),
        },
    }


def render_own_pool_workload_manifest(
    stream: Any,
    *,
    image: str,
    cpu_request: str = DEFAULT_OWN_POOL_WORKLOAD_CPU,
    memory_request: str = DEFAULT_OWN_POOL_WORKLOAD_MEMORY,
    replicas: int = 1,
    label_prefix: str = "ws.example.org",
    task_label: str = "scale-load",
) -> dict[str, Any]:
    """Renders a restricted-PSS Deployment inside an own-pool Stream virtual cluster."""
    if not image or not DIGEST_PIN_RE.search(image):
        raise ValueError(
            f"own_pool_workload_image must carry an immutable @sha256:<64-hex> digest, got {image!r}"
        )
    if not K8S_QUANTITY_RE.match(cpu_request) or not K8S_QUANTITY_RE.match(memory_request):
        raise ValueError(
            f"invalid Kubernetes resource request quantities: cpu={cpu_request!r}, memory={memory_request!r}"
        )
    if replicas < 1:
        raise ValueError(f"replicas must be >= 1, got {replicas!r}")

    pod_labels: dict[str, str] = {
        "app.kubernetes.io/name": "u14-own-pool-load",
        "app.kubernetes.io/part-of": "u14-scale-harness",
        f"{label_prefix}/task": task_label,
    }
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": f"u14-load-{stream.name}",
            "namespace": "default",
            "labels": dict(pod_labels),
        },
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": {"app.kubernetes.io/name": "u14-own-pool-load"}},
            "template": {
                "metadata": {"labels": dict(pod_labels)},
                "spec": {
                    "automountServiceAccountToken": False,
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 65532,
                        "runAsGroup": 65532,
                        "fsGroup": 65532,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": "load-holder",
                            "image": image,
                            "imagePullPolicy": "IfNotPresent",
                            "command": ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while true; do sleep 3600; done"],
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "runAsNonRoot": True,
                                "runAsUser": 65532,
                                "runAsGroup": 65532,
                                "capabilities": {"drop": ["ALL"]},
                                "seccompProfile": {"type": "RuntimeDefault"},
                            },
                            "resources": {
                                "requests": {
                                    "cpu": cpu_request,
                                    "memory": memory_request,
                                    "ephemeral-storage": "16Mi",
                                },
                                "limits": {
                                    "cpu": cpu_request,
                                    "memory": memory_request,
                                    "ephemeral-storage": "32Mi",
                                },
                            },
                        }
                    ],
                },
            },
        },
    }


def derive_prometheus_alerts_url(metrics_query_url: str) -> str:
    """Derives the Prometheus/Mimir `/api/v1/alerts` URL from a `/api/v1/query` endpoint."""
    cleaned = metrics_query_url.strip().rstrip("/")
    if cleaned.endswith("/api/v1/query"):
        return cleaned[: -len("/query")] + "/alerts"
    if "/api/v1/query?" in cleaned:
        return cleaned.split("/api/v1/query?", 1)[0] + "/api/v1/alerts"
    return cleaned + "/api/v1/alerts"


def _default_cmd_runner(args: list[str], stdin_text: str | None = None) -> tuple[int, str, str]:
    proc = subprocess.run(
        args,
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _default_http_get_json(url: str, timeout_sec: float = 15.0) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:  # noqa: S310 - validated http/https URL
        return json.loads(resp.read().decode("utf-8"))


class ThrowawayRolloutDriver:
    """Sanitized in-repo Stream rollout driver implementing `step_apply_fn` for `run_live_throwaway()`."""

    def __init__(
        self,
        config: ThrowawayDriverConfig,
        *,
        cmd_fn: Callable[[list[str], str | None], tuple[int, str, str]] | None = None,
        http_get_json_fn: Callable[[str], dict[str, Any]] | None = None,
        query_fn: Callable[[str], list[tuple[dict[str, str], float]]] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        inst_doc = yaml.safe_load(config.installation_path.read_text(encoding="utf-8"))
        if not isinstance(inst_doc, dict) or not isinstance(inst_doc.get("installation"), dict):
            raise ValueError(f"{config.installation_path} does not contain top-level `installation` mapping")
        self.config = config
        self.installation = inst_doc["installation"]
        self._cmd_fn = cmd_fn if cmd_fn is not None else _default_cmd_runner
        self._http_get_json_fn = http_get_json_fn if http_get_json_fn is not None else _default_http_get_json
        self._query_fn = (
            query_fn
            if query_fn is not None
            else (lambda promql: _SCALE_HARNESS.query_prometheus_vector(config.throwaway_metrics_url, promql))
        )
        self._sleep_fn = sleep_fn if sleep_fn is not None else time.sleep
        self._clock_fn = clock_fn if clock_fn is not None else time.monotonic
        self.deployed_streams: list[Any] = []
        self.step_metadata: list[StepExecutionMetadata] = []

        # Defense-in-depth guard: refuse non-throwaway contexts before any rollout call.
        _SCALE_HARNESS.enforce_throwaway_host_guard(
            live=True,
            confirm_throwaway_host=True,
            throwaway_context=config.throwaway_context,
            throwaway_metrics_url=config.throwaway_metrics_url,
            installation_metrics_url=str(self.installation["core"]["metricsQuery"]),
        )
        if not config.vcluster_chart_ref.strip():
            raise ValueError(
                "ThrowawayDriverConfig.vcluster_chart_ref must specify a pinned OSS vCluster chart path or OCI ref"
            )
        if config.own_pool_workload_enabled and (
            not config.own_pool_workload_image or not DIGEST_PIN_RE.search(config.own_pool_workload_image)
        ):
            raise ValueError(
                "ThrowawayDriverConfig.own_pool_workload_image must carry an immutable @sha256:<64-hex> digest "
                "when own_pool_workload_enabled=True"
            )

    def _run_checked(self, args: list[str], *, stdin_text: str | None = None, desc: str = "") -> str:
        rc, out, err = self._cmd_fn(args, stdin_text)
        if rc != 0:
            label = desc or " ".join(args[:4])
            raise RuntimeError(f"throwaway rollout step failed ({label}, rc={rc}): {err.strip() or out.strip()}")
        return out

    def _wait_for_stream_ready(self, stream: Any) -> float:
        t0 = self._clock_fn()
        deadline = t0 + self.config.ready_timeout_seconds
        ctx = self.config.throwaway_context
        ns = str(stream.namespace)
        vc_name = f"vc-{stream.name}"

        while True:
            rc_sts, out_sts, _ = self._cmd_fn(
                [
                    "kubectl",
                    "--context",
                    ctx,
                    "-n",
                    ns,
                    "get",
                    "statefulset",
                    vc_name,
                    "-o",
                    "jsonpath={.status.readyReplicas}",
                ],
                None,
            )
            rc_dns, out_dns, _ = self._cmd_fn(
                [
                    "kubectl",
                    "--context",
                    ctx,
                    "-n",
                    ns,
                    "get",
                    "deployment",
                    "coredns",
                    "-o",
                    "jsonpath={.status.readyReplicas}",
                ],
                None,
            )
            sts_ready = rc_sts == 0 and out_sts.strip() == "1"
            dns_ready = rc_dns == 0 and out_dns.strip() == "1"
            if sts_ready and dns_ready:
                return max(0.001, self._clock_fn() - t0)
            if self._clock_fn() >= deadline:
                raise TimeoutError(
                    f"timed out after {self.config.ready_timeout_seconds:.0f}s waiting for "
                    f"{ns}/{vc_name} and {ns}/coredns to become Ready"
                )
            self._sleep_fn(self.config.poll_interval_seconds)

    def _deploy_own_pool_workload(self, stream: Any) -> None:
        ctx = self.config.throwaway_context
        kc_b64 = self._run_checked(
            [
                "kubectl",
                "--context",
                ctx,
                "-n",
                str(stream.namespace),
                "get",
                "secret",
                f"vc-{stream.name}-access",
                "-o",
                "jsonpath={.data.config}",
            ],
            desc=f"fetch kubeconfig for {stream.name}",
        ).strip()
        kc_bytes = base64.b64decode(kc_b64)
        manifest = render_own_pool_workload_manifest(
            stream,
            image=self.config.own_pool_workload_image,
            cpu_request=self.config.own_pool_workload_cpu,
            memory_request=self.config.own_pool_workload_memory,
            replicas=self.config.own_pool_workload_replicas,
            label_prefix=str(self.installation["labelPrefix"]),
        )
        manifest_yaml = yaml.safe_dump(manifest, sort_keys=False)
        with tempfile.NamedTemporaryFile("wb", suffix=".kubeconfig", delete=True) as kc_fh:
            kc_fh.write(kc_bytes)
            kc_fh.flush()
            self._run_checked(
                ["kubectl", "--kubeconfig", kc_fh.name, "apply", "-f", "-"],
                stdin_text=manifest_yaml,
                desc=f"apply own-pool workload for {stream.name}",
            )
            self._run_checked(
                [
                    "kubectl",
                    "--kubeconfig",
                    kc_fh.name,
                    "-n",
                    "default",
                    "rollout",
                    "status",
                    f"deployment/u14-load-{stream.name}",
                    f"--timeout={int(self.config.ready_timeout_seconds)}s",
                ],
                desc=f"wait own-pool workload for {stream.name}",
            )

    def collect_step_metadata(self, step_active_streams: int) -> StepExecutionMetadata:
        """Captures live Prometheus alerts (with activeAt), node instance counts, and Ceiling 3 breakdown."""
        ctx = self.config.throwaway_context
        counts: dict[str, int] = {}
        rc_n, out_n, _ = self._cmd_fn(["kubectl", "--context", ctx, "get", "nodes", "-o", "json"], None)
        if rc_n == 0 and out_n.strip():
            nodes_doc = json.loads(out_n)
            for item in nodes_doc.get("items") or []:
                lbls = (item.get("metadata") or {}).get("labels") or {}
                itype = str(lbls.get("node.kubernetes.io/instance-type") or lbls.get("beta.kubernetes.io/instance-type") or "unknown")
                counts[itype] = counts.get(itype, 0) + 1

        alerts_snapshot: list[dict[str, Any]] = []
        alerts_url = derive_prometheus_alerts_url(self.config.throwaway_metrics_url)
        try:
            payload = self._http_get_json_fn(alerts_url)
            for alert in (payload.get("data") or {}).get("alerts") or []:
                lbls = alert.get("labels") or {}
                alerts_snapshot.append(
                    {
                        "alertname": str(lbls.get("alertname", "")),
                        "ceiling_id": str(lbls.get("ceiling_id", "")),
                        "state": str(alert.get("state", "")),
                        "activeAt": alert.get("activeAt"),
                        "value": alert.get("value"),
                        "labels": {str(k): str(v) for k, v in sorted(lbls.items())},
                    }
                )
        except Exception:  # noqa: BLE001 - metadata capture never masks measurement errors
            pass

        breakdown_dicts: list[dict[str, Any]] = []
        try:
            bd = _SCALE_HARNESS.collect_control_plane_request_breakdown(self._query_fn)
            breakdown_dicts = [asdict(item) for item in bd]
        except Exception:  # noqa: BLE001
            pass

        meta = StepExecutionMetadata(
            step_active_streams=step_active_streams,
            recorded_at_utc=datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            total_nodes=sum(counts.values()),
            node_counts_by_instance_type=dict(sorted(counts.items())),
            alerts_snapshot=tuple(alerts_snapshot),
            control_plane_request_breakdown=tuple(breakdown_dicts),
        )
        self.step_metadata.append(meta)
        if self.config.meta_out is not None:
            self.config.meta_out.write_text(
                json.dumps([asdict(m) for m in self.step_metadata], indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        return meta

    def apply_step(self, plan: Any) -> list[float]:
        """Deploys all new Streams in `plan.streams_to_add` and returns per-Stream wake times (seconds)."""
        ctx = self.config.throwaway_context
        wake_times: list[float] = []

        with tempfile.TemporaryDirectory(prefix="ws-u14-driver-") as tmp_dir:
            tmp_root = Path(tmp_dir)
            for stream in plan.streams_to_add:
                decl = render_stream_declaration(
                    stream,
                    self.installation,
                    board_item=self.config.board_item,
                )
                stream_file = tmp_root / f"{stream.name}.yaml"
                stream_file.write_text(yaml.safe_dump(decl, sort_keys=False), encoding="utf-8")

                # 1. Install/upgrade boundary resources (creates stream-<name> namespace, quotas, CoreDNS, NodePool)
                self._run_checked(
                    [
                        "helm",
                        "upgrade",
                        "--install",
                        f"boundary-{stream.name}",
                        str(self.config.boundary_chart),
                        "--kube-context",
                        ctx,
                        "--namespace",
                        str(stream.namespace),
                        "--create-namespace",
                        "-f",
                        str(self.config.installation_path),
                        "-f",
                        str(stream_file),
                    ],
                    desc=f"helm boundary {stream.name}",
                )

                # 2. Render vCluster OSS values overlay and install pinned vCluster release
                vc_values_yaml = self._run_checked(
                    [
                        "helm",
                        "template",
                        f"vc-values-{stream.name}",
                        str(self.config.vcluster_values_chart),
                        "-f",
                        str(self.config.installation_path),
                        "-f",
                        str(stream_file),
                    ],
                    desc=f"render vcluster-values {stream.name}",
                )
                vc_values_file = tmp_root / f"vc-values-{stream.name}.yaml"
                vc_values_file.write_text(vc_values_yaml, encoding="utf-8")

                self._run_checked(
                    [
                        "helm",
                        "upgrade",
                        "--install",
                        f"vc-{stream.name}",
                        self.config.vcluster_chart_ref,
                        "--kube-context",
                        ctx,
                        "--namespace",
                        str(stream.namespace),
                        "-f",
                        str(vc_values_file),
                    ],
                    desc=f"helm vcluster {stream.name}",
                )

                wake_s = self._wait_for_stream_ready(stream)
                wake_times.append(round(wake_s, 3))
                self.deployed_streams.append(stream)

                if stream.pool == "own" and self.config.own_pool_workload_enabled:
                    self._deploy_own_pool_workload(stream)

        if self.config.settle_seconds > 0:
            self._sleep_fn(self.config.settle_seconds)

        self.collect_step_metadata(int(plan.step_active_streams))
        return wake_times

    def teardown_streams(self, streams: Sequence[Any] | None = None, *, run_id_prefix: str = "s-") -> dict[str, Any]:
        """Cleans up throwaway Stream releases and namespaces strictly matching `stream-<run_id_prefix>*`."""
        ctx = self.config.throwaway_context
        targets = list(streams) if streams is not None else list(self.deployed_streams)
        deleted: list[str] = []
        allowed_ns_prefix = f"stream-{run_id_prefix}"

        for stream in reversed(targets):
            ns = str(stream.namespace)
            if not ns.startswith(allowed_ns_prefix):
                raise RuntimeError(
                    f"refusing to tear down namespace {ns!r} outside expected throwaway prefix {allowed_ns_prefix!r}"
                )
            self._cmd_fn(["helm", "uninstall", f"vc-{stream.name}", "--kube-context", ctx, "-n", ns], None)
            self._cmd_fn(["helm", "uninstall", f"boundary-{stream.name}", "--kube-context", ctx, "-n", ns], None)
            self._cmd_fn(["kubectl", "--context", ctx, "delete", "namespace", ns, "--ignore-not-found=true", "--wait=false"], None)
            deleted.append(str(stream.name))

        leftover: list[str] = []
        rc_ns, out_ns, _ = self._cmd_fn(["kubectl", "--context", ctx, "get", "namespaces", "-o", "json"], None)
        if rc_ns == 0 and out_ns.strip():
            target_set = {str(s.namespace) for s in targets}
            for item in json.loads(out_ns).get("items") or []:
                name = str((item.get("metadata") or {}).get("name", ""))
                phase = str((item.get("status") or {}).get("phase", ""))
                if name in target_set and phase != "Terminating":
                    leftover.append(name)

        return {"deleted_streams": deleted, "leftover_namespaces": sorted(leftover)}
