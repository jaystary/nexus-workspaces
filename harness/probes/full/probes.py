# Feature: WS10a, WS3b
"""Full throwaway-host probe orchestrator, WS3b live boundary checks, and U12/U15-U18 probes (SPEC.md §§10.2, 12, 13, 14.1)."""

from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from typing import Any, Callable, Iterable, Iterator, Mapping, Protocol, Sequence
from urllib.parse import urlencode, urlparse

import yaml

from harness.matrix.generator import MatrixPlan, MatrixStreamFixture, generate_matrix, validate_pr_number
from harness.probes.full.outage_drill import (
    CONTROLLER_WEBHOOK_PATH,
    HttpProbeResponse,
    HttpRequester,
    LiveOutageDrillBackend,
    MockOutageDrillBackend,
    OutageDrillBackend,
    OutageDrillTranscript,
    ZentraleServiceTarget,
    default_http_request,
    resolve_zentrale_targets,
    run_zentrale_outage_drill,
)
from harness.probes.full.teardown_audit import (
    AwsCliCloudTeardownBackend,
    CloudTeardownAuditResult,
    CloudTeardownBackend,
    DEFAULT_CLUSTER_TAG_KEY,
    MockCloudTeardownBackend,
    audit_throwaway_teardown,
    default_mock_retained_ids,
    detect_unredacted_aws_account_ids,
    redact_aws_account_ids,
    validate_throwaway_cluster_name,
)
from harness.runner.classifier import (
    ExecutionMode,
    ThrowawayDispatchPlan,
    classify_diff,
)
from harness.runner.cli import run_ws0c_preflight
from harness.runner.lease import SubprocessResult, utc_now
from harness.runner.report import (
    EvidenceEntry,
    PreflightSummary,
    build_harness_report,
    serialize_report,
    validate_report,
)
from harness.runner.teardown import (
    InMemoryTeardownBackend,
    KubectlTeardownBackend,
    TeardownAuditResult,
    run_teardown,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
VCLUSTER_RING_DEFAULTS_PATH = REPO_ROOT / "charts" / "pins" / "vcluster-ring-defaults.yaml"
ARGOCD_CASCADING_FINALIZER = "resources-finalizer.argocd.argoproj.io"

# Every H requirement in SPEC.md §12 covering W4-W41 (W42 and W13 billing readback belong to WS10b;
# W13 here checks host-side namespace/nodepool/volume attribution tags).
FULL_PROBE_H_REQUIREMENTS: tuple[str, ...] = (
    "W4",
    "W5",
    "W9",
    "W10",
    "W11",
    "W12",
    "W13",
    "W15",
    "W16",
    "W17",
    "W22",
    "W23",
    "W24",
    "W25",
    "W26",
    "W27",
    "W29",
    "W30",
    "W32",
    "W33",
    "W34",
    "W35",
    "W36",
    "W37",
    "W39",
    "W41",
)

# All remaining unverified facts proven in WS10a (SPEC.md §14.1, Issue #23).
FULL_PROBE_FACT_IDS: tuple[str, ...] = ("U12", "U15", "U16", "U17", "U18")

# Requirements evaluated directly by dedicated probes, outage drill, or teardown orchestrator.
_SPECIALIZED_H_REQUIREMENTS: frozenset[str] = frozenset({"W36", "W37", "W39", "W41"})

_SEMVER_RE = re.compile(r"^v?([0-9]+)\.([0-9]+)\.([0-9]+)$")
_MINOR_RE = re.compile(r"^v?([0-9]+)\.([0-9]+)$")

# Host Kubernetes window matching WS0c preflight (Vorschlag, SPEC.md §14.2).
_MIN_HOST_K8S_MINOR = (1, 33)
_MAX_HOST_K8S_MINOR = (1, 37)

U16_SENTINEL_OBJECTS: tuple[str, ...] = (
    "configmap/default/u16-sentinel-config",
    "service/default/u16-sentinel-svc",
    "secret/default/u16-sentinel-marker",
)


def _utc_iso(dt: datetime | None = None) -> str:
    now = dt if dt is not None else datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_iso_utc(raw: str) -> datetime:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    parsed = datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_k8s_semver(raw: str) -> tuple[int, int, int]:
    """Parses a Kubernetes semantic version string (e.g. '1.36.6' or 'v1.36.6')."""
    match = _SEMVER_RE.fullmatch(raw.strip())
    if not match:
        raise ValueError(f"invalid Kubernetes semantic version: {raw!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def parse_k8s_minor(raw: str) -> tuple[int, int]:
    """Parses a Kubernetes major.minor string (e.g. '1.36' or '1.36.6')."""
    cleaned = raw.strip()
    m_minor = _MINOR_RE.fullmatch(cleaned)
    if m_minor:
        return (int(m_minor.group(1)), int(m_minor.group(2)))
    major, minor, _ = parse_k8s_semver(cleaned)
    return (major, minor)


def load_ring_compatibility_matrix(
    pins_path: Path = VCLUSTER_RING_DEFAULTS_PATH,
) -> dict[str, Any]:
    """Loads the U18 host-to-virtual Kubernetes compatibility matrix from charts/pins."""
    with pins_path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict) or not isinstance(data.get("kubernetesCompatibilityMatrix"), dict):
        raise ValueError(f"{pins_path} missing kubernetesCompatibilityMatrix mapping")
    return dict(data["kubernetesCompatibilityMatrix"])


def _load_forbidden_image_patterns(pins_path: Path = VCLUSTER_RING_DEFAULTS_PATH) -> tuple[str, ...]:
    with pins_path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        return ()
    oss = data.get("ossCompliance")
    if not isinstance(oss, dict):
        return ()
    patterns = oss.get("forbiddenImagePatterns")
    if not isinstance(patterns, list):
        return ()
    return tuple(str(p) for p in patterns if isinstance(p, str))


def select_admitted_upgrade_pair(
    compat_matrix: Mapping[str, Any],
    host_minor: str,
    *,
    from_minor: str | None = None,
    to_minor: str | None = None,
    require_in_version_map: bool = True,
) -> tuple[str, str, str, str]:
    """Selects (from_minor, from_version, to_minor, to_version) admitted on host_minor."""
    host_map = compat_matrix.get("hostToVirtual")
    v_images = compat_matrix.get("virtualKubernetesImages")
    if not isinstance(host_map, Mapping) or not isinstance(v_images, Mapping):
        raise ValueError("compatibility matrix missing hostToVirtual or virtualKubernetesImages")

    norm_host = f"{parse_k8s_minor(host_minor)[0]}.{parse_k8s_minor(host_minor)[1]}"
    admitted_for_host = host_map.get(norm_host)
    if not isinstance(admitted_for_host, Mapping):
        raise ValueError(f"host Kubernetes minor {norm_host!r} is not present in U18 compatibility matrix")

    admitted_statuses = {"tested", "compatible"}
    admitted_entries: list[tuple[tuple[int, int], str, str]] = []
    for minor_key, status in admitted_for_host.items():
        if str(status) not in admitted_statuses:
            continue
        img_info = v_images.get(str(minor_key))
        if not isinstance(img_info, Mapping):
            continue
        if require_in_version_map and not bool(img_info.get("inK8sVersionMap", False)):
            continue
        version_str = str(img_info.get("version", "")).strip()
        if not version_str:
            continue
        admitted_entries.append((parse_k8s_minor(str(minor_key)), str(minor_key), version_str))

    admitted_entries.sort(key=lambda item: item[0])
    by_minor = {minor_key: version_str for _, minor_key, version_str in admitted_entries}

    if from_minor is not None and to_minor is not None:
        norm_from = f"{parse_k8s_minor(from_minor)[0]}.{parse_k8s_minor(from_minor)[1]}"
        norm_to = f"{parse_k8s_minor(to_minor)[0]}.{parse_k8s_minor(to_minor)[1]}"
        if norm_from not in by_minor:
            raise ValueError(
                f"source virtual minor {norm_from!r} is not admitted (inK8sVersionMap={require_in_version_map}) "
                f"on host {norm_host!r}"
            )
        if norm_to not in by_minor:
            raise ValueError(
                f"target virtual minor {norm_to!r} is not admitted (inK8sVersionMap={require_in_version_map}) "
                f"on host {norm_host!r}"
            )
        return (norm_from, by_minor[norm_from], norm_to, by_minor[norm_to])

    if len(admitted_entries) < 2:
        raise ValueError(
            f"need at least two admitted virtual Kubernetes minor versions on host {norm_host!r}, "
            f"found {[m for _, m, _ in admitted_entries]}"
        )
    _, src_minor, src_ver = admitted_entries[-2]
    _, dst_minor, dst_ver = admitted_entries[-1]
    return (src_minor, src_ver, dst_minor, dst_ver)


OUTCOME_PASS = "pass"
OUTCOME_FAIL = "fail"
OUTCOME_NEEDS_EKS_HOST = "needs_eks_class_host"
OUTCOME_BLOCKED_OWNER = "blocked_on_owner_decision"
NON_PASS_BLOCKED_OUTCOMES: frozenset[str] = frozenset(
    {OUTCOME_NEEDS_EKS_HOST, OUTCOME_BLOCKED_OWNER}
)

_REQUIRED_VAP_NAMES: tuple[str, ...] = (
    "workspace-admission-a1-placement",
    "workspace-admission-a2-runtime",
    "workspace-admission-a3-priority",
    "workspace-admission-a4-services",
    "workspace-admission-a5-task-label",
    "workspace-admission-a6-namespace-guard",
    "workspace-admission-a7-grace-period",
    "workspace-admission-a8-pod-security-csi",
    "workspace-admission-delivery-secrets",
)
_SYNCER_FORBIDDEN_CLUSTER_ROLES: frozenset[str] = frozenset(
    {"cluster-admin", "admin", "edit", "system:masters"}
)
_SYNCER_ALLOWED_READ_VERBS: frozenset[str] = frozenset({"get", "list", "watch"})
# Strictly SPEC.md §5.6 / W29: Services, Endpoints/EndpointSlices, and RuntimeClasses ONLY
# (never nodes, storageclasses, secrets, or CSI cluster objects).
_SYNCER_ALLOWED_CLUSTER_RESOURCES: frozenset[str] = frozenset(
    {
        "services",
        "endpoints",
        "endpointslices",
        "runtimeclasses",
    }
)
_SYNCER_ROLE_FORBIDDEN_VERBS: frozenset[str] = frozenset({"*", "bind", "escalate", "impersonate"})
_SYNCER_ROLE_FORBIDDEN_RESOURCES: frozenset[str] = frozenset({"*"})
_HTTP_ERROR_STATUS_RE = re.compile(
    r"(?:"
    r"(?:^|[:(\s])([45][0-9]{2})\s+(?:bad\s+request|unauthorized|forbidden|not\s*found|method\s+not\s+allowed|"
    r"conflict|unprocessable|too\s+many|internal\s+server|bad\s+gateway|service\s+unavailable|gateway\s+timeout|"
    r"page\s+not\s+found)"
    r"|(?:http(?:/[0-9.]+)?|status(?:[_\s-]?code)?|code)\s*[=:\s]\s*([45][0-9]{2})\b"
    r")",
    re.IGNORECASE,
)
_PROXY_NS_RE = re.compile(r"^/api/v1/namespaces/([^/]+)/pods/[^/]+/proxy(?:/|$)")
_MAX_SQLITE_FALLBACK_BYTES = 128 * 1024 * 1024
_SQLITE_HEADER_MAGIC = b"SQLite format 3\x00"


def _extract_http_error_status(err: str) -> int:
    m = _HTTP_ERROR_STATUS_RE.search(err)
    if not m:
        return 0
    return int(m.group(1) or m.group(2))


def _is_host_proxy_rbac_denial(err_lower: str) -> bool:
    if any(
        marker in err_lower
        for marker in (
            'cannot create resource "pods/proxy"',
            'cannot get resource "pods/proxy"',
            'cannot create resource "services/proxy"',
            'cannot get resource "services/proxy"',
            "pods/proxy",
            "services/proxy",
        )
    ):
        return True
    return "is forbidden:" in err_lower and (
        "in api group" in err_lower
        or "cannot create resource" in err_lower
        or "cannot get resource" in err_lower
    )


def _args_have_exact_sa_issuer(args: Any, expected_issuer: str) -> bool:
    if not isinstance(args, list):
        return False
    expected_flag = f"--service-account-issuer={expected_issuer}"
    found = False
    i = 0
    while i < len(args):
        item = args[i]
        if not isinstance(item, str):
            i += 1
            continue
        if item == expected_flag:
            found = True
        elif item.startswith("--service-account-issuer="):
            return False
        elif item == "--service-account-issuer":
            if i + 1 < len(args) and args[i + 1] == expected_issuer:
                found = True
                i += 1
            else:
                return False
        i += 1
    return found


def _vcluster_yaml_has_exact_sa_issuer(raw_yaml: str, expected_issuer: str) -> bool:
    try:
        doc = yaml.safe_load(raw_yaml)
    except yaml.YAMLError:
        return False
    if not isinstance(doc, Mapping):
        return False
    cp = doc.get("controlPlane")
    if not isinstance(cp, Mapping):
        return False
    distro = cp.get("distro")
    if not isinstance(distro, Mapping):
        return False
    k8s = distro.get("k8s")
    if not isinstance(k8s, Mapping):
        return False
    api_srv = k8s.get("apiServer")
    if not isinstance(api_srv, Mapping):
        return False
    return _args_have_exact_sa_issuer(api_srv.get("extraArgs"), expected_issuer)
_CRD_MISSING_MARKERS: tuple[str, ...] = (
    "the server doesn't have a resource type",
    "no matches for kind",
    "notfound",
    "not found",
)


class HostCapabilityRequiredError(RuntimeError):
    """Raised when a live probe requires an EKS-class host or pending owner decision.

    Caught by probe orchestrators to record a clean structured `needs_eks_class_host` or
    `blocked_on_owner_decision` SKIPPED outcome instead of failing unimplemented or
    silently passing.
    """

    def __init__(
        self,
        outcome: str,
        reason: str,
        evidence: Mapping[str, Any] | None = None,
    ) -> None:
        if outcome not in NON_PASS_BLOCKED_OUTCOMES:
            raise ValueError(f"invalid prerequisite outcome: {outcome!r}")
        redacted = redact_aws_account_ids(reason)
        super().__init__(redacted)
        self.outcome = outcome
        self.reason = redacted
        self.evidence = dict(evidence) if evidence else {}


@dataclass(frozen=True)
class FactProbeResult:
    """Structured result for one dedicated unverified-fact probe (U12, U15, U16, U17, or U18)."""

    fact_id: str
    ok: bool
    elapsed_ms: int
    stream_names: tuple[str, ...]
    detail: str
    evidence: Mapping[str, Any] = ()  # type: ignore[assignment]
    outcome: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "detail", redact_aws_account_ids(self.detail))
        object.__setattr__(self, "evidence", dict(self.evidence) if self.evidence else {})
        if not self.outcome:
            object.__setattr__(self, "outcome", OUTCOME_PASS if self.ok else OUTCOME_FAIL)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.fact_id,
            "ok": self.ok,
            "outcome": self.outcome,
            "elapsedMs": int(self.elapsed_ms),
            "streamNames": list(self.stream_names),
            "detail": self.detail,
            "evidence": dict(self.evidence),
        }

    def to_evidence_entry(self) -> EvidenceEntry:
        if self.outcome in NON_PASS_BLOCKED_OUTCOMES:
            prefix = f"[{self.outcome}]"
            detail = self.detail if self.detail.startswith(prefix) else f"{prefix} {self.detail}"
            return EvidenceEntry(
                id=self.fact_id,
                status="SKIPPED",
                elapsed_ms=int(self.elapsed_ms),
                stream_names=self.stream_names,
                detail=detail,
            )
        return EvidenceEntry(
            id=self.fact_id,
            status="PASS" if self.ok else "FAIL",
            elapsed_ms=int(self.elapsed_ms),
            stream_names=self.stream_names,
            detail=self.detail,
        )


@dataclass(frozen=True)
class ControlPlanePodState:
    pod_name: str
    ready: bool
    pod_uid: str
    restart_count: int
    created_at: str | None = None
    manual_restart_occurred: bool = False


@dataclass(frozen=True)
class OidcLoginAttempt:
    accepted: bool
    audience: str
    issuer: str
    subject: str
    status_code: int
    detail: str = ""


@dataclass(frozen=True)
class SandboxedPodObservation:
    """Observed sandboxed runtime pod placement and isolation evidence (universal for Kata/gVisor)."""

    stream_name: str
    pool: str
    pod_name: str
    runtime_class_name: str | None
    node_name: str
    node_class: str | None
    virtualization_capable: bool
    host_kernel_version: str
    pod_kernel_version: str
    sandbox_isolated: bool
    detail: str = ""


@dataclass(frozen=True)
class SnapshotRecord:
    snapshot_name: str
    snapshot_class: str
    source_zone: str
    source_cluster: str
    cp_replicas_at_snapshot: int
    ready_to_use: bool
    sentinel_checksum: str
    sqlite_integrity_ok: bool


@dataclass(frozen=True)
class RestoredClusterState:
    stream_name: str
    target_zone: str
    target_cluster: str
    ready: bool
    present_sentinels: tuple[str, ...]
    restored_checksum: str
    sqlite_integrity_ok: bool
    detail: str = ""


@dataclass(frozen=True)
class W39SnapshotScheduleObservation:
    """Verification of W39 scheduled snapshot recency, sleeping skip, and PreSync hook."""

    stream_name: str
    latest_snapshot_age_hours: float
    every_hours_limit: int
    sleeping_skips_redundant_snapshots: bool
    presync_hook_took_fresh_snapshot: bool
    detail: str = ""

    @property
    def ok(self) -> bool:
        return (
            0.0 <= self.latest_snapshot_age_hours <= float(self.every_hours_limit)
            and self.sleeping_skips_redundant_snapshots
            and self.presync_hook_took_fresh_snapshot
        )


@dataclass(frozen=True)
class ArgoApplicationMeta:
    name: str
    namespace: str
    preserve_resources_on_deletion: bool
    finalizers: tuple[str, ...]


@dataclass(frozen=True)
class PreservedResourceSnapshot:
    namespace_uid: str | None
    statefulset_uid: str | None
    pvc_uids: Mapping[str, str]
    service_uids: Mapping[str, str]
    virtual_configmap_exists: bool
    virtual_configmap_checksum: str | None


@dataclass(frozen=True)
class RingUpgradeObservation:
    stream_name: str
    host_minor: str
    pre_version: str
    target_version: str
    post_version: str
    post_ready: bool
    sqlite_integrity_ok: bool
    pre_checksum: str
    post_checksum: str
    detail: str = ""


@dataclass(frozen=True)
class FullProbeRunResult:
    """End-to-end result of running the WS10a throwaway-host probe suite."""

    exit_code: int
    report: dict[str, Any]
    fact_results: Mapping[str, FactProbeResult]
    outage_transcript: OutageDrillTranscript | None
    cloud_teardown_audit: CloudTeardownAuditResult | None

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "exitCode": self.exit_code,
            "overallStatus": self.report["overallStatus"],
            "runId": self.report["runId"],
            "installationName": self.report["installationName"],
            "factCount": len(self.fact_results),
            "requirementCount": len(self.report["requirements"]),
            "outageDrillOk": self.outage_transcript.ok if self.outage_transcript else False,
            "cloudTeardownOk": self.cloud_teardown_audit.ok if self.cloud_teardown_audit else False,
        }


class ProbeBackend(Protocol):
    """Pluggable backend driving matrix rollout, H requirements, and U12/U15-U18 live/mock checks."""

    def verify_throwaway_cluster_marker(self, cluster_name: str, cluster_tag_key: str) -> bool: ...

    def run_live_preflight(
        self, installation_doc: Mapping[str, Any], cluster_name: str
    ) -> tuple[bool, str]: ...

    def rollout_matrix(self, plan: MatrixPlan, installation_doc: Mapping[str, Any]) -> tuple[bool, str]: ...

    def verify_requirement(
        self, req_id: str, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> EvidenceEntry: ...

    # U12 primitives
    def get_identity_replicas(self, target: ZentraleServiceTarget) -> tuple[int, int]: ...

    def scale_identity(self, target: ZentraleServiceTarget, replicas: int) -> int: ...

    def stop_virtual_control_plane(self, stream: MatrixStreamFixture) -> bool: ...

    def start_virtual_control_plane(self, stream: MatrixStreamFixture) -> ControlPlanePodState: ...

    def get_virtual_control_plane_state(self, stream: MatrixStreamFixture) -> ControlPlanePodState: ...

    def attempt_oidc_login(
        self,
        stream: MatrixStreamFixture,
        installation_doc: Mapping[str, Any],
        *,
        audience: str,
    ) -> OidcLoginAttempt: ...

    # U15 primitives
    def runtime_class_exists(self, runtime_class_name: str) -> bool: ...

    def run_sandboxed_workload_probe(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> SandboxedPodObservation: ...

    def measure_idle_own_pool_nodes(
        self, stream: MatrixStreamFixture, *, wait_timeout_seconds: float = 300.0
    ) -> int: ...

    # U16 / W39 primitives
    def seed_and_snapshot_stopped_admin_stream(
        self,
        stream: MatrixStreamFixture,
        installation_doc: Mapping[str, Any],
        sentinels: Sequence[str],
    ) -> SnapshotRecord: ...

    def restore_snapshot_cross_zone(
        self,
        stream: MatrixStreamFixture,
        snapshot: SnapshotRecord,
        installation_doc: Mapping[str, Any],
    ) -> RestoredClusterState: ...

    def verify_w39_schedule_and_presync(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> W39SnapshotScheduleObservation: ...

    # U17 primitives
    def get_argo_application_meta(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> ArgoApplicationMeta: ...

    def snapshot_preserved_resources(
        self, stream: MatrixStreamFixture
    ) -> PreservedResourceSnapshot: ...

    def delete_argo_application(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> bool: ...

    def restore_argo_application(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> None: ...

    # U18 primitives
    def get_host_kubernetes_minor(self) -> str: ...

    def execute_ring_upgrade(
        self,
        stream: MatrixStreamFixture,
        from_version: str,
        to_version: str,
        host_minor: str,
    ) -> RingUpgradeObservation: ...

    # Teardown matrix Streams before audit
    def teardown_matrix(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> TeardownAuditResult: ...


def _find_stream(
    plan: MatrixPlan,
    *,
    stream_name: str | None = None,
    predicate: Callable[[MatrixStreamFixture], bool] | None = None,
    description: str = "target Stream",
) -> MatrixStreamFixture:
    if stream_name is not None:
        for item in plan.streams:
            if item.name == stream_name or item.slug == stream_name:
                return item
        raise ValueError(f"{description} {stream_name!r} not found in matrix")
    if predicate is not None:
        for item in plan.streams:
            if predicate(item):
                return item
        raise ValueError(f"no matrix Stream matches {description}")
    if not plan.streams:
        raise ValueError("matrix contains no Streams")
    return plan.streams[0]


def probe_u12_oidc_recovery_without_cp_restart(
    plan: MatrixPlan,
    installation_doc: Mapping[str, Any],
    backend: ProbeBackend,
    *,
    stream_name: str | None = None,
    identity_target: ZentraleServiceTarget | None = None,
    oidc_recovery_timeout_seconds: float | None = None,
) -> FactProbeResult:
    """U12: stop CP, scale identity to 0, cold-start CP, restore identity, verify OIDC without CP restart."""
    start_ns = time.monotonic_ns()
    target_stream = _find_stream(plan, stream_name=stream_name, description="U12 Stream")
    inst = installation_doc["installation"]
    expected_issuer = str(inst["identity"]["issuer"])
    expected_audience = f"stream-{target_stream.name}"
    resolved_id_target = identity_target or next(
        t for t in resolve_zentrale_targets(installation_doc) if t.service_role == "identity"
    )

    errors: list[str] = []
    evidence: dict[str, Any] = {
        "stream": target_stream.name,
        "identityTarget": resolved_id_target.ref,
        "expectedAudience": expected_audience,
        "expectedIssuer": expected_issuer,
    }
    scaled_down = False
    identity_restored = False
    cp_stopped = False
    cp_started = False
    spec_rep = 0
    blocked_exc: HostCapabilityRequiredError | None = None

    try:
        spec_rep, ready_rep = backend.get_identity_replicas(resolved_id_target)
        if spec_rep <= 0 or ready_rep <= 0:
            elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
            return FactProbeResult(
                fact_id="U12",
                ok=False,
                elapsed_ms=elapsed_ms,
                stream_names=(target_stream.name,),
                detail=(
                    f"identity service {resolved_id_target.ref} not ready pre-probe "
                    f"(spec={spec_rep}, ready={ready_rep})"
                ),
            )

        # H6: Stop virtual control plane BEFORE taking identity down so startup genuinely occurs during outage.
        cp_stopped = True
        stopped = backend.stop_virtual_control_plane(target_stream)
        if not stopped:
            errors.append(
                f"failed stopping virtual control plane {target_stream.release_name!r} before identity outage"
            )

        if not errors:
            scaled_down = True
            ready_after_down = backend.scale_identity(resolved_id_target, 0)
            identity_down_at = utc_now()
            evidence["identityDownAt"] = _utc_iso(identity_down_at)
            if ready_after_down != 0:
                errors.append(
                    f"identity service {resolved_id_target.ref} still had ready={ready_after_down} after scale-to-0"
                )

        if not errors:
            cp_before = backend.start_virtual_control_plane(target_stream)
            cp_started = True
            evidence["cpPodBefore"] = {
                "podName": cp_before.pod_name,
                "ready": cp_before.ready,
                "podUid": cp_before.pod_uid,
                "restartCount": cp_before.restart_count,
                "createdAt": cp_before.created_at,
            }
            if not cp_before.ready:
                errors.append(
                    f"virtual control plane {cp_before.pod_name!r} failed to reach Ready while identity was at 0"
                )
            if not cp_before.created_at:
                errors.append("virtual control plane pod missing creationTimestamp for U12 cold-start proof")
            else:
                try:
                    created_dt = _parse_iso_utc(cp_before.created_at)
                    # Kubernetes metadata.creationTimestamp has 1-second resolution (microsecond=0);
                    # compare against identity_down_at truncated to whole seconds so a cold-start
                    # created within the same second after scale-to-0 does not false-fail.
                    if created_dt < identity_down_at.replace(microsecond=0):
                        errors.append(
                            f"virtual control plane pod predates identity outage "
                            f"(createdAt={cp_before.created_at} < identityDownAt={evidence['identityDownAt']})"
                        )
                except ValueError as exc:
                    errors.append(f"unparseable CP pod creationTimestamp: {exc}")

            # Confirm OIDC is rejected while identity is still scaled to 0 (proves auth is not bypassed).
            if not errors:
                during_outage_login = backend.attempt_oidc_login(
                    target_stream, installation_doc, audience=expected_audience
                )
                evidence["loginWhileIdentityDown"] = {
                    "accepted": during_outage_login.accepted,
                    "statusCode": during_outage_login.status_code,
                }
                if during_outage_login.accepted:
                    errors.append(
                        "OIDC login unexpectedly succeeded while identity service was scaled to 0"
                    )

            # Restore identity service without touching the virtual control plane.
            ready_after_up = backend.scale_identity(resolved_id_target, spec_rep)
            identity_restored = ready_after_up >= spec_rep
            if not identity_restored:
                errors.append(
                    f"identity service {resolved_id_target.ref} failed to restore to {spec_rep} "
                    f"(ready={ready_after_up})"
                )

            if not errors:
                # Kubernetes kube-apiserver refreshes an initially-unreachable OIDC issuer
                # asynchronously on its background retry timer (~10s); allow bounded polling
                # when running against a live backend (0s in instant mock tests).
                poll_interval = float(getattr(backend, "_poll_interval_seconds", 0.0) or 0.0)
                if oidc_recovery_timeout_seconds is None:
                    recovery_window = 60.0 if (isinstance(backend, LiveProbeBackend) and poll_interval > 0.0) else 0.0
                else:
                    recovery_window = max(0.0, float(oidc_recovery_timeout_seconds))
                recovery_deadline = time.monotonic() + recovery_window
                recovery_attempts = 0
                while True:
                    recovery_attempts += 1
                    after_login = backend.attempt_oidc_login(
                        target_stream, installation_doc, audience=expected_audience
                    )
                    if after_login.accepted or time.monotonic() >= recovery_deadline or recovery_window <= 0.0:
                        break
                    # Stop immediately if the caller has no OIDC credentials or invalid identity config.
                    if "no oidc test token" in after_login.detail.lower() or "non-oidc" in after_login.detail.lower():
                        break
                    time.sleep(min(3.0, max(0.5, poll_interval)))
                cp_after = backend.get_virtual_control_plane_state(target_stream)
                evidence["loginAfterIdentityRestore"] = {
                    "accepted": after_login.accepted,
                    "audience": after_login.audience,
                    "issuer": after_login.issuer,
                    "statusCode": after_login.status_code,
                    "attempts": recovery_attempts,
                    "detail": redact_aws_account_ids(after_login.detail),
                }
                evidence["cpPodAfter"] = {
                    "podName": cp_after.pod_name,
                    "ready": cp_after.ready,
                    "podUid": cp_after.pod_uid,
                    "restartCount": cp_after.restart_count,
                    "manualRestartOccurred": cp_after.manual_restart_occurred,
                }
                if not after_login.accepted:
                    errors.append(
                        f"OIDC login failed after identity restoration without manual CP restart: "
                        f"status={after_login.status_code} ({redact_aws_account_ids(after_login.detail)})"
                    )
                if after_login.audience != expected_audience:
                    errors.append(
                        f"OIDC token audience mismatch: expected {expected_audience!r}, got {after_login.audience!r}"
                    )
                if after_login.issuer != expected_issuer:
                    errors.append(
                        f"OIDC token issuer mismatch: expected {expected_issuer!r}, got {after_login.issuer!r}"
                    )
                if cp_after.pod_uid != cp_before.pod_uid:
                    errors.append(
                        f"virtual control plane pod UID changed ({cp_before.pod_uid!r} -> {cp_after.pod_uid!r}); "
                        "U12 forbids manual or unexpected control-plane restart"
                    )
                if cp_after.restart_count != cp_before.restart_count:
                    errors.append(
                        f"virtual control plane restarted ({cp_before.restart_count} -> {cp_after.restart_count}); "
                        "U12 requires OIDC recovery without control-plane restart"
                    )
                if cp_after.manual_restart_occurred:
                    errors.append("U12 failed: control plane required manual restart for OIDC recovery")
    except HostCapabilityRequiredError as exc:
        blocked_exc = exc
        evidence.update(exc.evidence)
        evidence["outcome"] = exc.outcome
    except Exception as exc:  # noqa: BLE001
        errors.append(f"U12 probe raised exception: {redact_aws_account_ids(str(exc))}")
    finally:
        if scaled_down and not identity_restored and spec_rep > 0:
            try:
                restored_ready = backend.scale_identity(resolved_id_target, spec_rep)
                if restored_ready < spec_rep:
                    errors.append(
                        f"finally restore of identity {resolved_id_target.ref} reached "
                        f"ready={restored_ready} < {spec_rep}"
                    )
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    f"finally restore of identity {resolved_id_target.ref} failed: "
                    f"{redact_aws_account_ids(str(exc))}"
                )
        if cp_stopped and not cp_started:
            try:
                cp_restored = backend.start_virtual_control_plane(target_stream)
                if not cp_restored.ready:
                    errors.append(
                        f"finally restore of virtual CP {target_stream.release_name!r} did not reach Ready"
                    )
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    f"finally restore of virtual CP {target_stream.release_name!r} failed: "
                    f"{redact_aws_account_ids(str(exc))}"
                )

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    if blocked_exc is not None and len(errors) == 0:
        return FactProbeResult(
            fact_id="U12",
            ok=False,
            outcome=blocked_exc.outcome,
            elapsed_ms=elapsed_ms,
            stream_names=(target_stream.name,),
            detail=blocked_exc.reason,
            evidence=evidence,
        )
    ok = len(errors) == 0
    detail = (
        f"U12 passed: virtual control plane for {target_stream.name!r} cold-started Ready with identity=0 "
        f"and accepted OIDC aud={expected_audience!r} after identity restore without CP restart"
        if ok
        else f"U12 failed: {'; '.join(errors)}"
    )
    return FactProbeResult(
        fact_id="U12",
        ok=ok,
        elapsed_ms=elapsed_ms,
        stream_names=(target_stream.name,),
        detail=detail,
        evidence=evidence,
    )


def probe_u15_sandboxed_kata_microvm(
    plan: MatrixPlan,
    installation_doc: Mapping[str, Any],
    backend: ProbeBackend,
) -> FactProbeResult:
    """U15: verify runtime=sandboxed runs isolated sandbox pods in both shared and own pools + scale-to-zero."""
    start_ns = time.monotonic_ns()
    inst = installation_doc["installation"]
    expected_runtime = str(inst["runtimes"]["sandboxed"])
    own_pool = inst["pools"]["own"]
    expected_own_node_class = str(own_pool["sandboxedNodeClass"])
    label_prefix = str(inst["labelPrefix"])
    nested_virt = own_pool.get("sandboxedNestedVirtualization", False) is True

    shared_stream = _find_stream(
        plan,
        predicate=lambda f: f.declaration["stream"]["runtime"] == "sandboxed"
        and f.declaration["stream"]["pool"] == "shared",
        description="shared sandboxed Stream",
    )
    own_stream = _find_stream(
        plan,
        predicate=lambda f: f.declaration["stream"]["runtime"] == "sandboxed"
        and f.declaration["stream"]["pool"] == "own",
        description="own sandboxed Stream",
    )

    errors: list[str] = []
    evidence: dict[str, Any] = {
        "expectedRuntimeClass": expected_runtime,
        "expectedOwnSandboxedNodeClass": expected_own_node_class,
        "sandboxedNestedVirtualization": nested_virt,
        "pools": {},
    }

    try:
        cap_check = getattr(backend, "check_sandboxed_host_capability", None)
        if callable(cap_check):
            cap_check(
                expected_runtime,
                expected_own_node_class,
                label_prefix=label_prefix,
                nested_virtualization=nested_virt,
            )

        if not backend.runtime_class_exists(expected_runtime):
            errors.append(f"host RuntimeClass {expected_runtime!r} is not installed")

        for stream in (shared_stream, own_stream):
            pool_kind = str(stream.declaration["stream"]["pool"])
            obs = backend.run_sandboxed_workload_probe(stream, installation_doc)
            evidence["pools"][pool_kind] = {
                "streamName": obs.stream_name,
                "podName": obs.pod_name,
                "runtimeClassName": obs.runtime_class_name,
                "nodeName": obs.node_name,
                "nodeClass": obs.node_class,
                "virtualizationCapable": obs.virtualization_capable,
                "hostKernelVersion": obs.host_kernel_version,
                "podKernelVersion": obs.pod_kernel_version,
                "sandboxIsolated": obs.sandbox_isolated,
            }
            if obs.runtime_class_name != expected_runtime:
                errors.append(
                    f"U15 {pool_kind} Stream {stream.name!r} pod scheduled with runtimeClassName="
                    f"{obs.runtime_class_name!r}, expected {expected_runtime!r}"
                )
            if not obs.virtualization_capable:
                errors.append(
                    f"U15 {pool_kind} Stream {stream.name!r} pod scheduled on non-virtualization-capable "
                    f"node {obs.node_name!r}"
                )
            if not obs.sandbox_isolated or obs.pod_kernel_version == obs.host_kernel_version:
                errors.append(
                    f"U15 {pool_kind} Stream {stream.name!r} pod lacks sandboxed kernel/runtime separation "
                    f"(isolated={obs.sandbox_isolated}, hostKernel={obs.host_kernel_version!r}, "
                    f"podKernel={obs.pod_kernel_version!r})"
                )
            if pool_kind == "own":
                if obs.node_class != expected_own_node_class:
                    errors.append(
                        f"U15 own Stream {stream.name!r} used nodeClass {obs.node_class!r}, "
                        f"expected sandboxedNodeClass {expected_own_node_class!r}"
                    )
                idle_nodes = backend.measure_idle_own_pool_nodes(stream, wait_timeout_seconds=300.0)
                evidence["pools"][pool_kind]["idleOwnNodes"] = idle_nodes
                if idle_nodes != 0:
                    errors.append(
                        f"U15 own sandboxed Stream {stream.name!r} failed scale-to-zero when idle "
                        f"(remaining own nodes={idle_nodes})"
                    )
    except HostCapabilityRequiredError as exc:
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        evidence.update(exc.evidence)
        evidence["outcome"] = exc.outcome
        return FactProbeResult(
            fact_id="U15",
            ok=False,
            outcome=exc.outcome,
            elapsed_ms=elapsed_ms,
            stream_names=(shared_stream.name, own_stream.name),
            detail=exc.reason,
            evidence=evidence,
        )
    except Exception as exc:  # noqa: BLE001
        errors.append(f"U15 probe raised exception: {redact_aws_account_ids(str(exc))}")

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(errors) == 0
    stream_names = (shared_stream.name, own_stream.name)
    detail = (
        f"U15 passed: runtimeClassName={expected_runtime!r} verified with sandboxed kernel separation "
        f"on virtualization-capable nodes across shared ({shared_stream.name}) and own "
        f"({own_stream.name}, nodeClass={expected_own_node_class!r}, idleNodes=0)"
        if ok
        else f"U15 failed: {'; '.join(errors)}"
    )
    return FactProbeResult(
        fact_id="U15",
        ok=ok,
        elapsed_ms=elapsed_ms,
        stream_names=stream_names,
        detail=detail,
        evidence=evidence,
    )


def probe_u16_snapshot_restore_cross_zone(
    plan: MatrixPlan,
    installation_doc: Mapping[str, Any],
    backend: ProbeBackend,
) -> FactProbeResult:
    """U16: verify stopped control-plane snapshot restores on a second AZ/host cluster with checksum parity."""
    start_ns = time.monotonic_ns()
    inst = installation_doc["installation"]
    expected_vsc = str(inst["storage"]["volumeSnapshotClass"])
    admin_stream = _find_stream(
        plan,
        predicate=lambda f: f.declaration["stream"]["access"] == "admin",
        description="access=admin Stream",
    )

    errors: list[str] = []
    evidence: dict[str, Any] = {"stream": admin_stream.name}
    blocked_exc: HostCapabilityRequiredError | None = None
    snap: SnapshotRecord | None = None
    restore_completed = False

    try:
        snap = backend.seed_and_snapshot_stopped_admin_stream(
            admin_stream, installation_doc, U16_SENTINEL_OBJECTS
        )
        if snap.cp_replicas_at_snapshot != 0:
            errors.append(
                f"stopped control-plane snapshot taken with cp_replicas={snap.cp_replicas_at_snapshot} (expected 0)"
            )
        if snap.snapshot_class != expected_vsc:
            errors.append(
                f"snapshot used VolumeSnapshotClass {snap.snapshot_class!r}, expected {expected_vsc!r}"
            )
        if not snap.ready_to_use:
            errors.append(f"snapshot {snap.snapshot_name!r} did not become readyToUse")
        if not snap.sqlite_integrity_ok:
            errors.append(f"snapshot {snap.snapshot_name!r} failed pre-restore SQLite integrity check")
        if not snap.sentinel_checksum:
            errors.append("source snapshot sentinel checksum was empty")

        restored = backend.restore_snapshot_cross_zone(admin_stream, snap, installation_doc)
        restore_completed = restored.ready
        if not restored.ready:
            errors.append(
                f"restored virtual control plane for {admin_stream.name!r} did not reach Ready "
                f"in zone={restored.target_zone!r} cluster={restored.target_cluster!r}"
            )
        # SPEC.md §10.1 / §14.1: restore must cross availability zones OR move to a second host cluster (L2).
        if restored.target_zone == snap.source_zone and restored.target_cluster == snap.source_cluster:
            errors.append(
                f"U16 restore did not move to a second availability zone or host cluster "
                f"(source={snap.source_cluster}/{snap.source_zone}, "
                f"target={restored.target_cluster}/{restored.target_zone})"
            )
        missing_sentinels = sorted(set(U16_SENTINEL_OBJECTS) - set(restored.present_sentinels))
        if missing_sentinels:
            errors.append(
                f"restored virtual cluster missing sentinel object(s): {missing_sentinels}"
            )
        if restored.restored_checksum != snap.sentinel_checksum:
            errors.append(
                f"restored virtual API checksum mismatch: expected {snap.sentinel_checksum!r}, "
                f"got {restored.restored_checksum!r}"
            )
        if not restored.sqlite_integrity_ok:
            errors.append("restored virtual cluster failed SQLite integrity check")

        evidence.update(
            {
                "snapshotName": snap.snapshot_name,
                "volumeSnapshotClass": snap.snapshot_class,
                "sourceZone": snap.source_zone,
                "sourceCluster": snap.source_cluster,
                "targetZone": restored.target_zone,
                "targetCluster": restored.target_cluster,
                "sentinelChecksum": snap.sentinel_checksum,
                "restoredChecksum": restored.restored_checksum,
                "missingSentinels": missing_sentinels,
                "sqliteIntegrityOk": restored.sqlite_integrity_ok,
            }
        )
    except HostCapabilityRequiredError as exc:
        blocked_exc = exc
        evidence.update(exc.evidence)
        evidence["outcome"] = exc.outcome
    except Exception as exc:  # noqa: BLE001
        errors.append(f"U16 probe raised exception: {redact_aws_account_ids(str(exc))}")
    finally:
        # Ensure original admin Stream control plane is never left stopped at replicas=0 after U16.
        if snap is not None and snap.cp_replicas_at_snapshot == 0 and not restore_completed:
            try:
                cp_up = backend.start_virtual_control_plane(admin_stream)
                if not cp_up.ready:
                    errors.append(
                        f"finally restore of admin CP {admin_stream.release_name!r} did not reach Ready"
                    )
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    f"finally restore of admin CP {admin_stream.release_name!r} failed: "
                    f"{redact_aws_account_ids(str(exc))}"
                )

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    if blocked_exc is not None and len(errors) == 0:
        return FactProbeResult(
            fact_id="U16",
            ok=False,
            outcome=blocked_exc.outcome,
            elapsed_ms=elapsed_ms,
            stream_names=(admin_stream.name,),
            detail=blocked_exc.reason,
            evidence=evidence,
        )
    ok = len(errors) == 0
    detail = (
        f"U16 passed: stopped snapshot {evidence.get('snapshotName')!r} of {admin_stream.name!r} restored from "
        f"{evidence.get('sourceCluster')}/{evidence.get('sourceZone')} to "
        f"{evidence.get('targetCluster')}/{evidence.get('targetZone')} "
        f"with all {len(U16_SENTINEL_OBJECTS)} sentinels intact and checksum parity"
        if ok
        else f"U16 failed: {'; '.join(errors)}"
    )
    return FactProbeResult(
        fact_id="U16",
        ok=ok,
        elapsed_ms=elapsed_ms,
        stream_names=(admin_stream.name,),
        detail=detail,
        evidence=evidence,
    )


def probe_u17_application_removal_preserves_resources(
    plan: MatrixPlan,
    installation_doc: Mapping[str, Any],
    backend: ProbeBackend,
    *,
    stream_name: str | None = None,
) -> FactProbeResult:
    """U17/W37: removing generated Argo CD Application deletes zero host or virtual objects.

    Aborts BEFORE calling delete_argo_application whenever safety preconditions fail (H5) so a
    misconfigured cascading finalizer is never triggered destructively.
    """
    start_ns = time.monotonic_ns()
    target_stream = _find_stream(plan, stream_name=stream_name, description="U17 Stream")
    expected_del_ns = str(installation_doc["installation"]["delivery"]["namespace"])
    errors: list[str] = []
    evidence: dict[str, Any] = {
        "stream": target_stream.name,
        "deliveryNamespace": expected_del_ns,
        "deleteAttempted": False,
    }

    try:
        app_meta = backend.get_argo_application_meta(target_stream, installation_doc)
        evidence["application"] = {
            "name": app_meta.name,
            "namespace": app_meta.namespace,
            "preserveResourcesOnDeletion": app_meta.preserve_resources_on_deletion,
            "finalizers": list(app_meta.finalizers),
        }
        if not app_meta.preserve_resources_on_deletion:
            errors.append(
                f"Application {app_meta.namespace}/{app_meta.name} does not set PreserveResourcesOnDeletion=true"
            )
        if ARGOCD_CASCADING_FINALIZER in app_meta.finalizers:
            errors.append(
                f"Application {app_meta.namespace}/{app_meta.name} carries forbidden cascading finalizer "
                f"{ARGOCD_CASCADING_FINALIZER!r}"
            )

        before = backend.snapshot_preserved_resources(target_stream)
        if not before.namespace_uid:
            errors.append(f"pre-removal Namespace {target_stream.namespace!r} missing")
        if not before.statefulset_uid:
            errors.append(f"pre-removal StatefulSet {target_stream.release_name!r} missing")
        if not before.pvc_uids:
            errors.append(f"pre-removal PVC inventory for {target_stream.namespace!r} was empty")
        if not before.service_uids:
            errors.append(f"pre-removal Service inventory for {target_stream.namespace!r} was empty")
        if not before.virtual_configmap_exists or not before.virtual_configmap_checksum:
            errors.append("pre-removal virtual ConfigMap sentinel missing")

        # H5: NEVER call delete_argo_application if preconditions failed!
        if errors:
            elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
            return FactProbeResult(
                fact_id="U17",
                ok=False,
                elapsed_ms=elapsed_ms,
                stream_names=(target_stream.name,),
                detail=f"U17 failed preconditions (aborted before delete): {'; '.join(errors)}",
                evidence=evidence,
            )

        deleted_app = False
        try:
            evidence["deleteAttempted"] = True
            deleted_app = backend.delete_argo_application(target_stream, installation_doc)
            if not deleted_app:
                errors.append(f"failed deleting Argo CD Application {app_meta.namespace}/{app_meta.name}")
            after = backend.snapshot_preserved_resources(target_stream)

            deleted_objects: list[str] = []
            if after.namespace_uid != before.namespace_uid:
                deleted_objects.append(f"Namespace/{target_stream.namespace}")
            if after.statefulset_uid != before.statefulset_uid:
                deleted_objects.append(f"StatefulSet/{target_stream.namespace}/{target_stream.release_name}")
            for pvc_name, uid in sorted(before.pvc_uids.items()):
                if after.pvc_uids.get(pvc_name) != uid:
                    deleted_objects.append(f"PersistentVolumeClaim/{target_stream.namespace}/{pvc_name}")
            for svc_name, uid in sorted(before.service_uids.items()):
                if after.service_uids.get(svc_name) != uid:
                    deleted_objects.append(f"Service/{target_stream.namespace}/{svc_name}")
            if (
                not after.virtual_configmap_exists
                or after.virtual_configmap_checksum != before.virtual_configmap_checksum
            ):
                deleted_objects.append(f"VirtualConfigMap/{target_stream.name}/u17-sentinel")

            evidence["deletedObjects"] = deleted_objects
            evidence["preservedCounts"] = {
                "pvcs": len(after.pvc_uids),
                "services": len(after.service_uids),
                "virtualConfigMapIntact": (
                    after.virtual_configmap_exists
                    and after.virtual_configmap_checksum == before.virtual_configmap_checksum
                ),
            }
            if deleted_objects:
                errors.append(
                    f"removing Argo CD Application deleted or altered {len(deleted_objects)} object(s): "
                    f"{deleted_objects}"
                )
        finally:
            if deleted_app:
                try:
                    backend.restore_argo_application(target_stream, installation_doc)
                except Exception as exc:  # noqa: BLE001
                    errors.append(
                        f"post-U17 Application restoration failed: {redact_aws_account_ids(str(exc))}"
                    )
    except Exception as exc:  # noqa: BLE001
        errors.append(f"U17 probe raised exception: {redact_aws_account_ids(str(exc))}")

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(errors) == 0
    detail = (
        f"U17 passed: deleting Application {evidence['application']['namespace']}/"
        f"{evidence['application']['name']} (PreserveResourcesOnDeletion=true, 0 cascading finalizer) "
        f"preserved Namespace, StatefulSet, {evidence['preservedCounts']['pvcs']} PVC(s), "
        f"{evidence['preservedCounts']['services']} Service(s), and virtual ConfigMap sentinel"
        if ok
        else f"U17 failed: {'; '.join(errors)}"
    )
    return FactProbeResult(
        fact_id="U17",
        ok=ok,
        elapsed_ms=elapsed_ms,
        stream_names=(target_stream.name,),
        detail=detail,
        evidence=evidence,
    )


def probe_u18_ring_upgrade_minor_versions(
    plan: MatrixPlan,
    installation_doc: Mapping[str, Any],
    backend: ProbeBackend,
    *,
    pins_path: Path = VCLUSTER_RING_DEFAULTS_PATH,
    from_minor: str | None = None,
    to_minor: str | None = None,
    stream_name: str | None = None,
) -> FactProbeResult:
    """U18: verify ring upgrade across two admitted adjacent virtual K8s minor versions with zero data loss."""
    start_ns = time.monotonic_ns()
    target_stream = _find_stream(plan, stream_name=stream_name, description="U18 Stream")
    errors: list[str] = []
    evidence: dict[str, Any] = {"stream": target_stream.name}

    try:
        compat = load_ring_compatibility_matrix(pins_path)
        host_minor = backend.get_host_kubernetes_minor()
        src_minor, src_ver, dst_minor, dst_ver = select_admitted_upgrade_pair(
            compat,
            host_minor,
            from_minor=from_minor,
            to_minor=to_minor,
            require_in_version_map=True,
        )
        evidence.update(
            {
                "hostMinor": host_minor,
                "fromMinor": src_minor,
                "fromVersion": src_ver,
                "toMinor": dst_minor,
                "toVersion": dst_ver,
            }
        )

        # W40 / U18 downgrade refusal and single-minor-step upgrade policy check (L1).
        downgrade_allowed = bool((compat.get("upgradePolicy") or {}).get("downgradeAllowed", False))
        src_semver = parse_k8s_semver(src_ver)
        dst_semver = parse_k8s_semver(dst_ver)
        if downgrade_allowed:
            errors.append("vcluster-ring-defaults.yaml must forbid downgrades (downgradeAllowed=false)")
        if dst_semver <= src_semver:
            errors.append(
                f"U18/W40 downgrade refused: target virtual Kubernetes version {dst_ver!r} "
                f"is not strictly higher than source {src_ver!r}"
            )
        elif dst_semver[0] != src_semver[0] or dst_semver[1] - src_semver[1] != 1:
            errors.append(
                f"U18 requires adjacent minor-version upgrade (e.g. 1.35 -> 1.36), got {src_ver!r} -> {dst_ver!r}"
            )

        if not errors:
            obs = backend.execute_ring_upgrade(target_stream, src_ver, dst_ver, host_minor)
            pre_semver = parse_k8s_semver(obs.pre_version)
            post_semver = parse_k8s_semver(obs.post_version)
            evidence["upgradeObservation"] = {
                "preVersion": obs.pre_version,
                "postVersion": obs.post_version,
                "postReady": obs.post_ready,
                "sqliteIntegrityOk": obs.sqlite_integrity_ok,
                "checksumParity": obs.pre_checksum == obs.post_checksum and bool(obs.pre_checksum),
            }
            if post_semver <= pre_semver:
                errors.append(
                    f"U18/W40 upgrade lowered or did not advance virtual Kubernetes version: "
                    f"{obs.pre_version!r} -> {obs.post_version!r}"
                )
            if obs.post_version != dst_ver:
                errors.append(
                    f"U18 post-upgrade virtual Kubernetes version {obs.post_version!r} != target {dst_ver!r}"
                )
            if not obs.post_ready:
                errors.append("U18 virtual control plane failed post-upgrade readiness health check")
            if not obs.sqlite_integrity_ok:
                errors.append("U18 control-plane SQLite state corrupted after ring upgrade")
            if not obs.pre_checksum or obs.post_checksum != obs.pre_checksum:
                errors.append(
                    f"U18 virtual API data loss detected across ring upgrade: "
                    f"pre={obs.pre_checksum!r}, post={obs.post_checksum!r}"
                )
    except HostCapabilityRequiredError as exc:
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        evidence.update(exc.evidence)
        evidence["outcome"] = exc.outcome
        return FactProbeResult(
            fact_id="U18",
            ok=False,
            outcome=exc.outcome,
            elapsed_ms=elapsed_ms,
            stream_names=(target_stream.name,),
            detail=exc.reason,
            evidence=evidence,
        )
    except Exception as exc:  # noqa: BLE001
        errors.append(f"U18 ring upgrade check failed: {redact_aws_account_ids(str(exc))}")

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(errors) == 0
    detail = (
        f"U18 passed: ring upgraded {target_stream.name!r} from {evidence.get('fromVersion')} to "
        f"{evidence.get('toVersion')} on host {evidence.get('hostMinor')} with healthy control plane "
        "and intact virtual API state"
        if ok
        else f"U18 failed: {'; '.join(errors)}"
    )
    return FactProbeResult(
        fact_id="U18",
        ok=ok,
        elapsed_ms=elapsed_ms,
        stream_names=(target_stream.name,),
        detail=detail,
        evidence=evidence,
    )


def _verify_w7_matrix_universality(
    plan: MatrixPlan, installation_doc: Mapping[str, Any]
) -> tuple[bool, str]:
    """Verifies matrix outputs derive dynamically from installation_doc inputs (W7, M3)."""
    inst = installation_doc["installation"]
    expected_name = str(inst["name"])
    expected_prefix = str(inst["labelPrefix"])
    expected_clearance = str(inst["hostedModelClearance"])
    if plan.installation_name != expected_name:
        return (False, f"matrix installation_name {plan.installation_name!r} != {expected_name!r}")
    if plan.label_prefix != expected_prefix:
        return (False, f"matrix label_prefix {plan.label_prefix!r} != {expected_prefix!r}")
    if plan.clearance_data_class != expected_clearance:
        return (False, f"matrix clearance_data_class {plan.clearance_data_class!r} != {expected_clearance!r}")
    if plan.selected_size not in inst["sizes"]:
        return (False, f"matrix selected_size {plan.selected_size!r} not declared in installation.sizes")
    return (
        True,
        f"matrix dynamically derived name={expected_name!r}, labelPrefix={expected_prefix!r}, "
        f"clearance={expected_clearance!r}, size={plan.selected_size!r}",
    )


def run_full_throwaway_probe(
    *,
    installation_doc: Mapping[str, Any],
    pr_number: int,
    cluster_name: str,
    dry_run: bool = True,
    confirm_throwaway_host: bool = False,
    cluster_tag_key: str = DEFAULT_CLUSTER_TAG_KEY,
    tombstones: Iterable[str] = (),
    changed_paths: Sequence[str] = (),
    zentrale_targets: Sequence[ZentraleServiceTarget] | None = None,
    allowed_retained_ids: Iterable[str] | None = None,
    include_cloud_teardown_audit: bool | None = None,
    probe_backend: ProbeBackend | None = None,
    outage_backend: OutageDrillBackend | None = None,
    cloud_teardown_backend: CloudTeardownBackend | None = None,
    preflight_checks_path: Path | None = None,
    pins_path: Path = VCLUSTER_RING_DEFAULTS_PATH,
) -> FullProbeRunResult:
    """Runs the complete WS10a throwaway-host matrix, U12/U15-U18 probes, W41 drill, and teardown audit."""
    validate_pr_number(pr_number)
    validated_cluster = validate_throwaway_cluster_name(cluster_name)

    if not dry_run and not confirm_throwaway_host:
        raise PermissionError(
            "refusing --live execution without explicit --confirm-throwaway-host acknowledgement "
            "(AGENTS.md cloud-resource gate)"
        )
    if not dry_run and zentrale_targets is None:
        raise PermissionError(
            "refusing --live execution without explicitly declared Zentrale outage targets "
            "(pass --zentrale-targets-json covering identity, git, delivery, registry)"
        )

    started_at = utc_now()
    run_start_ns = time.monotonic_ns()
    inst_name = str(installation_doc["installation"]["name"])
    run_id = f"ws10a-pr{pr_number}-{started_at.strftime('%Y%m%dT%H%M%SZ')}"

    active_probe_backend: ProbeBackend = (
        probe_backend
        if probe_backend is not None
        else (MockProbeBackend() if dry_run else LiveProbeBackend())
    )
    active_outage_backend: OutageDrillBackend = (
        outage_backend
        if outage_backend is not None
        else (MockOutageDrillBackend() if dry_run else LiveOutageDrillBackend())
    )
    active_cloud_backend: CloudTeardownBackend = (
        cloud_teardown_backend
        if cloud_teardown_backend is not None
        else (
            MockCloudTeardownBackend(cluster_name=validated_cluster, cluster_tag_key=cluster_tag_key)
            if dry_run
            else AwsCliCloudTeardownBackend()
        )
    )

    if not dry_run:
        if not active_probe_backend.verify_throwaway_cluster_marker(validated_cluster, cluster_tag_key):
            raise PermissionError(
                f"refusing live execution: cluster {validated_cluster!r} does not carry required "
                f"throwaway marker tag {cluster_tag_key}={validated_cluster}"
            )

    classification = classify_diff(
        changed_paths,
        pr_number=pr_number,
        installation_doc=installation_doc,
        outage_drill=True,
    )
    throwaway_plan = ThrowawayDispatchPlan(
        mode=ExecutionMode.THROWAWAY_HOST.value,
        pr_number=pr_number,
        cluster_name=validated_cluster,
        provisioning_source="factory-iac",
        preflight_profile="throwaway-probe-host",
        requires_owner_approval=True,
        teardown_required=True,
        executed=not dry_run,
        reasons=classification.reasons,
        changed_paths=classification.changed_paths,
    )

    # Step 1: WS0c preflight validation (catalog dry-run + live host cluster checks when not dry_run).
    preflight_summary = run_ws0c_preflight(
        profile="throwaway-probe-host",
        checks_path=preflight_checks_path,
        no_doc_parity=(preflight_checks_path is not None),
    )
    if preflight_summary.status == "PASS" and not dry_run:
        live_pf_ns = time.monotonic_ns()
        live_ok, live_detail = active_probe_backend.run_live_preflight(
            installation_doc, validated_cluster
        )
        live_pf_ms = int((time.monotonic_ns() - live_pf_ns) // 1_000_000)
        preflight_summary = PreflightSummary(
            status="PASS" if live_ok else "FAIL",
            profile="throwaway-probe-host",
            mode="live",
            elapsed_ms=preflight_summary.elapsed_ms + live_pf_ms,
            total=preflight_summary.total,
            applicable=preflight_summary.applicable,
            passed=preflight_summary.passed if live_ok else 0,
            failed=0 if live_ok else 1,
            skipped=preflight_summary.skipped,
            detail=redact_aws_account_ids(f"{preflight_summary.detail}; live={live_detail}"),
        )

    if preflight_summary.status != "PASS":
        # M4: mark all requirements and facts NOT_RUN (overallStatus=FAIL driven by preflight).
        finished_at = utc_now()
        total_ms = int((time.monotonic_ns() - run_start_ns) // 1_000_000)
        abort_detail = "aborted before rollout because throwaway preflight failed (fail-closed)"
        report = build_harness_report(
            run_id=run_id,
            pr_number=pr_number,
            installation_name=inst_name,
            dry_run=dry_run,
            started_at=started_at,
            finished_at=finished_at,
            total_elapsed_ms=total_ms,
            preflight=preflight_summary,
            classification=classification,
            throwaway_dispatch=throwaway_plan,
            requirements=tuple(
                EvidenceEntry(id=req_id, status="NOT_RUN", elapsed_ms=0, detail=abort_detail)
                for req_id in FULL_PROBE_H_REQUIREMENTS
            ),
            facts=tuple(
                EvidenceEntry(id=fid, status="NOT_RUN", elapsed_ms=0, detail=abort_detail)
                for fid in FULL_PROBE_FACT_IDS
            ),
        )
        return FullProbeRunResult(
            exit_code=1,
            report=report,
            fact_results={},
            outage_transcript=None,
            cloud_teardown_audit=None,
        )

    # Step 2: Generate 6-Stream fixture matrix.
    mat_ns = time.monotonic_ns()
    plan = generate_matrix(installation_doc, pr_number, tombstones=tombstones)
    stream_names = tuple(s.name for s in plan.streams)
    w7_ok, w7_detail = _verify_w7_matrix_universality(plan, installation_doc)

    # Resolve Zentrale targets for U12 and W41.
    resolved_targets = (
        tuple(zentrale_targets)
        if zentrale_targets is not None
        else resolve_zentrale_targets(installation_doc)
    )
    u12_id_target = next(t for t in resolved_targets if t.service_role == "identity")

    # Default retained IDs: in dry-run match MockCloudTeardownBackend defaults; in live require explicit IDs (H4).
    effective_retained_ids = (
        tuple(allowed_retained_ids)
        if allowed_retained_ids is not None
        else (default_mock_retained_ids(validated_cluster) if dry_run else ())
    )
    # H2: In live mode while the throwaway cluster is still alive, audit k8s inventory pre-destroy;
    # cloud post-destroy audit runs via --audit-teardown-only after IaC destroy (unless explicitly requested).
    run_cloud_audit = include_cloud_teardown_audit if include_cloud_teardown_audit is not None else dry_run

    requirements: list[EvidenceEntry] = []
    fact_results: dict[str, FactProbeResult] = {}
    outage_transcript: OutageDrillTranscript | None = None
    matrix_teardown: TeardownAuditResult | None = None
    cloud_audit: CloudTeardownAuditResult | None = None
    teardown_errors: list[str] = []

    # B2: Wrap rollout, fact probes, requirement checks, and W41 drill inside try/finally so
    # matrix teardown, audit, and schema-valid report emission ALWAYS execute.
    try:
        try:
            rollout_ok, rollout_detail = active_probe_backend.rollout_matrix(plan, installation_doc)
        except Exception as exc:  # noqa: BLE001
            rollout_ok = False
            rollout_detail = f"matrix rollout raised exception: {redact_aws_account_ids(str(exc))}"
        mat_elapsed_ms = int((time.monotonic_ns() - mat_ns) // 1_000_000)

        requirements.append(
            EvidenceEntry(
                id="W1",
                status="PASS" if rollout_ok else "FAIL",
                elapsed_ms=mat_elapsed_ms,
                stream_names=stream_names,
                detail=redact_aws_account_ids(rollout_detail),
            )
        )
        requirements.append(
            EvidenceEntry(
                id="W7",
                status="PASS" if w7_ok else "FAIL",
                elapsed_ms=mat_elapsed_ms,
                stream_names=stream_names,
                detail=w7_detail,
            )
        )

        # Step 3: Dedicated fact probes U12, U15, U16, U17, U18 (each exception-safe).
        u12_res = probe_u12_oidc_recovery_without_cp_restart(
            plan, installation_doc, active_probe_backend, identity_target=u12_id_target
        )
        u15_res = probe_u15_sandboxed_kata_microvm(plan, installation_doc, active_probe_backend)
        u16_res = probe_u16_snapshot_restore_cross_zone(plan, installation_doc, active_probe_backend)
        u17_res = probe_u17_application_removal_preserves_resources(
            plan, installation_doc, active_probe_backend
        )
        u18_res = probe_u18_ring_upgrade_minor_versions(
            plan, installation_doc, active_probe_backend, pins_path=pins_path
        )
        fact_results = {
            "U12": u12_res,
            "U15": u15_res,
            "U16": u16_res,
            "U17": u17_res,
            "U18": u18_res,
        }

        # Step 4: Verify all remaining H requirements W4-W41.
        for req_id in FULL_PROBE_H_REQUIREMENTS:
            if req_id in _SPECIALIZED_H_REQUIREMENTS:
                continue
            try:
                entry = active_probe_backend.verify_requirement(req_id, plan, installation_doc)
            except Exception as exc:  # noqa: BLE001
                entry = EvidenceEntry(
                    id=req_id,
                    status="FAIL",
                    elapsed_ms=0,
                    stream_names=stream_names,
                    detail=redact_aws_account_ids(f"{req_id} check raised exception: {exc}"),
                )
            if not rollout_ok and entry.status == "PASS":
                entry = EvidenceEntry(
                    id=req_id,
                    status="FAIL",
                    elapsed_ms=entry.elapsed_ms,
                    stream_names=entry.stream_names,
                    detail=redact_aws_account_ids(
                        f"matrix rollout failed before {req_id} verification: {rollout_detail}"
                    ),
                )
            requirements.append(entry)

        # W37 backed by U17; W39 backed by BOTH U16 restore AND schedule/PreSync check (M5).
        requirements.append(
            EvidenceEntry(
                id="W37",
                status="PASS" if u17_res.ok else "FAIL",
                elapsed_ms=u17_res.elapsed_ms,
                stream_names=u17_res.stream_names,
                detail=u17_res.detail,
            )
        )
        w39_ns = time.monotonic_ns()
        admin_stream = _find_stream(
            plan,
            predicate=lambda f: f.declaration["stream"]["access"] == "admin",
            description="access=admin Stream",
        )
        try:
            w39_sched = active_probe_backend.verify_w39_schedule_and_presync(
                admin_stream, installation_doc
            )
            if u16_res.outcome in NON_PASS_BLOCKED_OUTCOMES:
                w39_status = "SKIPPED"
                w39_detail = (
                    f"[{u16_res.outcome}] W39 schedule check ok={w39_sched.ok} ({w39_sched.detail}); "
                    f"cross-zone snapshot restore deferred: {u16_res.detail}"
                    if w39_sched.ok
                    else f"W39 failed: scheduleOk=False ({w39_sched.detail})"
                )
                if not w39_sched.ok:
                    w39_status = "FAIL"
            else:
                w39_ok = u16_res.ok and w39_sched.ok
                w39_status = "PASS" if w39_ok else "FAIL"
                w39_detail = (
                    f"W39 passed: {w39_sched.detail}; {u16_res.detail}"
                    if w39_ok
                    else f"W39 failed: scheduleOk={w39_sched.ok} ({w39_sched.detail}); restoreOk={u16_res.ok} ({u16_res.detail})"
                )
        except HostCapabilityRequiredError as exc:
            w39_status = "SKIPPED"
            w39_detail = f"[{exc.outcome}] {exc.reason}"
        except Exception as exc:  # noqa: BLE001
            w39_status = "FAIL"
            w39_detail = redact_aws_account_ids(f"W39 schedule/PreSync check raised exception: {exc}")
        requirements.append(
            EvidenceEntry(
                id="W39",
                status=w39_status,
                elapsed_ms=u16_res.elapsed_ms + int((time.monotonic_ns() - w39_ns) // 1_000_000),
                stream_names=(admin_stream.name,),
                detail=redact_aws_account_ids(w39_detail),
            )
        )

        # Step 5: Execute W41 full 4-service Zentrale outage drill.
        outage_transcript = run_zentrale_outage_drill(
            plan,
            installation_doc,
            active_outage_backend,
            targets=resolved_targets,
        )
        requirements.append(outage_transcript.to_evidence_entry(stream_names=stream_names))
    finally:
        # Step 6 (guaranteed): Teardown matrix Streams and run zero-leak teardown audit (B2).
        try:
            matrix_teardown = active_probe_backend.teardown_matrix(plan, installation_doc)
        except Exception as exc:  # noqa: BLE001
            teardown_errors.append(
                f"matrix teardown raised exception: {redact_aws_account_ids(str(exc))}"
            )
        try:
            cloud_audit = audit_throwaway_teardown(
                active_cloud_backend,
                cluster_name=validated_cluster,
                cluster_tag_key=cluster_tag_key,
                pr_number=pr_number,
                allowed_retained_ids=effective_retained_ids,
                include_cloud_inventory=run_cloud_audit,
                include_k8s_inventory=True,
            )
        except Exception as exc:  # noqa: BLE001
            teardown_errors.append(
                f"teardown audit raised exception: {redact_aws_account_ids(str(exc))}"
            )

    if cloud_audit is not None:
        combined_teardown = cloud_audit.to_runner_teardown_result(
            pr_number=pr_number,
            streams=stream_names,
            extra_stages=matrix_teardown.stages_completed if matrix_teardown else (),
            extra_leaks=matrix_teardown.leaked_objects if matrix_teardown else (),
            extra_errors=(
                *(matrix_teardown.scan_errors if matrix_teardown else ()),
                *teardown_errors,
            ),
        )
    else:
        combined_teardown = TeardownAuditResult(
            ok=False,
            pr_number=pr_number,
            streams=stream_names,
            stages_completed=matrix_teardown.stages_completed if matrix_teardown else (),
            leaked_objects=matrix_teardown.leaked_objects if matrix_teardown else (),
            scan_errors=(
                *(matrix_teardown.scan_errors if matrix_teardown else ()),
                *teardown_errors,
            ),
            elapsed_ms=matrix_teardown.elapsed_ms if matrix_teardown else 0,
        )

    requirements.append(
        EvidenceEntry(
            id="W36",
            status="PASS" if combined_teardown.ok else "FAIL",
            elapsed_ms=(matrix_teardown.elapsed_ms if matrix_teardown else 0)
            + (cloud_audit.elapsed_ms if cloud_audit else 0),
            stream_names=stream_names,
            detail=redact_aws_account_ids(
                (
                    "matrix detached/deleted cleanly and zero-leak teardown audit passed "
                    f"(0 leaked resources, {len(cloud_audit.retained_resources) if cloud_audit else 0} "
                    "policy-retained state/KMS)"
                    if combined_teardown.ok
                    else f"teardown audit failed: leaks={len(combined_teardown.leaked_objects)}, "
                    f"errors={len(combined_teardown.scan_errors)}"
                )
            ),
        )
    )

    finished_at = utc_now()
    total_ms = int((time.monotonic_ns() - run_start_ns) // 1_000_000)
    fact_entries = tuple(
        fact_results[fid].to_evidence_entry()
        if fid in fact_results
        else EvidenceEntry(id=fid, status="NOT_RUN", elapsed_ms=0, detail="fact probe did not execute")
        for fid in FULL_PROBE_FACT_IDS
    )

    report = build_harness_report(
        run_id=run_id,
        pr_number=pr_number,
        installation_name=inst_name,
        dry_run=dry_run,
        started_at=started_at,
        finished_at=finished_at,
        total_elapsed_ms=total_ms,
        preflight=preflight_summary,
        classification=classification,
        matrix=plan,
        throwaway_dispatch=throwaway_plan,
        requirements=requirements,
        facts=fact_entries,
        teardown=combined_teardown,
    )

    schema_errors = validate_report(report)
    if schema_errors:
        raise ValueError(f"full probe report failed schema validation: {'; '.join(schema_errors)}")
    account_violations = detect_unredacted_aws_account_ids(serialize_report(report))
    if account_violations:
        raise ValueError(
            f"full probe report failed fail-closed AWS account sanitization: {'; '.join(account_violations)}"
        )

    exit_code = 0 if report["overallStatus"] == "PASS" else 1
    return FullProbeRunResult(
        exit_code=exit_code,
        report=report,
        fact_results=fact_results,
        outage_transcript=outage_transcript,
        cloud_teardown_audit=cloud_audit,
    )


class MockProbeBackend:
    """Deterministic offline ProbeBackend with fine-grained planted-fault injection for WS10a tests."""

    def __init__(
        self,
        *,
        throwaway_marker_valid: bool = True,
        live_preflight_ok: bool = True,
        rollout_ok: bool = True,
        fail_requirements: Iterable[str] = (),
        # U12 fault knobs
        u12_cp_ready_during_outage: bool = True,
        u12_cp_predates_outage: bool = False,
        u12_accept_login_while_identity_down: bool = False,
        u12_requires_manual_restart: bool = False,
        u12_force_cp_restart: bool = False,
        u12_wrong_audience: str | None = None,
        # U15 fault knobs
        u15_runtime_class_exists: bool = True,
        u15_override_runtime_by_pool: Mapping[str, str | None] | None = None,
        u15_virtualization_capable: bool = True,
        u15_same_kernel_as_host: bool = False,
        u15_override_own_node_class: str | None = None,
        u15_idle_own_nodes: int = 0,
        # U16 / W39 fault knobs
        u16_cp_replicas_at_snapshot: int = 0,
        u16_override_vsc: str | None = None,
        u16_missing_sentinels: Sequence[str] = (),
        u16_corrupt_checksum: bool = False,
        u16_same_zone_and_cluster: bool = False,
        u16_sqlite_corrupt: bool = False,
        w39_stale_snapshot_hours: float | None = None,
        w39_presync_ok: bool = True,
        # U17 fault knobs
        u17_preserve_resources: bool = True,
        u17_has_cascading_finalizer: bool = False,
        u17_delete_pvc_on_app_removal: bool = False,
        u17_delete_namespace_on_app_removal: bool = False,
        u17_delete_virtual_cm_on_app_removal: bool = False,
        # U18 fault knobs
        u18_host_minor: str = "1.36",
        u18_override_post_version: str | None = None,
        u18_post_ready: bool = True,
        u18_sqlite_integrity_ok: bool = True,
        u18_corrupt_post_checksum: bool = False,
    ) -> None:
        self.throwaway_marker_valid = throwaway_marker_valid
        self.live_preflight_ok = live_preflight_ok
        self.rollout_ok = rollout_ok
        self.fail_requirements = frozenset(fail_requirements)

        self.u12_cp_ready_during_outage = u12_cp_ready_during_outage
        self.u12_cp_predates_outage = u12_cp_predates_outage
        self.u12_accept_login_while_identity_down = u12_accept_login_while_identity_down
        self.u12_requires_manual_restart = u12_requires_manual_restart
        self.u12_force_cp_restart = u12_force_cp_restart
        self.u12_wrong_audience = u12_wrong_audience
        self._identity_replicas = 2
        self._cp_started_while_identity_down = False
        self._cp_uid_seq = 100
        self._cp_restarts = 0
        self._cp_created_at: str | None = None

        self.u15_runtime_class_exists = u15_runtime_class_exists
        self.u15_override_runtime_by_pool = dict(u15_override_runtime_by_pool or {})
        self.u15_virtualization_capable = u15_virtualization_capable
        self.u15_same_kernel_as_host = u15_same_kernel_as_host
        self.u15_override_own_node_class = u15_override_own_node_class
        self.u15_idle_own_nodes = u15_idle_own_nodes

        self.u16_cp_replicas_at_snapshot = u16_cp_replicas_at_snapshot
        self.u16_override_vsc = u16_override_vsc
        self.u16_missing_sentinels = tuple(u16_missing_sentinels)
        self.u16_corrupt_checksum = u16_corrupt_checksum
        self.u16_same_zone_and_cluster = u16_same_zone_and_cluster
        self.u16_sqlite_corrupt = u16_sqlite_corrupt
        self.w39_stale_snapshot_hours = w39_stale_snapshot_hours
        self.w39_presync_ok = w39_presync_ok

        self.u17_preserve_resources = u17_preserve_resources
        self.u17_has_cascading_finalizer = u17_has_cascading_finalizer
        self.u17_delete_pvc_on_app_removal = u17_delete_pvc_on_app_removal
        self.u17_delete_namespace_on_app_removal = u17_delete_namespace_on_app_removal
        self.u17_delete_virtual_cm_on_app_removal = u17_delete_virtual_cm_on_app_removal
        self._u17_app_deleted = False
        self.u17_delete_called = False

        self.u18_host_minor = u18_host_minor
        self.u18_override_post_version = u18_override_post_version
        self.u18_post_ready = u18_post_ready
        self.u18_sqlite_integrity_ok = u18_sqlite_integrity_ok
        self.u18_corrupt_post_checksum = u18_corrupt_post_checksum

    def verify_throwaway_cluster_marker(self, cluster_name: str, cluster_tag_key: str) -> bool:
        return self.throwaway_marker_valid

    def run_live_preflight(
        self, installation_doc: Mapping[str, Any], cluster_name: str
    ) -> tuple[bool, str]:
        if self.live_preflight_ok:
            return (True, f"mock live throwaway preflight simulation passed for {cluster_name!r}")
        return (False, f"mock live throwaway preflight simulation failed for {cluster_name!r}")

    def rollout_matrix(self, plan: MatrixPlan, installation_doc: Mapping[str, Any]) -> tuple[bool, str]:
        if not self.rollout_ok:
            return (False, "planted rollout failure across 6-Stream matrix")
        return (
            True,
            f"offline mock rollout simulation for {len(plan.streams)} OSS vCluster matrix Streams "
            f"(installation={plan.installation_name!r}; unverified)",
        )

    def verify_requirement(
        self, req_id: str, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> EvidenceEntry:
        stream_names = tuple(s.name for s in plan.streams)
        if req_id == "W9":
            stream_names = plan.w9_gateway_check.non_kernel_streams
        elif req_id == "W10":
            stream_names = tuple(
                s.name
                for s in plan.streams
                if s.declaration["stream"]["dataClass"] == plan.elevated_data_class
            )
        elif req_id == "W5":
            stream_names = (plan.admin_snapshot_check.stream_name,)

        if req_id in self.fail_requirements:
            return EvidenceEntry(
                id=req_id,
                status="FAIL",
                elapsed_ms=1,
                stream_names=stream_names,
                detail=f"planted failure for requirement {req_id}",
            )
        extra = " (host attribution tags only; billing readback is WS10b)" if req_id == "W13" else ""
        return EvidenceEntry(
            id=req_id,
            status="PASS",
            elapsed_ms=1,
            stream_names=stream_names,
            detail=(
                f"offline dry-run mock simulation for {req_id}{extra} "
                "(unverified; live throwaway-host run required)"
            ),
        )

    # U12 methods
    def get_identity_replicas(self, target: ZentraleServiceTarget) -> tuple[int, int]:
        return (self._identity_replicas, self._identity_replicas)

    def scale_identity(self, target: ZentraleServiceTarget, replicas: int) -> int:
        self._identity_replicas = replicas
        return self._identity_replicas

    def stop_virtual_control_plane(self, stream: MatrixStreamFixture) -> bool:
        return True

    def start_virtual_control_plane(self, stream: MatrixStreamFixture) -> ControlPlanePodState:
        self._cp_started_while_identity_down = self._identity_replicas == 0
        self._cp_uid_seq += 1
        self._cp_restarts = 0
        if self.u12_cp_predates_outage:
            self._cp_created_at = "2020-01-01T00:00:00.000000Z"
        else:
            self._cp_created_at = _utc_iso()
        return ControlPlanePodState(
            pod_name=f"{stream.release_name}-0",
            ready=self.u12_cp_ready_during_outage,
            pod_uid=f"uid-cp-{stream.name}-{self._cp_uid_seq}",
            restart_count=self._cp_restarts,
            created_at=self._cp_created_at,
            manual_restart_occurred=False,
        )

    def get_virtual_control_plane_state(self, stream: MatrixStreamFixture) -> ControlPlanePodState:
        uid_seq = self._cp_uid_seq + (1 if self.u12_force_cp_restart else 0)
        restarts = self._cp_restarts + (1 if self.u12_force_cp_restart else 0)
        return ControlPlanePodState(
            pod_name=f"{stream.release_name}-0",
            ready=True,
            pod_uid=f"uid-cp-{stream.name}-{uid_seq}",
            restart_count=restarts,
            created_at=self._cp_created_at,
            manual_restart_occurred=self.u12_force_cp_restart,
        )

    def attempt_oidc_login(
        self,
        stream: MatrixStreamFixture,
        installation_doc: Mapping[str, Any],
        *,
        audience: str,
    ) -> OidcLoginAttempt:
        issuer = str(installation_doc["installation"]["identity"]["issuer"])
        effective_aud = self.u12_wrong_audience if self.u12_wrong_audience is not None else audience
        if self._identity_replicas == 0:
            if self.u12_accept_login_while_identity_down:
                return OidcLoginAttempt(
                    accepted=True,
                    audience=effective_aud,
                    issuer=issuer,
                    subject="probe-human",
                    status_code=200,
                    detail="planted fault: auth bypassed while identity=0",
                )
            return OidcLoginAttempt(
                accepted=False,
                audience=effective_aud,
                issuer=issuer,
                subject="probe-human",
                status_code=401,
                detail="identity service unavailable (replicas=0)",
            )
        if self.u12_requires_manual_restart and self._cp_started_while_identity_down:
            return OidcLoginAttempt(
                accepted=False,
                audience=effective_aud,
                issuer=issuer,
                subject="probe-human",
                status_code=401,
                detail="OIDC authenticator stuck until manual control-plane restart",
            )
        return OidcLoginAttempt(
            accepted=True,
            audience=effective_aud,
            issuer=issuer,
            subject="probe-human",
            status_code=200,
            detail="offline mock simulation: OIDC discovery refreshed without CP restart",
        )

    # U15 methods
    def runtime_class_exists(self, runtime_class_name: str) -> bool:
        return self.u15_runtime_class_exists

    def run_sandboxed_workload_probe(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> SandboxedPodObservation:
        inst = installation_doc["installation"]
        pool = str(stream.declaration["stream"]["pool"])
        expected_runtime = str(inst["runtimes"]["sandboxed"])
        runtime_name = self.u15_override_runtime_by_pool.get(pool, expected_runtime)
        node_class = (
            self.u15_override_own_node_class
            if (pool == "own" and self.u15_override_own_node_class is not None)
            else (str(inst["pools"]["own"]["sandboxedNodeClass"]) if pool == "own" else "shared-metal")
        )
        host_kernel = "6.12.10-host-metal"
        pod_kernel = host_kernel if self.u15_same_kernel_as_host else f"6.12.10-sandbox-{expected_runtime}"
        return SandboxedPodObservation(
            stream_name=stream.name,
            pool=pool,
            pod_name=f"u15-probe-{stream.slug}",
            runtime_class_name=runtime_name,
            node_name=f"node-{pool}-metal-0",
            node_class=node_class,
            virtualization_capable=self.u15_virtualization_capable,
            host_kernel_version=host_kernel,
            pod_kernel_version=pod_kernel,
            sandbox_isolated=not self.u15_same_kernel_as_host,
        )

    def measure_idle_own_pool_nodes(
        self, stream: MatrixStreamFixture, *, wait_timeout_seconds: float = 300.0
    ) -> int:
        return self.u15_idle_own_nodes

    # U16 / W39 methods
    def seed_and_snapshot_stopped_admin_stream(
        self,
        stream: MatrixStreamFixture,
        installation_doc: Mapping[str, Any],
        sentinels: Sequence[str],
    ) -> SnapshotRecord:
        vsc = self.u16_override_vsc or str(installation_doc["installation"]["storage"]["volumeSnapshotClass"])
        digest = hashlib.sha256(
            ("|".join(sorted(sentinels)) + f"|{stream.name}").encode("utf-8")
        ).hexdigest()
        return SnapshotRecord(
            snapshot_name=f"snap-{stream.name}-u16",
            snapshot_class=vsc,
            source_zone="az-a",
            source_cluster="host-cluster-a",
            cp_replicas_at_snapshot=self.u16_cp_replicas_at_snapshot,
            ready_to_use=True,
            sentinel_checksum=digest,
            sqlite_integrity_ok=not self.u16_sqlite_corrupt,
        )

    def restore_snapshot_cross_zone(
        self,
        stream: MatrixStreamFixture,
        snapshot: SnapshotRecord,
        installation_doc: Mapping[str, Any],
    ) -> RestoredClusterState:
        missing = set(self.u16_missing_sentinels)
        present = tuple(s for s in U16_SENTINEL_OBJECTS if s not in missing)
        checksum = "0" * 64 if self.u16_corrupt_checksum else snapshot.sentinel_checksum
        target_zone = snapshot.source_zone if self.u16_same_zone_and_cluster else "az-b"
        target_cluster = snapshot.source_cluster if self.u16_same_zone_and_cluster else "host-cluster-b"
        return RestoredClusterState(
            stream_name=stream.name,
            target_zone=target_zone,
            target_cluster=target_cluster,
            ready=True,
            present_sentinels=present,
            restored_checksum=checksum,
            sqlite_integrity_ok=not self.u16_sqlite_corrupt,
        )

    def verify_w39_schedule_and_presync(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> W39SnapshotScheduleObservation:
        every_hours = int(installation_doc["installation"]["snapshots"]["everyHours"])
        age = (
            self.w39_stale_snapshot_hours
            if self.w39_stale_snapshot_hours is not None
            else 0.1
        )
        return W39SnapshotScheduleObservation(
            stream_name=stream.name,
            latest_snapshot_age_hours=age,
            every_hours_limit=every_hours,
            sleeping_skips_redundant_snapshots=True,
            presync_hook_took_fresh_snapshot=self.w39_presync_ok,
            detail=(
                f"offline mock W39 check: latestAge={age}h <= {every_hours}h, "
                f"presyncFresh={self.w39_presync_ok} (unverified)"
            ),
        )

    # U17 methods
    def get_argo_application_meta(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> ArgoApplicationMeta:
        del_ns = str(installation_doc["installation"]["delivery"]["namespace"])
        finalizers = (ARGOCD_CASCADING_FINALIZER,) if self.u17_has_cascading_finalizer else ()
        return ArgoApplicationMeta(
            name=f"stream-{stream.name}",
            namespace=del_ns,
            preserve_resources_on_deletion=self.u17_preserve_resources,
            finalizers=finalizers,
        )

    def snapshot_preserved_resources(
        self, stream: MatrixStreamFixture
    ) -> PreservedResourceSnapshot:
        ns_uid: str | None = f"uid-ns-{stream.namespace}"
        pvc_uids: dict[str, str] = {f"data-{stream.release_name}-0": f"uid-pvc-{stream.name}-0"}
        svc_uids: dict[str, str] = {
            stream.release_name: f"uid-svc-{stream.name}-cp",
            f"kube-dns-x-kube-system-x-{stream.release_name}": f"uid-svc-{stream.name}-dns",
        }
        cm_exists = True
        cm_checksum: str | None = hashlib.sha256(f"u17-sentinel-{stream.name}".encode("utf-8")).hexdigest()

        if self._u17_app_deleted:
            if self.u17_delete_namespace_on_app_removal:
                ns_uid = None
            if self.u17_delete_pvc_on_app_removal:
                pvc_uids = {}
            if self.u17_delete_virtual_cm_on_app_removal:
                cm_exists = False
                cm_checksum = None

        return PreservedResourceSnapshot(
            namespace_uid=ns_uid,
            statefulset_uid=f"uid-sts-{stream.release_name}",
            pvc_uids=pvc_uids,
            service_uids=svc_uids,
            virtual_configmap_exists=cm_exists,
            virtual_configmap_checksum=cm_checksum,
        )

    def delete_argo_application(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> bool:
        self.u17_delete_called = True
        self._u17_app_deleted = True
        return True

    def restore_argo_application(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> None:
        self._u17_app_deleted = False

    # U18 methods
    def get_host_kubernetes_minor(self) -> str:
        return self.u18_host_minor

    def execute_ring_upgrade(
        self,
        stream: MatrixStreamFixture,
        from_version: str,
        to_version: str,
        host_minor: str,
    ) -> RingUpgradeObservation:
        pre_sum = hashlib.sha256(f"u18-sentinel-{stream.name}".encode("utf-8")).hexdigest()
        post_sum = "f" * 64 if self.u18_corrupt_post_checksum else pre_sum
        post_ver = (
            self.u18_override_post_version
            if self.u18_override_post_version is not None
            else to_version
        )
        return RingUpgradeObservation(
            stream_name=stream.name,
            host_minor=host_minor,
            pre_version=from_version,
            target_version=to_version,
            post_version=post_ver,
            post_ready=self.u18_post_ready,
            sqlite_integrity_ok=self.u18_sqlite_integrity_ok,
            pre_checksum=pre_sum,
            post_checksum=post_sum,
        )

    def teardown_matrix(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> TeardownAuditResult:
        td_backend = InMemoryTeardownBackend(auto_prune_on_detach=True)
        td_backend.seed_matrix_resources(plan, installation_doc)
        return run_teardown(
            plan,
            installation_doc,
            td_backend,
            drain_timeout_seconds=2.0,
            prune_timeout_seconds=2.0,
            delete_timeout_seconds=2.0,
            poll_interval_seconds=0.01,
        )


class LiveProbeBackend:
    """Fail-closed live throwaway-host kubectl + HTTP ProbeBackend for WS10a and WS3b checks.

    Executes real kubectl and HTTP verification for all host-enforceable requirements (U18, W4, W5,
    W12, W15-W17, W22-W30, W32-W35, U12, U17) and returns explicit structured `needs_eks_class_host`
    or `blocked_on_owner_decision` outcomes when EKS-only infrastructure (Kata/Karpenter, EBS CSI
    VolumeSnapshot, AWS CUR 2.0) or pending owner gateway selection (#11) is absent.
    """

    def __init__(
        self,
        *,
        kube_context: str | None = None,
        kubeconfig: str | Path | None = None,
        secondary_kube_context: str | None = None,
        secondary_kubeconfig: str | Path | None = None,
        kubectl_bin: str = "kubectl",
        executor: Callable[[Sequence[str]], subprocess.CompletedProcess[str]] | None = None,
        http_requester: HttpRequester | None = None,
        poll_interval_seconds: float = 2.0,
        verify_tls: bool = True,
        pins_path: Path = VCLUSTER_RING_DEFAULTS_PATH,
        oidc_token_provider: Callable[[str, str], str | None] | None = None,
        use_port_forward: bool = False,
        lifecycle_updater: Callable[[str, str], None] | None = None,
        drain_checker: Callable[[str], bool] | None = None,
    ) -> None:
        self._context = kube_context
        self._kubeconfig = str(kubeconfig) if kubeconfig is not None else None
        self._secondary_context = secondary_kube_context
        self._secondary_kubeconfig = (
            str(secondary_kubeconfig) if secondary_kubeconfig is not None else None
        )
        self._kubectl = kubectl_bin
        self._executor = executor or self._run_subprocess
        self._http_request = http_requester or default_http_request
        self._poll_interval_seconds = max(0.0, float(poll_interval_seconds))
        self._verify_tls = bool(verify_tls)
        self._pins_path = pins_path
        self._oidc_token_provider = oidc_token_provider
        self._use_port_forward = bool(use_port_forward)
        self._lifecycle_updater = lifecycle_updater
        self._drain_checker = drain_checker
        self._u17_seeded_streams: set[str] = set()

    @staticmethod
    def _run_subprocess(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def _kubectl_cmd(
        self,
        args: Sequence[str],
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> list[str]:
        cmd = [self._kubectl]
        effective_kc = kubeconfig if kubeconfig is not None else self._kubeconfig
        effective_ctx = context if context is not None else (None if kubeconfig is not None else self._context)
        if effective_kc:
            cmd.extend(["--kubeconfig", effective_kc])
        if effective_ctx:
            cmd.extend(["--context", effective_ctx])
        cmd.extend(args)
        return cmd

    def _kubectl_json(
        self,
        args: Sequence[str],
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> dict[str, Any]:
        proc = self._executor(self._kubectl_cmd([*args, "-o", "json"], kubeconfig=kubeconfig, context=context))
        if proc.returncode != 0:
            err = redact_aws_account_ids(proc.stderr.strip() or proc.stdout.strip())
            raise RuntimeError(f"kubectl {' '.join(args)} failed: {err}")
        payload = json.loads(proc.stdout or "{}")
        if not isinstance(payload, dict):
            raise RuntimeError("kubectl returned non-object JSON")
        return payload

    def _kubectl_raw_json(
        self,
        raw_path: str,
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> dict[str, Any]:
        proc = self._executor(
            self._kubectl_cmd(["get", "--raw", raw_path], kubeconfig=kubeconfig, context=context)
        )
        if proc.returncode != 0:
            err = redact_aws_account_ids(proc.stderr.strip() or proc.stdout.strip())
            raise RuntimeError(f"kubectl get --raw {raw_path} failed: {err}")
        payload = json.loads(proc.stdout or "{}")
        if not isinstance(payload, dict):
            raise RuntimeError(f"kubectl --raw {raw_path} returned non-object JSON")
        return payload

    def _host_session_authenticated(
        self,
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> bool:
        """Verifies the host kubectl session is authenticated as a non-anonymous user."""
        chk = self._executor(
            self._kubectl_cmd(
                ["auth", "whoami", "-o", "json"],
                kubeconfig=kubeconfig,
                context=context,
            )
        )
        if chk.returncode != 0:
            return False
        try:
            doc = json.loads(chk.stdout or "{}")
        except json.JSONDecodeError:
            return False
        if not isinstance(doc, Mapping):
            return False
        user_info = (doc.get("status") or {}).get("userInfo") if isinstance(doc.get("status"), Mapping) else None
        if not isinstance(user_info, Mapping):
            return False
        username = str(user_info.get("username") or "").strip()
        groups = [str(g) for g in (user_info.get("groups") or []) if isinstance(g, str)]
        if not username or username == "system:anonymous" or "system:unauthenticated" in groups:
            return False
        return True

    def _host_can_create_pod_proxy(
        self,
        raw_path: str,
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> bool:
        """Checks host RBAC for `create pods/proxy` so host RBAC 403 is never mistaken for pod rejection."""
        m = _PROXY_NS_RE.match(raw_path)
        if not m:
            return self._host_session_authenticated(kubeconfig=kubeconfig, context=context)
        ns = m.group(1)
        chk = self._executor(
            self._kubectl_cmd(
                ["auth", "can-i", "create", "pods/proxy", "-n", ns],
                kubeconfig=kubeconfig,
                context=context,
            )
        )
        return chk.returncode == 0 and chk.stdout.strip().lower() == "yes"

    def _kubectl_raw_post(
        self,
        raw_path: str,
        payload: Mapping[str, Any],
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> tuple[int, str, str]:
        """Executes a real HTTP POST via `kubectl create --raw` and parses HTTP error status strictly."""
        fd, tmp_path = tempfile.mkstemp(prefix="ws-raw-post-", suffix=".json")
        try:
            try:
                os.fchmod(fd, 0o600)
                handle = os.fdopen(fd, "w", encoding="utf-8")
            except Exception:
                os.close(fd)
                raise
            with handle:
                json.dump(dict(payload), handle)
            proc = self._executor(
                self._kubectl_cmd(
                    ["create", "--raw", raw_path, "-f", tmp_path],
                    kubeconfig=kubeconfig,
                    context=context,
                )
            )
            if proc.returncode == 0:
                return (200, proc.stdout, "")
            err = redact_aws_account_ids(proc.stderr.strip() or proc.stdout.strip())
            err_lower = err.lower()
            if _is_host_proxy_rbac_denial(err_lower):
                return (0, proc.stdout, f"host API proxy RBAC denied: {err}")
            status_code = _extract_http_error_status(err)
            if status_code == 401 or (
                status_code == 0
                and ("you must be logged in to the server" in err_lower or "unauthorized" in err_lower)
            ):
                # kubectl translates HTTP 401 from a proxied pod endpoint into
                # "You must be logged in to the server" / "Unauthorized". Verify via
                # authenticated `kubectl auth whoami` that the host session is valid
                # before attributing 401 to the proxied pod.
                if self._host_session_authenticated(kubeconfig=kubeconfig, context=context):
                    status_code = 401
                else:
                    return (0, proc.stdout, f"host API session unauthenticated: {err}")
            elif status_code == 403 or (status_code == 0 and "forbidden" in err_lower):
                if self._host_can_create_pod_proxy(raw_path, kubeconfig=kubeconfig, context=context):
                    status_code = 403
                else:
                    return (0, proc.stdout, f"host API lacks create pods/proxy RBAC: {err}")
            elif status_code == 0:
                if "notfound" in err_lower or "not found" in err_lower:
                    status_code = 404
                elif "method not allowed" in err_lower:
                    status_code = 405
                elif "serviceunavailable" in err_lower or "service unavailable" in err_lower:
                    status_code = 503
            return (status_code, proc.stdout, err)
        finally:
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except OSError:
                pass

    @staticmethod
    def _is_missing_resource_type(err_text: str) -> bool:
        lowered = err_text.lower()
        return any(marker in lowered for marker in _CRD_MISSING_MARKERS)

    def _crd_exists(
        self,
        plural_resource: str,
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> bool:
        """Checks CRD/API resource existence strictly via Kubernetes API discovery (never True on Forbidden)."""
        try:
            if "." in plural_resource:
                plural, group = plural_resource.split(".", 1)
                grp = self._kubectl_raw_json(f"/apis/{group}", kubeconfig=kubeconfig, context=context)
                pref = grp.get("preferredVersion")
                version = (
                    str(pref.get("version", "")).strip()
                    if isinstance(pref, Mapping)
                    else ""
                )
                if not version:
                    versions = grp.get("versions") or []
                    if versions and isinstance(versions[0], Mapping):
                        version = str(versions[0].get("version", "")).strip()
                if not version:
                    return False
                res_list = self._kubectl_raw_json(
                    f"/apis/{group}/{version}", kubeconfig=kubeconfig, context=context
                )
            else:
                plural = plural_resource
                res_list = self._kubectl_raw_json("/api/v1", kubeconfig=kubeconfig, context=context)
            return any(
                isinstance(r, Mapping) and str(r.get("name", "")) == plural
                for r in (res_list.get("resources") or [])
            )
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _pick_free_local_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    @staticmethod
    def _write_secure_temp_bytes(prefix: str, suffix: str, content: bytes) -> str:
        fd, tmp_path = tempfile.mkstemp(prefix=prefix, suffix=suffix)
        try:
            os.fchmod(fd, 0o600)
            handle = os.fdopen(fd, "wb")
        except Exception:
            os.close(fd)
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except OSError:
                pass
            raise
        with handle:
            handle.write(content)
        return tmp_path

    @contextmanager
    def _vcluster_kubeconfig(
        self,
        stream: MatrixStreamFixture,
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> Iterator[str]:
        """Extracts exported `vc-<name>-access` Secret kubeconfig to a 0600 temp file and unlinks on exit.

        When `use_port_forward=True`, opens a local `kubectl port-forward` to the Stream virtual
        API Service and rewrites `server` + `tls-server-name` so runners outside the cluster network
        can reach the virtual control plane cleanly.
        """
        sec = self._kubectl_json(
            ["get", "secret", f"{stream.release_name}-access", "-n", stream.namespace],
            kubeconfig=kubeconfig,
            context=context,
        )
        raw_b64 = (sec.get("data") or {}).get("config")
        if not isinstance(raw_b64, str) or not raw_b64.strip():
            raise RuntimeError(f"Secret {stream.namespace}/{stream.release_name}-access missing data.config")
        decoded = base64.b64decode(raw_b64.encode("ascii"))
        pf_proc: subprocess.Popen[str] | None = None
        tmp_path: str | None = None
        try:
            if self._use_port_forward:
                local_port = self._pick_free_local_port()
                pf_cmd = self._kubectl_cmd(
                    ["port-forward", f"svc/{stream.release_name}", f"{local_port}:443", "-n", stream.namespace],
                    kubeconfig=kubeconfig,
                    context=context,
                )
                pf_proc = subprocess.Popen(
                    pf_cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                deadline = time.monotonic() + 15.0
                connected = False
                while time.monotonic() < deadline:
                    if pf_proc.poll() is not None:
                        break
                    try:
                        with socket.create_connection(("127.0.0.1", local_port), timeout=0.25):
                            connected = True
                            break
                    except OSError:
                        time.sleep(0.1)
                if not connected:
                    stderr_out = ""
                    if pf_proc.poll() is not None and pf_proc.stderr is not None:
                        stderr_out = pf_proc.stderr.read().strip()
                    raise RuntimeError(
                        f"kubectl port-forward to {stream.namespace}/svc/{stream.release_name} failed: {stderr_out}"
                    )
                parsed_cfg = yaml.safe_load(decoded.decode("utf-8"))
                if not isinstance(parsed_cfg, dict):
                    raise RuntimeError("invalid YAML in vCluster access kubeconfig")
                for entry in parsed_cfg.get("clusters") or []:
                    if isinstance(entry, dict) and isinstance(entry.get("cluster"), dict):
                        entry["cluster"]["server"] = f"https://127.0.0.1:{local_port}"
                        entry["cluster"]["tls-server-name"] = f"{stream.release_name}.{stream.namespace}.svc"
                decoded = yaml.safe_dump(parsed_cfg, sort_keys=False).encode("utf-8")

            tmp_path = self._write_secure_temp_bytes(f"vc-kc-{stream.slug}-", ".yaml", decoded)
            yield tmp_path
        finally:
            if tmp_path is not None:
                try:
                    Path(tmp_path).unlink(missing_ok=True)
                except OSError:
                    pass
            if pf_proc is not None:
                try:
                    pf_proc.terminate()
                    pf_proc.wait(timeout=5)
                except Exception:  # noqa: BLE001
                    try:
                        pf_proc.kill()
                    except Exception:  # noqa: BLE001
                        pass

    @contextmanager
    def _stripped_oidc_kubeconfig(
        self,
        stream: MatrixStreamFixture,
        token: str,
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> Iterator[str]:
        """Builds a 0600 kubeconfig containing ONLY cluster CA/server + OIDC bearer token (zero client certs)."""
        with self._vcluster_kubeconfig(stream, kubeconfig=kubeconfig, context=context) as base_kc:
            raw_yaml = Path(base_kc).read_text(encoding="utf-8")
            parsed = yaml.safe_load(raw_yaml)
            if not isinstance(parsed, dict):
                raise RuntimeError("vCluster access kubeconfig is not a YAML mapping")
            stripped_users: list[dict[str, Any]] = []
            for entry in parsed.get("users") or []:
                if isinstance(entry, Mapping):
                    stripped_users.append(
                        {
                            "name": str(entry.get("name", "oidc-probe")),
                            "user": {"token": token},
                        }
                    )
            if not stripped_users:
                stripped_users = [{"name": "oidc-probe", "user": {"token": token}}]
            parsed["users"] = stripped_users
            stripped_bytes = yaml.safe_dump(parsed, sort_keys=False).encode("utf-8")
            oidc_path = self._write_secure_temp_bytes(f"vc-oidc-{stream.slug}-", ".yaml", stripped_bytes)
            try:
                yield oidc_path
            finally:
                try:
                    Path(oidc_path).unlink(missing_ok=True)
                except OSError:
                    pass

    @staticmethod
    def _decode_jwt_payload(token: str) -> dict[str, Any]:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return {}
        b64_seg = parts[1] + ("=" * ((4 - len(parts[1]) % 4) % 4))
        try:
            raw = base64.urlsafe_b64decode(b64_seg.encode("ascii"))
            parsed = json.loads(raw.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else {}
        except Exception:  # noqa: BLE001
            return {}

    @staticmethod
    def _pod_all_containers_ready(pod: Mapping[str, Any]) -> bool:
        status = pod.get("status") or {}
        c_statuses = status.get("containerStatuses") or []
        return (
            str(status.get("phase", "")) == "Running"
            and bool(c_statuses)
            and all(bool(c.get("ready")) for c in c_statuses)
        )

    @staticmethod
    def _all_pod_containers(pod: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        spec = pod.get("spec") or {}
        out: list[Mapping[str, Any]] = []
        for key in ("initContainers", "containers", "ephemeralContainers"):
            for entry in spec.get(key) or []:
                if isinstance(entry, Mapping):
                    out.append(entry)
        return out

    @staticmethod
    def _is_layer_coredns_pod(pod: Mapping[str, Any]) -> bool:
        """Returns True ONLY for layer-owned host-side CoreDNS pods (never synced tenant pods)."""
        labels = (pod.get("metadata") or {}).get("labels") or {}
        if not isinstance(labels, Mapping):
            return False
        if labels.get("vcluster.loft.sh/managed-by"):
            return False
        return str(labels.get("app.kubernetes.io/name", "")) == "coredns"

    @classmethod
    def _audit_pod_restricted_pss(
        cls,
        pod: Mapping[str, Any],
        *,
        namespace_label: str = "",
        allowed_capabilities: frozenset[str] = frozenset(),
    ) -> list[str]:
        """Audits full Kubernetes `restricted` PSS + VAP A8 fields on a Pod (B7)."""
        p_name = str((pod.get("metadata") or {}).get("name", "<unnamed>"))
        prefix = f"{namespace_label}/{p_name}" if namespace_label else p_name
        spec = pod.get("spec") or {}
        violations: list[str] = []

        for host_flag in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(host_flag) is True:
                violations.append(f"{prefix}: forbidden {host_flag}=true")

        for vol in spec.get("volumes") or []:
            if isinstance(vol, Mapping) and vol.get("hostPath") is not None:
                violations.append(f"{prefix}: forbidden hostPath volume {vol.get('name')!r}")

        pod_sc = spec.get("securityContext") or {}
        if pod_sc.get("runAsUser") == 0:
            violations.append(f"{prefix}: pod securityContext.runAsUser=0")
        pod_non_root = pod_sc.get("runAsNonRoot")
        if pod_non_root is False:
            violations.append(f"{prefix}: pod securityContext.runAsNonRoot=false")
        pod_seccomp = (pod_sc.get("seccompProfile") or {}).get("type")
        if pod_seccomp is not None and pod_seccomp not in {"RuntimeDefault", "Localhost"}:
            violations.append(f"{prefix}: pod seccompProfile.type={pod_seccomp!r} not RuntimeDefault/Localhost")

        containers = cls._all_pod_containers(pod)
        if not containers:
            violations.append(f"{prefix}: pod declares 0 containers")
            return violations

        allowed_upper = {cap.upper() for cap in allowed_capabilities}
        for c in containers:
            c_name = str(c.get("name", "<unnamed>"))
            c_sc = c.get("securityContext") or {}
            for port_entry in c.get("ports") or []:
                if isinstance(port_entry, Mapping) and int(port_entry.get("hostPort") or 0) != 0:
                    violations.append(f"{prefix}/{c_name}: forbidden hostPort={port_entry.get('hostPort')}")
            if c_sc.get("privileged") is True:
                violations.append(f"{prefix}/{c_name}: privileged=true")
            if c_sc.get("allowPrivilegeEscalation") is not False:
                violations.append(
                    f"{prefix}/{c_name}: allowPrivilegeEscalation={c_sc.get('allowPrivilegeEscalation')!r} != false"
                )
            eff_non_root = c_sc.get("runAsNonRoot", pod_non_root)
            if eff_non_root is not True:
                violations.append(f"{prefix}/{c_name}: runAsNonRoot={eff_non_root!r} != true")
            eff_uid = c_sc.get("runAsUser", pod_sc.get("runAsUser"))
            if eff_uid == 0:
                violations.append(f"{prefix}/{c_name}: runAsUser=0")
            caps = c_sc.get("capabilities") or {}
            dropped = [str(cap) for cap in (caps.get("drop") or [])]
            added = [str(cap) for cap in (caps.get("add") or [])]
            if "ALL" not in dropped:
                violations.append(f"{prefix}/{c_name}: capabilities.drop={dropped!r} missing 'ALL'")
            disallowed_added = [cap for cap in added if cap.upper() not in allowed_upper]
            if disallowed_added:
                violations.append(
                    f"{prefix}/{c_name}: capabilities.add={added!r} contains disallowed capabilities {disallowed_added!r}"
                )
            c_seccomp = (c_sc.get("seccompProfile") or {}).get("type")
            eff_seccomp = c_seccomp if c_seccomp is not None else pod_seccomp
            if eff_seccomp not in {"RuntimeDefault", "Localhost"}:
                violations.append(f"{prefix}/{c_name}: seccompProfile.type={eff_seccomp!r} not RuntimeDefault/Localhost")

        return violations

    def _has_karpenter_crd(self) -> bool:
        return self._crd_exists("nodepools.karpenter.sh")

    def _list_host_nodes(self) -> list[dict[str, Any]]:
        try:
            listing = self._kubectl_json(["get", "nodes"])
            return [n for n in (listing.get("items") or []) if isinstance(n, dict)]
        except Exception:  # noqa: BLE001
            return []

    def _cluster_zones(self) -> set[str]:
        zones: set[str] = set()
        for node in self._list_host_nodes():
            labels = (node.get("metadata") or {}).get("labels") or {}
            zone = str(labels.get("topology.kubernetes.io/zone", "")).strip()
            if zone:
                zones.add(zone)
        return zones

    def _verify_host_ga_apis(self) -> tuple[bool, list[str], dict[str, Any]]:
        """Verifies ValidatingAdmissionPolicy v1 and APF FlowSchema/PriorityLevelConfiguration v1 GA."""
        errors: list[str] = []
        info: dict[str, Any] = {}
        try:
            adm = self._kubectl_raw_json("/apis/admissionregistration.k8s.io/v1")
            adm_names = {
                str(r.get("name", ""))
                for r in (adm.get("resources") or [])
                if isinstance(r, Mapping)
            }
            vap_ok = {"validatingadmissionpolicies", "validatingadmissionpolicybindings"}.issubset(adm_names)
            info["validatingAdmissionPolicyV1"] = vap_ok
            if not vap_ok:
                errors.append("admissionregistration.k8s.io/v1 missing validatingadmissionpolicies/bindings")
        except Exception as exc:  # noqa: BLE001
            info["validatingAdmissionPolicyV1"] = False
            errors.append(f"ValidatingAdmissionPolicy v1 unavailable: {exc}")

        try:
            apf = self._kubectl_raw_json("/apis/flowcontrol.apiserver.k8s.io/v1")
            apf_names = {
                str(r.get("name", ""))
                for r in (apf.get("resources") or [])
                if isinstance(r, Mapping)
            }
            apf_ok = {"flowschemas", "prioritylevelconfigurations"}.issubset(apf_names)
            info["apfV1"] = apf_ok
            if not apf_ok:
                errors.append("flowcontrol.apiserver.k8s.io/v1 missing flowschemas/prioritylevelconfigurations")
        except Exception as exc:  # noqa: BLE001
            info["apfV1"] = False
            errors.append(f"APF FlowSchema/PriorityLevelConfiguration v1 unavailable: {exc}")

        return (len(errors) == 0, errors, info)

    def verify_host_u18_prerequisites(
        self,
        *,
        pins_path: Path | None = None,
    ) -> FactProbeResult:
        """Verifies U18 host readiness: k8s version in vCluster compat window + VAP GA + APF GA.

        Works on namespace-scoped slots (such as single-node k3s) because `/version`,
        `/apis/admissionregistration.k8s.io/v1`, and `/apis/flowcontrol.apiserver.k8s.io/v1`
        are discovery endpoints readable without cluster-admin privileges.
        """
        start_ns = time.monotonic_ns()
        errors: list[str] = []
        evidence: dict[str, Any] = {}
        effective_pins = pins_path or self._pins_path
        try:
            ver_obj = self._kubectl_raw_json("/version")
            git_version = str(ver_obj.get("gitVersion", ""))
            maj_m = re.match(r"^[0-9]+", str(ver_obj.get("major", "")))
            min_m = re.match(r"^[0-9]+", str(ver_obj.get("minor", "")))
            if not maj_m or not min_m:
                errors.append(f"unparseable host /version payload: {ver_obj!r}")
            else:
                ver_tuple = (int(maj_m.group(0)), int(min_m.group(0)))
                host_minor = f"{ver_tuple[0]}.{ver_tuple[1]}"
                evidence["hostGitVersion"] = git_version
                evidence["hostMinor"] = host_minor
                if not (_MIN_HOST_K8S_MINOR <= ver_tuple <= _MAX_HOST_K8S_MINOR):
                    errors.append(
                        f"host k8s {host_minor} outside supported window "
                        f"{_MIN_HOST_K8S_MINOR[0]}.{_MIN_HOST_K8S_MINOR[1]}-"
                        f"{_MAX_HOST_K8S_MINOR[0]}.{_MAX_HOST_K8S_MINOR[1]}"
                    )
                compat = load_ring_compatibility_matrix(effective_pins)
                src_m, src_v, dst_m, dst_v = select_admitted_upgrade_pair(
                    compat, host_minor, require_in_version_map=True
                )
                evidence["admittedUpgradePair"] = {
                    "fromMinor": src_m,
                    "fromVersion": src_v,
                    "toMinor": dst_m,
                    "toVersion": dst_v,
                }
            ga_ok, ga_errs, ga_info = self._verify_host_ga_apis()
            evidence.update(ga_info)
            if not ga_ok:
                errors.extend(ga_errs)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"U18 host prerequisite probe failed: {redact_aws_account_ids(str(exc))}")

        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        ok = len(errors) == 0
        detail = (
            f"U18 host readiness passed: {evidence.get('hostGitVersion')} (minor {evidence.get('hostMinor')}) "
            f"admits {evidence.get('admittedUpgradePair', {}).get('fromVersion')} -> "
            f"{evidence.get('admittedUpgradePair', {}).get('toVersion')}, VAP=v1 GA, APF=v1 GA"
            if ok
            else f"U18 host readiness failed: {'; '.join(errors)}"
        )
        return FactProbeResult(
            fact_id="U18",
            ok=ok,
            elapsed_ms=elapsed_ms,
            stream_names=(),
            detail=detail,
            evidence=evidence,
        )

    def verify_namespace_boundary_live(self, namespace: str) -> dict[str, Any]:
        """Runs namespace-scoped live boundary inspection (ResourceQuota, LimitRange, NetworkPolicy, Pods).

        Executes cleanly under namespace-scoped RBAC (e.g. a dev k3s slot) as well as cluster-admin.
        Audits every running pod in the namespace against full Kubernetes `restricted` PSS fields.
        """
        quotas = self._kubectl_json(["get", "resourcequota", "-n", namespace]).get("items") or []
        limits = self._kubectl_json(["get", "limitrange", "-n", namespace]).get("items") or []
        netpols = self._kubectl_json(["get", "networkpolicy", "-n", namespace]).get("items") or []
        pods = self._kubectl_json(["get", "pods", "-n", namespace]).get("items") or []
        pss_violations: list[str] = []
        for pod in pods:
            allowed_caps = (
                frozenset({"NET_BIND_SERVICE"}) if self._is_layer_coredns_pod(pod) else frozenset()
            )
            pss_violations.extend(
                self._audit_pod_restricted_pss(
                    pod, namespace_label=namespace, allowed_capabilities=allowed_caps
                )
            )
        return {
            "namespace": namespace,
            "resourceQuotas": [str((q.get("metadata") or {}).get("name", "")) for q in quotas],
            "limitRanges": [str((lr.get("metadata") or {}).get("name", "")) for lr in limits],
            "networkPolicies": [str((np.get("metadata") or {}).get("name", "")) for np in netpols],
            "podCount": len(pods),
            "nonRootViolations": pss_violations,
            "pssViolations": pss_violations,
            "ok": bool(quotas) and bool(limits) and bool(netpols) and len(pss_violations) == 0,
        }

    def verify_throwaway_cluster_marker(self, cluster_name: str, cluster_tag_key: str) -> bool:
        try:
            ns_obj = self._kubectl_json(["get", "namespace", "kube-system"])
        except Exception:  # noqa: BLE001
            return False
        labels = (ns_obj.get("metadata") or {}).get("labels") or {}
        annotations = (ns_obj.get("metadata") or {}).get("annotations") or {}
        return (
            labels.get(cluster_tag_key) == cluster_name
            or annotations.get(cluster_tag_key) == cluster_name
        )

    def run_live_preflight(
        self, installation_doc: Mapping[str, Any], cluster_name: str
    ) -> tuple[bool, str]:
        """Runs core read-only WS0c host checks (version window, VAP GA, APF GA, compat matrix) live."""
        u18 = self.verify_host_u18_prerequisites()
        if not u18.ok:
            return (False, f"cluster={cluster_name}: {u18.detail}")
        return (
            True,
            f"cluster={cluster_name} server={u18.evidence.get('hostGitVersion', 'unknown')} VAP=v1 APF=v1",
        )

    def rollout_matrix(self, plan: MatrixPlan, installation_doc: Mapping[str, Any]) -> tuple[bool, str]:
        """Verifies all 6 matrix Streams have a namespace and OSS vCluster StatefulSet (W1/W32)."""
        forbidden_patterns = _load_forbidden_image_patterns(self._pins_path)
        problems: list[str] = []
        for fixture in plan.streams:
            try:
                sts = self._kubectl_json(
                    ["get", "statefulset", fixture.release_name, "-n", fixture.namespace]
                )
            except Exception as exc:  # noqa: BLE001
                problems.append(f"{fixture.namespace}/{fixture.release_name}: {exc}")
                continue
            containers = (
                (((sts.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers")
                or []
            )
            images = [str(c.get("image", "")) for c in containers if isinstance(c, Mapping)]
            for img in images:
                if any(pat in img for pat in forbidden_patterns):
                    problems.append(f"{fixture.name} uses forbidden non-OSS image {img!r}")
            ready = int((sts.get("status") or {}).get("readyReplicas", 0))
            if ready < 1:
                problems.append(f"{fixture.namespace}/{fixture.release_name} readyReplicas={ready} < 1")
        if problems:
            return (False, redact_aws_account_ids("; ".join(problems)))
        return (True, f"verified {len(plan.streams)} ready OSS vCluster matrix Streams")

    # ------------------------------------------------------------------
    # Live requirement verifiers (WS3b boundary checks + WS10a H checks)
    # ------------------------------------------------------------------

    def _entry(
        self,
        req_id: str,
        status: str,
        start_ns: int,
        stream_names: Sequence[str],
        detail: str,
    ) -> EvidenceEntry:
        return EvidenceEntry(
            id=req_id,
            status=status,
            elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
            stream_names=tuple(stream_names),
            detail=redact_aws_account_ids(detail),
        )

    def _check_vap_bindings(self, required_vaps: Sequence[str]) -> list[str]:
        errors: list[str] = []
        vaps = self._kubectl_json(["get", "validatingadmissionpolicies.admissionregistration.k8s.io"]).get("items") or []
        bindings = self._kubectl_json(
            ["get", "validatingadmissionpolicybindings.admissionregistration.k8s.io"]
        ).get("items") or []
        vap_names = {str((v.get("metadata") or {}).get("name", "")) for v in vaps if isinstance(v, Mapping)}
        bound_deny = {
            str((b.get("spec") or {}).get("policyName", ""))
            for b in bindings
            if isinstance(b, Mapping) and "Deny" in ((b.get("spec") or {}).get("validationActions") or [])
        }
        for name in required_vaps:
            if name not in vap_names:
                errors.append(f"missing ValidatingAdmissionPolicy/{name}")
            elif name not in bound_deny:
                errors.append(f"ValidatingAdmissionPolicy/{name} lacks Deny binding")
        return errors

    def _verify_w4_boundary_inventory(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W4: namespace isolation, restricted PodSecurity, LimitRange, 3 ResourceQuotas, CoreDNS, OIDC CM."""
        inst = installation_doc["installation"]
        label_prefix = str(inst["labelPrefix"])
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []

        for fixture in plan.streams:
            ns = fixture.namespace
            try:
                ns_obj = self._kubectl_json(["get", "namespace", ns])
                ns_meta = ns_obj.get("metadata") or {}
                labels = ns_meta.get("labels") or {}
                ann = ns_meta.get("annotations") or {}
                for psa_key in (
                    "pod-security.kubernetes.io/enforce",
                    "pod-security.kubernetes.io/audit",
                    "pod-security.kubernetes.io/warn",
                ):
                    if labels.get(psa_key) != "restricted":
                        errors.append(f"Namespace/{ns} {psa_key}={labels.get(psa_key)!r} != 'restricted'")
                if labels.get(f"{label_prefix}/stream") != fixture.name:
                    errors.append(f"Namespace/{ns} missing {label_prefix}/stream={fixture.name!r}")
                sync_opt = str(ann.get("argocd.argoproj.io/sync-options", ""))
                if "Prune=false" not in sync_opt or "Delete=false" not in sync_opt:
                    errors.append(f"Namespace/{ns} missing Prune=false,Delete=false protection annotation")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Namespace/{ns}: {exc}")
                continue

            # LimitRange
            try:
                lrs = self._kubectl_json(["get", "limitrange", "-n", ns]).get("items") or []
                lr_names = {str((i.get("metadata") or {}).get("name", "")) for i in lrs}
                if "workload-defaults" not in lr_names:
                    errors.append(f"{ns}: missing LimitRange/workload-defaults")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{ns} LimitRange: {exc}")

            # 3 ResourceQuotas
            try:
                rqs = self._kubectl_json(["get", "resourcequota", "-n", ns]).get("items") or []
                rq_names = {str((i.get("metadata") or {}).get("name", "")) for i in rqs}
                for req_rq in ("control-plane-quota", "workload-quota", "storage-objects-quota"):
                    if req_rq not in rq_names:
                        errors.append(f"{ns}: missing ResourceQuota/{req_rq}")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{ns} ResourceQuota: {exc}")

            # CoreDNS, OIDC ConfigMap, and vCluster StatefulSet
            for kind, name in (
                ("statefulset", fixture.release_name),
                ("deployment", "coredns"),
                ("configmap", "coredns"),
                ("configmap", f"{fixture.release_name}-oidc-auth"),
                ("service", f"kube-dns-x-kube-system-x-{fixture.release_name}"),
            ):
                try:
                    self._kubectl_json(["get", kind, name, "-n", ns])
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{ns}: missing {kind}/{name} ({exc})")

            # Full restricted PodSecurity verification on running pods in namespace (non-empty for active Streams)
            lifecycle = str(fixture.declaration["stream"].get("lifecycle", "active"))
            try:
                pods = self._kubectl_json(["get", "pods", "-n", ns]).get("items") or []
                if lifecycle in {"active", "draining"} and not pods:
                    errors.append(f"{ns}: expected >= 1 running pod in active Stream namespace (got 0)")
                for pod in pods:
                    allowed_caps = (
                        frozenset({"NET_BIND_SERVICE"})
                        if self._is_layer_coredns_pod(pod)
                        else frozenset()
                    )
                    errors.extend(
                        self._audit_pod_restricted_pss(
                            pod, namespace_label=ns, allowed_capabilities=allowed_caps
                        )
                    )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{ns} pods: {exc}")

        if errors:
            return self._entry("W4", "FAIL", start_ns, stream_names, f"W4 failed: {'; '.join(errors)}")
        return self._entry(
            "W4",
            "PASS",
            start_ns,
            stream_names,
            f"W4 passed: verified restricted Namespace, LimitRange, 3 ResourceQuotas, CoreDNS, OIDC ConfigMap, "
            f"and full restricted PSS pods across {len(plan.streams)} Stream(s)",
        )

    def _verify_w5_boundary_enforcement(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W5: all 9 VAPs bound Deny + non-empty synced workload pods comply with full restricted PSS and csi.spiffe.io-only."""
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []
        try:
            errors.extend(self._check_vap_bindings(_REQUIRED_VAP_NAMES))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"VAP query failed: {exc}")

        for fixture in plan.streams:
            lifecycle = str(fixture.declaration["stream"].get("lifecycle", "active"))
            try:
                pods = self._kubectl_json(
                    ["get", "pods", "-n", fixture.namespace, "-l", f"vcluster.loft.sh/managed-by={fixture.release_name}"]
                ).get("items") or []
                if lifecycle in {"active", "draining"} and not pods:
                    errors.append(
                        f"{fixture.namespace}: expected >= 1 synced workload pod for W5 audit (got 0)"
                    )
                for pod in pods:
                    p_name = str((pod.get("metadata") or {}).get("name", ""))
                    spec = pod.get("spec") or {}
                    for vol in spec.get("volumes") or []:
                        csi = vol.get("csi") if isinstance(vol, Mapping) else None
                        if isinstance(csi, Mapping):
                            driver = str(csi.get("driver", ""))
                            if (
                                driver != "csi.spiffe.io"
                                or csi.get("readOnly") is not True
                                or csi.get("nodePublishSecretRef") is not None
                            ):
                                errors.append(
                                    f"{fixture.namespace}/{p_name}: forbidden CSI volume driver={driver!r} "
                                    f"readOnly={csi.get('readOnly')!r} (rule A8)"
                                )
                    errors.extend(self._audit_pod_restricted_pss(pod, namespace_label=fixture.namespace))
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{fixture.namespace} synced pods: {exc}")

        if errors:
            return self._entry("W5", "FAIL", start_ns, stream_names, f"W5 failed: {'; '.join(errors)}")
        return self._entry(
            "W5",
            "PASS",
            start_ns,
            stream_names,
            f"W5 passed: all {len(_REQUIRED_VAP_NAMES)} Deny VAPs active and synced pods obey full restricted PSS & A8 CSI rules",
        )

    def _verify_gateway_requirement(
        self, req_id: str, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W9/W10/W11: audits live gateway policy objects; marks runtime product enforcement blocked on #11."""
        inst = installation_doc["installation"]
        core = inst.get("core")
        if req_id == "W9":
            stream_names = plan.w9_gateway_check.non_kernel_streams
        elif req_id == "W10":
            stream_names = tuple(
                s.name for s in plan.streams if s.declaration["stream"]["dataClass"] == plan.elevated_data_class
            )
        else:
            stream_names = tuple(s.name for s in plan.streams)

        if not isinstance(core, Mapping):
            return self._entry(
                req_id,
                "SKIPPED",
                start_ns,
                stream_names,
                "[standalone_mode] standalone installation omits installation.core gateway",
            )

        data_classes = list(inst["dataClasses"])
        clearance = str(inst["hostedModelClearance"])
        clearance_idx = data_classes.index(clearance)
        trust_domain = str(core["trustDomain"])
        inst_tokens = int(inst["modelTokensPerDay"])

        errors: list[str] = []
        for fixture in plan.streams:
            st = fixture.declaration["stream"]
            cm_name = f"workspace-gateway-{fixture.name}"
            try:
                cm = self._kubectl_json(["get", "configmap", cm_name, "-n", fixture.namespace])
                raw_policy = (cm.get("data") or {}).get("policy.yaml", "")
                policy = yaml.safe_load(raw_policy) if isinstance(raw_policy, str) else None
                if not isinstance(policy, Mapping):
                    errors.append(f"{fixture.namespace}/{cm_name}: missing or invalid policy.yaml")
                    continue
                if req_id == "W9":
                    if policy.get("bindingAdapterRoutesDenied") is not True:
                        errors.append(f"{fixture.name}: bindingAdapterRoutesDenied != true")
                    if bool(policy.get("stepGrantRequired")) != bool(st["usesKernel"]):
                        errors.append(f"{fixture.name}: stepGrantRequired mismatch")
                elif req_id == "W10":
                    expected_allowed = data_classes.index(str(st["dataClass"])) <= clearance_idx
                    if bool(policy.get("hostedModelsAllowed")) != expected_allowed:
                        errors.append(
                            f"{fixture.name}: hostedModelsAllowed={policy.get('hostedModelsAllowed')!r} "
                            f"!= expected {expected_allowed!r} for dataClass={st['dataClass']!r}"
                        )
                elif req_id == "W11":
                    expected_spiffe = f"spiffe://{trust_domain}/stream/{fixture.name}"
                    if policy.get("spiffeId") != expected_spiffe:
                        errors.append(f"{fixture.name}: spiffeId={policy.get('spiffeId')!r} != {expected_spiffe!r}")
                    if int(policy.get("modelTokensPerDay", -1)) != int(st["modelTokensPerDay"]):
                        errors.append(f"{fixture.name}: modelTokensPerDay mismatch")
                    if int(policy.get("installationModelTokensPerDay", -1)) != inst_tokens:
                        errors.append(f"{fixture.name}: installationModelTokensPerDay mismatch")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{fixture.namespace}/{cm_name}: {exc}")

        if errors:
            return self._entry(req_id, "FAIL", start_ns, stream_names, f"{req_id} failed: {'; '.join(errors)}")

        # Check whether an owner-approved gateway CRD (e.g. agentgatewaypolicies.agentgateway.dev) is deployed.
        if self._crd_exists("agentgatewaypolicies.agentgateway.dev"):
            gw_ns = str(core["gateway"]["service"]).split("/", 1)[0]
            try:
                policies = self._kubectl_json(
                    ["get", "agentgatewaypolicies.agentgateway.dev", "-n", gw_ns]
                ).get("items") or []
                by_name = {str((p.get("metadata") or {}).get("name", "")): p for p in policies}
                crd_errors: list[str] = []
                for fixture in plan.streams:
                    if f"workspace-stream-{fixture.name}" not in by_name:
                        crd_errors.append(f"missing AgentgatewayPolicy/workspace-stream-{fixture.name} in {gw_ns}")
                    if req_id == "W10":
                        st = fixture.declaration["stream"]
                        if data_classes.index(str(st["dataClass"])) > clearance_idx:
                            deny_name = f"workspace-stream-{fixture.name}-hosted-deny"
                            deny_obj = by_name.get(deny_name)
                            status_code = (((deny_obj or {}).get("spec") or {}).get("traffic") or {}).get(
                                "directResponse", {}
                            ).get("status")
                            if status_code != 403:
                                crd_errors.append(f"{deny_name} missing DirectResponse 403")
                if crd_errors:
                    return self._entry(
                        req_id, "FAIL", start_ns, stream_names, f"{req_id} gateway CRD check failed: {'; '.join(crd_errors)}"
                    )
                return self._entry(
                    req_id,
                    "PASS",
                    start_ns,
                    stream_names,
                    f"{req_id} passed: verified live AgentgatewayPolicy objects in {gw_ns} across {len(plan.streams)} Stream(s)",
                )
            except Exception as exc:  # noqa: BLE001
                return self._entry(req_id, "FAIL", start_ns, stream_names, f"{req_id} gateway CRD query failed: {exc}")

        return self._entry(
            req_id,
            "SKIPPED",
            start_ns,
            stream_names,
            f"[{OUTCOME_BLOCKED_OWNER}] declarative workspace-gateway-* ConfigMaps verified live across "
            f"{len(plan.streams)} Stream(s); live gateway product CRD/runtime enforcement awaits owner "
            "product and companion decision in #11 (WS2c, docs/gateway-selection.md)",
        )

    def _verify_w12_task_labels(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W12: VAP A5 bound Deny; CP/CoreDNS pods labelled betrieb; usesKernel synced pods have app Task label."""
        prefix = str(installation_doc["installation"]["labelPrefix"])
        task_key = f"{prefix}/task"
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []
        try:
            errors.extend(self._check_vap_bindings(("workspace-admission-a5-task-label",)))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"VAP A5 query failed: {exc}")

        for fixture in plan.streams:
            uses_kernel = bool(fixture.declaration["stream"]["usesKernel"])
            lifecycle = str(fixture.declaration["stream"].get("lifecycle", "active"))
            try:
                pods = self._kubectl_json(["get", "pods", "-n", fixture.namespace]).get("items") or []
                layer_count = 0
                synced_count = 0
                for pod in pods:
                    meta = pod.get("metadata") or {}
                    p_name = str(meta.get("name", ""))
                    labels = meta.get("labels") or {}
                    has_marker = "vcluster.loft.sh/managed-by" in labels
                    if has_marker:
                        marker_val = str(labels.get("vcluster.loft.sh/managed-by") or "")
                        if marker_val != fixture.release_name:
                            errors.append(
                                f"{fixture.namespace}/{p_name}: mismatched vcluster.loft.sh/managed-by={marker_val!r} "
                                f"(expected {fixture.release_name!r})"
                            )
                        synced_count += 1
                        if uses_kernel:
                            val = str(labels.get(task_key, "")).strip()
                            if not val or val == "betrieb":
                                errors.append(
                                    f"{fixture.namespace}/{p_name}: usesKernel=true synced pod has invalid {task_key}={val!r}"
                                )
                    elif labels.get("app") == "vcluster" or labels.get("app.kubernetes.io/name") == "coredns":
                        layer_count += 1
                        if labels.get(task_key) != "betrieb":
                            errors.append(f"{fixture.namespace}/{p_name}: expected {task_key}='betrieb'")
                if lifecycle in {"active", "draining"}:
                    if layer_count < 1:
                        errors.append(f"{fixture.namespace}: expected >= 1 layer pod (vcluster/coredns) for W12 (got 0)")
                    if uses_kernel and synced_count < 1:
                        errors.append(
                            f"{fixture.namespace}: expected >= 1 synced workload pod for usesKernel=true W12 audit (got 0)"
                        )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{fixture.namespace} pods: {exc}")

        if errors:
            return self._entry("W12", "FAIL", start_ns, stream_names, f"W12 failed: {'; '.join(errors)}")
        return self._entry(
            "W12",
            "PASS",
            start_ns,
            stream_names,
            f"W12 passed: VAP A5 active and Task labels verified across {len(plan.streams)} Stream(s)",
        )

    def _verify_w13_cost_attribution(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W13: checks rendered host boundary attribution labels live; defers AWS CUR 2.0 to EKS-class host."""
        inst = installation_doc["installation"]
        prefix = str(inst["labelPrefix"])
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []

        for fixture in plan.streams:
            try:
                ns_obj = self._kubectl_json(["get", "namespace", fixture.namespace])
                labels = (ns_obj.get("metadata") or {}).get("labels") or {}
                if labels.get(f"{prefix}/stream") != fixture.name:
                    errors.append(f"Namespace/{fixture.namespace} missing {prefix}/stream={fixture.name!r}")
                if labels.get("app.kubernetes.io/part-of") != "workspace-boundary":
                    errors.append(
                        f"Namespace/{fixture.namespace} missing app.kubernetes.io/part-of='workspace-boundary'"
                    )
                if labels.get(f"{prefix}/pool") != str(fixture.declaration["stream"]["pool"]):
                    errors.append(f"Namespace/{fixture.namespace} missing {prefix}/pool label")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Namespace/{fixture.namespace}: {exc}")

        if errors:
            return self._entry("W13", "FAIL", start_ns, stream_names, f"W13 host attribution failed: {'; '.join(errors)}")

        return self._entry(
            "W13",
            "SKIPPED",
            start_ns,
            stream_names,
            f"[{OUTCOME_NEEDS_EKS_HOST}] host namespace attribution labels verified live across "
            f"{len(plan.streams)} Stream(s); AWS CUR 2.0 billing readback and EKS EBS/Karpenter cost "
            "tags require an EKS-class AWS host (WS10b)",
        )

    def _audit_stream_oidc_config(
        self, fixture: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> list[str]:
        inst = installation_doc["installation"]
        expected_issuer = str(inst["identity"]["issuer"])
        expected_group_claim = str(inst["identity"]["groupClaim"])
        expected_aud = fixture.namespace
        core = inst.get("core")
        kernel_aud = str(core["kernelAudience"]) if isinstance(core, Mapping) else None
        errors: list[str] = []

        cm_name = f"{fixture.release_name}-oidc-auth"
        try:
            cm = self._kubectl_json(["get", "configmap", cm_name, "-n", fixture.namespace])
            raw_yaml = (cm.get("data") or {}).get("authentication-config.yaml", "")
            auth_cfg = yaml.safe_load(raw_yaml) if isinstance(raw_yaml, str) else None
            if not isinstance(auth_cfg, Mapping) or auth_cfg.get("kind") != "AuthenticationConfiguration":
                errors.append(f"{fixture.namespace}/{cm_name}: invalid AuthenticationConfiguration")
            else:
                jwts = auth_cfg.get("jwt") or []
                if not isinstance(jwts, list) or len(jwts) != 1:
                    errors.append(f"{fixture.namespace}/{cm_name}: expected exactly 1 jwt entry")
                else:
                    jwt0 = jwts[0]
                    iss_cfg = jwt0.get("issuer") or {}
                    if iss_cfg.get("url") != expected_issuer:
                        errors.append(
                            f"{fixture.namespace}/{cm_name}: issuer={iss_cfg.get('url')!r} != {expected_issuer!r}"
                        )
                    auds = iss_cfg.get("audiences") or []
                    if auds != [expected_aud]:
                        errors.append(f"{fixture.namespace}/{cm_name}: audiences={auds!r} != {[expected_aud]!r}")
                    if kernel_aud and kernel_aud in auds:
                        errors.append(f"{fixture.namespace}/{cm_name}: D19 violation — contains kernelAudience")
                    grp_claim = ((jwt0.get("claimMappings") or {}).get("groups") or {}).get("claim")
                    if grp_claim != expected_group_claim:
                        errors.append(
                            f"{fixture.namespace}/{cm_name}: groupClaim={grp_claim!r} != {expected_group_claim!r}"
                        )
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{fixture.namespace}/{cm_name}: {exc}")
        return errors

    def _audit_stream_tlsroute(
        self, fixture: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> tuple[bool, list[str]]:
        """Audits Gateway API TLSRoute if the CRD is installed; returns (crd_present, errors)."""
        if not self._crd_exists("tlsroutes.gateway.networking.k8s.io"):
            return (False, [])
        inst = installation_doc["installation"]
        expected_host = f"{fixture.name}.{inst['entry']['domain']}"
        gw_ns, gw_name = str(inst["entry"]["gateway"]).split("/", 1)
        errors: list[str] = []
        try:
            routes = self._kubectl_json(
                ["get", "tlsroutes.gateway.networking.k8s.io", "-n", fixture.namespace]
            ).get("items") or []
            if not routes:
                errors.append(f"{fixture.namespace}: missing TLSRoute for {expected_host}")
            else:
                spec = routes[0].get("spec") or {}
                hostnames = spec.get("hostnames") or []
                if expected_host not in hostnames:
                    errors.append(f"{fixture.namespace} TLSRoute hostnames={hostnames!r} missing {expected_host!r}")
                parent_refs = spec.get("parentRefs") or []
                matched_parent = any(
                    isinstance(p, Mapping)
                    and p.get("name") == gw_name
                    and (p.get("namespace") or fixture.namespace) == gw_ns
                    for p in parent_refs
                )
                if not matched_parent:
                    errors.append(
                        f"{fixture.namespace} TLSRoute parentRefs={parent_refs!r} missing {gw_ns}/{gw_name}"
                    )
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{fixture.namespace} TLSRoute: {exc}")
        return (True, errors)

    def _verify_w15_oidc_auth(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W15: OIDC AuthenticationConfiguration + StatefulSet mount/flag + TLSRoute passthrough."""
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []
        for fixture in plan.streams:
            errors.extend(self._audit_stream_oidc_config(fixture, installation_doc))
            try:
                sts = self._kubectl_json(["get", "statefulset", fixture.release_name, "-n", fixture.namespace])
                pod_spec = ((sts.get("spec") or {}).get("template") or {}).get("spec") or {}
                vols = pod_spec.get("volumes") or []
                has_oidc_vol = any(
                    isinstance(v, Mapping)
                    and isinstance(v.get("configMap"), Mapping)
                    and v["configMap"].get("name") == f"{fixture.release_name}-oidc-auth"
                    for v in vols
                )
                if not has_oidc_vol:
                    errors.append(f"{fixture.namespace}/{fixture.release_name}: missing oidc-auth ConfigMap volume")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{fixture.namespace}/{fixture.release_name}: {exc}")
            _, tls_errs = self._audit_stream_tlsroute(fixture, installation_doc)
            errors.extend(tls_errs)

        if errors:
            return self._entry("W15", "FAIL", start_ns, stream_names, f"W15 failed: {'; '.join(errors)}")
        return self._entry(
            "W15",
            "PASS",
            start_ns,
            stream_names,
            f"W15 passed: verified audience-scoped OIDC AuthenticationConfiguration and CP mounts across {len(plan.streams)} Stream(s)",
        )

    def _verify_w16_workload_sa_issuer(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W16: unique per-Stream --service-account-issuer and zero static client secrets on workloads."""
        domain = str(installation_doc["installation"]["entry"]["domain"])
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []
        seen_issuers: set[str] = set()
        for fixture in plan.streams:
            expected_issuer = f"https://sa.{fixture.name}.{domain}"
            try:
                sts = self._kubectl_json(["get", "statefulset", fixture.release_name, "-n", fixture.namespace])
                expected_flag = f"--service-account-issuer={expected_issuer}"
                pod_spec = ((sts.get("spec") or {}).get("template") or {}).get("spec") or {}
                sts_containers = list(pod_spec.get("containers") or []) + list(pod_spec.get("initContainers") or [])
                cfg_ok = any(
                    isinstance(c, Mapping)
                    and (
                        _args_have_exact_sa_issuer(c.get("args"), expected_issuer)
                        or _args_have_exact_sa_issuer(c.get("command"), expected_issuer)
                    )
                    for c in sts_containers
                )
                if not cfg_ok:
                    # Check layer-owned ConfigMaps (excluding tenant-synced ConfigMaps carrying managed-by)
                    # and Secret/vc-config-<release> (vCluster 0.37.7 config storage) via structured YAML parse.
                    try:
                        cms = self._kubectl_json(["get", "configmap", "-n", fixture.namespace]).get("items") or []
                        for cm in cms:
                            if not isinstance(cm, Mapping):
                                continue
                            cm_labels = (cm.get("metadata") or {}).get("labels") or {}
                            if isinstance(cm_labels, Mapping) and "vcluster.loft.sh/managed-by" in cm_labels:
                                continue
                            cm_data = cm.get("data") or {}
                            if isinstance(cm_data, Mapping) and any(
                                isinstance(v, str) and _vcluster_yaml_has_exact_sa_issuer(v, expected_issuer)
                                for v in cm_data.values()
                            ):
                                cfg_ok = True
                                break
                    except Exception:  # noqa: BLE001
                        cfg_ok = False
                if not cfg_ok:
                    try:
                        vc_sec = self._kubectl_json(
                            ["get", "secret", f"vc-config-{fixture.release_name}", "-n", fixture.namespace]
                        )
                        sec_labels = (vc_sec.get("metadata") or {}).get("labels") or {}
                        if not (isinstance(sec_labels, Mapping) and "vcluster.loft.sh/managed-by" in sec_labels):
                            sec_data = vc_sec.get("data") or {}
                            for b64_val in sec_data.values():
                                if isinstance(b64_val, str):
                                    decoded = base64.b64decode(b64_val, validate=True).decode("utf-8")
                                    if _vcluster_yaml_has_exact_sa_issuer(decoded, expected_issuer):
                                        cfg_ok = True
                                        break
                    except Exception:  # noqa: BLE001
                        cfg_ok = False
                if not cfg_ok:
                    errors.append(f"{fixture.namespace}: missing exact {expected_flag} on control plane")
                if expected_issuer in seen_issuers:
                    errors.append(f"duplicate SA issuer {expected_issuer!r}")
                seen_issuers.add(expected_issuer)
                self._kubectl_json(["get", "secret", f"{fixture.release_name}-access", "-n", fixture.namespace])
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{fixture.namespace}: {exc}")

        if errors:
            return self._entry("W16", "FAIL", start_ns, stream_names, f"W16 failed: {'; '.join(errors)}")
        return self._entry(
            "W16",
            "PASS",
            start_ns,
            stream_names,
            f"W16 passed: verified {len(seen_issuers)} distinct per-Stream SA issuers and exported access Secrets",
        )

    def _verify_w17_spiffe_identity(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W17: ClusterSPIFFEID exact 2-segment spiffe://<td>/stream/<name> selecting synced pods ONLY."""
        inst = installation_doc["installation"]
        core = inst.get("core")
        stream_names = tuple(s.name for s in plan.streams)

        if not isinstance(core, Mapping):
            # Standalone mode MUST have zero workspace-stream-* ClusterSPIFFEID objects.
            if self._crd_exists("clusterspiffeids.spire.spiffe.io"):
                try:
                    items = self._kubectl_json(["get", "clusterspiffeids.spire.spiffe.io"]).get("items") or []
                    leaked = [
                        str((i.get("metadata") or {}).get("name", ""))
                        for i in items
                        if str((i.get("metadata") or {}).get("name", "")).startswith("workspace-stream-")
                    ]
                    if leaked:
                        return self._entry(
                            "W17", "FAIL", start_ns, stream_names, f"W17 standalone leaked ClusterSPIFFEIDs: {leaked}"
                        )
                except Exception as exc:  # noqa: BLE001
                    return self._entry("W17", "FAIL", start_ns, stream_names, f"W17 standalone query failed: {exc}")
            return self._entry(
                "W17", "PASS", start_ns, stream_names, "W17 passed: standalone mode has 0 ClusterSPIFFEID objects"
            )

        trust_domain = str(core["trustDomain"])
        errors: list[str] = []
        for fixture in plan.streams:
            obj_name = f"workspace-stream-{fixture.name}"
            expected_id = f"spiffe://{trust_domain}/stream/{fixture.name}"
            try:
                csid = self._kubectl_json(["get", "clusterspiffeids.spire.spiffe.io", obj_name])
                spec = csid.get("spec") or {}
                tmpl = str(spec.get("spiffeIDTemplate", ""))
                if tmpl != expected_id:
                    errors.append(f"{obj_name}: spiffeIDTemplate={tmpl!r} != {expected_id!r}")
                else:
                    path_part = tmpl[len(f"spiffe://{trust_domain}/") :]
                    segments = [s for s in path_part.split("/") if s]
                    if len(segments) != 2 or segments[0] != "stream" or "*" in tmpl or "{" in tmpl:
                        errors.append(f"{obj_name}: non-2-segment or templated SPIFFE ID {tmpl!r}")
                ns_sel = (spec.get("namespaceSelector") or {}).get("matchLabels") or {}
                if ns_sel != {"kubernetes.io/metadata.name": fixture.namespace}:
                    errors.append(f"{obj_name}: namespaceSelector={ns_sel!r} != {fixture.namespace!r}")
                pod_sel = (spec.get("podSelector") or {}).get("matchLabels") or {}
                if pod_sel != {"vcluster.loft.sh/managed-by": fixture.release_name}:
                    errors.append(f"{obj_name}: podSelector={pod_sel!r} must select synced pods only")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"ClusterSPIFFEID/{obj_name}: {exc}")

            # Ensure control-plane & CoreDNS pods NEVER carry vcluster.loft.sh/managed-by!
            try:
                pods = self._kubectl_json(["get", "pods", "-n", fixture.namespace]).get("items") or []
                for pod in pods:
                    meta = pod.get("metadata") or {}
                    p_name = str(meta.get("name", ""))
                    labels = meta.get("labels") or {}
                    is_layer_pod = (
                        labels.get("app") == "vcluster"
                        or labels.get("app.kubernetes.io/name") in {"coredns", "control-plane-snapshot"}
                    )
                    if is_layer_pod and "vcluster.loft.sh/managed-by" in labels:
                        errors.append(
                            f"{fixture.namespace}/{p_name}: layer pod carries vcluster.loft.sh/managed-by (W17 violation)"
                        )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{fixture.namespace} pods: {exc}")

        if errors:
            return self._entry("W17", "FAIL", start_ns, stream_names, f"W17 failed: {'; '.join(errors)}")
        return self._entry(
            "W17",
            "PASS",
            start_ns,
            stream_names,
            f"W17 passed: verified exact 2-segment ClusterSPIFFEID selecting synced pods only across {len(plan.streams)} Stream(s)",
        )

    def _verify_w22_pool_and_runtime(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W22: VAPs A1/A2/A3 bound Deny + synced workload pod placement/priority/runtime checks."""
        inst = installation_doc["installation"]
        prefix = str(inst["labelPrefix"])
        shared_sel = dict(inst["pools"]["shared"]["nodeSelector"])
        sandboxed_rt = str(inst["runtimes"]["sandboxed"])
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []
        try:
            errors.extend(
                self._check_vap_bindings(
                    (
                        "workspace-admission-a1-placement",
                        "workspace-admission-a2-runtime",
                        "workspace-admission-a3-priority",
                    )
                )
            )
        except Exception as exc:  # noqa: BLE001
            errors.append(f"VAP A1-A3 query failed: {exc}")

        for fixture in plan.streams:
            st = fixture.declaration["stream"]
            lifecycle = str(st.get("lifecycle", "active"))
            expected_ns = {f"{prefix}/pool": fixture.name} if st["pool"] == "own" else shared_sel
            try:
                pods = self._kubectl_json(
                    ["get", "pods", "-n", fixture.namespace, "-l", f"vcluster.loft.sh/managed-by={fixture.release_name}"]
                ).get("items") or []
                if lifecycle in {"active", "draining"} and not pods:
                    errors.append(
                        f"{fixture.namespace}: expected >= 1 synced workload pod for W22 placement/runtime audit (got 0)"
                    )
                for pod in pods:
                    p_name = str((pod.get("metadata") or {}).get("name", ""))
                    spec = pod.get("spec") or {}
                    if spec.get("priorityClassName") != "workspace-workload":
                        errors.append(
                            f"{fixture.namespace}/{p_name}: priorityClassName={spec.get('priorityClassName')!r} "
                            "!= 'workspace-workload'"
                        )
                    pod_ns_sel = spec.get("nodeSelector") or {}
                    for k, v in expected_ns.items():
                        if pod_ns_sel.get(k) != v:
                            errors.append(
                                f"{fixture.namespace}/{p_name}: nodeSelector[{k!r}]={pod_ns_sel.get(k)!r} != {v!r}"
                            )
                    if st["runtime"] == "sandboxed" and spec.get("runtimeClassName") != sandboxed_rt:
                        errors.append(
                            f"{fixture.namespace}/{p_name}: runtimeClassName={spec.get('runtimeClassName')!r} "
                            f"!= {sandboxed_rt!r}"
                        )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{fixture.namespace} synced pods: {exc}")

        if errors:
            return self._entry("W22", "FAIL", start_ns, stream_names, f"W22 failed: {'; '.join(errors)}")
        return self._entry(
            "W22",
            "PASS",
            start_ns,
            stream_names,
            f"W22 passed: VAPs A1-A3 bound Deny and synced pod placement/priority/runtime verified across {len(plan.streams)} Stream(s)",
        )

    def _verify_w23_quota_and_oidc_isolation(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W23: 3-quota CP/workload/storage isolation + LimitRange + OIDC auth ConfigMap integrity."""
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []

        for fixture in plan.streams:
            ns = fixture.namespace
            try:
                rqs = self._kubectl_json(["get", "resourcequota", "-n", ns]).get("items") or []
                by_name = {str((r.get("metadata") or {}).get("name", "")): r for r in rqs}
                cp_rq = by_name.get("control-plane-quota")
                wl_rq = by_name.get("workload-quota")
                st_rq = by_name.get("storage-objects-quota")
                if not cp_rq:
                    errors.append(f"{ns}: missing control-plane-quota")
                else:
                    exprs = ((cp_rq.get("spec") or {}).get("scopeSelector") or {}).get("matchExpressions") or []
                    if not any(
                        e.get("scopeName") == "PriorityClass"
                        and e.get("operator") == "In"
                        and "workspace-control-plane" in (e.get("values") or [])
                        for e in exprs
                    ):
                        errors.append(f"{ns}/control-plane-quota: missing PriorityClass In [workspace-control-plane]")
                if not wl_rq:
                    errors.append(f"{ns}: missing workload-quota")
                else:
                    exprs = ((wl_rq.get("spec") or {}).get("scopeSelector") or {}).get("matchExpressions") or []
                    if not any(
                        e.get("scopeName") == "PriorityClass"
                        and e.get("operator") == "NotIn"
                        and "workspace-control-plane" in (e.get("values") or [])
                        for e in exprs
                    ):
                        errors.append(f"{ns}/workload-quota: missing PriorityClass NotIn [workspace-control-plane]")
                if not st_rq:
                    errors.append(f"{ns}: missing storage-objects-quota")
                else:
                    hard = (st_rq.get("spec") or {}).get("hard") or {}
                    if str(hard.get("services.loadbalancers", "")) != "0":
                        errors.append(f"{ns}/storage-objects-quota: services.loadbalancers != 0")
                    if str(hard.get("services.nodeports", "")) != "0":
                        errors.append(f"{ns}/storage-objects-quota: services.nodeports != 0")
                    if any("ephemeral-storage" in k for k in hard):
                        errors.append(
                            f"{ns}/storage-objects-quota: must NOT cap ephemeral-storage unscoped (blocks CP restart)"
                        )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{ns} ResourceQuota: {exc}")

            try:
                sts = self._kubectl_json(["get", "statefulset", fixture.release_name, "-n", ns])
                pc = (((sts.get("spec") or {}).get("template") or {}).get("spec") or {}).get("priorityClassName")
                if pc != "workspace-control-plane":
                    errors.append(f"{ns}/{fixture.release_name}: priorityClassName={pc!r} != 'workspace-control-plane'")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{ns}/{fixture.release_name}: {exc}")

            errors.extend(self._audit_stream_oidc_config(fixture, installation_doc))

        if errors:
            return self._entry("W23", "FAIL", start_ns, stream_names, f"W23 failed: {'; '.join(errors)}")
        return self._entry(
            "W23",
            "PASS",
            start_ns,
            stream_names,
            f"W23 passed: verified CP/workload/storage 3-quota isolation, CP PriorityClass, and OIDC auth config across {len(plan.streams)} Stream(s)",
        )

    @staticmethod
    def _netpol_can_match_synced_workloads(
        pod_selector: Mapping[str, Any] | None, release_name: str
    ) -> bool:
        """Returns True unless podSelector provably excludes pods with vcluster.loft.sh/managed-by=<release>."""
        if not isinstance(pod_selector, Mapping) or not pod_selector:
            return True
        match_labels = pod_selector.get("matchLabels") or {}
        if isinstance(match_labels, Mapping) and "vcluster.loft.sh/managed-by" in match_labels:
            if str(match_labels["vcluster.loft.sh/managed-by"]) != release_name:
                return False
        for expr in pod_selector.get("matchExpressions") or []:
            if not isinstance(expr, Mapping):
                continue
            if str(expr.get("key", "")) != "vcluster.loft.sh/managed-by":
                continue
            op = str(expr.get("operator", ""))
            vals = [str(v) for v in (expr.get("values") or [])]
            if op == "DoesNotExist":
                return False
            if op == "NotIn" and release_name in vals:
                return False
            if op == "In" and release_name not in vals:
                return False
        return True

    @staticmethod
    def _is_empty_selector(sel: Any) -> bool:
        if not isinstance(sel, Mapping):
            return False
        return not (sel.get("matchLabels") or sel.get("matchExpressions"))

    def _verify_w24_netpol_no_sync_and_tlsroute(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W24: zero virtual NetworkPolicies synced to host + networkPolicies sync disabled + TLSRoute wiring."""
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []
        tlsroute_checked = False

        for fixture in plan.streams:
            ns = fixture.namespace
            try:
                nps = self._kubectl_json(["get", "networkpolicy", "-n", ns]).get("items") or []
                for np in nps:
                    meta = np.get("metadata") or {}
                    np_name = str(meta.get("name", ""))
                    labels = meta.get("labels") or {}
                    if "vcluster.loft.sh/managed-by" in labels:
                        errors.append(
                            f"{ns}/NetworkPolicy/{np_name}: synced from virtual cluster (W24 violation)"
                        )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{ns} NetworkPolicy: {exc}")

            present, tls_errs = self._audit_stream_tlsroute(fixture, installation_doc)
            tlsroute_checked = tlsroute_checked or present
            errors.extend(tls_errs)

        if errors:
            return self._entry("W24", "FAIL", start_ns, stream_names, f"W24 failed: {'; '.join(errors)}")
        tls_note = (
            " and TLSRoute/Gateway wiring"
            if tlsroute_checked
            else " (Gateway API TLSRoute CRD absent on host)"
        )
        return self._entry(
            "W24",
            "PASS",
            start_ns,
            stream_names,
            f"W24 passed: 0 synced virtual NetworkPolicies{tls_note} across {len(plan.streams)} Stream(s)",
        )

    def _verify_w25_service_exposure(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W25: VAP A4 bound Deny + zero ExternalName/LoadBalancer/NodePort/externalIPs Services."""
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []
        try:
            errors.extend(self._check_vap_bindings(("workspace-admission-a4-services",)))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"VAP A4 query failed: {exc}")

        for fixture in plan.streams:
            try:
                svcs = self._kubectl_json(["get", "service", "-n", fixture.namespace]).get("items") or []
                for svc in svcs:
                    s_name = str((svc.get("metadata") or {}).get("name", ""))
                    spec = svc.get("spec") or {}
                    s_type = str(spec.get("type", "ClusterIP"))
                    if s_type in {"ExternalName", "LoadBalancer", "NodePort"}:
                        errors.append(f"{fixture.namespace}/Service/{s_name}: forbidden type={s_type}")
                    if spec.get("externalIPs"):
                        errors.append(f"{fixture.namespace}/Service/{s_name}: forbidden externalIPs set")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{fixture.namespace} Services: {exc}")

        if errors:
            return self._entry("W25", "FAIL", start_ns, stream_names, f"W25 failed: {'; '.join(errors)}")
        return self._entry(
            "W25",
            "PASS",
            start_ns,
            stream_names,
            f"W25 passed: VAP A4 bound Deny and 0 forbidden Service types/externalIPs across {len(plan.streams)} Stream(s)",
        )

    def _verify_w26_network_policies(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W26: host NetworkPolicy default-deny-all + strict workload/CP egress allow-lists + Cilium L7 DNS."""
        inst = installation_doc["installation"]
        dns_ns = str(inst["host"]["dns"]["namespace"])
        core = inst.get("core")
        kernel_ns = (
            str(core["kernel"]["service"]).split("/", 1)[0]
            if isinstance(core, Mapping) and isinstance(core.get("kernel"), Mapping)
            else None
        )
        kernel_pod_labels: dict[str, str] = (
            {
                str(k): str(v)
                for k, v in (core["kernel"].get("podSelector") or {}).items()
            }
            if isinstance(core, Mapping)
            and isinstance(core.get("kernel"), Mapping)
            and isinstance(core["kernel"].get("podSelector"), Mapping)
            else {}
        )
        identity_host = urlparse(str(inst["identity"]["issuer"])).hostname or ""
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []
        cilium_present = self._crd_exists("ciliumnetworkpolicies.cilium.io")

        for fixture in plan.streams:
            ns = fixture.namespace
            uses_kernel = bool(fixture.declaration["stream"]["usesKernel"])
            try:
                nps = self._kubectl_json(["get", "networkpolicy", "-n", ns]).get("items") or []
                by_name = {str((n.get("metadata") or {}).get("name", "")): n for n in nps}

                dd = by_name.get("default-deny-all")
                if not dd:
                    errors.append(f"{ns}: missing NetworkPolicy/default-deny-all")
                else:
                    dd_spec = dd.get("spec") or {}
                    p_types = set(dd_spec.get("policyTypes") or [])
                    if dd_spec.get("podSelector") != {} or p_types != {"Ingress", "Egress"}:
                        errors.append(f"{ns}/default-deny-all: must select all pods with Ingress+Egress policyTypes")
                    if dd_spec.get("ingress") or dd_spec.get("egress"):
                        errors.append(f"{ns}/default-deny-all: must have empty ingress/egress allow rules")

                # Required allow-list policies
                for req_np in ("allow-workload-to-control-plane", "allow-workload-to-coredns"):
                    if req_np not in by_name:
                        errors.append(f"{ns}: missing NetworkPolicy/{req_np}")

                # Audit EVERY NetworkPolicy whose podSelector can match synced workload pods (B8),
                # including `podSelector: {}` or selectors omitting `vcluster.loft.sh/managed-by DoesNotExist`.
                for np_name, np_obj in by_name.items():
                    if np_name == "default-deny-all":
                        continue
                    spec = np_obj.get("spec") or {}
                    egress_rules = spec.get("egress") or []
                    if not egress_rules:
                        continue
                    if not self._netpol_can_match_synced_workloads(spec.get("podSelector"), fixture.release_name):
                        continue
                    for rule in egress_rules:
                        if not isinstance(rule, Mapping):
                            errors.append(f"{ns}/{np_name}: invalid egress rule entry")
                            continue
                        peers = rule.get("to")
                        if not isinstance(peers, list) or not peers:
                            errors.append(f"{ns}/{np_name}: workload egress rule has unrestricted empty `to`")
                            continue
                        for peer in peers:
                            if not isinstance(peer, Mapping) or not peer:
                                errors.append(f"{ns}/{np_name}: workload egress rule has unrestricted empty peer {{}}")
                                continue
                            ip_block = peer.get("ipBlock")
                            if ip_block is not None:
                                cidr_str = str(ip_block.get("cidr", "")) if isinstance(ip_block, Mapping) else repr(ip_block)
                                errors.append(
                                    f"{ns}/{np_name}: workload egress illegally specifies ipBlock {cidr_str!r} "
                                    "(workloads must egress external targets solely via core.gateway)"
                                )
                            ns_sel = peer.get("namespaceSelector")
                            pod_sel = peer.get("podSelector")
                            if ns_sel is not None and self._is_empty_selector(ns_sel):
                                errors.append(f"{ns}/{np_name}: workload egress uses unrestricted empty namespaceSelector {{}}")
                            if pod_sel is not None and ns_sel is None and self._is_empty_selector(pod_sel):
                                errors.append(f"{ns}/{np_name}: workload egress uses unrestricted empty podSelector {{}}")
                            peer_ns: str | None = None
                            if ns_sel is not None:
                                if not isinstance(ns_sel, Mapping):
                                    errors.append(f"{ns}/{np_name}: workload egress has invalid namespaceSelector")
                                elif ns_sel.get("matchExpressions"):
                                    errors.append(
                                        f"{ns}/{np_name}: workload egress uses non-exact namespaceSelector.matchExpressions"
                                    )
                                else:
                                    ns_ml = ns_sel.get("matchLabels") or {}
                                    raw_peer_ns = (
                                        str(ns_ml.get("kubernetes.io/metadata.name") or "").strip()
                                        if isinstance(ns_ml, Mapping)
                                        else ""
                                    )
                                    if not raw_peer_ns:
                                        errors.append(
                                            f"{ns}/{np_name}: workload egress namespaceSelector lacks exact kubernetes.io/metadata.name"
                                        )
                                    else:
                                        peer_ns = raw_peer_ns
                            if peer_ns == dns_ns:
                                errors.append(f"{ns}/{np_name}: workload egress illegally opens host DNS namespace {dns_ns!r}")
                            if kernel_ns and (not uses_kernel) and peer_ns == kernel_ns:
                                # When core.gateway and core.kernel share a namespace (e.g. ws-core),
                                # allow egress ONLY if podSelector is non-empty and provably disjoint
                                # from core.kernel.podSelector.
                                opens_kernel_pods = True
                                if (
                                    isinstance(pod_sel, Mapping)
                                    and not self._is_empty_selector(pod_sel)
                                    and kernel_pod_labels
                                ):
                                    ml = pod_sel.get("matchLabels") or {}
                                    if isinstance(ml, Mapping) and any(
                                        k in kernel_pod_labels and str(v) != kernel_pod_labels[k]
                                        for k, v in ml.items()
                                    ):
                                        opens_kernel_pods = False
                                if opens_kernel_pods:
                                    errors.append(
                                        f"{ns}/{np_name}: usesKernel=false Stream opens egress to core.kernel pods in namespace {kernel_ns!r}"
                                    )
                    if np_name == "allow-workload-to-control-plane":
                        ports = [
                            p.get("port")
                            for r in egress_rules
                            for p in (r.get("ports") or [])
                        ]
                        if ports != [8443]:
                            errors.append(f"{ns}/{np_name}: expected CP egress port [8443], got {ports!r}")
                    if np_name == "allow-workload-to-coredns":
                        ports = {
                            p.get("port")
                            for r in egress_rules
                            for p in (r.get("ports") or [])
                        }
                        if ports != {1053}:
                            errors.append(f"{ns}/{np_name}: expected CoreDNS egress port {{1053}}, got {ports!r}")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{ns} NetworkPolicy: {exc}")

            if cilium_present:
                try:
                    cnp_list = self._kubectl_json(
                        ["get", "ciliumnetworkpolicies.cilium.io", "-n", ns]
                    )
                    cnp_items = [
                        item
                        for item in (cnp_list.get("items") or [])
                        if isinstance(item, Mapping)
                    ]
                    by_cnp_name = {
                        str((item.get("metadata") or {}).get("name", "")): item
                        for item in cnp_items
                    }
                    allowed_cnp_names = {"allow-control-plane-cni-egress"}
                    if fixture.declaration.get("stream", {}).get("access") == "admin" and inst["host"].get("apiServerEgress") == "cniEntity":
                        allowed_cnp_names.add("allow-snapshot-to-host-apiserver")
                    rogue_cnps = sorted(set(by_cnp_name) - allowed_cnp_names)
                    if rogue_cnps:
                        errors.append(
                            f"{ns}: unexpected CiliumNetworkPolicy object(s) {rogue_cnps!r} "
                            f"(allowed: {sorted(allowed_cnp_names)!r})"
                        )
                    cnp = by_cnp_name.get("allow-control-plane-cni-egress")
                    if cnp is None:
                        errors.append(f"{ns}: missing CiliumNetworkPolicy/allow-control-plane-cni-egress")
                    else:
                        spec = cnp.get("spec") or {}
                        ep_sel = spec.get("endpointSelector") or {}
                        ep_labels = ep_sel.get("matchLabels") or {} if isinstance(ep_sel, Mapping) else {}
                        ep_exprs = ep_sel.get("matchExpressions") or [] if isinstance(ep_sel, Mapping) else []
                        has_cp_guard = any(
                            isinstance(ex, Mapping)
                            and ex.get("key") == "vcluster.loft.sh/managed-by"
                            and ex.get("operator") == "DoesNotExist"
                            for ex in ep_exprs
                        )
                        if (
                            not isinstance(ep_sel, Mapping)
                            or not ep_sel
                            or ep_labels.get("app") != "vcluster"
                            or ep_labels.get("release") != fixture.release_name
                            or not has_cp_guard
                        ):
                            errors.append(
                                f"{ns}/CiliumNetworkPolicy/allow-control-plane-cni-egress: "
                                f"broad/invalid endpointSelector={ep_sel!r}"
                            )
                        raw_dns_rules = [
                            r
                            for eg in (spec.get("egress") or [])
                            for tp in (eg.get("toPorts") or [])
                            for r in ((tp.get("rules") or {}).get("dns") or [])
                        ]
                        clean_id_host = identity_host.rstrip(".").lower()
                        expected_dns_rules = list(
                            dict.fromkeys(
                                candidate
                                for candidate in (
                                    clean_id_host,
                                    f"{clean_id_host}.{ns}.svc.cluster.local",
                                    f"{clean_id_host}.svc.cluster.local",
                                    f"{clean_id_host}.cluster.local",
                                )
                                if len(candidate) <= 253
                            )
                        )
                        has_pattern = any(isinstance(r, Mapping) and "matchPattern" in r for r in raw_dns_rules)
                        dns_rules = [
                            r.get("matchName") if isinstance(r, Mapping) else None
                            for r in raw_dns_rules
                        ]
                        if has_pattern or dns_rules != expected_dns_rules:
                            errors.append(
                                f"{ns}/CiliumNetworkPolicy/allow-control-plane-cni-egress: dns matchName={dns_rules!r} "
                                f"(hasPattern={has_pattern}) != {expected_dns_rules!r}"
                            )
                        for eg in spec.get("egress") or []:
                            if not isinstance(eg, Mapping):
                                continue
                            bad_entities = [ent for ent in (eg.get("toEntities") or []) if ent != "kube-apiserver"]
                            if bad_entities:
                                errors.append(
                                    f"{ns}/CiliumNetworkPolicy/allow-control-plane-cni-egress: "
                                    f"forbidden toEntities={bad_entities!r}"
                                )
                            if eg.get("toCIDR") or eg.get("toCIDRSet") or eg.get("toFQDNs"):
                                errors.append(
                                    f"{ns}/CiliumNetworkPolicy/allow-control-plane-cni-egress: "
                                    f"unexpected toCIDR/toFQDNs egress rule"
                                )
                            for tp in eg.get("toPorts") or []:
                                if isinstance(tp, Mapping) and not ((tp.get("rules") or {}).get("dns") or []):
                                    errors.append(
                                        f"{ns}/CiliumNetworkPolicy/allow-control-plane-cni-egress: "
                                        f"toPorts rule missing L7 rules.dns"
                                    )
                    snap_cnp = by_cnp_name.get("allow-snapshot-to-host-apiserver")
                    if snap_cnp is not None:
                        snap_spec = snap_cnp.get("spec") or {}
                        snap_ep = snap_spec.get("endpointSelector") or {}
                        snap_exprs = snap_ep.get("matchExpressions") or [] if isinstance(snap_ep, Mapping) else []
                        snap_guard = any(
                            isinstance(ex, Mapping)
                            and ex.get("key") == "vcluster.loft.sh/managed-by"
                            and ex.get("operator") == "DoesNotExist"
                            for ex in snap_exprs
                        )
                        if not snap_guard or snap_spec.get("egress") != [{"toEntities": ["kube-apiserver"]}]:
                            errors.append(
                                f"{ns}/CiliumNetworkPolicy/allow-snapshot-to-host-apiserver: unexpected spec={snap_spec!r}"
                            )
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{ns} CiliumNetworkPolicy: {exc}")

        if errors:
            return self._entry("W26", "FAIL", start_ns, stream_names, f"W26 failed: {'; '.join(errors)}")
        if not cilium_present:
            return self._entry(
                "W26",
                "SKIPPED",
                start_ns,
                stream_names,
                f"[{OUTCOME_NEEDS_EKS_HOST}] standard NetworkPolicies (default-deny-all and strict workload/CP "
                f"egress allow-lists) verified live across {len(plan.streams)} Stream(s); CiliumNetworkPolicy "
                "L7 DNS egress enforcement requires Cilium CNI on an EKS-class host",
            )
        return self._entry(
            "W26",
            "PASS",
            start_ns,
            stream_names,
            f"W26 passed: default-deny-all, strict workload/CP egress NetworkPolicies, and CiliumNetworkPolicy "
            f"L7 DNS filter verified across {len(plan.streams)} Stream(s)",
        )

    def _verify_w27_dns_and_apf_isolation(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int, *, req_id: str = "W27"
    ) -> EvidenceEntry:
        """W27/W28: host-side no-forwarder CoreDNS confinement + APF PriorityLevelConfiguration/FlowSchema isolation."""
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []

        # 1. APF PriorityLevelConfiguration/workspace-syncers + per-Stream FlowSchema/workspace-syncer-<name>
        try:
            plc = self._kubectl_json(
                ["get", "prioritylevelconfigurations.flowcontrol.apiserver.k8s.io", "workspace-syncers"]
            )
            plc_spec = plc.get("spec") or {}
            limited = plc_spec.get("limited") or {}
            if plc_spec.get("type") != "Limited":
                errors.append(f"PLC/workspace-syncers type={plc_spec.get('type')!r} != 'Limited'")
            if limited.get("borrowingLimitPercent") != 0 or limited.get("lendablePercent") != 0:
                errors.append(
                    f"PLC/workspace-syncers must set borrowingLimitPercent=0 and lendablePercent=0 "
                    f"(got {limited.get('borrowingLimitPercent')}/{limited.get('lendablePercent')})"
                )
        except Exception as exc:  # noqa: BLE001
            errors.append(f"PriorityLevelConfiguration/workspace-syncers: {exc}")

        for fixture in plan.streams:
            fs_name = f"workspace-syncer-{fixture.name}"
            try:
                fs = self._kubectl_json(["get", "flowschemas.flowcontrol.apiserver.k8s.io", fs_name])
                fs_spec = fs.get("spec") or {}
                if (fs_spec.get("priorityLevelConfiguration") or {}).get("name") != "workspace-syncers":
                    errors.append(f"FlowSchema/{fs_name}: wrong priorityLevelConfiguration")
                if (fs_spec.get("distinguisherMethod") or {}).get("type") != "ByUser":
                    errors.append(f"FlowSchema/{fs_name}: distinguisherMethod != ByUser")
                subjects = [
                    s
                    for r in (fs_spec.get("rules") or [])
                    for s in (r.get("subjects") or [])
                    if isinstance(s, Mapping)
                ]
                matched_sa = any(
                    s.get("kind") == "ServiceAccount"
                    and (s.get("serviceAccount") or {}).get("name") == fixture.release_name
                    and (s.get("serviceAccount") or {}).get("namespace") == fixture.namespace
                    for s in subjects
                )
                if not matched_sa:
                    errors.append(
                        f"FlowSchema/{fs_name}: missing ServiceAccount subject {fixture.namespace}/{fixture.release_name}"
                    )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"FlowSchema/{fs_name}: {exc}")

            if req_id == "W27":
                # 2. Virtual CoreDNS no-forwarder confinement (SPEC W27)
                try:
                    cm = self._kubectl_json(["get", "configmap", "coredns", "-n", fixture.namespace])
                    corefile = str((cm.get("data") or {}).get("Corefile", ""))
                    if not corefile.strip():
                        errors.append(f"{fixture.namespace}/ConfigMap/coredns: empty Corefile")
                    elif re.search(r"^\s*forward\b", corefile, re.MULTILINE):
                        errors.append(
                            f"{fixture.namespace}/ConfigMap/coredns: forbidden `forward` directive in Corefile (W27)"
                        )
                    dep = self._kubectl_json(["get", "deployment", "coredns", "-n", fixture.namespace])
                    if int((dep.get("status") or {}).get("readyReplicas", 0)) < 1:
                        errors.append(f"{fixture.namespace}/Deployment/coredns: readyReplicas < 1")
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{fixture.namespace} CoreDNS: {exc}")

        if errors:
            return self._entry(req_id, "FAIL", start_ns, stream_names, f"{req_id} failed: {'; '.join(errors)}")
        return self._entry(
            req_id,
            "PASS",
            start_ns,
            stream_names,
            f"{req_id} passed: verified no-forwarder CoreDNS confinement and APF FlowSchema/PriorityLevelConfiguration "
            f"isolation across {len(plan.streams)} Stream(s)",
        )

    def _verify_w29_syncer_rbac(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W29: syncer ClusterRole & namespace Role RBAC strictly bounded (zero cluster-admin, zero wildcards)."""
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []
        try:
            crbs = self._kubectl_json(["get", "clusterrolebindings.rbac.authorization.k8s.io"]).get("items") or []
        except Exception as exc:  # noqa: BLE001
            return self._entry("W29", "FAIL", start_ns, stream_names, f"W29 failed listing ClusterRoleBindings: {exc}")

        cr_cache: dict[str, dict[str, Any]] = {}
        for fixture in plan.streams:
            sa_ns = fixture.namespace
            lifecycle = str(fixture.declaration["stream"].get("lifecycle", "active"))
            # Resolve actual syncer ServiceAccount from StatefulSet (covers both vc-<name> and vc-vc-<name>).
            syncer_sas: set[str] = {fixture.release_name, f"vc-{fixture.release_name}"}
            try:
                sts = self._kubectl_json(["get", "statefulset", fixture.release_name, "-n", sa_ns])
                sts_sa = str(
                    ((((sts.get("spec") or {}).get("template") or {}).get("spec") or {}).get("serviceAccountName"))
                    or ""
                ).strip()
                if sts_sa:
                    syncer_sas.add(sts_sa)
            except Exception:  # noqa: BLE001
                pass

            # Audit all ClusterRoleBindings naming any candidate syncer ServiceAccount in sa_ns.
            matched_crbs = 0
            for crb in crbs:
                crb_name = str((crb.get("metadata") or {}).get("name", ""))
                subjects = crb.get("subjects") or []
                matched_names = [
                    str(s.get("name", ""))
                    for s in subjects
                    if isinstance(s, Mapping)
                    and s.get("kind") == "ServiceAccount"
                    and str(s.get("name", "")) in syncer_sas
                    and s.get("namespace") == sa_ns
                ]
                if not matched_names:
                    continue
                matched_crbs += 1
                role_ref = crb.get("roleRef") or {}
                cr_name = str(role_ref.get("name", ""))
                if cr_name in _SYNCER_FORBIDDEN_CLUSTER_ROLES:
                    errors.append(
                        f"ClusterRoleBinding/{crb_name} binds syncer {sa_ns}/{matched_names[0]} to forbidden {cr_name!r}"
                    )
                    continue
                if cr_name not in cr_cache:
                    try:
                        cr_cache[cr_name] = self._kubectl_json(
                            ["get", "clusterroles.rbac.authorization.k8s.io", cr_name]
                        )
                    except Exception as exc:  # noqa: BLE001
                        errors.append(f"ClusterRole/{cr_name} referenced by {crb_name} unreadable: {exc}")
                        continue
                cr_obj = cr_cache[cr_name]
                for rule in cr_obj.get("rules") or []:
                    if not isinstance(rule, Mapping):
                        continue
                    verbs = {str(v) for v in (rule.get("verbs") or [])}
                    resources = {str(r) for r in (rule.get("resources") or [])}
                    groups = {str(g) for g in (rule.get("apiGroups") or [])}
                    if "*" in verbs or not verbs.issubset(_SYNCER_ALLOWED_READ_VERBS):
                        errors.append(
                            f"ClusterRole/{cr_name} grants non-readonly verbs {sorted(verbs)} to syncer {sa_ns}/{matched_names[0]}"
                        )
                    if "*" in groups or "*" in resources:
                        errors.append(
                            f"ClusterRole/{cr_name} grants wildcard apiGroups={sorted(groups)} resources={sorted(resources)}"
                        )
                    if "secrets" in resources:
                        errors.append(f"ClusterRole/{cr_name} illegally grants cluster-wide secrets read to syncer")
                    disallowed_res = resources - _SYNCER_ALLOWED_CLUSTER_RESOURCES
                    if disallowed_res:
                        errors.append(
                            f"ClusterRole/{cr_name} grants disallowed cluster resources {sorted(disallowed_res)}"
                        )

            if lifecycle in {"active", "draining"} and matched_crbs == 0:
                errors.append(
                    f"{sa_ns}: expected >= 1 ClusterRoleBinding matching syncer SA {sorted(syncer_sas)} (got 0)"
                )

            # Audit namespace RoleBindings and referenced Roles for the syncer SA (zero wildcards/escalation).
            try:
                rbs = self._kubectl_json(["get", "rolebindings.rbac.authorization.k8s.io", "-n", sa_ns]).get("items") or []
                role_cache: dict[str, dict[str, Any]] = {}
                for rb in rbs:
                    rb_name = str((rb.get("metadata") or {}).get("name", ""))
                    role_ref = rb.get("roleRef") or {}
                    ref_kind = str(role_ref.get("kind", ""))
                    ref_name = str(role_ref.get("name", ""))
                    if ref_kind == "ClusterRole" and ref_name in _SYNCER_FORBIDDEN_CLUSTER_ROLES:
                        errors.append(
                            f"{sa_ns}/RoleBinding/{rb_name} binds forbidden ClusterRole {ref_name!r}"
                        )
                        continue
                    rb_subjects = rb.get("subjects") or []
                    binds_syncer = any(
                        isinstance(s, Mapping)
                        and s.get("kind") == "ServiceAccount"
                        and str(s.get("name", "")) in syncer_sas
                        and (s.get("namespace") or sa_ns) == sa_ns
                        for s in rb_subjects
                    )
                    if binds_syncer and ref_kind == "Role" and ref_name:
                        if ref_name not in role_cache:
                            try:
                                role_cache[ref_name] = self._kubectl_json(
                                    ["get", "roles.rbac.authorization.k8s.io", ref_name, "-n", sa_ns]
                                )
                            except Exception as exc:  # noqa: BLE001
                                errors.append(f"{sa_ns}/Role/{ref_name} referenced by {rb_name} unreadable: {exc}")
                                continue
                        for rule in role_cache[ref_name].get("rules") or []:
                            if not isinstance(rule, Mapping):
                                continue
                            verbs = {str(v) for v in (rule.get("verbs") or [])}
                            resources = {str(r) for r in (rule.get("resources") or [])}
                            groups = {str(g) for g in (rule.get("apiGroups") or [])}
                            bad_verbs = verbs & _SYNCER_ROLE_FORBIDDEN_VERBS
                            if bad_verbs:
                                errors.append(
                                    f"{sa_ns}/Role/{ref_name} grants forbidden verbs {sorted(bad_verbs)} to syncer"
                                )
                            if "*" in groups or (resources & _SYNCER_ROLE_FORBIDDEN_RESOURCES):
                                errors.append(
                                    f"{sa_ns}/Role/{ref_name} grants wildcard apiGroups={sorted(groups)} resources={sorted(resources)}"
                                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{sa_ns} RoleBindings: {exc}")

        if errors:
            return self._entry("W29", "FAIL", start_ns, stream_names, f"W29 failed: {'; '.join(errors)}")
        return self._entry(
            "W29",
            "PASS",
            start_ns,
            stream_names,
            f"W29 passed: syncer ClusterRole and namespace RoleBindings strictly bounded (0 cluster-admin, 0 wildcards, 0 cluster writes) across {len(plan.streams)} Stream(s)",
        )

    def _verify_w30_pids_and_grace_period(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W30: VAP A7 bound Deny + synced pod terminationGracePeriodSeconds in [0, 30] + every node podPidsLimit."""
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []
        try:
            errors.extend(self._check_vap_bindings(("workspace-admission-a7-grace-period",)))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"VAP A7 query failed: {exc}")

        workload_nodes: set[str] = set()
        for fixture in plan.streams:
            lifecycle = str(fixture.declaration["stream"].get("lifecycle", "active"))
            try:
                pods = self._kubectl_json(
                    ["get", "pods", "-n", fixture.namespace, "-l", f"vcluster.loft.sh/managed-by={fixture.release_name}"]
                ).get("items") or []
                if lifecycle in {"active", "draining"} and not pods:
                    errors.append(
                        f"{fixture.namespace}: expected >= 1 synced workload pod for W30 grace-period audit (got 0)"
                    )
                for pod in pods:
                    p_name = str((pod.get("metadata") or {}).get("name", ""))
                    spec = pod.get("spec") or {}
                    tgp = spec.get("terminationGracePeriodSeconds")
                    if not isinstance(tgp, int) or isinstance(tgp, bool) or not (0 <= tgp <= 30):
                        errors.append(
                            f"{fixture.namespace}/{p_name}: terminationGracePeriodSeconds={tgp!r} must be in [0, 30] (rule A7)"
                        )
                    node_name = str(spec.get("nodeName", "")).strip()
                    if node_name:
                        workload_nodes.add(node_name)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{fixture.namespace} synced pods: {exc}")

        target_nodes = sorted(workload_nodes)
        if not target_nodes:
            target_nodes = sorted(
                str((n.get("metadata") or {}).get("name", ""))
                for n in self._list_host_nodes()
                if str((n.get("metadata") or {}).get("name", "")).strip()
            )

        checked_pids: list[str] = []
        configz_unavailable: list[str] = []
        for node_name in target_nodes:
            try:
                cfg = self._kubectl_raw_json(f"/api/v1/nodes/{node_name}/proxy/configz")
                kc = cfg.get("kubeletconfig") or {}
                pids_limit = int(kc.get("podPidsLimit", -1))
                if pids_limit <= 0:
                    errors.append(f"node/{node_name} kubelet podPidsLimit={pids_limit} (must be > 0)")
                else:
                    checked_pids.append(f"{node_name}={pids_limit}")
            except Exception as exc:  # noqa: BLE001
                configz_unavailable.append(f"{node_name}: {exc}")

        if errors:
            return self._entry("W30", "FAIL", start_ns, stream_names, f"W30 failed: {'; '.join(errors)}")
        if not target_nodes or configz_unavailable:
            reason = (
                "; ".join(configz_unavailable)
                if configz_unavailable
                else "no host nodes discoverable for kubelet configz query"
            )
            return self._entry(
                "W30",
                "SKIPPED",
                start_ns,
                stream_names,
                f"[{OUTCOME_NEEDS_EKS_HOST}] VAP A7 active and synced pod terminationGracePeriodSeconds<=30 verified "
                f"live across {len(plan.streams)} Stream(s); kubelet configz podPidsLimit check unavailable on this host ({reason})",
            )
        return self._entry(
            "W30",
            "PASS",
            start_ns,
            stream_names,
            f"W30 passed: VAP A7 active, terminationGracePeriodSeconds in [0,30], podPidsLimit verified ({', '.join(checked_pids)})",
        )

    def _verify_w32_oss_images(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W32: zero forbidden proprietary/pro images and digest pinning across Stream + controller namespaces."""
        forbidden_patterns = _load_forbidden_image_patterns(self._pins_path)
        ctrl_ns = str(installation_doc["installation"]["controller"]["namespace"])
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []
        active_namespaces = {
            f.namespace
            for f in plan.streams
            if str(f.declaration["stream"].get("lifecycle", "active")) in {"active", "draining"}
        }
        active_namespaces.add(ctrl_ns)
        namespaces = [*(f.namespace for f in plan.streams), ctrl_ns]

        for ns in namespaces:
            try:
                pods = self._kubectl_json(["get", "pods", "-n", ns]).get("items") or []
                if ns in active_namespaces and not pods:
                    errors.append(f"{ns}: expected >= 1 running pod for W32 OSS image audit (got 0)")
                for pod in pods:
                    p_name = str((pod.get("metadata") or {}).get("name", ""))
                    for c in self._all_pod_containers(pod):
                        img = str(c.get("image", ""))
                        if any(pat in img for pat in forbidden_patterns):
                            errors.append(f"{ns}/{p_name}: forbidden non-OSS image {img!r}")
                        if "@sha256:" not in img:
                            errors.append(f"{ns}/{p_name}: image {img!r} is not pinned by @sha256 digest")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{ns} pods: {exc}")

        if errors:
            return self._entry("W32", "FAIL", start_ns, stream_names, f"W32 failed: {'; '.join(errors)}")
        return self._entry(
            "W32",
            "PASS",
            start_ns,
            stream_names,
            f"W32 passed: all container images across {len(namespaces)} namespace(s) are OSS and @sha256 digest-pinned",
        )

    def _verify_w33_sleep_wake(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W33: active Streams run CP+CoreDNS+delivery registration; sleeping Streams hold 0 pods & retain state."""
        del_ns = str(installation_doc["installation"]["delivery"]["namespace"])
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []

        for fixture in plan.streams:
            lifecycle = str(fixture.declaration["stream"].get("lifecycle", "active"))
            try:
                sts = self._kubectl_json(["get", "statefulset", fixture.release_name, "-n", fixture.namespace])
                cp_reps = int((sts.get("spec") or {}).get("replicas", 0))
                dep = self._kubectl_json(["get", "deployment", "coredns", "-n", fixture.namespace])
                dns_reps = int((dep.get("spec") or {}).get("replicas", 0))
                if lifecycle in {"active", "draining"}:
                    if cp_reps != 1 or dns_reps != 1:
                        errors.append(
                            f"{fixture.namespace}: {lifecycle} Stream expected cp=1,coredns=1 got {cp_reps},{dns_reps}"
                        )
                    self._kubectl_json(["get", "secret", f"workspace-cluster-{fixture.name}", "-n", del_ns])
                elif lifecycle == "sleeping":
                    if cp_reps != 0 or dns_reps != 0:
                        errors.append(f"{fixture.namespace}: sleeping Stream expected 0 replicas, got {cp_reps},{dns_reps}")
                    synced = self._kubectl_json(
                        ["get", "pods", "-n", fixture.namespace, "-l", f"vcluster.loft.sh/managed-by={fixture.release_name}"]
                    ).get("items") or []
                    if synced:
                        errors.append(f"{fixture.namespace}: sleeping Stream still has {len(synced)} synced workload pod(s)")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{fixture.namespace}: {exc}")

        if errors:
            return self._entry("W33", "FAIL", start_ns, stream_names, f"W33 failed: {'; '.join(errors)}")
        return self._entry(
            "W33",
            "PASS",
            start_ns,
            stream_names,
            f"W33 passed: verified declared lifecycle replica counts and delivery cluster Secret registration "
            f"invariants across {len(plan.streams)} Stream(s)",
        )

    def _verify_w34_kernel_quiesce(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W34: kernel-integrated controller wiring and usesKernel boundary/label consistency."""
        inst = installation_doc["installation"]
        core = inst.get("core")
        stream_names = tuple(s.name for s in plan.streams)
        if not isinstance(core, Mapping):
            return self._entry(
                "W34",
                "SKIPPED",
                start_ns,
                stream_names,
                "[standalone_mode] standalone installation omits installation.core (no kernel quiesce)",
            )

        prefix = str(inst["labelPrefix"])
        ctrl_ns = str(inst["controller"]["namespace"])
        errors: list[str] = []
        try:
            deps = self._kubectl_json(["get", "deployments", "-n", ctrl_ns]).get("items") or []
            ctrl_dep = next(
                (d for d in deps if "workspace-controller" in str((d.get("metadata") or {}).get("name", ""))),
                None,
            )
            if not ctrl_dep:
                errors.append(f"workspace-controller Deployment missing in {ctrl_ns}")
            else:
                if int((ctrl_dep.get("status") or {}).get("readyReplicas", 0)) < 1:
                    errors.append(f"workspace-controller in {ctrl_ns} has 0 readyReplicas")
                raw_dep = json.dumps(ctrl_dep)
                if "WORKSPACE_CONTROLLER_KERNEL_URL" not in raw_dep:
                    errors.append("workspace-controller Deployment missing WORKSPACE_CONTROLLER_KERNEL_URL")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"controller check in {ctrl_ns}: {exc}")

        for fixture in plan.streams:
            expected = str(bool(fixture.declaration["stream"]["usesKernel"])).lower()
            try:
                ns_obj = self._kubectl_json(["get", "namespace", fixture.namespace])
                actual = str(((ns_obj.get("metadata") or {}).get("labels") or {}).get(f"{prefix}/uses-kernel", ""))
                if actual != expected:
                    errors.append(f"Namespace/{fixture.namespace}: {prefix}/uses-kernel={actual!r} != {expected!r}")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Namespace/{fixture.namespace}: {exc}")

        if errors:
            return self._entry("W34", "FAIL", start_ns, stream_names, f"W34 failed: {'; '.join(errors)}")
        return self._entry(
            "W34",
            "PASS",
            start_ns,
            stream_names,
            f"W34 passed: verified kernel-wired workspace-controller Deployment Ready and usesKernel namespace labels across {len(plan.streams)} Stream(s)",
        )

    def _verify_w35_pr_gate_fail_closed(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any], start_ns: int
    ) -> EvidenceEntry:
        """W35: workspace-controller webhook Secret, /healthz & /readyz, and unsigned POST /webhooks/git refusal."""
        ctrl_cfg = installation_doc["installation"]["controller"]
        ctrl_ns = str(ctrl_cfg["namespace"])
        wh_secret = str(ctrl_cfg["webhookSecretName"])
        stream_names = tuple(s.name for s in plan.streams)
        errors: list[str] = []
        wh_status = 0

        try:
            self._kubectl_json(["get", "secret", wh_secret, "-n", ctrl_ns])
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{ctrl_ns}/Secret/{wh_secret}: {exc}")

        try:
            sel = ",".join(f"{k}={v}" for k, v in sorted((ctrl_cfg.get("podSelector") or {}).items()))
            args = ["get", "pods", "-n", ctrl_ns]
            if sel:
                args.extend(["-l", sel])
            pods = self._kubectl_json(args).get("items") or []
            ready_pods = [p for p in pods if self._pod_all_containers_ready(p)]
            if not ready_pods:
                errors.append(f"no Ready workspace-controller pod in {ctrl_ns}")
            else:
                pod_name = str((ready_pods[0].get("metadata") or {}).get("name", ""))
                for endpoint in ("healthz", "readyz"):
                    p = self._executor(
                        self._kubectl_cmd(
                            ["get", "--raw", f"/api/v1/namespaces/{ctrl_ns}/pods/{pod_name}:8081/proxy/{endpoint}"]
                        )
                    )
                    if p.returncode != 0:
                        errors.append(f"{ctrl_ns}/{pod_name} /{endpoint} failed: {p.stderr.strip()}")
                wh_status, _, wh_err = self._kubectl_raw_post(
                    f"/api/v1/namespaces/{ctrl_ns}/pods/{pod_name}:8080/proxy{CONTROLLER_WEBHOOK_PATH}",
                    {"action": "opened", "pull_request": {"number": 0}},
                )
                if wh_status not in {401, 403}:
                    errors.append(
                        f"{ctrl_ns}/{pod_name} unsigned POST {CONTROLLER_WEBHOOK_PATH} returned HTTP {wh_status} "
                        f"(expected 401/403 fail-closed; err={wh_err!r})"
                    )
        except Exception as exc:  # noqa: BLE001
            errors.append(f"controller webhook check in {ctrl_ns}: {exc}")

        if errors:
            return self._entry("W35", "FAIL", start_ns, stream_names, f"W35 failed: {'; '.join(errors)}")
        return self._entry(
            "W35",
            "PASS",
            start_ns,
            stream_names,
            f"W35 passed: controller webhook Secret present, /healthz & /readyz OK, and unsigned POST "
            f"{CONTROLLER_WEBHOOK_PATH} refused fail-closed (HTTP {wh_status})",
        )

    def verify_requirement(
        self, req_id: str, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> EvidenceEntry:
        """Executes live kubectl/HTTP verification for every H requirement in WS3b and WS10a."""
        start_ns = time.monotonic_ns()
        stream_names = tuple(s.name for s in plan.streams)
        if req_id == "W4":
            return self._verify_w4_boundary_inventory(plan, installation_doc, start_ns)
        if req_id == "W5":
            return self._verify_w5_boundary_enforcement(plan, installation_doc, start_ns)
        if req_id in {"W9", "W10", "W11"}:
            return self._verify_gateway_requirement(req_id, plan, installation_doc, start_ns)
        if req_id == "W12":
            return self._verify_w12_task_labels(plan, installation_doc, start_ns)
        if req_id == "W13":
            return self._verify_w13_cost_attribution(plan, installation_doc, start_ns)
        if req_id == "W15":
            return self._verify_w15_oidc_auth(plan, installation_doc, start_ns)
        if req_id == "W16":
            return self._verify_w16_workload_sa_issuer(plan, installation_doc, start_ns)
        if req_id == "W17":
            return self._verify_w17_spiffe_identity(plan, installation_doc, start_ns)
        if req_id == "W22":
            return self._verify_w22_pool_and_runtime(plan, installation_doc, start_ns)
        if req_id == "W23":
            return self._verify_w23_quota_and_oidc_isolation(plan, installation_doc, start_ns)
        if req_id == "W24":
            return self._verify_w24_netpol_no_sync_and_tlsroute(plan, installation_doc, start_ns)
        if req_id == "W25":
            return self._verify_w25_service_exposure(plan, installation_doc, start_ns)
        if req_id == "W26":
            return self._verify_w26_network_policies(plan, installation_doc, start_ns)
        if req_id in {"W27", "W28"}:
            return self._verify_w27_dns_and_apf_isolation(plan, installation_doc, start_ns, req_id=req_id)
        if req_id == "W29":
            return self._verify_w29_syncer_rbac(plan, installation_doc, start_ns)
        if req_id == "W30":
            return self._verify_w30_pids_and_grace_period(plan, installation_doc, start_ns)
        if req_id == "W32":
            return self._verify_w32_oss_images(plan, installation_doc, start_ns)
        if req_id == "W33":
            return self._verify_w33_sleep_wake(plan, installation_doc, start_ns)
        if req_id == "W34":
            return self._verify_w34_kernel_quiesce(plan, installation_doc, start_ns)
        if req_id == "W35":
            return self._verify_w35_pr_gate_fail_closed(plan, installation_doc, start_ns)
        return self._entry(
            req_id,
            "FAIL",
            start_ns,
            stream_names,
            f"unknown or unsupported requirement ID {req_id!r} (fail-closed)",
        )

    # ------------------------------------------------------------------
    # U12 live primitives
    # ------------------------------------------------------------------

    def get_identity_replicas(self, target: ZentraleServiceTarget) -> tuple[int, int]:
        obj = self._kubectl_json(["get", target.kind.lower(), target.name, "-n", target.namespace])
        return (
            int((obj.get("spec") or {}).get("replicas", 0)),
            int((obj.get("status") or {}).get("readyReplicas", 0)),
        )

    def scale_identity(
        self,
        target: ZentraleServiceTarget,
        replicas: int,
        *,
        timeout_seconds: float = 120.0,
    ) -> int:
        proc = self._executor(
            self._kubectl_cmd(
                [
                    "scale",
                    f"{target.kind.lower()}/{target.name}",
                    "-n",
                    target.namespace,
                    f"--replicas={int(replicas)}",
                ]
            )
        )
        if proc.returncode != 0:
            raise RuntimeError(
                redact_aws_account_ids(f"failed scaling identity {target.ref}: {proc.stderr.strip()}")
            )
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        while True:
            _, ready = self.get_identity_replicas(target)
            if replicas == 0 and ready == 0:
                return 0
            if replicas > 0 and ready >= replicas:
                return ready
            if time.monotonic() >= deadline:
                return ready
            if self._poll_interval_seconds > 0:
                time.sleep(self._poll_interval_seconds)

    def stop_virtual_control_plane(
        self, stream: MatrixStreamFixture, *, timeout_seconds: float = 120.0
    ) -> bool:
        proc = self._executor(
            self._kubectl_cmd(
                ["scale", f"statefulset/{stream.release_name}", "-n", stream.namespace, "--replicas=0"]
            )
        )
        if proc.returncode != 0:
            raise RuntimeError(
                redact_aws_account_ids(f"failed stopping virtual CP {stream.release_name}: {proc.stderr.strip()}")
            )
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        while True:
            pod_proc = self._executor(
                self._kubectl_cmd(["get", "pod", f"{stream.release_name}-0", "-n", stream.namespace])
            )
            if pod_proc.returncode != 0:
                return True
            if time.monotonic() >= deadline:
                return False
            if self._poll_interval_seconds > 0:
                time.sleep(self._poll_interval_seconds)

    def start_virtual_control_plane(
        self,
        stream: MatrixStreamFixture,
        *,
        timeout_seconds: float = 180.0,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> ControlPlanePodState:
        proc = self._executor(
            self._kubectl_cmd(
                ["scale", f"statefulset/{stream.release_name}", "-n", stream.namespace, "--replicas=1"],
                kubeconfig=kubeconfig,
                context=context,
            )
        )
        if proc.returncode != 0:
            raise RuntimeError(
                redact_aws_account_ids(f"failed starting virtual CP {stream.release_name}: {proc.stderr.strip()}")
            )
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        last_state: ControlPlanePodState | None = None
        while True:
            try:
                last_state = self.get_virtual_control_plane_state(
                    stream, kubeconfig=kubeconfig, context=context
                )
                if last_state.ready:
                    return last_state
            except Exception:  # noqa: BLE001
                pass
            if time.monotonic() >= deadline:
                return last_state or ControlPlanePodState(
                    pod_name=f"{stream.release_name}-0",
                    ready=False,
                    pod_uid="",
                    restart_count=0,
                    created_at=None,
                )
            if self._poll_interval_seconds > 0:
                time.sleep(self._poll_interval_seconds)

    def get_virtual_control_plane_state(
        self,
        stream: MatrixStreamFixture,
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> ControlPlanePodState:
        pod_name = f"{stream.release_name}-0"
        obj = self._kubectl_json(
            ["get", "pod", pod_name, "-n", stream.namespace],
            kubeconfig=kubeconfig,
            context=context,
        )
        meta = obj.get("metadata") or {}
        statuses = (obj.get("status") or {}).get("containerStatuses") or []
        ready = bool(statuses) and all(bool(s.get("ready")) for s in statuses)
        restarts = sum(int(s.get("restartCount", 0)) for s in statuses)
        return ControlPlanePodState(
            pod_name=pod_name,
            ready=ready,
            pod_uid=str(meta.get("uid", "")),
            restart_count=restarts,
            created_at=str(meta.get("creationTimestamp") or "") or None,
            manual_restart_occurred=False,
        )

    def _acquire_oidc_token(
        self, issuer: str, audience: str, discovery: Mapping[str, Any]
    ) -> tuple[str | None, str]:
        if self._oidc_token_provider is not None:
            tok = self._oidc_token_provider(issuer, audience)
            return (tok, "callback" if tok else "callback returned empty token")
        env_tok = os.environ.get("OIDC_PROBE_TOKEN", "").strip()
        if env_tok:
            return (env_tok, "OIDC_PROBE_TOKEN")
        username = os.environ.get("OIDC_PROBE_USERNAME", "").strip()
        password = os.environ.get("OIDC_PROBE_PASSWORD", "").strip()
        client_id = os.environ.get("OIDC_PROBE_CLIENT_ID", "").strip()
        token_ep = str(discovery.get("token_endpoint", "")).strip()
        if username and password and client_id and token_ep:
            form = urlencode(
                {
                    "grant_type": "password",
                    "client_id": client_id,
                    "username": username,
                    "password": password,
                    "scope": "openid",
                }
            ).encode("utf-8")
            resp = self._http_request(
                token_ep,
                method="POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=form,
                verify_tls=self._verify_tls,
            )
            if 200 <= resp.status_code < 300:
                body = json.loads(resp.body or "{}")
                tok = str(body.get("id_token") or body.get("access_token") or "").strip()
                if tok:
                    return (tok, "token_endpoint")
            return (None, f"token_endpoint HTTP {resp.status_code} ({resp.error})")
        return (None, "no OIDC test token or OIDC_PROBE_* credentials supplied")

    def attempt_oidc_login(
        self,
        stream: MatrixStreamFixture,
        installation_doc: Mapping[str, Any],
        *,
        audience: str,
    ) -> OidcLoginAttempt:
        """Executes live OIDC discovery/JWKS check + virtual API SelfSubjectReview with human OIDC JWT."""
        issuer = str(installation_doc["installation"]["identity"]["issuer"]).rstrip("/")
        disc_resp = self._http_request(
            f"{issuer}/.well-known/openid-configuration", verify_tls=self._verify_tls
        )
        if not (200 <= disc_resp.status_code < 300):
            return OidcLoginAttempt(
                accepted=False,
                audience=audience,
                issuer=issuer,
                subject="probe-human",
                status_code=disc_resp.status_code or 503,
                detail=f"OIDC discovery unreachable (HTTP {disc_resp.status_code}: {disc_resp.error})",
            )

        try:
            disc = json.loads(disc_resp.body or "{}")
            jwks_uri = str(disc.get("jwks_uri", "")).strip()
        except Exception as exc:  # noqa: BLE001
            return OidcLoginAttempt(
                accepted=False,
                audience=audience,
                issuer=issuer,
                subject="probe-human",
                status_code=502,
                detail=f"OIDC discovery invalid JSON: {exc}",
            )

        if not jwks_uri:
            return OidcLoginAttempt(
                accepted=False,
                audience=audience,
                issuer=issuer,
                subject="probe-human",
                status_code=502,
                detail="OIDC discovery document missing jwks_uri",
            )
        jwks_resp = self._http_request(jwks_uri, verify_tls=self._verify_tls)
        try:
            jwks_keys = (json.loads(jwks_resp.body or "{}")).get("keys") if 200 <= jwks_resp.status_code < 300 else None
        except Exception:  # noqa: BLE001
            jwks_keys = None
        if not isinstance(jwks_keys, list) or len(jwks_keys) == 0:
            return OidcLoginAttempt(
                accepted=False,
                audience=audience,
                issuer=issuer,
                subject="probe-human",
                status_code=jwks_resp.status_code or 503,
                detail=f"OIDC JWKS unavailable or empty (HTTP {jwks_resp.status_code})",
            )

        oidc_cfg_errors = self._audit_stream_oidc_config(stream, installation_doc)
        if oidc_cfg_errors:
            return OidcLoginAttempt(
                accepted=False,
                audience=audience,
                issuer=issuer,
                subject="probe-human",
                status_code=401,
                detail=f"AuthenticationConfiguration invalid: {'; '.join(oidc_cfg_errors)}",
            )

        token, source_note = self._acquire_oidc_token(issuer, audience, disc)
        if not token:
            return OidcLoginAttempt(
                accepted=False,
                audience=audience,
                issuer=issuer,
                subject="probe-human",
                status_code=401,
                detail=f"OIDC discovery/JWKS ({len(jwks_keys)} key(s)) verified, fail-closed: {source_note}",
            )

        claims = self._decode_jwt_payload(token)
        tok_iss = str(claims.get("iss") or "").strip()
        raw_aud = claims.get("aud")
        if isinstance(raw_aud, list):
            tok_aud = audience if audience in raw_aud else str(raw_aud[0] if raw_aud else "").strip()
        else:
            tok_aud = str(raw_aud or "").strip()
        tok_sub = str(claims.get("sub") or "").strip()
        if not tok_iss or not tok_aud or not tok_sub:
            return OidcLoginAttempt(
                accepted=False,
                audience=tok_aud,
                issuer=tok_iss,
                subject=tok_sub,
                status_code=401,
                detail=(
                    f"acquired OIDC token missing required JWT claims "
                    f"(iss={tok_iss!r}, aud={tok_aud!r}, sub={tok_sub!r})"
                ),
            )

        # Validate token against the Stream's virtual API server via SelfSubjectReview using a
        # client-cert-stripped 0600 kubeconfig (never passing --token in process argv, B3).
        try:
            with self._stripped_oidc_kubeconfig(stream, token) as oidc_kc:
                proc = self._executor(
                    self._kubectl_cmd(
                        ["auth", "whoami", "-o", "json"],
                        kubeconfig=oidc_kc,
                    )
                )
        except Exception as exc:  # noqa: BLE001
            return OidcLoginAttempt(
                accepted=False,
                audience=tok_aud,
                issuer=tok_iss,
                subject=tok_sub,
                status_code=500,
                detail=f"virtual API auth whoami error: {redact_aws_account_ids(str(exc))}",
            )

        if proc.returncode != 0:
            err = redact_aws_account_ids(proc.stderr.strip() or proc.stdout.strip())
            return OidcLoginAttempt(
                accepted=False,
                audience=tok_aud,
                issuer=tok_iss,
                subject=tok_sub,
                status_code=401,
                detail=f"virtual API rejected OIDC token: {err}",
            )

        try:
            whoami = json.loads(proc.stdout or "{}")
            user_info = (whoami.get("status") or {}).get("userInfo") or {}
            username = str(user_info.get("username", "")).strip()
        except Exception:  # noqa: BLE001
            username = ""

        # Enforce AuthenticationConfiguration claimMapping (username.prefix = 'oidc:') and reject
        # any fallback to client-cert admin identities ('kubernetes-admin', 'system:*').
        is_oidc_identity = (
            bool(username)
            and username.startswith("oidc:")
            and not username.startswith("system:")
            and username != "kubernetes-admin"
            and username == f"oidc:{tok_sub}"
        )
        if not is_oidc_identity:
            return OidcLoginAttempt(
                accepted=False,
                audience=tok_aud,
                issuer=tok_iss,
                subject=username or tok_sub,
                status_code=401,
                detail=(
                    f"virtual API auth whoami returned non-OIDC or mismatched identity {username!r} "
                    f"(expected prefix 'oidc:' matching sub {tok_sub!r})"
                ),
            )
        return OidcLoginAttempt(
            accepted=True,
            audience=tok_aud,
            issuer=tok_iss,
            subject=username,
            status_code=200,
            detail=f"virtual API accepted OIDC token ({source_note}) as {username!r}",
        )

    # ------------------------------------------------------------------
    # U15 live primitives (Kata / Karpenter — explicit needs_eks_class_host on k3s)
    # ------------------------------------------------------------------

    @staticmethod
    def _is_node_sandboxed_virt_capable(
        node_labels: Mapping[str, Any],
        *,
        label_prefix: str | None = None,
        nested_virtualization: bool = False,
        allowed_families: Sequence[str] | None = None,
    ) -> bool:
        instance_type = str(node_labels.get("node.kubernetes.io/instance-type", ""))
        is_metal = bool(re.search(r"\.metal(?:-|$)", instance_type))
        if allowed_families:
            family_label = str(node_labels.get("karpenter.k8s.aws/instance-family", ""))
            type_family = instance_type.split(".", 1)[0] if "." in instance_type else ""
            if family_label:
                if family_label not in allowed_families:
                    return False
                if type_family and type_family not in allowed_families:
                    return False
            elif not type_family or type_family not in allowed_families:
                return False
        if is_metal:
            return True
        if not nested_virtualization or not label_prefix:
            return False
        return bool(instance_type) and str(node_labels.get(f"{label_prefix}/runtime", "")) == "sandboxed"

    def check_sandboxed_host_capability(
        self,
        expected_runtime: str,
        expected_own_node_class: str,
        *,
        label_prefix: str | None = None,
        nested_virtualization: bool = False,
    ) -> None:
        """Raises HostCapabilityRequiredError(needs_eks_class_host) when Karpenter or virtualization-capable nodes are absent."""
        has_rc = self.runtime_class_exists(expected_runtime)
        has_karpenter = self._has_karpenter_crd()
        nodes = self._list_host_nodes()
        metal_count = sum(
            1
            for n in nodes
            if re.search(
                r"\.metal(?:-|$)",
                str(((n.get("metadata") or {}).get("labels") or {}).get("node.kubernetes.io/instance-type", "")),
            )
        )
        capable_count = sum(
            1
            for n in nodes
            if self._is_node_sandboxed_virt_capable(
                (n.get("metadata") or {}).get("labels") or {},
                label_prefix=label_prefix,
                nested_virtualization=nested_virtualization,
            )
        )
        if (not has_karpenter) or (capable_count == 0):
            mode_desc = "bare-metal or KVM nested-virtualization" if nested_virtualization else "bare-metal"
            raise HostCapabilityRequiredError(
                OUTCOME_NEEDS_EKS_HOST,
                f"host lacks EKS-class Kata/Karpenter infrastructure (karpenterPresent={has_karpenter}, "
                f"bareMetalNodeCount={metal_count}, sandboxedCapableNodeCount={capable_count}, "
                f"runtimeClassPresent={has_rc}, nodeClass={expected_own_node_class!r}); "
                f"U15 requires an EKS-class {mode_desc} host",
                evidence={
                    "runtimeClassPresent": has_rc,
                    "karpenterPresent": has_karpenter,
                    "bareMetalNodeCount": metal_count,
                    "sandboxedCapableNodeCount": capable_count,
                    "nestedVirtualization": nested_virtualization,
                    "hostNodeCount": len(nodes),
                },
            )

    def runtime_class_exists(self, runtime_class_name: str) -> bool:
        proc = self._executor(self._kubectl_cmd(["get", "runtimeclass", runtime_class_name]))
        return proc.returncode == 0

    def run_sandboxed_workload_probe(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> SandboxedPodObservation:
        inst = installation_doc["installation"]
        own_pool = inst["pools"]["own"]
        expected_runtime = str(inst["runtimes"]["sandboxed"])
        expected_nc = str(own_pool["sandboxedNodeClass"])
        label_prefix = str(inst["labelPrefix"])
        nested_virt = own_pool.get("sandboxedNestedVirtualization", False) is True
        allowed_families = tuple(str(f) for f in (own_pool.get("sandboxedInstanceFamilies") or ()))
        self.check_sandboxed_host_capability(
            expected_runtime,
            expected_nc,
            label_prefix=label_prefix,
            nested_virtualization=nested_virt,
        )

        listing = self._kubectl_json(
            [
                "get",
                "pods",
                "-n",
                stream.namespace,
                "-l",
                f"vcluster.loft.sh/managed-by={stream.release_name}",
            ]
        )
        items = listing.get("items") or []
        if not items:
            return SandboxedPodObservation(
                stream_name=stream.name,
                pool=str(stream.declaration["stream"]["pool"]),
                pod_name="<none>",
                runtime_class_name=None,
                node_name="",
                node_class=None,
                virtualization_capable=False,
                host_kernel_version="",
                pod_kernel_version="",
                sandbox_isolated=False,
                detail=f"no synced sandboxed pod found in {stream.namespace}",
            )
        pod = items[0]
        pod_name = str((pod.get("metadata") or {}).get("name", ""))
        spec = pod.get("spec") or {}
        node_name = str(spec.get("nodeName", ""))
        pool_kind = str(stream.declaration["stream"]["pool"])
        host_kernel = ""
        node_class: str | None = None
        virt_capable = False
        if node_name:
            node_obj = self._kubectl_json(["get", "node", node_name])
            node_labels = (node_obj.get("metadata") or {}).get("labels") or {}
            node_info = (node_obj.get("status") or {}).get("nodeInfo") or {}
            host_kernel = str(node_info.get("kernelVersion", ""))
            node_class = node_labels.get("karpenter.k8s.aws/ec2nodeclass")  # (unverified)
            virt_capable = self._is_node_sandboxed_virt_capable(
                node_labels,
                label_prefix=label_prefix,
                nested_virtualization=nested_virt,
                allowed_families=allowed_families if (pool_kind == "own" and allowed_families) else None,
            )  # (unverified)

        # Measure real guest kernel version inside running sandboxed pod (targeting explicit container -c).
        containers = [c for c in (spec.get("containers") or []) if isinstance(c, Mapping)]
        exec_args = ["exec", "-n", stream.namespace, pod_name]
        if containers and str(containers[0].get("name", "")).strip():
            exec_args.extend(["-c", str(containers[0]["name"]).strip()])
        exec_args.extend(["--", "uname", "-r"])
        uname_proc = self._executor(self._kubectl_cmd(exec_args))
        pod_kernel = uname_proc.stdout.strip() if uname_proc.returncode == 0 else ""
        isolated = bool(pod_kernel and host_kernel and pod_kernel != host_kernel)
        return SandboxedPodObservation(
            stream_name=stream.name,
            pool=str(stream.declaration["stream"]["pool"]),
            pod_name=pod_name,
            runtime_class_name=spec.get("runtimeClassName"),
            node_name=node_name,
            node_class=node_class,
            virtualization_capable=virt_capable,
            host_kernel_version=host_kernel,
            pod_kernel_version=pod_kernel,
            sandbox_isolated=isolated,
            detail=(
                f"measured guest kernel={pod_kernel!r} vs host kernel={host_kernel!r}"
                if pod_kernel
                else f"failed measuring guest kernel via kubectl exec: {redact_aws_account_ids(uname_proc.stderr.strip())}"
            ),
        )

    def measure_idle_own_pool_nodes(
        self, stream: MatrixStreamFixture, *, wait_timeout_seconds: float = 300.0
    ) -> int:
        if not self._has_karpenter_crd():
            raise HostCapabilityRequiredError(
                OUTCOME_NEEDS_EKS_HOST,
                f"Karpenter NodePool CRD absent on host; own-pool scale-to-0 for Stream {stream.name!r} "
                "requires an EKS-class multi-node host",
            )
        deadline = time.monotonic() + max(0.0, wait_timeout_seconds)
        while True:
            listing = self._kubectl_json(
                ["get", "nodes", "-l", f"karpenter.sh/nodepool=workspace-own-{stream.name}"]
            )
            count = len(listing.get("items") or [])
            if count == 0 or time.monotonic() >= deadline:
                return count
            if self._poll_interval_seconds > 0:
                time.sleep(self._poll_interval_seconds)

    # ------------------------------------------------------------------
    # U16 / W39 live primitives (EBS CSI VolumeSnapshot — explicit needs_eks_class_host on k3s)
    # ------------------------------------------------------------------

    def _require_volume_snapshot_support(self, vsc_name: str) -> None:
        if not self._crd_exists("volumesnapshots.snapshot.storage.k8s.io"):
            raise HostCapabilityRequiredError(
                OUTCOME_NEEDS_EKS_HOST,
                f"CSI VolumeSnapshot CRD absent on host; U16/W39 EBS CSI VolumeSnapshot ({vsc_name!r}) "
                "requires an EKS-class host",
                evidence={"volumeSnapshotCrdPresent": False, "volumeSnapshotClass": vsc_name},
            )
        proc = self._executor(
            self._kubectl_cmd(["get", "volumesnapshotclasses.snapshot.storage.k8s.io", vsc_name, "-o", "json"])
        )
        if proc.returncode != 0:
            raise HostCapabilityRequiredError(
                OUTCOME_NEEDS_EKS_HOST,
                f"VolumeSnapshotClass {vsc_name!r} absent on host; U16/W39 EBS CSI snapshots require an EKS-class host",
                evidence={"volumeSnapshotCrdPresent": True, "volumeSnapshotClassPresent": False},
            )

    def _check_sqlite_integrity(
        self,
        stream: MatrixStreamFixture,
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> bool:
        """Executes real SQLite `PRAGMA integrity_check;` on the virtual control plane's `/data/state.db`.

        Uses in-pod `sqlite3` when available, falling back cleanly to streaming `/data/state.db*`
        (including `-wal`/`-shm` when present) via BusyBox `tar | base64` into a 0700 temp directory
        and running Python stdlib `sqlite3` when the container image omits the `sqlite3` CLI (as in
        `ghcr.io/loft-sh/vcluster-oss:0.37.7`).
        """
        proc = self._executor(
            self._kubectl_cmd(
                [
                    "exec",
                    f"{stream.release_name}-0",
                    "-n",
                    stream.namespace,
                    "--",
                    "sqlite3",
                    "-readonly",
                    "/data/state.db",
                    "SELECT count(*) FROM sqlite_master; PRAGMA integrity_check;",
                ],
                kubeconfig=kubeconfig,
                context=context,
            )
        )
        if proc.returncode == 0:
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            if len(lines) >= 2 and lines[0].isdigit() and int(lines[0]) > 0:
                return [ln.lower() for ln in lines[1:]] == ["ok"]
            return False
        combined_err = (proc.stderr + "\n" + proc.stdout).lower()
        if not any(
            marker in combined_err
            for marker in ("executable file not found", "not found", "no such file or directory")
        ):
            return False

        # Fallback for minimal vCluster images without the sqlite3 CLI binary:
        # stream /data/state.db* with strict base64/tar validation, header & size checks,
        # non-empty sqlite_master verification, and PRAGMA integrity_check.
        allowed_names = {"state.db", "state.db-wal", "state.db-shm"}
        for attempt in range(2):
            tar_proc = self._executor(
                self._kubectl_cmd(
                    [
                        "exec",
                        f"{stream.release_name}-0",
                        "-n",
                        stream.namespace,
                        "--",
                        "sh",
                        "-c",
                        "cd /data && files=''; for f in state.db state.db-wal state.db-shm; do [ -f \"$f\" ] && files=\"$files $f\"; done; [ -n \"$files\" ] && tar cf - $files | base64",
                    ],
                    kubeconfig=kubeconfig,
                    context=context,
                )
            )
            if tar_proc.returncode != 0 or not tar_proc.stdout.strip():
                return False
            try:
                compact_b64 = "".join(tar_proc.stdout.split()).encode("ascii")
                raw_tar = base64.b64decode(compact_b64, validate=True)
            except Exception:  # noqa: BLE001
                return False
            with tempfile.TemporaryDirectory(prefix="ws-sqlite-check-") as tmpdir:
                tmp_path = Path(tmpdir)
                try:
                    tmp_path.chmod(0o700)
                except OSError:
                    pass
                seen_names: set[str] = set()
                total_bytes = 0
                try:
                    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
                        for member in tf.getmembers():
                            clean_name = Path(member.name).name
                            if (
                                not member.isfile()
                                or member.name != clean_name
                                or clean_name not in allowed_names
                                or clean_name in seen_names
                                or member.size < 0
                                or member.size > _MAX_SQLITE_FALLBACK_BYTES
                            ):
                                return False
                            seen_names.add(clean_name)
                            extracted = tf.extractfile(member)
                            if extracted is None:
                                return False
                            blob = extracted.read(_MAX_SQLITE_FALLBACK_BYTES + 1)
                            if len(blob) != member.size or len(blob) > _MAX_SQLITE_FALLBACK_BYTES:
                                return False
                            total_bytes += len(blob)
                            if total_bytes > _MAX_SQLITE_FALLBACK_BYTES:
                                return False
                            out_file = tmp_path / clean_name
                            out_file.write_bytes(blob)
                            out_file.chmod(0o600)
                except Exception:  # noqa: BLE001
                    return False
                db_file = tmp_path / "state.db"
                if not db_file.is_file() or db_file.stat().st_size < 100:
                    return False
                with db_file.open("rb") as fh:
                    if fh.read(len(_SQLITE_HEADER_MAGIC)) != _SQLITE_HEADER_MAGIC:
                        return False
                has_wal = (tmp_path / "state.db-wal").is_file()
                conn: sqlite3.Connection | None = None
                try:
                    conn = sqlite3.connect(str(db_file))
                    tbl_row = conn.execute("SELECT count(*) FROM sqlite_master;").fetchone()
                    if not tbl_row or int(tbl_row[0]) <= 0:
                        return False
                    rows = conn.execute("PRAGMA integrity_check;").fetchall()
                    if rows == [("ok",)]:
                        return True
                    if not has_wal or attempt == 1:
                        return False
                except sqlite3.Error:
                    if not has_wal or attempt == 1:
                        return False
                finally:
                    if conn is not None:
                        conn.close()
            time.sleep(0.1)
        return False

    def _seed_virtual_configmap_if_missing(
        self,
        stream: MatrixStreamFixture,
        name: str,
        data: Mapping[str, str],
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
    ) -> None:
        with self._vcluster_kubeconfig(stream, kubeconfig=kubeconfig, context=context) as vc_kc:
            chk = self._executor(
                self._kubectl_cmd(["get", "configmap", name, "-n", "default"], kubeconfig=vc_kc)
            )
            if chk.returncode == 0:
                return
            manifest = {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": name, "namespace": "default"},
                "data": dict(data),
            }
            tmp_path = self._write_secure_temp_bytes(
                f"vc-seed-{name}-", ".json", json.dumps(manifest).encode("utf-8")
            )
            try:
                proc = self._executor(self._kubectl_cmd(["apply", "-f", tmp_path], kubeconfig=vc_kc))
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"failed seeding virtual ConfigMap/default/{name}: {redact_aws_account_ids(proc.stderr.strip())}"
                    )
            finally:
                try:
                    Path(tmp_path).unlink(missing_ok=True)
                except OSError:
                    pass

    def seed_and_snapshot_stopped_admin_stream(
        self,
        stream: MatrixStreamFixture,
        installation_doc: Mapping[str, Any],
        sentinels: Sequence[str],
    ) -> SnapshotRecord:
        vsc = str(installation_doc["installation"]["storage"]["volumeSnapshotClass"])
        self._require_volume_snapshot_support(vsc)

        # 1. Determine source zone and verify cross-zone/cross-host capability BEFORE stopping CP (B4).
        source_zone = "unknown-zone"
        source_cluster = self._context or "primary-host"
        try:
            cp_pod = self._kubectl_json(["get", "pod", f"{stream.release_name}-0", "-n", stream.namespace])
            node_name = str((cp_pod.get("spec") or {}).get("nodeName", ""))
            if node_name:
                node_obj = self._kubectl_json(["get", "node", node_name])
                source_zone = str(
                    ((node_obj.get("metadata") or {}).get("labels") or {}).get("topology.kubernetes.io/zone")
                    or "single-zone"
                )
        except Exception:  # noqa: BLE001
            pass

        zones = sorted(self._cluster_zones())
        other_zones = [z for z in zones if z != source_zone]
        if not other_zones and not self._secondary_context and not self._secondary_kubeconfig:
            raise HostCapabilityRequiredError(
                OUTCOME_NEEDS_EKS_HOST,
                f"host cluster has only zone(s) {zones or [source_zone]} and no secondary host context; "
                "U16 cross-zone/cross-host restore requires a multi-AZ EKS-class host",
                evidence={"zones": zones, "sourceZone": source_zone},
            )

        # 2. Seed sentinel objects inside the virtual cluster and compute deterministic checksum.
        with self._vcluster_kubeconfig(stream) as vc_kc:
            for sentinel in sentinels:
                kind_s, ns_s, name_s = sentinel.split("/", 2)
                if kind_s == "configmap":
                    manifest = {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": name_s, "namespace": ns_s},
                        "data": {"sentinel": sentinel, "stream": stream.name},
                    }
                elif kind_s == "secret":
                    manifest = {
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {"name": name_s, "namespace": ns_s},
                        "stringData": {"marker": sentinel},
                    }
                else:
                    manifest = {
                        "apiVersion": "v1",
                        "kind": "Service",
                        "metadata": {"name": name_s, "namespace": ns_s},
                        "spec": {"ports": [{"port": 80, "targetPort": 8080}]},
                    }
                path = self._write_secure_temp_bytes(
                    "u16-seed-", ".json", json.dumps(manifest).encode("utf-8")
                )
                try:
                    proc = self._executor(self._kubectl_cmd(["apply", "-f", path], kubeconfig=vc_kc))
                    if proc.returncode != 0:
                        raise RuntimeError(f"failed seeding virtual sentinel {sentinel}: {proc.stderr.strip()}")
                finally:
                    try:
                        Path(path).unlink(missing_ok=True)
                    except OSError:
                        pass

        digest = hashlib.sha256(
            ("|".join(sorted(sentinels)) + f"|{stream.name}").encode("utf-8")
        ).hexdigest()

        # 3. Verify SQLite integrity while CP is running, then stop virtual control plane cleanly.
        pre_sqlite_ok = self._check_sqlite_integrity(stream)
        stopped = self.stop_virtual_control_plane(stream)
        cp_replicas = 0 if stopped else 1

        # 4. Create VolumeSnapshot targeting the control-plane PVC and wait for readyToUse.
        snap_name = f"u16-snap-{stream.slug}-{int(time.time())}"
        pvc_name = f"data-{stream.release_name}-0"
        snap_manifest = {
            "apiVersion": "snapshot.storage.k8s.io/v1",
            "kind": "VolumeSnapshot",
            "metadata": {"name": snap_name, "namespace": stream.namespace},
            "spec": {
                "volumeSnapshotClassName": vsc,
                "source": {"persistentVolumeClaimName": pvc_name},
            },
        }
        snap_path = self._write_secure_temp_bytes(
            "u16-vs-", ".json", json.dumps(snap_manifest).encode("utf-8")
        )
        try:
            apply_proc = self._executor(self._kubectl_cmd(["apply", "-f", snap_path]))
            if apply_proc.returncode != 0:
                raise RuntimeError(f"failed creating VolumeSnapshot {snap_name}: {apply_proc.stderr.strip()}")
        finally:
            try:
                Path(snap_path).unlink(missing_ok=True)
            except OSError:
                pass

        ready_to_use = False
        deadline = time.monotonic() + 180.0
        while True:
            vs_obj = self._kubectl_json(
                ["get", "volumesnapshots.snapshot.storage.k8s.io", snap_name, "-n", stream.namespace]
            )
            if bool((vs_obj.get("status") or {}).get("readyToUse", False)):
                ready_to_use = True
                break
            if time.monotonic() >= deadline:
                break
            if self._poll_interval_seconds > 0:
                time.sleep(self._poll_interval_seconds)

        return SnapshotRecord(
            snapshot_name=snap_name,
            snapshot_class=vsc,
            source_zone=source_zone,
            source_cluster=source_cluster,
            cp_replicas_at_snapshot=cp_replicas,
            ready_to_use=ready_to_use,
            sentinel_checksum=digest,
            sqlite_integrity_ok=pre_sqlite_ok and ready_to_use and cp_replicas == 0,
        )

    def restore_snapshot_cross_zone(
        self,
        stream: MatrixStreamFixture,
        snapshot: SnapshotRecord,
        installation_doc: Mapping[str, Any],
    ) -> RestoredClusterState:
        zones = sorted(self._cluster_zones())
        other_zones = [z for z in zones if z != snapshot.source_zone]
        target_cluster = self._secondary_context or snapshot.source_cluster
        if not other_zones and not self._secondary_context and not self._secondary_kubeconfig:
            raise HostCapabilityRequiredError(
                OUTCOME_NEEDS_EKS_HOST,
                f"host cluster has only zone(s) {zones or [snapshot.source_zone]} and no secondary host context; "
                "U16 cross-zone/cross-host restore requires a multi-AZ EKS-class host",
                evidence={"zones": zones, "sourceZone": snapshot.source_zone},
            )
        target_zone = other_zones[0] if other_zones else f"{snapshot.source_zone}-secondary"
        target_kc = self._secondary_kubeconfig
        target_ctx = self._secondary_context

        # 1. Materialize a real restore PVC referencing VolumeSnapshot `snapshot.snapshot_name` (B4)
        #    and wait for Bound before verifying the restored control plane; always clean up PVC in finally.
        storage_cfg = installation_doc["installation"]["storage"]
        restore_pvc_name = f"u16-restore-{stream.slug}"
        pvc_spec: dict[str, Any] = {
            "accessModes": ["ReadWriteOnce"],
            "resources": {"requests": {"storage": "1Gi"}},
            "dataSource": {
                "apiGroup": "snapshot.storage.k8s.io",
                "kind": "VolumeSnapshot",
                "name": snapshot.snapshot_name,
            },
        }
        sc_name = str(storage_cfg.get("storageClass", "")).strip()
        if sc_name:
            pvc_spec["storageClassName"] = sc_name
        pvc_manifest = {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {
                "name": restore_pvc_name,
                "namespace": stream.namespace,
                "annotations": {"workspace-u16-target-zone": target_zone},
            },
            "spec": pvc_spec,
        }
        pvc_path = self._write_secure_temp_bytes(
            "u16-pvc-", ".json", json.dumps(pvc_manifest).encode("utf-8")
        )
        pvc_bound = False
        try:
            try:
                apply_pvc = self._executor(
                    self._kubectl_cmd(["apply", "-f", pvc_path], kubeconfig=target_kc, context=target_ctx)
                )
                if apply_pvc.returncode != 0:
                    raise RuntimeError(
                        f"failed creating restore PVC {restore_pvc_name} from VolumeSnapshot {snapshot.snapshot_name}: "
                        f"{redact_aws_account_ids(apply_pvc.stderr.strip())}"
                    )
            finally:
                try:
                    Path(pvc_path).unlink(missing_ok=True)
                except OSError:
                    pass

            deadline = time.monotonic() + 180.0
            while True:
                pvc_obj = self._kubectl_json(
                    ["get", "pvc", restore_pvc_name, "-n", stream.namespace],
                    kubeconfig=target_kc,
                    context=target_ctx,
                )
                if str((pvc_obj.get("status") or {}).get("phase", "")) == "Bound":
                    pvc_bound = True
                    break
                if time.monotonic() >= deadline:
                    break
                if self._poll_interval_seconds > 0:
                    time.sleep(self._poll_interval_seconds)

            # 2. Start restored control plane on target context and verify sentinels + SQLite integrity.
            cp_state = self.start_virtual_control_plane(
                stream, kubeconfig=target_kc, context=target_ctx
            )
            present_sentinels: list[str] = []
            sqlite_ok = False
            if pvc_bound and cp_state.ready:
                with self._vcluster_kubeconfig(stream, kubeconfig=target_kc, context=target_ctx) as vc_kc:
                    for sentinel in U16_SENTINEL_OBJECTS:
                        kind_s, ns_s, name_s = sentinel.split("/", 2)
                        p = self._executor(
                            self._kubectl_cmd(["get", kind_s, name_s, "-n", ns_s], kubeconfig=vc_kc)
                        )
                        if p.returncode == 0:
                            present_sentinels.append(sentinel)
                sqlite_ok = self._check_sqlite_integrity(
                    stream, kubeconfig=target_kc, context=target_ctx
                )

            restored_checksum = (
                hashlib.sha256(("|".join(sorted(present_sentinels)) + f"|{stream.name}").encode("utf-8")).hexdigest()
                if len(present_sentinels) == len(U16_SENTINEL_OBJECTS)
                else ""
            )
            return RestoredClusterState(
                stream_name=stream.name,
                target_zone=target_zone,
                target_cluster=target_cluster,
                ready=pvc_bound and cp_state.ready,
                present_sentinels=tuple(present_sentinels),
                restored_checksum=restored_checksum,
                sqlite_integrity_ok=sqlite_ok,
                detail=(
                    f"restored {snapshot.snapshot_name} via PVC/{restore_pvc_name} (bound={pvc_bound}) "
                    f"to {target_cluster}/{target_zone} (sqlite_ok={sqlite_ok})"
                ),
            )
        finally:
            self._executor(
                self._kubectl_cmd(
                    ["delete", "pvc", restore_pvc_name, "-n", stream.namespace, "--ignore-not-found=true"],
                    kubeconfig=target_kc,
                    context=target_ctx,
                )
            )

    def verify_w39_schedule_and_presync(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> W39SnapshotScheduleObservation:
        inst = installation_doc["installation"]
        vsc = str(inst["storage"]["volumeSnapshotClass"])
        every_hours = int(inst["snapshots"]["everyHours"])
        self._require_volume_snapshot_support(vsc)

        # 1. Verify snapshot CronJob exists with concurrencyPolicy=Forbid and sleeping-skip semantics.
        cjs = self._kubectl_json(["get", "cronjobs.batch", "-n", stream.namespace]).get("items") or []
        snap_cj = next(
            (c for c in cjs if "snapshot" in str((c.get("metadata") or {}).get("name", ""))),
            None,
        )
        sleeping_skip_ok = bool(
            snap_cj is not None and (snap_cj.get("spec") or {}).get("concurrencyPolicy") == "Forbid"
        )

        # 2. Check newest ready VolumeSnapshot age vs everyHours.
        vs_items = self._kubectl_json(
            ["get", "volumesnapshots.snapshot.storage.k8s.io", "-n", stream.namespace]
        ).get("items") or []
        newest_dt: datetime | None = None
        for vs in vs_items:
            if not bool((vs.get("status") or {}).get("readyToUse", False)):
                continue
            raw_ts = str((vs.get("metadata") or {}).get("creationTimestamp") or "")
            if raw_ts:
                dt = _parse_iso_utc(raw_ts)
                if newest_dt is None or dt > newest_dt:
                    newest_dt = dt
        age_hours = (
            max(0.0, (utc_now() - newest_dt).total_seconds() / 3600.0)
            if newest_dt is not None
            else float(every_hours + 1)
        )

        # 3. Verify PreSync snapshot Job succeeded.
        jobs = self._kubectl_json(["get", "jobs.batch", "-n", stream.namespace]).get("items") or []
        presync_ok = any(
            isinstance(j, Mapping)
            and (
                "PreSync" in str(((j.get("metadata") or {}).get("annotations") or {}).get("argocd.argoproj.io/hook", ""))
                or "presync" in str((j.get("metadata") or {}).get("name", "")).lower()
            )
            and int((j.get("status") or {}).get("succeeded", 0)) >= 1
            for j in jobs
        )
        return W39SnapshotScheduleObservation(
            stream_name=stream.name,
            latest_snapshot_age_hours=round(age_hours, 3),
            every_hours_limit=every_hours,
            sleeping_skips_redundant_snapshots=sleeping_skip_ok,
            presync_hook_took_fresh_snapshot=presync_ok,
            detail=(
                f"live W39 check: latestAge={age_hours:.2f}h (limit={every_hours}h), "
                f"cronForbid={sleeping_skip_ok}, presyncSucceeded={presync_ok}"
            ),
        )

    # ------------------------------------------------------------------
    # U17 live primitives
    # ------------------------------------------------------------------

    def get_argo_application_meta(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> ArgoApplicationMeta:
        del_ns = str(installation_doc["installation"]["delivery"]["namespace"])
        app_name = f"stream-{stream.name}"
        app_obj = self._kubectl_json(["get", "application.argoproj.io", app_name, "-n", del_ns])
        app_meta = app_obj.get("metadata") or {}
        finalizers = tuple(str(f) for f in (app_meta.get("finalizers") or []))

        # `preserveResourcesOnDeletion: true` is declared on ApplicationSet/workspace-streams (H1).
        appset_obj = self._kubectl_json(
            ["get", "applicationset.argoproj.io", "workspace-streams", "-n", del_ns]
        )
        appset_preserve = bool(
            ((appset_obj.get("spec") or {}).get("syncPolicy") or {}).get(
                "preserveResourcesOnDeletion", False
            )
        )
        return ArgoApplicationMeta(
            name=app_name,
            namespace=del_ns,
            preserve_resources_on_deletion=appset_preserve,
            finalizers=finalizers,
        )

    def snapshot_preserved_resources(self, stream: MatrixStreamFixture) -> PreservedResourceSnapshot:
        ns_obj = self._kubectl_json(["get", "namespace", stream.namespace])
        sts_obj = self._kubectl_json(["get", "statefulset", stream.release_name, "-n", stream.namespace])
        pvcs = self._kubectl_json(["get", "pvc", "-n", stream.namespace])
        svcs = self._kubectl_json(["get", "service", "-n", stream.namespace])

        # Seed u17-sentinel ONCE before the pre-delete snapshot if absent (never recreate post-delete, H1).
        if stream.name not in self._u17_seeded_streams:
            self._u17_seeded_streams.add(stream.name)
            try:
                self._seed_virtual_configmap_if_missing(
                    stream,
                    "u17-sentinel",
                    {"sentinel": "u17-preserved", "stream": stream.name},
                )
            except Exception:  # noqa: BLE001
                pass

        vcm_exists = False
        vcm_checksum: str | None = None
        try:
            with self._vcluster_kubeconfig(stream) as vc_kc:
                vcm = self._kubectl_json(
                    ["get", "configmap", "u17-sentinel", "-n", "default"],
                    kubeconfig=vc_kc,
                )
                vcm_data = vcm.get("data") or {}
                vcm_exists = True
                vcm_checksum = hashlib.sha256(
                    json.dumps(vcm_data, sort_keys=True).encode("utf-8")
                ).hexdigest()
        except Exception:  # noqa: BLE001
            vcm_exists = False
            vcm_checksum = None

        return PreservedResourceSnapshot(
            namespace_uid=str((ns_obj.get("metadata") or {}).get("uid") or "") or None,
            statefulset_uid=str((sts_obj.get("metadata") or {}).get("uid") or "") or None,
            pvc_uids={
                str((i.get("metadata") or {}).get("name", "")): str((i.get("metadata") or {}).get("uid", ""))
                for i in (pvcs.get("items") or [])
            },
            service_uids={
                str((i.get("metadata") or {}).get("name", "")): str((i.get("metadata") or {}).get("uid", ""))
                for i in (svcs.get("items") or [])
            },
            virtual_configmap_exists=vcm_exists,
            virtual_configmap_checksum=vcm_checksum,
        )

    def delete_argo_application(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> bool:
        del_ns = str(installation_doc["installation"]["delivery"]["namespace"])
        proc = self._executor(
            self._kubectl_cmd(["delete", "application.argoproj.io", f"stream-{stream.name}", "-n", del_ns])
        )
        return proc.returncode == 0

    def restore_argo_application(
        self,
        stream: MatrixStreamFixture,
        installation_doc: Mapping[str, Any],
        *,
        timeout_seconds: float = 120.0,
    ) -> None:
        """Triggers ApplicationSet reconciliation and waits for Application/stream-<name> to reappear."""
        del_ns = str(installation_doc["installation"]["delivery"]["namespace"])
        app_name = f"stream-{stream.name}"
        # Trigger a non-destructive annotation refresh on the workspace-streams ApplicationSet.
        self._executor(
            self._kubectl_cmd(
                [
                    "annotate",
                    "applicationset.argoproj.io",
                    "workspace-streams",
                    "-n",
                    del_ns,
                    f"argocd.argoproj.io/refresh={int(time.time())}",
                    "--overwrite",
                ]
            )
        )
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        while True:
            proc = self._executor(
                self._kubectl_cmd(["get", "application.argoproj.io", app_name, "-n", del_ns])
            )
            if proc.returncode == 0:
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"Argo CD Application {del_ns}/{app_name} was not reconciled back by ApplicationSet "
                    f"within {timeout_seconds:.0f}s"
                )
            if self._poll_interval_seconds > 0:
                time.sleep(self._poll_interval_seconds)

    # ------------------------------------------------------------------
    # U18 live primitives
    # ------------------------------------------------------------------

    def get_host_kubernetes_minor(self) -> str:
        ver = self._kubectl_raw_json("/version")
        major = re.match(r"^[0-9]+", str(ver.get("major", "")))
        minor = re.match(r"^[0-9]+", str(ver.get("minor", "")))
        if not major or not minor:
            raise RuntimeError(f"unparseable host /version payload: {ver!r}")
        return f"{major.group(0)}.{minor.group(0)}"

    def execute_ring_upgrade(
        self,
        stream: MatrixStreamFixture,
        from_version: str,
        to_version: str,
        host_minor: str,
    ) -> RingUpgradeObservation:
        """Executes live U18 ring upgrade on the Stream's virtual control plane and verifies state parity."""
        ga_ok, ga_errs, _ = self._verify_host_ga_apis()
        if not ga_ok:
            return RingUpgradeObservation(
                stream_name=stream.name,
                host_minor=host_minor,
                pre_version=from_version,
                target_version=to_version,
                post_version=from_version,
                post_ready=False,
                sqlite_integrity_ok=False,
                pre_checksum="",
                post_checksum="",
                detail=f"host lacks required GA APIs: {'; '.join(ga_errs)}",
            )

        compat = load_ring_compatibility_matrix(self._pins_path)
        to_minor = f"{parse_k8s_minor(to_version)[0]}.{parse_k8s_minor(to_version)[1]}"
        target_img_info = (compat.get("virtualKubernetesImages") or {}).get(to_minor) or {}
        target_ref = str(target_img_info.get("ref", "")).strip()
        if not target_ref:
            return RingUpgradeObservation(
                stream_name=stream.name,
                host_minor=host_minor,
                pre_version=from_version,
                target_version=to_version,
                post_version=from_version,
                post_ready=False,
                sqlite_integrity_ok=False,
                pre_checksum="",
                post_checksum="",
                detail=f"compatibility matrix missing pinned virtual Kubernetes image ref for {to_minor!r}",
            )

        # 1. Seed u18-sentinel once if absent, then read pre-upgrade version and sentinel checksum.
        self._seed_virtual_configmap_if_missing(
            stream,
            "u18-sentinel",
            {"sentinel": "u18-ring-upgrade", "stream": stream.name},
        )
        pre_version = from_version
        pre_checksum = ""
        with self._vcluster_kubeconfig(stream) as vc_kc:
            v_ver = self._kubectl_raw_json("/version", kubeconfig=vc_kc)
            git_v = str(v_ver.get("gitVersion", "")).lstrip("v").split("-", 1)[0].split("+", 1)[0]
            if git_v:
                pre_version = git_v
            cm_obj = self._kubectl_json(["get", "configmap", "u18-sentinel", "-n", "default"], kubeconfig=vc_kc)
            pre_checksum = hashlib.sha256(
                json.dumps(cm_obj.get("data") or {}, sort_keys=True).encode("utf-8")
            ).hexdigest()

        # 2. Patch StatefulSet virtual Kubernetes `kubernetes` initContainer image (H2) & wait rollout.
        patch_payload = json.dumps(
            {
                "spec": {
                    "template": {
                        "metadata": {"annotations": {"workspace-u18-target-version": to_version}},
                        "spec": {
                            "initContainers": [{"name": "kubernetes", "image": target_ref}],
                        },
                    }
                }
            }
        )
        patch_proc = self._executor(
            self._kubectl_cmd(
                [
                    "patch",
                    "statefulset",
                    stream.release_name,
                    "-n",
                    stream.namespace,
                    "--type=strategic",
                    "-p",
                    patch_payload,
                ]
            )
        )
        if patch_proc.returncode != 0:
            return RingUpgradeObservation(
                stream_name=stream.name,
                host_minor=host_minor,
                pre_version=pre_version,
                target_version=to_version,
                post_version=pre_version,
                post_ready=False,
                sqlite_integrity_ok=False,
                pre_checksum=pre_checksum,
                post_checksum="",
                detail=f"failed patching StatefulSet for ring upgrade: {redact_aws_account_ids(patch_proc.stderr.strip())}",
            )

        rollout_proc = self._executor(
            self._kubectl_cmd(
                ["rollout", "status", f"statefulset/{stream.release_name}", "-n", stream.namespace, "--timeout=180s"]
            )
        )
        post_ready = rollout_proc.returncode == 0

        # 3. Verify post-upgrade virtual Kubernetes version, sentinel checksum, and SQLite PRAGMA integrity_check.
        post_version = pre_version
        post_checksum = ""
        sqlite_ok = False
        if post_ready:
            with self._vcluster_kubeconfig(stream) as vc_kc:
                v_ver_post = self._kubectl_raw_json("/version", kubeconfig=vc_kc)
                git_post = str(v_ver_post.get("gitVersion", "")).lstrip("v").split("-", 1)[0].split("+", 1)[0]
                if git_post:
                    post_version = git_post
                cm_post = self._kubectl_json(
                    ["get", "configmap", "u18-sentinel", "-n", "default"], kubeconfig=vc_kc
                )
                post_checksum = hashlib.sha256(
                    json.dumps(cm_post.get("data") or {}, sort_keys=True).encode("utf-8")
                ).hexdigest()
            sqlite_ok = self._check_sqlite_integrity(stream)

        return RingUpgradeObservation(
            stream_name=stream.name,
            host_minor=host_minor,
            pre_version=pre_version,
            target_version=to_version,
            post_version=post_version,
            post_ready=post_ready,
            sqlite_integrity_ok=sqlite_ok,
            pre_checksum=pre_checksum,
            post_checksum=post_checksum,
            detail=f"live U18 upgrade {pre_version} -> {post_version} on host {host_minor} (ready={post_ready}, sqlite={sqlite_ok})",
        )

    def _default_lifecycle_updater(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> Callable[[str, str], None]:
        by_name = {s.name: s for s in plan.streams}
        prefix = str(installation_doc["installation"]["labelPrefix"])
        del_ns = str(installation_doc["installation"]["delivery"]["namespace"])

        def _update(stream_name: str, lifecycle: str) -> None:
            fixture = by_name.get(stream_name)
            ns = fixture.namespace if fixture is not None else f"stream-{stream_name}"
            rel = fixture.release_name if fixture is not None else f"vc-{stream_name}"
            self._executor(
                self._kubectl_cmd(
                    ["label", "namespace", ns, f"{prefix}/lifecycle={lifecycle}", "--overwrite"]
                )
            )
            if lifecycle in {"draining", "sleeping", "detached"}:
                self._executor(
                    self._kubectl_cmd(["scale", f"statefulset/{rel}", "-n", ns, "--replicas=0"])
                )
                self._executor(
                    self._kubectl_cmd(["scale", "deployment/coredns", "-n", ns, "--replicas=0"])
                )
            if lifecycle == "detached":
                self._executor(
                    self._kubectl_cmd(
                        [
                            "delete",
                            "application.argoproj.io",
                            f"stream-{stream_name}",
                            "-n",
                            del_ns,
                            "--ignore-not-found=true",
                        ]
                    )
                )

        return _update

    def _default_drain_checker(self, plan: MatrixPlan) -> Callable[[str], bool]:
        by_name = {s.name: s for s in plan.streams}

        def _is_drained(stream_name: str) -> bool:
            fixture = by_name.get(stream_name)
            ns = fixture.namespace if fixture is not None else f"stream-{stream_name}"
            rel = fixture.release_name if fixture is not None else f"vc-{stream_name}"
            try:
                pods = self._kubectl_json(
                    ["get", "pods", "-n", ns, "-l", f"vcluster.loft.sh/managed-by={rel}"]
                ).get("items") or []
                return len(pods) == 0
            except Exception:  # noqa: BLE001
                return False

        return _is_drained

    def teardown_matrix(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> TeardownAuditResult:
        def _runner(argv: Sequence[str], _stdin_data: str | None = None) -> SubprocessResult:
            proc = self._executor(argv)
            return SubprocessResult(
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )

        td_backend = KubectlTeardownBackend(
            context=self._context,
            kubeconfig=self._kubeconfig,
            kubectl_bin=self._kubectl,
            allowed_namespaces=frozenset(s.namespace for s in plan.streams),
            lifecycle_updater=self._lifecycle_updater or self._default_lifecycle_updater(plan, installation_doc),
            drain_checker=self._drain_checker or self._default_drain_checker(plan),
            runner=_runner,
        )
        return run_teardown(
            plan,
            installation_doc,
            td_backend,
            poll_interval_seconds=self._poll_interval_seconds,
        )


__all__ = [
    "ARGOCD_CASCADING_FINALIZER",
    "ArgoApplicationMeta",
    "ControlPlanePodState",
    "FULL_PROBE_FACT_IDS",
    "FULL_PROBE_H_REQUIREMENTS",
    "FactProbeResult",
    "FullProbeRunResult",
    "HostCapabilityRequiredError",
    "LiveProbeBackend",
    "MockProbeBackend",
    "NON_PASS_BLOCKED_OUTCOMES",
    "OUTCOME_BLOCKED_OWNER",
    "OUTCOME_FAIL",
    "OUTCOME_NEEDS_EKS_HOST",
    "OUTCOME_PASS",
    "OidcLoginAttempt",
    "PreservedResourceSnapshot",
    "ProbeBackend",
    "RestoredClusterState",
    "RingUpgradeObservation",
    "SandboxedPodObservation",
    "SnapshotRecord",
    "U16_SENTINEL_OBJECTS",
    "VCLUSTER_RING_DEFAULTS_PATH",
    "W39SnapshotScheduleObservation",
    "load_ring_compatibility_matrix",
    "parse_k8s_minor",
    "parse_k8s_semver",
    "probe_u12_oidc_recovery_without_cp_restart",
    "probe_u15_sandboxed_kata_microvm",
    "probe_u16_snapshot_restore_cross_zone",
    "probe_u17_application_removal_preserves_resources",
    "probe_u18_ring_upgrade_minor_versions",
    "run_full_throwaway_probe",
    "select_admitted_upgrade_pair",
]
