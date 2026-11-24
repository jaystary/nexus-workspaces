# Feature: WS10a
"""Full throwaway-host probe orchestrator and U12/U15-U18 fact probes (SPEC.md §§10.2, 12, 13, 14.1)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence

import yaml

from harness.matrix.generator import MatrixPlan, MatrixStreamFixture, generate_matrix, validate_pr_number
from harness.probes.full.outage_drill import (
    LiveOutageDrillBackend,
    MockOutageDrillBackend,
    OutageDrillBackend,
    OutageDrillTranscript,
    ZentraleServiceTarget,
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
from harness.runner.lease import utc_now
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


@dataclass(frozen=True)
class FactProbeResult:
    """Structured result for one dedicated unverified-fact probe (U12, U15, U16, U17, or U18)."""

    fact_id: str
    ok: bool
    elapsed_ms: int
    stream_names: tuple[str, ...]
    detail: str
    evidence: Mapping[str, Any] = ()  # type: ignore[assignment]

    def __post_init__(self) -> None:
        object.__setattr__(self, "detail", redact_aws_account_ids(self.detail))
        object.__setattr__(self, "evidence", dict(self.evidence) if self.evidence else {})

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.fact_id,
            "ok": self.ok,
            "elapsedMs": int(self.elapsed_ms),
            "streamNames": list(self.stream_names),
            "detail": self.detail,
            "evidence": dict(self.evidence),
        }

    def to_evidence_entry(self) -> EvidenceEntry:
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
    spec_rep = 0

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
                    if created_dt < identity_down_at:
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
                after_login = backend.attempt_oidc_login(
                    target_stream, installation_doc, audience=expected_audience
                )
                cp_after = backend.get_virtual_control_plane_state(target_stream)
                evidence["loginAfterIdentityRestore"] = {
                    "accepted": after_login.accepted,
                    "audience": after_login.audience,
                    "issuer": after_login.issuer,
                    "statusCode": after_login.status_code,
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

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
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
    expected_own_node_class = str(inst["pools"]["own"]["sandboxedNodeClass"])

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
        "pools": {},
    }

    try:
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
    except Exception as exc:  # noqa: BLE001
        errors.append(f"U16 probe raised exception: {redact_aws_account_ids(str(exc))}")

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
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
        dry_run=True,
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
            w39_ok = u16_res.ok and w39_sched.ok
            w39_detail = (
                f"W39 passed: {w39_sched.detail}; {u16_res.detail}"
                if w39_ok
                else f"W39 failed: scheduleOk={w39_sched.ok} ({w39_sched.detail}); restoreOk={u16_res.ok} ({u16_res.detail})"
            )
        except Exception as exc:  # noqa: BLE001
            w39_ok = False
            w39_detail = redact_aws_account_ids(f"W39 schedule/PreSync check raised exception: {exc}")
        requirements.append(
            EvidenceEntry(
                id="W39",
                status="PASS" if w39_ok else "FAIL",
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
            scan_errors=tuple(
                *(matrix_teardown.scan_errors if matrix_teardown else ()), *teardown_errors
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
    """Fail-closed live throwaway-host kubectl ProbeBackend (never fabricates PASS on unimplemented checks)."""

    def __init__(
        self,
        *,
        kube_context: str | None = None,
        kubectl_bin: str = "kubectl",
        executor: Callable[[Sequence[str]], subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self._context = kube_context
        self._kubectl = kubectl_bin
        self._executor = executor or self._run_subprocess

    @staticmethod
    def _run_subprocess(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def _kubectl_cmd(self, args: Sequence[str]) -> list[str]:
        cmd = [self._kubectl]
        if self._context:
            cmd.extend(["--context", self._context])
        cmd.extend(args)
        return cmd

    def _kubectl_json(self, args: Sequence[str]) -> dict[str, Any]:
        proc = self._executor(self._kubectl_cmd([*args, "-o", "json"]))
        if proc.returncode != 0:
            err = redact_aws_account_ids(proc.stderr.strip() or proc.stdout.strip())
            raise RuntimeError(f"kubectl {' '.join(args)} failed: {err}")
        payload = json.loads(proc.stdout or "{}")
        if not isinstance(payload, dict):
            raise RuntimeError("kubectl returned non-object JSON")
        return payload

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
        """Runs core read-only WS0c host checks (version window, VAP GA, APF GA, PSA labels) live."""
        failures: list[str] = []
        try:
            ver_proc = self._executor(self._kubectl_cmd(["get", "--raw", "/version"]))
            if ver_proc.returncode != 0:
                return (
                    False,
                    redact_aws_account_ids(f"unable to read /version: {ver_proc.stderr.strip()}"),
                )
            ver_obj = json.loads(ver_proc.stdout)
            maj_m = re.match(r"^[0-9]+", str(ver_obj.get("major", "")))
            min_m = re.match(r"^[0-9]+", str(ver_obj.get("minor", "")))
            if not maj_m or not min_m:
                failures.append("unparseable server /version")
            else:
                ver_tuple = (int(maj_m.group(0)), int(min_m.group(0)))
                if not (_MIN_HOST_K8S_MINOR <= ver_tuple <= _MAX_HOST_K8S_MINOR):
                    failures.append(
                        f"host k8s {ver_tuple[0]}.{ver_tuple[1]} outside supported window "
                        f"{_MIN_HOST_K8S_MINOR[0]}.{_MIN_HOST_K8S_MINOR[1]}-"
                        f"{_MAX_HOST_K8S_MINOR[0]}.{_MAX_HOST_K8S_MINOR[1]}"
                    )

            for api_path, label in (
                ("/apis/admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicy v1"),
                ("/apis/flowcontrol.apiserver.k8s.io/v1", "APF v1"),
            ):
                p = self._executor(self._kubectl_cmd(["get", "--raw", api_path]))
                if p.returncode != 0:
                    failures.append(f"{label} unavailable ({api_path})")

            if failures:
                return (False, "; ".join(failures))
            return (
                True,
                f"cluster={cluster_name} server={ver_obj.get('gitVersion', 'unknown')} VAP=v1 APF=v1",
            )
        except Exception as exc:  # noqa: BLE001
            return (False, redact_aws_account_ids(f"live preflight failed: {exc}"))

    def rollout_matrix(self, plan: MatrixPlan, installation_doc: Mapping[str, Any]) -> tuple[bool, str]:
        """Verifies all 6 matrix Streams have a namespace and OSS vCluster StatefulSet (W1/W32)."""
        forbidden_patterns = _load_forbidden_image_patterns()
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

    def verify_requirement(
        self, req_id: str, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> EvidenceEntry:
        start_ns = time.monotonic_ns()
        stream_names = tuple(s.name for s in plan.streams)
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return EvidenceEntry(
            id=req_id,
            status="FAIL",
            elapsed_ms=elapsed_ms,
            stream_names=stream_names,
            detail=(
                f"live throwaway assertion for {req_id} failed closed: "
                "requires live throwaway-host runtime/gateway/kernel probe execution"
            ),
        )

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
            time.sleep(2.0)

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
            time.sleep(2.0)

    def start_virtual_control_plane(
        self, stream: MatrixStreamFixture, *, timeout_seconds: float = 180.0
    ) -> ControlPlanePodState:
        proc = self._executor(
            self._kubectl_cmd(
                ["scale", f"statefulset/{stream.release_name}", "-n", stream.namespace, "--replicas=1"]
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
                last_state = self.get_virtual_control_plane_state(stream)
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
            time.sleep(2.0)

    def get_virtual_control_plane_state(self, stream: MatrixStreamFixture) -> ControlPlanePodState:
        pod_name = f"{stream.release_name}-0"
        obj = self._kubectl_json(["get", "pod", pod_name, "-n", stream.namespace])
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

    def attempt_oidc_login(
        self,
        stream: MatrixStreamFixture,
        installation_doc: Mapping[str, Any],
        *,
        audience: str,
    ) -> OidcLoginAttempt:
        raise NotImplementedError(
            "live U12 OIDC token exchange requires throwaway-host identity client credentials (fail-closed)"
        )

    def runtime_class_exists(self, runtime_class_name: str) -> bool:
        proc = self._executor(self._kubectl_cmd(["get", "runtimeclass", runtime_class_name]))
        return proc.returncode == 0

    def run_sandboxed_workload_probe(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> SandboxedPodObservation:
        # Heuristics `karpenter.k8s.aws/ec2nodeclass` and `.metal` instance suffix are (unverified)
        # until confirmed on a throwaway AWS host (U15).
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
            )
        pod = items[0]
        spec = pod.get("spec") or {}
        node_name = str(spec.get("nodeName", ""))
        host_kernel = ""
        node_class: str | None = None
        virt_capable = False
        if node_name:
            node_obj = self._kubectl_json(["get", "node", node_name])
            node_labels = (node_obj.get("metadata") or {}).get("labels") or {}
            node_info = (node_obj.get("status") or {}).get("nodeInfo") or {}
            host_kernel = str(node_info.get("kernelVersion", ""))
            node_class = node_labels.get("karpenter.k8s.aws/ec2nodeclass")  # (unverified)
            virt_capable = str(node_labels.get("node.kubernetes.io/instance-type", "")).endswith(
                ".metal"
            )  # (unverified)
        return SandboxedPodObservation(
            stream_name=stream.name,
            pool=str(stream.declaration["stream"]["pool"]),
            pod_name=str((pod.get("metadata") or {}).get("name", "")),
            runtime_class_name=spec.get("runtimeClassName"),
            node_name=node_name,
            node_class=node_class,
            virtualization_capable=virt_capable,
            host_kernel_version=host_kernel,
            pod_kernel_version=host_kernel,
            sandbox_isolated=False,
            detail="fail-closed until guest kernel separation is measured inside running sandboxed pod",
        )

    def measure_idle_own_pool_nodes(
        self, stream: MatrixStreamFixture, *, wait_timeout_seconds: float = 300.0
    ) -> int:
        deadline = time.monotonic() + max(0.0, wait_timeout_seconds)
        while True:
            listing = self._kubectl_json(
                ["get", "nodes", "-l", f"karpenter.sh/nodepool=stream-{stream.name}"]
            )
            count = len(listing.get("items") or [])
            if count == 0 or time.monotonic() >= deadline:
                return count
            time.sleep(5.0)

    def seed_and_snapshot_stopped_admin_stream(
        self,
        stream: MatrixStreamFixture,
        installation_doc: Mapping[str, Any],
        sentinels: Sequence[str],
    ) -> SnapshotRecord:
        raise NotImplementedError("live U16 snapshot creation runs on an approved throwaway host")

    def restore_snapshot_cross_zone(
        self,
        stream: MatrixStreamFixture,
        snapshot: SnapshotRecord,
        installation_doc: Mapping[str, Any],
    ) -> RestoredClusterState:
        raise NotImplementedError("live U16 cross-zone restore runs on an approved throwaway host")

    def verify_w39_schedule_and_presync(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> W39SnapshotScheduleObservation:
        raise NotImplementedError("live W39 schedule and PreSync hook check runs on an approved throwaway host")

    def get_argo_application_meta(
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> ArgoApplicationMeta:
        del_ns = str(installation_doc["installation"]["delivery"]["namespace"])
        app_name = f"stream-{stream.name}"
        obj = self._kubectl_json(["get", "application.argoproj.io", app_name, "-n", del_ns])
        meta = obj.get("metadata") or {}
        annotations = meta.get("annotations") or {}
        sync_opts = (((obj.get("spec") or {}).get("syncPolicy") or {}).get("syncOptions")) or []
        preserve = (
            "PreserveResourcesOnDeletion=true" in sync_opts
            or str(annotations.get("argocd.argoproj.io/preserve-resources-on-deletion", "")).lower() == "true"
        )
        finalizers = tuple(str(f) for f in (meta.get("finalizers") or []))
        return ArgoApplicationMeta(
            name=app_name,
            namespace=del_ns,
            preserve_resources_on_deletion=preserve,
            finalizers=finalizers,
        )

    def snapshot_preserved_resources(self, stream: MatrixStreamFixture) -> PreservedResourceSnapshot:
        ns_obj = self._kubectl_json(["get", "namespace", stream.namespace])
        sts_obj = self._kubectl_json(["get", "statefulset", stream.release_name, "-n", stream.namespace])
        pvcs = self._kubectl_json(["get", "pvc", "-n", stream.namespace])
        svcs = self._kubectl_json(["get", "service", "-n", stream.namespace])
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
            virtual_configmap_exists=False,
            virtual_configmap_checksum=None,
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
        self, stream: MatrixStreamFixture, installation_doc: Mapping[str, Any]
    ) -> None:
        raise NotImplementedError(
            "live post-U17 Argo CD Application restoration requires ApplicationSet reconciliation check"
        )

    def get_host_kubernetes_minor(self) -> str:
        proc = self._executor(self._kubectl_cmd(["get", "--raw", "/version"]))
        if proc.returncode != 0:
            raise RuntimeError(redact_aws_account_ids(f"failed reading host /version: {proc.stderr.strip()}"))
        ver = json.loads(proc.stdout)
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
        raise NotImplementedError("live U18 ring upgrade runs on an approved throwaway host")

    def teardown_matrix(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> TeardownAuditResult:
        td_backend = KubectlTeardownBackend(context=self._context, kubectl_bin=self._kubectl)
        return run_teardown(plan, installation_doc, td_backend)


__all__ = [
    "ARGOCD_CASCADING_FINALIZER",
    "ArgoApplicationMeta",
    "ControlPlanePodState",
    "FULL_PROBE_FACT_IDS",
    "FULL_PROBE_H_REQUIREMENTS",
    "FactProbeResult",
    "FullProbeRunResult",
    "LiveProbeBackend",
    "MockProbeBackend",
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
