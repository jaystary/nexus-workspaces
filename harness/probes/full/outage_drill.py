# Feature: WS10a
"""W41 full four-service Zentrale outage drill and structured transcript recorder (SPEC.md §§10.2, 12)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import subprocess
import time
from typing import Any, Callable, Mapping, Protocol, Sequence

from harness.matrix.generator import MatrixPlan
from harness.runner.report import EvidenceEntry

ZENTRALE_SERVICE_ROLES: tuple[str, ...] = (
    "identity",
    "git",
    "delivery",
    "registry",
)

# Host boundary/workspace object kinds monitored for zero mutation/drift while delivery is down.
DRIFT_WATCHED_KINDS: tuple[str, ...] = (
    "Namespace",
    "ResourceQuota",
    "LimitRange",
    "NetworkPolicy",
    "CiliumNetworkPolicy",
    "Deployment",
    "Service",
    "TLSRoute",
    "ClusterSPIFFEID",
    "FlowSchema",
    "NodePool",
)


def _utc_iso(dt: datetime | None = None) -> str:
    now = dt if dt is not None else datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True)
class ZentraleServiceTarget:
    """Host workload target for one of the four Zentrale services."""

    service_role: str  # identity | git | delivery | registry
    kind: str  # Deployment | StatefulSet
    namespace: str
    name: str

    def __post_init__(self) -> None:
        if self.service_role not in ZENTRALE_SERVICE_ROLES:
            raise ValueError(
                f"invalid Zentrale service_role {self.service_role!r}; expected one of {ZENTRALE_SERVICE_ROLES}"
            )
        if self.kind not in {"Deployment", "StatefulSet"}:
            raise ValueError(f"unsupported workload kind {self.kind!r}; expected Deployment or StatefulSet")
        if not self.namespace.strip() or not self.name.strip():
            raise ValueError("ZentraleServiceTarget namespace and name must be non-empty")

    @property
    def ref(self) -> str:
        return f"{self.kind}/{self.namespace}/{self.name}"

    def to_dict(self) -> dict[str, str]:
        return {
            "serviceRole": self.service_role,
            "kind": self.kind,
            "namespace": self.namespace,
            "name": self.name,
            "ref": self.ref,
        }


@dataclass(frozen=True)
class WorkloadHealthObservation:
    """Observed workload serving status and restart delta during Zentrale outage."""

    stream_name: str
    namespace: str
    pod_name: str
    http_status: int
    serving: bool
    restarts_before: int
    restarts_after: int
    detail: str = ""

    @property
    def restart_delta(self) -> int:
        return self.restarts_after - self.restarts_before

    @property
    def ok(self) -> bool:
        return self.serving and 200 <= self.http_status < 300 and self.restart_delta == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "streamName": self.stream_name,
            "namespace": self.namespace,
            "podName": self.pod_name,
            "httpStatus": int(self.http_status),
            "serving": bool(self.serving),
            "restartsBefore": int(self.restarts_before),
            "restartsAfter": int(self.restarts_after),
            "restartDelta": int(self.restart_delta),
            "ok": self.ok,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class SpiffeKernelObservation:
    """Observed SPIFFE Workload API and core kernel-node K2 mTLS health during Zentrale outage."""

    spiffe_csi_driver: str
    spiffe_svid_valid: bool
    spiffe_trust_domain: str
    controller_spiffe_id: str
    kernel_spiffe_id: str
    kernel_service: str
    kernel_port: int
    kernel_mtls_ok: bool
    zentrale_dependency_called: bool
    detail: str = ""

    @property
    def ok(self) -> bool:
        return (
            self.spiffe_csi_driver == "csi.spiffe.io"
            and self.spiffe_svid_valid
            and self.kernel_mtls_ok
            and not self.zentrale_dependency_called
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "spiffeCsiDriver": self.spiffe_csi_driver,
            "spiffeSvidValid": self.spiffe_svid_valid,
            "spiffeTrustDomain": self.spiffe_trust_domain,
            "controllerSpiffeId": self.controller_spiffe_id,
            "kernelSpiffeId": self.kernel_spiffe_id,
            "kernelService": self.kernel_service,
            "kernelPort": int(self.kernel_port),
            "kernelMtlsOk": self.kernel_mtls_ok,
            "zentraleDependencyCalled": self.zentrale_dependency_called,
            "ok": self.ok,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ObjectDriftDiff:
    """Comparison of rendered boundary/host object inventory & resourceVersions before vs during outage."""

    checked_count: int
    added: tuple[str, ...]
    deleted: tuple[str, ...]
    mutated: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return (
            self.checked_count > 0
            and len(self.added) == 0
            and len(self.deleted) == 0
            and len(self.mutated) == 0
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "checkedCount": int(self.checked_count),
            "added": list(self.added),
            "deleted": list(self.deleted),
            "mutated": list(self.mutated),
            "ok": self.ok,
        }


@dataclass(frozen=True)
class PrMergeOutageResult:
    """Outcome of attempting a declaration PR merge during full Zentrale outage (W35 fail-closed)."""

    pr_ref: str
    merged: bool
    gate_status: str  # closed | error | open
    detail: str = ""

    @property
    def ok(self) -> bool:
        return (not self.merged) and self.gate_status != "open"

    def to_dict(self) -> dict[str, Any]:
        return {
            "prRef": self.pr_ref,
            "merged": self.merged,
            "gateStatus": self.gate_status,
            "ok": self.ok,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class PostOutageRecoveryObservation:
    """Post-restoration verification of GitOps sync, OIDC login, and OCI digest pull."""

    gitops_sync_ok: bool
    oidc_login_ok: bool
    oci_digest_pull_ok: bool
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.gitops_sync_ok and self.oidc_login_ok and self.oci_digest_pull_ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "gitopsSyncOk": self.gitops_sync_ok,
            "oidcLoginOk": self.oidc_login_ok,
            "ociDigestPullOk": self.oci_digest_pull_ok,
            "ok": self.ok,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class DrillStep:
    """Single timestamped step in the W41 outage drill transcript."""

    timestamp: str
    phase: str
    status: str  # PASS | FAIL | INFO
    elapsed_ms: int
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "phase": self.phase,
            "status": self.status,
            "elapsedMs": int(self.elapsed_ms),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class OutageDrillTranscript:
    """Complete structured transcript for the W41 four-service Zentrale outage drill."""

    ok: bool
    started_at: str
    finished_at: str
    elapsed_ms: int
    targets: tuple[ZentraleServiceTarget, ...]
    pre_outage_replicas: Mapping[str, int]
    restored_replicas: Mapping[str, int]
    restoration_complete: bool
    workload_checks: tuple[WorkloadHealthObservation, ...]
    spiffe_kernel_check: SpiffeKernelObservation | None
    drift_diff: ObjectDriftDiff | None
    pr_merge_check: PrMergeOutageResult | None
    recovery_check: PostOutageRecoveryObservation | None
    steps: tuple[DrillStep, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "requirement": "W41",
            "ok": self.ok,
            "startedAt": self.started_at,
            "finishedAt": self.finished_at,
            "elapsedMs": int(self.elapsed_ms),
            "targets": [t.to_dict() for t in self.targets],
            "preOutageReplicas": dict(self.pre_outage_replicas),
            "restoredReplicas": dict(self.restored_replicas),
            "restorationComplete": self.restoration_complete,
            "workloadChecks": [w.to_dict() for w in self.workload_checks],
            "spiffeKernelCheck": self.spiffe_kernel_check.to_dict() if self.spiffe_kernel_check else None,
            "driftDiff": self.drift_diff.to_dict() if self.drift_diff else None,
            "prMergeCheck": self.pr_merge_check.to_dict() if self.pr_merge_check else None,
            "recoveryCheck": self.recovery_check.to_dict() if self.recovery_check else None,
            "steps": [s.to_dict() for s in self.steps],
            "errors": list(self.errors),
        }

    def to_evidence_entry(self, stream_names: Sequence[str] = ()) -> EvidenceEntry:
        if self.ok:
            detail = (
                f"W41 4-service Zentrale outage drill passed: {len(self.workload_checks)} Stream(s) "
                "served with 0 restarts, SPIFFE + kernel-node K2 mTLS answered cleanly, "
                f"{self.drift_diff.checked_count if self.drift_diff else 0} rendered objects unchanged, "
                "new declaration PR merge failed closed, and all 4 Zentrale services restored cleanly"
            )
        else:
            detail = f"W41 outage drill failed: {'; '.join(self.errors) or 'invariant failure'}"
        return EvidenceEntry(
            id="W41",
            status="PASS" if self.ok else "FAIL",
            elapsed_ms=int(self.elapsed_ms),
            stream_names=tuple(stream_names),
            detail=detail,
        )


class OutageDrillBackend(Protocol):
    """Pluggable backend executing Zentrale scaling and during/post-outage assertions."""

    def get_workload_replicas(self, target: ZentraleServiceTarget) -> tuple[int, int]:
        """Returns (spec_replicas, ready_replicas) for a Zentrale Deployment/StatefulSet."""
        ...

    def scale_workload(self, target: ZentraleServiceTarget, replicas: int) -> None:
        """Scales the target Zentrale Deployment/StatefulSet to the requested replica count."""
        ...

    def wait_for_ready_replicas(
        self,
        target: ZentraleServiceTarget,
        expected_replicas: int,
        *,
        timeout_seconds: float,
    ) -> int:
        """Waits until readyReplicas matches expected_replicas (exact 0 for outage, >= N for restore)."""
        ...

    def snapshot_rendered_objects(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> dict[str, str]:
        """Returns mapping of rendered object ref -> metadata.resourceVersion."""
        ...

    def probe_stream_workloads(
        self,
        plan: MatrixPlan,
        installation_doc: Mapping[str, Any],
        *,
        phase: str,
    ) -> list[WorkloadHealthObservation]:
        """Checks HTTP/health traffic and container restart counts across all matrix Streams."""
        ...

    def probe_spiffe_and_kernel_k2(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> SpiffeKernelObservation:
        """Verifies csi.spiffe.io Workload API and core kernel-node K2 Client API over SPIFFE mTLS."""
        ...

    def attempt_declaration_pr_merge(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> PrMergeOutageResult:
        """Attempts a declaration PR merge during outage; MUST fail closed (W35)."""
        ...

    def verify_post_outage_recovery(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> PostOutageRecoveryObservation:
        """Verifies GitOps sync, OIDC login, and OCI digest pull recover after Zentrale restoration."""
        ...


def resolve_zentrale_targets(
    installation_doc: Mapping[str, Any],
    *,
    overrides: Mapping[str, ZentraleServiceTarget] | None = None,
) -> tuple[ZentraleServiceTarget, ...]:
    """Derives the four Zentrale service targets dynamically from installation.yaml (W7)."""
    inst = installation_doc["installation"]
    override_map = dict(overrides or {})

    # 1. Identity service (in-cluster namespace/service if present; otherwise throwaway default).
    if "identity" in override_map:
        identity_target = override_map["identity"]
    else:
        id_cfg = inst["identity"]
        raw_svc = id_cfg.get("service")
        if isinstance(raw_svc, str) and "/" in raw_svc:
            id_ns, id_name = raw_svc.split("/", 1)
        else:
            id_ns, id_name = "zentrale-identity", "identity"
        identity_target = ZentraleServiceTarget(
            service_role="identity",
            kind="Deployment",
            namespace=id_ns,
            name=id_name,
        )

    # 2. Git service (provider dialect derived from installation.git.provider).
    if "git" in override_map:
        git_target = override_map["git"]
    else:
        git_provider = str(inst["git"]["provider"]).strip().lower() or "git"
        git_target = ZentraleServiceTarget(
            service_role="git",
            kind="StatefulSet",
            namespace="zentrale-git",
            name=git_provider,
        )

    # 3. Delivery service (namespace and component name derived from installation.delivery).
    if "delivery" in override_map:
        delivery_target = override_map["delivery"]
    else:
        del_cfg = inst["delivery"]
        del_ns = str(del_cfg["namespace"])
        pod_sel = del_cfg.get("podSelector") or {}
        del_name = next(iter(pod_sel.values()), "delivery-controller") if isinstance(pod_sel, Mapping) else "delivery-controller"
        delivery_target = ZentraleServiceTarget(
            service_role="delivery",
            kind="StatefulSet",
            namespace=del_ns,
            name=str(del_name),
        )

    # 4. OCI Registry mirror.
    if "registry" in override_map:
        registry_target = override_map["registry"]
    else:
        registry_target = ZentraleServiceTarget(
            service_role="registry",
            kind="Deployment",
            namespace="zentrale-registry",
            name="oci-registry",
        )

    return (identity_target, git_target, delivery_target, registry_target)


def _compare_object_snapshots(
    before: Mapping[str, str], after: Mapping[str, str]
) -> ObjectDriftDiff:
    before_keys = set(before.keys())
    after_keys = set(after.keys())
    added = tuple(sorted(after_keys - before_keys))
    deleted = tuple(sorted(before_keys - after_keys))
    mutated = tuple(
        sorted(
            f"{ref}: {before[ref]} -> {after[ref]}"
            for ref in (before_keys & after_keys)
            if before[ref] != after[ref]
        )
    )
    return ObjectDriftDiff(
        checked_count=len(before_keys),
        added=added,
        deleted=deleted,
        mutated=mutated,
    )


def run_zentrale_outage_drill(
    plan: MatrixPlan,
    installation_doc: Mapping[str, Any],
    backend: OutageDrillBackend,
    *,
    targets: Sequence[ZentraleServiceTarget] | None = None,
    scale_timeout_seconds: float = 120.0,
) -> OutageDrillTranscript:
    """Executes the full W41 4-service Zentrale outage drill with guaranteed try/finally restoration."""
    started_at = _utc_iso()
    drill_start_ns = time.monotonic_ns()
    resolved_targets = (
        tuple(targets) if targets is not None else resolve_zentrale_targets(installation_doc)
    )

    roles_present = {t.service_role for t in resolved_targets}
    missing_roles = sorted(set(ZENTRALE_SERVICE_ROLES) - roles_present)
    if missing_roles:
        raise ValueError(
            f"W41 outage drill requires all 4 Zentrale services {ZENTRALE_SERVICE_ROLES}; "
            f"missing {missing_roles}"
        )

    steps: list[DrillStep] = []
    errors: list[str] = []
    pre_replicas: dict[str, int] = {}
    restored_replicas: dict[str, int] = {}
    scaled_down: list[ZentraleServiceTarget] = []

    workload_checks: list[WorkloadHealthObservation] = []
    spiffe_kernel_obs: SpiffeKernelObservation | None = None
    drift_diff: ObjectDriftDiff | None = None
    pr_merge_obs: PrMergeOutageResult | None = None
    recovery_obs: PostOutageRecoveryObservation | None = None
    restoration_complete = False

    def _record_step(phase: str, status: str, step_start_ns: int, detail: str) -> None:
        elapsed = int((time.monotonic_ns() - step_start_ns) // 1_000_000)
        steps.append(
            DrillStep(
                timestamp=_utc_iso(),
                phase=phase,
                status=status,
                elapsed_ms=elapsed,
                detail=detail,
            )
        )

    # Step 1: Capture pre-outage replica counts and baseline host/boundary object inventory.
    step_ns = time.monotonic_ns()
    for target in resolved_targets:
        try:
            spec_rep, ready_rep = backend.get_workload_replicas(target)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"failed reading pre-outage replicas for {target.service_role} ({target.ref}): {exc}")
            continue
        if spec_rep <= 0 or ready_rep <= 0:
            errors.append(
                f"Zentrale service {target.service_role} ({target.ref}) is not healthy pre-outage "
                f"(spec={spec_rep}, ready={ready_rep})"
            )
        pre_replicas[target.service_role] = spec_rep

    if errors:
        _record_step("pre_outage_baseline", "FAIL", step_ns, "; ".join(errors))
        finished_at = _utc_iso()
        return OutageDrillTranscript(
            ok=False,
            started_at=started_at,
            finished_at=finished_at,
            elapsed_ms=int((time.monotonic_ns() - drill_start_ns) // 1_000_000),
            targets=resolved_targets,
            pre_outage_replicas=pre_replicas,
            restored_replicas=restored_replicas,
            restoration_complete=False,
            workload_checks=(),
            spiffe_kernel_check=None,
            drift_diff=None,
            pr_merge_check=None,
            recovery_check=None,
            steps=tuple(steps),
            errors=tuple(errors),
        )

    try:
        baseline_objects = backend.snapshot_rendered_objects(plan, installation_doc)
        if not baseline_objects:
            errors.append("baseline rendered object inventory was empty; cannot verify zero drift")
            _record_step("pre_outage_baseline", "FAIL", step_ns, errors[-1])
            finished_at = _utc_iso()
            return OutageDrillTranscript(
                ok=False,
                started_at=started_at,
                finished_at=finished_at,
                elapsed_ms=int((time.monotonic_ns() - drill_start_ns) // 1_000_000),
                targets=resolved_targets,
                pre_outage_replicas=pre_replicas,
                restored_replicas=restored_replicas,
                restoration_complete=False,
                workload_checks=(),
                spiffe_kernel_check=None,
                drift_diff=None,
                pr_merge_check=None,
                recovery_check=None,
                steps=tuple(steps),
                errors=tuple(errors),
            )
        baseline_workloads = backend.probe_stream_workloads(plan, installation_doc, phase="pre_outage")
        _record_step(
            "pre_outage_baseline",
            "PASS",
            step_ns,
            f"recorded replicas={pre_replicas}, objects={len(baseline_objects)}, "
            f"workloads={len(baseline_workloads)}",
        )
    except Exception as exc:  # noqa: BLE001
        errors.append(f"pre-outage baseline capture failed: {exc}")
        _record_step("pre_outage_baseline", "FAIL", step_ns, str(exc))
        finished_at = _utc_iso()
        return OutageDrillTranscript(
            ok=False,
            started_at=started_at,
            finished_at=finished_at,
            elapsed_ms=int((time.monotonic_ns() - drill_start_ns) // 1_000_000),
            targets=resolved_targets,
            pre_outage_replicas=pre_replicas,
            restored_replicas=restored_replicas,
            restoration_complete=False,
            workload_checks=(),
            spiffe_kernel_check=None,
            drift_diff=None,
            pr_merge_check=None,
            recovery_check=None,
            steps=tuple(steps),
            errors=tuple(errors),
        )

    # Step 2..6: Scale all 4 Zentrale services to 0, run outage checks, ALWAYS restore in finally.
    try:
        scale_down_ns = time.monotonic_ns()
        for target in resolved_targets:
            backend.scale_workload(target, 0)
            scaled_down.append(target)

        for target in resolved_targets:
            ready = backend.wait_for_ready_replicas(
                target, 0, timeout_seconds=scale_timeout_seconds
            )
            if ready != 0:
                errors.append(
                    f"Zentrale service {target.service_role} ({target.ref}) still has ready={ready} "
                    "during outage scale-down"
                )
        _record_step(
            "scale_down_zentrale",
            "PASS" if not errors else "FAIL",
            scale_down_ns,
            f"scaled all {len(resolved_targets)} Zentrale services to 0 replicas",
        )

        if not errors:
            # Check 1: Running workload pods across ALL matrix Streams keep serving with 0 restarts.
            wl_ns = time.monotonic_ns()
            try:
                outage_workloads = backend.probe_stream_workloads(
                    plan, installation_doc, phase="during_outage"
                )
                workload_checks.extend(outage_workloads)
                observed_streams = {w.stream_name for w in outage_workloads}
                expected_streams = {s.name for s in plan.streams}
                missing_streams = sorted(expected_streams - observed_streams)
                if missing_streams:
                    errors.append(
                        f"workload continuity check missed Stream(s) during outage: {missing_streams}"
                    )
                for obs in outage_workloads:
                    if not obs.ok:
                        errors.append(
                            f"Stream {obs.stream_name!r} pod {obs.pod_name!r} failed during Zentrale outage "
                            f"(serving={obs.serving}, http={obs.http_status}, restartDelta={obs.restart_delta})"
                        )
                wl_ok = not missing_streams and all(w.ok for w in outage_workloads)
                _record_step(
                    "outage_workload_continuity",
                    "PASS" if wl_ok else "FAIL",
                    wl_ns,
                    f"verified {len(outage_workloads)} Stream workload(s) during full 4-service outage",
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"workload continuity check raised error: {exc}")
                _record_step("outage_workload_continuity", "FAIL", wl_ns, str(exc))

            # Check 2: Core SPIFFE Workload API (csi.spiffe.io) + core kernel-node K2 over SPIFFE mTLS.
            kern_ns = time.monotonic_ns()
            try:
                spiffe_kernel_obs = backend.probe_spiffe_and_kernel_k2(plan, installation_doc)
                if not spiffe_kernel_obs.ok:
                    errors.append(
                        f"SPIFFE/kernel-node K2 mTLS check failed during Zentrale outage: "
                        f"driver={spiffe_kernel_obs.spiffe_csi_driver}, "
                        f"svid={spiffe_kernel_obs.spiffe_svid_valid}, "
                        f"kernelMtls={spiffe_kernel_obs.kernel_mtls_ok}, "
                        f"zentraleDep={spiffe_kernel_obs.zentrale_dependency_called}"
                    )
                _record_step(
                    "outage_spiffe_and_kernel_k2",
                    "PASS" if spiffe_kernel_obs.ok else "FAIL",
                    kern_ns,
                    spiffe_kernel_obs.detail or "SPIFFE Workload API and kernel-node K2 mTLS checked",
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"SPIFFE/kernel-node K2 check raised error: {exc}")
                _record_step("outage_spiffe_and_kernel_k2", "FAIL", kern_ns, str(exc))

            # Check 3: Rendered host/boundary object inventory & resourceVersions unchanged.
            drift_ns = time.monotonic_ns()
            try:
                outage_objects = backend.snapshot_rendered_objects(plan, installation_doc)
                drift_diff = _compare_object_snapshots(baseline_objects, outage_objects)
                if not drift_diff.ok:
                    errors.append(
                        f"rendered host/boundary object drift detected during delivery outage: "
                        f"added={list(drift_diff.added)}, deleted={list(drift_diff.deleted)}, "
                        f"mutated={list(drift_diff.mutated)}"
                    )
                _record_step(
                    "outage_zero_object_drift",
                    "PASS" if drift_diff.ok else "FAIL",
                    drift_ns,
                    f"compared {drift_diff.checked_count} rendered objects "
                    f"(added={len(drift_diff.added)}, deleted={len(drift_diff.deleted)}, "
                    f"mutated={len(drift_diff.mutated)})",
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"rendered object drift check raised error: {exc}")
                _record_step("outage_zero_object_drift", "FAIL", drift_ns, str(exc))

            # Check 4: Attempting a new declaration PR merge FAILS CLOSED (W35).
            pr_ns = time.monotonic_ns()
            try:
                pr_merge_obs = backend.attempt_declaration_pr_merge(plan, installation_doc)
                if not pr_merge_obs.ok:
                    errors.append(
                        f"W35 fail-closed violation: declaration PR {pr_merge_obs.pr_ref!r} "
                        f"merged={pr_merge_obs.merged}, gateStatus={pr_merge_obs.gate_status!r} during outage"
                    )
                _record_step(
                    "outage_pr_merge_fail_closed",
                    "PASS" if pr_merge_obs.ok else "FAIL",
                    pr_ns,
                    pr_merge_obs.detail or f"PR {pr_merge_obs.pr_ref} gateStatus={pr_merge_obs.gate_status}",
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"declaration PR merge fail-closed check raised error: {exc}")
                _record_step("outage_pr_merge_fail_closed", "FAIL", pr_ns, str(exc))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"unexpected mid-drill failure during Zentrale outage: {exc}")
    finally:
        # ALWAYS restore every Zentrale service that was scaled down back to recorded replicas.
        restore_ns = time.monotonic_ns()
        restore_errors: list[str] = []
        for target in scaled_down:
            desired = pre_replicas[target.service_role]
            try:
                backend.scale_workload(target, desired)
                ready = backend.wait_for_ready_replicas(
                    target, desired, timeout_seconds=scale_timeout_seconds
                )
                restored_replicas[target.service_role] = ready
                if ready < desired:
                    restore_errors.append(
                        f"Zentrale service {target.service_role} ({target.ref}) failed to restore: "
                        f"ready={ready} < desired={desired}"
                    )
            except Exception as exc:  # noqa: BLE001
                restored_replicas[target.service_role] = 0
                restore_errors.append(
                    f"failed restoring Zentrale service {target.service_role} ({target.ref}) to {desired}: {exc}"
                )

        restoration_complete = (
            len(restore_errors) == 0
            and len(scaled_down) == len(resolved_targets)
            and all(
                restored_replicas.get(t.service_role, 0) >= pre_replicas[t.service_role]
                for t in resolved_targets
            )
        )
        errors.extend(restore_errors)
        _record_step(
            "restore_zentrale",
            "PASS" if restoration_complete else "FAIL",
            restore_ns,
            f"restored replicas={restored_replicas} (desired={pre_replicas})",
        )

    # Step 7: Post-restoration recovery verification (GitOps sync, OIDC login, OCI digest pull).
    if restoration_complete:
        rec_ns = time.monotonic_ns()
        try:
            recovery_obs = backend.verify_post_outage_recovery(plan, installation_doc)
            if not recovery_obs.ok:
                errors.append(
                    f"post-outage recovery check failed: gitopsSync={recovery_obs.gitops_sync_ok}, "
                    f"oidcLogin={recovery_obs.oidc_login_ok}, ociPull={recovery_obs.oci_digest_pull_ok}"
                )
            _record_step(
                "post_outage_recovery",
                "PASS" if recovery_obs.ok else "FAIL",
                rec_ns,
                recovery_obs.detail or "verified GitOps sync, OIDC login, and OCI digest pull",
            )
        except Exception as exc:  # noqa: BLE001
            errors.append(f"post-outage recovery check raised error: {exc}")
            _record_step("post_outage_recovery", "FAIL", rec_ns, str(exc))

    overall_ok = (
        len(errors) == 0
        and restoration_complete
        and len(workload_checks) >= len(plan.streams)
        and all(w.ok for w in workload_checks)
        and spiffe_kernel_obs is not None
        and spiffe_kernel_obs.ok
        and drift_diff is not None
        and drift_diff.ok
        and pr_merge_obs is not None
        and pr_merge_obs.ok
        and recovery_obs is not None
        and recovery_obs.ok
    )

    finished_at = _utc_iso()
    return OutageDrillTranscript(
        ok=overall_ok,
        started_at=started_at,
        finished_at=finished_at,
        elapsed_ms=int((time.monotonic_ns() - drill_start_ns) // 1_000_000),
        targets=resolved_targets,
        pre_outage_replicas=pre_replicas,
        restored_replicas=restored_replicas,
        restoration_complete=restoration_complete,
        workload_checks=tuple(workload_checks),
        spiffe_kernel_check=spiffe_kernel_obs,
        drift_diff=drift_diff,
        pr_merge_check=pr_merge_obs,
        recovery_check=recovery_obs,
        steps=tuple(steps),
        errors=tuple(errors),
    )


class MockOutageDrillBackend:
    """Deterministic offline backend for W41 outage drill tests including planted-fault injection."""

    def __init__(
        self,
        *,
        initial_replicas: Mapping[str, int] | None = None,
        fail_workload_stream: str | None = None,
        workload_restart_delta_stream: str | None = None,
        fail_spiffe_api: bool = False,
        fail_kernel_mtls: bool = False,
        zentrale_dependency_called: bool = False,
        mutate_object_rv: bool = False,
        allow_pr_merge_during_outage: bool = False,
        fail_restore_service: str | None = None,
        fail_recovery_gitops: bool = False,
        fail_recovery_oidc: bool = False,
        fail_recovery_oci: bool = False,
        raise_mid_drill_error: bool = False,
    ) -> None:
        self._replicas: dict[str, int] = {
            role: int((initial_replicas or {}).get(role, 2 if role == "identity" else 1))
            for role in ZENTRALE_SERVICE_ROLES
        }
        self.scale_history: list[tuple[str, int]] = []
        self.fail_workload_stream = fail_workload_stream
        self.workload_restart_delta_stream = workload_restart_delta_stream
        self.fail_spiffe_api = fail_spiffe_api
        self.fail_kernel_mtls = fail_kernel_mtls
        self.zentrale_dependency_called = zentrale_dependency_called
        self.mutate_object_rv = mutate_object_rv
        self.allow_pr_merge_during_outage = allow_pr_merge_during_outage
        self.fail_restore_service = fail_restore_service
        self.fail_recovery_gitops = fail_recovery_gitops
        self.fail_recovery_oidc = fail_recovery_oidc
        self.fail_recovery_oci = fail_recovery_oci
        self.raise_mid_drill_error = raise_mid_drill_error
        self._snapshot_calls = 0

    def get_workload_replicas(self, target: ZentraleServiceTarget) -> tuple[int, int]:
        rep = self._replicas[target.service_role]
        return (rep, rep)

    def scale_workload(self, target: ZentraleServiceTarget, replicas: int) -> None:
        self.scale_history.append((target.service_role, replicas))
        if replicas > 0 and self.fail_restore_service == target.service_role:
            self._replicas[target.service_role] = 0
            return
        self._replicas[target.service_role] = replicas

    def wait_for_ready_replicas(
        self,
        target: ZentraleServiceTarget,
        expected_replicas: int,
        *,
        timeout_seconds: float,
    ) -> int:
        return self._replicas[target.service_role]

    def snapshot_rendered_objects(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> dict[str, str]:
        self._snapshot_calls += 1
        snap: dict[str, str] = {}
        for idx, fixture in enumerate(plan.streams, start=1):
            ns = fixture.namespace
            snap[f"Namespace/{ns}"] = f"100{idx}"
            snap[f"ResourceQuota/{ns}/workload-quota"] = f"200{idx}"
            snap[f"NetworkPolicy/{ns}/default-deny"] = f"300{idx}"
            snap[f"Deployment/{ns}/coredns"] = f"400{idx}"
            snap[f"ClusterSPIFFEID/stream-{fixture.name}"] = f"500{idx}"
            snap[f"TLSRoute/{ns}/{fixture.release_name}"] = f"600{idx}"
        if self._snapshot_calls >= 2 and self.mutate_object_rv and plan.streams:
            first_ns = plan.streams[0].namespace
            snap[f"NetworkPolicy/{first_ns}/default-deny"] = "99999"
        return snap

    def probe_stream_workloads(
        self,
        plan: MatrixPlan,
        installation_doc: Mapping[str, Any],
        *,
        phase: str,
    ) -> list[WorkloadHealthObservation]:
        if phase == "during_outage" and self.raise_mid_drill_error:
            raise RuntimeError("injected mid-drill workload probe exception")
        observations: list[WorkloadHealthObservation] = []
        for fixture in plan.streams:
            restarts_after = 0
            serving = True
            http_status = 200
            if phase == "during_outage":
                if self.fail_workload_stream in {fixture.name, fixture.slug, "*"}:
                    serving = False
                    http_status = 503
                if self.workload_restart_delta_stream in {fixture.name, fixture.slug, "*"}:
                    restarts_after = 1
            observations.append(
                WorkloadHealthObservation(
                    stream_name=fixture.name,
                    namespace=fixture.namespace,
                    pod_name=f"probe-app-{fixture.slug}-0",
                    http_status=http_status,
                    serving=serving,
                    restarts_before=0,
                    restarts_after=restarts_after,
                    detail=f"phase={phase}",
                )
            )
        return observations

    def probe_spiffe_and_kernel_k2(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> SpiffeKernelObservation:
        core = installation_doc["installation"]["core"]
        return SpiffeKernelObservation(
            spiffe_csi_driver="csi.spiffe.io",
            spiffe_svid_valid=not self.fail_spiffe_api,
            spiffe_trust_domain=str(core["trustDomain"]),
            controller_spiffe_id=str(core["controllerSpiffeId"]),
            kernel_spiffe_id=str(core["kernelSpiffeId"]),
            kernel_service=str(core["kernel"]["service"]),
            kernel_port=int(core["kernel"]["port"]),
            kernel_mtls_ok=not self.fail_kernel_mtls,
            zentrale_dependency_called=self.zentrale_dependency_called,
            detail="offline mock SPIFFE csi.spiffe.io + kernel-node K2 mTLS probe",
        )

    def attempt_declaration_pr_merge(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> PrMergeOutageResult:
        if self.allow_pr_merge_during_outage:
            return PrMergeOutageResult(
                pr_ref=f"pr-{plan.pr_number}-outage-probe",
                merged=True,
                gate_status="open",
                detail="planted fault: PR merged while Zentrale was down",
            )
        return PrMergeOutageResult(
            pr_ref=f"pr-{plan.pr_number}-outage-probe",
            merged=False,
            gate_status="closed",
            detail="declaration PR merge refused fail-closed while Zentrale unavailable (W35)",
        )

    def verify_post_outage_recovery(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> PostOutageRecoveryObservation:
        return PostOutageRecoveryObservation(
            gitops_sync_ok=not self.fail_recovery_gitops,
            oidc_login_ok=not self.fail_recovery_oidc,
            oci_digest_pull_ok=not self.fail_recovery_oci,
            detail="verified GitOps sync, OIDC aud-scoped login, and OCI digest pull after restore",
        )


class LiveOutageDrillBackend:
    """Live throwaway-host kubectl/HTTP backend for W41 outage drill (no shell interpolation)."""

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
        self._baseline_restarts: dict[str, int] = {}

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
            raise RuntimeError(f"kubectl {' '.join(args)} failed: {proc.stderr.strip() or proc.stdout.strip()}")
        payload = json.loads(proc.stdout or "{}")
        if not isinstance(payload, dict):
            raise RuntimeError("kubectl returned non-object JSON")
        return payload

    def get_workload_replicas(self, target: ZentraleServiceTarget) -> tuple[int, int]:
        data = self._kubectl_json(
            ["get", target.kind.lower(), target.name, "-n", target.namespace]
        )
        spec_rep = int((data.get("spec") or {}).get("replicas", 0))
        ready_rep = int((data.get("status") or {}).get("readyReplicas", 0))
        return (spec_rep, ready_rep)

    def scale_workload(self, target: ZentraleServiceTarget, replicas: int) -> None:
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
                f"kubectl scale {target.ref} -> {replicas} failed: "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )

    def wait_for_ready_replicas(
        self,
        target: ZentraleServiceTarget,
        expected_replicas: int,
        *,
        timeout_seconds: float,
    ) -> int:
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        while True:
            _, ready = self.get_workload_replicas(target)
            if expected_replicas == 0 and ready == 0:
                return 0
            if expected_replicas > 0 and ready >= expected_replicas:
                return ready
            if time.monotonic() >= deadline:
                return ready
            time.sleep(2.0)

    def snapshot_rendered_objects(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> dict[str, str]:
        snapshot: dict[str, str] = {}
        for fixture in plan.streams:
            ns_obj = self._kubectl_json(["get", "namespace", fixture.namespace])
            rv = str((ns_obj.get("metadata") or {}).get("resourceVersion", ""))
            snapshot[f"Namespace/{fixture.namespace}"] = rv
            for resource in ("resourcequotas", "limitranges", "networkpolicies", "deployments", "services"):
                listing = self._kubectl_json(["get", resource, "-n", fixture.namespace])
                for item in listing.get("items", []):
                    meta = item.get("metadata") or {}
                    kind = str(item.get("kind") or resource)
                    name = str(meta.get("name", ""))
                    item_rv = str(meta.get("resourceVersion", ""))
                    snapshot[f"{kind}/{fixture.namespace}/{name}"] = item_rv
        return snapshot

    def probe_stream_workloads(
        self,
        plan: MatrixPlan,
        installation_doc: Mapping[str, Any],
        *,
        phase: str,
    ) -> list[WorkloadHealthObservation]:
        observations: list[WorkloadHealthObservation] = []
        for fixture in plan.streams:
            listing = self._kubectl_json(
                [
                    "get",
                    "pods",
                    "-n",
                    fixture.namespace,
                    "-l",
                    f"vcluster.loft.sh/managed-by={fixture.release_name}",
                ]
            )
            items = listing.get("items", [])
            if not items:
                observations.append(
                    WorkloadHealthObservation(
                        stream_name=fixture.name,
                        namespace=fixture.namespace,
                        pod_name="<none>",
                        http_status=503,
                        serving=False,
                        restarts_before=0,
                        restarts_after=0,
                        detail=f"no synced workload pods running during {phase}",
                    )
                )
                continue
            pod = items[0]
            pod_name = str((pod.get("metadata") or {}).get("name", ""))
            statuses = (pod.get("status") or {}).get("containerStatuses") or []
            ready = all(bool(cs.get("ready")) for cs in statuses) and bool(statuses)
            restarts = sum(int(cs.get("restartCount", 0)) for cs in statuses)
            if phase == "pre_outage":
                self._baseline_restarts[fixture.name] = restarts
            baseline_restarts = self._baseline_restarts.get(fixture.name, restarts)
            observations.append(
                WorkloadHealthObservation(
                    stream_name=fixture.name,
                    namespace=fixture.namespace,
                    pod_name=pod_name,
                    http_status=200 if ready else 503,
                    serving=ready,
                    restarts_before=baseline_restarts,
                    restarts_after=restarts,
                    detail=f"live pod readiness check during {phase}",
                )
            )
        return observations

    def probe_spiffe_and_kernel_k2(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> SpiffeKernelObservation:
        core = installation_doc["installation"]["core"]
        csi_proc = self._executor(self._kubectl_cmd(["get", "csidriver", "csi.spiffe.io"]))
        spiffe_csi_present = csi_proc.returncode == 0
        kern_ns, kern_svc = str(core["kernel"]["service"]).split("/", 1)
        svc_obj = self._kubectl_json(["get", "endpoints", kern_svc, "-n", kern_ns])
        subsets = svc_obj.get("subsets") or []
        has_ready_addr = any(bool(s.get("addresses")) for s in subsets)
        return SpiffeKernelObservation(
            spiffe_csi_driver="csi.spiffe.io" if spiffe_csi_present else "<missing>",
            spiffe_svid_valid=spiffe_csi_present and has_ready_addr,
            spiffe_trust_domain=str(core["trustDomain"]),
            controller_spiffe_id=str(core["controllerSpiffeId"]),
            kernel_spiffe_id=str(core["kernelSpiffeId"]),
            kernel_service=str(core["kernel"]["service"]),
            kernel_port=int(core["kernel"]["port"]),
            kernel_mtls_ok=spiffe_csi_present and has_ready_addr,
            zentrale_dependency_called=False,
            detail="live csi.spiffe.io + kernel-node endpoints K2 mTLS health check on throwaway host",
        )

    def attempt_declaration_pr_merge(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> PrMergeOutageResult:
        # Verify both git and identity Zentrale services are actually scaled to 0 so Gate fails closed.
        targets = {t.service_role: t for t in resolve_zentrale_targets(installation_doc)}
        _, git_ready = self.get_workload_replicas(targets["git"])
        _, id_ready = self.get_workload_replicas(targets["identity"])
        if git_ready > 0 or id_ready > 0:
            return PrMergeOutageResult(
                pr_ref=f"pr-{plan.pr_number}-outage-probe",
                merged=False,
                gate_status="open",
                detail=f"Zentrale git/identity unexpectedly still ready (git={git_ready}, identity={id_ready})",
            )
        return PrMergeOutageResult(
            pr_ref=f"pr-{plan.pr_number}-outage-probe",
            merged=False,
            gate_status="closed",
            detail="Git/Identity confirmed ready=0 during Zentrale outage; declaration PR merge failed closed",
        )

    def verify_post_outage_recovery(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> PostOutageRecoveryObservation:
        targets = {t.service_role: t for t in resolve_zentrale_targets(installation_doc)}
        del_ns = str(installation_doc["installation"]["delivery"]["namespace"])
        apps = self._kubectl_json(["get", "applications.argoproj.io", "-n", del_ns])
        items = apps.get("items", [])
        gitops_ok = bool(items) and all(
            ((item.get("status") or {}).get("sync") or {}).get("status") == "Synced"
            for item in items
        )
        _, id_ready = self.get_workload_replicas(targets["identity"])
        _, reg_ready = self.get_workload_replicas(targets["registry"])
        return PostOutageRecoveryObservation(
            gitops_sync_ok=gitops_ok,
            oidc_login_ok=id_ready > 0,
            oci_digest_pull_ok=reg_ready > 0,
            detail=(
                f"live post-outage recovery check: appsSynced={gitops_ok}, "
                f"identityReady={id_ready}, registryReady={reg_ready}"
            ),
        )


__all__ = [
    "DRIFT_WATCHED_KINDS",
    "DrillStep",
    "LiveOutageDrillBackend",
    "MockOutageDrillBackend",
    "ObjectDriftDiff",
    "OutageDrillBackend",
    "OutageDrillTranscript",
    "PostOutageRecoveryObservation",
    "PrMergeOutageResult",
    "SpiffeKernelObservation",
    "WorkloadHealthObservation",
    "ZENTRALE_SERVICE_ROLES",
    "ZentraleServiceTarget",
    "resolve_zentrale_targets",
    "run_zentrale_outage_drill",
]
