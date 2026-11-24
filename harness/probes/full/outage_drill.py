# Feature: WS10a
"""W41 full four-service Zentrale outage drill and structured transcript recorder (SPEC.md §§10.2, 12)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import time
from typing import Any, Callable, Mapping, Protocol, Sequence
import urllib.error
import urllib.request
from urllib.parse import urlparse

from harness.matrix.generator import MatrixPlan
from harness.probes.full.teardown_audit import redact_aws_account_ids
from harness.runner.report import EvidenceEntry

# Only infer 4xx/5xx HTTP error codes from explicit HTTP status phrasing in non-zero kubectl proxy stderr
# (NEVER match pod IPs, ports, or arbitrary 3-digit numbers in stderr).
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
CONTROLLER_WEBHOOK_PATH = "/webhooks/git"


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
_CRD_MISSING_MARKERS: tuple[str, ...] = (
    "the server doesn't have a resource type",
    "no matches for kind",
)
_OPTIONAL_DRIFT_KINDS: frozenset[str] = frozenset(
    {
        "CiliumNetworkPolicy",
        "TLSRoute",
        "ClusterSPIFFEID",
        "NodePool",
        "Application",
        "AppProject",
    }
)


@dataclass(frozen=True)
class HttpProbeResponse:
    """Minimal stdlib HTTP response wrapper for fail-closed live probes."""

    status_code: int
    body: str
    headers: Mapping[str, str] = ()  # type: ignore[assignment]
    error: str = ""

    def __post_init__(self) -> None:
        normalized_headers = (
            {str(k).lower(): str(v) for k, v in dict(self.headers).items()}
            if self.headers
            else {}
        )
        object.__setattr__(self, "headers", normalized_headers)
        object.__setattr__(self, "error", redact_aws_account_ids(self.error))


HttpRequester = Callable[..., HttpProbeResponse]


def default_http_request(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
    verify_tls: bool = True,
) -> HttpProbeResponse:
    """Executes an HTTP/HTTPS probe request via Python stdlib (zero external deps, fail-closed)."""
    req_headers = dict(headers or {})
    request = urllib.request.Request(url=url, data=body, headers=req_headers, method=method)
    ctx = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            return HttpProbeResponse(
                status_code=int(getattr(resp, "status", 200)),
                body=raw,
                headers=resp_headers,
            )
    except urllib.error.HTTPError as exc:
        raw = ""
        try:
            raw = exc.read().decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
        resp_headers = {str(k).lower(): str(v) for k, v in exc.headers.items()} if exc.headers else {}
        return HttpProbeResponse(
            status_code=int(exc.code),
            body=raw,
            headers=resp_headers,
            error=str(exc),
        )
    except Exception as exc:  # noqa: BLE001
        return HttpProbeResponse(status_code=0, body="", error=str(exc))


def _selector_str(selector: Mapping[str, Any]) -> str:
    return ",".join(f"{k}={v}" for k, v in sorted(selector.items()))


def _git_probe_path(provider: str) -> str:
    norm = provider.strip().lower()
    if norm == "github":
        return "/meta"
    return "/version"


def _registry_v2_url(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip("/")
    if cleaned.startswith("oci://"):
        cleaned = "https://" + cleaned[len("oci://") :]
    parsed = urlparse(cleaned)
    scheme = parsed.scheme or "https"
    netloc = parsed.netloc or parsed.path.split("/", 1)[0]
    return f"{scheme}://{netloc}/v2/"

ZENTRALE_SERVICE_ROLES: tuple[str, ...] = (
    "identity",
    "git",
    "delivery",
    "registry",
)

# Host boundary/workspace object kinds monitored for zero mutation/drift while delivery is down.
DRIFT_WATCHED_KINDS: tuple[tuple[str, str, str], ...] = (
    ("Namespace", "namespaces", "cluster"),
    ("ResourceQuota", "resourcequotas", "stream"),
    ("LimitRange", "limitranges", "stream"),
    ("NetworkPolicy", "networkpolicies", "stream"),
    ("CiliumNetworkPolicy", "ciliumnetworkpolicies.cilium.io", "stream"),
    ("Deployment", "deployments", "stream"),
    ("Service", "services", "stream"),
    ("TLSRoute", "tlsroutes.gateway.networking.k8s.io", "stream"),
    ("ClusterSPIFFEID", "clusterspiffeids.spire.spiffe.io", "cluster"),
    ("FlowSchema", "flowschemas.flowcontrol.apiserver.k8s.io", "cluster"),
    ("NodePool", "nodepools.karpenter.sh", "cluster"),
    ("Application", "applications.argoproj.io", "delivery"),
    ("AppProject", "appprojects.argoproj.io", "delivery"),
)


def _utc_iso(dt: datetime | None = None) -> str:
    now = dt if dt is not None else datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True)
class ZentraleServiceTarget:
    """Host workload target for one component of a Zentrale service role."""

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
        return f"{self.service_role}:{self.kind}/{self.namespace}/{self.name}"

    def to_dict(self) -> dict[str, str]:
        return {
            "serviceRole": self.service_role,
            "kind": self.kind,
            "namespace": self.namespace,
            "name": self.name,
            "ref": self.ref,
        }


def load_zentrale_targets_file(path: Path) -> tuple[ZentraleServiceTarget, ...]:
    """Loads explicitly declared Zentrale outage targets from JSON (required for --live W41)."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("targets"), list):
        raise ValueError(f"{path} must contain a JSON object with a 'targets' list")
    targets: list[ZentraleServiceTarget] = []
    for idx, entry in enumerate(payload["targets"]):
        if not isinstance(entry, dict):
            raise ValueError(f"{path}: targets[{idx}] must be a JSON object")
        targets.append(
            ZentraleServiceTarget(
                service_role=str(entry.get("serviceRole", "")),
                kind=str(entry.get("kind", "")),
                namespace=str(entry.get("namespace", "")),
                name=str(entry.get("name", "")),
            )
        )
    roles = {t.service_role for t in targets}
    missing = sorted(set(ZENTRALE_SERVICE_ROLES) - roles)
    if missing:
        raise ValueError(
            f"{path} missing required Zentrale service role(s) for W41 outage drill: {missing}"
        )
    return tuple(targets)


@dataclass(frozen=True)
class WorkloadHealthObservation:
    """Observed workload serving status, pod UID identity, and restart delta during Zentrale outage."""

    stream_name: str
    namespace: str
    pod_name: str
    pod_uid: str
    http_status: int
    serving: bool
    restarts_before: int
    restarts_after: int
    pod_uid_before: str | None = None
    detail: str = ""

    @property
    def restart_delta(self) -> int:
        return self.restarts_after - self.restarts_before

    @property
    def pod_replaced(self) -> bool:
        if not self.pod_uid:
            return True
        if self.pod_uid_before is None:
            return False
        return self.pod_uid != self.pod_uid_before

    @property
    def ok(self) -> bool:
        return (
            bool(self.pod_uid)
            and self.serving
            and 200 <= self.http_status < 300
            and self.restart_delta == 0
            and not self.pod_replaced
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "streamName": self.stream_name,
            "namespace": self.namespace,
            "podName": self.pod_name,
            "podUid": self.pod_uid,
            "podUidBefore": self.pod_uid_before,
            "podReplaced": self.pod_replaced,
            "httpStatus": int(self.http_status),
            "serving": bool(self.serving),
            "restartsBefore": int(self.restarts_before),
            "restartsAfter": int(self.restarts_after),
            "restartDelta": int(self.restart_delta),
            "ok": self.ok,
            "detail": redact_aws_account_ids(self.detail),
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
            "detail": redact_aws_account_ids(self.detail),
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
            "detail": redact_aws_account_ids(self.detail),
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
            "detail": redact_aws_account_ids(self.detail),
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
            "detail": redact_aws_account_ids(self.detail),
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
            "errors": [redact_aws_account_ids(e) for e in self.errors],
        }

    def to_evidence_entry(self, stream_names: Sequence[str] = ()) -> EvidenceEntry:
        if self.ok:
            detail = (
                f"W41 4-service Zentrale outage drill passed across {len(self.targets)} Zentrale "
                f"workload target(s): {len(self.workload_checks)} Stream workload pod(s) served "
                "with 0 restarts and unchanged pod UIDs, SPIFFE + kernel-node K2 mTLS answered cleanly, "
                f"{self.drift_diff.checked_count if self.drift_diff else 0} rendered objects unchanged, "
                "new declaration PR merge failed closed, and all Zentrale workloads restored cleanly"
            )
        else:
            detail = redact_aws_account_ids(
                f"W41 outage drill failed: {'; '.join(self.errors) or 'invariant failure'}"
            )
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
        """Checks HTTP/health traffic, pod UIDs, and restart counts across all matrix Streams."""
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
    overrides: Sequence[ZentraleServiceTarget] | None = None,
) -> tuple[ZentraleServiceTarget, ...]:
    """Resolves Zentrale outage targets; explicit overrides are required for --live runs (W7).

    In offline dry-run mode (when ``overrides`` is None), constructs deterministic mock targets
    covering all four Zentrale roles including all three Argo CD delivery control-plane components
    (application-controller, repo-server, applicationset-controller) derived from installation.yaml.
    """
    if overrides is not None:
        resolved = tuple(overrides)
        roles = {t.service_role for t in resolved}
        missing = sorted(set(ZENTRALE_SERVICE_ROLES) - roles)
        if missing:
            raise ValueError(f"explicit Zentrale targets missing required roles: {missing}")
        return resolved

    inst = installation_doc["installation"]
    id_cfg = inst["identity"]
    raw_svc = id_cfg.get("service")
    if isinstance(raw_svc, str) and "/" in raw_svc:
        id_ns, _ = raw_svc.split("/", 1)
    else:
        id_ns = "zentrale-identity"
    id_sel = id_cfg.get("podSelector") or {}
    id_name = (
        str(next(iter(id_sel.values()), "identity"))
        if isinstance(id_sel, Mapping) and id_sel
        else "identity"
    )

    git_provider = str(inst["git"]["provider"]).strip().lower() or "git"
    del_cfg = inst["delivery"]
    del_ns = str(del_cfg["namespace"])
    del_sel = del_cfg.get("podSelector") or {}
    del_ctrl_name = (
        str(next(iter(del_sel.values()), "delivery-application-controller"))
        if isinstance(del_sel, Mapping) and del_sel
        else "delivery-application-controller"
    )

    return (
        ZentraleServiceTarget(service_role="identity", kind="Deployment", namespace=id_ns, name=id_name),
        ZentraleServiceTarget(service_role="git", kind="StatefulSet", namespace="zentrale-git", name=git_provider),
        ZentraleServiceTarget(service_role="delivery", kind="StatefulSet", namespace=del_ns, name=del_ctrl_name),
        ZentraleServiceTarget(service_role="delivery", kind="Deployment", namespace=del_ns, name="delivery-repo-server"),
        ZentraleServiceTarget(
            service_role="delivery",
            kind="Deployment",
            namespace=del_ns,
            name="delivery-applicationset-controller",
        ),
        ZentraleServiceTarget(service_role="registry", kind="Deployment", namespace="zentrale-registry", name="oci-registry"),
    )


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
                detail=redact_aws_account_ids(detail),
            )
        )

    def _abort_pre_outage() -> OutageDrillTranscript:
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
            errors=tuple(redact_aws_account_ids(e) for e in errors),
        )

    # Step 1: Capture pre-outage replica counts and baseline host/boundary object + workload inventory.
    step_ns = time.monotonic_ns()
    for target in resolved_targets:
        try:
            spec_rep, ready_rep = backend.get_workload_replicas(target)
        except Exception as exc:  # noqa: BLE001
            errors.append(
                f"failed reading pre-outage replicas for {target.ref}: {redact_aws_account_ids(str(exc))}"
            )
            continue
        if spec_rep <= 0 or ready_rep <= 0:
            errors.append(
                f"Zentrale workload {target.ref} is not healthy pre-outage "
                f"(spec={spec_rep}, ready={ready_rep})"
            )
        pre_replicas[target.ref] = spec_rep

    if errors:
        _record_step("pre_outage_baseline", "FAIL", step_ns, "; ".join(errors))
        return _abort_pre_outage()

    try:
        baseline_objects = backend.snapshot_rendered_objects(plan, installation_doc)
        if not baseline_objects:
            errors.append("baseline rendered object inventory was empty; cannot verify zero drift")
            _record_step("pre_outage_baseline", "FAIL", step_ns, errors[-1])
            return _abort_pre_outage()
        baseline_workloads = backend.probe_stream_workloads(plan, installation_doc, phase="pre_outage")
        if not baseline_workloads:
            errors.append("baseline Stream workload inventory was empty; cannot verify workload continuity")
            _record_step("pre_outage_baseline", "FAIL", step_ns, errors[-1])
            return _abort_pre_outage()
        baseline_by_stream: dict[str, dict[str, WorkloadHealthObservation]] = {}
        for bw in baseline_workloads:
            if not bw.pod_uid:
                errors.append(f"baseline workload pod {bw.pod_name!r} in {bw.stream_name!r} missing pod_uid")
                continue
            baseline_by_stream.setdefault(bw.stream_name, {})[bw.pod_uid] = bw
        if errors:
            _record_step("pre_outage_baseline", "FAIL", step_ns, "; ".join(errors))
            return _abort_pre_outage()
        _record_step(
            "pre_outage_baseline",
            "PASS",
            step_ns,
            f"recorded {len(pre_replicas)} Zentrale target(s), {len(baseline_objects)} rendered objects, "
            f"{len(baseline_workloads)} workload pod(s)",
        )
    except Exception as exc:  # noqa: BLE001
        err_msg = redact_aws_account_ids(str(exc))
        errors.append(f"pre-outage baseline capture failed: {err_msg}")
        _record_step("pre_outage_baseline", "FAIL", step_ns, err_msg)
        return _abort_pre_outage()

    # Step 2..6: Scale ALL Zentrale targets to 0, run outage checks, ALWAYS restore in finally.
    try:
        scale_down_ns = time.monotonic_ns()
        for target in resolved_targets:
            # Record BEFORE scaling so even a mid-call timeout/error gets restored in finally (M6).
            scaled_down.append(target)
            backend.scale_workload(target, 0)

        for target in resolved_targets:
            ready = backend.wait_for_ready_replicas(
                target, 0, timeout_seconds=scale_timeout_seconds
            )
            if ready != 0:
                errors.append(
                    f"Zentrale workload {target.ref} still has ready={ready} during outage scale-down"
                )
        _record_step(
            "scale_down_zentrale",
            "PASS" if not errors else "FAIL",
            scale_down_ns,
            f"scaled all {len(resolved_targets)} Zentrale workload target(s) across 4 roles to 0 replicas",
        )

        if not errors:
            # Check 1: Running workload pods across ALL matrix Streams keep serving with 0 restarts & same UIDs.
            wl_ns = time.monotonic_ns()
            try:
                raw_outage_workloads = backend.probe_stream_workloads(
                    plan, installation_doc, phase="during_outage"
                )
                expected_streams = {s.name for s in plan.streams}
                observed_streams: set[str] = set()
                observed_uids_by_stream: dict[str, set[str]] = {}
                for obs in raw_outage_workloads:
                    observed_streams.add(obs.stream_name)
                    stream_baseline = baseline_by_stream.get(obs.stream_name, {})
                    if obs.pod_uid in stream_baseline:
                        base_obs = stream_baseline[obs.pod_uid]
                        reconciled = WorkloadHealthObservation(
                            stream_name=obs.stream_name,
                            namespace=obs.namespace,
                            pod_name=obs.pod_name,
                            pod_uid=obs.pod_uid,
                            pod_uid_before=base_obs.pod_uid,
                            http_status=obs.http_status,
                            serving=obs.serving,
                            restarts_before=base_obs.restarts_after,
                            restarts_after=obs.restarts_after,
                            detail=obs.detail,
                        )
                    else:
                        # Pod UID did not exist in baseline -> replaced/recreated pod (H7)!
                        expected_uid = next(iter(stream_baseline.keys()), "<missing-baseline>")
                        reconciled = WorkloadHealthObservation(
                            stream_name=obs.stream_name,
                            namespace=obs.namespace,
                            pod_name=obs.pod_name,
                            pod_uid=obs.pod_uid,
                            pod_uid_before=expected_uid,
                            http_status=obs.http_status,
                            serving=obs.serving,
                            restarts_before=obs.restarts_before,
                            restarts_after=obs.restarts_after,
                            detail=obs.detail or "pod UID changed during outage",
                        )
                    workload_checks.append(reconciled)
                    observed_uids_by_stream.setdefault(obs.stream_name, set()).add(obs.pod_uid)

                missing_streams = sorted(expected_streams - observed_streams)
                if missing_streams:
                    errors.append(
                        f"workload continuity check missed Stream(s) during outage: {missing_streams}"
                    )
                for s_name, base_uid_map in sorted(baseline_by_stream.items()):
                    missing_uids = sorted(
                        set(base_uid_map.keys()) - observed_uids_by_stream.get(s_name, set())
                    )
                    if missing_uids:
                        errors.append(
                            f"Stream {s_name!r} baseline pod UID(s) disappeared/replaced during outage: "
                            f"{missing_uids}"
                        )
                for obs in workload_checks:
                    if not obs.ok:
                        errors.append(
                            f"Stream {obs.stream_name!r} pod {obs.pod_name!r} failed during Zentrale outage "
                            f"(serving={obs.serving}, http={obs.http_status}, restartDelta={obs.restart_delta}, "
                            f"podReplaced={obs.pod_replaced})"
                        )
                wl_ok = not missing_streams and all(w.ok for w in workload_checks) and not any(
                    "disappeared/replaced" in e for e in errors
                )
                _record_step(
                    "outage_workload_continuity",
                    "PASS" if wl_ok else "FAIL",
                    wl_ns,
                    f"verified {len(workload_checks)} Stream workload pod(s) during full 4-service outage",
                )
            except Exception as exc:  # noqa: BLE001
                err_msg = redact_aws_account_ids(str(exc))
                errors.append(f"workload continuity check raised error: {err_msg}")
                _record_step("outage_workload_continuity", "FAIL", wl_ns, err_msg)

            # Check 2: Core SPIFFE Workload API (csi.spiffe.io) + core kernel-node K2 (skipped in standalone mode).
            has_core = isinstance(installation_doc["installation"].get("core"), Mapping)
            kern_ns = time.monotonic_ns()
            if has_core:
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
                    err_msg = redact_aws_account_ids(str(exc))
                    errors.append(f"SPIFFE/kernel-node K2 check raised error: {err_msg}")
                    _record_step("outage_spiffe_and_kernel_k2", "FAIL", kern_ns, err_msg)
            else:
                _record_step(
                    "outage_spiffe_and_kernel_k2",
                    "INFO",
                    kern_ns,
                    "standalone installation omits installation.core; SPIFFE/kernel K2 check not applicable",
                )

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
                err_msg = redact_aws_account_ids(str(exc))
                errors.append(f"rendered object drift check raised error: {err_msg}")
                _record_step("outage_zero_object_drift", "FAIL", drift_ns, err_msg)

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
                err_msg = redact_aws_account_ids(str(exc))
                errors.append(f"declaration PR merge fail-closed check raised error: {err_msg}")
                _record_step("outage_pr_merge_fail_closed", "FAIL", pr_ns, err_msg)

            # Check 5: Host cluster break-glass `kubectl auth can-i` still works while Zentrale OIDC is down.
            break_glass_fn = getattr(backend, "probe_host_break_glass", None)
            if callable(break_glass_fn):
                bg_ns = time.monotonic_ns()
                try:
                    bg_ok, bg_detail = break_glass_fn(installation_doc)
                    if not bg_ok:
                        errors.append(
                            f"host break-glass kubectl auth can-i failed during Zentrale OIDC outage: "
                            f"{redact_aws_account_ids(str(bg_detail))}"
                        )
                    _record_step(
                        "outage_host_break_glass",
                        "PASS" if bg_ok else "FAIL",
                        bg_ns,
                        str(bg_detail),
                    )
                except Exception as exc:  # noqa: BLE001
                    err_msg = redact_aws_account_ids(str(exc))
                    errors.append(f"host break-glass check raised error: {err_msg}")
                    _record_step("outage_host_break_glass", "FAIL", bg_ns, err_msg)
    except Exception as exc:  # noqa: BLE001
        errors.append(
            f"unexpected mid-drill failure during Zentrale outage: {redact_aws_account_ids(str(exc))}"
        )
    finally:
        # ALWAYS restore every Zentrale target touched during scale-down back to recorded replicas.
        restore_ns = time.monotonic_ns()
        restore_errors: list[str] = []
        for target in scaled_down:
            desired = pre_replicas[target.ref]
            try:
                backend.scale_workload(target, desired)
                ready = backend.wait_for_ready_replicas(
                    target, desired, timeout_seconds=scale_timeout_seconds
                )
                restored_replicas[target.ref] = ready
                if ready < desired:
                    restore_errors.append(
                        f"Zentrale workload {target.ref} failed to restore: "
                        f"ready={ready} < desired={desired}"
                    )
            except Exception as exc:  # noqa: BLE001
                restored_replicas[target.ref] = 0
                restore_errors.append(
                    f"failed restoring Zentrale workload {target.ref} to {desired}: "
                    f"{redact_aws_account_ids(str(exc))}"
                )

        # Preserve any untouched targets as already at their pre-outage replica count.
        scaled_refs = {t.ref for t in scaled_down}
        for target in resolved_targets:
            if target.ref not in scaled_refs:
                restored_replicas[target.ref] = pre_replicas[target.ref]

        restoration_complete = (
            len(restore_errors) == 0
            and all(
                restored_replicas.get(t.ref, 0) >= pre_replicas[t.ref]
                for t in resolved_targets
            )
        )
        errors.extend(restore_errors)
        _record_step(
            "restore_zentrale",
            "PASS" if restoration_complete else "FAIL",
            restore_ns,
            f"restored {len(scaled_down)} scaled target(s); restored={restored_replicas}",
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
            err_msg = redact_aws_account_ids(str(exc))
            errors.append(f"post-outage recovery check raised error: {err_msg}")
            _record_step("post_outage_recovery", "FAIL", rec_ns, err_msg)

    has_core_overall = isinstance(installation_doc["installation"].get("core"), Mapping)
    overall_ok = (
        len(errors) == 0
        and restoration_complete
        and len(workload_checks) >= len(plan.streams)
        and all(w.ok for w in workload_checks)
        and ((not has_core_overall) or (spiffe_kernel_obs is not None and spiffe_kernel_obs.ok))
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
        errors=tuple(redact_aws_account_ids(e) for e in errors),
    )


class MockOutageDrillBackend:
    """Deterministic offline backend for W41 outage drill tests including planted-fault injection."""

    def __init__(
        self,
        *,
        initial_replicas: Mapping[str, int] | None = None,
        fail_scale_down_role: str | None = None,
        raise_on_scale_down_role: str | None = None,
        empty_baseline_objects: bool = False,
        fail_workload_stream: str | None = None,
        workload_restart_delta_stream: str | None = None,
        replace_pod_uid_stream: str | None = None,
        fail_spiffe_api: bool = False,
        fail_kernel_mtls: bool = False,
        zentrale_dependency_called: bool = False,
        mutate_object_rv: bool = False,
        allow_pr_merge_during_outage: bool = False,
        fail_restore_service: str | None = None,
        fail_recovery_gitops: bool = False,
        fail_recovery_oidc: bool = False,
        fail_recovery_oci: bool = False,
        fail_break_glass: bool = False,
        raise_mid_drill_error: bool = False,
    ) -> None:
        self._initial_by_role: dict[str, int] = {
            role: int((initial_replicas or {}).get(role, 2 if role == "identity" else 1))
            for role in ZENTRALE_SERVICE_ROLES
        }
        self._replicas_by_ref: dict[str, int] = {}
        self.scale_history: list[tuple[str, int]] = []
        self.fail_scale_down_role = fail_scale_down_role
        self.raise_on_scale_down_role = raise_on_scale_down_role
        self.empty_baseline_objects = empty_baseline_objects
        self.fail_workload_stream = fail_workload_stream
        self.workload_restart_delta_stream = workload_restart_delta_stream
        self.replace_pod_uid_stream = replace_pod_uid_stream
        self.fail_spiffe_api = fail_spiffe_api
        self.fail_kernel_mtls = fail_kernel_mtls
        self.zentrale_dependency_called = zentrale_dependency_called
        self.mutate_object_rv = mutate_object_rv
        self.allow_pr_merge_during_outage = allow_pr_merge_during_outage
        self.fail_restore_service = fail_restore_service
        self.fail_recovery_gitops = fail_recovery_gitops
        self.fail_recovery_oidc = fail_recovery_oidc
        self.fail_recovery_oci = fail_recovery_oci
        self.fail_break_glass = fail_break_glass
        self.raise_mid_drill_error = raise_mid_drill_error
        self._snapshot_calls = 0

    def _current_replicas(self, target: ZentraleServiceTarget) -> int:
        if target.ref not in self._replicas_by_ref:
            self._replicas_by_ref[target.ref] = self._initial_by_role[target.service_role]
        return self._replicas_by_ref[target.ref]

    def get_workload_replicas(self, target: ZentraleServiceTarget) -> tuple[int, int]:
        rep = self._current_replicas(target)
        return (rep, rep)

    def scale_workload(self, target: ZentraleServiceTarget, replicas: int) -> None:
        self.scale_history.append((target.service_role, replicas))
        if replicas == 0 and self.raise_on_scale_down_role == target.service_role:
            # Simulate patch taking effect on cluster before API client raises timeout (M6).
            self._replicas_by_ref[target.ref] = 0
            raise RuntimeError(f"injected scale-down timeout on {target.ref}")
        if replicas == 0 and self.fail_scale_down_role == target.service_role:
            # Target refuses to terminate pods.
            self._replicas_by_ref[target.ref] = 1
            return
        if replicas > 0 and self.fail_restore_service == target.service_role:
            self._replicas_by_ref[target.ref] = 0
            return
        self._replicas_by_ref[target.ref] = replicas

    def wait_for_ready_replicas(
        self,
        target: ZentraleServiceTarget,
        expected_replicas: int,
        *,
        timeout_seconds: float,
    ) -> int:
        return self._current_replicas(target)

    def snapshot_rendered_objects(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> dict[str, str]:
        self._snapshot_calls += 1
        if self.empty_baseline_objects:
            return {}
        del_ns = str(installation_doc["installation"]["delivery"]["namespace"])
        snap: dict[str, str] = {}
        for idx, fixture in enumerate(plan.streams, start=1):
            ns = fixture.namespace
            snap[f"Namespace/{ns}"] = f"100{idx}"
            snap[f"ResourceQuota/{ns}/workload-quota"] = f"200{idx}"
            snap[f"NetworkPolicy/{ns}/default-deny"] = f"300{idx}"
            snap[f"CiliumNetworkPolicy/{ns}/cp-egress"] = f"350{idx}"
            snap[f"Deployment/{ns}/coredns"] = f"400{idx}"
            snap[f"ClusterSPIFFEID/stream-{fixture.name}"] = f"500{idx}"
            snap[f"FlowSchema/syncer-{fixture.name}"] = f"550{idx}"
            snap[f"TLSRoute/{ns}/{fixture.release_name}"] = f"600{idx}"
            snap[f"Application/{del_ns}/stream-{fixture.name}"] = f"700{idx}"
            snap[f"AppProject/{del_ns}/stream-{fixture.name}"] = f"750{idx}"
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
            pod_uid = f"uid-wl-{fixture.name}-orig"
            if phase == "during_outage":
                if self.fail_workload_stream in {fixture.name, fixture.slug, "*"}:
                    serving = False
                    http_status = 503
                if self.workload_restart_delta_stream in {fixture.name, fixture.slug, "*"}:
                    restarts_after = 1
                if self.replace_pod_uid_stream in {fixture.name, fixture.slug, "*"}:
                    pod_uid = f"uid-wl-{fixture.name}-replaced"
            observations.append(
                WorkloadHealthObservation(
                    stream_name=fixture.name,
                    namespace=fixture.namespace,
                    pod_name=f"probe-app-{fixture.slug}-0",
                    pod_uid=pod_uid,
                    http_status=http_status,
                    serving=serving,
                    restarts_before=0,
                    restarts_after=restarts_after,
                    detail=f"offline mock workload check ({phase}; unverified)",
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
            detail="offline mock SPIFFE csi.spiffe.io + kernel-node K2 mTLS simulation (unverified)",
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
            detail="offline mock simulation: declaration PR merge refused fail-closed while Zentrale unavailable (W35)",
        )

    def probe_host_break_glass(
        self, installation_doc: Mapping[str, Any]
    ) -> tuple[bool, str]:
        if self.fail_break_glass:
            return (False, "planted fault: break-glass kubectl auth can-i denied during OIDC outage")
        return (
            True,
            "offline mock simulation: host break-glass kubectl auth can-i succeeded while OIDC down",
        )

    def verify_post_outage_recovery(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> PostOutageRecoveryObservation:
        return PostOutageRecoveryObservation(
            gitops_sync_ok=not self.fail_recovery_gitops,
            oidc_login_ok=not self.fail_recovery_oidc,
            oci_digest_pull_ok=not self.fail_recovery_oci,
            detail="offline mock simulation: GitOps sync, OIDC aud-scoped login, and OCI digest pull after restore",
        )


class LiveOutageDrillBackend:
    """Fail-closed live throwaway-host kubectl + HTTP backend for the W41 Zentrale outage drill.

    Executes real kubectl scaling, DRIFT_WATCHED_KINDS resourceVersion snapshotting, Stream
    control-plane + synced-workload HTTP serving probes, SPIRE trust-bundle + kernel-node
    /healthz & /readyz + Prometheus checks, fail-closed Git/Gate PR outage verification,
    host break-glass `kubectl auth can-i`, and post-restoration GitOps/OIDC/OCI recovery checks.
    """

    def __init__(
        self,
        *,
        kube_context: str | None = None,
        kubeconfig: str | Path | None = None,
        kubectl_bin: str = "kubectl",
        executor: Callable[[Sequence[str]], subprocess.CompletedProcess[str]] | None = None,
        http_requester: HttpRequester | None = None,
        poll_interval_seconds: float = 2.0,
        verify_tls: bool = True,
        webhook_url: str | None = None,
        git_api_url: str | None = None,
        kernel_health_url: str | None = None,
        prometheus_url: str | None = None,
        oidc_token_provider: Callable[[str, str], str | None] | None = None,
    ) -> None:
        self._context = kube_context
        self._kubeconfig = str(kubeconfig) if kubeconfig is not None else None
        self._kubectl = kubectl_bin
        self._executor = executor or self._run_subprocess
        self._http_request = http_requester or default_http_request
        self._poll_interval_seconds = max(0.0, float(poll_interval_seconds))
        self._verify_tls = bool(verify_tls)
        self._webhook_url = webhook_url
        self._git_api_url = git_api_url
        self._kernel_health_url = kernel_health_url
        self._prometheus_url = prometheus_url
        self._oidc_token_provider = oidc_token_provider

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
        if self._kubeconfig:
            cmd.extend(["--kubeconfig", self._kubeconfig])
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

    @staticmethod
    def _is_missing_resource_type(err_text: str) -> bool:
        lowered = err_text.lower()
        return any(marker in lowered for marker in _CRD_MISSING_MARKERS)

    @staticmethod
    def _pod_ready_and_restarts(pod: Mapping[str, Any]) -> tuple[bool, int]:
        status = pod.get("status") or {}
        phase = str(status.get("phase", ""))
        c_statuses = status.get("containerStatuses") or []
        ready = phase == "Running" and bool(c_statuses) and all(bool(c.get("ready")) for c in c_statuses)
        restarts = sum(int(c.get("restartCount", 0)) for c in c_statuses)
        return (ready, restarts)

    @staticmethod
    def _extract_pod_http_probe(pod: Mapping[str, Any]) -> tuple[str, int, str]:
        """Extracts (scheme, port, path) from a pod's readinessProbe/livenessProbe/containerPorts."""
        containers = ((pod.get("spec") or {}).get("containers")) or []
        for container in containers:
            if not isinstance(container, Mapping):
                continue
            ports_by_name: dict[str, int] = {}
            for p_entry in container.get("ports") or []:
                if isinstance(p_entry, Mapping) and isinstance(p_entry.get("containerPort"), int):
                    p_name = str(p_entry.get("name", ""))
                    if p_name:
                        ports_by_name[p_name] = int(p_entry["containerPort"])
            for probe_key in ("readinessProbe", "livenessProbe"):
                probe = container.get(probe_key)
                if isinstance(probe, Mapping) and isinstance(probe.get("httpGet"), Mapping):
                    http_get = probe["httpGet"]
                    raw_port = http_get.get("port")
                    port: int | None = None
                    if isinstance(raw_port, int):
                        port = raw_port
                    elif isinstance(raw_port, str):
                        if raw_port.isdigit():
                            port = int(raw_port)
                        else:
                            port = ports_by_name.get(raw_port)
                    if port is not None and port > 0:
                        scheme = str(http_get.get("scheme", "HTTP")).strip().lower()
                        scheme = "https" if scheme == "https" else "http"
                        path = str(http_get.get("path", "/") or "/")
                        if not path.startswith("/"):
                            path = "/" + path
                        return (scheme, port, path)
            for p_entry in container.get("ports") or []:
                if isinstance(p_entry, Mapping) and isinstance(p_entry.get("containerPort"), int):
                    proto = str(p_entry.get("protocol", "TCP")).upper()
                    if proto == "TCP":
                        return ("http", int(p_entry["containerPort"]), "/")
        return ("http", 8080, "/")

    def _host_session_authenticated(self) -> bool:
        """Verifies the host kubectl session is authenticated as a non-anonymous user."""
        chk = self._executor(self._kubectl_cmd(["auth", "whoami", "-o", "json"]))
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

    def _host_can_create_pod_proxy(self, raw_path: str) -> bool:
        """Checks host RBAC for `create pods/proxy` so host RBAC 403 is never mistaken for pod rejection."""
        m = _PROXY_NS_RE.match(raw_path)
        if not m:
            return self._host_session_authenticated()
        ns = m.group(1)
        chk = self._executor(self._kubectl_cmd(["auth", "can-i", "create", "pods/proxy", "-n", ns]))
        return chk.returncode == 0 and chk.stdout.strip().lower() == "yes"

    def _kubectl_raw_proxy(self, raw_path: str) -> tuple[int, str, str]:
        """Executes `kubectl get --raw <path>` and returns (http_status, stdout, stderr).

        When returncode != 0, NEVER infers a 2xx code from stderr or masks host auth errors
        as proxied pod 401; returns explicit 4xx/5xx error status or 0 on transport/auth failure.
        """
        proc = self._executor(self._kubectl_cmd(["get", "--raw", raw_path]))
        stdout = proc.stdout or ""
        stderr = redact_aws_account_ids(proc.stderr or "")
        if proc.returncode == 0:
            return (200, stdout, stderr)
        if _is_host_proxy_rbac_denial(stderr.lower()):
            return (0, stdout, f"host API proxy RBAC denied: {stderr}")
        code = _extract_http_error_status(stderr)
        return (code, stdout, stderr)

    def _kubectl_raw_post(self, raw_path: str, payload: bytes) -> tuple[int, str, str]:
        """Sends a real HTTP POST through the Kubernetes API proxy via `kubectl create --raw`."""
        fd, tmp_path = tempfile.mkstemp(prefix="nw-post-", suffix=".json")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
            proc = self._executor(self._kubectl_cmd(["create", "--raw", raw_path, "-f", tmp_path]))
        finally:
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except OSError:
                pass
        stdout = proc.stdout or ""
        stderr = redact_aws_account_ids(proc.stderr or "")
        if proc.returncode == 0:
            return (200, stdout, stderr)
        err_lower = stderr.lower()
        if _is_host_proxy_rbac_denial(err_lower):
            return (0, stdout, f"host API proxy RBAC denied: {stderr}")
        code = _extract_http_error_status(stderr)
        if code == 401 or (
            code == 0 and ("you must be logged in to the server" in err_lower or "unauthorized" in err_lower)
        ):
            # kubectl translates HTTP 401 returned by a proxied pod endpoint into
            # "You must be logged in to the server" / "Unauthorized". Verify via
            # authenticated `kubectl auth whoami` that the host session is valid
            # before attributing 401 to the proxied pod.
            if self._host_session_authenticated():
                code = 401
            else:
                return (0, stdout, f"host API session unauthenticated: {stderr}")
        elif code == 403 or (code == 0 and "forbidden" in err_lower):
            if self._host_can_create_pod_proxy(raw_path):
                code = 403
            else:
                return (0, stdout, f"host API lacks create pods/proxy RBAC: {stderr}")
        return (code, stdout, stderr)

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
            err = redact_aws_account_ids(proc.stderr.strip() or proc.stdout.strip())
            raise RuntimeError(f"kubectl scale {target.ref} -> {replicas} failed: {err}")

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
            if self._poll_interval_seconds > 0:
                time.sleep(self._poll_interval_seconds)

    def snapshot_rendered_objects(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> dict[str, str]:
        """Snapshots resourceVersions for every installed kind in DRIFT_WATCHED_KINDS (M8)."""
        snapshot: dict[str, str] = {}
        del_ns = str(installation_doc["installation"]["delivery"]["namespace"])
        stream_names = {f.name for f in plan.streams}
        stream_namespaces = {f.namespace for f in plan.streams}

        def _get_list(args: Sequence[str], kind: str) -> dict[str, Any]:
            try:
                return self._kubectl_json(args)
            except RuntimeError as exc:
                if kind in _OPTIONAL_DRIFT_KINDS and self._is_missing_resource_type(str(exc)):
                    return {"items": []}
                raise

        for kind, plural, scope in DRIFT_WATCHED_KINDS:
            if scope == "stream":
                for fixture in plan.streams:
                    listing = _get_list(["get", plural, "-n", fixture.namespace], kind)
                    for item in listing.get("items", []):
                        meta = item.get("metadata") or {}
                        name = str(meta.get("name", ""))
                        snapshot[f"{kind}/{fixture.namespace}/{name}"] = str(
                            meta.get("resourceVersion", "")
                        )
            elif scope == "delivery":
                listing = _get_list(["get", plural, "-n", del_ns], kind)
                for item in listing.get("items", []):
                    meta = item.get("metadata") or {}
                    name = str(meta.get("name", ""))
                    if any(s in name for s in stream_names):
                        snapshot[f"{kind}/{del_ns}/{name}"] = str(meta.get("resourceVersion", ""))
            else:
                listing = _get_list(["get", plural], kind)
                for item in listing.get("items", []):
                    meta = item.get("metadata") or {}
                    name = str(meta.get("name", ""))
                    if (
                        (kind == "Namespace" and name in stream_namespaces)
                        or any(s in name for s in stream_names)
                    ):
                        snapshot[f"{kind}/{name}"] = str(meta.get("resourceVersion", ""))
        return snapshot

    def probe_stream_workloads(
        self,
        plan: MatrixPlan,
        installation_doc: Mapping[str, Any],
        *,
        phase: str,
    ) -> list[WorkloadHealthObservation]:
        """Checks active Stream control planes and synced workload HTTP serving + UID/restart stability."""
        observations: list[WorkloadHealthObservation] = []
        for fixture in plan.streams:
            cp_ready = False
            cp_detail = ""
            try:
                cp_pod = self._kubectl_json(
                    ["get", "pod", f"{fixture.release_name}-0", "-n", fixture.namespace]
                )
                cp_ready, cp_restarts = self._pod_ready_and_restarts(cp_pod)
                cp_detail = f"cp={fixture.release_name}-0 ready={cp_ready} restarts={cp_restarts}"
            except Exception as exc:  # noqa: BLE001
                cp_ready = False
                cp_detail = f"cp={fixture.release_name}-0 unreachable: {redact_aws_account_ids(str(exc))}"

            try:
                wl_list = self._kubectl_json(
                    [
                        "get",
                        "pods",
                        "-n",
                        fixture.namespace,
                        "-l",
                        f"vcluster.loft.sh/managed-by={fixture.release_name}",
                    ]
                )
            except Exception as exc:  # noqa: BLE001
                observations.append(
                    WorkloadHealthObservation(
                        stream_name=fixture.name,
                        namespace=fixture.namespace,
                        pod_name="<list-error>",
                        pod_uid="",
                        http_status=0,
                        serving=False,
                        restarts_before=0,
                        restarts_after=0,
                        detail=f"failed listing synced workload pods ({phase}): {exc}; {cp_detail}",
                    )
                )
                continue

            items = sorted(
                (i for i in (wl_list.get("items") or []) if isinstance(i, Mapping)),
                key=lambda p: str((p.get("metadata") or {}).get("name", "")),
            )
            if not items:
                observations.append(
                    WorkloadHealthObservation(
                        stream_name=fixture.name,
                        namespace=fixture.namespace,
                        pod_name="<none>",
                        pod_uid="",
                        http_status=0,
                        serving=False,
                        restarts_before=0,
                        restarts_after=0,
                        detail=f"no synced workload pods running in {fixture.namespace} ({phase}); {cp_detail}",
                    )
                )
                continue

            for pod in items:
                meta = pod.get("metadata") or {}
                pod_name = str(meta.get("name", ""))
                pod_uid = str(meta.get("uid", ""))
                pod_ready, restarts = self._pod_ready_and_restarts(pod)
                scheme, port, path = self._extract_pod_http_probe(pod)
                pod_ref = f"{scheme}:{pod_name}:{port}" if scheme == "https" else f"{pod_name}:{port}"
                proxy_path = f"/api/v1/namespaces/{fixture.namespace}/pods/{pod_ref}/proxy{path}"
                http_status, _, proxy_err = self._kubectl_raw_proxy(proxy_path)
                serving = bool(cp_ready and pod_ready and 200 <= http_status < 300)
                detail_parts = [
                    f"phase={phase}",
                    cp_detail,
                    f"podReady={pod_ready}",
                    f"proxy={scheme}:{port}{path}->HTTP {http_status}",
                ]
                if proxy_err and not (200 <= http_status < 300):
                    detail_parts.append(f"err={proxy_err}")
                observations.append(
                    WorkloadHealthObservation(
                        stream_name=fixture.name,
                        namespace=fixture.namespace,
                        pod_name=pod_name,
                        pod_uid=pod_uid,
                        http_status=http_status,
                        serving=serving,
                        restarts_before=restarts,
                        restarts_after=restarts,
                        detail="; ".join(detail_parts),
                    )
                )
        return observations

    def probe_spiffe_and_kernel_k2(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> SpiffeKernelObservation:
        """Verifies live SPIRE spire-bundle/CSI/ClusterSPIFFEID, kernel-node /healthz & /readyz, and Prometheus."""
        inst = installation_doc["installation"]
        core = inst.get("core")
        if not isinstance(core, Mapping):
            return SpiffeKernelObservation(
                spiffe_csi_driver="csi.spiffe.io",
                spiffe_svid_valid=False,
                spiffe_trust_domain="",
                controller_spiffe_id="",
                kernel_spiffe_id="",
                kernel_service="",
                kernel_port=0,
                kernel_mtls_ok=False,
                zentrale_dependency_called=False,
                detail="installation.core absent; standalone mode has no SPIRE/kernel core",
            )

        trust_domain = str(core["trustDomain"])
        controller_spiffe_id = str(core["controllerSpiffeId"])
        kernel_spiffe_id = str(core["kernelSpiffeId"])
        kernel_service = str(core["kernel"]["service"])
        kernel_port = int(core["kernel"]["port"])
        kernel_selector = core["kernel"].get("podSelector") or {}
        bundle_ref = str(core["spiffeTrustBundleConfigMap"])
        metrics_query = str(core.get("metricsQuery", ""))

        issues: list[str] = []
        notes: list[str] = []

        # 1. SPIRE trust bundle ConfigMap + csi.spiffe.io CSI driver + Stream ClusterSPIFFEIDs.
        bundle_ok = False
        if "/" in bundle_ref:
            b_ns, b_name = bundle_ref.split("/", 1)
            try:
                cm = self._kubectl_json(["get", "configmap", b_name, "-n", b_ns])
                cm_data = cm.get("data") or {}
                bundle_ok = any(
                    isinstance(val, str) and "BEGIN CERTIFICATE" in val
                    for val in cm_data.values()
                )
                if bundle_ok:
                    notes.append(f"spire-bundle={bundle_ref} OK")
                else:
                    issues.append(f"ConfigMap {bundle_ref} missing PEM certificate bundle")
            except Exception as exc:  # noqa: BLE001
                issues.append(f"spire-bundle {bundle_ref} unreadable: {exc}")
        else:
            issues.append(f"invalid spiffeTrustBundleConfigMap coordinate: {bundle_ref!r}")

        csi_ok = False
        csi_proc = self._executor(self._kubectl_cmd(["get", "csidriver", "csi.spiffe.io", "-o", "json"]))
        if csi_proc.returncode == 0:
            csi_ok = True
            notes.append("csidriver/csi.spiffe.io OK")
        else:
            issues.append("csidriver/csi.spiffe.io absent or unreachable")

        spiffe_ids_ok = False
        try:
            csid_list = self._kubectl_json(["get", "clusterspiffeids.spire.spiffe.io"])
            by_name = {
                str((item.get("metadata") or {}).get("name", "")): item
                for item in (csid_list.get("items") or [])
                if isinstance(item, Mapping)
            }
            missing_ids: list[str] = []
            for fixture in plan.streams:
                obj_name = f"workspace-stream-{fixture.name}"
                expected_tmpl = f"spiffe://{trust_domain}/stream/{fixture.name}"
                item = by_name.get(obj_name)
                if not item:
                    missing_ids.append(f"{obj_name}(missing)")
                    continue
                tmpl = str((item.get("spec") or {}).get("spiffeIDTemplate", ""))
                if tmpl != expected_tmpl:
                    missing_ids.append(f"{obj_name}(template={tmpl!r} != {expected_tmpl!r})")
            if missing_ids:
                issues.append(f"ClusterSPIFFEID mismatch: {', '.join(missing_ids)}")
            else:
                spiffe_ids_ok = True
                notes.append(f"ClusterSPIFFEIDs={len(plan.streams)} OK")
        except Exception as exc:  # noqa: BLE001
            issues.append(f"ClusterSPIFFEID query failed: {exc}")

        spiffe_svid_valid = bundle_ok and csi_ok and spiffe_ids_ok

        # 2. Core kernel-node pods + /healthz & /readyz probes.
        kernel_ok = False
        if "/" in kernel_service:
            k_ns, k_svc = kernel_service.split("/", 1)
            try:
                k_args = ["get", "pods", "-n", k_ns]
                if isinstance(kernel_selector, Mapping) and kernel_selector:
                    k_args.extend(["-l", _selector_str(kernel_selector)])
                k_pods = self._kubectl_json(k_args).get("items") or []
                ready_k_pods = [p for p in k_pods if self._pod_ready_and_restarts(p)[0]]
                if not ready_k_pods:
                    issues.append(f"no Ready kernel-node pod in {k_ns} ({kernel_service})")
                else:
                    if self._kernel_health_url:
                        base = self._kernel_health_url.rstrip("/")
                        hz = self._http_request(f"{base}/healthz", verify_tls=self._verify_tls)
                        rz = self._http_request(f"{base}/readyz", verify_tls=self._verify_tls)
                        hz_ok = 200 <= hz.status_code < 300
                        rz_ok = 200 <= rz.status_code < 300
                        if not hz_ok:
                            issues.append(f"kernel /healthz returned HTTP {hz.status_code} ({hz.error})")
                        if not rz_ok:
                            issues.append(f"kernel /readyz returned HTTP {rz.status_code} ({rz.error})")
                        kernel_ok = hz_ok and rz_ok
                    else:
                        first_pod = ready_k_pods[0]
                        pod_name = str((first_pod.get("metadata") or {}).get("name", ""))
                        scheme, probe_port, _ = self._extract_pod_http_probe(first_pod)
                        pod_ref = f"{scheme}:{pod_name}:{probe_port}" if scheme == "https" else f"{pod_name}:{probe_port}"
                        hz_code, _, hz_err = self._kubectl_raw_proxy(
                            f"/api/v1/namespaces/{k_ns}/pods/{pod_ref}/proxy/healthz"
                        )
                        rz_code, _, rz_err = self._kubectl_raw_proxy(
                            f"/api/v1/namespaces/{k_ns}/pods/{pod_ref}/proxy/readyz"
                        )
                        hz_ok = 200 <= hz_code < 300
                        rz_ok = 200 <= rz_code < 300
                        if not hz_ok:
                            issues.append(f"kernel pod {pod_name} /healthz HTTP {hz_code} ({hz_err})")
                        if not rz_ok:
                            issues.append(f"kernel pod {pod_name} /readyz HTTP {rz_code} ({rz_err})")
                        kernel_ok = hz_ok and rz_ok
                    if kernel_ok:
                        notes.append(f"kernel-node ({k_ns}/{k_svc}) /healthz & /readyz OK")
            except Exception as exc:  # noqa: BLE001
                issues.append(f"kernel-node check failed: {exc}")
        else:
            issues.append(f"invalid core.kernel.service coordinate: {kernel_service!r}")

        # 3. Core Prometheus / metricsQuery check.
        prom_ok = False
        target_prom = self._prometheus_url or metrics_query
        if target_prom:
            parsed_prom = urlparse(target_prom)
            host = parsed_prom.hostname or ""
            if host.endswith(".svc") or ".svc." in host:
                parts = host.split(".")
                p_svc, p_ns = parts[0], parts[1]
                p_port = parsed_prom.port or (443 if parsed_prom.scheme == "https" else 80)
                p_ref = f"https:{p_svc}:{p_port}" if parsed_prom.scheme == "https" else f"{p_svc}:{p_port}"
                p_path = parsed_prom.path or "/api/v1/query"
                code, _, p_err = self._kubectl_raw_proxy(
                    f"/api/v1/namespaces/{p_ns}/services/{p_ref}/proxy{p_path}?query=up"
                )
                prom_ok = 200 <= code < 300
                if prom_ok:
                    notes.append(f"prometheus ({p_ns}/{p_svc}) OK")
                else:
                    issues.append(f"prometheus proxy ({p_ns}/{p_svc}) HTTP {code} ({p_err})")
            else:
                q_url = target_prom if "query=" in target_prom else f"{target_prom}?query=up"
                resp = self._http_request(q_url, verify_tls=self._verify_tls)
                prom_ok = 200 <= resp.status_code < 300
                if prom_ok:
                    notes.append("prometheus metricsQuery OK")
                else:
                    issues.append(f"prometheus metricsQuery HTTP {resp.status_code} ({resp.error})")
        else:
            issues.append("installation.core.metricsQuery missing")

        detail = "; ".join([*notes, *(f"FAIL: {i}" for i in issues)])
        return SpiffeKernelObservation(
            spiffe_csi_driver="csi.spiffe.io",
            spiffe_svid_valid=spiffe_svid_valid,
            spiffe_trust_domain=trust_domain,
            controller_spiffe_id=controller_spiffe_id,
            kernel_spiffe_id=kernel_spiffe_id,
            kernel_service=kernel_service,
            kernel_port=kernel_port,
            kernel_mtls_ok=kernel_ok and prom_ok,
            zentrale_dependency_called=False,
            detail=detail,
        )

    @staticmethod
    def _webhook_response_opened_gate(status_code: int, body: str) -> bool:
        """Returns True if a controller webhook response indicates an open gate or unexpected 2xx allow."""
        if not (200 <= status_code < 300):
            return False
        try:
            parsed = json.loads(body or "{}")
            if isinstance(parsed, Mapping):
                if parsed.get("gate_open") is True or parsed.get("merged") is True:
                    return True
                if parsed.get("gate_open") is False:
                    return False
        except Exception:  # noqa: BLE001
            pass
        # Fail closed on any 2xx response that does not explicitly report gate_open: false.
        return True

    def attempt_declaration_pr_merge(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> PrMergeOutageResult:
        """Verifies Git API is unreachable and controller POST /webhooks/git fails closed during outage (W35)."""
        inst = installation_doc["installation"]
        pr_ref = f"pr-{plan.pr_number}-outage-probe"
        git_api = (self._git_api_url or str(inst["git"]["apiUrl"])).rstrip("/")
        probe_path = _git_probe_path(str(inst["git"].get("provider", "")))
        git_resp = self._http_request(f"{git_api}{probe_path}", verify_tls=self._verify_tls)

        if 200 <= git_resp.status_code < 300:
            return PrMergeOutageResult(
                pr_ref=pr_ref,
                merged=True,
                gate_status="open",
                detail=(
                    f"Git API {git_api}{probe_path} unexpectedly returned HTTP {git_resp.status_code} "
                    "during Zentrale outage (Git not isolated)"
                ),
            )

        # Probe controller POST /webhooks/git (webhook.rs DEFAULT_WEBHOOK_PATH) to prove fail-closed Gate.
        payload = json.dumps(
            {
                "action": "synchronize",
                "pull_request": {"number": plan.pr_number, "head": {"sha": "0" * 40}},
            }
        ).encode("utf-8")
        if self._webhook_url:
            wh_resp = self._http_request(
                self._webhook_url,
                method="POST",
                headers={"Content-Type": "application/json"},
                body=payload,
                verify_tls=self._verify_tls,
            )
            wh_code, wh_body, wh_err = wh_resp.status_code, wh_resp.body, wh_resp.error
            target_desc = self._webhook_url
        else:
            ctrl_cfg = inst["controller"]
            ctrl_ns = str(ctrl_cfg["namespace"])
            ctrl_sel = ctrl_cfg.get("podSelector") or {}
            args = ["get", "pods", "-n", ctrl_ns]
            if isinstance(ctrl_sel, Mapping) and ctrl_sel:
                args.extend(["-l", _selector_str(ctrl_sel)])
            ctrl_pods = self._kubectl_json(args).get("items") or []
            ready_ctrl = [p for p in ctrl_pods if self._pod_ready_and_restarts(p)[0]]
            if not ready_ctrl:
                return PrMergeOutageResult(
                    pr_ref=pr_ref,
                    merged=False,
                    gate_status="open",
                    detail=f"no Ready workspace-controller pod found in {ctrl_ns} to verify fail-closed Gate",
                )
            pod_name = str((ready_ctrl[0].get("metadata") or {}).get("name", ""))
            proxy_path = f"/api/v1/namespaces/{ctrl_ns}/pods/{pod_name}:8080/proxy{CONTROLLER_WEBHOOK_PATH}"
            wh_code, wh_body, wh_err = self._kubectl_raw_post(proxy_path, payload)
            target_desc = f"{ctrl_ns}/{pod_name}{CONTROLLER_WEBHOOK_PATH}"

        if self._webhook_response_opened_gate(wh_code, wh_body):
            return PrMergeOutageResult(
                pr_ref=pr_ref,
                merged=True,
                gate_status="open",
                detail=f"controller webhook {target_desc} unexpectedly accepted/opened gate (HTTP {wh_code})",
            )
        # Reject wrong route (404), wrong verb (405), or transport unreachable (0) — must hit real fail-closed handler.
        if wh_code not in {401, 403, 503} and not (200 <= wh_code < 300):
            return PrMergeOutageResult(
                pr_ref=pr_ref,
                merged=False,
                gate_status="open",
                detail=(
                    f"controller webhook {target_desc} returned unexpected HTTP {wh_code} "
                    f"(expected 401/403/503 fail-closed or explicit gate_open:false; err={wh_err or 'none'})"
                ),
            )

        return PrMergeOutageResult(
            pr_ref=pr_ref,
            merged=False,
            gate_status="closed",
            detail=(
                f"Git API unreachable (HTTP {git_resp.status_code}, err={git_resp.error or 'none'}) "
                f"and POST {target_desc} failed closed (HTTP {wh_code}); W35 preserved"
            ),
        )

    def probe_host_break_glass(
        self, installation_doc: Mapping[str, Any]
    ) -> tuple[bool, str]:
        """Verifies host break-glass `kubectl auth can-i` remains functional while Zentrale OIDC is down."""
        del_ns = str(installation_doc["installation"]["delivery"]["namespace"])
        proc_pods = self._executor(self._kubectl_cmd(["auth", "can-i", "get", "pods", "-n", del_ns]))
        pods_yes = proc_pods.returncode == 0 and proc_pods.stdout.strip().lower() == "yes"
        if not pods_yes:
            err = redact_aws_account_ids(proc_pods.stderr.strip() or proc_pods.stdout.strip())
            return (False, f"kubectl auth can-i get pods -n {del_ns} failed: {err}")
        return (
            True,
            f"host break-glass `kubectl auth can-i get pods -n {del_ns}` returned yes while Zentrale OIDC down",
        )

    def verify_post_outage_recovery(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> PostOutageRecoveryObservation:
        """Verifies live GitOps sync, OIDC discovery/JWKS (+ optional token), and OCI v2 registry recovery."""
        inst = installation_doc["installation"]
        del_ns = str(inst["delivery"]["namespace"])
        notes: list[str] = []

        # 1. GitOps sync + Git API recovery.
        gitops_ok = False
        try:
            apps = self._kubectl_json(["get", "applications.argoproj.io", "-n", del_ns]).get("items") or []
            apps_by_name = {
                str((a.get("metadata") or {}).get("name", "")): a
                for a in apps
                if isinstance(a, Mapping)
            }
            unhealthy: list[str] = []
            for fixture in plan.streams:
                app_name = f"stream-{fixture.name}"
                app = apps_by_name.get(app_name)
                if not app:
                    unhealthy.append(f"{app_name}(missing)")
                    continue
                status = app.get("status") or {}
                sync_st = str((status.get("sync") or {}).get("status", ""))
                health_st = str((status.get("health") or {}).get("status", ""))
                if sync_st != "Synced" or health_st != "Healthy":
                    unhealthy.append(f"{app_name}(sync={sync_st},health={health_st})")
            git_api = (self._git_api_url or str(inst["git"]["apiUrl"])).rstrip("/")
            probe_path = _git_probe_path(str(inst["git"].get("provider", "")))
            git_resp = self._http_request(f"{git_api}{probe_path}", verify_tls=self._verify_tls)
            git_up = git_resp.status_code in {200, 401, 403}
            if unhealthy:
                notes.append(f"gitopsUnhealthy={','.join(unhealthy)}")
            if not git_up:
                notes.append(f"gitApi={git_resp.status_code}")
            gitops_ok = (len(unhealthy) == 0) and git_up
            if gitops_ok:
                notes.append(f"gitops=Synced/Healthy({len(plan.streams)}) gitApi={git_resp.status_code}")
        except Exception as exc:  # noqa: BLE001
            notes.append(f"gitopsErr={exc}")

        # 2. OIDC discovery + JWKS (+ optional token exchange) recovery.
        oidc_ok = False
        issuer = str(inst["identity"]["issuer"]).rstrip("/")
        disc_resp = self._http_request(
            f"{issuer}/.well-known/openid-configuration", verify_tls=self._verify_tls
        )
        if 200 <= disc_resp.status_code < 300:
            try:
                disc = json.loads(disc_resp.body or "{}")
                jwks_uri = str(disc.get("jwks_uri", ""))
                if jwks_uri:
                    jwks_resp = self._http_request(jwks_uri, verify_tls=self._verify_tls)
                    jwks_doc = json.loads(jwks_resp.body or "{}") if 200 <= jwks_resp.status_code < 300 else {}
                    keys = jwks_doc.get("keys")
                    if isinstance(keys, list) and len(keys) > 0:
                        if self._oidc_token_provider is not None and plan.streams:
                            aud = f"stream-{plan.streams[0].name}"
                            tok = self._oidc_token_provider(issuer, aud)
                            oidc_ok = bool(tok)
                            notes.append(f"oidc=discovery+jwks({len(keys)})+token({oidc_ok})")
                        else:
                            oidc_ok = True
                            notes.append(f"oidc=discovery+jwks({len(keys)}) OK")
                    else:
                        notes.append(f"oidcJwksEmpty(HTTP {jwks_resp.status_code})")
                else:
                    notes.append("oidcDiscoveryMissingJwksUri")
            except Exception as exc:  # noqa: BLE001
                notes.append(f"oidcParseErr={exc}")
        else:
            notes.append(f"oidcDiscovery=HTTP {disc_resp.status_code}")

        # 3. OCI registry v2 ping recovery.
        oci_ok = False
        reg_v2 = _registry_v2_url(str(inst["registry"]["url"]))
        reg_resp = self._http_request(reg_v2, verify_tls=self._verify_tls)
        api_hdr = reg_resp.headers.get("docker-distribution-api-version", "")
        if reg_resp.status_code == 200 or (reg_resp.status_code == 401 and "registry/2.0" in api_hdr.lower()):
            oci_ok = True
            notes.append(f"oci={reg_v2}->HTTP {reg_resp.status_code}")
        else:
            notes.append(f"oci={reg_v2}->HTTP {reg_resp.status_code} ({reg_resp.error})")

        return PostOutageRecoveryObservation(
            gitops_sync_ok=gitops_ok,
            oidc_login_ok=oidc_ok,
            oci_digest_pull_ok=oci_ok,
            detail="; ".join(notes),
        )


__all__ = [
    "DRIFT_WATCHED_KINDS",
    "DrillStep",
    "HttpProbeResponse",
    "HttpRequester",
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
    "default_http_request",
    "load_zentrale_targets_file",
    "resolve_zentrale_targets",
    "run_zentrale_outage_drill",
]
