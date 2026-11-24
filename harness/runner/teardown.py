# Feature: WS2a
"""Lifecycle teardown orchestrator and strict post-teardown leak verifier (SPEC.md §§4.6, 13)."""

from __future__ import annotations

import copy
from dataclasses import dataclass
import json
import re
import time
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence

from harness.matrix.generator import MatrixPlan, validate_pr_number
from harness.runner.lease import KubectlRunner, SubprocessResult, _default_kubectl_runner

DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Objects pruned by delivery and the controller once Streams reach lifecycle=detached (SPEC.md §4.6).
# VolumeSnapshotContent stays bound until Stage 4 deletes VolumeSnapshots, so it is verified in Stage 5.
DETACHED_PRUNE_KINDS: tuple[tuple[str, str], ...] = (
    ("NodePool", "cluster"),
    ("NodeClaim", "cluster"),
    ("FlowSchema", "cluster"),
    ("ClusterRole", "cluster"),
    ("ClusterRoleBinding", "cluster"),
    ("ClusterSPIFFEID", "cluster"),
    ("TLSRoute", "namespaced"),
    ("Application", "namespaced"),
    ("AppProject", "namespaced"),
    ("Secret", "namespaced"),
)

# Full resource inventory scanned after deletion (SPEC.md §§4.6, 13; W36).
POST_TEARDOWN_SCAN_KINDS: tuple[tuple[str, str], ...] = (
    ("Namespace", "cluster"),
    ("PersistentVolumeClaim", "namespaced"),
    ("PersistentVolume", "cluster"),
    ("VolumeSnapshot", "namespaced"),
    ("VolumeSnapshotContent", "cluster"),
    ("NodePool", "cluster"),
    ("NodeClaim", "cluster"),
    ("FlowSchema", "cluster"),
    ("ClusterRole", "cluster"),
    ("ClusterRoleBinding", "cluster"),
    ("ClusterSPIFFEID", "cluster"),
    ("TLSRoute", "namespaced"),
    ("Application", "namespaced"),
    ("AppProject", "namespaced"),
    ("Secret", "namespaced"),
    ("ConfigMap", "namespaced"),
    ("Service", "namespaced"),
    ("RoleBinding", "namespaced"),
    ("CiliumNetworkPolicy", "namespaced"),
)

# Resource plural/API names and optional-CRD flag used by KubectlTeardownBackend.
KUBECTL_RESOURCE_MAP: dict[str, tuple[str, bool]] = {
    "Namespace": ("namespaces", False),
    "PersistentVolumeClaim": ("persistentvolumeclaims", False),
    "PersistentVolume": ("persistentvolumes", False),
    "VolumeSnapshot": ("volumesnapshots.snapshot.storage.k8s.io", True),
    "VolumeSnapshotContent": ("volumesnapshotcontents.snapshot.storage.k8s.io", True),
    "NodePool": ("nodepools.karpenter.sh", True),
    "NodeClaim": ("nodeclaims.karpenter.sh", True),
    "FlowSchema": ("flowschemas.flowcontrol.apiserver.k8s.io", False),
    "ClusterRole": ("clusterroles.rbac.authorization.k8s.io", False),
    "ClusterRoleBinding": ("clusterrolebindings.rbac.authorization.k8s.io", False),
    "ClusterSPIFFEID": ("clusterspiffeids.spire.spiffe.io", True),
    "TLSRoute": ("tlsroutes.gateway.networking.k8s.io", True),
    "Application": ("applications.argoproj.io", True),
    "AppProject": ("appprojects.argoproj.io", True),
    "Secret": ("secrets", False),
    "ConfigMap": ("configmaps", False),
    "Service": ("services", False),
    "RoleBinding": ("rolebindings.rbac.authorization.k8s.io", False),
    "CiliumNetworkPolicy": ("ciliumnetworkpolicies.cilium.io", True),
}

# Namespaced kinds matched strictly by PR namespace or PR labels (never broad name substring).
LABEL_OR_NS_ONLY_KINDS: frozenset[str] = frozenset(
    {"ConfigMap", "Service", "RoleBinding", "CiliumNetworkPolicy"}
)


@dataclass(frozen=True)
class ClusterResource:
    """Normalized Kubernetes object metadata used for prune and leak audits (never holds Secret data)."""

    kind: str
    name: str
    namespace: str | None = None
    scope: str = "namespaced"  # "cluster" | "namespaced"
    labels: Mapping[str, str] = ()  # type: ignore[assignment]
    claim_ref_namespace: str | None = None
    claim_ref_name: str | None = None
    hostnames: tuple[str, ...] = ()
    reclaim_policy: str | None = None
    volume_handle: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "labels", dict(self.labels) if self.labels else {})
        object.__setattr__(self, "hostnames", tuple(self.hostnames))

    @property
    def ref(self) -> str:
        if self.namespace:
            return f"{self.kind}/{self.namespace}/{self.name}"
        return f"{self.kind}/{self.name}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "namespace": self.namespace,
            "scope": self.scope,
            "labels": dict(self.labels),
            "claimRefNamespace": self.claim_ref_namespace,
            "claimRefName": self.claim_ref_name,
            "hostnames": list(self.hostnames),
            "reclaimPolicy": self.reclaim_policy,
            "volumeHandle": self.volume_handle,
        }

    @classmethod
    def from_k8s_dict(cls, raw: Mapping[str, Any], default_kind: str, scope: str) -> ClusterResource:
        kind = str(raw.get("kind") or default_kind)
        meta = raw.get("metadata") if isinstance(raw.get("metadata"), Mapping) else {}
        spec = raw.get("spec") if isinstance(raw.get("spec"), Mapping) else {}
        name = str(meta.get("name", ""))
        namespace = str(meta["namespace"]) if isinstance(meta.get("namespace"), str) else None
        labels_raw = meta.get("labels") if isinstance(meta.get("labels"), Mapping) else {}
        labels = {str(k): str(v) for k, v in labels_raw.items()}

        claim_ref_ns: str | None = None
        claim_ref_name: str | None = None
        claim_ref = spec.get("claimRef") if isinstance(spec.get("claimRef"), Mapping) else None
        if claim_ref is not None:
            if isinstance(claim_ref.get("namespace"), str):
                claim_ref_ns = claim_ref["namespace"]
            if isinstance(claim_ref.get("name"), str):
                claim_ref_name = claim_ref["name"]
        snap_ref = (
            spec.get("volumeSnapshotRef")
            if isinstance(spec.get("volumeSnapshotRef"), Mapping)
            else None
        )
        if snap_ref is not None and claim_ref_ns is None:
            if isinstance(snap_ref.get("namespace"), str):
                claim_ref_ns = snap_ref["namespace"]
            if isinstance(snap_ref.get("name"), str):
                claim_ref_name = snap_ref["name"]

        raw_hosts = spec.get("hostnames") if isinstance(spec.get("hostnames"), list) else []
        hostnames = tuple(str(h) for h in raw_hosts if isinstance(h, str))
        reclaim_policy = (
            str(spec["persistentVolumeReclaimPolicy"])
            if isinstance(spec.get("persistentVolumeReclaimPolicy"), str)
            else None
        )
        csi = spec.get("csi") if isinstance(spec.get("csi"), Mapping) else None
        volume_handle = (
            str(csi["volumeHandle"])
            if csi is not None and isinstance(csi.get("volumeHandle"), str)
            else None
        )
        return cls(
            kind=kind,
            name=name,
            namespace=namespace if scope == "namespaced" else None,
            scope=scope,
            labels=labels,
            claim_ref_namespace=claim_ref_ns,
            claim_ref_name=claim_ref_name,
            hostnames=hostnames,
            reclaim_policy=reclaim_policy,
            volume_handle=volume_handle,
        )


@dataclass(frozen=True)
class LeakedObject:
    """Single resource detected as leaked or unpruned during teardown verification."""

    kind: str
    name: str
    namespace: str | None
    scope: str
    reason: str

    @property
    def ref(self) -> str:
        if self.namespace:
            return f"{self.kind}/{self.namespace}/{self.name}"
        return f"{self.kind}/{self.name}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "namespace": self.namespace,
            "scope": self.scope,
            "ref": self.ref,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class TeardownAuditResult:
    """Structured teardown and post-teardown leak scan result."""

    ok: bool
    pr_number: int
    streams: tuple[str, ...]
    stages_completed: tuple[str, ...]
    leaked_objects: tuple[LeakedObject, ...]
    scan_errors: tuple[str, ...]
    elapsed_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "prNumber": self.pr_number,
            "streams": list(self.streams),
            "stagesCompleted": list(self.stages_completed),
            "leakedCount": len(self.leaked_objects),
            "leakedObjects": [obj.to_dict() for obj in self.leaked_objects],
            "scanErrors": list(self.scan_errors),
            "elapsedMs": self.elapsed_ms,
        }


class TeardownBackend(Protocol):
    """Pluggable backend for lifecycle transitions, deletion steps, and resource scanning."""

    def set_stream_lifecycle(self, stream_name: str, lifecycle: str) -> None: ...

    def is_stream_drained(self, stream_name: str) -> bool: ...

    def list_resources(
        self,
        kind: str,
        scope: str,
        *,
        delivery_namespace: str | None = None,
        label_prefix: str | None = None,
    ) -> list[ClusterResource]: ...

    def label_namespace(self, namespace: str, key: str, value: str) -> None: ...

    def delete_namespaced_resource(self, kind: str, namespace: str, name: str) -> None: ...

    def delete_namespace(self, namespace: str) -> None: ...

    def patch_pv_reclaim_policy(self, name: str, policy: str) -> None: ...

    def delete_persistent_volume(self, name: str, *, claim_ref_namespace: str | None = None) -> None: ...


def matches_pr_resource(
    resource: ClusterResource,
    pr_number: int,
    *,
    label_prefix: str,
    delivery_namespace: str | None = None,
    stream_names: Iterable[str] = (),
) -> str | None:
    """Read-only leak matcher returning a match reason if resource belongs to pr<pr_number>-*, else None."""
    validate_pr_number(pr_number)
    pr_token_re = re.compile(rf"(?:^|-)pr{pr_number}-[a-z0-9]")
    pr_ns_re = re.compile(rf"^stream-pr{pr_number}-[a-z0-9][a-z0-9-]*$")
    pr_vc_re = re.compile(rf"^vc-pr{pr_number}-[a-z0-9][a-z0-9-]*$")

    known_streams = set(stream_names)
    known_namespaces = {f"stream-{s}" for s in known_streams}

    stream_label = resource.labels.get(f"{label_prefix}/stream", "")
    managed_by = resource.labels.get("vcluster.loft.sh/managed-by", "")
    nodepool_label = resource.labels.get("karpenter.sh/nodepool", "")

    # Secret: check PR namespace, PR labels in ANY namespace (M6), and delivery cluster Secret name.
    if resource.kind == "Secret":
        if resource.namespace is not None and (
            resource.namespace in known_namespaces or pr_ns_re.fullmatch(resource.namespace)
        ):
            return f"Secret resides in PR Stream namespace {resource.namespace!r}"
        if stream_label and (stream_label in known_streams or pr_token_re.search(stream_label)):
            return f"Secret carries PR stream label {label_prefix}/stream={stream_label!r}"
        if managed_by and pr_vc_re.fullmatch(managed_by):
            return f"Secret carries PR syncer label {managed_by!r}"
        if delivery_namespace and resource.namespace == delivery_namespace:
            if re.match(rf"^workspace-cluster-pr{pr_number}-[a-z0-9]", resource.name):
                return f"delivery cluster registration Secret {resource.name!r} remains"
        return None

    if resource.kind == "Namespace":
        if resource.name in known_namespaces or pr_ns_re.fullmatch(resource.name):
            return f"PR Stream Namespace {resource.name!r} remains"

    if resource.namespace and (
        resource.namespace in known_namespaces or pr_ns_re.fullmatch(resource.namespace)
    ):
        return f"{resource.kind} resides in PR Stream namespace {resource.namespace!r}"

    if stream_label and (stream_label in known_streams or pr_token_re.search(stream_label)):
        return f"{resource.kind} carries PR stream label {label_prefix}/stream={stream_label!r}"

    if managed_by and pr_vc_re.fullmatch(managed_by):
        return f"{resource.kind} carries syncer marker {managed_by!r}"

    if nodepool_label and pr_token_re.search(nodepool_label):
        return f"{resource.kind} belongs to PR NodePool {nodepool_label!r}"

    # Avoid broad name-substring false positives on generic cluster ConfigMaps/Services/RoleBindings.
    if resource.kind in LABEL_OR_NS_ONLY_KINDS:
        return None

    if resource.claim_ref_namespace and (
        resource.claim_ref_namespace in known_namespaces
        or pr_ns_re.fullmatch(resource.claim_ref_namespace)
    ):
        return f"{resource.kind} references PR Stream namespace {resource.claim_ref_namespace!r}"

    if resource.claim_ref_name and pr_token_re.search(resource.claim_ref_name):
        return f"{resource.kind} references PR object {resource.claim_ref_name!r}"

    if any(h.startswith(f"pr{pr_number}-") for h in resource.hostnames):
        return f"{resource.kind} serves PR hostname {resource.hostnames!r}"

    if pr_token_re.search(resource.name):
        return f"{resource.kind} name {resource.name!r} matches PR {pr_number}"

    return None


def _scan_kinds(
    backend: TeardownBackend,
    kinds: Sequence[tuple[str, str]],
    pr_number: int,
    *,
    label_prefix: str,
    delivery_namespace: str | None,
    stream_names: Iterable[str],
) -> tuple[list[LeakedObject], list[str]]:
    leaks: list[LeakedObject] = []
    errors: list[str] = []
    seen_refs: set[str] = set()

    for kind, scope in kinds:
        try:
            resources = backend.list_resources(
                kind,
                scope,
                delivery_namespace=delivery_namespace,
                label_prefix=label_prefix,
            )
        except Exception as exc:  # noqa: BLE001
            errors.append(f"failed scanning {kind} ({scope}): {exc}")
            continue
        for res in resources:
            reason = matches_pr_resource(
                res,
                pr_number,
                label_prefix=label_prefix,
                delivery_namespace=delivery_namespace,
                stream_names=stream_names,
            )
            if reason is not None and res.ref not in seen_refs:
                seen_refs.add(res.ref)
                leaks.append(
                    LeakedObject(
                        kind=res.kind,
                        name=res.name,
                        namespace=res.namespace,
                        scope=res.scope,
                        reason=reason,
                    )
                )

    leaks.sort(key=lambda obj: (obj.scope, obj.kind, obj.namespace or "", obj.name))
    return leaks, errors


def verify_teardown(
    backend: TeardownBackend,
    pr_number: int,
    *,
    label_prefix: str,
    delivery_namespace: str | None = None,
    stream_names: Sequence[str] = (),
) -> TeardownAuditResult:
    """Runs the strict post-teardown leak scan across all cluster and namespaced resources."""
    validate_pr_number(pr_number)
    start_ns = time.monotonic_ns()
    leaks, scan_errors = _scan_kinds(
        backend,
        POST_TEARDOWN_SCAN_KINDS,
        pr_number,
        label_prefix=label_prefix,
        delivery_namespace=delivery_namespace,
        stream_names=stream_names,
    )
    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    return TeardownAuditResult(
        ok=(len(leaks) == 0 and len(scan_errors) == 0),
        pr_number=pr_number,
        streams=tuple(stream_names),
        stages_completed=("verify_post_teardown_leaks",),
        leaked_objects=tuple(leaks),
        scan_errors=tuple(scan_errors),
        elapsed_ms=elapsed_ms,
    )


def run_teardown(
    plan: MatrixPlan,
    installation_doc: Mapping[str, Any],
    backend: TeardownBackend,
    *,
    drain_timeout_seconds: float = 30.0,
    prune_timeout_seconds: float = 30.0,
    delete_timeout_seconds: float = 30.0,
    poll_interval_seconds: float = 0.05,
    sleep: Callable[[float], None] = time.sleep,
) -> TeardownAuditResult:
    """Drives PR matrix Streams through draining -> detached -> prune check -> deletion label -> exact-set delete -> leak scan."""
    start_ns = time.monotonic_ns()
    inst = installation_doc["installation"]
    label_prefix = str(inst["labelPrefix"])
    delivery_ns = str(inst["delivery"]["namespace"])
    stream_names = tuple(s.name for s in plan.streams)
    plan_namespaces = frozenset(s.namespace for s in plan.streams)
    stages: list[str] = []
    stage_errors: list[str] = []

    # Stage 1: transition kernel Streams through draining (awaiting quiesce/drain, W34), then detached.
    kernel_streams = [f.name for f in plan.streams if f.declaration["stream"]["usesKernel"]]
    try:
        for name in kernel_streams:
            backend.set_stream_lifecycle(name, "draining")

        if kernel_streams:
            drain_deadline = time.monotonic() + max(0.0, drain_timeout_seconds)
            while True:
                pending = [name for name in kernel_streams if not backend.is_stream_drained(name)]
                if not pending:
                    break
                if time.monotonic() >= drain_deadline:
                    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
                    return TeardownAuditResult(
                        ok=False,
                        pr_number=plan.pr_number,
                        streams=stream_names,
                        stages_completed=tuple(stages),
                        leaked_objects=(),
                        scan_errors=(
                            f"timed out awaiting kernel drain (W34) before detached for Streams: {pending}",
                        ),
                        elapsed_ms=elapsed_ms,
                    )
                sleep(poll_interval_seconds)

        for fixture in plan.streams:
            backend.set_stream_lifecycle(fixture.name, "detached")
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return TeardownAuditResult(
            ok=False,
            pr_number=plan.pr_number,
            streams=stream_names,
            stages_completed=tuple(stages),
            leaked_objects=(),
            scan_errors=(f"stage transition_detached failed: {exc}",),
            elapsed_ms=elapsed_ms,
        )
    stages.append("transition_detached")

    # Stage 2: wait for cluster-scoped and cross-namespace prune verification BEFORE deletion (W36).
    prune_deadline = time.monotonic() + max(0.0, prune_timeout_seconds)
    while True:
        remaining, scan_errors = _scan_kinds(
            backend,
            DETACHED_PRUNE_KINDS,
            plan.pr_number,
            label_prefix=label_prefix,
            delivery_namespace=delivery_ns,
            stream_names=stream_names,
        )
        # In-namespace Secrets inside stream-<name> remain until Stage 4; delivery cluster Secrets MUST prune.
        unpruned = [
            obj
            for obj in remaining
            if not (obj.kind == "Secret" and obj.namespace in plan_namespaces)
        ]
        if not unpruned and not scan_errors:
            break
        if time.monotonic() >= prune_deadline:
            elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
            return TeardownAuditResult(
                ok=False,
                pr_number=plan.pr_number,
                streams=stream_names,
                stages_completed=tuple(stages),
                leaked_objects=tuple(unpruned),
                scan_errors=tuple(scan_errors),
                elapsed_ms=elapsed_ms,
            )
        sleep(poll_interval_seconds)
    stages.append("verify_detached_prune")

    # Stage 3: apply <labelPrefix>/deletion-approved: "true" strictly on exact plan Namespaces (rule A6).
    deletion_label_key = f"{label_prefix}/deletion-approved"
    try:
        for fixture in plan.streams:
            backend.label_namespace(fixture.namespace, deletion_label_key, "true")
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return TeardownAuditResult(
            ok=False,
            pr_number=plan.pr_number,
            streams=stream_names,
            stages_completed=tuple(stages),
            leaked_objects=(),
            scan_errors=(f"stage apply_deletion_approval failed: {exc}",),
            elapsed_ms=elapsed_ms,
        )
    stages.append("apply_deletion_approval")

    # Stage 4: destructive deletes strictly scoped to exact plan_namespaces (never broad regex!).
    try:
        for kind in ("VolumeSnapshot", "PersistentVolumeClaim"):
            for res in backend.list_resources(
                kind, "namespaced", delivery_namespace=delivery_ns, label_prefix=label_prefix
            ):
                if res.namespace in plan_namespaces:
                    backend.delete_namespaced_resource(kind, res.namespace, res.name)

        for fixture in plan.streams:
            backend.delete_namespace(fixture.namespace)

        for pv in backend.list_resources(
            "PersistentVolume", "cluster", delivery_namespace=delivery_ns, label_prefix=label_prefix
        ):
            if pv.claim_ref_namespace in plan_namespaces:
                # Reclaim policy Retain would orphan underlying cloud disks; switch to Delete first (M5).
                if pv.reclaim_policy != "Delete":
                    backend.patch_pv_reclaim_policy(pv.name, "Delete")
                backend.delete_persistent_volume(pv.name, claim_ref_namespace=pv.claim_ref_namespace)
    except Exception as exc:  # noqa: BLE001
        stage_errors.append(f"stage delete_namespaces_and_storage failed: {exc}")
    else:
        stages.append("delete_namespaces_and_storage")

    # Stage 5: poll strict post-teardown leak scan until clean or delete_timeout_seconds expires (M4).
    delete_deadline = time.monotonic() + max(0.0, delete_timeout_seconds)
    while True:
        audit = verify_teardown(
            backend,
            plan.pr_number,
            label_prefix=label_prefix,
            delivery_namespace=delivery_ns,
            stream_names=stream_names,
        )
        if audit.ok and not stage_errors:
            break
        if time.monotonic() >= delete_deadline:
            break
        sleep(poll_interval_seconds)

    stages.append("verify_post_teardown_leaks")
    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    all_errors = tuple(stage_errors) + audit.scan_errors
    return TeardownAuditResult(
        ok=(audit.ok and len(all_errors) == 0),
        pr_number=plan.pr_number,
        streams=stream_names,
        stages_completed=tuple(stages),
        leaked_objects=audit.leaked_objects,
        scan_errors=all_errors,
        elapsed_ms=elapsed_ms,
    )


class InMemoryTeardownBackend:
    """In-memory cluster state backend for offline teardown and planted-fault tests."""

    def __init__(self, *, auto_prune_on_detach: bool = True) -> None:
        self._auto_prune_on_detach = auto_prune_on_detach
        self._resources: dict[tuple[str, str | None, str], ClusterResource] = {}
        self.lifecycle_history: dict[str, list[str]] = {}
        self.namespace_labels: dict[str, dict[str, str]] = {}
        self.sticky_refs: set[str] = set()
        self.undrained_streams: set[str] = set()
        self.patched_pv_policies: dict[str, str] = {}

    def plant_object(self, resource: ClusterResource, *, sticky: bool = False) -> None:
        key = (resource.kind, resource.namespace, resource.name)
        self._resources[key] = resource
        if resource.kind == "Namespace":
            self.namespace_labels[resource.name] = dict(resource.labels)
        if sticky:
            self.sticky_refs.add(resource.ref)

    def remove_object(self, kind: str, name: str, namespace: str | None = None) -> None:
        self._resources.pop((kind, namespace, name), None)

    def seed_matrix_resources(
        self, plan: MatrixPlan, installation_doc: Mapping[str, Any]
    ) -> None:
        """Populates realistic host resources matching SPEC.md §§4.4 and 4.6 for all 6 matrix Streams."""
        inst = installation_doc["installation"]
        prefix = str(inst["labelPrefix"])
        delivery_ns = str(inst["delivery"]["namespace"])
        entry_domain = str(inst["entry"]["domain"])

        for fixture in plan.streams:
            s = fixture.declaration["stream"]
            name = fixture.name
            ns = fixture.namespace
            rel = fixture.release_name
            common = {f"{prefix}/stream": name}

            self.plant_object(
                ClusterResource(
                    kind="Namespace",
                    name=ns,
                    scope="cluster",
                    labels={
                        **common,
                        f"{prefix}/lifecycle": str(s["lifecycle"]),
                        f"{prefix}/pool": str(s["pool"]),
                    },
                )
            )
            self.plant_object(
                ClusterResource(
                    kind="PersistentVolumeClaim",
                    name=f"data-{rel}-0",
                    namespace=ns,
                    scope="namespaced",
                    labels=common,
                )
            )
            self.plant_object(
                ClusterResource(
                    kind="PersistentVolume",
                    name=f"pv-{name}-cp",
                    scope="cluster",
                    labels=common,
                    claim_ref_namespace=ns,
                    claim_ref_name=f"data-{rel}-0",
                    reclaim_policy="Retain",
                    volume_handle=f"vol-fixture-{name}",
                )
            )
            self.plant_object(
                ClusterResource(
                    kind="Secret",
                    name=f"{rel}-access",
                    namespace=ns,
                    scope="namespaced",
                    labels=common,
                )
            )
            self.plant_object(
                ClusterResource(
                    kind="FlowSchema",
                    name=f"syncer-{name}",
                    scope="cluster",
                    labels=common,
                )
            )
            self.plant_object(
                ClusterResource(
                    kind="ClusterRole",
                    name=f"{rel}-syncer",
                    scope="cluster",
                    labels=common,
                )
            )
            self.plant_object(
                ClusterResource(
                    kind="ClusterRoleBinding",
                    name=f"{rel}-syncer",
                    scope="cluster",
                    labels=common,
                )
            )
            self.plant_object(
                ClusterResource(
                    kind="ClusterSPIFFEID",
                    name=f"stream-{name}",
                    scope="cluster",
                    labels=common,
                )
            )
            self.plant_object(
                ClusterResource(
                    kind="TLSRoute",
                    name=rel,
                    namespace=ns,
                    scope="namespaced",
                    labels=common,
                    hostnames=(f"{name}.{entry_domain}",),
                )
            )
            self.plant_object(
                ClusterResource(
                    kind="AppProject",
                    name=f"stream-{name}",
                    namespace=delivery_ns,
                    scope="namespaced",
                    labels=common,
                )
            )
            self.plant_object(
                ClusterResource(
                    kind="Application",
                    name=f"stream-{name}",
                    namespace=delivery_ns,
                    scope="namespaced",
                    labels=common,
                )
            )
            self.plant_object(
                ClusterResource(
                    kind="Secret",
                    name=f"workspace-cluster-{name}",
                    namespace=delivery_ns,
                    scope="namespaced",
                    labels=common,
                )
            )
            if s["pool"] == "own":
                self.plant_object(
                    ClusterResource(
                        kind="NodePool",
                        name=f"stream-{name}",
                        scope="cluster",
                        labels=common,
                    )
                )
                self.plant_object(
                    ClusterResource(
                        kind="NodeClaim",
                        name=f"stream-{name}-nc1",
                        scope="cluster",
                        labels={**common, "karpenter.sh/nodepool": f"stream-{name}"},
                    )
                )
            if s["access"] == "admin":
                self.plant_object(
                    ClusterResource(
                        kind="VolumeSnapshot",
                        name=f"snap-{name}-1",
                        namespace=ns,
                        scope="namespaced",
                        labels=common,
                    )
                )
                self.plant_object(
                    ClusterResource(
                        kind="VolumeSnapshotContent",
                        name=f"snapcontent-{name}-1",
                        scope="cluster",
                        labels=common,
                        claim_ref_namespace=ns,
                        claim_ref_name=f"snap-{name}-1",
                    )
                )

    @classmethod
    def from_snapshot(cls, snapshot: Mapping[str, Any]) -> InMemoryTeardownBackend:
        """Builds an offline read-only audit backend from a JSON resource snapshot."""
        backend = cls(auto_prune_on_detach=False)
        items = snapshot.get("resources", [])
        if not isinstance(items, list):
            raise ValueError("snapshot JSON must contain a 'resources' list")
        for item in items:
            if not isinstance(item, Mapping):
                raise ValueError("snapshot resource entries must be JSON objects")
            scope = str(item.get("scope", "namespaced"))
            res = ClusterResource(
                kind=str(item["kind"]),
                name=str(item["name"]),
                namespace=item.get("namespace") if scope == "namespaced" else None,
                scope=scope,
                labels=item.get("labels") or {},
                claim_ref_namespace=item.get("claimRefNamespace"),
                claim_ref_name=item.get("claimRefName"),
                hostnames=tuple(item.get("hostnames") or ()),
                reclaim_policy=item.get("reclaimPolicy"),
                volume_handle=item.get("volumeHandle"),
            )
            backend.plant_object(res)
        return backend

    def set_stream_lifecycle(self, stream_name: str, lifecycle: str) -> None:
        self.lifecycle_history.setdefault(stream_name, []).append(lifecycle)
        ns = f"stream-{stream_name}"
        if ns in self.namespace_labels:
            for k in list(self.namespace_labels[ns]):
                if k.endswith("/lifecycle"):
                    self.namespace_labels[ns][k] = lifecycle
        if lifecycle == "detached" and self._auto_prune_on_detach:
            prune_kinds = {kind for kind, _ in DETACHED_PRUNE_KINDS}
            to_remove: list[tuple[str, str | None, str]] = []
            for key, res in self._resources.items():
                if res.ref in self.sticky_refs:
                    continue
                if res.kind not in prune_kinds:
                    continue
                if res.kind == "Secret" and res.namespace == ns:
                    continue
                belongs = (
                    res.namespace == ns
                    or res.claim_ref_namespace == ns
                    or any(v == stream_name for k, v in res.labels.items() if k.endswith("/stream"))
                    or stream_name in res.name
                )
                if belongs:
                    to_remove.append(key)
            for key in to_remove:
                self._resources.pop(key, None)

    def is_stream_drained(self, stream_name: str) -> bool:
        return stream_name not in self.undrained_streams

    def list_resources(
        self,
        kind: str,
        scope: str,
        *,
        delivery_namespace: str | None = None,
        label_prefix: str | None = None,
    ) -> list[ClusterResource]:
        return [
            copy.deepcopy(res)
            for res in self._resources.values()
            if res.kind == kind and res.scope == scope
        ]

    def label_namespace(self, namespace: str, key: str, value: str) -> None:
        ns_key = ("Namespace", None, namespace)
        existing = self._resources.get(ns_key)
        if existing is not None:
            new_labels = dict(existing.labels)
            new_labels[key] = value
            self._resources[ns_key] = ClusterResource(
                kind="Namespace",
                name=namespace,
                scope="cluster",
                labels=new_labels,
            )
            self.namespace_labels[namespace] = new_labels

    def delete_namespaced_resource(self, kind: str, namespace: str, name: str) -> None:
        key = (kind, namespace, name)
        res = self._resources.get(key)
        if res is not None and res.ref not in self.sticky_refs:
            self._resources.pop(key, None)
            # Simulate VolumeSnapshotClass deletionPolicy: Delete cascading to VolumeSnapshotContent.
            if kind == "VolumeSnapshot":
                for c_key in list(self._resources.keys()):
                    c_res = self._resources[c_key]
                    if (
                        c_res.kind == "VolumeSnapshotContent"
                        and c_res.claim_ref_namespace == namespace
                        and c_res.claim_ref_name == name
                        and c_res.ref not in self.sticky_refs
                    ):
                        self._resources.pop(c_key, None)

    def delete_namespace(self, namespace: str) -> None:
        ns_key = ("Namespace", None, namespace)
        ns_obj = self._resources.get(ns_key)
        if ns_obj is not None and ns_obj.ref not in self.sticky_refs:
            self._resources.pop(ns_key, None)
        for key in list(self._resources.keys()):
            res = self._resources[key]
            if res.namespace == namespace and res.ref not in self.sticky_refs:
                self._resources.pop(key, None)

    def patch_pv_reclaim_policy(self, name: str, policy: str) -> None:
        self.patched_pv_policies[name] = policy
        key = ("PersistentVolume", None, name)
        pv = self._resources.get(key)
        if pv is not None:
            self._resources[key] = ClusterResource(
                kind=pv.kind,
                name=pv.name,
                namespace=None,
                scope="cluster",
                labels=pv.labels,
                claim_ref_namespace=pv.claim_ref_namespace,
                claim_ref_name=pv.claim_ref_name,
                reclaim_policy=policy,
                volume_handle=pv.volume_handle,
            )

    def delete_persistent_volume(self, name: str, *, claim_ref_namespace: str | None = None) -> None:
        key = ("PersistentVolume", None, name)
        pv = self._resources.get(key)
        if pv is not None and pv.ref not in self.sticky_refs:
            self._resources.pop(key, None)


def _escape_jsonpath_label(key: str) -> str:
    return key.replace(".", r"\.")


class KubectlTeardownBackend:
    """Real kubectl-backed teardown and metadata-only leak-scan backend for live dev/throwaway hosts."""

    def __init__(
        self,
        *,
        kubectl_bin: str = "kubectl",
        context: str | None = None,
        kubeconfig: str | None = None,
        allowed_namespaces: Iterable[str] | None = None,
        lifecycle_updater: Callable[[str, str], None] | None = None,
        drain_checker: Callable[[str], bool] | None = None,
        runner: KubectlRunner = _default_kubectl_runner,
    ) -> None:
        self._kubectl = kubectl_bin
        self._context = context
        self._kubeconfig = kubeconfig
        self._allowed_namespaces = (
            frozenset(allowed_namespaces) if allowed_namespaces is not None else None
        )
        self._lifecycle_updater = lifecycle_updater
        self._drain_checker = drain_checker
        self._runner = runner

    def _base_cmd(self) -> list[str]:
        cmd = [self._kubectl]
        if self._kubeconfig:
            cmd.extend(["--kubeconfig", self._kubeconfig])
        if self._context:
            cmd.extend(["--context", self._context])
        return cmd

    def _run(self, args: Sequence[str], stdin_data: str | None = None) -> SubprocessResult:
        return self._runner(self._base_cmd() + list(args), stdin_data)

    def _assert_allowed_namespace(self, namespace: str, op: str) -> None:
        if not DNS_LABEL_RE.fullmatch(namespace):
            raise ValueError(f"invalid namespace {namespace!r} for {op}")
        if self._allowed_namespaces is None or namespace not in self._allowed_namespaces:
            raise PermissionError(
                f"refusing {op} on namespace {namespace!r}: not in allowed_namespaces plan set"
            )

    def set_stream_lifecycle(self, stream_name: str, lifecycle: str) -> None:
        if self._lifecycle_updater is None:
            raise RuntimeError(
                "KubectlTeardownBackend requires an explicit lifecycle_updater hook to transition Stream declarations"
            )
        self._lifecycle_updater(stream_name, lifecycle)

    def is_stream_drained(self, stream_name: str) -> bool:
        if self._drain_checker is None:
            raise RuntimeError(
                "KubectlTeardownBackend requires an explicit drain_checker hook to confirm W34 kernel drain"
            )
        return bool(self._drain_checker(stream_name))

    def _list_secrets_metadata_only(
        self, label_prefix: str | None
    ) -> list[ClusterResource]:
        """Lists Secret metadata via jsonpath without ever reading .data or .stringData (M8)."""
        stream_key = f"{label_prefix}/stream" if label_prefix else ""
        escaped_stream = _escape_jsonpath_label(stream_key) if stream_key else ""
        stream_expr = f"{{.metadata.labels.{escaped_stream}}}" if escaped_stream else ""
        jsonpath = (
            "{range .items[*]}{.metadata.namespace}{\"\\t\"}{.metadata.name}{\"\\t\"}"
            f"{stream_expr}"
            "{\"\\t\"}{.metadata.labels.vcluster\\.loft\\.sh/managed-by}{\"\\n\"}{end}"
        )
        res = self._run(["get", "secrets", "--all-namespaces", "-o", f"jsonpath={jsonpath}"])
        if res.returncode != 0:
            err = res.stderr.strip() or res.stdout.strip()
            raise RuntimeError(f"kubectl get secrets (metadata-only) failed: {err}")
        out: list[ClusterResource] = []
        for line in res.stdout.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            while len(parts) < 4:
                parts.append("")
            ns, name, stream_val, managed_val = parts[0], parts[1], parts[2], parts[3]
            labels: dict[str, str] = {}
            if stream_key and stream_val:
                labels[stream_key] = stream_val
            if managed_val:
                labels["vcluster.loft.sh/managed-by"] = managed_val
            out.append(
                ClusterResource(
                    kind="Secret",
                    name=name,
                    namespace=ns,
                    scope="namespaced",
                    labels=labels,
                )
            )
        return out

    def list_resources(
        self,
        kind: str,
        scope: str,
        *,
        delivery_namespace: str | None = None,
        label_prefix: str | None = None,
    ) -> list[ClusterResource]:
        if kind == "Secret":
            return self._list_secrets_metadata_only(label_prefix)

        resource_spec = KUBECTL_RESOURCE_MAP.get(kind)
        if resource_spec is None:
            raise ValueError(f"unsupported teardown scan kind {kind!r}")
        plural, optional_crd = resource_spec
        args = ["get", plural, "-o", "json"]
        if scope == "namespaced":
            args.append("--all-namespaces")
        res = self._run(args)
        if res.returncode != 0:
            err = res.stderr.strip() or res.stdout.strip()
            low = err.lower()
            if (
                optional_crd
                and res.returncode != 127
                and (
                    "the server doesn't have a resource type" in low
                    or "no matches for kind" in low
                )
            ):
                return []
            raise RuntimeError(f"kubectl get {plural} failed (rc={res.returncode}): {err}")
        payload = json.loads(res.stdout)
        items = payload.get("items", [])
        return [
            ClusterResource.from_k8s_dict(item, kind, scope)
            for item in items
            if isinstance(item, Mapping)
        ]

    def label_namespace(self, namespace: str, key: str, value: str) -> None:
        self._assert_allowed_namespace(namespace, "label_namespace")
        res = self._run(["label", "namespace", namespace, f"{key}={value}", "--overwrite"])
        if res.returncode != 0:
            raise RuntimeError(
                f"kubectl label namespace {namespace} failed: {res.stderr.strip() or res.stdout.strip()}"
            )

    def delete_namespaced_resource(self, kind: str, namespace: str, name: str) -> None:
        self._assert_allowed_namespace(namespace, f"delete {kind}")
        resource_spec = KUBECTL_RESOURCE_MAP.get(kind)
        if resource_spec is None:
            raise ValueError(f"unsupported delete kind {kind!r}")
        plural, _ = resource_spec
        res = self._run(
            ["delete", plural, name, "-n", namespace, "--ignore-not-found=true", "--wait=false"]
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"kubectl delete {plural}/{name} -n {namespace} failed: {res.stderr.strip()}"
            )

    def delete_namespace(self, namespace: str) -> None:
        self._assert_allowed_namespace(namespace, "delete_namespace")
        res = self._run(
            ["delete", "namespace", namespace, "--ignore-not-found=true", "--wait=false"]
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"kubectl delete namespace {namespace} failed: {res.stderr.strip()}"
            )

    def patch_pv_reclaim_policy(self, name: str, policy: str) -> None:
        if policy not in {"Delete", "Retain"}:
            raise ValueError(f"invalid persistentVolumeReclaimPolicy {policy!r}")
        patch_json = json.dumps({"spec": {"persistentVolumeReclaimPolicy": policy}})
        res = self._run(["patch", "pv", name, "--type=merge", "-p", patch_json])
        if res.returncode != 0:
            raise RuntimeError(
                f"kubectl patch pv {name} reclaimPolicy={policy} failed: {res.stderr.strip()}"
            )

    def delete_persistent_volume(self, name: str, *, claim_ref_namespace: str | None = None) -> None:
        if claim_ref_namespace is None:
            raise PermissionError(
                f"refusing delete_persistent_volume({name!r}) without verified claim_ref_namespace"
            )
        self._assert_allowed_namespace(claim_ref_namespace, "delete_persistent_volume")
        res = self._run(["delete", "pv", name, "--ignore-not-found=true", "--wait=false"])
        if res.returncode != 0:
            raise RuntimeError(f"kubectl delete pv {name} failed: {res.stderr.strip()}")


__all__ = [
    "ClusterResource",
    "DETACHED_PRUNE_KINDS",
    "InMemoryTeardownBackend",
    "KubectlTeardownBackend",
    "LeakedObject",
    "POST_TEARDOWN_SCAN_KINDS",
    "TeardownAuditResult",
    "TeardownBackend",
    "matches_pr_resource",
    "run_teardown",
    "verify_teardown",
]
