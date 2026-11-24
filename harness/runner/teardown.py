# Feature: WS2a
"""Lifecycle teardown orchestrator and strict post-teardown leak verifier (SPEC.md §§4.6, 13)."""

from __future__ import annotations

import copy
from dataclasses import dataclass
import json
import re
import subprocess
import time
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence

from harness.matrix.generator import MatrixPlan, validate_pr_number

DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Objects pruned by delivery and the controller once Streams reach lifecycle=detached (SPEC.md §4.6).
DETACHED_PRUNE_KINDS: tuple[tuple[str, str], ...] = (
    ("NodePool", "cluster"),
    ("FlowSchema", "cluster"),
    ("ClusterRole", "cluster"),
    ("ClusterRoleBinding", "cluster"),
    ("ClusterSPIFFEID", "cluster"),
    ("VolumeSnapshotContent", "cluster"),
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
    ("FlowSchema", "cluster"),
    ("ClusterRole", "cluster"),
    ("ClusterRoleBinding", "cluster"),
    ("ClusterSPIFFEID", "cluster"),
    ("TLSRoute", "namespaced"),
    ("Application", "namespaced"),
    ("AppProject", "namespaced"),
    ("Secret", "namespaced"),
)

# Resource plural/API names used by KubectlTeardownBackend.
KUBECTL_RESOURCE_MAP: dict[str, tuple[str, bool]] = {
    "Namespace": ("namespaces", False),
    "PersistentVolumeClaim": ("persistentvolumeclaims", False),
    "PersistentVolume": ("persistentvolumes", False),
    "VolumeSnapshot": ("volumesnapshots.snapshot.storage.k8s.io", True),
    "VolumeSnapshotContent": ("volumesnapshotcontents.snapshot.storage.k8s.io", True),
    "NodePool": ("nodepools.karpenter.sh", True),
    "FlowSchema": ("flowschemas.flowcontrol.apiserver.k8s.io", False),
    "ClusterRole": ("clusterroles.rbac.authorization.k8s.io", False),
    "ClusterRoleBinding": ("clusterrolebindings.rbac.authorization.k8s.io", False),
    "ClusterSPIFFEID": ("clusterspiffeids.spire.spiffe.io", True),
    "TLSRoute": ("tlsroutes.gateway.networking.k8s.io", True),
    "Application": ("applications.argoproj.io", True),
    "AppProject": ("appprojects.argoproj.io", True),
    "Secret": ("secrets", False),
}


@dataclass(frozen=True)
class ClusterResource:
    """Normalized Kubernetes object representation used for prune and leak audits."""

    kind: str
    name: str
    namespace: str | None = None
    scope: str = "namespaced"  # "cluster" | "namespaced"
    labels: Mapping[str, str] = ()  # type: ignore[assignment]
    claim_ref_namespace: str | None = None
    claim_ref_name: str | None = None
    hostnames: tuple[str, ...] = ()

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
        return cls(
            kind=kind,
            name=name,
            namespace=namespace if scope == "namespaced" else None,
            scope=scope,
            labels=labels,
            claim_ref_namespace=claim_ref_ns,
            claim_ref_name=claim_ref_name,
            hostnames=hostnames,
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

    def list_resources(
        self, kind: str, scope: str, *, delivery_namespace: str | None = None
    ) -> list[ClusterResource]: ...

    def label_namespace(self, namespace: str, key: str, value: str) -> None: ...

    def delete_namespaced_resource(self, kind: str, namespace: str, name: str) -> None: ...

    def delete_namespace(self, namespace: str) -> None: ...

    def delete_persistent_volume(self, name: str) -> None: ...


def matches_pr_resource(
    resource: ClusterResource,
    pr_number: int,
    *,
    label_prefix: str,
    delivery_namespace: str | None = None,
    stream_names: Iterable[str] = (),
) -> str | None:
    """Returns a match reason if resource belongs to pr<pr_number>-*, else None."""
    validate_pr_number(pr_number)
    pr_token_re = re.compile(rf"(?:^|-)pr{pr_number}-[a-z0-9]")
    pr_ns_re = re.compile(rf"^stream-pr{pr_number}-[a-z0-9][a-z0-9-]*$")
    pr_vc_re = re.compile(rf"^vc-pr{pr_number}-[a-z0-9][a-z0-9-]*$")

    known_streams = set(stream_names)
    known_namespaces = {f"stream-{s}" for s in known_streams}

    # For Secret in delivery.namespace, match only workspace-cluster-pr<N>-* or PR stream labels
    # (never flag unrelated delivery Secrets).
    if resource.kind == "Secret":
        if resource.namespace is not None and (
            resource.namespace in known_namespaces or pr_ns_re.fullmatch(resource.namespace)
        ):
            return f"Secret resides in PR Stream namespace {resource.namespace!r}"
        if delivery_namespace and resource.namespace == delivery_namespace:
            stream_label = resource.labels.get(f"{label_prefix}/stream", "")
            if stream_label in known_streams or pr_token_re.search(stream_label):
                return f"delivery Secret carries PR stream label {stream_label!r}"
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

    stream_label = resource.labels.get(f"{label_prefix}/stream", "")
    if stream_label and (stream_label in known_streams or pr_token_re.search(stream_label)):
        return f"{resource.kind} carries PR stream label {label_prefix}/stream={stream_label!r}"

    managed_by = resource.labels.get("vcluster.loft.sh/managed-by", "")
    if managed_by and pr_vc_re.fullmatch(managed_by):
        return f"{resource.kind} carries syncer marker {managed_by!r}"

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
            resources = backend.list_resources(kind, scope, delivery_namespace=delivery_namespace)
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
    prune_timeout_seconds: float = 30.0,
    poll_interval_seconds: float = 0.05,
    sleep: Callable[[float], None] = time.sleep,
) -> TeardownAuditResult:
    """Drives PR matrix Streams through detached -> prune check -> deletion label -> delete -> leak scan."""
    start_ns = time.monotonic_ns()
    inst = installation_doc["installation"]
    label_prefix = str(inst["labelPrefix"])
    delivery_ns = str(inst["delivery"]["namespace"])
    stream_names = tuple(s.name for s in plan.streams)
    stages: list[str] = []

    # Stage 1: transition Streams to detached (usesKernel=true passes through draining first, W34).
    for fixture in plan.streams:
        if fixture.declaration["stream"]["usesKernel"]:
            backend.set_stream_lifecycle(fixture.name, "draining")
        backend.set_stream_lifecycle(fixture.name, "detached")
    stages.append("transition_detached")

    # Stage 2: wait for cluster-scoped and cross-namespace prune verification BEFORE deletion (W36).
    deadline = time.monotonic() + max(0.0, prune_timeout_seconds)
    while True:
        remaining, scan_errors = _scan_kinds(
            backend,
            DETACHED_PRUNE_KINDS,
            plan.pr_number,
            label_prefix=label_prefix,
            delivery_namespace=delivery_ns,
            stream_names=stream_names,
        )
        # Filter out Secrets inside stream-<name> namespaces during detached stage:
        # SPEC.md §4.6 keeps in-namespace Secrets/PVCs until deletion, while delivery
        # cluster registration Secrets in delivery.namespace MUST be pruned in detached!
        unpruned = [
            obj
            for obj in remaining
            if not (obj.kind == "Secret" and obj.namespace != delivery_ns)
        ]
        if not unpruned and not scan_errors:
            break
        if time.monotonic() >= deadline:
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

    # Stage 3: apply <labelPrefix>/deletion-approved: "true" (rule A6).
    deletion_label_key = f"{label_prefix}/deletion-approved"
    for fixture in plan.streams:
        backend.label_namespace(fixture.namespace, deletion_label_key, "true")
    stages.append("apply_deletion_approval")

    # Stage 4: delete VolumeSnapshots, PVCs, Namespaces, and retained PVs.
    for kind in ("VolumeSnapshot", "PersistentVolumeClaim"):
        for res in backend.list_resources(kind, "namespaced", delivery_namespace=delivery_ns):
            if (
                matches_pr_resource(
                    res,
                    plan.pr_number,
                    label_prefix=label_prefix,
                    delivery_namespace=delivery_ns,
                    stream_names=stream_names,
                )
                is not None
                and res.namespace
            ):
                backend.delete_namespaced_resource(kind, res.namespace, res.name)

    for fixture in plan.streams:
        backend.delete_namespace(fixture.namespace)

    for pv in backend.list_resources("PersistentVolume", "cluster", delivery_namespace=delivery_ns):
        if (
            matches_pr_resource(
                pv,
                plan.pr_number,
                label_prefix=label_prefix,
                delivery_namespace=delivery_ns,
                stream_names=stream_names,
            )
            is not None
        ):
            backend.delete_persistent_volume(pv.name)
    stages.append("delete_namespaces_and_storage")

    # Stage 5: strict post-teardown leak scan.
    audit = verify_teardown(
        backend,
        plan.pr_number,
        label_prefix=label_prefix,
        delivery_namespace=delivery_ns,
        stream_names=stream_names,
    )
    stages.append("verify_post_teardown_leaks")
    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    return TeardownAuditResult(
        ok=audit.ok,
        pr_number=plan.pr_number,
        streams=stream_names,
        stages_completed=tuple(stages),
        leaked_objects=audit.leaked_objects,
        scan_errors=audit.scan_errors,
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

    def list_resources(
        self, kind: str, scope: str, *, delivery_namespace: str | None = None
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

    def delete_namespace(self, namespace: str) -> None:
        ns_key = ("Namespace", None, namespace)
        ns_obj = self._resources.get(ns_key)
        if ns_obj is not None and ns_obj.ref not in self.sticky_refs:
            self._resources.pop(ns_key, None)
        # Cascade delete non-sticky namespaced objects inside the namespace.
        for key in list(self._resources.keys()):
            res = self._resources[key]
            if res.namespace == namespace and res.ref not in self.sticky_refs:
                self._resources.pop(key, None)

    def delete_persistent_volume(self, name: str) -> None:
        key = ("PersistentVolume", None, name)
        pv = self._resources.get(key)
        if pv is not None and pv.ref not in self.sticky_refs:
            self._resources.pop(key, None)


class KubectlTeardownBackend:
    """Real kubectl-backed teardown and leak-scan backend for live dev/throwaway hosts."""

    def __init__(
        self,
        *,
        kubectl_bin: str = "kubectl",
        context: str | None = None,
        kubeconfig: str | None = None,
        lifecycle_updater: Callable[[str, str], None] | None = None,
    ) -> None:
        self._kubectl = kubectl_bin
        self._context = context
        self._kubeconfig = kubeconfig
        self._lifecycle_updater = lifecycle_updater

    def _base_cmd(self) -> list[str]:
        cmd = [self._kubectl]
        if self._kubeconfig:
            cmd.extend(["--kubeconfig", self._kubeconfig])
        if self._context:
            cmd.extend(["--context", self._context])
        return cmd

    def _run(self, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            self._base_cmd() + list(args),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def set_stream_lifecycle(self, stream_name: str, lifecycle: str) -> None:
        if self._lifecycle_updater is None:
            raise RuntimeError(
                "KubectlTeardownBackend requires an explicit lifecycle_updater hook to transition Stream declarations"
            )
        self._lifecycle_updater(stream_name, lifecycle)

    def list_resources(
        self, kind: str, scope: str, *, delivery_namespace: str | None = None
    ) -> list[ClusterResource]:
        resource_spec = KUBECTL_RESOURCE_MAP.get(kind)
        if resource_spec is None:
            raise ValueError(f"unsupported teardown scan kind {kind!r}")
        plural, optional_crd = resource_spec
        args = ["get", plural, "-o", "json"]
        if scope == "namespaced":
            if kind in ("Application", "AppProject") and delivery_namespace:
                args.extend(["-n", delivery_namespace])
            else:
                args.append("--all-namespaces")
        proc = self._run(args)
        if proc.returncode != 0:
            err = proc.stderr.strip() or proc.stdout.strip()
            low = err.lower()
            if optional_crd and (
                "the server doesn't have a resource type" in low
                or "no matches for kind" in low
            ):
                return []
            raise RuntimeError(f"kubectl get {plural} failed: {err}")
        payload = json.loads(proc.stdout)
        items = payload.get("items", [])
        return [
            ClusterResource.from_k8s_dict(item, kind, scope)
            for item in items
            if isinstance(item, Mapping)
        ]

    def label_namespace(self, namespace: str, key: str, value: str) -> None:
        if not DNS_LABEL_RE.fullmatch(namespace):
            raise ValueError(f"invalid namespace {namespace!r}")
        proc = self._run(["label", "namespace", namespace, f"{key}={value}", "--overwrite"])
        if proc.returncode != 0:
            raise RuntimeError(
                f"kubectl label namespace {namespace} failed: {proc.stderr.strip() or proc.stdout.strip()}"
            )

    def delete_namespaced_resource(self, kind: str, namespace: str, name: str) -> None:
        resource_spec = KUBECTL_RESOURCE_MAP.get(kind)
        if resource_spec is None:
            raise ValueError(f"unsupported delete kind {kind!r}")
        plural, _ = resource_spec
        proc = self._run(["delete", plural, name, "-n", namespace, "--ignore-not-found=true"])
        if proc.returncode != 0:
            raise RuntimeError(
                f"kubectl delete {plural}/{name} -n {namespace} failed: {proc.stderr.strip()}"
            )

    def delete_namespace(self, namespace: str) -> None:
        if not DNS_LABEL_RE.fullmatch(namespace):
            raise ValueError(f"invalid namespace {namespace!r}")
        proc = self._run(["delete", "namespace", namespace, "--ignore-not-found=true"])
        if proc.returncode != 0:
            raise RuntimeError(f"kubectl delete namespace {namespace} failed: {proc.stderr.strip()}")

    def delete_persistent_volume(self, name: str) -> None:
        proc = self._run(["delete", "pv", name, "--ignore-not-found=true"])
        if proc.returncode != 0:
            raise RuntimeError(f"kubectl delete pv {name} failed: {proc.stderr.strip()}")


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
