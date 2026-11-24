# Feature: WS2a
"""Fail-closed PR diff and rendered-manifest classifier plus dry-run throwaway dispatch plan (SPEC.md §13)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
from typing import Any, Callable, Iterable, Mapping, Sequence

from harness.matrix.generator import validate_pr_number


class ExecutionMode(str, Enum):
    """Execution isolation tiers defined by SPEC.md §13."""

    ISOLATED_DEV_HOST = "isolated_dev_host"
    EXCLUSIVE_DEV_HOST = "exclusive_dev_host"
    THROWAWAY_HOST = "throwaway_host"


MODE_RANK: dict[ExecutionMode, int] = {
    ExecutionMode.ISOLATED_DEV_HOST: 1,
    ExecutionMode.EXCLUSIVE_DEV_HOST: 2,
    ExecutionMode.THROWAWAY_HOST: 3,
}

# Rendered manifest kinds that always impact core/Zentrale or host-cluster infrastructure.
THROWAWAY_MANIFEST_KINDS: frozenset[str] = frozenset(
    {
        "CustomResourceDefinition",
        "Gateway",
        "GatewayClass",
        "StorageClass",
        "VolumeSnapshotClass",
        "RuntimeClass",
        "EC2NodeClass",
        "CiliumClusterwideNetworkPolicy",
    }
)

# Rendered manifest kinds that always modify shared host-level workspace policies or controllers.
EXCLUSIVE_MANIFEST_KINDS: frozenset[str] = frozenset(
    {
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
        "MutatingAdmissionPolicy",
        "MutatingAdmissionPolicyBinding",
        "MutatingWebhookConfiguration",
        "ValidatingWebhookConfiguration",
        "PriorityClass",
        "PriorityLevelConfiguration",
        "ApplicationSet",
    }
)

# Cluster-scoped or cross-namespace kinds that are isolated only when clearly PR-scoped.
CONDITIONALLY_PR_SCOPED_KINDS: frozenset[str] = frozenset(
    {
        "ClusterRole",
        "ClusterRoleBinding",
        "FlowSchema",
        "ClusterSPIFFEID",
        "NodePool",
        "AppProject",
        "Application",
    }
)

# Standard per-Stream boundary and workload kinds isolated when scoped to stream-pr<N>-*.
STREAM_SCOPED_KINDS: frozenset[str] = frozenset(
    {
        "Namespace",
        "ResourceQuota",
        "LimitRange",
        "NetworkPolicy",
        "CiliumNetworkPolicy",
        "ConfigMap",
        "Deployment",
        "Service",
        "StatefulSet",
        "Secret",
        "ServiceAccount",
        "Role",
        "RoleBinding",
        "CronJob",
        "Job",
        "TLSRoute",
        "PersistentVolumeClaim",
        "VolumeSnapshot",
    }
)

STREAM_FILE_RE = re.compile(r"^streams/[a-z](?:[a-z0-9-]{0,33}[a-z0-9])?\.yaml$")
GENERIC_PR_STREAM_NS_RE = re.compile(r"^stream-pr[1-9][0-9]*-[a-z0-9][a-z0-9-]*$")
GENERIC_PR_TOKEN_RE = re.compile(r"(?:^|-)pr[1-9][0-9]*-[a-z0-9]")

THROWAWAY_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "docs/host-prerequisites.md",
        "harness/preflight.py",
        "harness/preflight-checks.yaml",
        "harness/preflight-checks.schema.json",
        "harness/tests/test_preflight_checks.py",
        "charts/tests/test_supply_chain.py",
        "deps.txt",
        "deny.toml",
        "rust-toolchain.toml",
    }
)
THROWAWAY_PREFIXES: tuple[str, ...] = (
    "schemas/contracts/",
    "charts/pins/",
    "core/",
    "zentrale/",
    "infra/",
    "factory-iac/",
    "gateway/",
    ".github/workflows/",
)

EXCLUSIVE_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "schemas/installation.schema.json",
        "installation.yaml",
        "tombstones.yaml",
        "Makefile",
    }
)
EXCLUSIVE_PREFIXES: tuple[str, ...] = (
    "charts/installation/",
    "controller/",
    "tools/",
)

ISOLATED_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "charts/tests/test_boundary.py",
        "charts/README.md",
        "controller/README.md",
        "fixtures/README.md",
        "harness/README.md",
        "harness/tests/test_harness.py",
        "schemas/stream.schema.json",
        "schemas/tombstones.schema.json",
        "schemas/README.md",
        "README.md",
        "SPEC.md",
        "AGENTS.md",
    }
)
ISOLATED_PREFIXES: tuple[str, ...] = (
    "charts/boundary/",
    "charts/vcluster-values/",
    "charts/tests/schemas/",
    "fixtures/",
    "harness/matrix/",
    "harness/runner/",
    "schemas/tests/",
)


@dataclass(frozen=True)
class RuleMatch:
    """Single path, manifest, or flag classification match."""

    source: str
    mode: ExecutionMode
    rule: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "mode": self.mode.value,
            "rule": self.rule,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class DiffClassification:
    """Result of classifying a PR diff and/or rendered manifests."""

    mode: ExecutionMode
    requires_lease: bool
    requires_throwaway: bool
    preflight_profile: str
    changed_paths: tuple[str, ...]
    matches: tuple[RuleMatch, ...]
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode.value,
            "requiresLease": self.requires_lease,
            "requiresThrowaway": self.requires_throwaway,
            "preflightProfile": self.preflight_profile,
            "changedPaths": list(self.changed_paths),
            "matches": [m.to_dict() for m in self.matches],
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class ThrowawayDispatchPlan:
    """Deterministic dry-run dispatch payload for throwaway host execution (no cloud calls)."""

    mode: str
    pr_number: int
    cluster_name: str
    provisioning_source: str
    preflight_profile: str
    requires_owner_approval: bool
    teardown_required: bool
    executed: bool
    reasons: tuple[str, ...]
    changed_paths: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "prNumber": self.pr_number,
            "clusterName": self.cluster_name,
            "provisioningSource": self.provisioning_source,
            "preflightProfile": self.preflight_profile,
            "requiresOwnerApproval": self.requires_owner_approval,
            "teardownRequired": self.teardown_required,
            "executed": self.executed,
            "reasons": list(self.reasons),
            "changedPaths": list(self.changed_paths),
        }


def _normalize_path(raw: str) -> tuple[str, bool]:
    """Normalizes a git-relative path and returns (normalized, is_safe)."""
    cleaned = raw.strip().replace("\\", "/")
    if not cleaned or "\x00" in cleaned:
        return cleaned, False
    if cleaned.startswith("/"):
        return cleaned, False
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    parts = [p for p in cleaned.split("/") if p]
    if not parts or any(p == ".." for p in parts):
        return cleaned, False
    return "/".join(parts), True


def classify_path(raw_path: str) -> RuleMatch:
    """Classifies a single changed file path fail-closed into an ExecutionMode."""
    norm, is_safe = _normalize_path(raw_path)
    if not is_safe:
        return RuleMatch(
            source=raw_path,
            mode=ExecutionMode.THROWAWAY_HOST,
            rule="fail-closed-unsafe-path",
            reason=f"unsafe or unnormalizable path {raw_path!r} escalates fail-closed to throwaway_host",
        )

    if norm in THROWAWAY_EXACT_PATHS or any(norm.startswith(p) for p in THROWAWAY_PREFIXES):
        return RuleMatch(
            source=norm,
            mode=ExecutionMode.THROWAWAY_HOST,
            rule="core-zentrale-or-host-contract",
            reason=f"path {norm!r} touches host prerequisites, core/Zentrale contracts, or supply-chain pins",
        )

    if norm in EXCLUSIVE_EXACT_PATHS or any(norm.startswith(p) for p in EXCLUSIVE_PREFIXES):
        return RuleMatch(
            source=norm,
            mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
            rule="shared-host-layer",
            reason=f"path {norm!r} touches shared host-level installation policies, ApplicationSet, or controller",
        )

    if norm.startswith("charts/tests/test_installation_") and norm.endswith(".py"):
        return RuleMatch(
            source=norm,
            mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
            rule="shared-host-tests",
            reason=f"path {norm!r} tests shared installation chart manifests",
        )

    if (
        norm in ISOLATED_EXACT_PATHS
        or any(norm.startswith(p) for p in ISOLATED_PREFIXES)
        or STREAM_FILE_RE.fullmatch(norm) is not None
    ):
        return RuleMatch(
            source=norm,
            mode=ExecutionMode.ISOLATED_DEV_HOST,
            rule="stream-or-boundary-isolated",
            reason=f"path {norm!r} is scoped to Stream declarations, boundary/vCluster charts, or harness tooling",
        )

    return RuleMatch(
        source=norm,
        mode=ExecutionMode.THROWAWAY_HOST,
        rule="fail-closed-unknown-path",
        reason=f"unrecognized or cross-cutting path {norm!r} escalates fail-closed to throwaway_host",
    )


def _pr_token_matches(value: str, pr_number: int | None) -> bool:
    if pr_number is not None:
        return bool(re.search(rf"(?:^|-)pr{pr_number}-[a-z0-9]", value))
    return bool(GENERIC_PR_TOKEN_RE.search(value))


def _is_pr_namespace(namespace: str | None, pr_number: int | None) -> bool:
    if not namespace:
        return False
    if pr_number is not None:
        return bool(re.fullmatch(rf"stream-pr{pr_number}-[a-z0-9][a-z0-9-]*", namespace))
    return bool(GENERIC_PR_STREAM_NS_RE.fullmatch(namespace))


def _extract_core_namespaces(installation_doc: Mapping[str, Any] | None) -> tuple[set[str], str | None, str | None]:
    core_ns: set[str] = {"kube-system"}
    controller_ns: str | None = None
    delivery_ns: str | None = None
    if not installation_doc or not isinstance(installation_doc, Mapping):
        return core_ns, controller_ns, delivery_ns
    inst = installation_doc.get("installation", installation_doc)
    if not isinstance(inst, Mapping):
        return core_ns, controller_ns, delivery_ns

    core = inst.get("core", {})
    if isinstance(core, Mapping):
        for svc_key in ("kernel", "gateway", "telemetry"):
            endpoint = core.get(svc_key)
            if isinstance(endpoint, Mapping) and isinstance(endpoint.get("service"), str):
                ns = endpoint["service"].split("/", 1)[0]
                if ns:
                    core_ns.add(ns)

    identity = inst.get("identity", {})
    if isinstance(identity, Mapping) and isinstance(identity.get("service"), str):
        ns = identity["service"].split("/", 1)[0]
        if ns:
            core_ns.add(ns)

    entry = inst.get("entry", {})
    if isinstance(entry, Mapping):
        if isinstance(entry.get("dataPlaneNamespace"), str):
            core_ns.add(entry["dataPlaneNamespace"])
        if isinstance(entry.get("gateway"), str):
            core_ns.add(entry["gateway"].split("/", 1)[0])

    host = inst.get("host", {})
    if isinstance(host, Mapping):
        dns = host.get("dns", {})
        if isinstance(dns, Mapping) and isinstance(dns.get("namespace"), str):
            core_ns.add(dns["namespace"])

    controller = inst.get("controller", {})
    if isinstance(controller, Mapping) and isinstance(controller.get("namespace"), str):
        controller_ns = controller["namespace"]

    delivery = inst.get("delivery", {})
    if isinstance(delivery, Mapping) and isinstance(delivery.get("namespace"), str):
        delivery_ns = delivery["namespace"]

    return core_ns, controller_ns, delivery_ns


def classify_rendered_manifest(
    manifest: Mapping[str, Any],
    *,
    pr_number: int | None = None,
    installation_doc: Mapping[str, Any] | None = None,
) -> RuleMatch:
    """Classifies one rendered Kubernetes manifest object fail-closed."""
    if not isinstance(manifest, Mapping):
        return RuleMatch(
            source="<invalid-manifest>",
            mode=ExecutionMode.THROWAWAY_HOST,
            rule="fail-closed-malformed-manifest",
            reason="malformed rendered manifest escalates fail-closed to throwaway_host",
        )

    kind = str(manifest.get("kind", "")).strip()
    meta = manifest.get("metadata") if isinstance(manifest.get("metadata"), Mapping) else {}
    name = str(meta.get("name", "")).strip()
    namespace = str(meta["namespace"]).strip() if isinstance(meta.get("namespace"), str) else None
    labels = meta.get("labels") if isinstance(meta.get("labels"), Mapping) else {}
    ref = f"{kind}/{namespace}/{name}" if namespace else f"{kind}/{name}"

    if not kind:
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.THROWAWAY_HOST,
            rule="fail-closed-missing-kind",
            reason="rendered manifest without kind escalates fail-closed to throwaway_host",
        )

    core_ns, controller_ns, delivery_ns = _extract_core_namespaces(installation_doc)

    if kind in THROWAWAY_MANIFEST_KINDS:
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.THROWAWAY_HOST,
            rule="throwaway-manifest-kind",
            reason=f"rendered {kind} touches host-cluster or core/Zentrale infrastructure",
        )

    if namespace in core_ns:
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.THROWAWAY_HOST,
            rule="core-or-zentrale-namespace",
            reason=f"rendered {ref} targets core or Zentrale namespace {namespace!r}",
        )

    if kind in EXCLUSIVE_MANIFEST_KINDS:
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
            rule="host-shared-manifest-kind",
            reason=f"rendered {kind} modifies shared host-level admission, scheduling, or ApplicationSet state",
        )

    if controller_ns is not None and namespace == controller_ns:
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
            rule="controller-namespace-manifest",
            reason=f"rendered {ref} targets workspace controller namespace {controller_ns!r}",
        )

    label_stream_pr = any(
        isinstance(k, str)
        and k.endswith("/stream")
        and isinstance(v, str)
        and _pr_token_matches(v, pr_number)
        for k, v in labels.items()
    )

    if kind in CONDITIONALLY_PR_SCOPED_KINDS:
        if _pr_token_matches(name, pr_number) or label_stream_pr:
            return RuleMatch(
                source=ref,
                mode=ExecutionMode.ISOLATED_DEV_HOST,
                rule="pr-scoped-cluster-or-delivery-object",
                reason=f"rendered {ref} is isolated to PR-scoped Stream resources",
            )
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
            rule="non-pr-shared-object",
            reason=f"rendered {ref} is not PR-scoped and modifies shared host/delivery objects",
        )

    if delivery_ns is not None and namespace == delivery_ns:
        if _pr_token_matches(name, pr_number) or label_stream_pr:
            return RuleMatch(
                source=ref,
                mode=ExecutionMode.ISOLATED_DEV_HOST,
                rule="pr-scoped-delivery-object",
                reason=f"rendered {ref} in delivery namespace is isolated to PR-scoped Stream",
            )
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
            rule="shared-delivery-object",
            reason=f"rendered {ref} in delivery namespace {delivery_ns!r} is shared across Streams",
        )

    if kind == "Namespace":
        if _is_pr_namespace(name, pr_number):
            return RuleMatch(
                source=ref,
                mode=ExecutionMode.ISOLATED_DEV_HOST,
                rule="pr-scoped-namespace",
                reason=f"rendered Namespace {name!r} is PR-scoped",
            )
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
            rule="non-pr-namespace",
            reason=f"rendered Namespace {name!r} is not PR-scoped",
        )

    if kind in STREAM_SCOPED_KINDS:
        if _is_pr_namespace(namespace, pr_number):
            return RuleMatch(
                source=ref,
                mode=ExecutionMode.ISOLATED_DEV_HOST,
                rule="pr-scoped-boundary-object",
                reason=f"rendered {ref} lives inside PR-scoped namespace {namespace!r}",
            )
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
            rule="non-pr-namespaced-object",
            reason=f"rendered {ref} is outside a PR-scoped Stream namespace",
        )

    return RuleMatch(
        source=ref,
        mode=ExecutionMode.THROWAWAY_HOST,
        rule="fail-closed-unknown-manifest-kind",
        reason=f"unknown rendered manifest kind {kind!r} escalates fail-closed to throwaway_host",
    )


def classify_diff(
    changed_paths: Iterable[str] = (),
    *,
    rendered_manifests: Sequence[Mapping[str, Any]] = (),
    rendered_kinds: Iterable[str] = (),
    pr_number: int | None = None,
    installation_doc: Mapping[str, Any] | None = None,
    outage_drill: bool = False,
    load_measurement: bool = False,
) -> DiffClassification:
    """Classifies changed file paths and/or rendered manifests into the highest required isolation tier."""
    if pr_number is not None:
        validate_pr_number(pr_number)

    raw_paths = [p for p in changed_paths if isinstance(p, str) and p.strip()]
    matches: list[RuleMatch] = []

    if outage_drill:
        matches.append(
            RuleMatch(
                source="--outage-drill",
                mode=ExecutionMode.THROWAWAY_HOST,
                rule="spec-outage-drill",
                reason="W41 Zentrale outage drill always runs on a throwaway host (SPEC.md §13)",
            )
        )
    if load_measurement:
        matches.append(
            RuleMatch(
                source="--load-measurement",
                mode=ExecutionMode.THROWAWAY_HOST,
                rule="spec-load-measurement",
                reason="U14 load measurement always runs on a throwaway host (SPEC.md §13)",
            )
        )

    normalized_paths: list[str] = []
    for raw in raw_paths:
        match = classify_path(raw)
        matches.append(match)
        normalized_paths.append(match.source)

    for manifest in rendered_manifests:
        matches.append(
            classify_rendered_manifest(
                manifest, pr_number=pr_number, installation_doc=installation_doc
            )
        )

    for raw_kind in rendered_kinds:
        kind = str(raw_kind).strip()
        if not kind:
            continue
        synthetic = {"kind": kind, "metadata": {"name": f"unspecified-{kind.lower()}"}}
        matches.append(
            classify_rendered_manifest(
                synthetic, pr_number=pr_number, installation_doc=installation_doc
            )
        )

    if not matches:
        matches.append(
            RuleMatch(
                source="<empty-diff>",
                mode=ExecutionMode.THROWAWAY_HOST,
                rule="fail-closed-empty-diff",
                reason="empty diff cannot prove Stream-only isolation; escalating fail-closed to throwaway_host",
            )
        )

    chosen = max((m.mode for m in matches), key=lambda mode: MODE_RANK[mode])
    reasons = tuple(m.reason for m in matches if m.mode == chosen)
    profile = (
        "throwaway-probe-host"
        if chosen == ExecutionMode.THROWAWAY_HOST
        else "standing-dev-host"
    )

    return DiffClassification(
        mode=chosen,
        requires_lease=(chosen == ExecutionMode.EXCLUSIVE_DEV_HOST),
        requires_throwaway=(chosen == ExecutionMode.THROWAWAY_HOST),
        preflight_profile=profile,
        changed_paths=tuple(normalized_paths),
        matches=tuple(matches),
        reasons=reasons,
    )


def build_throwaway_dispatch_plan(
    classification: DiffClassification,
    pr_number: int,
    *,
    provisioning_source: str = "factory-iac",
) -> ThrowawayDispatchPlan:
    """Creates a deterministic dry-run throwaway host dispatch plan (never executes cloud provisioning)."""
    validate_pr_number(pr_number)
    if classification.mode != ExecutionMode.THROWAWAY_HOST:
        raise ValueError(
            f"throwaway dispatch plan requires mode={ExecutionMode.THROWAWAY_HOST.value}, "
            f"got {classification.mode.value}"
        )
    cluster_name = f"ws-pr{pr_number}-throwaway"
    if len(cluster_name) > 63:
        raise ValueError(f"throwaway cluster name {cluster_name!r} exceeds 63-char DNS label limit")
    return ThrowawayDispatchPlan(
        mode=ExecutionMode.THROWAWAY_HOST.value,
        pr_number=pr_number,
        cluster_name=cluster_name,
        provisioning_source=provisioning_source,
        preflight_profile="throwaway-probe-host",
        requires_owner_approval=True,
        teardown_required=True,
        executed=False,
        reasons=classification.reasons,
        changed_paths=classification.changed_paths,
    )


def dispatch_throwaway_dry_run(
    plan: ThrowawayDispatchPlan,
    hook: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Emits the dry-run throwaway dispatch payload and invokes an optional non-cloud dry-run hook."""
    if plan.executed:
        raise ValueError("WS2a throwaway dispatch must remain dry-run only (executed must be False)")
    if not plan.requires_owner_approval:
        raise ValueError("throwaway host provisioning requires owner approval per AGENTS.md")
    payload = plan.to_dict()
    if hook is not None:
        hook(payload)
    return payload


__all__ = [
    "DiffClassification",
    "ExecutionMode",
    "MODE_RANK",
    "RuleMatch",
    "ThrowawayDispatchPlan",
    "build_throwaway_dispatch_plan",
    "classify_diff",
    "classify_path",
    "classify_rendered_manifest",
    "dispatch_throwaway_dry_run",
]
