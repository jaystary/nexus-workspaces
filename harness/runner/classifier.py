# Feature: WS2a
"""Fail-closed PR diff and rendered-manifest classifier plus dry-run throwaway dispatch plan (SPEC.md §13).

Security note: CI must always execute this classifier from the trusted base ref rather than
the untrusted pull request head, and edits to harness/runner/ or harness/matrix/ escalate
to exclusive_dev_host rather than isolated_dev_host.
"""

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

# Cluster-scoped or cross-namespace kinds isolated only when name, scope, AND content match PR bounds.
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
        "Pod",
        "PodDisruptionBudget",
        "Endpoints",
        "EndpointSlice",
        "Ingress",
        "HorizontalPodAutoscaler",
    }
)

# W29 syncer ClusterRole least-privilege allowlists.
ALLOWED_SYNCER_CLUSTERROLE_VERBS: frozenset[str] = frozenset({"get", "list", "watch"})
ALLOWED_SYNCER_CLUSTERROLE_RESOURCES: frozenset[str] = frozenset(
    {"services", "endpoints", "endpointslices", "runtimeclasses"}
)
FORBIDDEN_RBAC_VERBS: frozenset[str] = frozenset({"*", "escalate", "bind", "impersonate"})
ALLOWED_STREAM_PSA_LEVELS: frozenset[str] = frozenset({"restricted", "baseline"})
ARGOCD_CASCADING_FINALIZER = "resources-finalizer.argocd.argoproj.io"

STREAM_FILE_RE = re.compile(r"^streams/[a-z](?:[a-z0-9-]{0,33}[a-z0-9])?\.yaml$")
FIXTURE_STREAM_FILE_RE = re.compile(
    r"^fixtures/[a-z0-9-]+/streams/[a-z](?:[a-z0-9-]{0,33}[a-z0-9])?\.yaml$"
)
FIXTURE_CONTRACT_RE = re.compile(r"^fixtures/[a-z0-9-]+/(?:zentrale-swap/)?contracts/.+\.yaml$")
FIXTURE_INSTALL_RE = re.compile(
    r"^fixtures/[a-z0-9-]+/(?:zentrale-swap/)?(?:installation|tombstones)\.yaml$"
)
CHART_TEMPLATE_PREFIXES: tuple[str, ...] = (
    "charts/boundary/",
    "charts/vcluster-values/",
)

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
    "harness/runner/",
    "harness/matrix/",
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
        "schemas/tests/test_schemas.py",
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
    "fixtures/invalid/",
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

    if (
        norm in THROWAWAY_EXACT_PATHS
        or any(norm.startswith(p) for p in THROWAWAY_PREFIXES)
        or FIXTURE_CONTRACT_RE.fullmatch(norm) is not None
    ):
        return RuleMatch(
            source=norm,
            mode=ExecutionMode.THROWAWAY_HOST,
            rule="core-zentrale-or-host-contract",
            reason=f"path {norm!r} touches host prerequisites, core/Zentrale contracts, or supply-chain pins",
        )

    if (
        norm in EXCLUSIVE_EXACT_PATHS
        or any(norm.startswith(p) for p in EXCLUSIVE_PREFIXES)
        or FIXTURE_INSTALL_RE.fullmatch(norm) is not None
    ):
        return RuleMatch(
            source=norm,
            mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
            rule="shared-host-layer",
            reason=f"path {norm!r} touches shared host-level installation policies, controller, or harness runner/matrix",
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
        or FIXTURE_STREAM_FILE_RE.fullmatch(norm) is not None
    ):
        return RuleMatch(
            source=norm,
            mode=ExecutionMode.ISOLATED_DEV_HOST,
            rule="stream-or-boundary-isolated",
            reason=f"path {norm!r} is scoped to Stream declarations or boundary/vCluster charts",
        )

    return RuleMatch(
        source=norm,
        mode=ExecutionMode.THROWAWAY_HOST,
        rule="fail-closed-unknown-path",
        reason=f"unrecognized or cross-cutting path {norm!r} escalates fail-closed to throwaway_host",
    )


def _pr_token_matches(value: str, pr_number: int) -> bool:
    return bool(re.search(rf"(?:^|-)pr{pr_number}-[a-z0-9]", value))


def _is_pr_namespace(namespace: str | None, pr_number: int) -> bool:
    if not namespace:
        return False
    return bool(re.fullmatch(rf"stream-pr{pr_number}-[a-z0-9][a-z0-9-]*", namespace))


def _is_pr_vcluster_server(server: str | None, pr_number: int) -> bool:
    if not server:
        return False
    return bool(
        re.fullmatch(
            rf"https://vc-pr{pr_number}-[a-z0-9-]+\.stream-pr{pr_number}-[a-z0-9-]+\.svc:443",
            server,
        )
    )


def _extract_core_namespaces(
    installation_doc: Mapping[str, Any] | None,
) -> tuple[set[str], str | None, str | None]:
    core_ns: set[str] = {"kube-system"}
    controller_ns: str | None = None
    delivery_ns: str | None = None
    if not installation_doc or not isinstance(installation_doc, Mapping):
        return core_ns, controller_ns, delivery_ns
    inst = installation_doc.get("installation", installation_doc)
    if not isinstance(inst, Mapping):
        return core_ns, controller_ns, delivery_ns

    def _ns_from_ref(ref: Any) -> str | None:
        if isinstance(ref, str) and "/" in ref:
            ns = ref.split("/", 1)[0].strip()
            return ns or None
        return None

    core = inst.get("core", {})
    if isinstance(core, Mapping):
        for svc_key in ("kernel", "gateway", "telemetry"):
            endpoint = core.get(svc_key)
            if isinstance(endpoint, Mapping):
                ns = _ns_from_ref(endpoint.get("service"))
                if ns:
                    core_ns.add(ns)

    identity = inst.get("identity", {})
    if isinstance(identity, Mapping):
        ns = _ns_from_ref(identity.get("service"))
        if ns:
            core_ns.add(ns)

    entry = inst.get("entry", {})
    if isinstance(entry, Mapping):
        if isinstance(entry.get("dataPlaneNamespace"), str) and entry["dataPlaneNamespace"].strip():
            core_ns.add(entry["dataPlaneNamespace"].strip())
        ns = _ns_from_ref(entry.get("gateway"))
        if ns:
            core_ns.add(ns)

    host = inst.get("host", {})
    if isinstance(host, Mapping):
        dns = host.get("dns", {})
        if isinstance(dns, Mapping) and isinstance(dns.get("namespace"), str) and dns["namespace"].strip():
            core_ns.add(dns["namespace"].strip())

    controller = inst.get("controller", {})
    if isinstance(controller, Mapping) and isinstance(controller.get("namespace"), str):
        controller_ns = controller["namespace"].strip() or None

    delivery = inst.get("delivery", {})
    if isinstance(delivery, Mapping) and isinstance(delivery.get("namespace"), str):
        delivery_ns = delivery["namespace"].strip() or None

    return core_ns, controller_ns, delivery_ns


def _check_pr_cluster_role_content(manifest: Mapping[str, Any]) -> str | None:
    rules = manifest.get("rules")
    if not isinstance(rules, list) or not rules:
        return "ClusterRole has missing or empty rules"
    for rule in rules:
        if not isinstance(rule, Mapping):
            return "ClusterRole rule is not an object"
        verbs = rule.get("verbs")
        resources = rule.get("resources")
        api_groups = rule.get("apiGroups")
        if not isinstance(verbs, list) or not verbs or not isinstance(resources, list) or not resources:
            return "ClusterRole rule missing verbs or resources"
        if any(str(v) in FORBIDDEN_RBAC_VERBS for v in verbs):
            return f"ClusterRole uses forbidden or wildcard verb in {verbs!r}"
        if any(str(v) not in ALLOWED_SYNCER_CLUSTERROLE_VERBS for v in verbs):
            return f"ClusterRole exceeds read-only syncer verbs (W29): {verbs!r}"
        if any(str(r) == "*" or str(r) not in ALLOWED_SYNCER_CLUSTERROLE_RESOURCES for r in resources):
            return f"ClusterRole exceeds W29 allowed resources: {resources!r}"
        if not isinstance(api_groups, list) or any(str(g) == "*" for g in api_groups):
            return f"ClusterRole uses wildcard apiGroup in {api_groups!r}"
    return None


def _check_pr_cluster_role_binding_content(manifest: Mapping[str, Any], pr_number: int) -> str | None:
    role_ref = manifest.get("roleRef")
    if not isinstance(role_ref, Mapping):
        return "ClusterRoleBinding missing roleRef"
    if role_ref.get("kind") != "ClusterRole" or not _pr_token_matches(
        str(role_ref.get("name", "")), pr_number
    ):
        return f"ClusterRoleBinding references non-PR roleRef {role_ref!r}"
    subjects = manifest.get("subjects")
    if not isinstance(subjects, list) or not subjects:
        return "ClusterRoleBinding missing subjects"
    for subj in subjects:
        if not isinstance(subj, Mapping):
            return "ClusterRoleBinding subject is not an object"
        if subj.get("kind") != "ServiceAccount" or not _is_pr_namespace(
            subj.get("namespace"), pr_number
        ):
            return f"ClusterRoleBinding grants cluster role to non-PR subject {subj!r}"
    return None


def _check_pr_flow_schema_content(manifest: Mapping[str, Any], pr_number: int) -> str | None:
    spec = manifest.get("spec")
    if not isinstance(spec, Mapping):
        return "FlowSchema missing spec"
    rules = spec.get("rules")
    if not isinstance(rules, list) or not rules:
        return "FlowSchema missing spec.rules"
    for rule in rules:
        if not isinstance(rule, Mapping):
            return "FlowSchema rule is not an object"
        subjects = rule.get("subjects")
        if not isinstance(subjects, list) or not subjects:
            return "FlowSchema rule missing subjects"
        for subj in subjects:
            if not isinstance(subj, Mapping) or subj.get("kind") != "ServiceAccount":
                return f"FlowSchema subject is not a PR ServiceAccount: {subj!r}"
            sa = subj.get("serviceAccount")
            if not isinstance(sa, Mapping) or not _is_pr_namespace(sa.get("namespace"), pr_number):
                return f"FlowSchema subject targets non-PR namespace: {subj!r}"
            if str(sa.get("name", "")) in ("", "*"):
                return f"FlowSchema subject uses empty or wildcard ServiceAccount name: {subj!r}"
    return None


def _check_pr_nodepool_content(manifest: Mapping[str, Any], pr_number: int) -> str | None:
    spec = manifest.get("spec")
    if not isinstance(spec, Mapping):
        return "NodePool missing spec"
    limits = spec.get("limits")
    if not isinstance(limits, Mapping) or not limits:
        return "NodePool missing spec.limits bounds"
    template_spec = (
        spec.get("template", {}).get("spec")
        if isinstance(spec.get("template"), Mapping)
        else None
    )
    taints = template_spec.get("taints") if isinstance(template_spec, Mapping) else None
    if not isinstance(taints, list) or not any(
        isinstance(t, Mapping) and _pr_token_matches(str(t.get("value", "")), pr_number)
        for t in taints
    ):
        return "NodePool missing PR-scoped pool taint"
    return None


def _check_pr_clusterspiffeid_content(manifest: Mapping[str, Any], pr_number: int) -> str | None:
    spec = manifest.get("spec")
    if not isinstance(spec, Mapping):
        return "ClusterSPIFFEID missing spec"
    ns_sel = spec.get("namespaceSelector")
    ns_labels = ns_sel.get("matchLabels") if isinstance(ns_sel, Mapping) else None
    target_ns = (
        ns_labels.get("kubernetes.io/metadata.name") if isinstance(ns_labels, Mapping) else None
    )
    if not _is_pr_namespace(target_ns, pr_number):
        return f"ClusterSPIFFEID namespaceSelector not scoped to PR namespace: {ns_sel!r}"
    pod_sel = spec.get("podSelector")
    pod_labels = pod_sel.get("matchLabels") if isinstance(pod_sel, Mapping) else None
    managed_by = pod_labels.get("vcluster.loft.sh/managed-by") if isinstance(pod_labels, Mapping) else ""
    if not re.fullmatch(rf"vc-pr{pr_number}-[a-z0-9][a-z0-9-]*", str(managed_by)):
        return f"ClusterSPIFFEID podSelector not scoped to PR syncer label: {pod_sel!r}"
    return None


def _check_pr_appproject_content(manifest: Mapping[str, Any], pr_number: int) -> str | None:
    spec = manifest.get("spec")
    if not isinstance(spec, Mapping):
        return "AppProject missing spec"
    if spec.get("clusterResourceWhitelist"):
        return "Stream AppProject must not declare clusterResourceWhitelist"
    destinations = spec.get("destinations")
    if not isinstance(destinations, list) or not destinations:
        return "AppProject missing destinations"
    for dest in destinations:
        if not isinstance(dest, Mapping):
            return "AppProject destination is not an object"
        server = str(dest.get("server", ""))
        dest_ns = str(dest.get("namespace", ""))
        if server == "*" or dest_ns == "*":
            if not _is_pr_vcluster_server(server, pr_number):
                return f"AppProject destination uses wildcard outside PR virtual cluster: {dest!r}"
        elif not (_is_pr_namespace(dest_ns, pr_number) or _is_pr_vcluster_server(server, pr_number)):
            return f"AppProject destination escapes PR scope: {dest!r}"
    return None


def _check_pr_application_content(manifest: Mapping[str, Any], pr_number: int) -> str | None:
    meta = manifest.get("metadata") if isinstance(manifest.get("metadata"), Mapping) else {}
    finalizers = meta.get("finalizers")
    if isinstance(finalizers, list) and ARGOCD_CASCADING_FINALIZER in finalizers:
        return "Application carries forbidden Argo CD cascading deletion finalizer (W37/U17)"
    spec = manifest.get("spec")
    if not isinstance(spec, Mapping):
        return "Application missing spec"
    dest = spec.get("destination")
    if not isinstance(dest, Mapping):
        return "Application missing spec.destination"
    server = str(dest.get("server", ""))
    dest_ns = str(dest.get("namespace", ""))
    if not (_is_pr_namespace(dest_ns, pr_number) or _is_pr_vcluster_server(server, pr_number)):
        return f"Application destination escapes PR scope: {dest!r}"
    return None


def classify_rendered_manifest(
    manifest: Mapping[str, Any],
    *,
    pr_number: int | None = None,
    installation_doc: Mapping[str, Any] | None = None,
) -> RuleMatch:
    """Classifies one rendered Kubernetes manifest object fail-closed with content inspection."""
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

    if installation_doc is None:
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.THROWAWAY_HOST,
            rule="fail-closed-missing-installation",
            reason=f"rendered {ref} cannot be audited against core/Zentrale namespaces without installation.yaml",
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

    if pr_number is None:
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
            rule="fail-closed-missing-pr-number",
            reason=f"rendered {ref} cannot verify exact PR scoping without pr_number",
        )

    label_stream_pr = any(
        isinstance(k, str)
        and k.endswith("/stream")
        and isinstance(v, str)
        and _pr_token_matches(v, pr_number)
        for k, v in labels.items()
    )

    if kind in CONDITIONALLY_PR_SCOPED_KINDS:
        if not (_pr_token_matches(name, pr_number) or label_stream_pr):
            return RuleMatch(
                source=ref,
                mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
                rule="non-pr-shared-object",
                reason=f"rendered {ref} is not PR-scoped and modifies shared host/delivery objects",
            )
        violation: str | None = None
        if kind == "ClusterRole":
            violation = _check_pr_cluster_role_content(manifest)
        elif kind == "ClusterRoleBinding":
            violation = _check_pr_cluster_role_binding_content(manifest, pr_number)
        elif kind == "FlowSchema":
            violation = _check_pr_flow_schema_content(manifest, pr_number)
        elif kind == "NodePool":
            violation = _check_pr_nodepool_content(manifest, pr_number)
        elif kind == "ClusterSPIFFEID":
            violation = _check_pr_clusterspiffeid_content(manifest, pr_number)
        elif kind == "AppProject":
            violation = _check_pr_appproject_content(manifest, pr_number)
        elif kind == "Application":
            violation = _check_pr_application_content(manifest, pr_number)

        if violation is not None:
            return RuleMatch(
                source=ref,
                mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
                rule="pr-object-content-escalation",
                reason=f"rendered {ref} failed PR isolation content audit: {violation}",
            )
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.ISOLATED_DEV_HOST,
            rule="pr-scoped-cluster-or-delivery-object",
            reason=f"rendered {ref} passed PR name and content isolation checks",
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
        if not _is_pr_namespace(name, pr_number):
            return RuleMatch(
                source=ref,
                mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
                rule="non-pr-namespace",
                reason=f"rendered Namespace {name!r} is not PR-scoped",
            )
        psa_enforce = labels.get("pod-security.kubernetes.io/enforce")
        if psa_enforce not in ALLOWED_STREAM_PSA_LEVELS:
            return RuleMatch(
                source=ref,
                mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
                rule="namespace-psa-escalation",
                reason=(
                    f"rendered Namespace {name!r} sets pod-security.kubernetes.io/enforce="
                    f"{psa_enforce!r} (expected 'restricted' or 'baseline')"
                ),
            )
        return RuleMatch(
            source=ref,
            mode=ExecutionMode.ISOLATED_DEV_HOST,
            rule="pr-scoped-namespace",
            reason=f"rendered Namespace {name!r} is PR-scoped with enforcing PSA={psa_enforce!r}",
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
    touches_chart_templates = False
    for raw in raw_paths:
        match = classify_path(raw)
        matches.append(match)
        normalized_paths.append(match.source)
        if any(match.source.startswith(p) for p in CHART_TEMPLATE_PREFIXES):
            touches_chart_templates = True

    if touches_chart_templates and not rendered_manifests and not rendered_kinds:
        matches.append(
            RuleMatch(
                source="<unrendered-chart-diff>",
                mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
                rule="chart-change-without-rendered-manifests",
                reason=(
                    "chart template/values change without rendered manifests escalates fail-closed "
                    "to exclusive_dev_host (SPEC.md §13 requires inspecting rendered diff)"
                ),
            )
        )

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
